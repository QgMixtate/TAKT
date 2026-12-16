package agentinstall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

type fakeShell struct {
	cmds   []string
	stdins map[string][]byte
	answer func(cmd string) (string, error)
}

func (f *fakeShell) Run(_ context.Context, cmd string, stdin []byte) (string, error) {
	f.cmds = append(f.cmds, cmd)
	if stdin != nil {
		f.stdins[cmd] = stdin
	}
	return f.answer(cmd)
}
func (f *fakeShell) Close() {}

type fakePS struct {
	scripts []string
	answer  func(script string) (string, error)
}

func (f *fakePS) RunPowerShell(_ context.Context, s string, _ int) (string, error) {
	f.scripts = append(f.scripts, s)
	return f.answer(s)
}

func pkg(os, format string, body []byte) Package {
	sum := sha256.Sum256(body)
	return Package{Name: "surveyscan-agent_1_" + os + "." + format, OS: os, Format: format, Bytes: int64(len(body)), SHA256: hex.EncodeToString(sum[:])}
}

func manager(files map[string][]byte, sh *fakeShell, ps *fakePS) *Manager {
	return &Manager{Listen: "0.0.0.0:8443", LocalAddr: func(string) (string, error) { return "10.0.0.2", nil },
		Get: func(_ context.Context, path string, _ int64) (int, []byte, string, error) {
			name := strings.TrimPrefix(path, "/api/v1/machine/installers/")
			b, ok := files[name]
			if !ok {
				return 404, nil, "", nil
			}
			sum := sha256.Sum256(b)
			return 200, b, hex.EncodeToString(sum[:]), nil
		},
		DialSSH:   func(context.Context, string, string, string, Secret) (Shell, error) { return sh, nil },
		FetchKey:  func(context.Context, string) (string, error) { return "SHA256:" + strings.Repeat("A", 43), nil },
		DialWinRM: func(context.Context, string, int, string, string, Secret) (PowerShell, error) { return ps, nil },
		FetchCert: func(string, int) (string, error) { return strings.Repeat("ab", 32), nil },
		Wait:      50 * time.Millisecond, Poll: 10 * time.Millisecond}
}

const code = "SSR-AAAAA-BBBBB-CCCCC-DDDDD"

// Linux: deb по dpkg, пакет и register.env — через stdin в /tmp, установка от root через sudo -S (пароль — первой
// строкой stdin), проверка службы; отпечаток ключа при первом подключении — в отчёт.
func TestLinuxInstallDeb(t *testing.T) {
	deb := []byte("deb-package-bytes")
	sh := &fakeShell{stdins: map[string][]byte{}}
	sh.answer = func(cmd string) (string, error) {
		switch {
		case cmd == "uname -m":
			return "x86_64\n", nil
		case strings.HasPrefix(cmd, "if command -v dpkg"):
			return "deb\n", nil
		case cmd == "systemctl is-active surveyscan-agent":
			return "active\n", nil
		}
		return "", nil
	}
	p := pkg("linux", "deb", deb)
	m := manager(map[string][]byte{p.Name: deb}, sh, nil)
	r := m.Run(context.Background(), claim{Job: &Job{ID: "11111111-1111-4111-8111-111111111111", IP: "10.0.0.7", Kind: "ssh", Port: 22, Username: "admin", Code: code},
		Secret: Secret{Password: "pw"}, Fingerprint: strings.Repeat("ff", 32), Packages: []Package{pkg("windows", "msi", []byte("x")), p}})
	if !r.OK || r.Step != "verified" || r.HostKey == "" {
		t.Fatalf("report %+v cmds %v", r, sh.cmds)
	}
	var env, install string
	for cmd, in := range sh.stdins {
		switch {
		case strings.HasSuffix(cmd, ".env'"):
			env = string(in)
		case strings.HasPrefix(cmd, "sudo -S"):
			install = cmd
			if string(in) != "pw\n" {
				t.Fatalf("sudo password on stdin: %q", in)
			}
		case strings.HasSuffix(cmd, ".deb'"):
			if string(in) != string(deb) {
				t.Fatal("package bytes")
			}
		}
	}
	if !strings.Contains(env, "COLLECTOR_URL=https://10.0.0.2:8443\n") || !strings.Contains(env, "REG_CODE="+code+"\n") || !strings.Contains(env, "CENTER_FINGERPRINT=") {
		t.Fatalf("register.env %q", env)
	}
	if !strings.Contains(install, "/etc/surveyscan-agent/register.env") || !strings.Contains(install, "dpkg -i") {
		t.Fatalf("install command %q", install)
	}
}

// Отказы Linux: не x86_64, нет менеджера пакетов, пакет испорчен, установка не прошла (временные файлы удаляются),
// служба не запустилась; root — без sudo, ключ — sudo -n.
func TestLinuxInstallFailures(t *testing.T) {
	rpm := []byte("rpm-bytes")
	good := pkg("linux", "rpm", rpm)
	for _, c := range []struct {
		name, step, problem string
		arch, mgr           string
		files               map[string][]byte
		installErr, active  bool
		user                string
		secret              Secret
	}{
		{"arm", "check", "unsupported_platform", "aarch64", "rpm", nil, false, true, "admin", Secret{Password: "p"}},
		{"no manager", "check", "no_package_manager", "x86_64", "none", nil, false, true, "admin", Secret{Password: "p"}},
		{"corrupted", "download", "package_unavailable", "x86_64", "rpm", map[string][]byte{good.Name: []byte("tampered")}, false, true, "admin", Secret{Password: "p"}},
		{"install fails", "install", "install_failed", "x86_64", "rpm", map[string][]byte{good.Name: rpm}, true, true, "root", Secret{Password: "p"}},
		{"service down", "verify", "service_not_started", "x86_64", "rpm", map[string][]byte{good.Name: rpm}, false, false, "ops", Secret{PrivateKey: "k"}},
	} {
		sh := &fakeShell{stdins: map[string][]byte{}}
		sh.answer = func(cmd string) (string, error) {
			switch {
			case cmd == "uname -m":
				return c.arch, nil
			case strings.HasPrefix(cmd, "if command -v dpkg"):
				return c.mgr, nil
			case strings.HasPrefix(cmd, "sh -c") || strings.HasPrefix(cmd, "sudo "):
				if c.user == "root" && !strings.HasPrefix(cmd, "sh -c") || c.secret.Password == "" && !strings.HasPrefix(cmd, "sudo -n") {
					t.Fatalf("%s: privilege command %q", c.name, cmd)
				}
				if c.installErr {
					return "", errors.New("exit 1")
				}
			case cmd == "systemctl is-active surveyscan-agent":
				if c.active {
					return "active", nil
				}
				return "activating", nil
			}
			return "", nil
		}
		files := c.files
		if files == nil {
			files = map[string][]byte{good.Name: rpm}
		}
		key := "SHA256:" + strings.Repeat("B", 43)
		r := manager(files, sh, nil).Run(context.Background(), claim{Job: &Job{ID: "22222222-2222-4222-8222-222222222222", IP: "10.0.0.8", Kind: "ssh", Port: 22, Username: c.user, Code: code, HostKey: &key},
			Secret: c.secret, Fingerprint: "ff", Packages: []Package{good}})
		if r.OK || r.Step != c.step || r.Problem != c.problem || r.HostKey != "" {
			t.Fatalf("%s: %+v", c.name, r)
		}
		if c.installErr && !strings.HasPrefix(sh.cmds[len(sh.cmds)-1], "rm -f") {
			t.Fatalf("%s: temporary files not removed: %v", c.name, sh.cmds)
		}
	}
}

// Windows: только HTTPS 5986; MSI частями base64, сверка SHA-256, msiexec с COLLECTOR_URL/CENTER_FINGERPRINT/REG_CODE,
// служба SurveyscanAgent; отпечаток сертификата при первом подключении — в отчёт.
func TestWindowsInstall(t *testing.T) {
	msi := []byte(strings.Repeat("M", 120<<10)) // три части по 48 КБ
	p := pkg("windows", "msi", msi)
	ps := &fakePS{}
	ps.answer = func(s string) (string, error) {
		switch {
		case s == "[Environment]::Is64BitOperatingSystem":
			return "True\r\n", nil
		case strings.Contains(s, "Get-FileHash"):
			return p.SHA256 + "\r\n", nil
		case strings.Contains(s, "msiexec.exe"):
			return "0\r\n", nil
		case strings.Contains(s, "Get-Service"):
			return "Running\r\n", nil
		}
		return "", nil
	}
	m := manager(map[string][]byte{p.Name: msi}, nil, ps)
	job := Job{ID: "33333333-3333-4333-8333-333333333333", IP: "10.0.0.9", Kind: "winrm", Port: 5986, Username: `LAB\installer`, Code: code}
	r := m.Run(context.Background(), claim{Job: &job, Secret: Secret{Password: "pw"}, Fingerprint: strings.Repeat("ee", 32), Packages: []Package{p}})
	if !r.OK || r.CertSHA256 == "" {
		t.Fatalf("report %+v", r)
	}
	uploads, install := 0, ""
	for _, s := range ps.scripts {
		if strings.Contains(s, "FromBase64String") {
			uploads++
		}
		if strings.Contains(s, "msiexec.exe") {
			install = s
		}
	}
	if uploads != 3 || !strings.Contains(install, "'REG_CODE="+code+"'") || !strings.Contains(install, "'COLLECTOR_URL=https://10.0.0.2:8443'") || !strings.Contains(install, "'/qn'") {
		t.Fatalf("uploads=%d install=%q", uploads, install)
	}
	job.Port = 5985
	if r = m.Run(context.Background(), claim{Job: &job, Secret: Secret{Password: "pw"}, Fingerprint: "ee", Packages: []Package{p}}); r.Problem != "winrm_https_required" {
		t.Fatalf("http winrm %+v", r)
	}
}

// Tick: нет задания — тихо; центр без C58.05 — тихо; задание — выполнение и отчёт по нему.
func TestTickReports(t *testing.T) {
	var reported []byte
	m := manager(nil, nil, nil)
	answer := `{"job":null}`
	m.Post = func(_ context.Context, path string, raw []byte) (int, []byte, error) {
		if strings.HasSuffix(path, "/report") {
			reported = raw
			return 200, []byte(`{"done":true}`), nil
		}
		if answer == "404" {
			return 404, nil, nil
		}
		return 200, []byte(answer), nil
	}
	if e := m.Tick(context.Background()); e != nil || reported != nil {
		t.Fatal("no job", e)
	}
	answer = "404"
	if e := m.Tick(context.Background()); e != nil {
		t.Fatal("old centre", e)
	}
	answer = `{"job":{"install_id":"44444444-4444-4444-8444-444444444444","ip":"10.0.0.10","kind":"telnet","port":23,"username":"u","registration_code":"` + code + `"},"secret":{},"center_fingerprint":"ff","packages":[]}`
	if e := m.Tick(context.Background()); e != nil {
		t.Fatal(e)
	}
	var r Report
	if json.Unmarshal(reported, &r) != nil || r.OK || r.Problem != "invalid_job" {
		t.Fatalf("report %s", reported)
	}
}

// Решение 16.12: центр ставит collector сам — CENTER_URL в register.env, каталог и служба collector; Windows —
// MSI collector с CENTER_URL и проверка службы SurveyscanCollector. Неизвестный компонент — invalid_job.
func TestDirectCollectorInstall(t *testing.T) {
	deb, msi := []byte("collector-deb"), []byte("collector-msi")
	sh := &fakeShell{stdins: map[string][]byte{}}
	sh.answer = func(cmd string) (string, error) {
		switch {
		case cmd == "uname -m":
			return "x86_64\n", nil
		case strings.HasPrefix(cmd, "if command -v dpkg"):
			return "deb\n", nil
		case cmd == "systemctl is-active surveyscan-collector":
			return "active\n", nil
		}
		return "", nil
	}
	pd, pm := pkg("linux", "deb", deb), pkg("windows", "msi", msi)
	ps := &fakePS{}
	ps.answer = func(s string) (string, error) {
		switch {
		case strings.Contains(s, "Is64BitOperatingSystem"):
			return "True", nil
		case strings.Contains(s, "Get-FileHash"):
			return pm.SHA256, nil
		case strings.Contains(s, "msiexec"):
			return "0", nil
		case strings.Contains(s, "Get-Service -Name SurveyscanCollector"):
			return "Running", nil
		}
		return "", nil
	}
	m := manager(map[string][]byte{pd.Name: deb, pm.Name: msi}, sh, ps)
	d := Direct{Job: Job{ID: "11111111-1111-4111-8111-111111111111", IP: "10.0.0.9", Kind: "ssh", Port: 22, Username: "root", Code: code},
		Component: "collector", RegisterURL: "https://center.example", Fingerprint: strings.Repeat("f", 64), Secret: Secret{Password: "x"}, Packages: []Package{pd, pm}}
	if r := m.RunDirect(context.Background(), d); !r.OK || r.Step != "verified" {
		t.Fatalf("linux %+v", r)
	}
	env := string(sh.stdins["umask 077 && cat > '/tmp/surveyscan-collector-"+d.Job.ID+".env'"])
	if !strings.Contains(env, "CENTER_URL=https://center.example\n") || !strings.Contains(env, "REG_CODE="+code) {
		t.Fatalf("env %q %v", env, sh.cmds)
	}
	if all := strings.Join(sh.cmds, "\n"); !strings.Contains(all, "/etc/surveyscan-collector/register.env") || strings.Contains(all, "surveyscan-agent") {
		t.Fatal(all)
	}
	d.Job.Kind, d.Job.Port = "winrm", 5986
	if r := m.RunDirect(context.Background(), d); !r.OK {
		t.Fatalf("windows %+v", r)
	}
	if all := strings.Join(ps.scripts, "\n"); !strings.Contains(all, "'CENTER_URL=https://center.example'") || !strings.Contains(all, "surveyscan-collector-") {
		t.Fatal(all)
	}
	d.Component = "portable"
	if r := m.RunDirect(context.Background(), d); r.OK || r.Problem != "invalid_job" {
		t.Fatalf("unknown component %+v", r)
	}
}
