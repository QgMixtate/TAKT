// Package agentinstall — C58.05 «Установить агент» с collector (decisions/C58-collector-discovery.md, раздел 7):
// collector берёт задание у центра (одноразовый код регистрации и учётка «для установки»), скачивает пакет агента
// из подписанного выпуска центра, копирует его на узел по SSH (Linux: deb/rpm + register.env) или WinRM HTTPS (MSI с
// REG_CODE), проверяет, что служба агента запустилась, и сообщает итог шагом и кодом проблемы. Команды — только
// фиксированные здесь; вывод узла наружу не уходит. Агент регистрируется через этот collector.
package agentinstall

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/sshlinux"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/winrminv"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/winrmkrb"
)

// Job — задание центра (POST /api/v1/machine/agent-installs).
type Job struct {
	ID         string  `json:"install_id"`
	IP         string  `json:"ip"`
	Kind       string  `json:"kind"`
	Port       int     `json:"port"`
	Username   string  `json:"username"`
	Code       string  `json:"registration_code"`
	HostKey    *string `json:"host_key_sha256"`
	CertSHA256 *string `json:"tls_cert_sha256"`
	// №189: способ цели сбора WinRM на тот же адрес (только прямая установка центром, в задание collector не входит):
	// полное имя ПК в сертификате или SPN, CA администратора/домена, Kerberos по HTTP 5985.
	TLSServerName string `json:"-"`
	CAPEM         []byte `json:"-"`
	Kerberos      bool   `json:"-"`
}

// WinRMTarget — параметры подключения WinRM удалённой установки.
type WinRMTarget struct {
	Host, User, CertSHA256, ServerName string
	Port                               int
	CAPEM                              []byte
	Kerberos                           bool
}

type Secret struct {
	Password   string `json:"password"`
	PrivateKey string `json:"private_key"`
	Passphrase string `json:"passphrase"`
}

type Package struct {
	Name   string `json:"name"`
	OS     string `json:"os"`
	Format string `json:"format"`
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
}

type claim struct {
	Job         *Job      `json:"job"`
	Secret      Secret    `json:"secret"`
	Fingerprint string    `json:"center_fingerprint"`
	Packages    []Package `json:"packages"`
	checkOnly   bool      // «Проверить доступ» (макет 49): только вход, платформа и права администратора
	refuseDC    bool      // №276: на контроллер домена не ставить
}

// Report — итог: шаг и код проблемы (без текста от узла).
type Report struct {
	OK               bool   `json:"ok"`
	Step             string `json:"step"`
	Problem          string `json:"problem,omitempty"`
	HostKey          string `json:"host_key_sha256,omitempty"`
	CertSHA256       string `json:"tls_cert_sha256,omitempty"`
	DomainController bool   `json:"-"` // №276: проверка доступа нашла роль контроллера домена
}

// fail — остановка на шаге с кодом проблемы.
type fail struct{ step, problem string }

func (f fail) Error() string { return f.step + ":" + f.problem }

// Shell — выполнение команды на Linux-узле (stdin — данные команды).
type Shell interface {
	Run(ctx context.Context, cmd string, stdin []byte) (string, error)
	Close()
}

// PowerShell — выполнение сценария на Windows-узле.
type PowerShell interface {
	RunPowerShell(ctx context.Context, script string, maxOut int) (string, error)
}

const maxPackage = 128 << 20

// Manager — связь collector с центром и узлами; Dial* подменяются в тестах.
type Manager struct {
	Post   func(ctx context.Context, path string, raw []byte) (int, []byte, error)
	Get    func(ctx context.Context, path string, limit int64) (int, []byte, string, error)
	Listen string // адрес службы collector (порт для агента)
	// LocalAddr — адрес collector, с которого виден узел (агент регистрируется через collector по нему)
	LocalAddr func(target string) (string, error)
	DialSSH   func(ctx context.Context, addr, user, hostKey string, s Secret) (Shell, error)
	FetchKey  func(ctx context.Context, addr string) (string, error)
	DialWinRM func(ctx context.Context, t WinRMTarget, s Secret) (PowerShell, error)
	FetchCert func(host string, port int) (string, error)
	DialSMB   func(ctx context.Context, host string, port int, user string, s Secret) (WindowsFiles, error) // №212, только установка центром
	Wait      time.Duration                                                                                 // ожидание запуска службы (по умолчанию 2 мин)
	// Progress — начало шага (connect, upload, install, verify) для хода установки в Web (макет 50); может быть nil
	Progress func(step string)
	Poll     time.Duration
	// ProbeCenter — проверка адреса центра с самого центра (№188): код проблемы или ""; может быть nil
	ProbeCenter func(ctx context.Context, url, fingerprint string) string
}

// Tick — взять одно задание и выполнить (центр без C58.05 — 404, тихо).
func (m *Manager) Tick(ctx context.Context) error {
	code, raw, e := m.Post(ctx, "/api/v1/machine/agent-installs", []byte("{}"))
	if e != nil {
		return e
	}
	if code == 404 || code == 501 {
		return nil
	}
	var c claim
	if code != 200 || json.Unmarshal(raw, &c) != nil {
		return errors.New("agent install job unavailable")
	}
	if c.Job == nil {
		return nil
	}
	work, cancel := context.WithTimeout(ctx, 20*time.Minute)
	r := m.Run(work, c)
	cancel()
	body, _ := json.Marshal(r)
	report, done := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer done()
	if code, _, e = m.Post(report, "/api/v1/machine/agent-installs/"+c.Job.ID+"/report", body); e != nil || code != 200 {
		return errors.New("agent install report not accepted")
	}
	return nil
}

// Run — установка по заданию; итог для отчёта.
func (m *Manager) Run(ctx context.Context, c claim) Report {
	j := *c.Job
	r := Report{Step: "prepare"}
	ip, e := netip.ParseAddr(j.IP)
	if e != nil || !ip.Is4() || j.Code == "" || c.Fingerprint == "" || j.Port < 1 || j.Port > 65535 {
		r.Problem = "invalid_job"
		return r
	}
	collectorURL, e := m.collectorURL(j.IP)
	if e != nil {
		r.Problem = "collector_address_unknown"
		return r
	}
	return m.install(ctx, j, c, agentSpec, collectorURL, r)
}

// spec — что ставится: пакет, каталог настроек, ключ адреса регистрации, служба Linux и Windows. C56.01: пакеты Linux —
// takt-*, служба Windows — прежнего имени (MSI с прежним UpgradeCode).
type spec struct{ name, urlKey, winService string }

var (
	agentSpec     = spec{"takt-agent", "COLLECTOR_URL", "SurveyscanAgent"}
	collectorSpec = spec{"takt-collector", "CENTER_URL", "SurveyscanCollector"}
)

// Direct — установка, которую выполняет центр («Источники → Установить удалённо», решение 16.12): агент (регистрация
// через collector площадки) или collector (регистрация в центре); учётка — введённая один раз, только в памяти.
type Direct struct {
	Job         Job
	Component   string // agent | collector
	RegisterURL string // агент — адрес collector, collector — адрес центра
	Fingerprint string
	Secret      Secret
	Packages    []Package // пакеты этого компонента
	CheckOnly   bool      // только проверить доступ: вход, платформа, права sudo/администратора; ничего не ставится
	AllowDC     bool      // №276: администратор разрешил установку на контроллер домена
}

func (m *Manager) progress(step string) {
	if m.Progress != nil {
		m.Progress(step)
	}
}

// RunDirect — установка центром; итог для журнала.
func (m *Manager) RunDirect(ctx context.Context, d Direct) Report {
	j := d.Job
	r := Report{Step: "prepare"}
	ip, e := netip.ParseAddr(j.IP)
	sp := agentSpec
	if d.Component == "collector" {
		sp = collectorSpec
	} else if d.Component != "agent" {
		r.Problem = "invalid_job"
		return r
	}
	if e != nil || !ip.Is4() || j.Code == "" || d.Fingerprint == "" || j.Port < 1 || j.Port > 65535 {
		r.Problem = "invalid_job"
		return r
	}
	return m.install(ctx, j, claim{Job: &j, Secret: d.Secret, Fingerprint: d.Fingerprint, Packages: d.Packages, checkOnly: d.CheckOnly, refuseDC: !d.AllowDC && !d.CheckOnly}, sp, d.RegisterURL, r)
}

func (m *Manager) install(ctx context.Context, j Job, c claim, sp spec, registerURL string, r Report) Report {
	var e error
	switch j.Kind {
	case "ssh":
		e = m.linux(ctx, j, c, sp, registerURL, &r)
	case "winrm":
		e = m.windows(ctx, j, c, sp, registerURL, &r)
	case "smb":
		e = m.smb(ctx, j, c, sp, registerURL, &r)
	default:
		r.Problem = "invalid_job"
		return r
	}
	var f fail
	if errors.As(e, &f) {
		r.Step, r.Problem = f.step, f.problem
		return r
	}
	if e != nil {
		r.Problem = "failed"
		return r
	}
	r.OK, r.Step = true, "verified"
	if c.checkOnly {
		r.Step = "checked"
	}
	return r
}

func (m *Manager) collectorURL(target string) (string, error) {
	_, port, e := net.SplitHostPort(m.Listen)
	if e != nil || port == "" {
		return "", errors.New("collector listen port unknown")
	}
	local, e := m.LocalAddr(target)
	if e != nil {
		return "", e
	}
	return "https://" + net.JoinHostPort(local, port), nil
}

// DefaultLocalAddr — адрес интерфейса collector, через который ОС пошлёт пакет узлу (UDP connect — без отправки).
func DefaultLocalAddr(target string) (string, error) {
	c, e := net.Dial("udp", net.JoinHostPort(target, "9"))
	if e != nil {
		return "", e
	}
	defer c.Close()
	a, ok := c.LocalAddr().(*net.UDPAddr)
	if !ok || a.IP.IsLoopback() && !net.ParseIP(target).IsLoopback() {
		return "", errors.New("no local address")
	}
	return a.IP.String(), nil
}

// fetchPackage — пакет из подписанного выпуска центра; SHA-256 сверяется с заданием и заголовком центра.
func (m *Manager) fetchPackage(ctx context.Context, pkgs []Package, os string, formats ...string) (Package, []byte, error) {
	for _, f := range formats {
		for _, p := range pkgs {
			if p.OS != os || p.Format != f || p.Bytes <= 0 || p.Bytes > maxPackage {
				continue
			}
			code, body, sha, e := m.Get(ctx, "/api/v1/machine/installers/"+p.Name, maxPackage)
			sum := sha256.Sum256(body)
			if e != nil || code != 200 || hex.EncodeToString(sum[:]) != p.SHA256 || sha != p.SHA256 {
				return p, nil, fail{"download", "package_unavailable"}
			}
			return p, body, nil
		}
	}
	return Package{}, nil, fail{"download", "package_not_in_release"}
}

var msiCode = regexp.MustCompile(`^[0-9]{1,5}$`)

// shellQuote — одинарные кавычки sh (значения задания — без управляющих символов).
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func clean(s string) bool { return s != "" && !strings.ContainsAny(s, "\x00\r\n'\"`$\\;&|<>") }

func (m *Manager) linux(ctx context.Context, j Job, c claim, sp spec, collectorURL string, r *Report) error {
	m.progress("connect")
	addr := net.JoinHostPort(j.IP, strconv.Itoa(j.Port))
	key := ""
	if j.HostKey != nil {
		key = *j.HostKey
	} else {
		k, e := m.FetchKey(ctx, addr)
		if e != nil {
			return fail{"connect", "host_unreachable"}
		}
		key, r.HostKey = k, k // первое подключение: отпечаток — в отчёт (центр запоминает)
	}
	sh, e := m.DialSSH(ctx, addr, j.Username, key, c.Secret)
	if e != nil {
		switch {
		case errors.Is(e, sshlinux.ErrAuth):
			return fail{"connect", "auth_failed"}
		case errors.Is(e, sshlinux.ErrHostKeyMismatch):
			return fail{"connect", "host_key_changed"}
		}
		return fail{"connect", "host_unreachable"}
	}
	defer sh.Close()
	out, e := sh.Run(ctx, "uname -m", nil)
	if a := strings.TrimSpace(out); e != nil || a != "x86_64" && a != "amd64" {
		return fail{"check", "unsupported_platform"}
	}
	out, e = sh.Run(ctx, "if command -v dpkg >/dev/null 2>&1; then echo deb; elif command -v rpm >/dev/null 2>&1; then echo rpm; else echo none; fi", nil)
	format := strings.TrimSpace(out)
	if e != nil || format != "deb" && format != "rpm" {
		return fail{"check", "no_package_manager"}
	}
	if e = m.checkCenter(ctx, sp, collectorURL, c.Fingerprint, false, func(cmd string) (string, error) { return sh.Run(ctx, cmd, nil) }); e != nil {
		return e
	}
	if c.checkOnly {
		cmd, stdin := asRoot(j.Username, c.Secret, "true")
		if _, e = sh.Run(ctx, cmd, stdin); e != nil {
			return fail{"check", "not_admin"}
		}
		return nil
	}
	m.progress("upload")
	_, body, e := m.fetchPackage(ctx, nil2(c.Packages), "linux", format)
	if e != nil {
		return e
	}
	if !clean(collectorURL) || !clean(c.Fingerprint) || !clean(j.Code) || !clean(j.ID) {
		return fail{"prepare", "invalid_job"}
	}
	base := "/tmp/" + sp.name + "-" + j.ID
	pkgPath, envPath := base+"."+format, base+".env"
	env := sp.urlKey + "=" + collectorURL + "\nCENTER_FINGERPRINT=" + c.Fingerprint + "\nREG_CODE=" + j.Code + "\n"
	if _, e = sh.Run(ctx, "umask 077 && cat > "+shellQuote(pkgPath), body); e != nil {
		return fail{"upload", "upload_failed"}
	}
	if _, e = sh.Run(ctx, "umask 077 && cat > "+shellQuote(envPath), []byte(env)); e != nil {
		_, _ = sh.Run(ctx, "rm -f "+shellQuote(pkgPath), nil)
		return fail{"upload", "upload_failed"}
	}
	install := "set -e; install -d -m 0700 /etc/" + sp.name + "; install -m 0600 " + shellQuote(envPath) + " /etc/" + sp.name + "/register.env; rm -f " + shellQuote(envPath) + "; "
	if format == "deb" {
		install += "DEBIAN_FRONTEND=noninteractive dpkg -i " + shellQuote(pkgPath)
	} else {
		install += "rpm -U --replacepkgs " + shellQuote(pkgPath)
	}
	install += "; rm -f " + shellQuote(pkgPath)
	m.progress("install")
	cmd, stdin := asRoot(j.Username, c.Secret, install)
	if _, e = sh.Run(ctx, cmd, stdin); e != nil {
		_, _ = sh.Run(ctx, "rm -f "+shellQuote(pkgPath)+" "+shellQuote(envPath), nil)
		return fail{"install", "install_failed"}
	}
	r.Step = "installed"
	m.progress("verify")
	return m.waitFor(ctx, func() bool {
		out, e := sh.Run(ctx, "systemctl is-active "+sp.name, nil)
		return e == nil && strings.TrimSpace(out) == "active"
	})
}

func nil2(p []Package) []Package {
	if p == nil {
		return []Package{}
	}
	return p
}

// asRoot — команда от root: root — как есть; пароль — sudo -S (пароль первой строкой stdin); ключ — sudo -n.
func asRoot(user string, s Secret, cmd string) (string, []byte) {
	if user == "root" {
		return "sh -c " + shellQuote(cmd), nil
	}
	if s.Password != "" {
		return "sudo -S -p '' sh -c " + shellQuote(cmd), []byte(s.Password + "\n")
	}
	return "sudo -n sh -c " + shellQuote(cmd), nil
}

func (m *Manager) waitFor(ctx context.Context, ok func() bool) error {
	wait := m.Wait
	if wait <= 0 {
		wait = 2 * time.Minute
	}
	return m.waitUntil(ctx, wait, ok)
}

func (m *Manager) waitUntil(ctx context.Context, wait time.Duration, ok func() bool) error {
	poll := m.Poll
	if poll <= 0 {
		poll = 5 * time.Second
	}
	deadline := time.Now().Add(wait)
	for {
		if ok() {
			return nil
		}
		if time.Now().After(deadline) {
			return fail{"verify", "service_not_started"}
		}
		select {
		case <-ctx.Done():
			return fail{"verify", "timeout"}
		case <-time.After(poll):
		}
	}
}

// winrmProblem — №189: точный код отказа WinRM (как у цели сбора), а не host_unreachable на любую ошибку.
func winrmProblem(e error) string {
	switch {
	case winrmkrb.Code(e) != "":
		return winrmkrb.Code(e)
	case errors.Is(e, winrminv.ErrAuth):
		return "auth_failed"
	case errors.Is(e, winrminv.ErrAccess):
		return "access_denied"
	case errors.Is(e, winrminv.ErrCertChanged):
		return "tls_cert_changed"
	case errors.Is(e, winrminv.ErrTLSUnknownCA):
		return "tls_unknown_ca"
	case errors.Is(e, winrminv.ErrTLSName):
		return "tls_name_mismatch"
	case errors.Is(e, winrminv.ErrTLSExpired):
		return "tls_expired"
	case errors.Is(e, winrminv.ErrTLS):
		return "tls_failed"
	case errors.Is(e, winrminv.ErrNet), errors.Is(e, context.DeadlineExceeded):
		return "host_unreachable"
	}
	return "winrm_failed"
}

// psQuote — строка PowerShell в одинарных кавычках.
func psQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }

const chunk = 48 << 10

func (m *Manager) windows(ctx context.Context, j Job, c claim, sp spec, collectorURL string, r *Report) error {
	m.progress("connect")
	kerb := j.Kerberos && j.TLSServerName != ""
	if !kerb && j.Port != 5986 {
		return fail{"connect", "winrm_https_required"}
	}
	cert := ""
	switch {
	case kerb || len(j.CAPEM) > 0: // №189: как цель сбора — Kerberos или проверка по CA и имени ПК
	case j.CertSHA256 != nil:
		cert = *j.CertSHA256
	default:
		x, e := m.FetchCert(j.IP, j.Port)
		if e != nil {
			return fail{"connect", "host_unreachable"}
		}
		cert, r.CertSHA256 = x, x
	}
	ps, e := m.DialWinRM(ctx, WinRMTarget{Host: j.IP, Port: j.Port, User: j.Username, CertSHA256: cert, ServerName: j.TLSServerName, CAPEM: j.CAPEM, Kerberos: kerb}, c.Secret)
	if e != nil {
		return fail{"connect", winrmProblem(e)}
	}
	out, e := ps.RunPowerShell(ctx, "[Environment]::Is64BitOperatingSystem", 1024)
	if e != nil {
		return fail{"connect", winrmProblem(e)}
	}
	if strings.TrimSpace(out) != "True" {
		return fail{"check", "unsupported_platform"}
	}
	if c.checkOnly || c.refuseDC {
		// №276: LanmanNT — контроллер домена (ServerNT — сервер, WinNT — рабочая станция); реестр виден без CIM
		out, e = ps.RunPowerShell(ctx, `(Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions').ProductType`, 1024)
		if e != nil {
			return fail{"connect", winrmProblem(e)}
		}
		r.DomainController = strings.TrimSpace(out) == "LanmanNT"
		if r.DomainController && c.refuseDC {
			return fail{"check", "domain_controller"}
		}
	}
	if e = m.checkCenter(ctx, sp, collectorURL, c.Fingerprint, true, func(s string) (string, error) { return ps.RunPowerShell(ctx, s, 65536) }); e != nil {
		return e
	}
	if c.checkOnly {
		out, e = ps.RunPowerShell(ctx, "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)", 1024)
		if e != nil || strings.TrimSpace(out) != "True" {
			return fail{"check", "not_admin"}
		}
		return nil
	}
	m.progress("upload")
	pkg, body, e := m.fetchPackage(ctx, nil2(c.Packages), "windows", "msi")
	if e != nil {
		return e
	}
	if !clean(collectorURL) || !clean(c.Fingerprint) || !clean(j.Code) || !clean(j.ID) {
		return fail{"prepare", "invalid_job"}
	}
	path := "$p=Join-Path $env:TEMP " + psQuote(sp.name+"-"+j.ID+".msi") + ";"
	for off := 0; off < len(body); off += chunk {
		end := min(off+chunk, len(body))
		b64 := base64.StdEncoding.EncodeToString(body[off:end])
		script := path + "$b=[Convert]::FromBase64String('" + b64 + "');"
		if off == 0 {
			script += "[IO.File]::WriteAllBytes($p,$b)"
		} else {
			script += "$f=[IO.File]::Open($p,'Append');$f.Write($b,0,$b.Length);$f.Close()"
		}
		if _, e = ps.RunPowerShell(ctx, script, 1024); e != nil {
			return fail{"upload", "upload_failed"}
		}
	}
	out, e = ps.RunPowerShell(ctx, path+"(Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower()", 1024)
	if e != nil || strings.TrimSpace(out) != pkg.SHA256 {
		_, _ = ps.RunPowerShell(ctx, path+"Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue", 1024)
		return fail{"upload", "upload_corrupted"}
	}
	m.progress("install")
	args := "@('/i',$p,'/qn'," + psQuote(sp.urlKey+"="+collectorURL) + "," + psQuote("CENTER_FINGERPRINT="+c.Fingerprint) + "," + psQuote("REG_CODE="+j.Code) + ")"
	out, e = ps.RunPowerShell(ctx, path+"$r=(Start-Process -FilePath msiexec.exe -ArgumentList "+args+" -Wait -PassThru).ExitCode;Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue;$r", 1024)
	if code := strings.TrimSpace(out); e != nil || code != "0" && code != "3010" {
		if e == nil && msiCode.MatchString(code) {
			return fail{"install", "msi_" + code} // №274: код msiexec — в Web
		}
		return fail{"install", "install_failed"}
	}
	r.Step = "installed"
	m.progress("verify")
	return m.waitFor(ctx, func() bool {
		out, e := ps.RunPowerShell(ctx, "(Get-Service -Name "+sp.winService+" -ErrorAction SilentlyContinue).Status", 1024)
		return e == nil && strings.TrimSpace(out) == "Running"
	})
}
