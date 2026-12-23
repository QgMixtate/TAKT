//go:build integration

package app_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/agentinstall"
	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/installers"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/sshlinux"
)

type remoteShell struct {
	mu     *sync.Mutex
	stdins *[]string
	addr   string
}

func (s remoteShell) Run(_ context.Context, cmd string, stdin []byte) (string, error) {
	s.mu.Lock()
	*s.stdins = append(*s.stdins, string(stdin))
	s.mu.Unlock()
	switch {
	case cmd == "uname -m":
		return "x86_64\n", nil
	case strings.HasPrefix(cmd, "if command -v dpkg"):
		return "deb\n", nil
	case strings.HasPrefix(cmd, "systemctl is-active "):
		return "active\n", nil
	case strings.Contains(cmd, "/api/v1/registration/ca"): // №188: адрес центра с узла
		if strings.HasPrefix(s.addr, "10.170.108.32:") {
			return "NOCONN\n", nil
		}
		return "TCPOK\n", nil
	}
	return "", nil
}
func (remoteShell) Close() {}

// Решение 16.12: «Источники → Установить удалённо» — центр сам ставит collector (новая площадка без collector) или
// агент (через collector площадки) по SSH/WinRM; учётка только в запросе (в БД и аудите её нет), одноразовый код
// нужного вида; одна установка на адрес; неверная учётка — failed/auth_failed и код отозван; права и проверки ввода.
func TestRemoteInstallAgentAndCollector(t *testing.T) {
	f := registrySetup(t)
	machine, _ := machineService(t, f)
	f.registry.Machine = &app.MachineAPI{Sources: machine, Fingerprint: strings.Repeat("ab", 32), CenterURL: "https://10.170.108.2:39345"}
	ctx := f.ctx
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "installers"), 0o755)
	idx, _ := json.Marshal(map[string]any{"format": "surveyscan-installers-v1", "files": []map[string]string{
		{"name": "surveyscan-collector_1.0.0_amd64.deb", "component": "collector", "os": "linux", "arch": "amd64", "format": "deb"},
		{"name": "surveyscan-agent_1.0.0_amd64.deb", "component": "agent", "os": "linux", "arch": "amd64", "format": "deb"}}})
	files := map[string][]byte{"surveyscan-collector_1.0.0_amd64.deb": []byte("collector-deb"), "surveyscan-agent_1.0.0_amd64.deb": []byte("agent-deb"), "index.json": idx}
	entries := map[string]any{}
	for n, b := range files {
		os.WriteFile(filepath.Join(dir, "installers", n), b, 0o644)
		s := sha256.Sum256(b)
		entries["installers/"+n] = map[string]any{"sha256": hex.EncodeToString(s[:]), "bytes": len(b), "mode": 420}
	}
	raw, _ := json.Marshal(map[string]any{"format": "surveyscan-release-v1", "version": "1.0.0", "files": entries})
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	os.WriteFile(filepath.Join(dir, "release-manifest.json"), raw, 0o644)
	os.WriteFile(filepath.Join(dir, "release-manifest.sig"), ed25519.Sign(priv, raw), 0o644)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	catalog, err := installers.Load(dir, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	f.registry.Installers = catalog

	var mu sync.Mutex
	stdins := []string{}
	var winrmSeen []agentinstall.WinRMTarget
	var sshSeen []string
	hold, hold2 := make(chan struct{}), make(chan struct{})
	f.registry.RemoteInstaller = &agentinstall.Manager{
		DialSSH: func(_ context.Context, addr, user, _ string, s agentinstall.Secret) (agentinstall.Shell, error) {
			mu.Lock()
			sshSeen = append(sshSeen, addr+" "+user+" "+s.Password)
			mu.Unlock()
			if user == "bad" {
				return nil, sshlinux.ErrAuth
			}
			if strings.HasPrefix(addr, "10.170.108.29:") {
				<-hold
			}
			if strings.HasPrefix(addr, "10.170.108.4") {
				<-hold2
			}
			return remoteShell{&mu, &stdins, addr}, nil
		},
		FetchKey: func(context.Context, string) (string, error) { return "SHA256:" + strings.Repeat("Q", 43), nil },
		DialWinRM: func(_ context.Context, w agentinstall.WinRMTarget, _ agentinstall.Secret) (agentinstall.PowerShell, error) {
			mu.Lock()
			winrmSeen = append(winrmSeen, w)
			mu.Unlock()
			return truePS{}, nil
		},
		FetchCert: func(string, int) (string, error) { return strings.Repeat("ab", 32), nil },
		Wait:      time.Second, Poll: 10 * time.Millisecond}

	src, gen, collectorID := identifier.New(), identifier.New(), identifier.New()
	if _, e := f.pool.Exec(ctx, "INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, src, siteID, gen); e != nil {
		t.Fatal(e)
	}
	if _, e := f.pool.Exec(ctx, "INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, collectorID, src); e != nil {
		t.Fatal(e)
	}
	for _, u := range []struct{ name, role string }{{"opri", "operator"}, {"viewri", "viewer"}} {
		if err := f.users.Provision(ctx, false, tenant, "", u.name, password, u.role); err != nil {
			t.Fatal(err)
		}
	}
	auth, _ := access.NewHTTP(f.users, "https://ui.example", false)
	handler, _ := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	as := func(user string) func(method, path, body string, want int) []byte {
		br := newBrowser(t, server)
		session := br.login(t, user)
		return func(method, path, body string, want int) []byte {
			t.Helper()
			code, raw, _ := br.request(t, method, path, body, session.CSRFToken, "https://ui.example", nil)
			if code != want {
				t.Fatalf("%s %s %s: want %d, got %d %s", method, path, user, want, code, raw)
			}
			return raw
		}
	}
	admin, op, view := as("admin"), as("opri"), as("viewri")
	const pw = "Remote-Secret-Pw-17"
	body := func(component, address, user, extra string) string {
		return `{"component":"` + component + `","site_id":"` + siteID + `","address":"` + address + `","method":"ssh","username":"` + user + `","password":"` + pw + `","register_url":"https://center.example/"` + extra + `}`
	}
	list := func() map[string]sources.RemoteInstall {
		var l struct {
			Items []sources.RemoteInstall `json:"items"`
		}
		_ = json.Unmarshal(view("GET", "/api/v1/sources/remote-installs", "", 200), &l)
		out := map[string]sources.RemoteInstall{}
		for _, x := range l.Items {
			out[x.ID] = x
		}
		return out
	}
	wait := func(id string) sources.RemoteInstall {
		t.Helper()
		for i := 0; i < 300; i++ {
			if x := list()[id]; x.State != "running" && x.State != "" {
				return x
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatal("install did not finish", id)
		return sources.RemoteInstall{}
	}
	started := func(raw []byte) string {
		var r struct {
			ID    string `json:"install_id"`
			State string `json:"state"`
		}
		if json.Unmarshal(raw, &r) != nil || r.State != "running" || !identifier.Valid(r.ID) {
			t.Fatalf("start %s", raw)
		}
		return r.ID
	}

	op("POST", "/api/v1/sources/remote-installs", body("collector", "10.170.108.20", "admin", ""), 403)
	// collector на новую площадку: код вида collector, 1 установка; CENTER_URL — адрес центра
	id := started(admin("POST", "/api/v1/sources/remote-installs", body("collector", "10.170.108.20", "admin", ""), 202))
	x := wait(id)
	if x.State != "done" || x.Step == nil || *x.Step != "verified" || x.Component != "collector" || x.RegisterURL != "https://center.example" || x.Username != "admin" || x.SiteName == "" {
		t.Fatalf("collector %+v", x)
	}
	var kind string
	var uses int
	var coll *string
	if e := f.pool.QueryRow(ctx, "SELECT c.source_kind,c.max_uses,c.collector_id::text FROM sources.registration_codes c JOIN sources.remote_installs i USING(tenant_id,code_id) WHERE i.install_id=$1", id).Scan(&kind, &uses, &coll); e != nil || kind != "collector" || uses != 1 || coll != nil {
		t.Fatal("collector code", kind, uses, coll, e)
	}
	mu.Lock()
	envs := strings.Join(stdins, "\n")
	mu.Unlock()
	if !strings.Contains(envs, "CENTER_URL=https://center.example\n") || !strings.Contains(envs, pw+"\n") {
		t.Fatal("collector env / sudo password not passed")
	}

	// №188: центр знает свой машинный адрес — в Web (коды регистрации) и по умолчанию для collector
	var codes struct {
		CenterURL string `json:"center_url"`
	}
	if _ = json.Unmarshal(admin("GET", "/api/v1/registration-codes", "", 200), &codes); codes.CenterURL != "https://10.170.108.2:39345" {
		t.Fatalf("center_url %+v", codes)
	}
	idc := started(admin("POST", "/api/v1/sources/remote-installs", strings.Replace(body("collector", "10.170.108.26", "admin", ""), `"https://center.example/"`, `""`, 1), 202))
	if x = wait(idc); x.State != "done" || x.RegisterURL != "https://10.170.108.2:39345" {
		t.Fatalf("collector default center %+v", x)
	}
	// адрес центра не отвечает с узла — отказ на шаге check до копирования пакета, код отозван
	idu := started(admin("POST", "/api/v1/sources/remote-installs", body("collector", "10.170.108.32", "admin", ""), 202))
	if x = wait(idu); x.State != "failed" || *x.Step != "check" || x.Problem == nil || *x.Problem != "center_unreachable" {
		t.Fatalf("center unreachable %+v", x)
	}

	// агент — только через активный collector площадки
	admin("POST", "/api/v1/sources/remote-installs", body("agent", "10.170.108.21", "root", ""), 422)
	admin("POST", "/api/v1/sources/remote-installs", body("agent", "10.170.108.21", "root", `,"collector_source_id":"`+identifier.New()+`"`), 422)
	id2 := started(admin("POST", "/api/v1/sources/remote-installs", body("agent", "10.170.108.21", "root", `,"collector_source_id":"`+src+`"`), 202))
	if x = wait(id2); x.State != "done" || x.Component != "agent" || x.CollectorSource == nil || *x.CollectorSource != src {
		t.Fatalf("agent %+v", x)
	}
	if e := f.pool.QueryRow(ctx, "SELECT c.source_kind,c.max_uses,c.collector_id::text FROM sources.registration_codes c JOIN sources.remote_installs i USING(tenant_id,code_id) WHERE i.install_id=$1", id2).Scan(&kind, &uses, &coll); e != nil || kind != "agent" || coll == nil || *coll != collectorID {
		t.Fatal("agent code", kind, coll, e)
	}

	// неверная учётка: failed на подключении, код отозван
	id3 := started(admin("POST", "/api/v1/sources/remote-installs", body("collector", "10.170.108.22", "bad", ""), 202))
	if x = wait(id3); x.State != "failed" || *x.Step != "connect" || x.Problem == nil || *x.Problem != "auth_failed" {
		t.Fatalf("auth %+v", x)
	}
	var revoked bool
	if e := f.pool.QueryRow(ctx, "SELECT c.revoked_at IS NOT NULL FROM sources.registration_codes c JOIN sources.remote_installs i USING(tenant_id,code_id) WHERE i.install_id=$1", id3).Scan(&revoked); e != nil || !revoked {
		t.Fatal("code not revoked", e)
	}

	// одна установка на адрес, пока идёт
	id4 := started(admin("POST", "/api/v1/sources/remote-installs", body("collector", "10.170.108.29", "root", ""), 202))
	admin("POST", "/api/v1/sources/remote-installs", body("collector", "10.170.108.29", "root", ""), 409)
	close(hold)
	if x = wait(id4); x.State != "done" {
		t.Fatalf("held %+v", x)
	}

	// ввод: адрес, https центра, WinRM только с паролем и 5986, без учётки
	admin("POST", "/api/v1/sources/remote-installs", body("collector", "10.170.108", "root", ""), 422)
	admin("POST", "/api/v1/sources/remote-installs", strings.Replace(body("collector", "10.170.108.23", "root", ""), "https://center.example/", "http://center.example", 1), 422)
	admin("POST", "/api/v1/sources/remote-installs", strings.Replace(body("collector", "10.170.108.23", "root", ""), `"method":"ssh"`, `"method":"winrm","port":5985`, 1), 422)
	id5 := started(admin("POST", "/api/v1/sources/remote-installs", strings.Replace(body("collector", "10.170.108.23", "root", ""), `"password":"`+pw+`"`, `"private_key":"k"`, 1), 202))
	if x = wait(id5); x.State != "done" {
		t.Fatalf("ssh key %+v", x)
	}
	admin("POST", "/api/v1/sources/remote-installs", strings.Replace(strings.Replace(body("collector", "10.170.108.24", "root", ""), `"password":"`+pw+`"`, `"private_key":"k"`, 1), `"method":"ssh"`, `"method":"winrm"`, 1), 422)
	admin("POST", "/api/v1/sources/remote-installs", strings.Replace(body("collector", "10.170.108.24", "root", ""), `"password":"`+pw+`",`, ``, 1), 422)
	admin("POST", "/api/v1/sources/remote-installs", body("portable", "10.170.108.24", "root", ""), 409) // пакетов компонента нет

	// макет 49: «Проверить доступ» — вход, платформа, права; без установки и записей журнала установок
	batchBody := func(addrs, user, extra string) string {
		return `{"component":"collector","site_id":"` + siteID + `","addresses":[` + addrs + `],"method":"ssh","port":22,"username":"` + user + `","password":"` + pw + `","register_url":"https://center.example"` + extra + `}`
	}
	op("POST", "/api/v1/sources/remote-installs/check", batchBody(`"10.170.108.30-31"`, "root", ""), 403)
	var checks struct {
		Items []app.RemoteCheck `json:"items"`
	}
	before := len(list())
	_ = json.Unmarshal(admin("POST", "/api/v1/sources/remote-installs/check", batchBody(`"10.170.108.30-31"`, "root", ""), 200), &checks)
	if len(checks.Items) != 2 || !checks.Items[0].OK || checks.Items[1].Address != "10.170.108.31" || checks.Items[1].Step != "checked" || len(list()) != before {
		t.Fatalf("check %+v", checks)
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/sources/remote-installs/check", batchBody(`"10.170.108.32"`, "root", ""), 200), &checks)
	if len(checks.Items) != 1 || checks.Items[0].OK || checks.Items[0].Step != "check" || checks.Items[0].Problem != "center_unreachable" {
		t.Fatalf("check center %+v", checks)
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/sources/remote-installs/check", batchBody(`"10.170.108.30"`, "bad", ""), 200), &checks)
	if len(checks.Items) != 1 || checks.Items[0].OK || checks.Items[0].Problem != "auth_failed" {
		t.Fatalf("check bad %+v", checks)
	}
	// №189: WinRM — как у цели сбора на тот же адрес (Kerberos по HTTP 5985 и полное имя ПК), без отпечатка
	f.registry.Secrets = app.FileSecrets{Dir: t.TempDir()}
	// №276: сохранённая учётка «для установки» — только на адреса сегментов её области; учётка сбора не подходит
	netID := identifier.New()
	if _, e := f.pool.Exec(ctx, "INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'install','10.170.108.128/28',ARRAY['tcp'])", tenant, netID, siteID, src); e != nil {
		t.Fatal(e)
	}
	var icred, rcred sources.CollectCredential
	_ = json.Unmarshal(admin("POST", "/api/v1/discovery/credentials", `{"name":"Linux install","kind":"ssh","username":"deploy","secret":{"password":"install-secret-276"},"purpose":"install","scope":{"all":false,"collector_ids":[],"network_ids":["`+netID+`"]}}`, 201), &icred)
	_ = json.Unmarshal(admin("POST", "/api/v1/discovery/credentials", `{"name":"Linux RO","kind":"ssh","username":"ro","secret":{"password":"ro-secret-276"}}`, 201), &rcred)
	credBody := func(addr, cred, extra string) string {
		return `{"component":"collector","site_id":"` + siteID + `","addresses":["` + addr + `"],"method":"ssh","port":22,"credential_id":"` + cred + `","register_url":"https://center.example"` + extra + `}`
	}
	const checkURL, batchURL = "/api/v1/sources/remote-installs/check", "/api/v1/sources/remote-installs/batch"
	_ = json.Unmarshal(admin("POST", checkURL, credBody("10.170.108.130", icred.ID, ""), 200), &checks)
	mu.Lock()
	last := sshSeen[len(sshSeen)-1]
	mu.Unlock()
	if len(checks.Items) != 1 || !checks.Items[0].OK || last != "10.170.108.130:22 deploy install-secret-276" {
		t.Fatalf("saved credential %+v %q", checks, last)
	}
	for _, u := range []string{checkURL, batchURL} {
		admin("POST", u, credBody("10.170.108.130-150", icred.ID, ""), 409)               // часть адресов вне сегмента
		admin("POST", u, credBody("10.170.108.130", rcred.ID, ""), 409)                   // учётка сбора
		admin("POST", u, credBody("10.170.108.130", identifier.New(), ""), 409)           // чужая
		admin("POST", u, credBody("10.170.108.130", icred.ID, `,"username":"root"`), 422) // и учётка, и логин
	}
	admin("POST", batchURL, credBody("10.170.108.131", icred.ID, ""), 202)
	var wcred sources.CollectCredential
	_ = json.Unmarshal(admin("POST", "/api/v1/discovery/credentials", `{"name":"Windows RO","kind":"winrm","username":"AWM\\scan","secret":{"password":"winrm-secret-189"}}`, 201), &wcred)
	admin("POST", "/api/v1/discovery/targets", `{"collector_id":"`+src+`","address":"10.170.108.33","kind":"winrm","credential_id":"`+wcred.ID+`","winrm_transport":"http_kerberos","tls_server_name":"win-33.awm.local"}`, 201)
	winBody := func(addr string) string {
		return `{"component":"agent","site_id":"` + siteID + `","addresses":["` + addr + `"],"method":"winrm","port":5986,"username":"AWM\\adm","password":"` + pw + `"}`
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/sources/remote-installs/check", winBody("10.170.108.33"), 200), &checks)
	mu.Lock()
	seen := append([]agentinstall.WinRMTarget(nil), winrmSeen...)
	mu.Unlock()
	if len(checks.Items) != 1 || !checks.Items[0].OK || len(seen) != 1 || !seen[0].Kerberos || seen[0].Port != 5985 || seen[0].ServerName != "win-33.awm.local" || seen[0].CertSHA256 != "" {
		t.Fatalf("winrm like target %+v %+v", checks, seen)
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/sources/remote-installs/check", winBody("10.170.108.34"), 200), &checks)
	mu.Lock()
	seen = append([]agentinstall.WinRMTarget(nil), winrmSeen...)
	mu.Unlock()
	if len(checks.Items) != 1 || !checks.Items[0].OK || len(seen) != 2 || seen[1].Kerberos || seen[1].Port != 5986 || seen[1].CertSHA256 == "" {
		t.Fatalf("winrm pinned %+v %+v", checks, seen)
	}

	// макет 50: пакет — адреса и диапазоны, общий batch_id, по 4 одновременно; «Остановить» закрывает очередь
	admin("POST", "/api/v1/sources/remote-installs/batch", batchBody(`"10.170.108.40-45"`, "root", `,"address":"10.170.108.46"`), 422)
	admin("POST", "/api/v1/sources/remote-installs/batch", batchBody(`"10.170.108.1-65"`, "root", ""), 422)
	admin("POST", "/api/v1/sources/remote-installs/batch", batchBody(`"10.170.108.x"`, "root", ""), 422)
	op("POST", "/api/v1/sources/remote-installs/batch", batchBody(`"10.170.108.40-45"`, "root", ""), 403)
	var b struct {
		Batch string `json:"batch_id"`
		Count int    `json:"count"`
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/sources/remote-installs/batch", batchBody(`"10.170.108.40-42","10.170.108.43\n10.170.108.44, 10.170.108.45"`, "root", ""), 202), &b)
	if b.Count != 6 || !identifier.Valid(b.Batch) {
		t.Fatalf("batch %+v", b)
	}
	inBatch := func() (connect, queued int, xs []sources.RemoteInstall) {
		for _, x := range list() {
			if x.Batch == b.Batch {
				xs = append(xs, x)
				if x.Step != nil && *x.Step == "connect" && x.StartedAt != nil {
					connect++
				}
				if x.Step != nil && *x.Step == "queued" && x.StartedAt == nil {
					queued++
				}
			}
		}
		return
	}
	for i := 0; ; i++ {
		if c, q, _ := inBatch(); c == 4 && q == 2 {
			break
		} else if i > 300 {
			t.Fatal("batch progress", c, q)
		}
		time.Sleep(20 * time.Millisecond)
	}
	op("POST", "/api/v1/sources/remote-installs/batches/"+b.Batch+"/stop", "{}", 403)
	admin("POST", "/api/v1/sources/remote-installs/batches/"+identifier.New()+"/stop", "{}", 404)
	var stopped struct {
		Stopped int `json:"stopped"`
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/sources/remote-installs/batches/"+b.Batch+"/stop", "{}", 200), &stopped)
	if stopped.Stopped != 2 {
		t.Fatal("stopped", stopped)
	}
	close(hold2)
	for i := 0; ; i++ {
		_, _, xs := inBatch()
		done, halted := 0, 0
		for _, x := range xs {
			if x.State == "done" && x.Step != nil && *x.Step == "verified" {
				done++
			}
			if x.State == "failed" && x.Problem != nil && *x.Problem == "stopped" {
				halted++
			}
		}
		if done == 4 && halted == 2 {
			break
		} else if i > 300 {
			t.Fatalf("batch result %d %d %+v", done, halted, xs)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if e := f.pool.QueryRow(ctx, "SELECT count(*) FROM sources.registration_codes c JOIN sources.remote_installs i USING(tenant_id,code_id) WHERE i.batch_id=$1 AND i.problem='stopped' AND c.revoked_at IS NOT NULL", b.Batch).Scan(&uses); e != nil || uses != 2 {
		t.Fatal("stopped codes", uses, e)
	}

	// учётки нет ни в БД, ни в аудите; действия — в аудите
	var leaked int
	if e := f.pool.QueryRow(ctx, "SELECT (SELECT count(*) FROM sources.remote_installs r WHERE row_to_json(r)::text LIKE '%'||$1||'%')+(SELECT count(*) FROM audit.audit_events a WHERE row_to_json(a)::text LIKE '%'||$1||'%')", pw).Scan(&leaked); e != nil || leaked != 0 {
		t.Fatal("secret stored", leaked, e)
	}
	var actions int
	if e := f.pool.QueryRow(ctx, "SELECT count(DISTINCT action) FROM audit.audit_events WHERE action IN ('source.remote_install_requested','source.remote_installed','source.remote_install_failed')").Scan(&actions); e != nil || actions != 3 {
		t.Fatal("audit", actions, e)
	}
	f.registry.Installers = nil
	admin("POST", "/api/v1/sources/remote-installs", body("collector", "10.170.108.25", "root", ""), 409)
}

// truePS — Windows-узел для «Проверить доступ»: 64-битная ОС, администратор.
type truePS struct{}

func (truePS) RunPowerShell(context.Context, string, int) (string, error) { return "True\n", nil }
