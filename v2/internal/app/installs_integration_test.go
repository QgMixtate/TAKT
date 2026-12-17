//go:build integration

package app_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
)

// C58.05: «Установить агент» — способ по портам (SSH 22, WinRM только HTTPS 5986), учётка только «для установки» и
// только в области; collector получает задание с одноразовым кодом (1 установка, агент этого collector), агент
// регистрируется кодом → в списке источник агента; повторная установка на адрес — пока идёт, нет; отмена ожидающей;
// неудача — код отзывается; права, аудит.
func TestC58AgentInstall(t *testing.T) {
	f := registrySetup(t)
	machine, _ := machineService(t, f)
	f.registry.Machine = &app.MachineAPI{Sources: machine}
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	src, gen, fp, collectorID := identifier.New(), identifier.New(), strings.Repeat("c8", 32), identifier.New()
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, src, siteID, gen)
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, collectorID, src)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, src, gen)
	s1 := identifier.New()
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'eth0','10.170.108.0/24',ARRAY['tcp'])", tenant, s1, siteID, src)
	run := identifier.New()
	exec("INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by,state) VALUES($1,$2,$3,'manual','test','done')", tenant, run, s1)
	for ip, ports := range map[string]string{"10.170.108.10": "{22}", "10.170.108.11": "{445,5986}", "10.170.108.12": "{5985}", "10.170.108.13": "{80}"} {
		exec(`INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,ports,first_seen,last_seen,last_run_id,state) VALUES($1,$2,$3,$4::int[],now(),now(),$5,'present')`, tenant, s1, ip, ports, run)
	}
	sshInstall, sshCollect := identifier.New(), identifier.New()
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username,purpose,scope_all,scope_networks) VALUES($1,$2,'linux-install','ssh','admin','install',false,ARRAY[$3::uuid])", tenant, sshInstall, s1)
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username) VALUES($1,$2,'linux-ro','ssh','scan')", tenant, sshCollect)

	for _, u := range []struct{ name, role string }{{"op585", "operator"}, {"view585", "viewer"}} {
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
	admin, op, view := as("admin"), as("op585"), as("view585")
	items := func(ips ...string) string {
		out := []map[string]string{}
		for _, ip := range ips {
			out = append(out, map[string]string{"network_id": s1, "ip": ip})
		}
		b, _ := json.Marshal(out)
		return `{"items":` + string(b) + `}`
	}
	type result struct {
		Items []sources.DeviceOutcome `json:"items"`
	}
	codes := func(raw []byte) (string, []sources.DeviceOutcome) {
		var r result
		_ = json.Unmarshal(raw, &r)
		out := []string{}
		for _, o := range r.Items {
			out = append(out, o.IP+":"+o.Code)
		}
		return strings.Join(out, ","), r.Items
	}
	op("POST", "/api/v1/discovery/devices/install", items("10.170.108.10"), 403)
	got, outs := codes(admin("POST", "/api/v1/discovery/devices/install", items("10.170.108.10", "10.170.108.11", "10.170.108.12", "10.170.108.13"), 200))
	if got != "10.170.108.10:QUEUED,10.170.108.11:NO_CREDENTIAL,10.170.108.12:NO_METHOD,10.170.108.13:NO_METHOD" || outs[0].Install == nil {
		t.Fatalf("install %s", got)
	}
	if got, _ = codes(admin("POST", "/api/v1/discovery/devices/install", items("10.170.108.10"), 200)); got != "10.170.108.10:INSTALL_RUNNING" {
		t.Fatalf("install again %s", got)
	}
	admin("POST", "/api/v1/discovery/devices/install", `{"items":[{"network_id":"`+s1+`","ip":"10.170.108.10"}],"credential_id":"`+sshCollect+`"}`, 200) // учётка сбора — не для установки
	var list struct {
		Items []sources.Install `json:"items"`
		Total int               `json:"total"`
	}
	_ = json.Unmarshal(view("GET", "/api/v1/discovery/installs?state=open&q=10.170.108.0/24", "", 200), &list)
	if list.Total != 1 || list.Items[0].CredName != "linux-install" || list.Items[0].Kind != "ssh" || list.Items[0].SiteName == "" {
		t.Fatalf("installs %+v", list)
	}
	view("GET", "/api/v1/discovery/installs?state=x", "", 400)

	// collector: задание с одноразовым кодом; агент регистрируется кодом через этот collector
	if _, e := machine.ClaimInstall(ctx, strings.Repeat("d0", 32)); !errors.Is(e, domain.Unauthorized) {
		t.Fatal("unknown collector", e)
	}
	job, e := machine.ClaimInstall(ctx, fp)
	if e != nil || job == nil || job.IP != "10.170.108.10" || job.Kind != "ssh" || job.Port != 22 || job.Username != "admin" || sources.NormalizeCode(job.Code) == "" {
		t.Fatalf("claim %+v %v", job, e)
	}
	if again, _ := machine.ClaimInstall(ctx, fp); again != nil {
		t.Fatalf("one job at a time per address: %+v", again)
	}
	var kind, collector string
	var uses int
	if e = f.pool.QueryRow(ctx, "SELECT c.source_kind,c.collector_id::text,c.max_uses FROM sources.registration_codes c JOIN sources.agent_installs i ON i.tenant_id=c.tenant_id AND i.code_id=c.code_id WHERE i.install_id=$1", job.ID).
		Scan(&kind, &collector, &uses); e != nil || kind != "agent" || collector != collectorID || uses != 1 {
		t.Fatalf("one-time code %s %s %d %v", kind, collector, uses, e)
	}
	agentSource := identifier.New()
	pub, _, _ := ed25519.GenerateKey(nil)
	if _, e = machine.Register(ctx, "10.170.108.10", sources.RegistrationRequest{Code: job.Code, SourceID: agentSource, CSRHash: strings.Repeat("ab", 32),
		PublicKey: base64.RawURLEncoding.EncodeToString(pub), Hostname: "srv10", Platform: "linux/amd64"}); e != nil {
		t.Fatal("agent registers with the install code", e)
	}
	if _, _, e = machine.ReportInstall(ctx, fp, job.ID, sources.InstallReport{OK: true, Step: "verified", HostKey: "SHA256:" + strings.Repeat("Q", 43)}); e != nil {
		t.Fatal(e)
	}
	if _, _, e = machine.ReportInstall(ctx, fp, job.ID, sources.InstallReport{Step: "bad step!"}); !errors.Is(e, domain.Invalid) {
		t.Fatal("invalid report", e)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/discovery/installs?state=done", "", 200), &list)
	if list.Total != 1 || list.Items[0].AgentSource == nil || *list.Items[0].AgentSource != agentSource || list.Items[0].Step == nil || *list.Items[0].Step != "verified" {
		t.Fatalf("done install %+v", list)
	}

	// отмена ожидающей; неудача — код отзывается
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username,purpose,scope_all,scope_collectors) VALUES($1,$2,'win-install','winrm','LAB\\inst','install',false,ARRAY[$3::uuid])", tenant, identifier.New(), src)
	got, outs = codes(admin("POST", "/api/v1/discovery/devices/install", items("10.170.108.11"), 200))
	if got != "10.170.108.11:QUEUED" {
		t.Fatalf("winrm install %s", got)
	}
	op("POST", "/api/v1/discovery/installs/"+*outs[0].Install+"/cancel", `{}`, 403)
	admin("POST", "/api/v1/discovery/installs/"+*outs[0].Install+"/cancel", `{}`, 200)
	admin("POST", "/api/v1/discovery/installs/"+*outs[0].Install+"/cancel", `{}`, 409)
	if job, _ = machine.ClaimInstall(ctx, fp); job != nil {
		t.Fatalf("cancelled install claimed: %+v", job)
	}
	exec("DELETE FROM sources.registration_uses WHERE tenant_id=$1 AND source_id=$2", tenant, agentSource) // имитация: агента на узле нет
	exec("UPDATE sources.agent_installs SET state='failed' WHERE tenant_id=$1", tenant)
	got, _ = codes(admin("POST", "/api/v1/discovery/devices/install", items("10.170.108.10"), 200))
	if got != "10.170.108.10:QUEUED" {
		t.Fatalf("install again after failure %s", got)
	}
	job, _ = machine.ClaimInstall(ctx, fp)
	if job.HostKey == nil || *job.HostKey != "SHA256:"+strings.Repeat("Q", 43) {
		t.Fatalf("host key remembered from the previous install: %+v", job)
	}
	if _, _, e = machine.ReportInstall(ctx, fp, job.ID, sources.InstallReport{Step: "install", Problem: "install_failed"}); e != nil {
		t.Fatal(e)
	}
	var revoked bool
	if e = f.pool.QueryRow(ctx, "SELECT c.revoked_at IS NOT NULL FROM sources.registration_codes c JOIN sources.agent_installs i ON i.tenant_id=c.tenant_id AND i.code_id=c.code_id WHERE i.install_id=$1", job.ID).Scan(&revoked); e != nil || !revoked {
		t.Fatalf("failed install code revoked: %v %v", revoked, e)
	}
	var audited int
	if e = f.pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action IN ('discovery.agent_install_requested','discovery.agent_install_cancelled')", tenant).Scan(&audited); e != nil || audited != 4 {
		t.Fatalf("audit %d %v", audited, e)
	}
	// №193: версия из User-Agent — своя у коллектора и пересланная у агента (origin); мусор не пишется.
	agentSrc := identifier.New()
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'agent',$3,'active',$4)", tenant, agentSrc, siteID, identifier.New())
	if e = machine.NoteVersion(ctx, fp, "surveyscan-collector/1.4.0", "surveyscan-agent/1.4.0-rc1", agentSrc); e != nil {
		t.Fatal(e)
	}
	if e = machine.NoteVersion(ctx, fp, "curl/8 surveyscan-collector/<x>", "", ""); e != nil {
		t.Fatal(e)
	}
	versionOf := func(id string) string {
		var v *string
		if e := f.pool.QueryRow(ctx, "SELECT reported_version FROM sources.sources WHERE tenant_id=$1 AND source_id=$2", tenant, id).Scan(&v); e != nil || v == nil {
			t.Fatalf("version %s %v", id, e)
		}
		return *v
	}
	if versionOf(src) != "1.4.0" || versionOf(agentSrc) != "1.4.0-rc1" {
		t.Fatalf("versions %s %s", versionOf(src), versionOf(agentSrc))
	}
}

type memorySecrets map[string][]byte

func (m memorySecrets) Get(_ context.Context, scope, key string) ([]byte, bool, error) {
	v, ok := m[scope+"/"+key]
	return v, ok, nil
}
func (m memorySecrets) Put(_ context.Context, scope, key string, value []byte) error {
	m[scope+"/"+key] = value
	return nil
}
func (memorySecrets) Kind() string { return "memory" }

// C58.05, машинный канал по настоящему mTLS: задание выдаётся с секретом учётки «для установки», отпечатком центра
// и пакетами выпуска (здесь выпуска нет — пусто), выдача секрета в аудите; итог принимается; чужой пакет — 404.
func TestC58AgentInstallMachineHTTP(t *testing.T) {
	f := registrySetup(t)
	machine, _ := machineService(t, f)
	secrets := memorySecrets{}
	f.registry.Secrets = secrets
	f.registry.Machine = &app.MachineAPI{Sources: machine, Fingerprint: strings.Repeat("9f", 32)}
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "collector"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, BasicConstraintsValid: true, IsCA: true}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	cert, _ := x509.ParseCertificate(der)
	fp := pki.Fingerprint(cert)
	src, gen := identifier.New(), identifier.New()
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, src, siteID, gen)
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, identifier.New(), src)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, src, gen)
	s1, cred, run := identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'eth0','10.170.108.0/24',ARRAY['tcp'])", tenant, s1, siteID, src)
	exec("INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by,state) VALUES($1,$2,$3,'manual','test','done')", tenant, run, s1)
	exec(`INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,ports,first_seen,last_seen,last_run_id,state) VALUES($1,$2,'10.170.108.10','{22}',now(),now(),$3,'present')`, tenant, s1, run)
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username,purpose,scope_all,scope_collectors) VALUES($1,$2,'install','ssh','root','install',false,ARRAY[$3::uuid])", tenant, cred, src)
	_ = secrets.Put(ctx, tenant, sources.CredentialSecretKey(cred), []byte(`{"password":"s3cret"}`))
	exec("INSERT INTO sources.agent_installs(tenant_id,install_id,collector_id,network_id,ip,kind,port,credential_id,requested_by) VALUES($1,$2,$3,$4,'10.170.108.10','ssh',22,$5,'admin')", tenant, identifier.New(), src, s1, cred)

	auth, _ := access.NewHTTP(f.users, "https://ui.example", false)
	handler, _ := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	server := httptest.NewUnstartedServer(handler)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	server.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	server.StartTLS()
	defer server.Close()
	client := server.Client()
	client.Transport.(*http.Transport).TLSClientConfig.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}
	post := func(path, body string) (int, []byte) {
		t.Helper()
		resp, e := client.Post(server.URL+path, "application/json", strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, raw
	}
	code, raw := post("/api/v1/machine/agent-installs", `{}`)
	var got struct {
		Job struct {
			ID   string `json:"install_id"`
			Code string `json:"registration_code"`
		} `json:"job"`
		Secret      map[string]any `json:"secret"`
		Fingerprint string         `json:"center_fingerprint"`
		Packages    []any          `json:"packages"`
	}
	if code != 200 || json.Unmarshal(raw, &got) != nil || got.Secret["password"] != "s3cret" || got.Fingerprint != strings.Repeat("9f", 32) || got.Packages == nil || got.Job.Code == "" {
		t.Fatalf("claim %d %s", code, raw)
	}
	if code, raw = post("/api/v1/machine/agent-installs", `{}`); code != 200 || !strings.Contains(string(raw), `"job":null`) {
		t.Fatalf("no more jobs %d %s", code, raw)
	}
	if code, raw = post("/api/v1/machine/agent-installs/"+got.Job.ID+"/report", `{"ok":true,"step":"verified","extra":1}`); code != 400 {
		t.Fatalf("strict report %d %s", code, raw)
	}
	if code, raw = post("/api/v1/machine/agent-installs/"+got.Job.ID+"/report", `{"ok":true,"step":"verified"}`); code != 200 {
		t.Fatalf("report %d %s", code, raw)
	}
	resp, e := client.Get(server.URL + "/api/v1/machine/installers/surveyscan-collector_1_linux_amd64.deb")
	if e != nil || resp.StatusCode != 404 {
		t.Fatalf("installer outside the agent set: %v %v", resp, e)
	}
	resp.Body.Close()
	var audited int
	if e = f.pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action IN ('discovery.credential_issued','discovery.agent_installed')", tenant).Scan(&audited); e != nil || audited != 2 {
		t.Fatalf("audit %d %v", audited, e)
	}
}
