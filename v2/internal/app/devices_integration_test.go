//go:build integration

package app_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C58.04: «Обнаруженные устройства» — фильтры и сортировка; «Игнорировать» с причиной; «Собрать подробно» группой
// (способ по портам, учётка по области collector/сегмента, без способа/учётки — пропуск с кодом); область учётки
// ограничивает выдачу секрета; учётка «для установки» — только с областью; «Взять в учёт» — известный реестру узел
// сразу (и привязка к компоненту), новый — наблюдением collector (выдача, приём, актив, привязка); права и аудит.
func TestC58DiscoveredDevices(t *testing.T) {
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
	f.ingest(t, f.observation("1")) // host-one, 192.0.2.1 — уже в реестре
	var known string
	if e := f.pool.QueryRow(ctx, "SELECT asset_uid::text FROM assets.assets WHERE tenant_id=$1 LIMIT 1", tenant).Scan(&known); e != nil {
		t.Fatal(e)
	}
	system, env, comp := identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO cmdb.services(tenant_id,service_uid,name,criticality) VALUES($1,$2,'Биллинг','medium')", tenant, system)
	exec("INSERT INTO cmdb.environments(tenant_id,environment_id,service_uid,kind,name) VALUES($1,$2,$3,'prod','Прод')", tenant, env, system)
	exec("INSERT INTO cmdb.components(tenant_id,component_id,environment_id,name) VALUES($1,$2,$3,'Сервер приложений')", tenant, comp, env)

	src, gen, key, fp := identifier.New(), identifier.New(), identifier.New(), strings.Repeat("a7", 32)
	pub, priv, _ := ed25519.GenerateKey(nil)
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, src, siteID, gen)
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, identifier.New(), src)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, src, gen)
	exec("INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", tenant, src, gen, key, scopeID, []byte(pub))
	other := identifier.New()
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, other, siteID, identifier.New())
	s1, s2 := identifier.New(), identifier.New()
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'eth0','10.170.108.0/24',ARRAY['tcp'])", tenant, s1, siteID, src)
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'серверная','192.0.2.0/24',ARRAY['tcp'])", tenant, s2, siteID, src)
	run := identifier.New()
	exec("INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by,state) VALUES($1,$2,$3,'manual','test','done')", tenant, run, s1)
	host := func(net, ip, mac, ptr string, ports string) {
		exec(`INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,mac,ptr_name,ports,first_seen,last_seen,last_run_id,state)
VALUES($1,$2,$3,NULLIF($4,''),NULLIF($5,''),$6::int[],now()-interval '1 day',now(),$7,'present')`, tenant, net, ip, mac, ptr, ports, run)
	}
	host(s1, "10.170.108.10", "aa:bb:cc:00:00:10", "srv10.lab", "{22}")
	host(s1, "10.170.108.11", "aa:bb:cc:00:00:11", "win11.lab", "{445,5985}")
	host(s1, "10.170.108.12", "", "", "{80}")
	host(s1, "10.170.108.13", "", "", "{}")
	host(s2, "192.0.2.1", "aa:bb:cc:dd:ee:ff", "host-one", "{22}")
	sshCred, winCred := identifier.New(), identifier.New()
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username) VALUES($1,$2,'linux-ro','ssh','scan')", tenant, sshCred)
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username,scope_all,scope_collectors) VALUES($1,$2,'win-ro','winrm','scan',false,ARRAY[$3::uuid])", tenant, winCred, other)

	doc, _ := os.ReadFile("../../contracts/c58-networks.schema.json")
	sd, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
	c := jsonschema.NewCompiler()
	if e := c.AddResource("urn:surveyscan:c58:networks:1:0", sd); e != nil {
		t.Fatal(e)
	}
	check := func(def string, raw []byte) {
		t.Helper()
		sch, err := c.Compile("urn:surveyscan:c58:networks:1:0#/$defs/" + def)
		if err != nil {
			t.Fatal(err)
		}
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err = sch.Validate(inst); err != nil {
			t.Fatalf("%s violates c58-networks: %v\n%s", def, err, raw)
		}
	}
	for _, u := range []struct{ name, role string }{{"op584", "operator"}, {"view584", "viewer"}} {
		if err := f.users.Provision(ctx, false, tenant, "", u.name, password, u.role); err != nil {
			t.Fatal(err)
		}
	}
	auth, _ := access.NewHTTP(f.users, "https://ui.example", false)
	handler, _ := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	as := func(user string) func(method, path, body string, want int, def string) []byte {
		br := newBrowser(t, server)
		session := br.login(t, user)
		return func(method, path, body string, want int, def string) []byte {
			t.Helper()
			code, raw, _ := br.request(t, method, path, body, session.CSRFToken, "https://ui.example", nil)
			if code != want {
				t.Fatalf("%s %s %s: want %d, got %d %s", method, path, user, want, code, raw)
			}
			if def != "" {
				check(def, raw)
			}
			return raw
		}
	}
	admin, op, view := as("admin"), as("op584"), as("view584")
	type page struct {
		Items []sources.Device `json:"items"`
		Total int              `json:"total"`
	}
	list := func(query string) page {
		t.Helper()
		var p page
		_ = json.Unmarshal(view("GET", "/api/v1/discovery/devices?"+query, "", 200, "DevicePage"), &p)
		return p
	}
	if p := list("kind=linux&network=" + s1); p.Total != 1 || p.Items[0].IP != "10.170.108.10" || p.Items[0].PTR == nil {
		t.Fatalf("kind=linux %+v", p)
	}
	if p := list("port=5985"); p.Total != 1 || p.Items[0].Kind != "windows" {
		t.Fatalf("port=5985 %+v", p)
	}
	if p := list("q=srv10"); p.Total != 1 {
		t.Fatalf("q by name %+v", p)
	}
	if p := list("q=10.170.108.10-12&sort=ip&order=desc"); p.Total != 3 || p.Items[0].IP != "10.170.108.12" {
		t.Fatalf("q by range %+v", p)
	}
	if p := list("in_registry=true"); p.Total != 1 || p.Items[0].IP != "192.0.2.1" || p.Items[0].Asset == nil || *p.Items[0].Asset != known {
		t.Fatalf("in registry %+v", p)
	}
	// №174: «Не в учёте» — без узлов, адрес которых уже есть в реестре (192.0.2.1)
	if p := list("disposition=new&site=" + siteID + "&limit=2"); p.Total != 4 || len(p.Items) != 2 {
		t.Fatalf("new devices page %+v", p)
	}
	// C58.07 «Группировать: сегмент» — сначала по сегменту (имени), внутри — по выбранному столбцу
	if p := list("group=network&sort=ip&order=desc"); p.Total < 2 || func() bool {
		for i := 1; i < len(p.Items); i++ {
			a, b := strings.ToLower(p.Items[i-1].NetworkName), strings.ToLower(p.Items[i].NetworkName)
			if a > b || a == b && p.Items[i-1].Network == p.Items[i].Network && p.Items[i-1].IP < p.Items[i].IP && len(p.Items[i-1].IP) == len(p.Items[i].IP) {
				return true
			}
		}
		return false
	}() {
		t.Fatalf("grouped by segment %+v", p)
	}
	for _, bad := range []string{"kind=x", "port=0", "in_registry=yes", "seen_from=today", "sort=x", "disposition=x", "group=x"} {
		view("GET", "/api/v1/discovery/devices?"+bad, "", 400, "")
	}
	ref := func(net string, ips ...string) string {
		items := []map[string]string{}
		for _, ip := range ips {
			items = append(items, map[string]string{"network_id": net, "ip": ip})
		}
		b, _ := json.Marshal(items)
		return string(b)
	}
	type result struct {
		Items []sources.DeviceOutcome `json:"items"`
		Done  int                     `json:"done"`
	}
	act := func(call func(string, string, string, int, string) []byte, path, body string) result {
		t.Helper()
		var r result
		_ = json.Unmarshal(call("POST", path, body, 200, "DeviceActionResult"), &r)
		return r
	}
	codes := func(r result) string {
		out := []string{}
		for _, o := range r.Items {
			out = append(out, o.Result+":"+o.Code)
		}
		return strings.Join(out, ",")
	}

	// «Игнорировать»
	view("POST", "/api/v1/discovery/devices/ignore", `{"items":`+ref(s1, "10.170.108.13")+`,"reason":"принтер гостей"}`, 403, "")
	op("POST", "/api/v1/discovery/devices/ignore", `{"items":`+ref(s1, "10.170.108.13")+`}`, 422, "")
	op("POST", "/api/v1/discovery/devices/ignore", `{"items":[]}`, 422, "")
	if r := act(op, "/api/v1/discovery/devices/ignore", `{"items":`+ref(s1, "10.170.108.13")+`,"reason":"принтер гостей"}`); r.Done != 1 {
		t.Fatalf("ignore %+v", r)
	}
	if r := act(op, "/api/v1/discovery/devices/ignore", `{"items":`+ref(s1, "10.170.108.13", "10.170.108.99")+`,"reason":"x"}`); codes(r) != "skipped:IGNORED,skipped:NOT_FOUND" {
		t.Fatalf("ignore again %s", codes(r))
	}
	if p := list("disposition=ignored"); p.Total != 1 || p.Items[0].Reason == nil || *p.Items[0].Reason != "принтер гостей" {
		t.Fatalf("ignored list %+v", p)
	}

	// «Собрать подробно»
	op("POST", "/api/v1/discovery/devices/collect", `{"items":`+ref(s1, "10.170.108.10")+`}`, 403, "")
	r := act(admin, "/api/v1/discovery/devices/collect", `{"items":`+ref(s1, "10.170.108.10", "10.170.108.11", "10.170.108.12", "10.170.108.13")+`}`)
	if codes(r) != "done:,skipped:NO_CREDENTIAL,skipped:NO_METHOD,skipped:IGNORED" || r.Items[0].Target == nil {
		t.Fatalf("collect %s", codes(r))
	}
	var cred sources.CollectCredential
	_ = json.Unmarshal(admin("PUT", "/api/v1/discovery/credentials/"+winCred+"/scope", `{"revision":"1","all":false,"collector_ids":[],"network_ids":["`+s1+`"]}`, 200, ""), &cred)
	if cred.Scope.All || len(cred.Scope.Networks) != 1 || cred.Purpose != "collect" {
		t.Fatalf("scope %+v", cred)
	}
	admin("PUT", "/api/v1/discovery/credentials/"+winCred+"/scope", `{"revision":"1","all":true}`, 412, "")
	admin("PUT", "/api/v1/discovery/credentials/"+winCred+"/scope", `{"revision":"2","all":false}`, 422, "")
	admin("PUT", "/api/v1/discovery/credentials/"+winCred+"/scope", `{"revision":"2","all":false,"network_ids":["`+identifier.New()+`"]}`, 422, "")
	r = act(admin, "/api/v1/discovery/devices/collect", `{"items":`+ref(s1, "10.170.108.11", "10.170.108.10")+`}`)
	if codes(r) != "done:,skipped:TARGET_EXISTS" {
		t.Fatalf("collect after scope %s", codes(r))
	}
	winTarget := *r.Items[0].Target
	if _, _, kind, _, _, e := machine.TargetForSecret(ctx, fp, winTarget); e != nil || kind != "winrm" {
		t.Fatalf("secret inside scope: %s %v", kind, e)
	}
	exec("UPDATE sources.collect_credentials SET scope_networks='{}',scope_collectors=ARRAY[$2::uuid] WHERE tenant_id=$1 AND credential_id=$3", tenant, other, winCred)
	if _, _, _, _, _, e := machine.TargetForSecret(ctx, fp, winTarget); !errors.Is(e, domain.NotFound) {
		t.Fatal("secret outside credential scope must not be issued", e)
	}
	tx, _ := f.pool.Begin(ctx)
	if _, e := (sources.Store{}).CreateCredentialScoped(ctx, tx, tenant, identifier.New(), "install", "ssh", "root", nil, "install", nil); !errors.Is(e, domain.Invalid) {
		t.Fatal("install credential without scope", e)
	}
	inst, e := (sources.Store{}).CreateCredentialScoped(ctx, tx, tenant, identifier.New(), "install", "ssh", "root", nil, "install", &sources.CredentialScope{Collectors: []string{src}})
	if e != nil || inst.Purpose != "install" || inst.Scope.All {
		t.Fatalf("install credential %+v %v", inst, e)
	}
	if e = (sources.Store{}).SetCredentialScope(ctx, tx, tenant, inst.ID, inst.Revision, sources.CredentialScope{All: true}); !errors.Is(e, domain.Invalid) {
		t.Fatal("install credential widened to all", e)
	}
	_ = tx.Rollback(ctx)

	// «Взять в учёт» / «Привязать»
	view("POST", "/api/v1/discovery/devices/take", `{"items":`+ref(s1, "10.170.108.10")+`}`, 403, "")
	admin("POST", "/api/v1/discovery/devices/bind", `{"items":`+ref(s2, "192.0.2.1")+`}`, 422, "")
	admin("POST", "/api/v1/discovery/devices/bind", `{"items":`+ref(s2, "192.0.2.1")+`,"component_id":"`+identifier.New()+`"}`, 422, "")
	if r = act(admin, "/api/v1/discovery/devices/bind", `{"items":`+ref(s2, "192.0.2.1")+`,"component_id":"`+comp+`"}`); codes(r) != "done:BOUND" || *r.Items[0].Asset != known {
		t.Fatalf("bind known %s", codes(r))
	}
	// макет 34: обязательное поле спрашивается у нового узла, значения ждут хоста; уже известному узлу (выше) — нет
	var fields app.AssetFieldList
	_ = json.Unmarshal(admin("POST", "/api/v1/asset-fields", `{"name":"Инвентарный номер","kind":"text","unique":true,"options":[],"objects":["host"],"in_filters":true,"required":true}`, 200, ""), &fields)
	inv := fields.Items[0].ID
	op("POST", "/api/v1/discovery/devices/take", `{"items":`+ref(s1, "10.170.108.10")+`}`, 409, "")
	op("POST", "/api/v1/discovery/devices/take", `{"items":`+ref(s1, "10.170.108.10")+`,"fields":{"`+identifier.New()+`":"1"}}`, 422, "")
	if r = act(op, "/api/v1/discovery/devices/take", `{"items":`+ref(s1, "10.170.108.10", "10.170.108.13")+`,"component_id":"`+comp+`","fields":{"`+inv+`":" ИНВ-7 "}}`); codes(r) != "done:REQUESTED,skipped:IGNORED" {
		t.Fatalf("take new %s", codes(r))
	}
	if r = act(op, "/api/v1/discovery/devices/take", `{"items":`+ref(s1, "10.170.108.10")+`}`); codes(r) != "skipped:TAKE_PENDING" {
		t.Fatalf("take again %s", codes(r))
	}
	items, e := machine.TakeJobs(ctx, fp)
	if e != nil || len(items) != 1 || items[0].IP != "10.170.108.10" || items[0].Scope != scopeID || items[0].LocalID != sources.TakeLocalID(s1, "10.170.108.10") || items[0].Prefix != 24 {
		t.Fatalf("take jobs %+v %v", items, e)
	}
	if again, _ := machine.TakeJobs(ctx, fp); len(again) != 0 {
		t.Fatalf("dispatched items are not given again at once: %+v", again)
	}
	if _, e = machine.TakeJobs(ctx, strings.Repeat("d0", 32)); !errors.Is(e, domain.Unauthorized) {
		t.Fatal("unknown collector", e)
	}
	// наблюдение collector — как его строит collector/take.go
	now := time.Now().UTC().Truncate(time.Microsecond)
	o := contracts.Observation{Version: contracts.Version{Major: 1}, ID: identifier.New(), TenantID: tenant, Origin: contracts.Origin{SourceID: src, SourceKind: "collector", GenerationID: gen},
		Record: contracts.SourceRecord{Namespace: "host", LocalID: items[0].LocalID}, Scope: contracts.Scope{SiteID: siteID, ScopeID: scopeID}, Sequence: "1", CollectedAt: now, Clock: "trusted",
		Candidates: []contracts.Candidate{{Kind: "hostname", Namespace: "dns", Value: "srv10.lab"}, {Kind: "mac", Namespace: "ethernet", Value: "aa:bb:cc:00:00:10"}},
		Sections: []contracts.Section{{Name: "identity", CollectedAt: now, Status: "ok", Complete: true, Reason: "DISCOVERED_PTR", Count: 1, Records: []map[string]any{{"hostname": "srv10.lab"}}},
			{Name: "network", CollectedAt: now, Status: "ok", Complete: true, Reason: "DISCOVERED", Count: 1, Records: []map[string]any{{"name": "discovered", "mac": "aa:bb:cc:00:00:10", "addresses": []any{map[string]any{"ip": "10.170.108.10", "prefix": 24}}}}}}}
	payload, _ := json.Marshal(o)
	canonical, _ := wire.Canonical(payload)
	sum := sha256.Sum256(canonical)
	signed, _ := json.Marshal(contracts.SignedObservation{Payload: payload, Digest: hex.EncodeToString(sum[:]), KeyID: key,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, append([]byte("SURVEYSCAN-OBSERVATION-V1\n"), canonical...)))})
	res, e := (app.MachineRegistry{Registry: f.registry, Auth: machine}).Apply(ctx, fp, signed)
	if e != nil || res.AssetID == nil || *res.AssetID == known {
		t.Fatalf("collector observation %+v %v", res, e)
	}
	if raw := string(admin("GET", "/api/v1/asset-fields/objects/host/"+*res.AssetID, "", 200, "")); !strings.Contains(raw, `"value":"ИНВ-7"`) {
		t.Fatal("field value entered at take is lost", raw)
	}
	p := list("q=10.170.108.10&disposition=taken&bound=true")
	if p.Total != 1 || p.Items[0].TakeState == nil || *p.Items[0].TakeState != "observed" || p.Items[0].Asset == nil || *p.Items[0].Asset != *res.AssetID ||
		len(p.Items[0].Systems) != 1 || p.Items[0].Systems[0] != "Биллинг" || p.Items[0].BindPending != nil {
		t.Fatalf("taken device %+v", p)
	}
	var audited int
	if e = f.pool.QueryRow(ctx, `SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action IN ('discovery.devices_ignored','discovery.devices_collect','discovery.devices_taken',
'discovery.devices_bound','discovery.device_taken','discovery.credential_scope_changed')`, tenant).Scan(&audited); e != nil || audited != 7 {
		t.Fatalf("audit %d %v", audited, e)
	}
}
