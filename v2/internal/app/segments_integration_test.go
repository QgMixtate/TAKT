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

// C58.02: коллектор сообщает свои сети подписанным отчётом → сеть интерфейса сразу становится сегментом площадки,
// docker/loopback отсекаются, шире /22 и за маршрутизатором — «найдены, включить?», чужая сеть — «передать»; повтор
// отчёта ничего не меняет; выключенный администратором сегмент не включается снова; отклонённое не предлагается снова;
// сеть, пропавшая из отчёта, — «не сообщается»; чужая подпись, старый отчёт, неизвестный collector — отказ;
// API сегментов и предложений с фильтрами, права, аудит; ответы — по c58-networks.
func TestC58CollectorNetworksSegments(t *testing.T) {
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
	type col struct {
		source, gen, key, fp string
		priv                 ed25519.PrivateKey
	}
	newCollector := func(fp string) col {
		c := col{source: identifier.New(), gen: identifier.New(), key: identifier.New(), fp: fp}
		pub, priv, _ := ed25519.GenerateKey(nil)
		c.priv = priv
		exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, c.source, siteID, c.gen)
		exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, identifier.New(), c.source)
		exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, c.source, c.gen)
		exec("INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", tenant, c.source, c.gen, c.key, scopeID, []byte(pub))
		return c
	}
	a, b := newCollector(strings.Repeat("a5", 32)), newCollector(strings.Repeat("b5", 32))
	now := time.Now().UTC()
	report := func(c col, at time.Time, ifaces []contracts.NetworkInterface, routes []contracts.NetworkRoute) contracts.NetworksReport {
		return contracts.NetworksReport{Major: 1, ReportID: identifier.New(), Tenant: tenant, Source: c.source, Generation: c.gen, CollectedAt: at, Platform: "linux", OSName: "Astra Linux 1.7",
			Interfaces: ifaces, Routes: routes, Neighbors: []contracts.NetworkNeighbor{{IP: "10.170.108.1", MAC: "52:54:00:aa:bb:cc", Interface: "eth0"}}}
	}
	sign := func(c col, r contracts.NetworksReport, prefix string) []byte {
		payload, _ := json.Marshal(r)
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		raw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": c.key,
			"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.priv, append([]byte(prefix), canonical...)))})
		return raw
	}
	submit := func(c col, r contracts.NetworksReport) contracts.NetworksResult {
		t.Helper()
		out, e := machine.SubmitNetworks(ctx, c.fp, sign(c, r, contracts.NetworksSignaturePrefix), time.Now())
		if e != nil {
			t.Fatal("submit", e)
		}
		return out
	}
	eth0 := contracts.NetworkInterface{Name: "eth0", MAC: "52:54:00:00:00:01", Kind: "ethernet", Up: true, Addresses: []string{"10.170.108.15/24"}}
	ifacesA := []contracts.NetworkInterface{
		{Name: "lo", Kind: "loopback", Up: true, Addresses: []string{"127.0.0.1/8"}}, eth0,
		{Name: "eth1", MAC: "52:54:00:00:00:02", Kind: "ethernet", Up: true, Addresses: []string{"10.20.0.5/16"}},
		{Name: "docker0", MAC: "02:42:00:00:00:01", Kind: "ethernet", Up: true, Addresses: []string{"172.17.0.1/16"}},
	}
	routesA := []contracts.NetworkRoute{{Prefix: "0.0.0.0/0", Gateway: "10.170.108.1", Interface: "eth0"}, {Prefix: "10.40.0.0/24", Gateway: "10.170.108.254", Interface: "eth0"},
		{Prefix: "10.50.0.0/24", Gateway: "10.170.108.254", Interface: "eth0"}}
	first := report(a, now.Add(-time.Minute), ifacesA, routesA)
	res := submit(a, first)
	if res.Active != 1 || res.Proposed != 3 || res.Ignored != 3 {
		t.Fatalf("first report %+v", res)
	}
	if again, _ := machine.SubmitNetworks(ctx, a.fp, sign(a, first, contracts.NetworksSignaturePrefix), now); again.Active+again.Proposed+again.Ignored != 0 {
		t.Fatalf("repeat must not change anything: %+v", again)
	}
	var seg struct {
		id, origin, iface string
		probes            []string
		active            bool
	}
	if e := f.pool.QueryRow(ctx, "SELECT network_id::text,origin,interface,probes,active FROM sources.discovery_networks WHERE tenant_id=$1 AND cidr='10.170.108.0/24'", tenant).
		Scan(&seg.id, &seg.origin, &seg.iface, &seg.probes, &seg.active); e != nil || seg.origin != "reported" || seg.iface != "eth0" || !seg.active || len(seg.probes) != 3 {
		t.Fatalf("segment from interface %+v %v", seg, e)
	}
	// №213: новый сегмент своей подсети сразу ставится в очередь обнаружения; здесь закрываем запуск, чтобы перенос не упёрся в него
	var auto int
	if e := f.pool.QueryRow(ctx, "SELECT count(*) FROM sources.discovery_runs WHERE tenant_id=$1 AND network_id=$2 AND trigger='new_segment' AND requested_by='collector' AND state='queued'", tenant, seg.id).Scan(&auto); e != nil || auto != 1 {
		t.Fatalf("new segment run %d %v", auto, e)
	}
	exec("UPDATE sources.discovery_runs SET state='done',finished_at=now() WHERE tenant_id=$1 AND trigger='new_segment'", tenant)
	// отказы: чужой домен подписи, старый отчёт, неизвестный collector, чужой источник в отчёте
	if _, e := machine.SubmitNetworks(ctx, a.fp, sign(a, report(a, now, ifacesA, routesA), contracts.ProbesSignaturePrefix), now); !errors.Is(e, domain.Invalid) {
		t.Fatal("foreign signature domain", e)
	}
	if _, e := machine.SubmitNetworks(ctx, a.fp, sign(a, report(a, now.Add(-2*time.Hour), ifacesA, routesA), contracts.NetworksSignaturePrefix), now); !errors.Is(e, domain.Invalid) {
		t.Fatal("stale report", e)
	}
	if _, e := machine.SubmitNetworks(ctx, strings.Repeat("d0", 32), sign(a, report(a, now, ifacesA, routesA), contracts.NetworksSignaturePrefix), now); !errors.Is(e, domain.Unauthorized) {
		t.Fatal("unknown collector", e)
	}
	if _, e := machine.SubmitNetworks(ctx, b.fp, sign(a, report(a, now, ifacesA, routesA), contracts.NetworksSignaturePrefix), now); !errors.Is(e, domain.Unauthorized) {
		t.Fatal("collector b sending a's report", e)
	}
	// collector B видит ту же сеть — предложение «передать»
	if r := submit(b, report(b, now.Add(-time.Minute), []contracts.NetworkInterface{{Name: "ens18", Kind: "ethernet", Up: true, Addresses: []string{"10.170.108.40/24"}}}, []contracts.NetworkRoute{})); r.Active != 0 || r.Proposed != 1 {
		t.Fatalf("b report %+v", r)
	}

	// HTTP: сегменты и предложения с фильтрами, права, решения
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
	for _, u := range []struct{ name, role string }{{"op582", "operator"}, {"view582", "viewer"}} {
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
	admin, op, view := as("admin"), as("op582"), as("view582")
	var segs app.SegmentPage
	_ = json.Unmarshal(view("GET", "/api/v1/segments?q=10.170.108.77&origin=reported&collector="+a.source, "", 200, "SegmentPage"), &segs)
	if segs.Total != 1 || segs.Items[0].ID != seg.id || segs.Items[0].Stale || segs.Items[0].ReportedAt == nil {
		t.Fatalf("segment by address %+v", segs)
	}
	for _, bad := range []string{"origin=x", "state=x", "sort=x", "order=x", "stale=1", "site=x", "limit=501", "foo=1"} {
		view("GET", "/api/v1/segments?"+bad, "", 400, "")
	}
	var props app.ProposalPage
	_ = json.Unmarshal(view("GET", "/api/v1/segments/proposals?sort=cidr", "", 200, "ProposalPage"), &props)
	if props.Total != 4 {
		t.Fatalf("proposals %+v", props)
	}
	byCIDR := map[string]sources.SegmentProposal{}
	for _, p := range props.Items {
		byCIDR[p.CIDR] = p
	}
	if p := byCIDR["10.170.108.0/24"]; p.Reason != "other_collector" || p.Collector != b.source || p.Holder == nil || *p.Holder != a.source {
		t.Fatalf("transfer proposal %+v", p)
	}
	if p := byCIDR["10.20.0.0/16"]; p.Reason != "too_wide" || p.Via != "eth1" {
		t.Fatalf("too wide %+v", p)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/segments/proposals?reason=routed&q=10.40.0.9", "", 200, "ProposalPage"), &props)
	if props.Total != 1 || props.Items[0].Via != "10.170.108.254" {
		t.Fatalf("routed by address %+v", props)
	}
	routed, wide, transfer, other := byCIDR["10.40.0.0/24"], byCIDR["10.20.0.0/16"], byCIDR["10.170.108.0/24"], byCIDR["10.50.0.0/24"]
	view("POST", "/api/v1/segments/proposals/"+routed.ID+"/accept", `{"revision":"1"}`, 403, "")
	op("POST", "/api/v1/segments/proposals/"+routed.ID+"/accept", `{"revision":"1"}`, 403, "")
	var acc struct {
		IDs []string `json:"network_ids"`
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/segments/proposals/"+routed.ID+"/accept", `{"revision":"1","name":"Склад"}`, 200, "AcceptResult"), &acc)
	if len(acc.IDs) != 1 {
		t.Fatalf("routed accepted %+v", acc)
	}
	admin("POST", "/api/v1/segments/proposals/"+routed.ID+"/accept", `{"revision":"2"}`, 409, "")
	admin("POST", "/api/v1/segments/proposals/"+wide.ID+"/accept", `{"revision":"1"}`, 422, "")
	admin("POST", "/api/v1/segments/proposals/"+wide.ID+"/accept", `{"revision":"1","cidrs":["10.21.0.0/24"]}`, 422, "")
	_ = json.Unmarshal(admin("POST", "/api/v1/segments/proposals/"+wide.ID+"/accept", `{"revision":"1","cidrs":["10.20.4.0/22","10.20.8.0/22"]}`, 200, "AcceptResult"), &acc)
	if len(acc.IDs) != 2 {
		t.Fatalf("wide accepted in parts %+v", acc)
	}
	admin("POST", "/api/v1/segments/proposals/"+transfer.ID+"/accept", `{"revision":"1"}`, 200, "AcceptResult")
	var holder string
	if e := f.pool.QueryRow(ctx, "SELECT collector_id::text FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2", tenant, seg.id).Scan(&holder); e != nil || holder != b.source {
		t.Fatalf("segment transferred to b: %s %v", holder, e)
	}
	admin("POST", "/api/v1/segments/proposals/"+other.ID+"/reject", `{"revision":"9"}`, 412, "")
	admin("POST", "/api/v1/segments/proposals/"+other.ID+"/reject", `{"revision":"1"}`, 200, "")
	var audited int
	if e := f.pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action IN ('discovery.segment_accepted','discovery.segment_rejected')", tenant).Scan(&audited); e != nil || audited != 4 {
		t.Fatalf("audit %d %v", audited, e)
	}

	// A: следующий отчёт без eth1, сеть 10.50 снова сообщается (отклонена — остаётся), сегмент «Склад» выключен —
	// не включается снова; 10.170.108.0/24 теперь у B — для A снова «передать»
	exec("UPDATE sources.discovery_networks SET active=false WHERE tenant_id=$1 AND network_id=$2", tenant, acc.IDs[0])
	submit(a, report(a, now, []contracts.NetworkInterface{eth0, {Name: "eth2", Kind: "ethernet", Up: true, Addresses: []string{"10.20.4.9/22"}}}, routesA))
	var state string
	if e := f.pool.QueryRow(ctx, "SELECT state FROM sources.segment_proposals WHERE tenant_id=$1 AND proposal_id=$2", tenant, other.ID).Scan(&state); e != nil || state != "rejected" {
		t.Fatalf("rejected stays rejected: %s %v", state, e)
	}
	var active bool
	if e := f.pool.QueryRow(ctx, "SELECT active FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2", tenant, acc.IDs[0]).Scan(&active); e != nil || active {
		t.Fatalf("disabled segment re-enabled: %v %v", active, e)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/segments?stale=true&collector="+a.source, "", 200, "SegmentPage"), &segs)
	if segs.Total != 1 || segs.Items[0].CIDR != "10.20.8.0/22" {
		t.Fatalf("stale segments of a: %+v", segs)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/segments?state=active&sort=name&order=desc&limit=2", "", 200, "SegmentPage"), &segs)
	if segs.Total != 3 || len(segs.Items) != 2 {
		t.Fatalf("active segments page %+v", segs)
	}
	var nets sources.CollectorNetworks
	_ = json.Unmarshal(view("GET", "/api/v1/collectors/"+a.source+"/networks", "", 200, "CollectorNetworks"), &nets)
	if len(nets.Interfaces) != 2 || len(nets.Routes) != 3 || len(nets.Neighbors) != 1 || nets.Platform != "linux" {
		t.Fatalf("collector networks %+v", nets)
	}
	view("GET", "/api/v1/collectors/"+identifier.New()+"/networks", "", 404, "")
	var cols struct {
		Items []sources.Collector `json:"items"`
		Total int                 `json:"total"`
	}
	_ = json.Unmarshal(view("GET", "/api/v1/collectors?site="+siteID+"&sort=name", "", 200, "CollectorPage"), &cols)
	if cols.Total != 2 {
		t.Fatalf("collectors %+v", cols)
	}
	for _, c := range cols.Items {
		if c.ID == a.source && (c.Address == nil || *c.Address != "10.170.108.15" || c.Platform == nil || c.Segments != 2 || c.Proposals != 1 || c.OSName == nil || *c.OSName != "Astra Linux 1.7") {
			t.Fatalf("collector a %+v", c)
		}
	}
	_ = json.Unmarshal(view("GET", "/api/v1/collectors?q=10.170.108.15", "", 200, "CollectorPage"), &cols)
	if cols.Total != 1 || cols.Items[0].ID != a.source {
		t.Fatalf("collector by address %+v", cols)
	}
	view("GET", "/api/v1/collectors?online=maybe", "", 400, "")
}
