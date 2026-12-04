//go:build integration

package app_test

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C58.03: «Сканировать сейчас» — диапазон внутри сегмента (collector получает только его, лишнее отбрасывается,
// пропуски — только внутри диапазона), весь сегмент, вне сегментов и шире 1024 — отказ, занятый сегмент — 409;
// «Обнаружить всё» — все активные сегменты без дублей; расписание площадки с ревизией; ход обнаружений с
// фильтрами; права и аудит; ответы — по c58-networks.
func TestC58ScanNowScanAllSiteSchedule(t *testing.T) {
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
	a, b := newCollector(strings.Repeat("e5", 32)), newCollector(strings.Repeat("f5", 32))
	s1, s2, s3 := identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes,origin) VALUES($1,$2,$3,$4,'eth0','10.170.108.0/24',ARRAY['tcp','arp','icmp'],'reported')", tenant, s1, siteID, a.source)
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'Склад','10.170.109.0/24',ARRAY['tcp'])", tenant, s2, siteID, b.source)
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes,active) VALUES($1,$2,$3,$4,'старая','10.170.110.0/24',ARRAY['tcp'],false)", tenant, s3, siteID, a.source)
	run0 := identifier.New()
	exec("INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by,requested_at,state,finished_at) VALUES($1,$2,$3,'manual','test',now()-interval '1 day','done',now()-interval '1 day')", tenant, run0, s1)
	for _, ip := range []string{"10.170.108.15", "10.170.108.100"} {
		exec("INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,first_seen,last_seen,last_run_id,state) VALUES($1,$2,$3,now()-interval '1 day',now()-interval '1 day',$4,'present')", tenant, s1, ip, run0)
	}
	submit := func(c col, run string, hosts []sources.FoundHost, addresses int) sources.DiscoveryOutcome {
		t.Helper()
		r := sources.DiscoveryResult{Major: 1, ResultID: identifier.New(), Tenant: tenant, Source: c.source, Generation: c.gen, Run: run,
			StartedAt: time.Now().UTC().Add(-time.Minute), FinishedAt: time.Now().UTC(), Addresses: addresses, Hosts: hosts, Errors: []string{}}
		payload, _ := json.Marshal(r)
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		raw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": c.key,
			"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.priv, append([]byte(sources.DiscoverySignaturePrefix), canonical...)))})
		out, e := machine.SubmitDiscovery(ctx, c.fp, raw)
		if e != nil {
			t.Fatal("submit discovery", e)
		}
		return out
	}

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
	for _, u := range []struct{ name, role string }{{"op583", "operator"}, {"view583", "viewer"}} {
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
	op, view := as("op583"), as("view583")

	// «Сканировать сейчас»: диапазон по последнему октету внутри сегмента A
	view("POST", "/api/v1/discovery/scan", `{"target":"10.170.108.10-20"}`, 403, "")
	var scan sources.ScanResult
	_ = json.Unmarshal(op("POST", "/api/v1/discovery/scan", `{"target":"10.170.108.10-20","probes":["tcp"]}`, 202, "ScanResult"), &scan)
	if scan.Network != s1 || scan.Collector != a.source || scan.From != "10.170.108.10" || scan.To != "10.170.108.20" || scan.Addresses != 11 {
		t.Fatalf("scan range %+v", scan)
	}
	op("POST", "/api/v1/discovery/scan", `{"target":"10.170.108.50"}`, 409, "")
	op("POST", "/api/v1/discovery/scan", `{"target":"10.170.110.5"}`, 422, "")                // выключенный сегмент — как вне сегментов
	op("POST", "/api/v1/discovery/scan", `{"target":"10.170.111.5"}`, 422, "")                // вне сегментов
	op("POST", "/api/v1/discovery/scan", `{"target":"10.170.108.0/21"}`, 422, "")             // шире 1024
	op("POST", "/api/v1/discovery/scan", `{"target":"10.170.108.250-10.170.109.5"}`, 422, "") // через границу сегментов
	op("POST", "/api/v1/discovery/scan", `{"target":"10.170.109.5","collector_id":"`+a.source+`"}`, 422, "")
	op("POST", "/api/v1/discovery/scan", `{"target":"10.170.109.5","probes":["udp"]}`, 422, "")
	if job, e := machine.DiscoveryJob(ctx, b.fp); e != nil || job != nil {
		t.Fatalf("collector b gets nothing: %+v %v", job, e)
	}
	job, e := machine.DiscoveryJob(ctx, a.fp)
	if e != nil || job == nil || job.Run != scan.Run || job.CIDR != "10.170.108.0/27" || job.RangeFrom != "10.170.108.10" || job.RangeTo != "10.170.108.20" || len(job.Probes) != 1 {
		t.Fatalf("range job %+v %v", job, e)
	}
	out := submit(a, job.Run, []sources.FoundHost{{IP: "10.170.108.12", Ports: []int{22}}, {IP: "10.170.108.25", Ports: []int{}}, {IP: "10.170.108.5", Ports: []int{}}}, 11)
	if out.Found != 1 || out.New != 1 || out.Dropped != 2 {
		t.Fatalf("range outcome %+v", out)
	}
	misses := func(ip string) int {
		var m int
		if e := f.pool.QueryRow(ctx, "SELECT misses FROM sources.discovery_hosts WHERE tenant_id=$1 AND network_id=$2 AND ip=$3", tenant, s1, ip).Scan(&m); e != nil {
			t.Fatal(e)
		}
		return m
	}
	if misses("10.170.108.15") != 1 || misses("10.170.108.100") != 0 {
		t.Fatalf("misses only inside the range: .15=%d .100=%d", misses("10.170.108.15"), misses("10.170.108.100"))
	}
	// весь сегмент — обычное обследование без диапазона
	_ = json.Unmarshal(op("POST", "/api/v1/discovery/scan", `{"target":"10.170.108.0/24","collector_id":"`+a.source+`"}`, 202, "ScanResult"), &scan)
	if scan.Addresses != 254 || scan.From != "10.170.108.1" || scan.To != "10.170.108.254" {
		t.Fatalf("whole segment %+v", scan)
	}
	if job, e = machine.DiscoveryJob(ctx, a.fp); e != nil || job == nil || job.CIDR != "10.170.108.0/24" || job.RangeFrom != "" || len(job.Probes) != 3 {
		t.Fatalf("whole segment job %+v %v", job, e)
	}
	submit(a, job.Run, []sources.FoundHost{{IP: "10.170.108.12", Ports: []int{22}}}, 254)
	if misses("10.170.108.100") != 1 || misses("10.170.108.15") != 2 {
		t.Fatal("full pass counts misses for the whole segment")
	}

	// «Обнаружить всё»: оба активных сегмента, выключенный — нет; повтор — всё занято; по collector
	view("POST", "/api/v1/discovery/scan-all", `{}`, 403, "")
	var all sources.ScanAllResult
	_ = json.Unmarshal(op("POST", "/api/v1/discovery/scan-all", `{}`, 202, "ScanAllResult"), &all)
	if all.Segments != 2 || all.Queued != 2 || all.Busy != 0 {
		t.Fatalf("scan all %+v", all)
	}
	_ = json.Unmarshal(op("POST", "/api/v1/discovery/scan-all", `{"collector_id":"`+b.source+`"}`, 202, "ScanAllResult"), &all)
	if all.Segments != 1 || all.Queued != 0 || all.Busy != 1 {
		t.Fatalf("scan all again for b %+v", all)
	}
	op("POST", "/api/v1/discovery/scan-all", `{"site_id":"x"}`, 422, "")

	// ход обнаружений
	var runs struct {
		Items []sources.RunRow `json:"items"`
		Total int              `json:"total"`
	}
	_ = json.Unmarshal(view("GET", "/api/v1/discovery/runs?trigger=scan", "", 200, "RunPage"), &runs)
	if runs.Total != 2 || runs.Items[0].RangeFrom != nil || runs.Items[1].RangeFrom == nil || *runs.Items[1].RangeFrom != "10.170.108.10" {
		t.Fatalf("scan runs (newest first) %+v", runs)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/discovery/runs?state=open&collector="+b.source, "", 200, "RunPage"), &runs)
	if runs.Total != 1 || runs.Items[0].Trigger != "all" || runs.Items[0].SiteName == "" {
		t.Fatalf("open runs of b %+v", runs)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/discovery/runs?sort=found&order=desc&limit=1&since="+time.Now().Add(-time.Hour).UTC().Format(time.RFC3339), "", 200, "RunPage"), &runs)
	if runs.Total != 4 || len(runs.Items) != 1 || runs.Items[0].Found == nil {
		t.Fatalf("runs since an hour ago %+v", runs)
	}
	for _, bad := range []string{"state=x", "trigger=x", "sort=x", "since=yesterday", "network=x"} {
		view("GET", "/api/v1/discovery/runs?"+bad, "", 400, "")
	}

	// расписание площадки
	var sched struct {
		Items []sources.SiteSchedule `json:"items"`
	}
	_ = json.Unmarshal(view("GET", "/api/v1/discovery/site-schedules?site="+siteID, "", 200, "SiteScheduleList"), &sched)
	if len(sched.Items) != 1 || sched.Items[0].Minutes != nil || sched.Items[0].Revision != "0" || sched.Items[0].Segments != 2 {
		t.Fatalf("schedules %+v", sched)
	}
	view("PUT", "/api/v1/discovery/site-schedules/"+siteID, `{"revision":"0","schedule_minutes":120}`, 403, "")
	op("PUT", "/api/v1/discovery/site-schedules/"+siteID, `{"revision":"0","schedule_minutes":30}`, 422, "")
	var one sources.SiteSchedule
	_ = json.Unmarshal(op("PUT", "/api/v1/discovery/site-schedules/"+siteID, `{"revision":"0","schedule_minutes":120}`, 200, "SiteSchedule"), &one)
	if one.Minutes == nil || *one.Minutes != 120 || !one.Active || one.Revision != "1" {
		t.Fatalf("schedule set %+v", one)
	}
	op("PUT", "/api/v1/discovery/site-schedules/"+siteID, `{"revision":"0","schedule_minutes":180}`, 412, "")
	op("PUT", "/api/v1/discovery/site-schedules/"+identifier.New(), `{"revision":"0","schedule_minutes":180}`, 404, "")
	due := func() int {
		tx, _ := f.pool.Begin(ctx)
		defer tx.Rollback(ctx)
		n, e := (sources.Store{}).DiscoveryDue(ctx, tx, tenant)
		if e != nil {
			t.Fatal(e)
		}
		_ = tx.Commit(ctx)
		return n
	}
	exec("UPDATE sources.discovery_runs SET state='failed',finished_at=now() WHERE tenant_id=$1 AND state IN ('queued','running')", tenant)
	if n := due(); n != 0 {
		t.Fatalf("recent full runs must hold the site schedule: %d", n)
	}
	exec("UPDATE sources.discovery_runs SET requested_at=now()-interval '3 hours' WHERE tenant_id=$1", tenant)
	if n := due(); n != 2 {
		t.Fatalf("site schedule queues both active segments: %d", n)
	}
	var bySchedule int
	_ = f.pool.QueryRow(ctx, "SELECT count(*) FROM sources.discovery_runs WHERE tenant_id=$1 AND trigger='site_schedule' AND state='queued'", tenant).Scan(&bySchedule)
	if bySchedule != 2 {
		t.Fatalf("site_schedule runs %d", bySchedule)
	}
	_ = json.Unmarshal(op("PUT", "/api/v1/discovery/site-schedules/"+siteID, `{"revision":"1","schedule_minutes":null}`, 200, "SiteSchedule"), &one)
	if one.Active || one.Minutes != nil {
		t.Fatalf("schedule removed %+v", one)
	}
	exec("UPDATE sources.discovery_runs SET state='failed',finished_at=now(),requested_at=now()-interval '3 hours' WHERE tenant_id=$1", tenant)
	if n := due(); n != 0 {
		t.Fatalf("removed schedule still queues: %d", n)
	}
	var audited int
	if e := f.pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action IN ('discovery.scan_requested','discovery.scan_all_requested','discovery.site_schedule_changed')", tenant).Scan(&audited); e != nil || audited != 6 {
		t.Fatalf("audit %d %v", audited, e)
	}
}
