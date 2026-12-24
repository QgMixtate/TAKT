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
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/itsm"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/monitoring"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/tsdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C55.02: пороги (переопределение на компонент), тревоги по пакетам метрик агента — авария сразу и по службе,
// гистерезис, закрытие; цвет РСМ; подтверждение и заглушение; правило «тревога → инцидент» (один на систему за час,
// комментарий при закрытии); уведомление в outbox; подавление окном изменения C49; ответы — по контракту c55.
func TestC55AlarmsThresholdsIncidentAndSuppression(t *testing.T) {
	f := registrySetup(t)
	machine, _ := machineService(t, f)
	f.registry.Machine = &app.MachineAPI{Sources: machine}
	ctx := f.ctx
	agentID, agentGen, keyID, collectorSource, collectorID := identifier.New(), identifier.New(), identifier.New(), identifier.New(), identifier.New()
	fp := strings.Repeat("ef", 32)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, collectorSource, siteID, identifier.New())
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, collectorID, collectorSource)
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'agent',$3,'active',$4)", tenant, agentID, siteID, agentGen)
	exec("INSERT INTO sources.agents(tenant_id,agent_id,source_id,collector_id,acquisition) VALUES($1,$2,$3,$4,'agent')", tenant, identifier.New(), agentID, collectorID)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, agentID, agentGen)
	exec("INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", tenant, agentID, agentGen, keyID, scopeID, []byte(f.key.Public().(ed25519.PublicKey)))
	o := f.observation("1")
	o.Origin = contracts.Origin{SourceID: agentID, SourceKind: "agent", GenerationID: agentGen}
	sign := func(payload []byte, prefix string) []byte {
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		raw, _ := json.Marshal(contracts.SignedObservation{Payload: payload, Digest: hex.EncodeToString(sum[:]), KeyID: keyID, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, append([]byte(prefix), canonical...)))})
		return raw
	}
	payload, _ := json.Marshal(o)
	if _, e := f.registry.Ingest(ctx, tenant, agentID, sign(payload, "SURVEYSCAN-OBSERVATION-V1\n")); e != nil {
		t.Fatal(e)
	}
	var asset string
	if e := f.pool.QueryRow(ctx, "SELECT asset_uid::text FROM assets.source_records WHERE source_id=$1 AND resolution_state='resolved'", agentID).Scan(&asset); e != nil {
		t.Fatal(e)
	}
	system, env, comp := identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO cmdb.services(tenant_id,service_uid,name,criticality) VALUES($1,$2,'ERP','high')", tenant, system)
	exec("INSERT INTO cmdb.environments(tenant_id,environment_id,service_uid,kind,name) VALUES($1,$2,$3,'prod','Прод')", tenant, env, system)
	exec("INSERT INTO cmdb.components(tenant_id,component_id,environment_id,name,critical) VALUES($1,$2,$3,'Сервер приложений',true)", tenant, comp, env)
	exec("INSERT INTO cmdb.bindings(tenant_id,binding_id,component_id,asset_uid,status,is_primary,origin,actor_ref) VALUES($1,$2,$3,$4,'active',true,'manual','test')", tenant, identifier.New(), comp, asset)
	f.registry.Metrics = &tsdb.Client{URL: httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(204) })).URL}
	inTx := func(fn func(tx pgx.Tx) error) {
		t.Helper()
		tx, e := f.pool.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback(ctx)
		if e = fn(tx); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(ctx); e != nil {
			t.Fatal(e)
		}
	}
	st := monitoring.Store{}
	crit := 85.0
	inTx(func(tx pgx.Tx) error {
		// компонент: авария ЦП > 85 % без удержания; правило инцидента — без задержки
		if _, e := st.SaveThreshold(ctx, tx, tenant, "admin", monitoring.Threshold{Metric: "cpu_pct", ScopeKind: "component", ScopeID: &comp, Crit: &crit}); e != nil {
			return e
		}
		rules, e := st.IncidentRules(ctx, tx, tenant)
		if e != nil || len(rules) != 1 || rules[0].Revision != nil {
			t.Fatalf("built-in incident rule %+v %v", rules, e)
		}
		rules[0].HoldMinutes = 0
		_, e = st.SaveIncidentRule(ctx, tx, tenant, "admin", rules[0])
		return e
	})
	end := time.Now().UTC().Truncate(5 * time.Minute).Add(-60 * time.Minute)
	send := func(i int, cpu float64, nginx bool) {
		t.Helper()
		mem := 4096.0
		b := contracts.MetricsBatch{Major: 1, BatchID: identifier.New(), Tenant: tenant, Origin: contracts.MetricsOrigin{SourceID: agentID, SourceKind: "agent", GenerationID: agentGen}, SentAt: time.Now().UTC(),
			Points: []contracts.MetricsPoint{{WindowEnd: end.Add(time.Duration(i) * 5 * time.Minute), WindowSeconds: 300, CPU: &contracts.MinAvgMax{Min: cpu, Avg: cpu, Max: cpu}, Memory: &contracts.MinAvgMax{Min: 40, Avg: 40, Max: 40},
				MemoryTotalMB: &mem, Disks: []contracts.DiskUsage{{Mount: "/", UsedPct: 50, TotalGB: 10}}, Services: []contracts.ServiceState{{Name: "nginx", Running: nginx}}}}}
		raw, _ := json.Marshal(b)
		canonical, _ := wire.Canonical(raw)
		sum := sha256.Sum256(canonical)
		body, _ := json.Marshal(contracts.SignedMetricsBatch{Payload: raw, Digest: hex.EncodeToString(sum[:]), KeyID: keyID, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, append([]byte(contracts.MetricsSignaturePrefix), canonical...)))})
		if res, e := f.registry.SubmitMetrics(ctx, fp, body); e != nil || !res.Stored {
			t.Fatalf("submit: %+v %v", res, e)
		}
	}
	page := func(state string) app.AlarmPage {
		t.Helper()
		p, e := f.registry.AlarmList(ctx, f.identity, monitoring.AlarmFilter{State: state, Limit: 100})
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	events := func(typ string) int {
		var n int
		_ = f.pool.QueryRow(ctx, "SELECT count(*) FROM messaging.outbox_events WHERE event_type=$1", typ).Scan(&n)
		return n
	}
	send(0, 95, false)
	p := page("open")
	if p.Total != 2 || p.Counters.Crit != 2 || p.Items[0].HostName == "" || len(p.Items[0].Systems) != 1 || p.Items[0].Systems[0].Name != "ERP" || events("alarm.opened.v1") != 2 {
		t.Fatalf("opened: %+v events=%d", p, events("alarm.opened.v1"))
	}
	var cpuAlarm app.AlarmView
	for _, a := range p.Items {
		if a.Metric == "cpu_pct" {
			cpuAlarm = a
		}
	}
	if cpuAlarm.Rule != "ЦП > 85 %" || cpuAlarm.Severity != "crit" {
		t.Fatalf("component override rule: %+v", cpuAlarm)
	}
	// цвет РСМ: хост красный по тревоге
	if _, e := f.registry.RecomputeRSMState(ctx, tenant); e != nil {
		t.Fatal(e)
	}
	var color, reasons string
	_ = f.pool.QueryRow(ctx, "SELECT color,reasons::text FROM cmdb.host_states WHERE asset_uid=$1", asset).Scan(&color, &reasons)
	if color != "red" || !strings.Contains(reasons, "ALARM_CRIT") {
		t.Fatalf("rsm colour %s %s", color, reasons)
	}
	// инцидент: один на систему, вторая тревога — в него
	created, linked, e := f.registry.MonitoringIncidents(ctx, tenant)
	if e != nil || created != 1 || linked != 1 {
		t.Fatalf("incidents created=%d linked=%d %v", created, linked, e)
	}
	if c, l, _ := f.registry.MonitoringIncidents(ctx, tenant); c+l != 0 {
		t.Fatal("incident rule must not repeat")
	}
	d, e := f.registry.AlarmDetail(ctx, f.identity, cpuAlarm.ID)
	if e != nil || d.Alarm.Incident == nil || !strings.HasPrefix(d.Alarm.Incident.Number, "INC-") {
		t.Fatalf("incident on alarm %+v %v", d.Alarm, e)
	}
	var links int
	_ = f.pool.QueryRow(ctx, "SELECT count(*) FROM itsm.ticket_links WHERE ticket_id=$1 AND target_id IN ($2,$3)", d.Alarm.Incident.ID, asset, system).Scan(&links)
	if links != 2 {
		t.Fatal("incident must link host and system", links)
	}
	// подтверждение и заглушение; устаревшая ревизия — конфликт
	inTx(func(tx pgx.Tx) error { return st.Acknowledge(ctx, tx, tenant, "op", cpuAlarm.ID, d.Alarm.Revision) })
	tx, _ := f.pool.Begin(ctx)
	if e = st.Silence(ctx, tx, tenant, "op", cpuAlarm.ID, d.Alarm.Revision, 60); !errors.Is(e, domain.Revision) {
		t.Fatal("stale revision", e)
	}
	tx.Rollback(ctx)
	d, _ = f.registry.AlarmDetail(ctx, f.identity, cpuAlarm.ID)
	inTx(func(tx pgx.Tx) error { return st.Silence(ctx, tx, tenant, "op", cpuAlarm.ID, d.Alarm.Revision, 60) })
	// 82 %: ниже 85, но в полосе гистерезиса — открыта; 70 % — закрыта, в инцидент — комментарий, служба поднялась
	send(1, 82, false)
	if page("open").Total != 2 {
		t.Fatal("hysteresis must keep the alarm open")
	}
	send(2, 70, true)
	if p = page("open"); p.Total != 0 || p.Counters.Closed24h != 2 {
		t.Fatalf("closed: %+v", p.Counters)
	}
	var comments int
	_ = f.pool.QueryRow(ctx, "SELECT count(*) FROM itsm.ticket_events WHERE ticket_id=$1 AND kind='comment'", d.Alarm.Incident.ID).Scan(&comments)
	if comments < 3 { // новая тревога (общий инцидент) + два закрытия
		t.Fatal("incident comments", comments)
	}
	// заглушённая тревога закрылась без уведомления; служебная — с уведомлением
	if events("alarm.closed.v1") != 1 {
		t.Fatal("closed notifications", events("alarm.closed.v1"))
	}
	// окно изменения C49 на хост: новая авария подавлена — без уведомления и цвета
	ch, e := itsmCreate(ctx, f, itsm.Input{Kind: "change", Title: "Обновление ERP", Impact: 2, Urgency: 2, Asset: asset})
	if e != nil {
		t.Fatal(e)
	}
	exec("UPDATE itsm.tickets SET state='scheduled' WHERE ticket_id=$1", ch)
	exec("INSERT INTO itsm.change_windows(tenant_id,ticket_id,starts_at,ends_at,risk,plan,rollback_plan) VALUES($1,$2,now()-interval '2 hours',now()+interval '1 hour','low','план','откат')", tenant, ch)
	before := events("alarm.opened.v1")
	send(3, 99, true)
	p = page("open")
	if p.Total != 1 || p.Items[0].Suppressed == nil || p.Counters.Suppressed != 1 || events("alarm.opened.v1") != before {
		t.Fatalf("suppressed: %+v", p)
	}
	if c, l, _ := f.registry.MonitoringIncidents(ctx, tenant); c+l != 0 {
		t.Fatal("no incident during a change window")
	}
	if _, e = f.registry.RecomputeRSMState(ctx, tenant); e != nil {
		t.Fatal(e)
	}
	_ = f.pool.QueryRow(ctx, "SELECT reasons::text FROM cmdb.host_states WHERE asset_uid=$1", asset).Scan(&reasons)
	if strings.Contains(reasons, "ALARM") {
		t.Fatal("suppressed alarm must not colour the host", reasons)
	}
	// ответы — по контракту c55
	doc, _ := os.ReadFile("../../contracts/c55-metrics.schema.json")
	c := jsonschema.NewCompiler()
	sd, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
	_ = c.AddResource("urn:c55", sd)
	check := func(def string, v any) {
		t.Helper()
		sch, err := c.Compile("urn:c55#/$defs/" + def)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(v)
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err = sch.Validate(inst); err != nil {
			t.Fatalf("%s violates c55: %v\n%s", def, err, raw)
		}
	}
	check("AlarmPage", page("all"))
	d, _ = f.registry.AlarmDetail(ctx, f.identity, cpuAlarm.ID)
	check("AlarmDetail", d)
	tx, _ = f.pool.Begin(ctx)
	items, _ := st.Thresholds(ctx, tx, tenant)
	settings, _ := st.Settings(ctx, tx, tenant)
	tx.Rollback(ctx)
	if len(items) != 6 || items[1].ScopeName == nil || *items[1].ScopeName != "ERP › Сервер приложений" {
		t.Fatalf("thresholds %+v", items)
	}
	check("ThresholdList", app.ThresholdList{Items: items, Settings: settings})
	// HTTP: маршруты и права — наблюдатель читает, оператор подтверждает, пороги и правило — только администратор
	for _, u := range []struct{ name, role string }{{"op55", "operator"}, {"view55", "viewer"}} {
		if err := f.users.Provision(ctx, false, tenant, "", u.name, password, u.role); err != nil {
			t.Fatal(err)
		}
	}
	auth, err := access.NewHTTP(f.users, "https://ui.example", false)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	as := func(user string) func(method, path, body string, want int, def string) []byte {
		b := newBrowser(t, server)
		session := b.login(t, user)
		return func(method, path, body string, want int, def string) []byte {
			t.Helper()
			code, raw, _ := b.request(t, method, path, body, session.CSRFToken, "https://ui.example", nil)
			if code != want {
				t.Fatalf("%s %s %s: want %d, got %d %s", method, path, user, want, code, raw)
			}
			if def != "" {
				var v any
				_ = json.Unmarshal(raw, &v)
				check(def, v)
			}
			return raw
		}
	}
	admin, op, view := as("admin"), as("op55"), as("view55")
	open := page("open").Items[0]
	view("GET", "/api/v1/monitoring/alarms?state=all&criticality=high&limit=50", "", 200, "AlarmPage")
	view("GET", "/api/v1/monitoring/alarms?state=bogus", "", 422, "")
	view("GET", "/api/v1/monitoring/alarms/"+open.ID, "", 200, "AlarmDetail")
	view("POST", "/api/v1/monitoring/alarms/"+open.ID+"/acknowledge", `{"revision":"`+open.Revision+`"}`, 403, "")
	op("POST", "/api/v1/monitoring/alarms/"+open.ID+"/acknowledge", `{"revision":"`+open.Revision+`"}`, 200, "AlarmDetail")
	op("POST", "/api/v1/monitoring/alarms/"+open.ID+"/acknowledge", `{"revision":"`+open.Revision+`"}`, 412, "")
	// №253: «Подтверждена» — логин, а не user_id
	for _, x := range page("open").Items {
		if x.ID == open.ID && (x.AcknowledgedBy == nil || *x.AcknowledgedBy != "op55") {
			t.Fatalf("acknowledged by: %+v", x.AcknowledgedBy)
		}
	}
	if raw := view("GET", "/api/v1/monitoring/alarms/"+open.ID, "", 200, "AlarmDetail"); !strings.Contains(string(raw), `"acknowledged_by":"op55"`) {
		t.Fatalf("acknowledged by in detail: %s", raw)
	}
	view("GET", "/api/v1/monitoring/thresholds", "", 200, "ThresholdList")
	op("PUT", "/api/v1/monitoring/thresholds", `{"metric":"cpu_pct","scope_kind":"default","warn_value":70,"warn_minutes":15,"crit_value":85,"crit_minutes":15}`, 403, "")
	var saved monitoring.Threshold
	_ = json.Unmarshal(admin("PUT", "/api/v1/monitoring/thresholds", `{"metric":"cpu_pct","scope_kind":"default","warn_value":70,"warn_minutes":15,"crit_value":85,"crit_minutes":15}`, 200, "Threshold"), &saved)
	admin("PUT", "/api/v1/monitoring/thresholds", `{"metric":"cpu_pct","scope_kind":"default","warn_value":90,"crit_value":85}`, 422, "")
	admin("POST", "/api/v1/monitoring/thresholds/"+*saved.RuleID+"/retire", `{}`, 200, "")
	admin("PUT", "/api/v1/monitoring/settings", `{"probe_enabled":true,"probe_min_criticality":"any","revision":null}`, 200, "MonitoringSettings")

	// №268: порог на хост сильнее порога компонента; правила инцидентов — свои, по порядку, с областью и решением при закрытии
	admin("PUT", "/api/v1/monitoring/thresholds", `{"metric":"cpu_pct","scope_kind":"host","scope_id":"`+asset+`","warn_value":10,"warn_minutes":0,"crit_value":60,"crit_minutes":0}`, 200, "Threshold")
	admin("PUT", "/api/v1/monitoring/thresholds", `{"metric":"cpu_pct","scope_kind":"system","scope_id":"`+asset+`","crit_value":60}`, 404, "")
	inTx(func(tx pgx.Tx) error {
		eff, e := st.Effective(ctx, tx, tenant, asset)
		if e == nil && *eff["cpu_pct"].Crit != 60 {
			t.Fatalf("host threshold must win: %+v", eff["cpu_pct"])
		}
		return e
	})
	var rl app.IncidentRuleList
	rules := func() []monitoring.IncidentRule {
		rl = app.IncidentRuleList{}
		_ = json.Unmarshal(view("GET", "/api/v1/monitoring/incident-rules", "", 200, "IncidentRuleList"), &rl)
		return rl.Items
	}
	first := rules()[0]
	if first.Incidents30d != 1 {
		t.Fatalf("incidents of the rule: %+v", first)
	}
	put := func(r monitoring.IncidentRule, want int) {
		t.Helper()
		raw, _ := json.Marshal(r)
		admin("PUT", "/api/v1/monitoring/incident-rules", string(raw), want, "")
	}
	other := monitoring.IncidentRule{Name: "Любые предупреждения ERP", Enabled: true, Severity: "warn", Metrics: []string{"cpu_pct"}, MinCriticality: "any", Impact: 3, Urgency: 3, OnClose: "resolve", Assignee: "none",
		Objects: []monitoring.WindowObject{{Kind: "system", ID: system}}}
	op("PUT", "/api/v1/monitoring/incident-rules", `{}`, 403, "")
	put(other, 200)
	bad := other
	bad.Metrics = []string{"bogus"}
	put(bad, 422)
	first.Enabled = false
	put(first, 200)
	put(first, 412) // ревизия устарела
	list := rules()
	admin("PUT", "/api/v1/monitoring/incident-rules/order", `{"rule_ids":["`+list[1].ID+`","`+list[0].ID+`"]}`, 200, "")
	admin("PUT", "/api/v1/monitoring/incident-rules/order", `{"rule_ids":["`+list[1].ID+`"]}`, 409, "")
	if rl := rules(); len(rl) != 2 || rl[0].Name != other.Name || rl[0].Objects[0].Name != "ERP" || rl[1].Enabled {
		t.Fatalf("rules order: %+v", rl)
	}
	exec("UPDATE itsm.change_windows SET starts_at=now()-interval '2 days',ends_at=now()-interval '1 day' WHERE ticket_id=$1", ch)
	send(4, 0, true)
	send(5, 30, true) // предупреждение, не авария
	if c, l, e := f.registry.MonitoringIncidents(ctx, tenant); e != nil || c != 1 || l != 0 {
		t.Fatalf("own rule: created=%d linked=%d %v %+v", c, l, e, page("open").Items)
	}
	send(6, 0, true)
	var state string
	_ = f.pool.QueryRow(ctx, "SELECT state FROM itsm.tickets WHERE title LIKE 'Тревога: ЦП > 10 %'").Scan(&state)
	if state != "resolved" {
		t.Fatal("incident must be resolved with its last alarm", state)
	}
	admin("POST", "/api/v1/monitoring/incident-rules/"+list[1].ID+"/retire", `{}`, 200, "")
	if rl := rules(); len(rl) != 1 {
		t.Fatalf("retired: %+v", rl)
	}
	for _, x := range func() []monitoring.Threshold {
		var tl app.ThresholdList
		_ = json.Unmarshal(view("GET", "/api/v1/monitoring/thresholds", "", 200, "ThresholdList"), &tl)
		return tl.Items
	}() {
		if x.ScopeKind == "host" {
			admin("POST", "/api/v1/monitoring/thresholds/"+*x.RuleID+"/retire", `{}`, 200, "")
		}
	}

	// макет 60: окно обслуживания на систему — авария подавлена (без уведомления и цвета); снятие окна её отпускает
	exec("UPDATE itsm.change_windows SET starts_at=now()-interval '2 days',ends_at=now()-interval '1 day' WHERE ticket_id=$1", ch)
	send(7, 50, true)
	if page("open").Total != 0 {
		t.Fatal("alarm must close before the window test")
	}
	ts := func(d time.Duration) string { return time.Now().UTC().Add(d).Format(time.RFC3339) }
	win := func(kind, repeat, objKind, objID string, from, to time.Duration) string {
		return `{"window_id":null,"kind":"` + kind + `","repeat":"` + repeat + `","starts_at":"` + ts(from) + `","ends_at":"` + ts(to) + `","objects":[{"kind":"` + objKind + `","id":"` + objID + `","name":""}],"revision":null}`
	}
	view("PUT", "/api/v1/monitoring/windows", win("maintenance", "once", "system", system, -time.Hour, time.Hour), 403, "")
	admin("PUT", "/api/v1/monitoring/windows", win("maintenance", "daily", "system", system, -time.Hour, 24*time.Hour), 422, "")
	admin("PUT", "/api/v1/monitoring/windows", win("maintenance", "once", "rack", system, -time.Hour, time.Hour), 404, "")
	var made struct {
		ID string `json:"window_id"`
	}
	_ = json.Unmarshal(admin("PUT", "/api/v1/monitoring/windows", win("maintenance", "once", "system", system, -time.Hour, time.Hour), 200, ""), &made)
	var wl monitoring.WindowList
	_ = json.Unmarshal(view("GET", "/api/v1/monitoring/windows", "", 200, "MonitoringWindowList"), &wl)
	if wl.Active != 1 || len(wl.Items) != 1 || wl.Items[0].Objects[0].Name != "ERP" || wl.Items[0].State != "active" {
		t.Fatalf("windows: %+v", wl)
	}
	before = events("alarm.opened.v1")
	send(8, 99, true)
	p = page("open")
	if p.Total != 1 || p.Items[0].Window == nil || p.Items[0].Window.Kind != "maintenance" || p.Counters.Suppressed != 1 || events("alarm.opened.v1") != before {
		t.Fatalf("maintenance window: %+v", p)
	}
	view("GET", "/api/v1/monitoring/alarms?state=open&view=suppressed&limit=50", "", 200, "AlarmPage")
	if _, e = f.registry.RecomputeRSMState(ctx, tenant); e != nil {
		t.Fatal(e)
	}
	_ = f.pool.QueryRow(ctx, "SELECT reasons::text FROM cmdb.host_states WHERE asset_uid=$1", asset).Scan(&reasons)
	if strings.Contains(reasons, "ALARM") {
		t.Fatal("maintenance alarm must not colour the host", reasons)
	}
	admin("POST", "/api/v1/monitoring/windows/"+made.ID+"/retire", `{}`, 200, "")
	inTx(func(tx pgx.Tx) error {
		n, e := st.ReleaseWindows(ctx, tx, tenant)
		if e == nil && n != 1 {
			t.Fatal("released", n)
		}
		return e
	})
	if p = page("open"); p.Counters.Suppressed != 0 || p.Items[0].Window != nil || events("alarm.opened.v1") != before+1 {
		t.Fatalf("released: %+v", p.Counters)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/monitoring/windows", "", 200, "MonitoringWindowList"), &wl)
	if len(wl.Items) != 0 || wl.Suppressed7d != 1 {
		t.Fatalf("after retire: %+v", wl)
	}
	// ежедневное окно тишины на хост: вчера 23:00–01:00 по «сейчас» → действует, до конца — около часа
	_ = json.Unmarshal(admin("PUT", "/api/v1/monitoring/windows", win("silence", "daily", "host", asset, -25*time.Hour, -23*time.Hour), 200, ""), &made)
	tx, _ = f.pool.Begin(ctx)
	aw, e := st.WindowAt(ctx, tx, tenant, asset, time.Now())
	tx.Rollback(ctx)
	if e != nil || aw == nil || aw.Kind != "silence" || aw.Until.Before(time.Now().Add(50*time.Minute)) || aw.Until.After(time.Now().Add(70*time.Minute)) {
		t.Fatalf("daily silence: %+v %v", aw, e)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/monitoring/windows", "", 200, "MonitoringWindowList"), &wl)
	if wl.Active != 1 || wl.Items[0].Repeat != "daily" {
		t.Fatalf("daily window list: %+v", wl)
	}
	// №248: тишина, начавшаяся после открытия тревоги, глушит и её — при следующем значении
	send(9, 99, true)
	if p = page("open"); p.Total != 1 || p.Items[0].Window == nil || p.Items[0].Window.Kind != "silence" || p.Items[0].SilencedUntil == nil {
		t.Fatalf("silence of an already open alarm: %+v", p.Items)
	}
	if p.Counters.Suppressed != 1 { // №279: тишина окна — тоже «подавлены окнами»
		t.Fatalf("silence window not counted: %+v", p.Counters)
	}
	// макет 61: «Хосты» — фильтр «С тревогами», сортировка по состоянию, поле monitor (тревога и окно) по контракту c54
	if _, e = f.registry.RecomputeHostRegistry(ctx, tenant); e != nil {
		t.Fatal(e)
	}
	c54doc, _ := os.ReadFile("../../contracts/c54-rsm.schema.json")
	c54 := jsonschema.NewCompiler()
	c54d, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(c54doc)))
	_ = c54.AddResource("urn:c54", c54d)
	hostPage, err := c54.Compile("urn:c54#/$defs/HostRegistryPage")
	if err != nil {
		t.Fatal(err)
	}
	hosts := func(q string) app.HostRegistryPage {
		t.Helper()
		raw := view("GET", "/api/v1/hosts?"+q, "", 200, "")
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if e := hostPage.Validate(inst); e != nil {
			t.Fatalf("hosts %s violates c54: %v\n%s", q, e, raw)
		}
		var p app.HostRegistryPage
		_ = json.Unmarshal(raw, &p)
		return p
	}
	sev := page("open").Items[0].Severity
	hp := hosts("alarm=open&sort=state&dir=desc")
	if hp.Total != 1 || hp.Items[0].AssetUID != asset || hp.Items[0].Monitor == nil || hp.Items[0].Monitor.Alarm == nil || hp.Items[0].Monitor.Alarm.Severity != sev ||
		hp.Items[0].Monitor.Window == nil || hp.Items[0].Monitor.Window.Kind != "silence" {
		t.Fatalf("hosts with alarms: %+v", hp)
	}
	otherSev := map[string]string{"crit": "warn", "warn": "crit"}[sev]
	if hp = hosts("alarm=" + otherSev); hp.Total != 0 {
		t.Fatalf("alarm=%s: %+v", otherSev, hp)
	}
	if hp = hosts("sort=state&dir=desc&limit=100"); len(hp.Items) == 0 || hp.Items[0].AssetUID != asset {
		t.Fatalf("sort by state: %+v", hp.Items)
	}
	view("GET", "/api/v1/hosts?alarm=bogus", "", 422, "")
	// №246: «Показать в «Хостах»» из «Мониторинга» — список хостов
	if hp = hosts("asset=" + asset + "," + identifier.New()); hp.Total != 1 || hp.Items[0].AssetUID != asset {
		t.Fatalf("asset filter: %+v", hp)
	}
	if hp = hosts("asset=" + identifier.New()); hp.Total != 0 {
		t.Fatalf("asset filter, other host: %+v", hp)
	}
	view("GET", "/api/v1/hosts?asset=bogus", "", 422, "")
	view("GET", "/api/v1/hosts/facets?field=os&asset="+asset, "", 200, "")
	// №248: «Снять» тишину — тревога снова активна
	admin("POST", "/api/v1/monitoring/windows/"+made.ID+"/retire", `{}`, 200, "")
	if p = page("open"); p.Total != 1 || p.Items[0].Window != nil || p.Items[0].SilencedUntil != nil {
		t.Fatalf("after silence retired: %+v", p.Items)
	}
	var released int // №279: снятие окна видно в истории тревоги
	if e := f.pool.QueryRow(ctx, "SELECT count(*) FROM monitoring.alarm_events WHERE alarm_id=$1 AND kind='released' AND detail='окно тишины снято'", p.Items[0].ID).Scan(&released); e != nil || released != 1 || p.Counters.Suppressed != 0 {
		t.Fatalf("silence removal in history: %d %v %+v", released, e, p.Counters)
	}
	// №292: у хоста без имени в окнах и правилах — адрес, а не идентификатор
	unnamed, name := identifier.New(), ""
	exec("ALTER TABLE assets.assets DISABLE TRIGGER USER")
	exec("INSERT INTO assets.assets(tenant_id,asset_uid,site_id,scope_id) VALUES($1,$2,$3,$4)", tenant, unnamed, siteID, scopeID)
	exec("ALTER TABLE assets.assets ENABLE TRIGGER USER")
	exec("INSERT INTO cmdb.host_registry(tenant_id,asset_uid,site_id,name,name_key,ip,created_at,computed_at) VALUES($1,$2,$3,'','','10.0.0.77',now(),now())", tenant, unnamed, siteID)
	if e := f.pool.QueryRow(ctx, "SELECT monitoring.object_name($1,'host',$2)", tenant, unnamed).Scan(&name); e != nil || name != "10.0.0.77" {
		t.Fatalf("unnamed host in windows: %q %v", name, e)
	}
	view("GET", "/api/v1/monitoring/alarms/"+p.Items[0].ID, "", 200, "AlarmDetail") // №294: ответ с «released» проходит контракт
}

func itsmCreate(ctx context.Context, f *registryFixture, in itsm.Input) (string, error) {
	tx, e := f.pool.Begin(ctx)
	if e != nil {
		return "", e
	}
	defer tx.Rollback(ctx)
	d, e := itsm.Store{}.Create(ctx, tx, tenant, "test", in)
	if e != nil {
		return "", e
	}
	return d.ID, tx.Commit(ctx)
}
