//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/tsdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C55.01: пакет метрик агента — подпись ключом источника-агента (не portable), право по сертификату, актив агента по
// source_records; без хранилища или актива пакет принят и отброшен; запись в VictoriaMetrics и ряды для графиков.
func TestC55MetricsIngestAndHostSeries(t *testing.T) {
	f := registrySetup(t)
	machine, _ := machineService(t, f)
	f.registry.Machine = &app.MachineAPI{Sources: machine}
	agentID, agentGen, keyID, collectorSource, collectorID := identifier.New(), identifier.New(), identifier.New(), identifier.New(), identifier.New()
	fp := strings.Repeat("ab", 32)
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", []any{tenant, collectorSource, siteID, identifier.New()}},
		{"INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", []any{tenant, collectorID, collectorSource}},
		{"INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'agent',$3,'active',$4)", []any{tenant, agentID, siteID, agentGen}},
		{"INSERT INTO sources.agents(tenant_id,agent_id,source_id,collector_id,acquisition) VALUES($1,$2,$3,$4,'agent')", []any{tenant, identifier.New(), agentID, collectorID}},
		{"INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", []any{fp, tenant, agentID, agentGen}},
		{"INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", []any{tenant, agentID, agentGen, keyID, scopeID, []byte(f.key.Public().(ed25519.PublicKey))}},
	} {
		if _, e := f.pool.Exec(f.ctx, q.sql, q.args...); e != nil {
			t.Fatal(q.sql, e)
		}
	}
	batch := func(source, gen string, end time.Time) contracts.MetricsBatch {
		up := int64(7200)
		mem, rx := 8192.0, 1200.0
		return contracts.MetricsBatch{Major: 1, BatchID: identifier.New(), Tenant: tenant, Origin: contracts.MetricsOrigin{SourceID: source, SourceKind: "agent", GenerationID: gen}, SentAt: time.Now().UTC(),
			Points: []contracts.MetricsPoint{{WindowEnd: end, WindowSeconds: 300, CPU: &contracts.MinAvgMax{Min: 5, Avg: 37.5, Max: 91}, Memory: &contracts.MinAvgMax{Min: 60, Avg: 61, Max: 62},
				MemoryTotalMB: &mem, Disks: []contracts.DiskUsage{{Mount: "/", UsedPct: 93, TotalGB: 50}}, NetInBps: &rx, NetOutBps: &rx, Uptime: &up, Services: []contracts.ServiceState{{Name: "nginx", Running: false}}}}}
	}
	sign := func(b contracts.MetricsBatch, prefix string) []byte {
		payload, _ := json.Marshal(b)
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		raw, _ := json.Marshal(contracts.SignedMetricsBatch{Payload: payload, Digest: hex.EncodeToString(sum[:]), KeyID: keyID, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, append([]byte(prefix), canonical...)))})
		return raw
	}
	end := time.Now().UTC().Truncate(5 * time.Minute)
	// хранилище не настроено — принят, не сохранён
	res, e := f.registry.SubmitMetrics(f.ctx, fp, sign(batch(agentID, agentGen, end), contracts.MetricsSignaturePrefix))
	if e != nil || res.Stored || res.Reason == nil || *res.Reason != "not_configured" {
		t.Fatalf("not configured: %+v %v", res, e)
	}
	var mu sync.Mutex
	var imported, lastAsset string
	lastCPU := end
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/import/prometheus":
			b, _ := io.ReadAll(r.Body)
			mu.Lock()
			imported += string(b)
			mu.Unlock()
			w.WriteHeader(204)
		case "/api/v1/query_range":
			q := r.URL.Query().Get("query")
			if !strings.Contains(q, `asset="`) || !strings.Contains(q, `tenant="`+tenant+`"`) || !strings.HasSuffix(q, "keep_metric_names") {
				http.Error(w, "bad", 400)
				return
			}
			ts := float64(end.Unix())
			body := `{"status":"success","data":{"resultType":"matrix","result":[]}}`
			switch {
			case strings.HasPrefix(q, "avg_over_time"):
				body = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"__name__":"takt_cpu_pct_avg"},"values":[[` + jsonNum(ts) + `,"37.5"]]},{"metric":{"__name__":"takt_disk_used_pct","mount":"/"},"values":[[` + jsonNum(ts) + `,"93"]]}]}}`
			case strings.HasPrefix(q, "max_over_time"):
				body = `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"__name__":"takt_cpu_pct_max"},"values":[[` + jsonNum(ts) + `,"91"]]}]}}`
			}
			_, _ = w.Write([]byte(body))
		case "/api/v1/query":
			q := r.URL.Query().Get("query")
			body := `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"__name__":"takt_memory_total_mb"},"value":[1,"8192"]},{"metric":{"__name__":"takt_service_up","service":"nginx"},"value":[1,"0"]}]}}`
			mu.Lock()
			la, lc := lastAsset, lastCPU
			mu.Unlock()
			switch {
			case strings.HasPrefix(q, "max by (asset) (tlast_over_time(") && strings.Contains(q, `tenant="`+tenant+`"`) && la != "":
				body = `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"asset":"` + la + `"},"value":[1,"` + jsonNum(float64(lc.Unix())) + `"]}]}}`
			case strings.HasPrefix(q, "max by (asset)") || strings.HasPrefix(q, "count by (asset)"):
				body = `{"status":"success","data":{"resultType":"vector","result":[]}}`
			}
			if strings.HasPrefix(q, "max(tlast_over_time") {
				body = `{"status":"success","data":{"resultType":"vector","result":[{"metric":{},"value":[1,"` + jsonNum(float64(end.Unix())) + `"]}]}}`
			}
			_, _ = w.Write([]byte(body))
		case "/metrics":
			_, _ = w.Write([]byte("vm_data_size_bytes{type=\"storage/big\"} 2048\nflag{name=\"retentionPeriod\", value=\"395d\"} 1\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer vm.Close()
	f.registry.Metrics = &tsdb.Client{URL: vm.URL}
	// у агента ещё нет актива
	if res, e = f.registry.SubmitMetrics(f.ctx, fp, sign(batch(agentID, agentGen, end), contracts.MetricsSignaturePrefix)); e != nil || res.Stored || *res.Reason != "no_asset" {
		t.Fatalf("no asset: %+v %v", res, e)
	}
	// наблюдение агента создаёт актив и запись источника
	o := f.observation("1")
	o.Origin = contracts.Origin{SourceID: agentID, SourceKind: "agent", GenerationID: agentGen}
	payload, _ := json.Marshal(o)
	canonical, _ := wire.Canonical(payload)
	sum := sha256.Sum256(canonical)
	raw, _ := json.Marshal(contracts.SignedObservation{Payload: payload, Digest: hex.EncodeToString(sum[:]), KeyID: keyID, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(f.key, append([]byte("SURVEYSCAN-OBSERVATION-V1\n"), canonical...)))})
	if _, e = f.registry.Ingest(f.ctx, tenant, agentID, raw); e != nil {
		t.Fatal("agent observation", e)
	}
	var asset string
	if e = f.pool.QueryRow(f.ctx, "SELECT asset_uid::text FROM assets.source_records WHERE source_id=$1 AND resolution_state='resolved'", agentID).Scan(&asset); e != nil {
		t.Fatal(e)
	}
	if res, e = f.registry.SubmitMetrics(f.ctx, fp, sign(batch(agentID, agentGen, end), contracts.MetricsSignaturePrefix)); e != nil || !res.Stored || res.Accepted != 1 {
		t.Fatalf("stored: %+v %v", res, e)
	}
	for _, want := range []string{`takt_cpu_pct_avg{asset="` + asset + `",tenant="` + tenant + `"} 37.5`, `takt_disk_used_pct{asset="` + asset + `",mount="/",tenant="` + tenant + `"} 93`, `takt_service_up{asset="` + asset + `",service="nginx",tenant="` + tenant + `"} 0`} {
		if !strings.Contains(imported, want) {
			t.Fatalf("import lacks %q:\n%s", want, imported)
		}
	}
	// отказы: чужая подпись (префикс heartbeat), неизвестный сертификат, источник portable, окно старше 14 суток
	if _, e = f.registry.SubmitMetrics(f.ctx, fp, sign(batch(agentID, agentGen, end), "SURVEYSCAN-HEARTBEAT-V1\n")); !errors.Is(e, domain.Invalid) {
		t.Fatal("wrong signature domain", e)
	}
	if _, e = f.registry.SubmitMetrics(f.ctx, strings.Repeat("cd", 32), sign(batch(agentID, agentGen, end), contracts.MetricsSignaturePrefix)); !errors.Is(e, domain.Unauthorized) {
		t.Fatal("unknown certificate", e)
	}
	if _, e = f.registry.SubmitMetrics(f.ctx, fp, sign(batch(sourceID, generationID, end), contracts.MetricsSignaturePrefix)); !errors.Is(e, domain.Unauthorized) {
		t.Fatal("other source", e)
	}
	if _, e = f.registry.SubmitMetrics(f.ctx, fp, sign(batch(agentID, agentGen, end.Add(-15*24*time.Hour)), contracts.MetricsSignaturePrefix)); !errors.Is(e, domain.Invalid) {
		t.Fatal("stale window", e)
	}
	// ряды для графиков — по контракту HostMetrics
	out, e := f.registry.HostMetrics(f.ctx, f.identity, asset, "24h", time.Now())
	if e != nil || !out.Configured || out.StepSeconds != 300 || len(out.Series) != 3 || out.LastPointAt == nil || !out.LastPointAt.Equal(end) || out.MemoryTotalMB == nil || len(out.Services) != 1 || out.Services[0].Running {
		t.Fatalf("host metrics %+v %v", out, e)
	}
	if out.Series[0].Metric != "cpu_pct" || out.Series[0].Stat != "avg" || out.Series[2].Metric != "disk_used_pct" || out.Series[2].Label != "/" {
		t.Fatalf("series order %+v", out.Series)
	}
	if len(out.Limits) != 5 || out.Limits[0].Metric != "cpu_pct" || out.Limits[0].Warn == nil { // №273: действующие пороги хоста
		t.Fatalf("limits %+v", out.Limits)
	}
	doc, _ := os.ReadFile("../../contracts/c55-metrics.schema.json")
	c := jsonschema.NewCompiler()
	d, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
	_ = c.AddResource("urn:c55", d)
	sch, err := c.Compile("urn:c55#/$defs/HostMetrics")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(out)
	inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(body)))
	if err = sch.Validate(inst); err != nil {
		t.Fatalf("HostMetrics violates c55: %v\n%s", err, body)
	}
	if _, e = f.registry.HostMetrics(f.ctx, f.identity, identifier.New(), "24h", time.Now()); !errors.Is(e, domain.NotFound) {
		t.Fatal("unknown asset", e)
	}
	// макет 58 «Обзор»: агент с метриками за 10 минут не молчит; без метрик час — молчит, связи с центром нет
	ovSch, err := c.Compile("urn:c55#/$defs/MonitoringOverview")
	if err != nil {
		t.Fatal(err)
	}
	overview := func(now time.Time) app.MonitoringOverview {
		t.Helper()
		ov, e := f.registry.MonitoringOverview(f.ctx, f.identity, now)
		if e != nil {
			t.Fatal("overview", e)
		}
		body, _ := json.Marshal(ov)
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(body)))
		if err := ovSch.Validate(inst); err != nil {
			t.Fatalf("MonitoringOverview violates c55: %v\n%s", err, body)
		}
		return ov
	}
	mu.Lock()
	lastAsset = asset
	mu.Unlock()
	ov := overview(end.Add(2 * time.Minute))
	if !ov.MetricsConfigured || ov.Agents.Total != 1 || ov.Agents.Silent == nil || *ov.Agents.Silent != 0 || ov.Monitored != 1 || ov.Storage == nil || *ov.Storage.SizeBytes != 2048 || *ov.Storage.Retention != "395d" || ov.MetricsHost == nil {
		t.Fatalf("overview fresh %+v", ov)
	}
	ov = overview(end.Add(time.Hour))
	if *ov.Agents.Silent != 1 || ov.Agents.NoContact != 1 || len(ov.Agents.Items) != 1 || ov.Agents.Items[0].AssetUID != asset || ov.Agents.Items[0].LastMetricAt == nil || !ov.Agents.Items[0].LastMetricAt.Equal(end) {
		t.Fatalf("overview silent %+v", ov.Agents)
	}
	f.registry.Metrics = nil
	if ov = overview(end.Add(time.Hour)); ov.MetricsConfigured || ov.Agents.Silent != nil || ov.Storage != nil || ov.Agents.Total != 1 {
		t.Fatalf("overview without storage %+v", ov)
	}
}

func jsonNum(v float64) string { b, _ := json.Marshal(v); return string(b) }

// C55.01: те же запросы на настоящем VictoriaMetrics (CI поднимает контейнер; SURVEYSCAN_TEST_VM_URL) — синтаксис
// MetricsQL (keep_metric_names, tlast_over_time) и экранирование меток проверяются сервером, а не заглушкой.
func TestC55MetricsRealVictoriaMetrics(t *testing.T) {
	url := os.Getenv("SURVEYSCAN_TEST_VM_URL")
	if url == "" {
		if os.Getenv("SURVEYSCAN_REQUIRE_VM") == "1" {
			t.Fatal("SURVEYSCAN_TEST_VM_URL is required")
		}
		t.Skip("VictoriaMetrics is not available")
	}
	f := registrySetup(t)
	f.ingest(t, f.observation("1"))
	var asset string
	if e := f.pool.QueryRow(f.ctx, "SELECT asset_uid::text FROM assets.assets WHERE tenant_id=$1 LIMIT 1", tenant).Scan(&asset); e != nil {
		t.Fatal(e)
	}
	f.registry.Metrics = &tsdb.Client{URL: url}
	end := time.Now().UTC().Truncate(5 * time.Minute).Add(-5 * time.Minute)
	up := int64(100)
	mem := 4096.0
	b := contracts.MetricsBatch{Points: []contracts.MetricsPoint{}}
	for i := 0; i < 3; i++ {
		b.Points = append(b.Points, contracts.MetricsPoint{WindowEnd: end.Add(-time.Duration(2-i) * 5 * time.Minute), WindowSeconds: 300, CPU: &contracts.MinAvgMax{Min: 1, Avg: 10 * float64(i+1), Max: 99},
			MemoryTotalMB: &mem, Uptime: &up, Disks: []contracts.DiskUsage{{Mount: `C:\ "data"`, UsedPct: 50, TotalGB: 1}}, Services: []contracts.ServiceState{{Name: "sshd", Running: true}}})
	}
	if e := f.registry.Metrics.Write(f.ctx, app.MetricsSamples(tenant, asset, b)); e != nil {
		t.Fatal(e)
	}
	if resp, e := http.Get(url + "/internal/force_flush"); e == nil {
		resp.Body.Close()
	}
	var out app.HostMetrics
	var e error
	for i := 0; i < 40; i++ {
		if out, e = f.registry.HostMetrics(f.ctx, f.identity, asset, "1h", time.Now()); e == nil && len(out.Series) >= 4 && out.LastPointAt != nil {
			break
		}
		time.Sleep(250 * time.Millisecond)
	}
	if e != nil || len(out.Series) < 4 || out.LastPointAt == nil || !out.LastPointAt.Equal(end) || out.MemoryTotalMB == nil || *out.MemoryTotalMB != 4096 || len(out.Services) != 1 || !out.Services[0].Running {
		t.Fatalf("real VictoriaMetrics: %+v %v", out, e)
	}
	var disk *app.MetricSeries
	for i, s := range out.Series {
		if s.Metric == "disk_used_pct" {
			disk = &out.Series[i]
		}
	}
	if disk == nil || disk.Label != `C:\ "data"` || len(disk.Points) == 0 {
		t.Fatalf("disk series with escaped mount: %+v", out.Series)
	}
	// макет 58: запросы «Обзора» (max by/tlast_over_time, count_over_time) и /metrics настоящего VictoriaMetrics
	if ov, e := f.registry.MonitoringOverview(f.ctx, f.identity, time.Now()); e != nil || ov.Agents.Silent == nil || ov.Storage == nil || ov.Storage.SizeBytes == nil {
		t.Fatalf("real overview %+v %v", ov, e)
	}
}
