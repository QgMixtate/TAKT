package app

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/monitoring"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/tsdb"
	"github.com/jackc/pgx/v5"
)

// C55.01 — метрики хоста (contracts/c55-metrics.schema.json): приём пакетов агента (напрямую или через collector) и
// ряды для графиков вкладки «Мониторинг» карточки хоста. Хранение — VictoriaMetrics (Registry.Metrics, metrics_url).

// metricsMachine — POST /api/v1/machine/metrics.
func (r *Registry) metricsMachine(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.PeerCertificates) == 0 {
		access.APIError(w, 401, "AUTHENTICATION_REQUIRED")
		return
	}
	if req.URL.RawQuery != "" {
		access.APIError(w, 400, "INVALID_QUERY")
		return
	}
	if kind, _, e := mime.ParseMediaType(req.Header.Get("Content-Type")); e != nil || kind != "application/json" {
		access.APIError(w, 400, "INVALID_JSON")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, 1<<20))
	if e != nil {
		access.APIError(w, 413, "PAYLOAD_TOO_LARGE")
		return
	}
	if r.Machine == nil || r.Machine.Sources == nil || r.Pool == nil {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	out, e := r.SubmitMetrics(ctx, pki.Fingerprint(req.TLS.PeerCertificates[0]), raw)
	if e != nil {
		switch {
		case errors.Is(e, domain.Invalid):
			access.APIError(w, 400, "SCHEMA_INVALID")
		case errors.Is(e, domain.Unauthorized):
			access.APIError(w, 403, "SOURCE_NOT_AUTHORIZED")
		default:
			access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		}
		return
	}
	registryJSON(w, out)
}

// SubmitMetrics — проверка подписи и права источника, поиск актива агента, запись в VictoriaMetrics. Без хранилища или
// без сопоставленного актива пакет принимается и отбрасывается (stored=false, reason) — агент не копит его повторно.
func (r *Registry) SubmitMetrics(ctx context.Context, fp string, raw []byte) (contracts.MetricsResult, error) {
	var out contracts.MetricsResult
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	b, e := r.Machine.Sources.VerifyMetricsBatch(ctx, tx, fp, raw, time.Now())
	if e != nil {
		return out, e
	}
	out.BatchID = b.BatchID
	var asset string
	e = tx.QueryRow(ctx, `SELECT r.asset_uid::text FROM assets.source_records r JOIN assets.assets a ON a.tenant_id=r.tenant_id AND a.asset_uid=r.asset_uid AND a.retired_at IS NULL
WHERE r.tenant_id=$1 AND r.source_id=$2 AND r.resolution_state='resolved' ORDER BY r.revision DESC LIMIT 1`, b.Tenant, b.Origin.SourceID).Scan(&asset)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return out, e
	}
	if e = tx.Commit(ctx); e != nil {
		return out, e
	}
	reason := ""
	switch {
	case !r.Metrics.Configured():
		reason = "not_configured"
	case asset == "":
		reason = "no_asset"
	}
	if reason != "" {
		out.Reason = &reason
		return out, nil
	}
	samples := MetricsSamples(b.Tenant, asset, b)
	if e = r.Metrics.Write(ctx, samples); e != nil {
		return out, e
	}
	if e = r.evaluateMetrics(ctx, b.Tenant, asset, b); e != nil {
		return out, e
	}
	out.Accepted, out.Stored = len(b.Points), true
	return out, nil
}

// evaluateMetrics — C55.02: окна пакета по порогам хоста → нарушения и тревоги (одна транзакция на пакет).
func (r *Registry) evaluateMetrics(ctx context.Context, tenant, asset string, b contracts.MetricsBatch) error {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	th, e := r.Monitoring.Effective(ctx, tx, tenant, asset)
	if e != nil {
		return e
	}
	changes, e := r.Monitoring.Observe(ctx, tx, tenant, asset, MonitoringSamples(b), th)
	if e != nil {
		return e
	}
	if e = r.commentClosed(ctx, tx, tenant, changes); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// MonitoringSamples — значения для порогов: ЦП и память — среднее окна, диск — заполнение тома, служба — 1, если остановлена.
func MonitoringSamples(b contracts.MetricsBatch) []monitoring.Sample {
	points := append([]contracts.MetricsPoint(nil), b.Points...)
	sort.Slice(points, func(i, j int) bool { return points[i].WindowEnd.Before(points[j].WindowEnd) })
	out := []monitoring.Sample{}
	for _, p := range points {
		w := time.Duration(p.WindowSeconds) * time.Second
		if p.CPU != nil {
			out = append(out, monitoring.Sample{Metric: "cpu_pct", Value: p.CPU.Avg, At: p.WindowEnd, Window: w})
		}
		if p.Memory != nil {
			out = append(out, monitoring.Sample{Metric: "memory_pct", Value: p.Memory.Avg, At: p.WindowEnd, Window: w})
		}
		for _, d := range p.Disks {
			out = append(out, monitoring.Sample{Metric: "disk_used_pct", Label: d.Mount, Value: d.UsedPct, At: p.WindowEnd, Window: w})
		}
		for _, s := range p.Services {
			v := 0.0
			if !s.Running {
				v = 1
			}
			out = append(out, monitoring.Sample{Metric: "service_down", Label: s.Name, Value: v, At: p.WindowEnd, Window: w})
		}
	}
	return out
}

// MetricsSamples — точки пакета в ряды VictoriaMetrics (метки tenant и asset; диск — mount, служба — service).
func MetricsSamples(tenant, asset string, b contracts.MetricsBatch) []tsdb.Sample {
	out := []tsdb.Sample{}
	base := map[string]string{"tenant": tenant, "asset": asset}
	add := func(name string, at time.Time, v float64, extra ...string) {
		l := base
		if len(extra) == 2 {
			l = map[string]string{"tenant": tenant, "asset": asset, extra[0]: extra[1]}
		}
		out = append(out, tsdb.Sample{Name: name, Labels: l, At: at, Value: v})
	}
	for _, p := range b.Points {
		at := p.WindowEnd
		for _, m := range []struct {
			name string
			v    *contracts.MinAvgMax
		}{{"takt_cpu_pct", p.CPU}, {"takt_memory_pct", p.Memory}} {
			if m.v != nil {
				add(m.name+"_min", at, m.v.Min)
				add(m.name+"_avg", at, m.v.Avg)
				add(m.name+"_max", at, m.v.Max)
			}
		}
		for _, m := range []struct {
			name string
			v    *float64
		}{{"takt_memory_total_mb", p.MemoryTotalMB}, {"takt_net_in_bps", p.NetInBps}, {"takt_net_out_bps", p.NetOutBps}} {
			if m.v != nil {
				add(m.name, at, *m.v)
			}
		}
		if p.Uptime != nil {
			add("takt_uptime_seconds", at, float64(*p.Uptime))
		}
		for _, d := range p.Disks {
			add("takt_disk_used_pct", at, d.UsedPct, "mount", d.Mount)
			add("takt_disk_total_gb", at, d.TotalGB, "mount", d.Mount)
		}
		for _, s := range p.Services {
			v := 0.0
			if s.Running {
				v = 1
			}
			add("takt_service_up", at, v, "service", s.Name)
		}
	}
	return out
}

// MetricSeries и HostMetrics — ответ GET /api/v1/assets/{uid}/metrics (c55 HostMetrics).
type MetricSeries struct {
	Metric string       `json:"metric"`
	Stat   string       `json:"stat"`
	Label  string       `json:"label"`
	Points [][2]float64 `json:"points"`
}

type HostMetrics struct {
	AssetUID      string                   `json:"asset_uid"`
	Configured    bool                     `json:"configured"`
	Range         string                   `json:"range"`
	StepSeconds   int                      `json:"step_seconds"`
	LastPointAt   *time.Time               `json:"last_point_at"`
	MemoryTotalMB *float64                 `json:"memory_total_mb"`
	Series        []MetricSeries           `json:"series"`
	Services      []contracts.ServiceState `json:"services"`
	Availability  *HostAvailability        `json:"availability"`
	Limits        []MetricLimit            `json:"limits"`
}

// MetricLimit — действующий порог хоста с учётом самой узкой области (№273).
type MetricLimit struct {
	Metric string   `json:"metric"`
	Warn   *float64 `json:"warn_value"`
	Crit   *float64 `json:"crit_value"`
}

// HostAvailability — доступность ping/TCP с collector (C55.02 ч. 3): последняя проверка и доля за 24 ч.
type HostAvailability struct {
	LastAt    time.Time `json:"last_at"`
	Reachable bool      `json:"reachable"`
	Pct24h    *float64  `json:"pct_24h"`
}

// metricRanges — глубина и шаг графика: не больше ~400 точек на ряд.
var metricRanges = map[string]struct{ span, step time.Duration }{
	"1h": {time.Hour, 5 * time.Minute}, "24h": {24 * time.Hour, 5 * time.Minute}, "7d": {7 * 24 * time.Hour, 30 * time.Minute},
	"30d": {30 * 24 * time.Hour, 2 * time.Hour}, "13mo": {395 * 24 * time.Hour, 24 * time.Hour},
}

// metricNames — имя ряда VictoriaMetrics → метрика и статистика контракта.
var metricNames = map[string][2]string{
	"takt_cpu_pct_min": {"cpu_pct", "min"}, "takt_cpu_pct_avg": {"cpu_pct", "avg"}, "takt_cpu_pct_max": {"cpu_pct", "max"},
	"takt_memory_pct_min": {"memory_pct", "min"}, "takt_memory_pct_avg": {"memory_pct", "avg"}, "takt_memory_pct_max": {"memory_pct", "max"},
	"takt_disk_used_pct": {"disk_used_pct", "avg"}, "takt_net_in_bps": {"net_in_bps", "avg"}, "takt_net_out_bps": {"net_out_bps", "avg"},
	"takt_uptime_seconds": {"uptime_seconds", "value"},
}

func (r *Registry) HostMetrics(ctx context.Context, id accessport.Identity, uid, rng string, now time.Time) (HostMetrics, error) {
	out := HostMetrics{AssetUID: uid, Range: rng, Series: []MetricSeries{}, Services: []contracts.ServiceState{}, Limits: []MetricLimit{}}
	spec, ok := metricRanges[rng]
	if !identifier.Valid(uid) {
		return out, domain.NotFound
	}
	if !ok {
		return out, domain.Invalid
	}
	out.StepSeconds = int(spec.step.Seconds())
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	if _, e = r.Assets.Get(ctx, tx, id.TenantID, uid); e != nil {
		return out, e
	}
	limits, e := r.Monitoring.Effective(ctx, tx, id.TenantID, uid)
	if e != nil {
		return out, e
	}
	for _, t := range limits {
		out.Limits = append(out.Limits, MetricLimit{t.Metric, t.Warn, t.Crit})
	}
	sort.Slice(out.Limits, func(i, j int) bool { return out.Limits[i].Metric < out.Limits[j].Metric })
	_ = tx.Rollback(ctx)
	if !r.Metrics.Configured() {
		return out, nil
	}
	out.Configured = true
	labels := map[string]string{"tenant": id.TenantID, "asset": uid}
	win := "[" + strconv.Itoa(out.StepSeconds) + "s]"
	start := now.Add(-spec.span)
	for _, q := range []struct{ fn, re string }{
		{"avg_over_time", "takt_(cpu|memory)_pct_avg|takt_disk_used_pct|takt_net_(in|out)_bps"},
		{"max_over_time", "takt_(cpu|memory)_pct_max|takt_uptime_seconds"},
		{"min_over_time", "takt_(cpu|memory)_pct_min"},
	} {
		sel, e := tsdb.Match(q.re, labels)
		if e != nil {
			return out, e
		}
		series, e := r.Metrics.QueryRange(ctx, q.fn+"("+sel+win+") keep_metric_names", start, now, spec.step)
		if e != nil {
			return out, e
		}
		for _, s := range series {
			// keep_metric_names (MetricsQL): *_over_time сохраняет __name__ ряда
			m, ok := metricNames[s.Labels["__name__"]]
			if !ok {
				continue
			}
			label := s.Labels["mount"]
			out.Series = append(out.Series, MetricSeries{Metric: m[0], Stat: m[1], Label: label, Points: s.Points})
		}
	}
	sort.Slice(out.Series, func(i, j int) bool {
		a, b := out.Series[i], out.Series[j]
		if a.Metric != b.Metric {
			return a.Metric < b.Metric
		}
		if a.Stat != b.Stat {
			return a.Stat < b.Stat
		}
		return a.Label < b.Label
	})
	sel, e := tsdb.Match("takt_memory_total_mb|takt_service_up|takt_cpu_pct_avg|takt_uptime_seconds", labels)
	if e != nil {
		return out, e
	}
	last, e := r.Metrics.Query(ctx, "last_over_time("+sel+"[1h]) keep_metric_names", now)
	if e != nil {
		return out, e
	}
	stamp, e := r.Metrics.Query(ctx, "max(tlast_over_time("+sel+"[14d]))", now)
	if e != nil {
		return out, e
	}
	if len(stamp) == 1 {
		t := time.Unix(int64(stamp[0].Points[0][1]), 0).UTC()
		out.LastPointAt = &t
	}
	for _, s := range last {
		v := s.Points[0][1]
		switch s.Labels["__name__"] {
		case "takt_memory_total_mb":
			out.MemoryTotalMB = &v
		case "takt_service_up":
			if n := s.Labels["service"]; n != "" && len(out.Services) < 64 {
				out.Services = append(out.Services, contracts.ServiceState{Name: n, Running: v >= 1})
			}
		}
	}
	sort.Slice(out.Services, func(i, j int) bool { return out.Services[i].Name < out.Services[j].Name })
	reach, e := tsdb.Selector("takt_reachable", labels)
	if e != nil {
		return out, e
	}
	lastAt, e := r.Metrics.Query(ctx, "tlast_over_time("+reach+"[10m])", now)
	if e != nil {
		return out, e
	}
	if len(lastAt) == 1 {
		a := HostAvailability{LastAt: time.Unix(int64(lastAt[0].Points[0][1]), 0).UTC()}
		if v, e := r.Metrics.Query(ctx, "last_over_time("+reach+"[10m])", now); e == nil && len(v) == 1 {
			a.Reachable = v[0].Points[0][1] >= 1
		}
		if v, e := r.Metrics.Query(ctx, "avg_over_time("+reach+"[24h])", now); e == nil && len(v) == 1 {
			p := v[0].Points[0][1] * 100
			a.Pct24h = &p
		}
		out.Availability = &a
	}
	return out, nil
}

func (r *Registry) metricsHandlers(h map[string]rsmRoute) {
	h["GET /api/v1/assets/{asset_uid}/metrics"] = rsmRoute{"assets:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q, ok := queryOnly(w, req, "range")
		if !ok {
			return
		}
		rng := q.Get("range")
		if rng == "" {
			rng = "24h"
		}
		if _, ok := metricRanges[rng]; !ok {
			access.APIError(w, 400, "INVALID_QUERY")
			return
		}
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		out, e := r.HostMetrics(ctx, id, req.PathValue("asset_uid"), rng, time.Now())
		if e != nil {
			if errors.Is(e, tsdb.ErrNotConfigured) || strings.HasPrefix(e.Error(), "tsdb:") {
				access.APIError(w, 503, "METRICS_UNAVAILABLE")
				return
			}
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, out)
	})}
}
