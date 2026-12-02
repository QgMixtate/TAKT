package contracts

import (
	"encoding/json"
	"errors"
	"math"
	"regexp"
	"time"
)

// C55 — метрики хоста (contracts/c55-metrics.schema.json): пакет агента, подпись его ключом с префиксом
// MetricsSignaturePrefix; collector проверяет подпись и пересылает центру как есть. Отдельно от C03.

const MetricsSignaturePrefix = "SURVEYSCAN-METRICS-V1\n"

type MinAvgMax struct {
	Min float64 `json:"min"`
	Avg float64 `json:"avg"`
	Max float64 `json:"max"`
}

type DiskUsage struct {
	Mount   string  `json:"mount"`
	UsedPct float64 `json:"used_pct"`
	TotalGB float64 `json:"total_gb"`
}

type ServiceState struct {
	Name    string `json:"name"`
	Running bool   `json:"running"`
}

type MetricsPoint struct {
	WindowEnd     time.Time      `json:"window_end"`
	WindowSeconds int            `json:"window_seconds"`
	CPU           *MinAvgMax     `json:"cpu_pct"`
	Memory        *MinAvgMax     `json:"memory_pct"`
	MemoryTotalMB *float64       `json:"memory_total_mb"`
	Disks         []DiskUsage    `json:"disks"`
	NetInBps      *float64       `json:"net_in_bps"`
	NetOutBps     *float64       `json:"net_out_bps"`
	Uptime        *int64         `json:"uptime_seconds"`
	Services      []ServiceState `json:"services"`
}

type MetricsOrigin struct {
	SourceID     string `json:"source_id"`
	SourceKind   string `json:"source_kind"`
	GenerationID string `json:"generation_id"`
}

type MetricsBatch struct {
	Major   int            `json:"major"`
	BatchID string         `json:"batch_id"`
	Tenant  string         `json:"tenant_id"`
	Origin  MetricsOrigin  `json:"origin"`
	SentAt  time.Time      `json:"sent_at"`
	Points  []MetricsPoint `json:"points"`
}

type SignedMetricsBatch struct {
	Payload   json.RawMessage `json:"payload"`
	Digest    string          `json:"payload_sha256"`
	KeyID     string          `json:"key_id"`
	Signature string          `json:"signature"`
}

type MetricsResult struct {
	BatchID  string  `json:"batch_id"`
	Accepted int     `json:"accepted"`
	Stored   bool    `json:"stored"`
	Reason   *string `json:"reason"`
}

var metricsUUID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func pct(v float64) bool { return v >= 0 && v <= 100 && !math.IsNaN(v) }
func nonneg(v *float64) bool {
	return v == nil || (*v >= 0 && !math.IsNaN(*v) && !math.IsInf(*v, 0))
}

// Check — те же ограничения, что в c55-metrics.schema.json (MetricsBatch), плюс время окон: не старше 14 суток и не
// позже now+5 мин (агент копит не больше 24 окон при недоступности центра).
func (b MetricsBatch) Check(now time.Time) error {
	bad := errors.New("metrics batch invalid")
	if b.Major != 1 || !metricsUUID.MatchString(b.BatchID) || !metricsUUID.MatchString(b.Tenant) || !metricsUUID.MatchString(b.Origin.SourceID) ||
		!metricsUUID.MatchString(b.Origin.GenerationID) || b.Origin.SourceKind != "agent" || b.SentAt.IsZero() || len(b.Points) == 0 || len(b.Points) > 24 {
		return bad
	}
	for _, p := range b.Points {
		if p.WindowSeconds < 60 || p.WindowSeconds > 3600 || p.WindowEnd.Before(now.Add(-14*24*time.Hour)) || p.WindowEnd.After(now.Add(5*time.Minute)) {
			return bad
		}
		for _, m := range []*MinAvgMax{p.CPU, p.Memory} {
			if m != nil && (!pct(m.Min) || !pct(m.Avg) || !pct(m.Max)) {
				return bad
			}
		}
		if !nonneg(p.MemoryTotalMB) || !nonneg(p.NetInBps) || !nonneg(p.NetOutBps) || (p.Uptime != nil && *p.Uptime < 0) ||
			p.Disks == nil || p.Services == nil || len(p.Disks) > 32 || len(p.Services) > 64 {
			return bad
		}
		for _, d := range p.Disks {
			if d.Mount == "" || len(d.Mount) > 256 || !pct(d.UsedPct) || !nonneg(&d.TotalGB) {
				return bad
			}
		}
		for _, s := range p.Services {
			if s.Name == "" || len(s.Name) > 256 {
				return bad
			}
		}
	}
	return nil
}

// C55.02 ч. 3 — доступность ping/TCP: collector своей площадки получает адреса и шлёт результаты, подписанные своим
// ключом с префиксом ProbesSignaturePrefix (c55-metrics: ProbeTargets, ProbeBatch, SignedProbeBatch).
const ProbesSignaturePrefix = "SURVEYSCAN-PROBES-V1\n"

type ProbeTarget struct {
	AssetUID string `json:"asset_uid"`
	Address  string `json:"address"`
}

type ProbeTargets struct {
	IntervalSeconds int           `json:"interval_seconds"`
	Items           []ProbeTarget `json:"items"`
}

type ProbeResult struct {
	AssetUID  string `json:"asset_uid"`
	Address   string `json:"address"`
	Reachable bool   `json:"reachable"`
	Method    string `json:"method"` // icmp | tcp | none
}

type ProbeBatch struct {
	Major      int           `json:"major"`
	BatchID    string        `json:"batch_id"`
	Tenant     string        `json:"tenant_id"`
	Source     string        `json:"source_id"`
	Generation string        `json:"generation_id"`
	ProbedAt   time.Time     `json:"probed_at"`
	Results    []ProbeResult `json:"results"`
}

type ProbeBatchResult struct {
	BatchID  string `json:"batch_id"`
	Accepted int    `json:"accepted"`
}

// Check — ограничения пакета проб (как в схеме): до 5000 результатов, время — не старше 10 мин и не в будущем.
func (b ProbeBatch) Check(now time.Time) error {
	bad := errors.New("probe batch invalid")
	if b.Major != 1 || !metricsUUID.MatchString(b.BatchID) || !metricsUUID.MatchString(b.Tenant) || !metricsUUID.MatchString(b.Source) || !metricsUUID.MatchString(b.Generation) ||
		b.ProbedAt.Before(now.Add(-10*time.Minute)) || b.ProbedAt.After(now.Add(2*time.Minute)) || len(b.Results) > 5000 || b.Results == nil {
		return bad
	}
	for _, r := range b.Results {
		if !metricsUUID.MatchString(r.AssetUID) || r.Address == "" || len(r.Address) > 64 || (r.Method != "icmp" && r.Method != "tcp" && r.Method != "none") || r.Reachable != (r.Method != "none") {
			return bad
		}
	}
	return nil
}
