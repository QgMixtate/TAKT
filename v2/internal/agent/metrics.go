package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C55.01 — метрики хоста: замер раз в минуту, окно 5 мин (мин/сред/макс ЦП и памяти, последние значения дисков,
// скорость сети по счётчикам за окно), пакет подписывается ключом агента и уходит тем же путём, что heartbeat
// (collector площадки или центр). При недоступности копится не больше 24 окон (2 ч) в памяти; отказ по
// содержимому (4xx) — окна отбрасываются. Выключение — SURVEYSCAN_AGENT_METRICS=0.

// metricSample — один замер; nil — показатель на этой ОС недоступен.
type metricSample struct {
	At       time.Time
	CPU      *float64
	Memory   *float64
	MemoryMB *float64
	Disks    []contracts.DiskUsage
	NetRx    *uint64
	NetTx    *uint64
	Uptime   *int64
}

// sampler — источник замеров ОС; первый вызов CPU может вернуть nil (нужны два чтения счётчиков).
type sampler func() metricSample

type metricsWindow struct {
	samples []metricSample
	carry   *metricSample // последний замер прошлого окна — начало отсчёта счётчиков сети
	pending []contracts.MetricsPoint
}

func stats(values []float64) *contracts.MinAvgMax {
	if len(values) == 0 {
		return nil
	}
	m := contracts.MinAvgMax{Min: values[0], Max: values[0]}
	sum := 0.0
	for _, v := range values {
		m.Min, m.Max, sum = min(m.Min, v), max(m.Max, v), sum+v
	}
	m.Avg = sum / float64(len(values))
	return &m
}

func clampPct(v float64) float64 { return max(0, min(100, v)) }

// close — точка окна по накопленным замерам (end — граница окна).
func (w *metricsWindow) close(end time.Time, seconds int) (contracts.MetricsPoint, bool) {
	s := w.samples
	w.samples = nil
	if len(s) == 0 {
		return contracts.MetricsPoint{}, false
	}
	p := contracts.MetricsPoint{WindowEnd: end.UTC(), WindowSeconds: seconds, Disks: []contracts.DiskUsage{}, Services: []contracts.ServiceState{}}
	var cpu, mem []float64
	for _, x := range s {
		if x.CPU != nil {
			cpu = append(cpu, clampPct(*x.CPU))
		}
		if x.Memory != nil {
			mem = append(mem, clampPct(*x.Memory))
		}
	}
	p.CPU, p.Memory = stats(cpu), stats(mem)
	last := s[len(s)-1]
	p.MemoryTotalMB, p.Uptime = last.MemoryMB, last.Uptime
	if last.Disks != nil {
		p.Disks = last.Disks
		if len(p.Disks) > 32 {
			p.Disks = p.Disks[:32]
		}
	}
	rate := func(first, last *uint64, dt float64) *float64 {
		if first == nil || last == nil || dt <= 0 || *last < *first {
			return nil
		}
		v := float64(*last-*first) * 8 / dt
		return &v
	}
	first := s[0]
	if w.carry != nil {
		first = *w.carry
	}
	w.carry = &last
	dt := last.At.Sub(first.At).Seconds()
	p.NetInBps, p.NetOutBps = rate(first.NetRx, last.NetRx, dt), rate(first.NetTx, last.NetTx, dt)
	return p, true
}

func (w *metricsWindow) queue(p contracts.MetricsPoint) {
	w.pending = append(w.pending, p)
	if len(w.pending) > 24 {
		w.pending = w.pending[len(w.pending)-24:]
	}
}

// errMetricsRejected — центр отверг пакет по содержимому: повторять бессмысленно.
var errMetricsRejected = errors.New("metrics batch rejected")

// SendMetrics — подписанный пакет точек; результат центра (stored=false с причиной — не ошибка).
func (c *Client) SendMetrics(ctx context.Context, points []contracts.MetricsPoint) (contracts.MetricsResult, error) {
	var out contracts.MetricsResult
	b := contracts.MetricsBatch{Major: 1, BatchID: identifier.New(), Tenant: c.claims.Tenant, Origin: contracts.MetricsOrigin{SourceID: c.claims.Source, SourceKind: "agent", GenerationID: c.claims.Generation}, SentAt: time.Now().UTC(), Points: points}
	raw, e := json.Marshal(b)
	if e != nil {
		return out, e
	}
	canonical, e := wire.Canonical(raw)
	if e != nil {
		return out, e
	}
	sum := sha256.Sum256(canonical)
	body, e := json.Marshal(contracts.SignedMetricsBatch{Payload: raw, Digest: hex.EncodeToString(sum[:]), KeyID: c.claims.KeyID, Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.key, append([]byte(contracts.MetricsSignaturePrefix), canonical...)))})
	if e != nil {
		return out, e
	}
	code, resp, e := request(ctx, c.http, c.cfg.CollectorURL, "POST", "/api/v1/machine/metrics", body, "")
	if e != nil {
		return out, e
	}
	if code >= 400 && code < 500 {
		return out, errMetricsRejected
	}
	if code != 200 || json.Unmarshal(resp, &out) != nil || out.BatchID != b.BatchID {
		return out, errors.New("metrics not accepted")
	}
	return out, nil
}

type metricsSender func(ctx context.Context, points []contracts.MetricsPoint) (contracts.MetricsResult, error)

// runMetrics — замеры раз в minute, окно window; отправка по закрытию окна. Возвращается по ctx.
func runMetrics(ctx context.Context, sample sampler, send metricsSender, report func(string), minute, window time.Duration) {
	if sample == nil || os.Getenv("SURVEYSCAN_AGENT_METRICS") == "0" {
		return
	}
	var w metricsWindow
	next := time.Now().Truncate(window).Add(window)
	quietUntil := time.Time{}
	ticker := time.NewTicker(minute)
	defer ticker.Stop()
	w.samples = append(w.samples, sample())
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		now := time.Now()
		w.samples = append(w.samples, sample())
		if now.Before(next) {
			continue
		}
		if p, ok := w.close(next, max(60, int(window.Seconds()))); ok { // < 60 с — только в тестах
			w.queue(p)
		}
		next = now.Truncate(window).Add(window)
		if len(w.pending) == 0 || now.Before(quietUntil) {
			if now.Before(quietUntil) {
				w.pending = nil
			}
			continue
		}
		task, cancel := context.WithTimeout(ctx, 30*time.Second)
		res, e := send(task, w.pending)
		cancel()
		switch {
		case errors.Is(e, errMetricsRejected):
			w.pending = nil
			report("metrics_rejected")
		case e != nil:
			report("metrics_pending")
		case res.Reason != nil && *res.Reason == "not_configured":
			// мониторинг на центре не включён: не слать час
			w.pending = nil
			quietUntil = now.Add(time.Hour)
			report("metrics_not_configured")
		default:
			w.pending = nil
			if res.Stored {
				report("metrics_sent")
			} else {
				report("metrics_no_asset")
			}
		}
	}
}
