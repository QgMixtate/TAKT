package app

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/monitoring"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/tsdb"
)

// C55.02 ч. 3 — доступность ping/TCP: collector площадки берёт адреса (POST /api/v1/machine/probe-targets) и раз в
// минуту присылает подписанные результаты (POST /api/v1/machine/probe-results). Центр открывает и закрывает тревогу
// «нет ответа» по порогу unreachable и пишет доступность в VictoriaMetrics (takt_reachable).

const probeInterval = 60

func (r *Registry) probeMachine(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.PeerCertificates) == 0 {
		access.APIError(w, 401, "AUTHENTICATION_REQUIRED")
		return
	}
	if kind, _, e := mime.ParseMediaType(req.Header.Get("Content-Type")); e != nil || kind != "application/json" || req.URL.RawQuery != "" {
		access.APIError(w, 400, "INVALID_JSON")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, 4<<20))
	if e != nil {
		access.APIError(w, 413, "PAYLOAD_TOO_LARGE")
		return
	}
	if r.Machine == nil || r.Machine.Sources == nil || r.Pool == nil {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	fp := pki.Fingerprint(req.TLS.PeerCertificates[0])
	var out any
	if req.URL.Path == "/api/v1/machine/probe-targets" {
		out, e = r.ProbeTargets(ctx, fp)
	} else {
		out, e = r.SubmitProbes(ctx, fp, raw, time.Now())
	}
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

// ProbeTargets — адреса хостов площадки collector по фильтру настроек (выключено — пустой список).
func (r *Registry) ProbeTargets(ctx context.Context, fp string) (contracts.ProbeTargets, error) {
	out := contracts.ProbeTargets{IntervalSeconds: probeInterval, Items: []contracts.ProbeTarget{}}
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	actor, e := r.Machine.Sources.CollectorActor(ctx, tx, fp)
	if e != nil {
		return out, e
	}
	s, e := r.Monitoring.Settings(ctx, tx, actor.Tenant)
	if e != nil || !s.ProbeEnabled {
		return out, e
	}
	list, e := r.Monitoring.ProbeTargets(ctx, tx, actor.Tenant, actor.Site, s.ProbeMinCriticality)
	if e != nil {
		return out, e
	}
	scope, e := r.Machine.Sources.ProbeScope(ctx, tx, actor.Tenant, actor.Source)
	if e != nil {
		return out, e
	}
	for _, t := range list {
		if a, err := netip.ParseAddr(t.Address); err == nil && !a.IsLoopback() && !a.IsUnspecified() && sources.InProbeScope(scope, a) {
			out.Items = append(out.Items, contracts.ProbeTarget{AssetUID: t.AssetUID, Address: a.String()})
		}
	}
	return out, tx.Commit(ctx)
}

// SubmitProbes — подпись collector, результаты только по хостам его площадки из текущего списка; тревога «нет ответа»
// и доступность в VictoriaMetrics.
func (r *Registry) SubmitProbes(ctx context.Context, fp string, raw []byte, now time.Time) (contracts.ProbeBatchResult, error) {
	var out contracts.ProbeBatchResult
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	payload, actor, e := r.Machine.Sources.VerifyProbeBatch(ctx, tx, fp, raw)
	if e != nil {
		return out, e
	}
	var b contracts.ProbeBatch
	if e = sources.Strict(payload, &b); e != nil || b.Check(now) != nil {
		return out, domain.Invalid
	}
	out.BatchID = b.BatchID
	s, e := r.Monitoring.Settings(ctx, tx, actor.Tenant)
	if e != nil {
		return out, e
	}
	allowed := map[string]bool{}
	if s.ProbeEnabled {
		list, e := r.Monitoring.ProbeTargets(ctx, tx, actor.Tenant, actor.Site, s.ProbeMinCriticality)
		if e != nil {
			return out, e
		}
		scope, e := r.Machine.Sources.ProbeScope(ctx, tx, actor.Tenant, actor.Source)
		if e != nil {
			return out, e
		}
		for _, t := range list {
			if a, err := netip.ParseAddr(t.Address); err == nil && sources.InProbeScope(scope, a) {
				allowed[t.AssetUID] = true
			}
		}
	}
	if _, e = r.Monitoring.CloseStaleUnreachable(ctx, tx, actor.Tenant, now.Add(-15*time.Minute)); e != nil {
		return out, e
	}
	samples := []tsdb.Sample{}
	for _, res := range b.Results {
		if !allowed[res.AssetUID] {
			continue
		}
		th, e := r.Monitoring.Effective(ctx, tx, actor.Tenant, res.AssetUID)
		if e != nil {
			return out, e
		}
		v := 1.0
		if res.Reachable {
			v = 0
		}
		changes, e := r.Monitoring.Observe(ctx, tx, actor.Tenant, res.AssetUID, []monitoring.Sample{{Metric: "unreachable", Value: v, At: b.ProbedAt, Window: probeInterval * time.Second}}, th)
		if e != nil {
			return out, e
		}
		if e = r.commentClosed(ctx, tx, actor.Tenant, changes); e != nil {
			return out, e
		}
		samples = append(samples, tsdb.Sample{Name: "takt_reachable", Labels: map[string]string{"tenant": actor.Tenant, "asset": res.AssetUID}, At: b.ProbedAt, Value: 1 - v})
		out.Accepted++
	}
	if e = tx.Commit(ctx); e != nil {
		return out, e
	}
	if r.Metrics.Configured() && len(samples) > 0 {
		_ = r.Metrics.Write(ctx, samples) // доступность на графике — без повтора: тревоги уже записаны
	}
	return out, nil
}
