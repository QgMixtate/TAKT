package app

import (
	"context"
	"io"
	"mime"
	"net/http"
	"net/url"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
)

// C58.02 — сегменты площадки из отчётов сетей collector (contracts/c58-networks.schema.json):
// POST /api/v1/machine/networks — отчёт collector (mTLS + подпись); GET /api/v1/segments — сегменты с фильтрами;
// GET /api/v1/segments/proposals — «найдены, включить?»; accept/reject — администратор, в аудит;
// GET /api/v1/collectors/{collector_id}/networks — что collector сообщил последним (интерфейсы, маршруты, соседи).

func (m *MachineAPI) networksMachine(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), 20*time.Second)
	defer cancel()
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.PeerCertificates) == 0 {
		access.APIError(w, 401, "AUTHENTICATION_REQUIRED")
		return
	}
	if kind, _, e := mime.ParseMediaType(req.Header.Get("Content-Type")); e != nil || kind != "application/json" || req.URL.RawQuery != "" {
		access.APIError(w, 400, "INVALID_JSON")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, 2<<20))
	if e != nil {
		access.APIError(w, 413, "PAYLOAD_TOO_LARGE")
		return
	}
	if m.Sources == nil || m.Sources.Pool == nil {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	out, e := m.Sources.SubmitNetworks(ctx, pki.Fingerprint(req.TLS.PeerCertificates[0]), raw, time.Now())
	if e != nil {
		m.fail(w, e)
		return
	}
	registryJSON(w, out)
}

type SegmentPage struct {
	Items []sources.Segment `json:"items"`
	Total int               `json:"total"`
}

type ProposalPage struct {
	Items []sources.SegmentProposal `json:"items"`
	Total int                       `json:"total"`
}

func boolParam(v url.Values, k string) (bool, bool) {
	switch v.Get(k) {
	case "", "false":
		return false, true
	case "true":
		return true, true
	}
	return false, false
}

func orderParam(v url.Values) (bool, bool) {
	switch v.Get("order") {
	case "", "asc":
		return false, true
	case "desc":
		return true, true
	}
	return false, false
}

func (r *Registry) segmentHandlers() map[string]route51 {
	return map[string]route51{
		"GET /api/v1/segments": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v, ok := queryOnly(w, req, "site", "collector", "origin", "state", "stale", "q", "sort", "order", "offset", "limit")
			if !ok {
				return
			}
			offset, limit, ok := offsetLimit(w, v)
			if !ok {
				return
			}
			stale, ok1 := boolParam(v, "stale")
			desc, ok2 := orderParam(v)
			q := sources.SegmentQuery{Site: v.Get("site"), Collector: v.Get("collector"), Origin: v.Get("origin"), State: v.Get("state"), Q: v.Get("q"), Stale: stale,
				Sort: v.Get("sort"), Desc: desc, Offset: offset, Limit: limit}
			if !ok1 || !ok2 || !sources.ValidSegmentQuery(q) {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, total, e := src51.Segments(ctx, tx, id.TenantID, q)
				return SegmentPage{Items: items, Total: total}, e
			})
		})},
		"GET /api/v1/segments/proposals": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v, ok := queryOnly(w, req, "site", "collector", "reason", "state", "q", "sort", "order", "offset", "limit")
			if !ok {
				return
			}
			offset, limit, ok := offsetLimit(w, v)
			if !ok {
				return
			}
			desc, ok2 := orderParam(v)
			q := sources.ProposalQuery{Site: v.Get("site"), Collector: v.Get("collector"), Reason: v.Get("reason"), State: v.Get("state"), Q: v.Get("q"),
				Sort: v.Get("sort"), Desc: desc, Offset: offset, Limit: limit}
			if !ok2 || !sources.ValidProposalQuery(q) {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, total, e := src51.SegmentProposals(ctx, tx, id.TenantID, q)
				return ProposalPage{Items: items, Total: total}, e
			})
		})},
		"POST /api/v1/segments/proposals/{proposal_id}/accept": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body sources.AcceptInput
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				ids, e := src51.AcceptProposal(ctx, tx, id.TenantID, id.UserID, req.PathValue("proposal_id"), body)
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.segment_accepted", "segment_proposal", req.PathValue("proposal_id"))
				}
				return map[string]any{"network_ids": ids}, e
			})
		})},
		"POST /api/v1/segments/proposals/{proposal_id}/reject": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Revision string `json:"revision"`
			}
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				e := src51.RejectProposal(ctx, tx, id.TenantID, id.UserID, req.PathValue("proposal_id"), body.Revision)
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.segment_rejected", "segment_proposal", req.PathValue("proposal_id"))
				}
				return map[string]bool{"done": true}, e
			})
		})},
		"GET /api/v1/collectors/{collector_id}/networks": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				return src51.CollectorNetworks(ctx, tx, id.TenantID, req.PathValue("collector_id"))
			})
		})},
	}
}
