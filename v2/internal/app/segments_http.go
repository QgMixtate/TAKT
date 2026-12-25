package app

import (
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/telemetry"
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

// l2Machine — C58.09: отчёт L2 устройства (цель SNMP collector) — mTLS + подпись SURVEYSCAN-L2-V1.
func (m *MachineAPI) l2Machine(w http.ResponseWriter, req *http.Request) {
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
	raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, 8<<20))
	if e != nil {
		access.APIError(w, 413, "PAYLOAD_TOO_LARGE")
		return
	}
	if m.Sources == nil || m.Sources.Pool == nil {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	out, e := m.Sources.SubmitL2(ctx, pki.Fingerprint(req.TLS.PeerCertificates[0]), raw, time.Now())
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
			v, ok := queryOnly(w, req, "site", "collector", "origin", "state", "stale", "credential", "q", "sort", "order", "offset", "limit")
			if !ok {
				return
			}
			offset, limit, ok := offsetLimit(w, v)
			if !ok {
				return
			}
			stale, ok1 := boolParam(v, "stale")
			desc, ok2 := orderParam(v)
			q := sources.SegmentQuery{Site: v.Get("site"), Collector: v.Get("collector"), Origin: v.Get("origin"), State: v.Get("state"), Q: v.Get("q"), Credential: v.Get("credential"), Stale: stale,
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
		// C58.06: коллекторы для «Обнаружения» и «Площадок» (имя, адрес, связь, сегменты, новые устройства)
		"GET /api/v1/collectors": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v, ok := queryOnly(w, req, "site", "q", "online", "sort", "order", "offset", "limit")
			if !ok {
				return
			}
			offset, limit, ok := offsetLimit(w, v)
			if !ok {
				return
			}
			desc, ok2 := orderParam(v)
			q := sources.CollectorQuery{Site: v.Get("site"), Q: v.Get("q"), Online: v.Get("online"), Sort: v.Get("sort"), Desc: desc, Offset: offset, Limit: limit}
			if !ok2 || !sources.ValidCollectorQuery(q) {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, total, e := src51.Collectors(ctx, tx, id.TenantID, q)
				return map[string]any{"items": items, "total": total}, e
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
		// C58.03: «Сканировать сейчас» — адрес, диапазон или подсеть внутри сегмента (оператор)
		"POST /api/v1/discovery/scan": {"jobs:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body sources.ScanInput
			if !readOperationBody(w, req, &body) {
				return
			}
			// «собрать подробно» ставит цели сбора — как и групповое «Собрать подробно», только администратор
			permission := "jobs:write"
			if body.Collect {
				permission = "sources:admin"
			}
			r.discoveryDo(w, req, http.StatusAccepted, permission, func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				out, e := src51.ScanNow(ctx, tx, id.TenantID, id.UserID, body)
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.scan_requested", "discovery_run", out.Run)
				}
				return out, e
			})
		})},
		// «Обнаружить всё» — все активные сегменты организации, площадки или collector
		"POST /api/v1/discovery/scan-all": {"jobs:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body sources.ScanAllInput
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusAccepted, "jobs:write", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				out, e := src51.ScanAll(ctx, tx, id.TenantID, id.UserID, body)
				if e == nil {
					kind, ref := "tenant", id.TenantID
					if body.Collector != "" {
						kind, ref = "collector", body.Collector
					} else if body.Site != "" {
						kind, ref = "site", body.Site
					}
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.scan_all_requested", kind, ref)
				}
				return out, e
			})
		})},
		"GET /api/v1/discovery/site-schedules": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v, ok := queryOnly(w, req, "site")
			if !ok {
				return
			}
			if s := v.Get("site"); s != "" && !identifier.Valid(s) {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, e := src51.SiteSchedules(ctx, tx, id.TenantID, v.Get("site"))
				return map[string]any{"items": items}, e
			})
		})},
		"PUT /api/v1/discovery/site-schedules/{site_id}": {"jobs:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body sources.SiteScheduleInput
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "jobs:write", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				out, e := src51.SetSiteSchedule(ctx, tx, id.TenantID, id.UserID, req.PathValue("site_id"), body)
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.site_schedule_changed", "site", out.Site)
				}
				return out, e
			})
		})},
		// ход обнаружений по всем сегментам
		"GET /api/v1/discovery/runs": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v, ok := queryOnly(w, req, "site", "collector", "network", "state", "trigger", "since", "sort", "order", "offset", "limit")
			if !ok {
				return
			}
			offset, limit, ok := offsetLimit(w, v)
			if !ok {
				return
			}
			desc, ok2 := orderParam(v)
			q := sources.RunQuery{Site: v.Get("site"), Collector: v.Get("collector"), Network: v.Get("network"), State: v.Get("state"), Trigger: v.Get("trigger"),
				Sort: v.Get("sort"), Desc: desc, Offset: offset, Limit: limit}
			if s := v.Get("since"); s != "" {
				t, e := time.Parse(time.RFC3339, s)
				if e != nil {
					ok2 = false
				}
				q.Since = &t
			}
			if !ok2 || !sources.ValidRunQuery(q) {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, total, e := src51.Runs(ctx, tx, id.TenantID, q)
				return map[string]any{"items": items, "total": total}, e
			})
		})},
		// C58.04: «Обнаруженные устройства» — узлы всех сегментов с фильтрами
		"GET /api/v1/discovery/devices": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v, ok := queryOnly(w, req, "site", "collector", "network", "q", "kind", "disposition", "state", "port", "in_registry", "bound", "seen_from", "seen_to", "sort", "group", "auto", "order", "offset", "limit")
			if !ok {
				return
			}
			offset, limit, ok := offsetLimit(w, v)
			if !ok {
				return
			}
			desc, ok2 := orderParam(v)
			q := sources.DeviceQuery{Site: v.Get("site"), Collector: v.Get("collector"), Network: v.Get("network"), Q: v.Get("q"), Kind: v.Get("kind"), Disposition: v.Get("disposition"),
				State: v.Get("state"), InRegistry: v.Get("in_registry"), Bound: v.Get("bound"), Sort: v.Get("sort"), Group: v.Get("group"), Auto: v.Get("auto"), Desc: desc, Offset: offset, Limit: limit}
			if p := v.Get("port"); p != "" {
				n, e := strconv.Atoi(p)
				if e != nil || n < 1 {
					ok2 = false
				}
				q.Port = n
			}
			for k, dst := range map[string]**time.Time{"seen_from": &q.SeenFrom, "seen_to": &q.SeenTo} {
				if s := v.Get(k); s != "" {
					t, e := time.Parse(time.RFC3339, s)
					if e != nil {
						ok2 = false
					}
					*dst = &t
				}
			}
			if !ok2 || !sources.ValidDeviceQuery(q) {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, total, e := src51.Devices(ctx, tx, id.TenantID, q)
				return map[string]any{"items": items, "total": total}, e
			})
		})},
		// C58.08 (макет 32): сертификаты TLS, прочитанные collector при обнаружении
		"GET /api/v1/discovery/certificates": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v, ok := queryOnly(w, req, "view", "q", "until", "site", "issuer", "port", "sort", "order", "offset", "limit")
			if !ok {
				return
			}
			offset, limit, ok := offsetLimit(w, v)
			if !ok {
				return
			}
			desc, ok2 := orderParam(v)
			q := sources.CertQuery{View: v.Get("view"), Q: v.Get("q"), Site: v.Get("site"), Issuer: v.Get("issuer"), Sort: v.Get("sort"), Desc: desc, Offset: offset, Limit: limit}
			if p := v.Get("port"); p != "" {
				n, e := strconv.Atoi(p)
				if e != nil || n < 1 {
					ok2 = false
				}
				q.Port = n
			}
			if u := v.Get("until"); u != "" {
				t, e := time.Parse("2006-01-02", u)
				if e != nil {
					ok2 = false
				}
				t = t.Add(24*time.Hour - time.Second)
				q.Until = &t
			}
			if !ok2 || !sources.ValidCertQuery(q) {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, total, counters, e := src51.Certificates(ctx, tx, id.TenantID, q)
				return map[string]any{"items": items, "total": total, "counters": counters}, e
			})
		})},
		"GET /api/v1/discovery/certificates/{sha256}": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				return src51.Certificate(ctx, tx, id.TenantID, req.PathValue("sha256"))
			})
		})},
		"POST /api/v1/discovery/devices/ignore": {"jobs:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.deviceAction(w, req, "jobs:write", "discovery.devices_ignored", func(ctx context.Context, tx pgx.Tx, id accessport.Identity, b deviceActionBody) ([]sources.DeviceOutcome, error) {
				return src51.IgnoreDevices(ctx, tx, id.TenantID, id.UserID, b.Items, true, b.Reason)
			})
		})},
		"POST /api/v1/discovery/devices/unignore": {"jobs:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.deviceAction(w, req, "jobs:write", "discovery.devices_unignored", func(ctx context.Context, tx pgx.Tx, id accessport.Identity, b deviceActionBody) ([]sources.DeviceOutcome, error) {
				return src51.IgnoreDevices(ctx, tx, id.TenantID, id.UserID, b.Items, false, "")
			})
		})},
		// «Собрать подробно» — цели сбора группой (администратор, как и одиночная цель C51.03)
		"POST /api/v1/discovery/devices/collect": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.deviceAction(w, req, "sources:admin", "discovery.devices_collect", func(ctx context.Context, tx pgx.Tx, id accessport.Identity, b deviceActionBody) ([]sources.DeviceOutcome, error) {
				out, e := src51.CollectDevices(ctx, tx, id.TenantID, b.Items, sources.CollectInput{Kind: b.Kind, Credential: b.Credential, Interval: b.Interval})
				for _, o := range out {
					if e == nil && o.Target != nil {
						e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.target_created", "remote_target", *o.Target)
					}
				}
				return out, e
			})
		})},
		// «Взять в учёт» и «Привязать к системе/компоненту» (компонент — РСМ C54): актив создаёт наблюдение collector
		"POST /api/v1/discovery/devices/take": {"assets:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.deviceAction(w, req, "assets:write", "discovery.devices_taken", func(ctx context.Context, tx pgx.Tx, id accessport.Identity, b deviceActionBody) ([]sources.DeviceOutcome, error) {
				return r.takeDevices(ctx, tx, id, b.Items, b.Component, b.Fields)
			})
		})},
		// итоговый макет 04: «Взять в учёт» ВМ платформы — по адресу ВМ в заведённом сегменте (как узел обнаружения)
		"POST /api/v1/platforms/{instance_id}/take": {"assets:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Refs   []string          `json:"refs"`
				All    bool              `json:"all"`
				Fields map[string]string `json:"fields,omitempty"`
			}
			if !readOperationBody(w, req, &body) {
				return
			}
			if len(body.Refs) > 500 || (len(body.Refs) == 0) == !body.All {
				access.APIError(w, 422, "INVALID_INPUT")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "assets:write", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				return r.takePlatformVMs(ctx, tx, id, req.PathValue("instance_id"), body.Refs, body.All, body.Fields)
			})
		})},
		"POST /api/v1/discovery/devices/bind": {"assets:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.deviceAction(w, req, "assets:write", "discovery.devices_bound", func(ctx context.Context, tx pgx.Tx, id accessport.Identity, b deviceActionBody) ([]sources.DeviceOutcome, error) {
				if b.Component == "" {
					return nil, domain.Invalid
				}
				return r.takeDevices(ctx, tx, id, b.Items, b.Component, b.Fields)
			})
		})},
		"PUT /api/v1/discovery/credentials/{credential_id}/scope": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				Revision string `json:"revision"`
				sources.CredentialScope
			}
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				cid := req.PathValue("credential_id")
				if e := src51.SetCredentialScope(ctx, tx, id.TenantID, cid, body.Revision, body.CredentialScope); e != nil {
					return nil, e
				}
				if e := r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.credential_scope_changed", "collect_credential", cid); e != nil {
					return nil, e
				}
				if _, e := src51.RetryAutoCollect(ctx, tx, id.TenantID, nil); e != nil {
					return nil, e
				}
				return src51.Credential(ctx, tx, id.TenantID, cid)
			})
		})},
	}
}

type deviceActionBody struct {
	Items      []sources.DeviceRef `json:"items"`
	Reason     string              `json:"reason,omitempty"`
	Kind       string              `json:"kind,omitempty"`
	Credential string              `json:"credential_id,omitempty"`
	Interval   int                 `json:"interval_seconds,omitempty"`
	Component  string              `json:"component_id,omitempty"`
	Fields     map[string]string   `json:"fields,omitempty"` // «Взять в учёт»: field_id → значение поля актива
}

// deviceAction — групповое действие над найденными узлами: итог по каждому, одна запись аудита на действие.
func (r *Registry) deviceAction(w http.ResponseWriter, req *http.Request, permission, action string, fn func(context.Context, pgx.Tx, accessport.Identity, deviceActionBody) ([]sources.DeviceOutcome, error)) {
	var body deviceActionBody
	if !readOperationBody(w, req, &body) {
		return
	}
	if !sources.ValidRefs(body.Items) {
		access.APIError(w, 422, "INVALID_INPUT")
		return
	}
	r.discoveryDo(w, req, http.StatusOK, permission, func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
		items, e := fn(ctx, tx, id, body)
		if e != nil {
			return nil, e
		}
		done := 0
		for _, o := range items {
			if o.Result == "done" {
				done++
			}
		}
		if done > 0 {
			if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "discovery_devices", identifier.New()); e != nil {
				return nil, e
			}
		}
		return map[string]any{"items": items, "done": done}, nil
	})
}

// takeDevices — «Взять в учёт» с необязательной привязкой к компоненту: уже известный реестру узел привязывается сразу,
// новый — после наблюдения collector (TakeObserved → discoveryTaken).
func (r *Registry) takeDevices(ctx context.Context, tx pgx.Tx, id accessport.Identity, items []sources.DeviceRef, component string, fields map[string]string) ([]sources.DeviceOutcome, error) {
	if component != "" {
		var alive bool
		if !identifier.Valid(component) {
			return nil, domain.Invalid
		}
		if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM cmdb.components WHERE tenant_id=$1 AND component_id=$2 AND retired_at IS NULL)", id.TenantID, component).Scan(&alive); e != nil {
			return nil, e
		}
		if !alive {
			return nil, domain.Invalid
		}
	}
	out, e := src51.TakeDevices(ctx, tx, id.TenantID, id.UserID, items, component)
	if e != nil {
		return nil, e
	}
	done, fresh := 0, false // обязательные поля спрашиваются только у новых хостов
	for _, o := range out {
		if o.Result == "done" {
			done++
			fresh = fresh || o.Asset == nil
		}
	}
	if fields, e = r.CMDB.TakeFieldValues(ctx, tx, id.TenantID, done, fresh, fields); e != nil {
		return nil, e
	}
	for _, o := range out {
		if len(fields) == 0 || o.Result != "done" {
			continue
		}
		if o.Asset != nil {
			e = r.CMDB.SetFieldValues(ctx, tx, id.TenantID, "host", *o.Asset, id.UserID, fields)
		} else {
			e = r.CMDB.HoldFieldValues(ctx, tx, id.TenantID, o.Network, o.IP, id.UserID, fields)
		}
		if e != nil {
			return nil, e
		}
	}
	if component == "" {
		return out, nil
	}
	for i, o := range out {
		if o.Asset == nil {
			continue
		}
		if _, e = r.CMDB.Bind(ctx, tx, id.TenantID, id.UserID, component, *o.Asset, "manual", false); e != nil && !errors.Is(e, domain.Conflict) {
			return nil, e
		}
		out[i].Code = "BOUND"
	}
	return out, nil
}

// discoveryTaken — центр принял наблюдение collector о взятом в учёт узле: отметить и привязать к компоненту.
// Ошибки не отменяют приём наблюдения (оно уже записано), только журналируются.
func (r *Registry) discoveryTaken(ctx context.Context, o contracts.Observation, asset *string) {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return
	}
	defer tx.Rollback(ctx)
	component, e := src51.TakeObserved(ctx, tx, o.TenantID, o.Origin.SourceID, o.Record.LocalID, asset)
	if e == nil && component != nil && asset != nil {
		if _, e = r.CMDB.Bind(ctx, tx, o.TenantID, "collector:"+o.Origin.SourceID, *component, *asset, "manual", false); errors.Is(e, domain.Conflict) {
			e = nil
		}
	}
	if e == nil && asset != nil {
		e = r.Audit.Record(ctx, tx, o.TenantID, "collector:"+o.Origin.SourceID, "discovery.device_taken", "asset", *asset)
	}
	if network, ip, ok := sources.ParseTakeLocalID(o.Record.LocalID); e == nil && ok && asset != nil {
		// поле удалили или номер заняли, пока ждали наблюдения, — хост остаётся в учёте, значения не ставятся
		if inner, x := tx.Begin(ctx); x == nil {
			if x = r.CMDB.ReleaseFieldValues(ctx, inner, o.TenantID, network, ip, *asset); x == nil {
				x = inner.Commit(ctx)
			}
			if x != nil {
				inner.Rollback(ctx)
				telemetry.Log(os.Stderr, "registry", "take_field_values_failed")
			}
		}
	}
	if e == nil {
		e = tx.Commit(ctx)
	}
	if e != nil {
		telemetry.Log(os.Stderr, "registry", "discovery_take_mark_failed")
	}
}

// takeMachine — collector забирает узлы, которые нужно оформить наблюдением («Взять в учёт»).
func (m *MachineAPI) takeMachine(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), 20*time.Second)
	defer cancel()
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.PeerCertificates) == 0 {
		access.APIError(w, 401, "AUTHENTICATION_REQUIRED")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, 1024))
	if e != nil || string(raw) != "{}" || req.URL.RawQuery != "" {
		access.APIError(w, 400, "INVALID_JSON")
		return
	}
	if m.Sources == nil || m.Sources.Pool == nil {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	items, e := m.Sources.TakeJobs(ctx, pki.Fingerprint(req.TLS.PeerCertificates[0]))
	if e != nil {
		m.fail(w, e)
		return
	}
	registryJSON(w, map[string]any{"items": items})
}
