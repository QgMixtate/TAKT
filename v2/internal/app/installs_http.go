package app

import (
	"context"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/installers"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
)

// C58.05 «Установить агент» с collector (decisions/C58-collector-discovery.md, раздел 7): задания — администратор
// (sources:admin, аудит); collector по mTLS забирает задание (одноразовый код, секрет учётки «для установки» — в аудит),
// скачивает пакет агента из подписанного выпуска центра и сообщает итог.

func (r *Registry) installHandlers() map[string]route51 {
	return map[string]route51{
		"POST /api/v1/discovery/devices/install": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			r.deviceAction(w, req, "sources:admin", "discovery.agent_install_requested", func(ctx context.Context, tx pgx.Tx, id accessport.Identity, b deviceActionBody) ([]sources.DeviceOutcome, error) {
				return src51.InstallDevices(ctx, tx, id.TenantID, id.UserID, b.Items, sources.InstallInput{Kind: b.Kind, Credential: b.Credential})
			})
		})},
		"GET /api/v1/discovery/installs": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			v, ok := queryOnly(w, req, "site", "collector", "network", "state", "q", "sort", "order", "offset", "limit")
			if !ok {
				return
			}
			offset, limit, ok := offsetLimit(w, v)
			if !ok {
				return
			}
			desc, ok2 := orderParam(v)
			q := sources.InstallQuery{Site: v.Get("site"), Collector: v.Get("collector"), Network: v.Get("network"), State: v.Get("state"), Q: v.Get("q"), Sort: v.Get("sort"), Desc: desc, Offset: offset, Limit: limit}
			if !ok2 || !sources.ValidInstallQuery(q) {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, total, e := src51.Installs(ctx, tx, id.TenantID, q)
				return map[string]any{"items": items, "total": total}, e
			})
		})},
		"POST /api/v1/discovery/installs/{install_id}/cancel": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct{}
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				iid := req.PathValue("install_id")
				if e := src51.CancelInstall(ctx, tx, id.TenantID, iid); e != nil {
					return nil, e
				}
				return map[string]string{"install_id": iid, "state": "cancelled"}, r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "discovery.agent_install_cancelled", "agent_install", iid)
			})
		})},
	}
}

// installPackages — пакеты агента выпуска для установки с collector (Linux deb/rpm, Windows msi).
func (r *Registry) installPackages() []installers.File {
	out := []installers.File{}
	if r.Installers == nil {
		return out
	}
	for _, f := range r.Installers.Files {
		if f.Component == "agent" && (f.OS == "linux" && (f.Format == "deb" || f.Format == "rpm") || f.OS == "windows" && f.Format == "msi") {
			out = append(out, f)
		}
	}
	return out
}

// installMachine — collector: POST /api/v1/machine/agent-installs (взять задание), POST …/{id}/report (итог),
// GET /api/v1/machine/installers/{name} (пакет агента).
func (r *Registry) installMachine(w http.ResponseWriter, req *http.Request) {
	ctx, cancel := context.WithTimeout(req.Context(), 30*time.Second)
	defer cancel()
	if req.TLS == nil || len(req.TLS.VerifiedChains) == 0 || len(req.TLS.PeerCertificates) == 0 {
		access.APIError(w, 401, "AUTHENTICATION_REQUIRED")
		return
	}
	if r.Machine == nil || r.Machine.Sources == nil || r.Pool == nil || req.URL.RawQuery != "" {
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
		return
	}
	fp := pki.Fingerprint(req.TLS.PeerCertificates[0])
	if req.Method == http.MethodGet { // пакет агента
		tx, e := r.Pool.Begin(ctx)
		if e != nil {
			r.Machine.fail(w, e)
			return
		}
		defer tx.Rollback(ctx)
		actor, e := r.Machine.Sources.CollectorActor(ctx, tx, fp)
		if e != nil {
			r.Machine.fail(w, e)
			return
		}
		name := req.PathValue("name")
		allowed := false
		for _, f := range r.installPackages() {
			allowed = allowed || f.Name == name
		}
		if !allowed || r.Installers == nil {
			access.APIError(w, 404, "NOT_FOUND")
			return
		}
		body, f, e := r.Installers.Read(name)
		if e != nil {
			access.APIError(w, 409, "INSTALLER_INTEGRITY_FAILED")
			return
		}
		if e = r.Audit.Record(ctx, tx, actor.Tenant, "collector:"+actor.Source, "installer.downloaded", "installer", f.Name); e == nil {
			e = tx.Commit(ctx)
		}
		if e != nil {
			r.Machine.fail(w, e)
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(10 * time.Minute))
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("X-Installer-SHA256", f.SHA256)
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(200)
		_, _ = w.Write(body)
		return
	}
	if kind, _, e := mime.ParseMediaType(req.Header.Get("Content-Type")); e != nil || kind != "application/json" {
		access.APIError(w, 400, "INVALID_JSON")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, 4096))
	if e != nil {
		access.APIError(w, 413, "PAYLOAD_TOO_LARGE")
		return
	}
	if id := req.PathValue("install_id"); id != "" { // итог
		var body sources.InstallReport
		if sources.Strict(raw, &body) != nil {
			access.APIError(w, 400, "INVALID_JSON")
			return
		}
		tenant, source, e := r.Machine.Sources.ReportInstall(ctx, fp, id, body)
		if e == nil {
			tx, err := r.Pool.Begin(ctx)
			if err == nil {
				action := "discovery.agent_install_failed"
				if body.OK {
					action = "discovery.agent_installed"
				}
				if err = r.Audit.Record(ctx, tx, tenant, "collector:"+source, action, "agent_install", id); err == nil {
					err = tx.Commit(ctx)
				}
				tx.Rollback(ctx)
			}
			e = err
		}
		if e != nil {
			r.Machine.fail(w, e)
			return
		}
		registryJSON(w, map[string]bool{"done": true})
		return
	}
	if string(raw) != "{}" {
		access.APIError(w, 400, "INVALID_JSON")
		return
	}
	job, e := r.Machine.Sources.ClaimInstall(ctx, fp)
	if e != nil {
		r.Machine.fail(w, e)
		return
	}
	if job == nil {
		registryJSON(w, map[string]any{"job": nil})
		return
	}
	// секрет учётки — только сейчас и только этому collector; без хранилища секретов задание не выполнимо
	fail := func(problem string) {
		_, _, _ = r.Machine.Sources.ReportInstall(ctx, fp, job.ID, sources.InstallReport{Step: "claimed", Problem: problem})
		access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
	}
	if r.Secrets == nil {
		fail("secret_store_unavailable")
		return
	}
	stored, ok, e := r.Secrets.Get(ctx, job.Tenant, sources.CredentialSecretKey(job.Credential))
	var secret CollectSecret
	if e != nil || !ok || json.Unmarshal(stored, &secret) != nil {
		fail("credential_unavailable")
		return
	}
	tx, e := r.Pool.Begin(ctx)
	if e == nil {
		e = r.Audit.Record(ctx, tx, job.Tenant, "collector:"+job.Source, "discovery.credential_issued", "agent_install", job.ID)
		if e == nil {
			e = tx.Commit(ctx)
		}
		tx.Rollback(ctx)
	}
	if e != nil {
		r.Machine.fail(w, e)
		return
	}
	registryJSON(w, map[string]any{"job": job, "secret": secret, "center_fingerprint": r.Machine.Fingerprint, "packages": r.installPackages()})
}
