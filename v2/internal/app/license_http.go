package app

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/buildinfo"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/license"
	"github.com/jackc/pgx/v5"
)

// C56.03: лицензия в центре. Модуль вне лицензии — 403 MODULE_NOT_LICENSED на всех его маршрутах (и чтение);
// «только чтение» — изменения через Web/API отклоняются (403 LICENSE_READ_ONLY), кроме входа и загрузки лицензии.
// Машинные маршруты коллекторов и агентов идут мимо auth.Wrap: сбор и данные продолжаются (решение 25.12, 3а).

// moduleRoutes — модули сверх ядра по префиксу пути (C56 §2); прочие маршруты — ядро «Каталог».
var moduleRoutes = []struct{ prefix, module string }{
	{"/api/v1/discovery/", "discovery"}, {"/api/v1/segments", "discovery"}, {"/api/v1/sources/targets", "discovery"},
	{"/api/v1/platforms", "platforms"}, {"/api/v1/platform-sources", "platforms"}, {"/api/v1/cloud-accounts", "platforms"},
	{"/api/v1/monitoring/", "monitoring"}, {"/api/v1/infra/", "monitoring"},
	{"/api/v1/warehouse/", "warehouse"},
	{"/api/v1/itsm/", "itsm"}, {"/api/v1/portal/", "itsm"}, {"/api/v1/announcements", "itsm"},
	{"/api/v1/directory-sync", "integrations"}, {"/api/v1/webhooks", "integrations"}, {"/api/v1/assets/import.csv", "integrations"}, {"/api/v1/assets/export.csv", "integrations"},
	{"/api/v1/search", "search"},
}

func routeModule(path string) string {
	for _, m := range moduleRoutes {
		if strings.HasPrefix(path, m.prefix) {
			return m.module
		}
	}
	return "core"
}

const licenseCacheTTL = 30 * time.Second

type licenseCached struct {
	state license.State
	at    time.Time
}

// licenseCache — состояние по тенантам на 30 с: проверка идёт в каждом запросе Web/API.
type licenseCache struct {
	sync.Mutex
	m map[string]licenseCached
}

func (r *Registry) licenseState(ctx context.Context, tenant string) (license.State, error) {
	now := time.Now()
	licenseCache := r.licenses
	licenseCache.Lock()
	c, ok := licenseCache.m[tenant]
	licenseCache.Unlock()
	if ok && now.Sub(c.at) < licenseCacheTTL && now.Sub(c.at) >= 0 {
		return c.state, nil
	}
	l, started, e := r.Accounts.License(ctx, tenant, buildinfo.Version)
	if e != nil {
		return license.State{}, e
	}
	s := license.Evaluate(l, started, now)
	licenseCache.Lock()
	licenseCache.m[tenant] = licenseCached{s, now}
	licenseCache.Unlock()
	return s, nil
}

func (r *Registry) forgetLicense(tenant string) {
	r.licenses.Lock()
	delete(r.licenses.m, tenant)
	r.licenses.Unlock()
}

// licenseGate — для access.HTTP.Gate.
func (r *Registry) licenseGate(req *http.Request, id accessport.Identity, mutation bool) (int, string) {
	path := req.URL.Path
	if strings.HasPrefix(path, "/api/v1/auth/") || path == "/api/v1/license" {
		return 0, ""
	}
	s, e := r.licenseState(req.Context(), id.TenantID)
	if e != nil {
		return 503, "TEMPORARILY_UNAVAILABLE"
	}
	if !s.Module(routeModule(path)) {
		return 403, "MODULE_NOT_LICENSED"
	}
	if mutation && s.Mode == license.ReadOnly {
		return 403, "LICENSE_READ_ONLY"
	}
	return 0, ""
}

// assetLimit — можно ли создать ещё один актив (вызывать под lockRegistry: счёт и создание в одной транзакции).
func (r *Registry) assetLimit(ctx context.Context, tx pgx.Tx, tenant string) error {
	if r.Accounts == nil {
		return nil
	}
	s, e := r.licenseState(ctx, tenant)
	if e != nil || s.Limits.Assets == 0 {
		return e
	}
	var used int
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM assets.assets WHERE tenant_id=$1 AND merged_into IS NULL AND retired_at IS NULL", tenant).Scan(&used); e != nil {
		return e
	}
	if !license.Allows(s.Limits.Assets, used) {
		return domain.LicenseLimit
	}
	return nil
}

func (r *Registry) siteLimit(ctx context.Context, tx pgx.Tx, tenant string) error {
	if r.Accounts == nil {
		return nil
	}
	s, e := r.licenseState(ctx, tenant)
	if e != nil || s.Limits.Sites == 0 {
		return e
	}
	var used int
	if e = tx.QueryRow(ctx, "SELECT count(*) FROM scope.sites WHERE tenant_id=$1", tenant).Scan(&used); e != nil {
		return e
	}
	if !license.Allows(s.Limits.Sites, used) {
		return domain.LicenseLimit
	}
	return nil
}

// LicenseUsage — «Администрирование → Лицензия»: состояние, использование лимитов и что нужно для запроса лицензии.
type LicenseUsage struct {
	license.State
	TenantID      string `json:"tenant_id"`
	CenterVersion string `json:"center_version"`
	Assets        int    `json:"assets"`
	Sites         int    `json:"sites"`
	AssetsWaiting int    `json:"assets_waiting"`
	AssetsWarn    bool   `json:"assets_warn"`
	SitesWarn     bool   `json:"sites_warn"`
}

func (r *Registry) licenseUsage(ctx context.Context, tx pgx.Tx, tenant string) (LicenseUsage, error) {
	s, e := r.licenseState(ctx, tenant)
	out := LicenseUsage{State: s, TenantID: tenant, CenterVersion: buildinfo.Version}
	if e == nil {
		e = tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM assets.assets WHERE tenant_id=$1 AND merged_into IS NULL AND retired_at IS NULL),
 (SELECT count(*) FROM scope.sites WHERE tenant_id=$1),(SELECT count(*) FROM assets.license_waiting WHERE tenant_id=$1)`, tenant).Scan(&out.Assets, &out.Sites, &out.AssetsWaiting)
	}
	out.AssetsWarn, out.SitesWarn = license.Warn(s.Limits.Assets, out.Assets), license.Warn(s.Limits.Sites, out.Sites)
	return out, e
}

var licenseRejections = map[error]string{license.ErrFormat: "LICENSE_FORMAT", license.ErrSignature: "LICENSE_SIGNATURE", license.ErrTenant: "LICENSE_TENANT", license.ErrVersion: "LICENSE_VERSION"}

func (r *Registry) licenseHandlers() map[string]route51 {
	if r.Accounts == nil {
		return map[string]route51{}
	}
	return map[string]route51{
		"GET /api/v1/license": {"assets:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			tx, e := r.readTx(ctx, id)
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			defer tx.Rollback(ctx)
			out, e := r.licenseUsage(ctx, tx, id.TenantID)
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			registryJSON(w, out)
		})},
		// Тело — файл лицензии как есть (JSON takt-license-v1); разбирает строгий license.Parse: чужой файл — 422 LICENSE_FORMAT.
		"PUT /api/v1/license": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.RawQuery != "" {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, 65536))
			if e != nil {
				access.APIError(w, 422, "LICENSE_FORMAT")
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			tx, e := r.adminTx(ctx, id, "sources:admin")
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			defer tx.Rollback(ctx)
			l, e := r.Accounts.PutLicense(ctx, tx, id.TenantID, buildinfo.Version, id.UserID, raw)
			if access.LicenseRejected(e) {
				for k, code := range licenseRejections {
					if errors.Is(e, k) {
						access.APIError(w, 422, code)
					}
				}
				return
			}
			if e == nil {
				e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "license.uploaded", "license", l.ID)
			}
			if e == nil {
				e = tx.Commit(ctx)
			}
			r.forgetLicense(id.TenantID)
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			tx, e = r.readTx(ctx, id)
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			defer tx.Rollback(ctx)
			out, e := r.licenseUsage(ctx, tx, id.TenantID)
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			registryJSON(w, out)
		})},
	}
}
