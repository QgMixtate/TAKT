package app

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/scope"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.01 (ISSUES №156): площадки из Web — список (кто видит реестр), создать, переименовать, сменить резервную команду,
// удалить пустую (администратор, sources:admin); каждое изменение — в журнал аудита.

type SiteList struct {
	Items []scope.Site `json:"items"`
	Total int          `json:"total"`
}

func (r *Registry) Sites(ctx context.Context, id accessport.Identity, q scope.SiteQuery) (SiteList, error) {
	out := SiteList{Items: []scope.Site{}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	all, e := r.Scope.Sites(ctx, tx, id.TenantID)
	if e != nil {
		return out, e
	}
	out.Items, out.Total = scope.Filter(all, q)
	return out, tx.Commit(ctx)
}

// siteRead — чтение по площадке организации (нет площадки — 404).
func (r *Registry) siteRead(ctx context.Context, id accessport.Identity, site string, fn func(pgx.Tx) (any, error)) (any, error) {
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	if _, e = r.Scope.Site(ctx, tx, id.TenantID, site); e != nil {
		return nil, e
	}
	out, e := fn(tx)
	if e != nil {
		return nil, e
	}
	return out, tx.Commit(ctx)
}

var siteBlockerText = map[string]string{"collectors": "коллекторы", "agents": "агенты", "assets": "активы", "networks": "подсети обнаружения",
	"infra_objects": "помещения, стойки или устройства", "history": "история (выведенные источники или активы)", "last_site": "это единственная площадка"}

// siteNotEmpty — 409 с понятной причиной: что держит площадку (details — коды для Web).
func siteNotEmpty(w http.ResponseWriter, s scope.Site) {
	parts, details := []string{}, []any{}
	for _, b := range s.Blockers {
		parts = append(parts, siteBlockerText[b])
		details = append(details, b)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	rid := identifier.New()
	w.Header().Set("X-Request-ID", rid)
	w.WriteHeader(http.StatusConflict)
	_ = json.NewEncoder(w).Encode(map[string]any{"code": "SITE_NOT_EMPTY", "message": "Площадку «" + s.Name + "» нельзя удалить: " + strings.Join(parts, ", "),
		"request_id": rid, "details": details})
}

func (r *Registry) siteHandlers(h map[string]rsmRoute, read rsmRead, write rsmWriteRoute, reply, created rsmReply) {
	admin := func(into func() any, fn func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any)) rsmRoute {
		route := write(into, fn)
		route.permission = "sources:admin"
		return route
	}
	h["GET /api/v1/sites"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		v, ok := queryOnly(w, req, "q", "has", "state", "fallback", "sort", "order", "offset", "limit")
		if !ok {
			return
		}
		offset, limit, ok := offsetLimit(w, v)
		if !ok {
			return
		}
		q := scope.SiteQuery{Q: v.Get("q"), Has: v.Get("has"), State: v.Get("state"), Fallback: v.Get("fallback"), Sort: v.Get("sort"), Desc: v.Get("order") == "desc", Offset: offset, Limit: limit}
		if o := v.Get("order"); (o != "" && o != "asc" && o != "desc") || !scope.ValidSiteQuery(q) {
			access.APIError(w, 400, "INVALID_QUERY")
			return
		}
		out, e := r.Sites(ctx, id, q)
		reply(w, req, out, e)
	})
	h["POST /api/v1/sites"] = admin(func() any { return &scope.SiteInput{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		var out scope.Site
		e := r.monitoringWrite(ctx, id, "scope.site_created", "site", func(tx pgx.Tx) (string, error) {
			if e := r.siteLimit(ctx, tx, id.TenantID); e != nil {
				return "", e
			}
			var e error
			out, e = r.Scope.Create(ctx, tx, id.TenantID, *body.(*scope.SiteInput))
			return out.ID, e
		})
		created(w, req, out, e)
	})
	h["PATCH /api/v1/sites/{site_id}"] = admin(func() any { return &scope.SitePatch{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		var out scope.Site
		site := req.PathValue("site_id")
		e := r.monitoringWrite(ctx, id, "scope.site_updated", "site", func(tx pgx.Tx) (string, error) {
			var e error
			out, e = r.Scope.Update(ctx, tx, id.TenantID, site, *body.(*scope.SitePatch))
			return site, e
		})
		reply(w, req, out, e)
	})
	// C58.11 (макет 25): «Качество данных» — показатели всех площадок («По площадкам») и одной площадки с полями и сегментами
	h["GET /api/v1/sites/quality"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		tx, e := r.readTx(ctx, id)
		if e != nil {
			reply(w, req, nil, e)
			return
		}
		defer tx.Rollback(ctx)
		items, e := r.Scope.SitesQuality(ctx, tx, id.TenantID, "")
		if e == nil {
			e = tx.Commit(ctx)
		}
		reply(w, req, map[string]any{"items": items}, e)
	})
	h["GET /api/v1/sites/{site_id}/quality"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		site := req.PathValue("site_id")
		out, e := r.siteRead(ctx, id, site, func(tx pgx.Tx) (any, error) {
			q, e := r.Scope.SitesQuality(ctx, tx, id.TenantID, site)
			if e != nil {
				return nil, e
			}
			segments, e := r.Scope.SegmentsFill(ctx, tx, id.TenantID, site)
			return map[string]any{"site": q[0], "segments": segments}, e
		})
		reply(w, req, out, e)
	})
	// C58.07: вкладки карточки площадки «Системы · N» и «История»
	h["GET /api/v1/sites/{site_id}/systems"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		v, ok := queryOnly(w, req, "q", "offset", "limit")
		if !ok {
			return
		}
		offset, limit, ok := offsetLimit(w, v)
		if !ok {
			return
		}
		if len(v.Get("q")) > 128 || limit > 500 {
			access.APIError(w, 400, "INVALID_QUERY")
			return
		}
		out, e := r.siteRead(ctx, id, req.PathValue("site_id"), func(tx pgx.Tx) (any, error) {
			items, total, e := r.Scope.SiteSystems(ctx, tx, id.TenantID, req.PathValue("site_id"), v.Get("q"), offset, limit)
			return map[string]any{"items": items, "total": total}, e
		})
		reply(w, req, out, e)
	})
	h["GET /api/v1/sites/{site_id}/history"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		v, ok := queryOnly(w, req, "offset", "limit")
		if !ok {
			return
		}
		offset, limit, ok := offsetLimit(w, v)
		if !ok {
			return
		}
		if limit > 500 {
			access.APIError(w, 400, "INVALID_QUERY")
			return
		}
		out, e := r.siteRead(ctx, id, req.PathValue("site_id"), func(tx pgx.Tx) (any, error) {
			items, total, e := r.Scope.SiteHistory(ctx, tx, id.TenantID, req.PathValue("site_id"), offset, limit)
			return map[string]any{"items": items, "total": total}, e
		})
		reply(w, req, out, e)
	})
	type deleteBody struct {
		Revision string `json:"revision"`
	}
	h["POST /api/v1/sites/{site_id}/delete"] = admin(func() any { return &deleteBody{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		site := req.PathValue("site_id")
		var cur scope.Site
		e := r.monitoringWrite(ctx, id, "scope.site_deleted", "site", func(tx pgx.Tx) (string, error) {
			var e error
			cur, e = r.Scope.Delete(ctx, tx, id.TenantID, site, body.(*deleteBody).Revision)
			return site, e
		})
		if errors.Is(e, scope.ErrNotEmpty) {
			siteNotEmpty(w, cur)
			return
		}
		reply(w, req, map[string]bool{"done": true}, e)
	})
}
