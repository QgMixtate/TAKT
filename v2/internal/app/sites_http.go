package app

import (
	"context"
	"errors"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/scope"
)

// C58.01 (ISSUES №156): площадки из Web — список (кто видит реестр), создать, переименовать, сменить резервную команду,
// удалить пустую (администратор, sources:admin); каждое изменение — в журнал аудита.

type SiteList struct {
	Items []scope.Site `json:"items"`
}

func (r *Registry) Sites(ctx context.Context, id accessport.Identity) (SiteList, error) {
	out := SiteList{Items: []scope.Site{}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	if out.Items, e = r.Scope.Sites(ctx, tx, id.TenantID); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

func (r *Registry) siteHandlers(h map[string]rsmRoute, read rsmRead, write rsmWriteRoute, reply, created rsmReply) {
	admin := func(into func() any, fn func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any)) rsmRoute {
		route := write(into, fn)
		route.permission = "sources:admin"
		return route
	}
	h["GET /api/v1/sites"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		out, e := r.Sites(ctx, id)
		reply(w, req, out, e)
	})
	h["POST /api/v1/sites"] = admin(func() any { return &scope.SiteInput{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		var out scope.Site
		e := r.monitoringWrite(ctx, id, "scope.site_created", "site", func(tx pgx.Tx) (string, error) {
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
	h["POST /api/v1/sites/{site_id}/delete"] = admin(func() any { return &struct{}{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, _ any) {
		site := req.PathValue("site_id")
		e := r.monitoringWrite(ctx, id, "scope.site_deleted", "site", func(tx pgx.Tx) (string, error) {
			return site, r.Scope.Delete(ctx, tx, id.TenantID, site)
		})
		if errors.Is(e, scope.ErrNotEmpty) {
			access.APIError(w, 409, "SITE_NOT_EMPTY")
			return
		}
		reply(w, req, map[string]bool{"done": true}, e)
	})
}
