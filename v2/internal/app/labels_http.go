package app

import (
	"context"
	"net/http"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/jackc/pgx/v5"
)

// C57.04 — метки организации: справочник ведёт администратор (assets:admin), ставит метки на системы, компоненты и
// хосты тот, кто может менять реестр (assets:write).

type LabelPage struct {
	Items []cmdb.Label `json:"items"`
}

type ObjectLabels struct {
	ObjectKind string          `json:"object_kind"`
	ObjectID   string          `json:"object_id"`
	Labels     []cmdb.LabelRef `json:"labels"`
}

type rsmRead = func(fn func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity)) rsmRoute
type rsmWriteRoute = func(into func() any, fn func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any)) rsmRoute
type rsmReply = func(w http.ResponseWriter, req *http.Request, out any, e error)

func (r *Registry) labelHandlers(h map[string]rsmRoute, read rsmRead, write rsmWriteRoute, reply, created rsmReply) {
	admin := func(into func() any, fn func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any)) rsmRoute {
		route := write(into, fn)
		route.permission = "assets:admin"
		return route
	}
	h["GET /api/v1/labels"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		q, ok := queryOnly(w, req, "retired")
		if !ok {
			return
		}
		out := LabelPage{Items: []cmdb.Label{}}
		tx, e := r.readTx(ctx, id)
		if e == nil {
			defer tx.Rollback(ctx)
			if out.Items, e = r.CMDB.Labels(ctx, tx, id.TenantID, q.Get("retired") == "true"); e == nil {
				e = tx.Commit(ctx)
			}
		}
		reply(w, req, out, e)
	})
	h["POST /api/v1/labels"] = admin(func() any { return &cmdb.LabelInput{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		var out cmdb.Label
		e := r.rsmWrite(ctx, id, "label_created", "label", func(tx pgx.Tx) (string, error) {
			var e error
			out, e = r.CMDB.CreateLabel(ctx, tx, id.TenantID, id.UserID, *body.(*cmdb.LabelInput))
			return out.ID, e
		})
		created(w, req, out, e)
	})
	type labelPatch struct {
		Revision string `json:"revision"`
		cmdb.LabelInput
		Retired bool `json:"retired,omitempty"`
	}
	h["PATCH /api/v1/labels/{label_id}"] = admin(func() any { return &labelPatch{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		p := body.(*labelPatch)
		var out cmdb.Label
		action := "label_updated"
		if p.Retired {
			action = "label_retired"
		}
		uid := req.PathValue("label_id")
		e := r.rsmWrite(ctx, id, action, "label", func(tx pgx.Tx) (string, error) {
			var e error
			out, e = r.CMDB.UpdateLabel(ctx, tx, id.TenantID, uid, p.Revision, id.UserID, p.LabelInput, p.Retired)
			return uid, e
		})
		reply(w, req, out, e)
	})
	type labelSet struct {
		LabelIDs []string `json:"label_ids"`
	}
	h["PUT /api/v1/labels/objects/{object_kind}/{object_id}"] = write(func() any { return &labelSet{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		out := ObjectLabels{ObjectKind: req.PathValue("object_kind"), ObjectID: req.PathValue("object_id")}
		ids := body.(*labelSet).LabelIDs
		if ids == nil {
			ids = []string{}
		}
		e := r.rsmWrite(ctx, id, "labels_set", out.ObjectKind, func(tx pgx.Tx) (string, error) {
			var e error
			out.Labels, e = r.CMDB.SetObjectLabels(ctx, tx, id.TenantID, out.ObjectKind, out.ObjectID, id.UserID, ids)
			return out.ObjectID, e
		})
		if e == nil && out.ObjectKind == "host" {
			r.applyRSMRulesAfterIngest(ctx, id.TenantID, out.ObjectID) // правила по метке — сразу, не дожидаясь сбора
			r.refreshHostAfterIngest(ctx, id.TenantID, out.ObjectID)   // №293: и «Хосты» видят привязку сразу
		}
		reply(w, req, out, e)
	})
}
