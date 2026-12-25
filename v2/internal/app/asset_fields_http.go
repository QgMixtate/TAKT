package app

import (
	"context"
	"net/http"
	"slices"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/jackc/pgx/v5"
)

// Макет 34 «Администрирование → Поля актива»: определения — администратор (assets:admin), значения — assets:write.

type AssetFieldList struct {
	Items []cmdb.AssetField `json:"items"`
}

type ObjectFieldValues struct {
	ObjectKind string            `json:"object_kind"`
	ObjectID   string            `json:"object_id"`
	Fields     []cmdb.FieldValue `json:"fields"`
}

// csvFields — поля хоста, которые показываются в фильтрах и выгрузке.
func (r *Registry) csvFields(ctx context.Context, tx pgx.Tx, tenant string) ([]cmdb.AssetField, error) {
	list, e := r.CMDB.AssetFields(ctx, tx, tenant)
	return slices.DeleteFunc(list, func(f cmdb.AssetField) bool { return !f.InFilters || !slices.Contains(f.Objects, "host") }), e
}

func (r *Registry) assetFieldHandlers(h map[string]rsmRoute, read rsmRead, write rsmWriteRoute, reply rsmReply) {
	list := func(ctx context.Context, id accessport.Identity) (AssetFieldList, error) {
		out := AssetFieldList{}
		tx, e := r.readTx(ctx, id)
		if e != nil {
			return out, e
		}
		defer tx.Rollback(ctx)
		if out.Items, e = r.CMDB.AssetFields(ctx, tx, id.TenantID); e != nil {
			return out, e
		}
		return out, tx.Commit(ctx)
	}
	h["GET /api/v1/asset-fields"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		out, e := list(ctx, id)
		reply(w, req, out, e)
	})
	type body struct {
		Revision string `json:"revision,omitempty"`
		cmdb.AssetFieldInput
	}
	// правки отвечают новым справочником: экран показывает его без второго запроса
	admin := func(action string, fn func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, b *body) (string, error)) rsmRoute {
		route := write(func() any { return &body{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, b any) {
			e := r.rsmWrite(ctx, id, action, "asset_field", func(tx pgx.Tx) (string, error) { return fn(req, ctx, tx, id, b.(*body)) })
			out := AssetFieldList{}
			if e == nil {
				out, e = list(ctx, id)
			}
			reply(w, req, out, e)
		})
		route.permission = "assets:admin"
		return route
	}
	h["POST /api/v1/asset-fields"] = admin("field_created", func(_ *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, b *body) (string, error) {
		return r.CMDB.CreateAssetField(ctx, tx, id.TenantID, id.UserID, b.AssetFieldInput)
	})
	h["PUT /api/v1/asset-fields/{field_id}"] = admin("field_updated", func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, b *body) (string, error) {
		uid := req.PathValue("field_id")
		return uid, r.CMDB.UpdateAssetField(ctx, tx, id.TenantID, uid, b.Revision, id.UserID, b.AssetFieldInput)
	})
	h["DELETE /api/v1/asset-fields/{field_id}"] = rsmRoute{"assets:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		q, ok := queryOnly(w, req, "revision")
		if !ok {
			return
		}
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		uid := req.PathValue("field_id")
		e := r.rsmWrite(ctx, id, "field_deleted", "asset_field", func(tx pgx.Tx) (string, error) {
			return uid, r.CMDB.DeleteAssetField(ctx, tx, id.TenantID, uid, q.Get("revision"), id.UserID)
		})
		out := AssetFieldList{}
		if e == nil {
			out, e = list(ctx, id)
		}
		reply(w, req, out, e)
	})}
	object := func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity) (ObjectFieldValues, error) {
		out := ObjectFieldValues{ObjectKind: req.PathValue("object_kind"), ObjectID: req.PathValue("object_id")}
		m, e := r.CMDB.ObjectFields(ctx, tx, id.TenantID, out.ObjectKind, []string{out.ObjectID})
		out.Fields = m[out.ObjectID]
		return out, e
	}
	h["GET /api/v1/asset-fields/objects/{object_kind}/{object_id}"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		tx, e := r.readTx(ctx, id)
		if e != nil {
			reply(w, req, nil, e)
			return
		}
		defer tx.Rollback(ctx)
		if e = r.CMDB.FieldObject(ctx, tx, id.TenantID, req.PathValue("object_kind"), req.PathValue("object_id")); e != nil {
			reply(w, req, nil, e)
			return
		}
		out, e := object(req, ctx, tx, id)
		reply(w, req, out, e)
	})
	type valuesBody struct {
		Values map[string]string `json:"values"`
	}
	h["PUT /api/v1/asset-fields/objects/{object_kind}/{object_id}"] = write(func() any { return &valuesBody{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, b any) {
		var out ObjectFieldValues
		e := r.rsmWrite(ctx, id, "field_values_set", req.PathValue("object_kind"), func(tx pgx.Tx) (string, error) {
			uid := req.PathValue("object_id")
			e := r.CMDB.SetFieldValues(ctx, tx, id.TenantID, req.PathValue("object_kind"), uid, id.UserID, b.(*valuesBody).Values)
			if e == nil {
				out, e = object(req, ctx, tx, id)
			}
			return uid, e
		})
		reply(w, req, out, e)
	})
}
