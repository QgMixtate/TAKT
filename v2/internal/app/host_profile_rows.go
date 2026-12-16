package app

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Макеты 39–42 «Карточка хоста → ПО / Пользователи и группы / Сеть»: строки раздела профиля 1.2 целиком
// (record_key → поля), чтобы Web строил таблицы с группировкой без постраничного чтения по 100 фактов.
// До hostProfileMaxFacts фактов; больше — truncated (строки, попавшие целиком, отдаются).

const hostProfileMaxFacts = 40000

var hostProfileSections = map[string]bool{"identity": true, "os": true, "network": true, "hardware": true, "software": true, "updates": true, "services": true, "users_groups": true, "routes_ports": true, "resources": true, "protection": true, "neighbors": true}

type HostProfileRow struct {
	Key    string                     `json:"key"`
	Fields map[string]json.RawMessage `json:"fields"`
}

type HostProfileRows struct {
	AssetUID  string           `json:"asset_uid"`
	Section   string           `json:"section"`
	Rows      []HostProfileRow `json:"rows"`
	Truncated bool             `json:"truncated"`
}

func (r *Registry) HostProfileRows(ctx context.Context, id accessport.Identity, uid, section string) (HostProfileRows, error) {
	out := HostProfileRows{AssetUID: uid, Section: section, Rows: []HostProfileRow{}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	rows, e := tx.Query(ctx, `SELECT record_key,field_name,value FROM inventory.record_facts12 WHERE tenant_id=$1 AND asset_uid=$2 AND section_name=$3 ORDER BY record_key,field_name LIMIT $4`, id.TenantID, uid, section, hostProfileMaxFacts+1)
	if e != nil {
		return out, e
	}
	n := 0
	for rows.Next() {
		var key, field string
		var v []byte
		if e = rows.Scan(&key, &field, &v); e != nil {
			rows.Close()
			return out, e
		}
		if n++; n > hostProfileMaxFacts {
			out.Truncated = true
			break
		}
		if l := len(out.Rows); l == 0 || out.Rows[l-1].Key != key {
			out.Rows = append(out.Rows, HostProfileRow{Key: key, Fields: map[string]json.RawMessage{}})
		}
		out.Rows[len(out.Rows)-1].Fields[field] = v
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	if out.Truncated && len(out.Rows) > 0 { // последняя строка могла попасть не целиком
		out.Rows = out.Rows[:len(out.Rows)-1]
	}
	return out, tx.Commit(ctx)
}

func (r *Registry) hostProfileRowsHandler(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
	if _, ok := queryOnly(w, req); !ok {
		return
	}
	uid, section := req.PathValue("asset_uid"), req.PathValue("section")
	if !identifier.Valid(uid) {
		access.APIError(w, 404, "NOT_FOUND")
		return
	}
	if !hostProfileSections[section] {
		access.APIError(w, 404, "SECTION_NOT_FOUND")
		return
	}
	out, e := r.HostProfileRows(ctx, id, uid, section)
	if e != nil {
		cmdbError(w, req, e)
		return
	}
	registryJSON(w, out)
}
