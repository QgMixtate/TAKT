package app

import (
	"context"
	"time"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/inventory"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// HostCompare — итоговый макет 28 «Сравнение дат»: изменения профиля 1.2 хоста между датой «Было» и сейчас.
type HostCompare struct {
	AssetUID string               `json:"asset_uid"`
	From     string               `json:"from"`
	Items    []inventory.Change12 `json:"items"`
	Sources  map[string]string    `json:"sources"` // source_id → agent|collector|portable|ssh|winrm|snmp
	Counters map[string]int       `json:"counters"`
}

func (r *Registry) HostCompare(ctx context.Context, id accessport.Identity, asset, from string) (HostCompare, error) {
	out := HostCompare{AssetUID: asset, From: from, Items: []inventory.Change12{}, Sources: map[string]string{}, Counters: map[string]int{"added": 0, "changed": 0, "removed": 0}}
	at, e := time.Parse("2006-01-02", from)
	if e != nil || at.After(time.Now()) || at.Before(time.Now().AddDate(-5, 0, 0)) {
		return out, domain.Invalid
	}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	if out.Items, e = r.Inventory.Compare12(ctx, tx, id.TenantID, asset, at); e != nil {
		return out, e
	}
	ids := []string{}
	for _, c := range out.Items {
		out.Counters[c.Kind]++
		if _, ok := out.Sources[c.Source]; !ok {
			out.Sources[c.Source] = ""
			ids = append(ids, c.Source)
		}
	}
	rows, e := tx.Query(ctx, `SELECT s.source_id::text,CASE WHEN s.source_kind='agent' THEN COALESCE((SELECT a.acquisition FROM sources.agents a WHERE a.tenant_id=s.tenant_id AND a.source_id=s.source_id),'agent') ELSE s.source_kind END
FROM sources.sources s WHERE s.tenant_id=$1 AND s.source_id=ANY($2::uuid[])`, id.TenantID, ids)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var sid, kind string
		if e = rows.Scan(&sid, &kind); e != nil {
			rows.Close()
			return out, e
		}
		out.Sources[sid] = kind
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}
