package app

import (
	"context"

	"github.com/jackc/pgx/v5"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// PlatformTakeOutcome — итог «Взять в учёт» по одной ВМ платформы.
type PlatformTakeOutcome struct {
	Ref    string  `json:"ref"`
	Name   string  `json:"name"`
	IP     string  `json:"ip"`
	Result string  `json:"result"` // done|skipped
	Code   string  `json:"code"`
	Asset  *string `json:"asset_uid"`
}

// takePlatformVMs — ВМ без актива берутся в учёт через узел обнаружения с тем же адресом: актив создаёт наблюдение
// collector сегмента (C58.04), центр сам за источник не подписывает. ВМ без адреса в сегментах — NO_SEGMENT.
func (r *Registry) takePlatformVMs(ctx context.Context, tx pgx.Tx, id accessport.Identity, instance string, refs []string, all bool, fields map[string]string) (map[string]any, error) {
	if !identifier.Valid(instance) {
		return nil, domain.Invalid
	}
	if refs == nil {
		refs = []string{}
	}
	rows, e := tx.Query(ctx, `SELECT o.ref,o.name,COALESCE(o.attrs->>'ip',''),
 (SELECT h.network_id::text FROM sources.discovery_hosts h JOIN sources.discovery_networks n USING(tenant_id,network_id)
  WHERE h.tenant_id=o.tenant_id AND n.active AND o.attrs->>'ip' ~ '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' AND h.ip=(o.attrs->>'ip')::inet
   AND NOT EXISTS(SELECT 1 FROM cmdb.platform_instances pi JOIN sources.remote_targets t ON t.tenant_id=pi.tenant_id AND t.target_id=pi.target_id
    WHERE pi.tenant_id=o.tenant_id AND pi.instance_id=o.instance_id AND NOT sources.same_place(o.tenant_id,t.site_id,h.ip,n.site_id)) -- №284: ВМ чужой площадки с тем же адресом
  ORDER BY h.last_seen DESC LIMIT 1)
FROM cmdb.platform_objects o WHERE o.tenant_id=$1 AND o.instance_id=$2 AND o.kind='vm' AND o.asset_uid IS NULL AND o.removed_at IS NULL
 AND COALESCE(o.attrs->>'template','false')<>'true' AND ($3 OR o.ref=ANY($4::text[])) ORDER BY lower(o.name) LIMIT 500`, id.TenantID, instance, all, refs)
	if e != nil {
		return nil, e
	}
	out := []PlatformTakeOutcome{}
	items := []sources.DeviceRef{}
	pos := map[sources.DeviceRef]int{}
	for rows.Next() {
		var o PlatformTakeOutcome
		var network *string
		if e = rows.Scan(&o.Ref, &o.Name, &o.IP, &network); e != nil {
			rows.Close()
			return nil, e
		}
		o.Result, o.Code = "skipped", "NO_SEGMENT"
		if network != nil {
			ref := sources.DeviceRef{Network: *network, IP: o.IP}
			if _, dup := pos[ref]; !dup {
				pos[ref] = len(out)
				items = append(items, ref)
			}
		}
		out = append(out, o)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return nil, e
	}
	done := 0
	if len(items) > 0 {
		res, e := r.takeDevices(ctx, tx, id, items, "", fields)
		if e != nil {
			return nil, e
		}
		for _, x := range res {
			i, ok := pos[sources.DeviceRef{Network: x.Network, IP: x.IP}]
			if !ok {
				continue
			}
			out[i].Result, out[i].Code, out[i].Asset = x.Result, x.Code, x.Asset
			if x.Result == "done" {
				done++
			}
		}
	}
	if done > 0 {
		if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "platform.vms_taken", "platform_instance", instance); e != nil {
			return nil, e
		}
	}
	return map[string]any{"items": out, "done": done}, nil
}
