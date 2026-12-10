package scope

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.07 (итоговый макет 13): вкладки карточки площадки «Системы · N» и «История». Только чтение.

// SiteSystem — система, у которой есть хосты на площадке (активная привязка компонента).
type SiteSystem struct {
	UID          string `json:"service_uid"`
	Name         string `json:"name"`
	Criticality  string `json:"criticality"`
	Hosts        int    `json:"hosts"`      // хостов системы на площадке
	Components   int    `json:"components"` // компонентов с хостами на площадке
	Environments string `json:"environments"`
}

// SiteSystems — системы площадки по числу хостов на ней (q — часть имени).
func (Store) SiteSystems(ctx context.Context, tx pgx.Tx, tenant, site, q string, offset, limit int) ([]SiteSystem, int, error) {
	if !identifier.Valid(site) {
		return nil, 0, domain.NotFound
	}
	rows, e := tx.Query(ctx, `SELECT sv.service_uid::text,sv.name,sv.criticality,count(DISTINCT a.asset_uid)::int,count(DISTINCT c.component_id)::int,
 string_agg(DISTINCT e.name, ', ' ORDER BY e.name),count(*) OVER()
FROM cmdb.bindings b
JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id AND c.retired_at IS NULL
JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id AND e.retired_at IS NULL
JOIN cmdb.services sv ON sv.tenant_id=e.tenant_id AND sv.service_uid=e.service_uid AND sv.retired_at IS NULL
JOIN assets.assets a ON a.tenant_id=b.tenant_id AND a.asset_uid=b.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
WHERE b.tenant_id=$1 AND a.site_id::text=$2 AND b.status='active' AND b.valid_to IS NULL AND ($3='' OR sv.name ILIKE '%'||$3||'%')
GROUP BY sv.service_uid,sv.name,sv.criticality
ORDER BY count(DISTINCT a.asset_uid) DESC,lower(sv.name),sv.service_uid OFFSET $4 LIMIT $5`, tenant, site, q, offset, limit)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out, total := []SiteSystem{}, 0
	for rows.Next() {
		var x SiteSystem
		if e = rows.Scan(&x.UID, &x.Name, &x.Criticality, &x.Hosts, &x.Components, &x.Environments, &total); e != nil {
			return nil, 0, e
		}
		out = append(out, x)
	}
	return out, total, rows.Err()
}

// SiteEvent — запись журнала аудита, относящаяся к площадке: сама площадка, её расписание, сегменты, предложения
// сетей и запуски обнаружения. Actor — логин пользователя или ссылка из журнала (schedule, machine:…).
type SiteEvent struct {
	At     time.Time `json:"occurred_at"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Object string    `json:"object_type"`
	ID     string    `json:"object_id"`
	Label  string    `json:"object_label"` // имя сегмента или CIDR предложения; пусто — сама площадка
}

func (Store) SiteHistory(ctx context.Context, tx pgx.Tx, tenant, site string, offset, limit int) ([]SiteEvent, int, error) {
	if !identifier.Valid(site) {
		return nil, 0, domain.NotFound
	}
	rows, e := tx.Query(ctx, `WITH nets AS (SELECT network_id::text AS id,name||' '||host(cidr)||'/'||masklen(cidr) AS label FROM sources.discovery_networks WHERE tenant_id=$1 AND site_id::text=$2),
props AS (SELECT proposal_id::text AS id,host(cidr)||'/'||masklen(cidr) AS label FROM sources.segment_proposals WHERE tenant_id=$1 AND site_id::text=$2),
runs AS (SELECT r.run_id::text AS id,nets.label FROM sources.discovery_runs r JOIN nets ON nets.id=r.network_id::text WHERE r.tenant_id=$1)
SELECT a.occurred_at,COALESCE(u.username,a.actor_ref),a.action,a.object_type,a.object_id,COALESCE(nets.label,props.label,runs.label,''),count(*) OVER()
FROM audit.audit_events a
LEFT JOIN nets ON a.object_type='discovery_network' AND nets.id=a.object_id
LEFT JOIN props ON a.object_type='segment_proposal' AND props.id=a.object_id
LEFT JOIN runs ON a.object_type='discovery_run' AND runs.id=a.object_id
LEFT JOIN access.users u ON u.tenant_id=a.tenant_id AND u.user_id::text=a.actor_ref
WHERE a.tenant_id=$1 AND ((a.object_type='site' AND a.object_id=$2) OR nets.id IS NOT NULL OR props.id IS NOT NULL OR runs.id IS NOT NULL)
ORDER BY a.occurred_at DESC,a.audit_id OFFSET $3 LIMIT $4`, tenant, site, offset, limit)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out, total := []SiteEvent{}, 0
	for rows.Next() {
		var x SiteEvent
		if e = rows.Scan(&x.At, &x.Actor, &x.Action, &x.Object, &x.ID, &x.Label, &total); e != nil {
			return nil, 0, e
		}
		out = append(out, x)
	}
	return out, total, rows.Err()
}
