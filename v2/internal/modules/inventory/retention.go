package inventory

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// ExpiredObservations — №87: пачка сырых наблюдений, принятых до cutoff (арендаторы и наблюдения попарно). Не входят:
// наблюдения, на которых держатся текущие факты и состояния разделов (карточка не меняется), и последнее до cutoff у
// каждой записи источника — опорное для «Сравнения» и пересборки карточки; наблюдения доставок, по которым ещё нет итога.
func (Store) ExpiredObservations(ctx context.Context, tx pgx.Tx, cutoff time.Time, batch int) (tenants, ids []string, err error) {
	rows, e := tx.Query(ctx, `SELECT o.tenant_id::text,o.observation_id::text FROM inventory.observations o WHERE o.received_at<$1
AND EXISTS(SELECT 1 FROM inventory.observations n WHERE n.tenant_id=o.tenant_id AND n.source_id=o.source_id AND n.generation_id=o.generation_id
 AND n.source_record_key=o.source_record_key AND n.source_sequence>o.source_sequence AND n.received_at<$1)
AND NOT EXISTS(SELECT 1 FROM inventory.record_facts12 f WHERE f.tenant_id=o.tenant_id AND f.observation_id=o.observation_id)
AND NOT EXISTS(SELECT 1 FROM inventory.current_facts f WHERE f.tenant_id=o.tenant_id AND f.observation_id=o.observation_id)
AND NOT EXISTS(SELECT 1 FROM inventory.section_state s WHERE s.tenant_id=o.tenant_id AND s.last_attempt_id=o.observation_id)
AND NOT EXISTS(SELECT 1 FROM inventory.section_state s WHERE s.tenant_id=o.tenant_id AND s.last_success_id=o.observation_id)
AND NOT EXISTS(SELECT 1 FROM inventory.record_section_state12 s WHERE s.tenant_id=o.tenant_id AND s.last_attempt_id=o.observation_id)
AND NOT EXISTS(SELECT 1 FROM inventory.record_section_source_state12 s WHERE s.tenant_id=o.tenant_id AND s.last_attempt_id=o.observation_id)
AND NOT EXISTS(SELECT 1 FROM imports.import_checkpoints c JOIN imports.delivery_payloads p USING(tenant_id,delivery_id) WHERE c.tenant_id=o.tenant_id AND c.observation_id=o.observation_id AND p.receipt IS NULL)
ORDER BY o.received_at LIMIT $2`, cutoff, batch)
	if e != nil {
		return nil, nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var tenant, id string
		if e = rows.Scan(&tenant, &id); e != nil {
			return nil, nil, e
		}
		tenants, ids = append(tenants, tenant), append(ids, id)
	}
	return tenants, ids, rows.Err()
}

// DropObservations удаляет наблюдения с итогами и разделами; связи с активами к этому моменту уже удалены
// (assets.DropLinks). Разрешение на удаление неизменяемых данных действует только до конца этой транзакции.
func (Store) DropObservations(ctx context.Context, tx pgx.Tx, tenants, ids []string) error {
	if _, e := tx.Exec(ctx, "SELECT set_config('surveyscan.retention','observations',true)"); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "DELETE FROM inventory.observation_results x USING unnest($1::uuid[],$2::uuid[]) AS d(t,o) WHERE x.tenant_id=d.t AND x.observation_id=d.o", tenants, ids); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "DELETE FROM inventory.observation_sections x USING unnest($1::uuid[],$2::uuid[]) AS d(t,o) WHERE x.tenant_id=d.t AND x.observation_id=d.o", tenants, ids); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "DELETE FROM inventory.observations x USING unnest($1::uuid[],$2::uuid[]) AS d(t,o) WHERE x.tenant_id=d.t AND x.observation_id=d.o", tenants, ids)
	return e
}
