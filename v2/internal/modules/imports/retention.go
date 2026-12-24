package imports

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// ReleaseObservations — №285: отметка о приёме (record_key, result) остаётся, снимается только ссылка на удаляемое
// наблюдение: после подписанного итога доставки она больше не читается, но не давала очистке удалить почти ничего.
func ReleaseObservations(ctx context.Context, tx pgx.Tx, tenants, ids []string) error {
	_, e := tx.Exec(ctx, "UPDATE imports.import_checkpoints c SET observation_id=NULL FROM unnest($1::uuid[],$2::uuid[]) AS d(t,o) WHERE c.tenant_id=d.t AND c.observation_id=d.o", tenants, ids)
	return e
}
