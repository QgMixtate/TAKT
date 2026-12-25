package access

import (
	"context"
	"errors"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/license"
	"github.com/jackc/pgx/v5"
)

// License — загруженный файл лицензии тенанта (nil — нет файла) и начало встроенной пробной (C56.03).
// Файл проверяется при каждом чтении: подпись, установка и версия центра; негодный — как без файла.
func (s *Service) License(ctx context.Context, tenant, version string) (*license.License, time.Time, error) {
	var started time.Time
	var file *string
	e := s.pool.QueryRow(ctx, `WITH ins AS (INSERT INTO access.license_trials(tenant_id) VALUES($1) ON CONFLICT DO NOTHING RETURNING started_at)
SELECT COALESCE((SELECT started_at FROM ins),(SELECT started_at FROM access.license_trials WHERE tenant_id=$1)),(SELECT file FROM access.licenses WHERE tenant_id=$1)`, tenant).Scan(&started, &file)
	if e != nil {
		return nil, started, e
	}
	if file == nil {
		return nil, started, nil
	}
	l, e := license.Parse([]byte(*file))
	if e == nil {
		e = l.Check(tenant, version)
	}
	if e != nil {
		return nil, started, nil
	}
	return &l, started, nil
}

// PutLicense — новый файл лицензии тенанта вместо прежнего; ошибки license.Err* — файл не принят.
func (s *Service) PutLicense(ctx context.Context, tx pgx.Tx, tenant, version, actor string, raw []byte) (license.License, error) {
	l, e := license.Parse(raw)
	if e == nil {
		e = l.Check(tenant, version)
	}
	if e != nil {
		return l, e
	}
	_, e = tx.Exec(ctx, `INSERT INTO access.licenses(tenant_id,license_id,file,actor_ref) VALUES($1,$2,$3,$4)
ON CONFLICT (tenant_id) DO UPDATE SET license_id=EXCLUDED.license_id,file=EXCLUDED.file,actor_ref=EXCLUDED.actor_ref,uploaded_at=now()`, tenant, l.ID, string(raw), actor)
	return l, e
}

// LicenseRejected — файл не принят по содержимому (а не из-за сбоя).
func LicenseRejected(e error) bool {
	return errors.Is(e, license.ErrFormat) || errors.Is(e, license.ErrSignature) || errors.Is(e, license.ErrTenant) || errors.Is(e, license.ErrVersion)
}
