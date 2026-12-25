package access

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// SAMLSettings — единый вход (S9, макет 80). Секретов здесь нет: сертификаты сервера входа открытые.
type SAMLSettings struct {
	Title          string   `json:"title"` // название на странице входа
	MetadataURL    string   `json:"metadata_url"`
	EntityID       string   `json:"entity_id"`
	SSOURL         string   `json:"sso_url"`
	Certificates   []string `json:"certificates"`     // DER в base64, как в метаданных
	ResponseField  string   `json:"response_field"`   // upn|email|nameid
	EmployeeField  string   `json:"employee_field"`   // login|email
	NoRole         string   `json:"no_role"`          // deny|portal
	DenyADPassword bool     `json:"deny_ad_password"` // вход паролем AD закрыт (локальные учётки остаются)
}

type SAMLStored struct {
	Tenant   string
	Enabled  bool
	Settings SAMLSettings
	Revision string
	Checked  time.Time
}

type SAMLLogin struct {
	At     time.Time `json:"at"`
	Name   string    `json:"name"`
	Result string    `json:"result"`
}

// SAMLSettings — настройки организации; пустой tenant — включённые (страница входа). nil — единого входа нет.
func (s *Service) SAMLSettings(ctx context.Context, tenant string) (*SAMLStored, error) {
	var out SAMLStored
	var raw []byte
	e := s.pool.QueryRow(ctx, `SELECT s.tenant_id::text,s.enabled,s.settings,s.revision::text,s.checked_at FROM access.saml_settings s JOIN access.tenants t USING(tenant_id)
WHERE t.status='active' AND CASE WHEN $1='' THEN s.enabled ELSE s.tenant_id::text=$1 END`, tenant).Scan(&out.Tenant, &out.Enabled, &raw, &out.Revision, &out.Checked)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return &out, json.Unmarshal(raw, &out.Settings)
}

// PutSAMLSettings сохраняет настройки; revision "" — первая запись. Второй включённый единый вход на центре — Conflict.
func (s *Service) PutSAMLSettings(ctx context.Context, tx pgx.Tx, tenant, revision, actor string, enabled bool, v SAMLSettings) error {
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, `INSERT INTO access.saml_settings(tenant_id,enabled,settings,actor_ref) SELECT $1,$2,$3,$4 WHERE $5='' OR EXISTS(SELECT 1 FROM access.saml_settings WHERE tenant_id=$1)
ON CONFLICT (tenant_id) DO UPDATE SET enabled=EXCLUDED.enabled,settings=EXCLUDED.settings,actor_ref=EXCLUDED.actor_ref,checked_at=now(),updated_at=now(),revision=access.saml_settings.revision+1 WHERE access.saml_settings.revision::text=$5`,
		tenant, enabled, raw, actor, revision)
	var pg *pgconn.PgError
	if errors.As(e, &pg) && pg.ConstraintName == "saml_settings_enabled" {
		return domain.Conflict
	}
	if e != nil {
		return e
	}
	if tag.RowsAffected() == 0 {
		return ErrRevision
	}
	return nil
}

// SAMLChecked отмечает попытку обновить метаданные (следующая — через сутки).
func (s *Service) SAMLChecked(ctx context.Context, tenant string) error {
	_, e := s.pool.Exec(ctx, "UPDATE access.saml_settings SET checked_at=now() WHERE tenant_id=$1", tenant)
	return e
}

// StartSAMLLogin записывает подтверждение до входа: повтор того же подтверждения — ErrAuth. Журнал хранится 30 дней.
func (s *Service) StartSAMLLogin(ctx context.Context, tenant, assertion, name string) error {
	if _, e := s.pool.Exec(ctx, "DELETE FROM access.saml_logins WHERE tenant_id=$1 AND at<now()-interval '30 days'", tenant); e != nil {
		return e
	}
	tag, e := s.pool.Exec(ctx, "INSERT INTO access.saml_logins(tenant_id,assertion_hash,name,result) VALUES($1,$2,left($3,512),'started') ON CONFLICT DO NOTHING", tenant, Digest(assertion), name)
	if e == nil && tag.RowsAffected() == 0 {
		return ErrAuth
	}
	return e
}

func (s *Service) FinishSAMLLogin(ctx context.Context, tenant, assertion, name, result string) error {
	_, e := s.pool.Exec(ctx, "UPDATE access.saml_logins SET name=left($3,512),result=$4 WHERE tenant_id=$1 AND assertion_hash=$2", tenant, Digest(assertion), name, result)
	return e
}

func (s *Service) SAMLLogins(ctx context.Context, tx pgx.Tx, tenant string) ([]SAMLLogin, error) {
	rows, e := tx.Query(ctx, "SELECT at,name,result FROM access.saml_logins WHERE tenant_id=$1 AND result<>'started' ORDER BY at DESC LIMIT 10", tenant)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (SAMLLogin, error) {
		var x SAMLLogin
		e := r.Scan(&x.At, &x.Name, &x.Result)
		x.At = x.At.UTC()
		return x, e
	})
}

// DirectoryRole — роль учётки AD: "" — учётки ещё нет (сотрудник без роли); отключённая — ErrAuth.
func (s *Service) DirectoryRole(ctx context.Context, tenant, login string) (string, error) {
	username, ok := DirectoryUsername(login)
	if !ok || !identifier.Valid(tenant) {
		return "", ErrAuth
	}
	var role, source, owner string
	var enabled bool
	e := s.pool.QueryRow(ctx, "SELECT role,auth_source,tenant_id::text,enabled FROM access.users WHERE username=$1", username).Scan(&role, &source, &owner, &enabled)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", nil
	}
	if e == nil && (!enabled || source != "directory" || owner != tenant) {
		return "", ErrAuth
	}
	return role, e
}
