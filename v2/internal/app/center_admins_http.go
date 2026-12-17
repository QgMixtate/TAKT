package app

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/responsibility"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// 16.12 (просьба пользователя №7, макет 56): «Оргструктура → Администраторы центра». Список всех учёток с ролью
// «Администратор» (в т.ч. первичная admin и резервные без сотрудника), новый администратор — локальная учётка с
// разовым паролем (показывается один раз, браузер потом сохраняет свой пароль), сброс пароля, отключение, завершение
// сессий, снятие прав. Последний включённый администратор не отключается (LAST_ADMIN). Пароли не хранятся и не пишутся
// в аудит.

// CenterAdmin — строка c27 CenterAdmin.
type CenterAdmin struct {
	UserID         string     `json:"user_id"`
	Username       string     `json:"username"`
	Name           *string    `json:"name"`
	SubjectID      *string    `json:"subject_id"`
	Source         string     `json:"auth_source"`
	Enabled        bool       `json:"enabled"`
	ChangeRequired bool       `json:"password_change_required"`
	PasswordSetAt  *time.Time `json:"password_changed_at"`
	LastLogin      *time.Time `json:"last_login_at"`
	CreatedAt      *time.Time `json:"created_at"`
	DisabledAt     *time.Time `json:"disabled_at"`
	Sessions       int        `json:"sessions"`
	Bootstrap      bool       `json:"bootstrap"`
	Revision       string     `json:"revision"`
	Admin          bool       `json:"admin"` // №195: false — права сняты (учётка видна здесь, чтобы вернуть права или удалить)
}

// CenterAdminResult — ответ на изменение: строка (null — права сняты) и разовый пароль только при создании/сбросе.
type CenterAdminResult struct {
	Admin           *CenterAdmin `json:"admin"`
	OneTimePassword *string      `json:"one_time_password"`
	SessionsEnded   int          `json:"sessions_ended"`
}

const centerAdminSelect = `SELECT u.user_id::text,u.username,s.name,s.subject_id::text,u.auth_source,u.enabled,u.password_change_required,
(SELECT max(e.occurred_at) FROM access.security_events e WHERE e.tenant_id=u.tenant_id AND e.object_id=u.user_id AND e.action IN ('user.password_changed','console.user_created','console.password_reset')),
u.last_login_at,
(SELECT min(e.occurred_at) FROM access.security_events e WHERE e.tenant_id=u.tenant_id AND e.object_id=u.user_id),
(SELECT max(e.occurred_at) FROM access.security_events e WHERE e.tenant_id=u.tenant_id AND e.object_id=u.user_id AND e.action='user.login_changed' AND NOT u.enabled),
(SELECT count(*) FROM access.credentials c WHERE c.user_id=u.user_id AND c.kind='session' AND c.revoked_at IS NULL AND c.expires_at>clock_timestamp() AND c.user_revision=u.revision)::int,
EXISTS(SELECT 1 FROM access.bootstrap_state b WHERE b.user_id=u.user_id),u.revision::text,u.role='admin'
FROM access.users u LEFT JOIN responsibility.subjects s ON s.tenant_id=u.tenant_id AND s.user_id=u.user_id
WHERE u.tenant_id=$1 AND u.removed_at IS NULL AND (u.role='admin' OR ` + formerAdmin + `)`

// formerAdmin — №195: учётка, с которой права сняты на этом экране, остаётся в списке (иначе её не найти и не удалить).
const formerAdmin = `EXISTS(SELECT 1 FROM audit.audit_events x WHERE x.tenant_id=u.tenant_id AND x.object_type='user' AND x.object_id=u.user_id::text AND x.action='access.center_admin_revoked')`

func scanCenterAdmins(rows pgx.Rows) ([]CenterAdmin, error) {
	defer rows.Close()
	out := []CenterAdmin{}
	for rows.Next() {
		var x CenterAdmin
		if e := rows.Scan(&x.UserID, &x.Username, &x.Name, &x.SubjectID, &x.Source, &x.Enabled, &x.ChangeRequired, &x.PasswordSetAt, &x.LastLogin, &x.CreatedAt, &x.DisabledAt, &x.Sessions, &x.Bootstrap, &x.Revision, &x.Admin); e != nil {
			return nil, e
		}
		if x.ChangeRequired || x.Source != "local" {
			x.PasswordSetAt = nil // разовый не считается «сменён»; пароль AD проверяет каталог
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

func (r *Registry) centerAdmin(ctx context.Context, tx pgx.Tx, tenant, user string) (*CenterAdmin, error) {
	rows, e := tx.Query(ctx, centerAdminSelect+" AND u.user_id=$2", tenant, user)
	if e != nil {
		return nil, e
	}
	items, e := scanCenterAdmins(rows)
	if e != nil || len(items) == 0 {
		return nil, e
	}
	return &items[0], nil
}

type centerAdminCreate struct {
	Username string `json:"username"`
	Name     string `json:"name"`
	Contact  string `json:"contact,omitempty"`
}

type centerAdminPatch struct {
	Revision string `json:"revision"`
	Enabled  bool   `json:"enabled"`
	Admin    *bool  `json:"admin,omitempty"` // false — снять права администратора (роль «Просмотр»)
}

func (r *Registry) centerAdminDo(w http.ResponseWriter, req *http.Request, status int, do func(ctx context.Context, tx pgx.Tx, id accessport.Identity, out *CenterAdminResult) (string, error)) {
	ctx, cancel, id := cmdbContext(req)
	defer cancel()
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		loginError(w, req, e)
		return
	}
	defer tx.Rollback(ctx)
	var out CenterAdminResult
	user, e := do(ctx, tx, id, &out)
	if e == nil {
		out.Admin, e = r.centerAdmin(ctx, tx, id.TenantID, user)
	}
	if e == nil {
		e = tx.Commit(ctx)
	}
	if e != nil {
		loginError(w, req, e)
		return
	}
	w.Header().Set("Cache-Control", "no-store") // разовый пароль не кэшируется
	registryJSONStatus(w, status, out)
}

// adminUser — учётка организации с ролью «Администратор» или с правами, снятыми на этом экране (№195).
func adminUser(ctx context.Context, tx pgx.Tx, tenant, user string, former ...bool) error {
	if !identifier.Valid(user) {
		return domain.NotFound
	}
	var ok bool
	if e := tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM access.users u WHERE u.tenant_id=$1 AND u.user_id=$2 AND u.removed_at IS NULL AND (u.role='admin' OR $3 AND "+formerAdmin+"))", tenant, user, len(former) > 0 && former[0]).Scan(&ok); e != nil {
		return e
	}
	if !ok {
		return domain.NotFound
	}
	return nil
}

func (r *Registry) centerAdminHandlers() map[string]route51 {
	if r.Accounts == nil {
		return map[string]route51{}
	}
	return map[string]route51{
		"GET /api/v1/center-admins": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			tx, e := r.adminTx(ctx, id, "sources:admin")
			if e != nil {
				loginError(w, req, e)
				return
			}
			defer tx.Rollback(ctx)
			rows, e := tx.Query(ctx, centerAdminSelect+" ORDER BY u.username", id.TenantID)
			var items []CenterAdmin
			if e == nil {
				items, e = scanCenterAdmins(rows)
			}
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			registryJSONStatus(w, http.StatusOK, map[string]any{"items": items})
		})},
		"POST /api/v1/center-admins": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body centerAdminCreate
			if !readOperationBody(w, req, &body) {
				return
			}
			r.centerAdminDo(w, req, http.StatusCreated, func(ctx context.Context, tx pgx.Tx, id accessport.Identity, out *CenterAdminResult) (string, error) {
				name, contact := strings.TrimSpace(body.Name), strings.TrimSpace(body.Contact)
				if name == "" {
					return "", access.ErrInvalid
				}
				if contact == "" {
					contact = "учётная запись ТАКТ " + strings.ToLower(strings.TrimSpace(body.Username))
				}
				user, p, e := r.Accounts.CreateLocalLogin(ctx, tx, id, body.Username, "admin")
				if e != nil {
					return "", e
				}
				out.OneTimePassword = &p
				s, e := r.Owners.CreateSubject(ctx, tx, id.TenantID, responsibility.SubjectInput{Kind: "person", Name: &name, Contact: &contact})
				if e != nil {
					return "", e
				}
				if e = r.Owners.LinkPortalUser(ctx, tx, id.TenantID, s.ID, user); e != nil {
					return "", e
				}
				return user, r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "access.center_admin_created", "user", user)
			})
		})},
		"PATCH /api/v1/center-admins/{user_id}": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body centerAdminPatch
			if !readOperationBody(w, req, &body) {
				return
			}
			user := req.PathValue("user_id")
			r.centerAdminDo(w, req, http.StatusOK, func(ctx context.Context, tx pgx.Tx, id accessport.Identity, _ *CenterAdminResult) (string, error) {
				if e := adminUser(ctx, tx, id.TenantID, user, true); e != nil {
					return "", e
				}
				var role string
				if e := tx.QueryRow(ctx, "SELECT role FROM access.users WHERE tenant_id=$1 AND user_id=$2", id.TenantID, user).Scan(&role); e != nil {
					return "", e
				}
				action := "access.center_admin_changed"
				switch {
				case body.Admin != nil && !*body.Admin:
					role, action = "viewer", "access.center_admin_revoked"
				case body.Admin != nil && *body.Admin && role != "admin":
					role, action = "admin", "access.center_admin_restored" // №195: вернуть права
				}
				if e := r.Accounts.ChangeLogin(ctx, tx, id, user, body.Revision, role, body.Enabled); e != nil {
					return "", e
				}
				return user, r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "user", user)
			})
		})},
		// №195: удалить учётку администратора (или бывшего): вход невозможен, логин свободен, сотрудник остаётся.
		"DELETE /api/v1/center-admins/{user_id}": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			revision := req.URL.Query().Get("revision")
			user := req.PathValue("user_id")
			r.centerAdminDo(w, req, http.StatusOK, func(ctx context.Context, tx pgx.Tx, id accessport.Identity, _ *CenterAdminResult) (string, error) {
				if e := adminUser(ctx, tx, id.TenantID, user, true); e != nil {
					return "", e
				}
				if e := r.Accounts.RemoveLogin(ctx, tx, id, user, revision); e != nil {
					return "", e
				}
				if e := r.Owners.UnlinkUser(ctx, tx, id.TenantID, user); e != nil {
					return "", e
				}
				return user, r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "access.center_admin_removed", "user", user)
			})
		})},
		"POST /api/v1/center-admins/{user_id}/password-reset": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if !readOperationBody(w, req, &struct{}{}) {
				return
			}
			user := req.PathValue("user_id")
			r.centerAdminDo(w, req, http.StatusOK, func(ctx context.Context, tx pgx.Tx, id accessport.Identity, out *CenterAdminResult) (string, error) {
				if e := adminUser(ctx, tx, id.TenantID, user); e != nil {
					return "", e
				}
				p, e := r.Accounts.ResetLocalPassword(ctx, tx, id, user)
				if errors.Is(e, access.ErrNotFound) {
					return "", access.ErrInvalid // учётка AD: пароль меняется в AD
				}
				if e != nil {
					return "", e
				}
				out.OneTimePassword = &p
				return user, r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "access.center_admin_password_reset", "user", user)
			})
		})},
		"POST /api/v1/center-admins/{user_id}/sessions-end": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if !readOperationBody(w, req, &struct{}{}) {
				return
			}
			user := req.PathValue("user_id")
			r.centerAdminDo(w, req, http.StatusOK, func(ctx context.Context, tx pgx.Tx, id accessport.Identity, out *CenterAdminResult) (string, error) {
				if e := adminUser(ctx, tx, id.TenantID, user); e != nil {
					return "", e
				}
				n, e := r.Accounts.EndSessions(ctx, tx, id, user)
				if e != nil {
					return "", e
				}
				out.SessionsEnded = n
				return user, r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "access.center_admin_sessions_ended", "user", user)
			})
		})},
	}
}
