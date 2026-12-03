package app

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/jackc/pgx/v5"
)

// ISSUES №159 (макеты 20–21, решения пользователя 03.12): «Вход в ТАКТ» в карточке сотрудника «Оргструктуры».
// Администратор разрешает вход учёткой AD (роль даёт он; группы AD не влияют) или создаёт локальную учётку с
// разовым паролем, меняет роль, запрещает вход, сбрасывает пароль, завершает сессии. Разовый пароль возвращается
// только в ответе на создание/сброс и нигде не хранится и не журналируется.

// SubjectLoginDetail — ответ c27 SubjectLoginDetail.
type SubjectLoginDetail struct {
	Subject         string            `json:"subject_id"`
	Login           *access.LoginInfo `json:"login"`
	OneTimePassword *string           `json:"one_time_password"`
	SessionsEnded   int               `json:"sessions_ended"`
}

type loginCreate struct {
	Kind     string `json:"kind"` // directory | local
	Role     string `json:"role"`
	Username string `json:"username,omitempty"`
}

type loginPatch struct {
	Revision string `json:"revision"`
	Role     string `json:"role"`
	Enabled  bool   `json:"enabled"`
}

// subjectLoginTx — запись сотрудника и его пользователь (если связан); только действующий человек.
func (r *Registry) subjectLoginTx(ctx context.Context, tx pgx.Tx, tenant, subject string) (kind, origin string, directoryLogin, userID *string, e error) {
	var active bool
	e = tx.QueryRow(ctx, "SELECT kind,origin,directory_login,user_id::text,active FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=$2", tenant, subject).Scan(&kind, &origin, &directoryLogin, &userID, &active)
	if errors.Is(e, pgx.ErrNoRows) {
		return "", "", nil, nil, domain.NotFound
	}
	if e == nil && (kind != "person" || !active) {
		e = domain.Invalid
	}
	return
}

func (r *Registry) loginDetail(ctx context.Context, tx pgx.Tx, tenant, subject string, user *string) (SubjectLoginDetail, error) {
	out := SubjectLoginDetail{Subject: subject}
	if user == nil {
		return out, nil
	}
	infos, e := r.Accounts.LoginInfos(ctx, tx, tenant, []string{*user})
	if e != nil {
		return out, e
	}
	if x, ok := infos[*user]; ok {
		out.Login = &x
	}
	return out, nil
}

func (r *Registry) SubjectLogin(ctx context.Context, id accessport.Identity, subject string) (SubjectLoginDetail, error) {
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return SubjectLoginDetail{}, e
	}
	defer tx.Rollback(ctx)
	var user *string
	e = tx.QueryRow(ctx, "SELECT user_id::text FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=$2", id.TenantID, subject).Scan(&user)
	if errors.Is(e, pgx.ErrNoRows) {
		return SubjectLoginDetail{}, domain.NotFound
	}
	if e != nil {
		return SubjectLoginDetail{}, e
	}
	out, e := r.loginDetail(ctx, tx, id.TenantID, subject, user)
	if e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

// CreateSubjectLogin — «Разрешить вход в ТАКТ…»: учётка AD (сотрудник из каталога) или локальная с разовым паролем.
func (r *Registry) CreateSubjectLogin(ctx context.Context, id accessport.Identity, subject string, in loginCreate) (SubjectLoginDetail, error) {
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return SubjectLoginDetail{}, e
	}
	defer tx.Rollback(ctx)
	_, origin, directoryLogin, user, e := r.subjectLoginTx(ctx, tx, id.TenantID, subject)
	if e != nil {
		return SubjectLoginDetail{}, e
	}
	if user != nil {
		return SubjectLoginDetail{}, domain.Conflict // вход уже есть — менять через PATCH
	}
	var userID string
	var password *string
	switch {
	case in.Kind == "directory" && origin == "ldap" && directoryLogin != nil && *directoryLogin != "":
		if userID, e = r.Accounts.CreateDirectoryLogin(ctx, tx, id, *directoryLogin, in.Role); e != nil {
			return SubjectLoginDetail{}, e
		}
	case in.Kind == "local" && strings.TrimSpace(in.Username) != "":
		var p string
		if userID, p, e = r.Accounts.CreateLocalLogin(ctx, tx, id, in.Username, in.Role); e != nil {
			return SubjectLoginDetail{}, e
		}
		password = &p
	default:
		return SubjectLoginDetail{}, domain.Invalid
	}
	if e = r.Owners.LinkPortalUser(ctx, tx, id.TenantID, subject, userID); e != nil {
		return SubjectLoginDetail{}, e
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "responsibility.login_created", "subject", subject); e != nil {
		return SubjectLoginDetail{}, e
	}
	out, e := r.loginDetail(ctx, tx, id.TenantID, subject, &userID)
	if e != nil {
		return out, e
	}
	out.OneTimePassword = password
	return out, tx.Commit(ctx)
}

// subjectUser — связанный пользователь сотрудника (вход должен быть).
func (r *Registry) subjectUser(ctx context.Context, tx pgx.Tx, tenant, subject string) (string, error) {
	var user *string
	e := tx.QueryRow(ctx, "SELECT user_id::text FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=$2", tenant, subject).Scan(&user)
	if errors.Is(e, pgx.ErrNoRows) || (e == nil && user == nil) {
		return "", domain.NotFound
	}
	if e != nil {
		return "", e
	}
	return *user, nil
}

func (r *Registry) loginAction(ctx context.Context, id accessport.Identity, subject, action string, do func(tx pgx.Tx, user string, out *SubjectLoginDetail) error) (SubjectLoginDetail, error) {
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return SubjectLoginDetail{}, e
	}
	defer tx.Rollback(ctx)
	user, e := r.subjectUser(ctx, tx, id.TenantID, subject)
	if e != nil {
		return SubjectLoginDetail{}, e
	}
	out := SubjectLoginDetail{Subject: subject}
	if e = do(tx, user, &out); e != nil {
		return out, e
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "subject", subject); e != nil {
		return out, e
	}
	detail, e := r.loginDetail(ctx, tx, id.TenantID, subject, &user)
	if e != nil {
		return out, e
	}
	out.Login = detail.Login
	return out, tx.Commit(ctx)
}

func loginError(w http.ResponseWriter, req *http.Request, e error) {
	switch {
	case errors.Is(e, access.ErrExists):
		access.APIError(w, 409, "USERNAME_EXISTS")
	case errors.Is(e, access.ErrLastAdmin):
		access.APIError(w, 409, "LAST_ADMIN")
	case errors.Is(e, access.ErrInvalid):
		access.APIError(w, 422, "INVALID_INPUT")
	default:
		cmdbError(w, req, e)
	}
}

func (r *Registry) loginHandlers(h map[string]struct {
	permission string
	handler    http.Handler
}) {
	if r.Accounts == nil {
		return
	}
	type route = struct {
		permission string
		handler    http.Handler
	}
	one := func(do func(ctx context.Context, id accessport.Identity, subject string, req *http.Request, w http.ResponseWriter) (SubjectLoginDetail, int, bool)) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			out, status, ok := do(ctx, id, req.PathValue("subject_id"), req, w)
			if !ok {
				return
			}
			w.Header().Set("Cache-Control", "no-store") // разовый пароль не кэшируется
			registryJSONStatus(w, status, out)
		})
	}
	h["GET /api/v1/subjects/{subject_id}/login"] = route{"sources:admin", one(func(ctx context.Context, id accessport.Identity, s string, req *http.Request, w http.ResponseWriter) (SubjectLoginDetail, int, bool) {
		if _, ok := queryOnly(w, req); !ok {
			return SubjectLoginDetail{}, 0, false
		}
		out, e := r.SubjectLogin(ctx, id, s)
		if e != nil {
			loginError(w, req, e)
			return out, 0, false
		}
		return out, http.StatusOK, true
	})}
	h["POST /api/v1/subjects/{subject_id}/login"] = route{"sources:admin", one(func(ctx context.Context, id accessport.Identity, s string, req *http.Request, w http.ResponseWriter) (SubjectLoginDetail, int, bool) {
		var body loginCreate
		if !readOperationBody(w, req, &body) {
			return SubjectLoginDetail{}, 0, false
		}
		out, e := r.CreateSubjectLogin(ctx, id, s, body)
		if e != nil {
			loginError(w, req, e)
			return out, 0, false
		}
		return out, http.StatusCreated, true
	})}
	h["PATCH /api/v1/subjects/{subject_id}/login"] = route{"sources:admin", one(func(ctx context.Context, id accessport.Identity, s string, req *http.Request, w http.ResponseWriter) (SubjectLoginDetail, int, bool) {
		var body loginPatch
		if !readOperationBody(w, req, &body) {
			return SubjectLoginDetail{}, 0, false
		}
		out, e := r.loginAction(ctx, id, s, "responsibility.login_changed", func(tx pgx.Tx, user string, _ *SubjectLoginDetail) error {
			return r.Accounts.ChangeLogin(ctx, tx, id, user, body.Revision, body.Role, body.Enabled)
		})
		if e != nil {
			loginError(w, req, e)
			return out, 0, false
		}
		return out, http.StatusOK, true
	})}
	h["POST /api/v1/subjects/{subject_id}/login/password-reset"] = route{"sources:admin", one(func(ctx context.Context, id accessport.Identity, s string, req *http.Request, w http.ResponseWriter) (SubjectLoginDetail, int, bool) {
		if !readOperationBody(w, req, &struct{}{}) {
			return SubjectLoginDetail{}, 0, false
		}
		out, e := r.loginAction(ctx, id, s, "responsibility.login_password_reset", func(tx pgx.Tx, user string, out *SubjectLoginDetail) error {
			p, e := r.Accounts.ResetLocalPassword(ctx, tx, id, user)
			out.OneTimePassword = &p
			return e
		})
		if e != nil {
			loginError(w, req, e)
			return out, 0, false
		}
		return out, http.StatusOK, true
	})}
	h["POST /api/v1/subjects/{subject_id}/login/sessions-end"] = route{"sources:admin", one(func(ctx context.Context, id accessport.Identity, s string, req *http.Request, w http.ResponseWriter) (SubjectLoginDetail, int, bool) {
		if !readOperationBody(w, req, &struct{}{}) {
			return SubjectLoginDetail{}, 0, false
		}
		out, e := r.loginAction(ctx, id, s, "responsibility.login_sessions_ended", func(tx pgx.Tx, user string, out *SubjectLoginDetail) error {
			n, e := r.Accounts.EndSessions(ctx, tx, id, user)
			out.SessionsEnded = n
			return e
		})
		if e != nil {
			loginError(w, req, e)
			return out, 0, false
		}
		return out, http.StatusOK, true
	})}
}

// directoryMainLogin — вход учёткой AD с основного экрана (№159): тот же путь, что у портала (предел попыток,
// одна запись оргструктуры, bind в каталог, GUID), роль — та, что дал администратор (новый — заявитель).
func (r *Registry) directoryMainLogin(auth *access.HTTP) func(ctx context.Context, login, password string) (access.Session, string, error) {
	return func(ctx context.Context, login, password string) (access.Session, string, error) {
		login = strings.TrimSpace(login)
		if i := strings.LastIndex(login, `\`); i >= 0 {
			login = login[i+1:]
		}
		if i := strings.Index(login, "@"); i >= 0 {
			login = login[:i]
		}
		username, ok := access.DirectoryUsername(login)
		if !ok {
			return access.Session{}, "", access.ErrAuth
		}
		if e := auth.Throttle(ctx, username); e != nil {
			return access.Session{}, "", e
		}
		return r.directoryLogin(ctx, auth, login, password, true)
	}
}
