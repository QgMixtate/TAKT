package access

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"math/big"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// ISSUES №159 (решения пользователя 03.12, макеты 20–21): учётки входа ведёт администратор в карточке сотрудника.
// Сотрудник из AD входит паролем AD (в ТАКТ пароль не хранится), роль даёт администратор; локальная учётка — с
// разовым паролем: он показывается администратору один раз, действует 24 ч и годится только для смены пароля.

var (
	// ErrLastAdmin — изменение оставило бы организацию без включённого администратора.
	ErrLastAdmin = errors.New("last enabled administrator")
	// ErrExists — логин уже занят.
	ErrExists = errors.New("username already exists")
	// ErrPasswordChange — вход разовым паролем: сессия не выдаётся, сначала смена пароля.
	ErrPasswordChange = errors.New("password change required")
	// ErrWrongPassword — при смене своего пароля неверен текущий.
	ErrWrongPassword = errors.New("current password invalid")
	// ErrNotFound и ErrRevision — как в остальных модулях (HTTP 404 и 412).
	ErrNotFound = domain.NotFound
	ErrRevision = domain.Revision
)

// LoginInfo — сведения о входе для карточки сотрудника (без секретов).
type LoginInfo struct {
	UserID         string     `json:"user_id"`
	Username       string     `json:"username"`
	Role           string     `json:"role"`
	Enabled        bool       `json:"enabled"`
	Source         string     `json:"auth_source"`
	LastLogin      *time.Time `json:"last_login_at"`
	ChangeRequired bool       `json:"password_change_required"`
	Sessions       int        `json:"sessions"`
	Revision       string     `json:"revision"`
}

func validRole(r string) bool {
	return r == "admin" || r == "operator" || r == "viewer" || r == "requester"
}

// oneTimePassword — 4 группы по 4 знака без похожих (0/O, 1/l/I): ~79 бит, легко продиктовать.
func oneTimePassword() (string, error) {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
	var b strings.Builder
	for i := 0; i < 16; i++ {
		if i > 0 && i%4 == 0 {
			b.WriteByte('-')
		}
		n, e := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
		if e != nil {
			return "", e
		}
		b.WriteByte(alphabet[n.Int64()])
	}
	return b.String(), nil
}

func newSalt() ([]byte, error) {
	salt := make([]byte, 16)
	_, e := rand.Read(salt)
	return salt, e
}

// LoginInfos — сведения о входе пользователей организации.
func (s *Service) LoginInfos(ctx context.Context, tx pgx.Tx, tenant string, users []string) (map[string]LoginInfo, error) {
	out := map[string]LoginInfo{}
	if len(users) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT u.user_id::text,u.username,u.role,u.enabled,u.auth_source,u.last_login_at,u.password_change_required,u.revision::text,
(SELECT count(*) FROM access.credentials c WHERE c.user_id=u.user_id AND c.kind='session' AND c.revoked_at IS NULL AND c.expires_at>clock_timestamp() AND c.user_revision=u.revision)::int
FROM access.users u WHERE u.tenant_id=$1 AND u.user_id=ANY($2::uuid[])`, tenant, users)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var x LoginInfo
		if e = rows.Scan(&x.UserID, &x.Username, &x.Role, &x.Enabled, &x.Source, &x.LastLogin, &x.ChangeRequired, &x.Revision, &x.Sessions); e != nil {
			return nil, e
		}
		out[x.UserID] = x
	}
	return out, rows.Err()
}

// CreateLocalLogin — локальная учётка с ролью и разовым паролем (вернуть администратору один раз).
func (s *Service) CreateLocalLogin(ctx context.Context, tx pgx.Tx, actor port.Identity, username, role string) (userID, password string, e error) {
	username = normalize(strings.TrimSpace(username))
	if !usernamePattern.MatchString(username) || strings.HasPrefix(username, "ad.") || !validRole(role) || role == "requester" {
		return "", "", ErrInvalid
	}
	if password, e = oneTimePassword(); e != nil {
		return "", "", e
	}
	salt, e := newSalt()
	if e != nil {
		return "", "", e
	}
	userID = identifier.New()
	tag, e := tx.Exec(ctx, `INSERT INTO access.users(user_id,tenant_id,username,password_salt,password_hash,role,auth_source,password_change_required,password_expires_at)
VALUES($1,$2,$3,$4,$5,$6,'local',true,clock_timestamp()+interval '24 hours') ON CONFLICT(username) DO NOTHING`, userID, actor.TenantID, username, salt, derive(password, salt), role)
	if e != nil {
		return "", "", e
	}
	if tag.RowsAffected() == 0 {
		return "", "", ErrExists
	}
	return userID, password, s.event(ctx, tx, actor, "user.login_created", userID)
}

// CreateDirectoryLogin — вход учёткой AD с ролью от администратора. Если сотрудник уже входил на портал (заявитель),
// его пользователь получает роль; локальный пользователь с тем же именем — отказ.
func (s *Service) CreateDirectoryLogin(ctx context.Context, tx pgx.Tx, actor port.Identity, login, role string) (string, error) {
	username, ok := DirectoryUsername(login)
	if !ok || !validRole(role) {
		return "", ErrInvalid
	}
	var userID, tenant, source string
	e := tx.QueryRow(ctx, "SELECT user_id::text,tenant_id::text,auth_source FROM access.users WHERE username=$1 FOR UPDATE", username).Scan(&userID, &tenant, &source)
	switch {
	case errors.Is(e, pgx.ErrNoRows):
		salt, e := newSalt()
		if e != nil {
			return "", e
		}
		unusable := make([]byte, 32)
		if _, e = rand.Read(unusable); e != nil {
			return "", e
		}
		userID = identifier.New()
		if _, e = tx.Exec(ctx, "INSERT INTO access.users(user_id,tenant_id,username,password_salt,password_hash,role,auth_source) VALUES($1,$2,$3,$4,$5,$6,'directory')",
			userID, actor.TenantID, username, salt, unusable, role); e != nil {
			return "", e
		}
	case e != nil:
		return "", e
	case tenant != actor.TenantID || source != "directory":
		return "", ErrExists
	default:
		if _, e = tx.Exec(ctx, "UPDATE access.users SET role=$2,enabled=true,revision=revision+1 WHERE user_id=$1", userID, role); e != nil {
			return "", e
		}
	}
	return userID, s.event(ctx, tx, actor, "user.login_created", userID)
}

// keepAdmin — после изменения в организации остаётся хотя бы один включённый администратор.
func keepAdmin(ctx context.Context, tx pgx.Tx, tenant string) error {
	var n int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM access.users WHERE tenant_id=$1 AND role='admin' AND enabled", tenant).Scan(&n); e != nil {
		return e
	}
	if n == 0 {
		return ErrLastAdmin
	}
	return nil
}

// ChangeLogin — роль и вход разрешён/запрещён (с ревизией). Изменение отменяет сессии пользователя (ревизия).
func (s *Service) ChangeLogin(ctx context.Context, tx pgx.Tx, actor port.Identity, userID, revision, role string, enabled bool) error {
	if !identifier.Valid(userID) || !validRole(role) {
		return ErrInvalid
	}
	var source, current string
	e := tx.QueryRow(ctx, "SELECT auth_source,revision::text FROM access.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE", actor.TenantID, userID).Scan(&source, &current)
	if errors.Is(e, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if e != nil {
		return e
	}
	if subtle.ConstantTimeCompare([]byte(current), []byte(revision)) != 1 {
		return ErrRevision
	}
	if role == "requester" && source != "directory" {
		return ErrInvalid // заявитель — только учётка AD (портал обращений)
	}
	if _, e = tx.Exec(ctx, "UPDATE access.users SET role=$3,enabled=$4,revision=revision+1 WHERE tenant_id=$1 AND user_id=$2", actor.TenantID, userID, role, enabled); e != nil {
		return e
	}
	if e = keepAdmin(ctx, tx, actor.TenantID); e != nil {
		return e
	}
	return s.event(ctx, tx, actor, "user.login_changed", userID)
}

// RemoveLogin — ISSUES №195: удалить учётку. Строка остаётся (на неё ссылаются события безопасности и сотрудник), но
// вход невозможен (отключена, роль «Просмотр», сессии и токены отозваны), а логин освобождается для новой учётки.
// Себя удалить нельзя; последний включённый администратор не удаляется (ErrLastAdmin).
func (s *Service) RemoveLogin(ctx context.Context, tx pgx.Tx, actor port.Identity, userID, revision string) error {
	if !identifier.Valid(userID) || userID == actor.UserID {
		return ErrInvalid
	}
	var current string
	e := tx.QueryRow(ctx, "SELECT revision::text FROM access.users WHERE tenant_id=$1 AND user_id=$2 AND removed_at IS NULL FOR UPDATE", actor.TenantID, userID).Scan(&current)
	if errors.Is(e, pgx.ErrNoRows) {
		return ErrNotFound
	}
	if e != nil {
		return e
	}
	if subtle.ConstantTimeCompare([]byte(current), []byte(revision)) != 1 {
		return ErrRevision
	}
	if _, e = tx.Exec(ctx, `UPDATE access.users SET role='viewer',enabled=false,removed_at=clock_timestamp(),revision=revision+1,
 username=left(username,100)||'.removed-'||substr(md5(user_id::text),1,8) WHERE tenant_id=$1 AND user_id=$2`, actor.TenantID, userID); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE access.credentials SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL", actor.TenantID, userID); e != nil {
		return e
	}
	if e = keepAdmin(ctx, tx, actor.TenantID); e != nil {
		return e
	}
	return s.event(ctx, tx, actor, "user.login_removed", userID)
}

// ResetLocalPassword — новый разовый пароль локальной учётки; прежний пароль и все сессии отменяются.
func (s *Service) ResetLocalPassword(ctx context.Context, tx pgx.Tx, actor port.Identity, userID string) (string, error) {
	if !identifier.Valid(userID) {
		return "", ErrInvalid
	}
	password, e := oneTimePassword()
	if e != nil {
		return "", e
	}
	salt, e := newSalt()
	if e != nil {
		return "", e
	}
	tag, e := tx.Exec(ctx, `UPDATE access.users SET password_salt=$3,password_hash=$4,password_change_required=true,password_expires_at=clock_timestamp()+interval '24 hours',revision=revision+1
WHERE tenant_id=$1 AND user_id=$2 AND auth_source='local'`, actor.TenantID, userID, salt, derive(password, salt))
	if e != nil {
		return "", e
	}
	if tag.RowsAffected() == 0 {
		return "", ErrNotFound
	}
	return password, s.event(ctx, tx, actor, "user.password_reset", userID)
}

// EndSessions — завершить все сессии и токены CLI пользователя.
func (s *Service) EndSessions(ctx context.Context, tx pgx.Tx, actor port.Identity, userID string) (int, error) {
	if !identifier.Valid(userID) {
		return 0, ErrInvalid
	}
	tag, e := tx.Exec(ctx, "UPDATE access.credentials SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND user_id=$2 AND revoked_at IS NULL AND expires_at>clock_timestamp()", actor.TenantID, userID)
	if e != nil {
		return 0, e
	}
	return int(tag.RowsAffected()), s.event(ctx, tx, actor, "user.sessions_ended", userID)
}

// ChangeOwnPassword — сотрудник меняет свой пароль (обязательно после разового). Остальные его сессии отменяются;
// текущая продолжает работать с новой ревизией.
func (s *Service) ChangeOwnPassword(ctx context.Context, id port.Identity, current, next string) error {
	if !validPassword(next) || len(current) < 1 || len(current) > 1024 || current == next {
		return ErrInvalid
	}
	tx, e := s.pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	var salt, stored []byte
	var source string
	if e = tx.QueryRow(ctx, "SELECT password_salt,password_hash,auth_source FROM access.users WHERE tenant_id=$1 AND user_id=$2 FOR UPDATE", id.TenantID, id.UserID).Scan(&salt, &stored, &source); e != nil {
		return e
	}
	if source != "local" {
		return ErrInvalid // пароль учётки AD меняется в AD
	}
	if subtle.ConstantTimeCompare(derive(current, salt), stored) != 1 {
		return ErrWrongPassword
	}
	newSaltBytes, e := newSalt()
	if e != nil {
		return e
	}
	var revision string
	if e = tx.QueryRow(ctx, `UPDATE access.users SET password_salt=$3,password_hash=$4,password_change_required=false,password_expires_at=NULL,revision=revision+1
WHERE tenant_id=$1 AND user_id=$2 RETURNING revision::text`, id.TenantID, id.UserID, newSaltBytes, derive(next, newSaltBytes)).Scan(&revision); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE access.credentials SET revoked_at=clock_timestamp() WHERE user_id=$1 AND credential_id<>$2 AND revoked_at IS NULL", id.UserID, id.CredentialID); e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE access.credentials SET user_revision=$2 WHERE credential_id=$1", id.CredentialID, revision); e != nil {
		return e
	}
	if e = s.event(ctx, tx, id, "user.password_changed", id.UserID); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// DisableDirectoryLogins — сотрудники, выбывшие из каталога: вход учёткой AD прекращается (роль остаётся в истории).
func (s *Service) DisableDirectoryLogins(ctx context.Context, tx pgx.Tx, tenant string, users []string) error {
	if len(users) == 0 {
		return nil
	}
	_, e := tx.Exec(ctx, "UPDATE access.users SET enabled=false,revision=revision+1 WHERE tenant_id=$1 AND user_id=ANY($2::uuid[]) AND auth_source='directory' AND enabled", tenant, users)
	return e
}

// ChangeInitialPassword — первый вход по разовому паролю (без сессии): разовый пароль и срок проверяются, задаётся
// свой пароль, выдаётся обычная сессия с ролью учётки. Тот же предел попыток и общий отказ, что у входа.
func (s *Service) ChangeInitialPassword(ctx context.Context, username, current, next string) (Session, string, error) {
	username = normalize(username)
	if !usernamePattern.MatchString(username) || len(current) < 1 || len(current) > 1024 {
		return Session{}, "", ErrAuth
	}
	if !validPassword(next) || current == next {
		return Session{}, "", ErrInvalid
	}
	if e := s.rate(ctx, username); e != nil {
		return Session{}, "", e
	}
	tx, e := s.pool.Begin(ctx)
	if e != nil {
		return Session{}, "", e
	}
	defer tx.Rollback(ctx)
	var userID, tenantID, role string
	var salt, stored []byte
	var ok bool
	e = tx.QueryRow(ctx, `SELECT u.user_id::text,u.tenant_id::text,u.role,u.password_salt,u.password_hash,
u.enabled AND t.status='active' AND u.password_change_required AND (u.password_expires_at IS NULL OR u.password_expires_at>clock_timestamp())
FROM access.users u JOIN access.tenants t USING(tenant_id) WHERE u.username=$1 AND u.auth_source='local' FOR UPDATE OF u`, username).Scan(&userID, &tenantID, &role, &salt, &stored, &ok)
	missing := errors.Is(e, pgx.ErrNoRows)
	if e != nil && !missing {
		return Session{}, "", e
	}
	if missing {
		salt, stored = s.dummySalt, s.dummyHash
	}
	if subtle.ConstantTimeCompare(derive(current, salt), stored) != 1 || missing || !ok {
		return Session{}, "", ErrAuth
	}
	fresh, e := newSalt()
	if e != nil {
		return Session{}, "", e
	}
	var revision string
	if e = tx.QueryRow(ctx, `UPDATE access.users SET password_salt=$2,password_hash=$3,password_change_required=false,password_expires_at=NULL,revision=revision+1
WHERE user_id=$1 RETURNING revision::text`, userID, fresh, derive(next, fresh)).Scan(&revision); e != nil {
		return Session{}, "", e
	}
	if e = s.event(ctx, tx, port.Identity{TenantID: tenantID, UserID: userID}, "user.password_changed", userID); e != nil {
		return Session{}, "", e
	}
	if e = tx.Commit(ctx); e != nil {
		return Session{}, "", e
	}
	stage := "initial_password"
	return s.newSession(ctx, userID, tenantID, role, revision, &stage)
}

// DirectoryStaffSession — вход учёткой AD с основного экрана: только пользователь, которому администратор дал роль
// (администратор, оператор, просмотр); заявитель входит на портал обращений.
func (s *Service) DirectoryStaffSession(ctx context.Context, tenantID, login string) (Session, string, error) {
	username, ok := DirectoryUsername(login)
	if !ok || !identifier.Valid(tenantID) {
		return Session{}, "", ErrAuth
	}
	var userID, role, revision string
	var enabled bool
	e := s.pool.QueryRow(ctx, "SELECT user_id::text,role,revision::text,enabled FROM access.users WHERE username=$1 AND tenant_id=$2 AND auth_source='directory'", username, tenantID).Scan(&userID, &role, &revision, &enabled)
	if errors.Is(e, pgx.ErrNoRows) || (e == nil && (!enabled || role == "requester")) {
		return Session{}, "", ErrAuth
	}
	if e != nil {
		return Session{}, "", e
	}
	stage := "directory_staff"
	return s.newSession(ctx, userID, tenantID, role, revision, &stage)
}
