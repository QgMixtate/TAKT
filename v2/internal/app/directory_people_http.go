package app

import (
	"context"
	"net/http"
	"strconv"
	"strings"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// 16.12 (просьба пользователя №6, макет 55): «Оргструктура → Пользователи AD». Все люди каталога из последней
// синхронизации (responsibility.directory_people) с отметкой, есть ли человек в оргструктуре; выбранных администратор
// добавляет в оргструктуру (при people=selected синхронизация заводит только их), сразу в команду и со входом AD.

// DirectoryPerson — строка c27 DirectoryPerson.
type DirectoryPerson struct {
	ExternalID string  `json:"external_id"`
	Name       string  `json:"name"`
	Login      string  `json:"login"`
	Mail       string  `json:"mail"`
	OU         string  `json:"ou"`
	State      string  `json:"state"` // added | not_added | disabled
	SubjectID  *string `json:"subject_id"`
	HasLogin   bool    `json:"has_login"`
}

// DirectoryPeoplePage — c27 DirectoryPeoplePage.
type DirectoryPeoplePage struct {
	Mode   *string           `json:"mode"` // all | selected; null — каталог не подключён
	Totals map[string]int    `json:"totals"`
	OUs    []string          `json:"ous"`
	Total  int               `json:"total"`
	Items  []DirectoryPerson `json:"items"`
}

type directoryPeopleAdd struct {
	ExternalIDs []string `json:"external_ids"`
	TeamID      *string  `json:"team_id,omitempty"`
	LoginRole   *string  `json:"login_role,omitempty"` // null — без входа в ТАКТ
}

// DirectoryPeopleAdded — c27 DirectoryPeopleAdded.
type DirectoryPeopleAdded struct {
	Added    int      `json:"added"`
	Logins   int      `json:"logins"`
	Problems []string `json:"problems"`
}

const directoryPeopleState = `CASE WHEN p.disabled THEN 'disabled' WHEN s.subject_id IS NOT NULL THEN 'added' ELSE 'not_added' END`

const directoryPeopleFrom = ` FROM responsibility.directory_people p
LEFT JOIN responsibility.subjects s ON s.tenant_id=p.tenant_id AND s.origin='ldap' AND s.kind='person' AND s.external_id=p.external_id AND s.active
WHERE p.tenant_id=$1`

func (r *Registry) directoryMode(ctx context.Context, tx pgx.Tx, tenant string) (*string, error) {
	if r.Directory != nil && r.Directory.Config.TenantID == tenant {
		m := r.Directory.Config.People
		if m == "" {
			m = "all"
		}
		return &m, nil
	}
	var m *string
	e := tx.QueryRow(ctx, "SELECT COALESCE(settings->>'people','all') FROM responsibility.directory_settings WHERE tenant_id=$1", tenant).Scan(&m)
	if e == pgx.ErrNoRows {
		return nil, nil
	}
	return m, e
}

func (r *Registry) directoryPeopleHandlers() map[string]route51 {
	return map[string]route51{
		"GET /api/v1/directory/people": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			q, ok := queryOnly(w, req, "q", "ou", "state", "limit", "offset")
			if !ok {
				return
			}
			text, ou, state := strings.TrimSpace(q.Get("q")), q.Get("ou"), q.Get("state")
			limit, _ := strconv.Atoi(q.Get("limit"))
			offset, _ := strconv.Atoi(q.Get("offset"))
			if limit <= 0 || limit > 500 {
				limit = 100
			}
			if offset < 0 || offset > 1000000 || len(text) > 200 || len(ou) > 1024 || (state != "" && state != "added" && state != "not_added" && state != "disabled") {
				access.APIError(w, 400, "INVALID_QUERY")
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			tx, e := r.adminTx(ctx, id, "sources:admin")
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			defer tx.Rollback(ctx)
			out := DirectoryPeoplePage{Totals: map[string]int{"all": 0, "added": 0, "not_added": 0, "disabled": 0}, OUs: []string{}, Items: []DirectoryPerson{}}
			if out.Mode, e = r.directoryMode(ctx, tx, id.TenantID); e != nil {
				cmdbError(w, req, e)
				return
			}
			rows, e := tx.Query(ctx, "SELECT "+directoryPeopleState+",count(*)::int"+directoryPeopleFrom+" GROUP BY 1", id.TenantID)
			if e == nil {
				for rows.Next() {
					var k string
					var n int
					if e = rows.Scan(&k, &n); e != nil {
						break
					}
					out.Totals[k] = n
					out.Totals["all"] += n
				}
				rows.Close()
				if e == nil {
					e = rows.Err()
				}
			}
			if e == nil {
				rows, e = tx.Query(ctx, "SELECT DISTINCT ou FROM responsibility.directory_people WHERE tenant_id=$1 AND ou<>'' ORDER BY ou LIMIT 500", id.TenantID)
				if e == nil {
					out.OUs, e = pgx.CollectRows(rows, pgx.RowTo[string])
				}
			}
			filter := ` AND ($2='' OR p.name ILIKE '%'||$2||'%' OR p.login ILIKE '%'||$2||'%' OR p.ou ILIKE '%'||$2||'%' OR p.mail ILIKE '%'||$2||'%')
AND ($3='' OR p.ou=$3 OR p.ou ILIKE '%,'||$3) AND ($4='' OR ` + directoryPeopleState + `=$4)`
			if e == nil {
				e = tx.QueryRow(ctx, "SELECT count(*)::int"+directoryPeopleFrom+filter, id.TenantID, text, ou, state).Scan(&out.Total)
			}
			if e == nil {
				rows, e = tx.Query(ctx, "SELECT p.external_id,p.name,p.login,p.mail,p.ou,"+directoryPeopleState+",s.subject_id::text,s.user_id IS NOT NULL"+directoryPeopleFrom+filter+
					" ORDER BY p.name,p.external_id LIMIT $5 OFFSET $6", id.TenantID, text, ou, state, limit, offset)
				if e == nil {
					out.Items, e = pgx.CollectRows(rows, func(row pgx.CollectableRow) (DirectoryPerson, error) {
						var x DirectoryPerson
						return x, row.Scan(&x.ExternalID, &x.Name, &x.Login, &x.Mail, &x.OU, &x.State, &x.SubjectID, &x.HasLogin)
					})
				}
			}
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			registryJSONStatus(w, http.StatusOK, out)
		})},
		"POST /api/v1/directory/people/add": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body directoryPeopleAdd
			if !readOperationBody(w, req, &body) {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			out, e := r.addDirectoryPeople(ctx, id, body)
			if e != nil {
				loginError(w, req, e)
				return
			}
			registryJSONStatus(w, http.StatusOK, out)
		})},
	}
}

func (r *Registry) addDirectoryPeople(ctx context.Context, id accessport.Identity, body directoryPeopleAdd) (DirectoryPeopleAdded, error) {
	out := DirectoryPeopleAdded{Problems: []string{}}
	if len(body.ExternalIDs) == 0 || len(body.ExternalIDs) > 500 {
		return out, domain.Invalid
	}
	if body.TeamID != nil && !identifier.Valid(*body.TeamID) {
		return out, domain.Invalid
	}
	if body.LoginRole != nil && r.Accounts == nil {
		return out, domain.Invalid
	}
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	if e = lockRegistry(ctx, tx, id.TenantID); e != nil {
		return out, e
	}
	seen := map[string]bool{}
	for _, guid := range body.ExternalIDs {
		if guid == "" || len(guid) > 128 || seen[guid] {
			return out, domain.Invalid
		}
		seen[guid] = true
		p, e := r.Owners.AddDirectoryPerson(ctx, tx, id.TenantID, guid, id.UserID)
		if e != nil {
			return out, e
		}
		out.Added++
		if body.TeamID != nil {
			var member bool // повтор не ломает транзакцию ошибкой уникальности
			if e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM responsibility.team_members WHERE tenant_id=$1 AND team_id=$2 AND person_id=$3 AND valid_to IS NULL)", id.TenantID, *body.TeamID, p.SubjectID).Scan(&member); e != nil {
				return out, e
			}
			if !member {
				if e = r.Owners.AddMember(ctx, tx, id.TenantID, *body.TeamID, p.SubjectID, id.UserID); e != nil {
					return out, e
				}
			}
		}
		if body.LoginRole != nil && !p.HasUser {
			if p.Login == "" {
				out.Problems = append(out.Problems, guid+": no directory login")
				continue
			}
			user, e := r.Accounts.CreateDirectoryLogin(ctx, tx, id, p.Login, *body.LoginRole)
			if e != nil {
				return out, e
			}
			if e = r.Owners.LinkPortalUser(ctx, tx, id.TenantID, p.SubjectID, user); e != nil {
				return out, e
			}
			out.Logins++
		}
		if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "responsibility.directory_person_added", "subject", p.SubjectID); e != nil {
			return out, e
		}
	}
	return out, tx.Commit(ctx)
}
