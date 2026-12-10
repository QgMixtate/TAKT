package app

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.12 (итоговый макет 31 «Основной пользователь»): основной пользователь хоста — учётная запись с наибольшим числом
// дней со входом за 30 дней (строки users_groups kind=logon, C15; при равенстве — с более поздним входом). Сотрудник —
// субъект-человек оргструктуры с тем же логином каталога (sAMAccountName без домена); подразделение — его команда.
// «Закрепить вручную» заменяет вычисленного сотрудника, снятие возвращает вычисление.

const mainUserWindow = 30 * 24 * time.Hour

type HostLogon struct {
	Account string    `json:"account"`
	SID     string    `json:"sid,omitempty"`
	Days    int       `json:"days"`
	Last    time.Time `json:"last"`
}

type HostMainUser struct {
	AssetUID   string      `json:"asset_uid"`
	State      string      `json:"state"` // none | auto | manual | unmatched
	SubjectID  *string     `json:"subject_id"`
	Name       string      `json:"name"`
	Department string      `json:"department"`
	Account    string      `json:"account"`
	PinnedAt   *time.Time  `json:"pinned_at"`
	Logons     []HostLogon `json:"logons"`
	WindowDays int         `json:"window_days"`
}

// accountLogin — логин каталога из учётной записи входа: CORP\o.smirnova → o.smirnova, o.smirnova@corp.ru → o.smirnova.
func accountLogin(account string) string {
	a := strings.ToLower(strings.TrimSpace(account))
	if i := strings.LastIndexByte(a, '\\'); i >= 0 {
		a = a[i+1:]
	}
	if i := strings.IndexByte(a, '@'); i > 0 {
		a = a[:i]
	}
	return a
}

type mainSubject struct{ id, name, team string }

func (r *Registry) mainUsers(ctx context.Context, tx pgx.Tx, tenant string, uids []string, now time.Time) (map[string]HostMainUser, error) {
	out := map[string]HostMainUser{}
	if len(uids) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT f.asset_uid::text,
 max(f.value#>>'{}') FILTER (WHERE f.field_name='name'),COALESCE(max(f.value#>>'{}') FILTER (WHERE f.field_name='sid'),''),
 COALESCE(max((f.value#>>'{}')::int) FILTER (WHERE f.field_name='days'),0),max(f.value#>>'{}') FILTER (WHERE f.field_name='last')
FROM inventory.record_facts12 f
WHERE f.tenant_id=$1 AND f.asset_uid=ANY($2::uuid[]) AND f.section_name='users_groups'
 AND EXISTS(SELECT 1 FROM inventory.record_facts12 k WHERE k.tenant_id=f.tenant_id AND k.asset_uid=f.asset_uid AND k.section_name='users_groups' AND k.record_key=f.record_key AND k.field_name='kind' AND k.value='"logon"'::jsonb)
GROUP BY f.asset_uid,f.record_key`, tenant, uids)
	if e != nil {
		return nil, e
	}
	logons := map[string][]HostLogon{}
	logins := map[string]bool{}
	for rows.Next() {
		var uid string
		var name, last *string
		var l HostLogon
		if e = rows.Scan(&uid, &name, &l.SID, &l.Days, &last); e != nil {
			rows.Close()
			return nil, e
		}
		if name == nil || last == nil || l.Days < 1 {
			continue
		}
		t, err := time.Parse(time.RFC3339, *last)
		if err != nil || t.Before(now.Add(-mainUserWindow)) { // факты 1.2 не удаляются: давний вход — уже не «за 30 дней»
			continue
		}
		l.Account, l.Last = *name, t
		logons[uid] = append(logons[uid], l)
		logins[accountLogin(l.Account)] = true
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return nil, e
	}
	keys := make([]string, 0, len(logins))
	for k := range logins {
		keys = append(keys, k)
	}
	byLogin := map[string]mainSubject{}
	if len(keys) > 0 {
		rows, e = tx.Query(ctx, `SELECT s.subject_id::text,s.name,lower(s.directory_login),COALESCE((SELECT t.name FROM responsibility.team_members m JOIN responsibility.subjects t ON t.tenant_id=m.tenant_id AND t.subject_id=m.team_id
WHERE m.tenant_id=s.tenant_id AND m.person_id=s.subject_id AND m.valid_to IS NULL ORDER BY t.name LIMIT 1),'')
FROM responsibility.subjects s WHERE s.tenant_id=$1 AND s.kind='person' AND s.active AND lower(s.directory_login)=ANY($2::text[]) ORDER BY s.subject_id`, tenant, keys)
		if e != nil {
			return nil, e
		}
		for rows.Next() {
			var s mainSubject
			var login string
			if e = rows.Scan(&s.id, &s.name, &login, &s.team); e != nil {
				rows.Close()
				return nil, e
			}
			if _, dup := byLogin[login]; !dup {
				byLogin[login] = s
			}
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return nil, e
		}
	}
	type pin struct {
		s  mainSubject
		at time.Time
	}
	pins := map[string]pin{}
	rows, e = tx.Query(ctx, `SELECT p.asset_uid::text,s.subject_id::text,s.name,COALESCE((SELECT t.name FROM responsibility.team_members m JOIN responsibility.subjects t ON t.tenant_id=m.tenant_id AND t.subject_id=m.team_id
WHERE m.tenant_id=s.tenant_id AND m.person_id=s.subject_id AND m.valid_to IS NULL ORDER BY t.name LIMIT 1),''),p.pinned_at
FROM cmdb.host_main_users p JOIN responsibility.subjects s ON s.tenant_id=p.tenant_id AND s.subject_id=p.subject_id
WHERE p.tenant_id=$1 AND p.asset_uid=ANY($2::uuid[])`, tenant, uids)
	if e != nil {
		return nil, e
	}
	for rows.Next() {
		var uid string
		var p pin
		if e = rows.Scan(&uid, &p.s.id, &p.s.name, &p.s.team, &p.at); e != nil {
			rows.Close()
			return nil, e
		}
		pins[uid] = p
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return nil, e
	}
	for _, uid := range uids {
		ls := logons[uid]
		sort.Slice(ls, func(i, j int) bool {
			if ls[i].Days != ls[j].Days {
				return ls[i].Days > ls[j].Days
			}
			if !ls[i].Last.Equal(ls[j].Last) {
				return ls[i].Last.After(ls[j].Last)
			}
			return ls[i].Account < ls[j].Account
		})
		m := HostMainUser{AssetUID: uid, State: "none", Logons: ls, WindowDays: 30}
		if m.Logons == nil {
			m.Logons = []HostLogon{}
		}
		if len(ls) > 0 {
			m.Account, m.State = ls[0].Account, "unmatched"
			if s, ok := byLogin[accountLogin(ls[0].Account)]; ok {
				id := s.id
				m.State, m.SubjectID, m.Name, m.Department = "auto", &id, s.name, s.team
			}
		}
		if p, ok := pins[uid]; ok {
			id, at := p.s.id, p.at
			m.State, m.SubjectID, m.Name, m.Department, m.PinnedAt = "manual", &id, p.s.name, p.s.team, &at
			m.Account = ""
			for _, l := range ls { // учётная запись закреплённого — по его логину среди входов, если есть
				if s, ok := byLogin[accountLogin(l.Account)]; ok && s.id == id {
					m.Account = l.Account
					break
				}
			}
		}
		out[uid] = m
	}
	return out, nil
}

// HostMainUser — «Основной пользователь» хоста с входами за 30 дней (панель макета 31).
func (r *Registry) HostMainUser(ctx context.Context, id accessport.Identity, uid string) (HostMainUser, error) {
	if !identifier.Valid(uid) {
		return HostMainUser{}, domain.NotFound
	}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return HostMainUser{}, e
	}
	defer tx.Rollback(ctx)
	var exists bool
	if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM assets.assets WHERE tenant_id=$1 AND asset_uid=$2 AND merged_into IS NULL)`, id.TenantID, uid).Scan(&exists); e != nil {
		return HostMainUser{}, e
	}
	if !exists {
		return HostMainUser{}, domain.NotFound
	}
	m, e := r.mainUsers(ctx, tx, id.TenantID, []string{uid}, time.Now().UTC())
	if e != nil {
		return HostMainUser{}, e
	}
	return m[uid], tx.Commit(ctx)
}

// PinHostMainUser — «Закрепить вручную» (subject пустой — снять закрепление); аудит, обновление строки реестра.
func (r *Registry) PinHostMainUser(ctx context.Context, id accessport.Identity, uid, subject string) (HostMainUser, error) {
	if !identifier.Valid(uid) || subject != "" && !identifier.Valid(subject) {
		return HostMainUser{}, domain.Invalid
	}
	tx, e := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if e != nil {
		return HostMainUser{}, e
	}
	defer tx.Rollback(ctx)
	if _, e = r.Auth.Authorize(ctx, tx, id.CredentialID, id.TenantID, "assets:write"); e != nil {
		return HostMainUser{}, e
	}
	var ok bool
	if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM assets.assets WHERE tenant_id=$1 AND asset_uid=$2 AND merged_into IS NULL AND retired_at IS NULL)`, id.TenantID, uid).Scan(&ok); e != nil {
		return HostMainUser{}, e
	}
	if !ok {
		return HostMainUser{}, domain.NotFound
	}
	action := "host.main_user_unpinned"
	if subject == "" {
		if _, e = tx.Exec(ctx, `DELETE FROM cmdb.host_main_users WHERE tenant_id=$1 AND asset_uid=$2`, id.TenantID, uid); e != nil {
			return HostMainUser{}, e
		}
	} else {
		if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=$2 AND kind='person' AND active)`, id.TenantID, subject).Scan(&ok); e != nil {
			return HostMainUser{}, e
		}
		if !ok {
			return HostMainUser{}, domain.Invalid
		}
		if _, e = tx.Exec(ctx, `INSERT INTO cmdb.host_main_users(tenant_id,asset_uid,subject_id,pinned_by,pinned_at) VALUES($1,$2,$3,$4,$5)
ON CONFLICT (tenant_id,asset_uid) DO UPDATE SET subject_id=excluded.subject_id,pinned_by=excluded.pinned_by,pinned_at=excluded.pinned_at`, id.TenantID, uid, subject, id.UserID, time.Now().UTC()); e != nil {
			return HostMainUser{}, e
		}
		action = "host.main_user_pinned"
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "asset", uid); e != nil {
		return HostMainUser{}, e
	}
	m, e := r.mainUsers(ctx, tx, id.TenantID, []string{uid}, time.Now().UTC())
	if e != nil {
		return HostMainUser{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return HostMainUser{}, e
	}
	r.refreshHostAfterIngest(ctx, id.TenantID, uid)
	return m[uid], nil
}
