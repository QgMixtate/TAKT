package cmdb

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Макеты 29–30: представления «Хостов» на центре — правила и подписка на новые строки. Новая строка — хост, которого не
// было в представлении на прошлом проходе; первый проход только запоминает текущие строки.

const (
	maxHostViews     = 200
	maxHostViewRules = 20
	// HostViewMax — предел строк наблюдаемого представления.
	// shortcut: состав сравнивается целиком на каждом проходе; больше — когда понадобится журнал изменений реестра.
	HostViewMax   = 200000
	hostViewBatch = 200 // новых строк за проход; остальные — следующим
)

type HostViewInput struct {
	Name   string            `json:"name"`
	Filter map[string]string `json:"filter"`
	Labels map[string]string `json:"labels"` // подписи значений фильтра для чипов
}

type HostViewRuleInput struct {
	Condition map[string]string `json:"condition"`
	Labels    map[string]string `json:"labels"`
	Action    string            `json:"action"` // owner | label | ticket
	Subject   *string           `json:"subject_id"`
	Label     *string           `json:"label_id"`
	Priority  *int              `json:"priority"`
	Once7d    bool              `json:"once_7d"`
	Enabled   bool              `json:"enabled"`
}

type HostViewRule struct {
	ID string `json:"rule_id"`
	HostViewRuleInput
	SubjectName *string    `json:"subject_name"`
	LabelName   *string    `json:"label_name"`
	Revision    string     `json:"revision"`
	Hosts       int        `json:"hosts"` // на скольких хостах сработало
	LastRun     *time.Time `json:"last_run_at"`
	LastError   *string    `json:"last_error"`
}

type HostView struct {
	ID string `json:"view_id"`
	HostViewInput
	Revision   string         `json:"revision"`
	Rules      []HostViewRule `json:"rules"`
	Recipients int            `json:"recipients"` // получателей подписки; 0 — подписки нет
}

type HostViewSubscription struct {
	Frequency  string
	Recipients json.RawMessage
	Channels   []string
	Revision   string
	Planned    time.Time
	Next       time.Time
}

func labelsOK(m map[string]string) bool {
	n := 0
	for k, v := range m {
		n += len(k) + len(v)
	}
	return len(m) <= 64 && n <= 16384
}

func (in *HostViewInput) clean() bool {
	var ok bool
	in.Name, ok = oneLine(in.Name, 128)
	if in.Filter == nil {
		in.Filter = map[string]string{}
	}
	if in.Labels == nil {
		in.Labels = map[string]string{}
	}
	return ok && labelsOK(in.Filter) && labelsOK(in.Labels)
}

func (in *HostViewRuleInput) clean() bool {
	if in.Condition == nil {
		in.Condition = map[string]string{}
	}
	if in.Labels == nil {
		in.Labels = map[string]string{}
	}
	valid := func(id *string) bool { return id != nil && identifier.Valid(*id) }
	switch in.Action {
	case "owner":
		if !valid(in.Subject) || in.Label != nil || in.Priority != nil {
			return false
		}
	case "label":
		if !valid(in.Label) || in.Subject != nil || in.Priority != nil {
			return false
		}
	case "ticket":
		if !valid(in.Subject) || in.Label != nil || in.Priority == nil || *in.Priority < 1 || *in.Priority > 4 {
			return false
		}
	default:
		return false
	}
	return labelsOK(in.Condition) && labelsOK(in.Labels)
}

func (Store) HostViews(ctx context.Context, tx pgx.Tx, tenant string) ([]HostView, error) {
	rows, e := tx.Query(ctx, `SELECT v.view_id::text,v.name,v.filter,v.labels,v.revision::text,COALESCE((SELECT jsonb_array_length(s.recipients)+cardinality(s.channels) FROM cmdb.host_view_subscriptions s WHERE s.tenant_id=v.tenant_id AND s.view_id=v.view_id),0)
FROM cmdb.host_views v WHERE v.tenant_id=$1 ORDER BY lower(v.name)`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out, at := []HostView{}, map[string]int{}
	for rows.Next() {
		v := HostView{Rules: []HostViewRule{}}
		if e = rows.Scan(&v.ID, &v.Name, &v.Filter, &v.Labels, &v.Revision, &v.Recipients); e != nil {
			return nil, e
		}
		at[v.ID] = len(out)
		out = append(out, v)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	rules, e := tx.Query(ctx, `SELECT r.view_id::text,r.rule_id::text,r.condition,r.labels,r.action,r.subject_id::text,r.label_id::text,r.priority,r.once_7d,r.enabled,s.name,l.name,r.revision::text,r.hosts,r.last_run_at,r.last_error
FROM cmdb.host_view_rules r LEFT JOIN responsibility.subjects s ON s.tenant_id=r.tenant_id AND s.subject_id=r.subject_id LEFT JOIN cmdb.labels l ON l.tenant_id=r.tenant_id AND l.label_id=r.label_id
WHERE r.tenant_id=$1 ORDER BY r.created_at,r.rule_id`, tenant)
	if e != nil {
		return nil, e
	}
	defer rules.Close()
	for rules.Next() {
		var view string
		var r HostViewRule
		if e = rules.Scan(&view, &r.ID, &r.Condition, &r.Labels, &r.Action, &r.Subject, &r.Label, &r.Priority, &r.Once7d, &r.Enabled, &r.SubjectName, &r.LabelName, &r.Revision, &r.Hosts, &r.LastRun, &r.LastError); e != nil {
			return nil, e
		}
		if i, ok := at[view]; ok {
			out[i].Rules = append(out[i].Rules, r)
		}
	}
	return out, rules.Err()
}

func (s Store) CreateHostView(ctx context.Context, tx pgx.Tx, tenant, actor string, in HostViewInput) (string, error) {
	if !in.clean() {
		return "", domain.Invalid
	}
	var n int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM cmdb.host_views WHERE tenant_id=$1", tenant).Scan(&n); e != nil {
		return "", e
	}
	if n >= maxHostViews {
		return "", FieldError{"VIEW_LIMIT"}
	}
	id := identifier.New()
	if _, e := tx.Exec(ctx, "INSERT INTO cmdb.host_views(tenant_id,view_id,name,filter,labels,created_by) VALUES($1,$2,$3,$4,$5,$6)", tenant, id, in.Name, in.Filter, in.Labels, actor); e != nil {
		if uniqueViolation(e) {
			return "", FieldError{"VIEW_NAME_TAKEN"}
		}
		return "", e
	}
	return id, s.change(ctx, tx, tenant, "host_view", id, "created", actor, in)
}

// lockView — представление для правки; ревизия должна совпасть.
func lockView(ctx context.Context, tx pgx.Tx, tenant, id, revision string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	var current string
	e := tx.QueryRow(ctx, "SELECT revision::text FROM cmdb.host_views WHERE tenant_id=$1 AND view_id=$2 FOR UPDATE", tenant, id).Scan(&current)
	if errors.Is(e, pgx.ErrNoRows) {
		return domain.NotFound
	}
	if e == nil && revision != "*" && current != revision {
		return domain.Revision
	}
	return e
}

// UpdateHostView: новый фильтр начинает наблюдение заново — иначе все строки нового отбора сочлись бы новыми.
func (s Store) UpdateHostView(ctx context.Context, tx pgx.Tx, tenant, id, revision, actor string, in HostViewInput) error {
	if !in.clean() {
		return domain.Invalid
	}
	if e := lockView(ctx, tx, tenant, id, revision); e != nil {
		return e
	}
	var reset bool
	if e := tx.QueryRow(ctx, "SELECT filter<>$3::jsonb FROM cmdb.host_views WHERE tenant_id=$1 AND view_id=$2", tenant, id, in.Filter).Scan(&reset); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "UPDATE cmdb.host_views SET name=$3,filter=$4,labels=$5,revision=revision+1 WHERE tenant_id=$1 AND view_id=$2", tenant, id, in.Name, in.Filter, in.Labels); e != nil {
		if uniqueViolation(e) {
			return FieldError{"VIEW_NAME_TAKEN"}
		}
		return e
	}
	if reset {
		if e := s.ForgetHostView(ctx, tx, tenant, id); e != nil {
			return e
		}
	}
	return s.change(ctx, tx, tenant, "host_view", id, "updated", actor, in)
}

func (s Store) DeleteHostView(ctx context.Context, tx pgx.Tx, tenant, id, revision, actor string) error {
	if e := lockView(ctx, tx, tenant, id, revision); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, "DELETE FROM cmdb.host_views WHERE tenant_id=$1 AND view_id=$2", tenant, id); e != nil {
		return e
	}
	return s.change(ctx, tx, tenant, "host_view", id, "retired", actor, map[string]string{})
}

// ForgetHostView — следующий проход снова запомнит строки как исходные.
func (Store) ForgetHostView(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	if _, e := tx.Exec(ctx, "DELETE FROM cmdb.host_view_rows WHERE tenant_id=$1 AND view_id=$2", tenant, id); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "UPDATE cmdb.host_views SET tracked_at=NULL WHERE tenant_id=$1 AND view_id=$2", tenant, id)
	return e
}

// ruleTarget — получатель или метка правила существуют и действуют.
func ruleTarget(ctx context.Context, tx pgx.Tx, tenant string, in HostViewRuleInput) error {
	ok := false
	var e error
	if in.Action == "label" {
		e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM cmdb.labels WHERE tenant_id=$1 AND label_id=$2 AND kind='user' AND retired_at IS NULL)", tenant, *in.Label).Scan(&ok)
	} else {
		e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=$2 AND active)", tenant, *in.Subject).Scan(&ok)
	}
	if e == nil && !ok {
		e = domain.Invalid
	}
	return e
}

func (s Store) CreateHostViewRule(ctx context.Context, tx pgx.Tx, tenant, view, actor string, in HostViewRuleInput) (string, error) {
	if !in.clean() {
		return "", domain.Invalid
	}
	if e := lockView(ctx, tx, tenant, view, "*"); e != nil {
		return "", e
	}
	if e := ruleTarget(ctx, tx, tenant, in); e != nil {
		return "", e
	}
	var n int
	if e := tx.QueryRow(ctx, "SELECT count(*) FROM cmdb.host_view_rules WHERE tenant_id=$1 AND view_id=$2", tenant, view).Scan(&n); e != nil {
		return "", e
	}
	if n >= maxHostViewRules {
		return "", FieldError{"VIEW_RULE_LIMIT"}
	}
	id := identifier.New()
	if _, e := tx.Exec(ctx, `INSERT INTO cmdb.host_view_rules(tenant_id,rule_id,view_id,condition,labels,action,subject_id,label_id,priority,once_7d,enabled,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
		tenant, id, view, in.Condition, in.Labels, in.Action, in.Subject, in.Label, in.Priority, in.Once7d, in.Enabled, actor); e != nil {
		return "", e
	}
	return id, s.change(ctx, tx, tenant, "host_view_rule", id, "created", actor, in)
}

func (s Store) UpdateHostViewRule(ctx context.Context, tx pgx.Tx, tenant, view, id, revision, actor string, in HostViewRuleInput) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	if !in.clean() {
		return domain.Invalid
	}
	if e := lockView(ctx, tx, tenant, view, "*"); e != nil {
		return e
	}
	if in.Enabled { // выключить можно и правило с выбывшим получателем
		if e := ruleTarget(ctx, tx, tenant, in); e != nil {
			return e
		}
	}
	tag, e := tx.Exec(ctx, `UPDATE cmdb.host_view_rules SET condition=$5,labels=$6,action=$7,subject_id=$8,label_id=$9,priority=$10,once_7d=$11,enabled=$12,last_error=NULL,revision=revision+1
WHERE tenant_id=$1 AND view_id=$2 AND rule_id=$3 AND revision::text=$4`, tenant, view, id, revision, in.Condition, in.Labels, in.Action, in.Subject, in.Label, in.Priority, in.Once7d, in.Enabled)
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.Revision
	}
	if e != nil {
		return e
	}
	return s.change(ctx, tx, tenant, "host_view_rule", id, "updated", actor, in)
}

func (s Store) DeleteHostViewRule(ctx context.Context, tx pgx.Tx, tenant, view, id, revision, actor string) error {
	if !identifier.Valid(id) || !identifier.Valid(view) {
		return domain.NotFound
	}
	tag, e := tx.Exec(ctx, "DELETE FROM cmdb.host_view_rules WHERE tenant_id=$1 AND view_id=$2 AND rule_id=$3 AND revision::text=$4", tenant, view, id, revision)
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.Revision
	}
	if e != nil {
		return e
	}
	return s.change(ctx, tx, tenant, "host_view_rule", id, "retired", actor, map[string]string{})
}

func (Store) HostViewSubscription(ctx context.Context, tx pgx.Tx, tenant, view string) (*HostViewSubscription, error) {
	if !identifier.Valid(view) {
		return nil, domain.NotFound
	}
	var s HostViewSubscription
	e := tx.QueryRow(ctx, "SELECT frequency,recipients,channels::text[],revision::text,planned_at,next_at FROM cmdb.host_view_subscriptions WHERE tenant_id=$1 AND view_id=$2", tenant, view).Scan(&s.Frequency, &s.Recipients, &s.Channels, &s.Revision, &s.Planned, &s.Next)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	return &s, e
}

// SaveHostViewSubscription: ревизия "" — новая; письма — о строках, появившихся после сохранения.
func (s Store) SaveHostViewSubscription(ctx context.Context, tx pgx.Tx, tenant, view, actor string, in HostViewSubscription) error {
	if e := lockView(ctx, tx, tenant, view, "*"); e != nil {
		return e
	}
	action := "created"
	var tag pgconn.CommandTag
	var e error
	if in.Revision == "" {
		tag, e = tx.Exec(ctx, `INSERT INTO cmdb.host_view_subscriptions(tenant_id,view_id,frequency,recipients,channels,next_at,updated_by) VALUES($1,$2,$3,$4,$5::uuid[],$6,$7) ON CONFLICT DO NOTHING`,
			tenant, view, in.Frequency, string(in.Recipients), in.Channels, in.Next, actor)
	} else {
		action = "updated"
		tag, e = tx.Exec(ctx, `UPDATE cmdb.host_view_subscriptions SET frequency=$3,recipients=$4,channels=$5::uuid[],next_at=$6,updated_by=$7,revision=revision+1 WHERE tenant_id=$1 AND view_id=$2 AND revision::text=$8`,
			tenant, view, in.Frequency, string(in.Recipients), in.Channels, in.Next, actor, in.Revision)
	}
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.Revision
	}
	if e != nil {
		return e
	}
	return s.change(ctx, tx, tenant, "host_view_subscription", view, action, actor, map[string]any{"frequency": in.Frequency, "recipients": in.Recipients, "channels": in.Channels})
}

func (s Store) DeleteHostViewSubscription(ctx context.Context, tx pgx.Tx, tenant, view, revision, actor string) error {
	if !identifier.Valid(view) {
		return domain.NotFound
	}
	tag, e := tx.Exec(ctx, "DELETE FROM cmdb.host_view_subscriptions WHERE tenant_id=$1 AND view_id=$2 AND revision::text=$3", tenant, view, revision)
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.Revision
	}
	if e != nil {
		return e
	}
	return s.change(ctx, tx, tenant, "host_view_subscription", view, "retired", actor, map[string]string{})
}

// UsedChannels — каналы, на которые ссылаются подписки.
func (Store) UsedChannels(ctx context.Context, tx pgx.Tx, tenant string) ([]string, error) {
	rows, e := tx.Query(ctx, "SELECT DISTINCT unnest(channels)::text FROM cmdb.host_view_subscriptions WHERE tenant_id=$1", tenant)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// WatchedHostViews — представления с включённым правилом или подпиской; stale — наблюдались, но больше не нужны.
func (Store) WatchedHostViews(ctx context.Context, tx pgx.Tx) (watched, stale [][2]string, err error) {
	rows, e := tx.Query(ctx, `SELECT x.tenant,x.view,x.used FROM (SELECT v.tenant_id::text AS tenant,v.view_id::text AS view,v.tracked_at,
 EXISTS(SELECT 1 FROM cmdb.host_view_rules r WHERE r.tenant_id=v.tenant_id AND r.view_id=v.view_id AND r.enabled) OR EXISTS(SELECT 1 FROM cmdb.host_view_subscriptions s WHERE s.tenant_id=v.tenant_id AND s.view_id=v.view_id) AS used
 FROM cmdb.host_views v) x WHERE x.used OR x.tracked_at IS NOT NULL ORDER BY 1,2`)
	if e != nil {
		return nil, nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var tenant, view string
		var used bool
		if e = rows.Scan(&tenant, &view, &used); e != nil {
			return nil, nil, e
		}
		if used {
			watched = append(watched, [2]string{tenant, view})
		} else {
			stale = append(stale, [2]string{tenant, view})
		}
	}
	return watched, stale, rows.Err()
}

// LockHostView — представление для прохода; nil — удалено или занято другим проходом или правкой.
func (Store) LockHostView(ctx context.Context, tx pgx.Tx, tenant, id string) (*HostViewInput, error) {
	var v HostViewInput
	e := tx.QueryRow(ctx, "SELECT name,filter,labels FROM cmdb.host_views WHERE tenant_id=$1 AND view_id=$2 FOR UPDATE SKIP LOCKED", tenant, id).Scan(&v.Name, &v.Filter, &v.Labels)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	return &v, e
}

// TrackHostView приводит строки к текущему составу и отдаёт новые с прошлого прохода (первый проход — пусто).
func (Store) TrackHostView(ctx context.Context, tx pgx.Tx, tenant, id string, uids []string, now time.Time) ([]string, error) {
	if _, e := tx.Exec(ctx, "DELETE FROM cmdb.host_view_rows r WHERE r.tenant_id=$1 AND r.view_id=$2 AND NOT EXISTS(SELECT 1 FROM unnest($3::uuid[]) u WHERE u=r.asset_uid)", tenant, id, uids); e != nil {
		return nil, e
	}
	var tracked bool
	if e := tx.QueryRow(ctx, "SELECT tracked_at IS NOT NULL FROM cmdb.host_views WHERE tenant_id=$1 AND view_id=$2", tenant, id).Scan(&tracked); e != nil {
		return nil, e
	}
	if !tracked {
		if _, e := tx.Exec(ctx, "INSERT INTO cmdb.host_view_rows(tenant_id,view_id,asset_uid) SELECT $1,$2,u FROM unnest($3::uuid[]) u ON CONFLICT DO NOTHING", tenant, id, uids); e != nil {
			return nil, e
		}
		_, e := tx.Exec(ctx, "UPDATE cmdb.host_views SET tracked_at=$3 WHERE tenant_id=$1 AND view_id=$2", tenant, id, now)
		return nil, e
	}
	rows, e := tx.Query(ctx, `INSERT INTO cmdb.host_view_rows(tenant_id,view_id,asset_uid,seen_at) SELECT $1,$2,u,$4 FROM unnest($3::uuid[]) u
WHERE NOT EXISTS(SELECT 1 FROM cmdb.host_view_rows r WHERE r.tenant_id=$1 AND r.view_id=$2 AND r.asset_uid=u) LIMIT $5 RETURNING asset_uid::text`, tenant, id, uids, now, hostViewBatch)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// HostViewNew — строки, появившиеся после since.
func (Store) HostViewNew(ctx context.Context, tx pgx.Tx, tenant, id string, since time.Time) ([]string, error) {
	rows, e := tx.Query(ctx, "SELECT asset_uid::text FROM cmdb.host_view_rows WHERE tenant_id=$1 AND view_id=$2 AND seen_at>$3 ORDER BY seen_at,asset_uid", tenant, id, since)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (Store) HostViewSent(ctx context.Context, tx pgx.Tx, tenant, id string, planned, next time.Time) error {
	_, e := tx.Exec(ctx, "UPDATE cmdb.host_view_subscriptions SET planned_at=$3,next_at=$4 WHERE tenant_id=$1 AND view_id=$2", tenant, id, planned, next)
	return e
}

// RecentHits — хосты, на которых правило уже срабатывало после since.
func (Store) RecentHits(ctx context.Context, tx pgx.Tx, tenant, rule string, uids []string, since time.Time) ([]string, error) {
	rows, e := tx.Query(ctx, "SELECT asset_uid::text FROM cmdb.host_view_hits WHERE tenant_id=$1 AND rule_id=$2 AND asset_uid=ANY($3::uuid[]) AND at>$4", tenant, rule, uids, since)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// RuleDone — итог правила за проход: хосты, на которых сработало, либо текст неудачи.
func (Store) RuleDone(ctx context.Context, tx pgx.Tx, tenant, rule string, uids []string, failure *string, now time.Time) error {
	if failure != nil {
		_, e := tx.Exec(ctx, "UPDATE cmdb.host_view_rules SET last_error=left($3,512) WHERE tenant_id=$1 AND rule_id=$2", tenant, rule, *failure)
		return e
	}
	if len(uids) == 0 {
		return nil
	}
	if _, e := tx.Exec(ctx, "INSERT INTO cmdb.host_view_hits(tenant_id,rule_id,asset_uid,at) SELECT $1,$2,u,$4 FROM unnest($3::uuid[]) u ON CONFLICT (tenant_id,rule_id,asset_uid) DO UPDATE SET at=excluded.at", tenant, rule, uids, now); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, "UPDATE cmdb.host_view_rules SET hosts=hosts+$3,last_run_at=$4,last_error=NULL WHERE tenant_id=$1 AND rule_id=$2", tenant, rule, len(uids), now)
	return e
}

// AddHostLabel ставит метку, не трогая остальные; false — уже стоит.
func (s Store) AddHostLabel(ctx context.Context, tx pgx.Tx, tenant, asset, label, actor string) (bool, error) {
	m, e := s.ObjectLabels(ctx, tx, tenant, "host", []string{asset})
	if e != nil {
		return false, e
	}
	ids := []string{}
	for _, l := range m[asset] {
		if l.Kind == "user" {
			ids = append(ids, l.ID)
		}
	}
	if slices.Contains(ids, label) {
		return false, nil
	}
	_, e = s.SetObjectLabels(ctx, tx, tenant, "host", asset, actor, append(ids, label))
	return e == nil, e
}
