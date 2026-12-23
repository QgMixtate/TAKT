package monitoring

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

type Ref struct {
	ID     string `json:"ticket_id"`
	Number string `json:"number"`
	State  string `json:"state"`
}

type Alarm struct {
	ID             string     `json:"alarm_id"`
	AssetUID       string     `json:"asset_uid"`
	Metric         string     `json:"metric"`
	Label          string     `json:"label"`
	Severity       string     `json:"severity"`
	State          string     `json:"state"`
	OpenedAt       time.Time  `json:"opened_at"`
	ClosedAt       *time.Time `json:"closed_at"`
	LastValue      float64    `json:"last_value"`
	Rule           string     `json:"rule"`
	AcknowledgedBy *string    `json:"acknowledged_by"`
	AcknowledgedAt *time.Time `json:"acknowledged_at"`
	SilencedUntil  *time.Time `json:"silenced_until"`
	Suppressed     *Ref       `json:"suppressed_by"`
	Incident       *Ref       `json:"incident"`
	Window         *WindowRef `json:"window"`
	Revision       string     `json:"revision"`
}

// WindowRef — окно «Тишина и обслуживание» (макет 60), действующее на тревогу: обслуживание подавляет, тишина глушит.
type WindowRef struct {
	ID   string `json:"window_id"`
	Kind string `json:"kind"`
}

type AlarmEvent struct {
	At     time.Time `json:"at"`
	Kind   string    `json:"kind"`
	Actor  string    `json:"actor"`
	Detail string    `json:"detail"`
}

// AlarmFilter — список тревог (макет 18): представление, важность, хост, система, критичность системы, метрика.
type AlarmFilter struct {
	State          string // open | closed | all
	Severity       string // "" | warn | crit
	Asset          string
	System         string
	MinCriticality string // "" | low | medium | high | critical
	Metric         string
	View           string // "" | incident | suppressed | acknowledged
	Offset, Limit  int
}

func scanAlarm(r pgx.Row) (Alarm, error) {
	var a Alarm
	var sid, snum, sstate, iid, inum, istate, wid, wkind *string
	e := r.Scan(&a.ID, &a.AssetUID, &a.Metric, &a.Label, &a.Severity, &a.State, &a.OpenedAt, &a.ClosedAt, &a.LastValue, &a.Rule, &a.AcknowledgedBy, &a.AcknowledgedAt,
		&a.SilencedUntil, &sid, &snum, &sstate, &iid, &inum, &istate, &wid, &wkind, &a.Revision)
	if wid != nil && wkind != nil {
		a.Window = &WindowRef{*wid, *wkind}
	}
	if sid != nil && snum != nil {
		a.Suppressed = &Ref{*sid, *snum, *sstate}
	}
	if iid != nil && inum != nil {
		a.Incident = &Ref{*iid, *inum, *istate}
	}
	return a, e
}

func (f AlarmFilter) valid() bool {
	ok := map[string]bool{"open": true, "closed": true, "all": true}[f.State] && map[string]bool{"": true, "warn": true, "crit": true}[f.Severity] &&
		map[string]bool{"": true, "low": true, "medium": true, "high": true, "critical": true}[f.MinCriticality] &&
		map[string]bool{"": true, "incident": true, "suppressed": true, "acknowledged": true}[f.View] && (f.Metric == "" || valid(f.Metric)) &&
		(f.Asset == "" || identifier.Valid(f.Asset)) && (f.System == "" || identifier.Valid(f.System)) && f.Offset >= 0 && f.Limit > 0 && f.Limit <= 500
	return ok
}

// Alarms — страница тревог: открытые — сначала аварии, затем по времени; закрытые — новые сверху.
func (Store) Alarms(ctx context.Context, tx pgx.Tx, tenant string, f AlarmFilter) ([]Alarm, int, error) {
	if !f.valid() {
		return nil, 0, domain.Invalid
	}
	args := []any{tenant, f.State, f.Severity, f.Asset, f.Metric, f.View, f.System, f.MinCriticality}
	var total int
	if e := tx.QueryRow(ctx, `SELECT count(*) FROM monitoring.alarms a WHERE a.tenant_id=$1 AND ($2='all' OR a.state=$2) AND ($3='' OR a.severity=$3) AND ($4='' OR a.asset_uid::text=$4) AND ($5='' OR a.metric=$5)
 AND ($6='' OR ($6='incident' AND a.incident_id IS NOT NULL) OR ($6='suppressed' AND (a.suppressed_by IS NOT NULL OR a.window_maintenance)) OR ($6='acknowledged' AND a.acknowledged_at IS NOT NULL))
 AND ($7='' AND $8='' OR EXISTS (SELECT 1 FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id
   JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid
   WHERE b.tenant_id=a.tenant_id AND b.asset_uid=a.asset_uid AND b.status='active' AND b.valid_to IS NULL AND ($7='' OR s.service_uid::text=$7)
   AND ($8='' OR array_position(ARRAY['unknown','low','medium','high','critical'],s.criticality) >= array_position(ARRAY['unknown','low','medium','high','critical'],$8))))`, args...).Scan(&total); e != nil {
		return nil, 0, e
	}
	rows, e := tx.Query(ctx, `SELECT a.alarm_id::text,a.asset_uid::text,a.metric,a.label,a.severity,a.state,a.opened_at,a.closed_at,a.last_value,a.rule,COALESCE((SELECT u.username FROM access.users u WHERE u.tenant_id=a.tenant_id AND u.user_id::text=a.acknowledged_by),a.acknowledged_by),a.acknowledged_at,
 CASE WHEN a.silenced_until>now() THEN a.silenced_until END,a.suppressed_by::text,sw.number,sw.state,a.incident_id::text,it.number,it.state,
 CASE WHEN a.window_maintenance OR a.silenced_until>now() THEN a.window_id::text END,(SELECT ww.kind FROM monitoring.windows ww WHERE ww.tenant_id=a.tenant_id AND ww.window_id=a.window_id AND (a.window_maintenance OR a.silenced_until>now())),
 a.revision::text FROM monitoring.alarms a LEFT JOIN itsm.tickets sw ON sw.tenant_id=a.tenant_id AND sw.ticket_id=a.suppressed_by
 LEFT JOIN itsm.tickets it ON it.tenant_id=a.tenant_id AND it.ticket_id=a.incident_id WHERE a.tenant_id=$1 AND ($2='all' OR a.state=$2) AND ($3='' OR a.severity=$3) AND ($4='' OR a.asset_uid::text=$4) AND ($5='' OR a.metric=$5)
 AND ($6='' OR ($6='incident' AND a.incident_id IS NOT NULL) OR ($6='suppressed' AND (a.suppressed_by IS NOT NULL OR a.window_maintenance)) OR ($6='acknowledged' AND a.acknowledged_at IS NOT NULL))
 AND ($7='' AND $8='' OR EXISTS (SELECT 1 FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id
   JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid
   WHERE b.tenant_id=a.tenant_id AND b.asset_uid=a.asset_uid AND b.status='active' AND b.valid_to IS NULL AND ($7='' OR s.service_uid::text=$7)
   AND ($8='' OR array_position(ARRAY['unknown','low','medium','high','critical'],s.criticality) >= array_position(ARRAY['unknown','low','medium','high','critical'],$8))))
ORDER BY a.state='closed',CASE WHEN a.state='open' THEN (a.severity='warn')::int END,COALESCE(a.closed_at,a.opened_at) DESC,a.alarm_id LIMIT $9 OFFSET $10`, append(args, f.Limit, f.Offset)...)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out := []Alarm{}
	for rows.Next() {
		a, e := scanAlarm(rows)
		if e != nil {
			return nil, 0, e
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// Counters — полоса над списком (макет 18).
type Counters struct {
	Open       int `json:"open"`
	Crit       int `json:"crit"`
	Warn       int `json:"warn"`
	Incident   int `json:"with_incident"`
	Suppressed int `json:"suppressed"`
	Closed24h  int `json:"closed_24h"`
}

func (Store) Counters(ctx context.Context, tx pgx.Tx, tenant string) (Counters, error) {
	var c Counters
	e := tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state='open'),count(*) FILTER (WHERE state='open' AND severity='crit'),count(*) FILTER (WHERE state='open' AND severity='warn'),
 count(*) FILTER (WHERE state='open' AND incident_id IS NOT NULL),count(*) FILTER (WHERE state='open' AND (suppressed_by IS NOT NULL OR window_maintenance)),count(*) FILTER (WHERE state='closed' AND closed_at>now()-interval '24 hours')
FROM monitoring.alarms WHERE tenant_id=$1 AND (state='open' OR closed_at>now()-interval '24 hours')`, tenant).Scan(&c.Open, &c.Crit, &c.Warn, &c.Incident, &c.Suppressed, &c.Closed24h)
	return c, e
}

func (Store) Alarm(ctx context.Context, tx pgx.Tx, tenant, id string) (Alarm, []AlarmEvent, error) {
	if !identifier.Valid(id) {
		return Alarm{}, nil, domain.NotFound
	}
	a, e := scanAlarm(tx.QueryRow(ctx, `SELECT a.alarm_id::text,a.asset_uid::text,a.metric,a.label,a.severity,a.state,a.opened_at,a.closed_at,a.last_value,a.rule,COALESCE((SELECT u.username FROM access.users u WHERE u.tenant_id=a.tenant_id AND u.user_id::text=a.acknowledged_by),a.acknowledged_by),a.acknowledged_at,
 CASE WHEN a.silenced_until>now() THEN a.silenced_until END,a.suppressed_by::text,sw.number,sw.state,a.incident_id::text,it.number,it.state,
 CASE WHEN a.window_maintenance OR a.silenced_until>now() THEN a.window_id::text END,(SELECT ww.kind FROM monitoring.windows ww WHERE ww.tenant_id=a.tenant_id AND ww.window_id=a.window_id AND (a.window_maintenance OR a.silenced_until>now())),
 a.revision::text FROM monitoring.alarms a LEFT JOIN itsm.tickets sw ON sw.tenant_id=a.tenant_id AND sw.ticket_id=a.suppressed_by
 LEFT JOIN itsm.tickets it ON it.tenant_id=a.tenant_id AND it.ticket_id=a.incident_id WHERE a.tenant_id=$1 AND a.alarm_id=$2`, tenant, id))
	if errors.Is(e, pgx.ErrNoRows) {
		return a, nil, domain.NotFound
	}
	if e != nil {
		return a, nil, e
	}
	rows, e := tx.Query(ctx, `SELECT at,kind,actor,detail FROM monitoring.alarm_events WHERE tenant_id=$1 AND alarm_id=$2 ORDER BY seq LIMIT 200`, tenant, id)
	if e != nil {
		return a, nil, e
	}
	defer rows.Close()
	events := []AlarmEvent{}
	for rows.Next() {
		var v AlarmEvent
		if e = rows.Scan(&v.At, &v.Kind, &v.Actor, &v.Detail); e != nil {
			return a, nil, e
		}
		events = append(events, v)
	}
	return a, events, rows.Err()
}

func (Store) lockOpen(ctx context.Context, tx pgx.Tx, tenant, id, revision string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	var state, rev string
	e := tx.QueryRow(ctx, `SELECT state,revision::text FROM monitoring.alarms WHERE tenant_id=$1 AND alarm_id=$2 FOR UPDATE`, tenant, id).Scan(&state, &rev)
	if errors.Is(e, pgx.ErrNoRows) {
		return domain.NotFound
	}
	if e != nil {
		return e
	}
	if rev != revision {
		return domain.Revision
	}
	if state != "open" {
		return domain.Invalid
	}
	return nil
}

// Acknowledge — «подтвердить»: тревога остаётся открытой (цвет не меняется), видно, кто ею занимается.
func (st Store) Acknowledge(ctx context.Context, tx pgx.Tx, tenant, actor, id, revision string) error {
	if e := st.lockOpen(ctx, tx, tenant, id, revision); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, `UPDATE monitoring.alarms SET acknowledged_by=$3,acknowledged_at=now(),revision=revision+1 WHERE tenant_id=$1 AND alarm_id=$2`, tenant, id, actor); e != nil {
		return e
	}
	return event(ctx, tx, tenant, id, "acknowledged", actor, "")
}

// Silence — «заглушить на N мин» (1…1440): без уведомлений и инцидента на это время.
func (st Store) Silence(ctx context.Context, tx pgx.Tx, tenant, actor, id, revision string, minutes int) error {
	if minutes < 1 || minutes > 1440 {
		return domain.Invalid
	}
	if e := st.lockOpen(ctx, tx, tenant, id, revision); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, `UPDATE monitoring.alarms SET silenced_until=now()+make_interval(mins=>$3),revision=revision+1 WHERE tenant_id=$1 AND alarm_id=$2`, tenant, id, minutes); e != nil {
		return e
	}
	return event(ctx, tx, tenant, id, "silenced", actor, strconv.Itoa(minutes)+" мин")
}

// HostAlarm — открытая тревога для цвета РСМ (подавленные окном изменения цвет не меняют).
type HostAlarm struct {
	Severity, Rule, Label string
}

func (Store) OpenForAssets(ctx context.Context, tx pgx.Tx, tenant string, uids []string) (map[string][]HostAlarm, error) {
	rows, e := tx.Query(ctx, `SELECT asset_uid::text,severity,rule,label FROM monitoring.alarms WHERE tenant_id=$1 AND state='open' AND suppressed_by IS NULL AND NOT window_maintenance AND asset_uid=ANY($2::uuid[]) ORDER BY severity,opened_at`, tenant, uids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string][]HostAlarm{}
	for rows.Next() {
		var uid string
		var h HostAlarm
		if e = rows.Scan(&uid, &h.Severity, &h.Rule, &h.Label); e != nil {
			return nil, e
		}
		out[uid] = append(out[uid], h)
	}
	return out, rows.Err()
}

// Candidate — открытая авария без инцидента, держится дольше заданного, не заглушена и не подавлена окном изменения.
type Candidate struct {
	AlarmID, AssetUID, Rule, Label string
	OpenedAt                       time.Time
}

func (Store) IncidentCandidates(ctx context.Context, tx pgx.Tx, tenant string, holdMinutes int) ([]Candidate, error) {
	rows, e := tx.Query(ctx, `SELECT alarm_id::text,asset_uid::text,rule,label,opened_at FROM monitoring.alarms WHERE tenant_id=$1 AND state='open' AND severity='crit' AND incident_id IS NULL
AND suppressed_by IS NULL AND NOT window_maintenance AND (silenced_until IS NULL OR silenced_until<=now()) AND opened_at<=now()-make_interval(mins=>$2) ORDER BY opened_at LIMIT 200`, tenant, holdMinutes)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Candidate{}
	for rows.Next() {
		var c Candidate
		if e = rows.Scan(&c.AlarmID, &c.AssetUID, &c.Rule, &c.Label, &c.OpenedAt); e != nil {
			return nil, e
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// RecentIncident — незакрытый инцидент тревог этой системы за последний час («один инцидент на систему за 1 ч»).
func (Store) RecentIncident(ctx context.Context, tx pgx.Tx, tenant, system string) (*string, error) {
	var id string
	e := tx.QueryRow(ctx, `SELECT a.incident_id::text FROM monitoring.alarms a JOIN itsm.tickets t ON t.tenant_id=a.tenant_id AND t.ticket_id=a.incident_id
JOIN itsm.ticket_links k ON k.tenant_id=t.tenant_id AND k.ticket_id=t.ticket_id AND k.target_kind='service' AND k.target_id=$2
WHERE a.tenant_id=$1 AND t.created_at>now()-interval '1 hour' AND t.state NOT IN ('resolved','closed','cancelled') ORDER BY t.created_at DESC LIMIT 1`, tenant, system).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	return &id, e
}

// SetIncident — привязать тревогу к инциденту (создан по правилу или общий инцидент системы).
func (Store) SetIncident(ctx context.Context, tx pgx.Tx, tenant, alarm, ticket, number string, created bool) error {
	if _, e := tx.Exec(ctx, `UPDATE monitoring.alarms SET incident_id=$3,revision=revision+1 WHERE tenant_id=$1 AND alarm_id=$2 AND incident_id IS NULL`, tenant, alarm, ticket); e != nil {
		return e
	}
	kind, detail := "incident_linked", number+" — общий инцидент системы"
	if created {
		kind, detail = "incident", number+" создан по правилу"
	}
	return event(ctx, tx, tenant, alarm, kind, "monitoring", detail)
}

// ClosedWithIncident — тревоги, закрытые после момента since, у которых есть инцидент (инцидент получает комментарий).
func (Store) ClosedWithIncident(ctx context.Context, tx pgx.Tx, tenant string, since time.Time) ([][3]string, error) {
	rows, e := tx.Query(ctx, `SELECT a.incident_id::text,a.rule,a.label FROM monitoring.alarms a WHERE a.tenant_id=$1 AND a.state='closed' AND a.closed_at>$2 AND a.incident_id IS NOT NULL`, tenant, since)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := [][3]string{}
	for rows.Next() {
		var x [3]string
		if e = rows.Scan(&x[0], &x[1], &x[2]); e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// CloseStaleUnreachable — ISSUES №224/№225: тревога «нет ответа», по которой больше никто не присылает проверок (хост
// вне сегментов collector, адрес исправлен или проверки выключены), закрывается, а не висит открытой вечно.
func (Store) CloseStaleUnreachable(ctx context.Context, tx pgx.Tx, tenant string, before time.Time) (int, error) {
	rows, e := tx.Query(ctx, `UPDATE monitoring.alarms a SET state='closed',closed_at=now(),revision=a.revision+1
FROM monitoring.breaches b WHERE a.tenant_id=$1 AND a.metric='unreachable' AND a.state='open'
AND b.tenant_id=a.tenant_id AND b.asset_uid=a.asset_uid AND b.metric=a.metric AND b.label=a.label AND b.last_at < $2
RETURNING a.alarm_id::text,a.asset_uid::text`, tenant, before)
	if e != nil {
		return 0, e
	}
	type closed struct{ id, asset string }
	list := []closed{}
	for rows.Next() {
		var c closed
		if e = rows.Scan(&c.id, &c.asset); e != nil {
			rows.Close()
			return 0, e
		}
		list = append(list, c)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return 0, e
	}
	for _, c := range list {
		if _, e = tx.Exec(ctx, `DELETE FROM monitoring.breaches WHERE tenant_id=$1 AND asset_uid=$2 AND metric='unreachable'`, tenant, c.asset); e != nil {
			return 0, e
		}
		if e = event(ctx, tx, tenant, c.id, "closed", "monitoring", "доступность хоста больше не проверяется"); e != nil {
			return 0, e
		}
	}
	return len(list), nil
}
