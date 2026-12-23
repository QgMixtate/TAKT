package monitoring

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/messaging"
)

// Sample — значение метрики хоста за окно (метрика, метка — том или служба, конец окна и его длина).
type Sample struct {
	Metric string
	Label  string
	Value  float64
	At     time.Time
	Window time.Duration
}

type breach struct {
	WarnSince, CritSince *time.Time
	LastAt               time.Time
	LastValue            float64
}

// Hysteresis — тревога по процентной метрике закрывается, только когда значение ниже порога на 5 п. п. (не «мигает»).
const Hysteresis = 5.0

// Level — итог шага: "warn"/"crit" — нарушение держится нужное время; "" — нормы; hold — в полосе гистерезиса
// (открытая тревога остаётся как есть, новая не открывается).
const hold = "hold"

func since(cur *time.Time, start time.Time, on bool) *time.Time {
	if !on {
		return nil
	}
	if cur != nil {
		return cur
	}
	return &start
}

// step — чистая функция оценки: новое состояние нарушения и уровень.
func step(t Threshold, b breach, s Sample) (breach, string) {
	start := s.At.Add(-s.Window)
	critOn := t.Crit != nil && s.Value >= *t.Crit
	warnOn := t.Warn != nil && s.Value >= *t.Warn
	b.CritSince, b.WarnSince = since(b.CritSince, start, critOn), since(b.WarnSince, start, warnOn)
	b.LastAt, b.LastValue = s.At, s.Value
	held := func(from *time.Time, minutes int) bool {
		return from != nil && s.At.Sub(*from) >= time.Duration(minutes)*time.Minute
	}
	switch {
	case held(b.CritSince, t.CritMinutes):
		return b, "crit"
	case held(b.WarnSince, t.WarnMinutes):
		return b, "warn"
	case critOn || warnOn:
		return b, hold // нарушение есть, но держится меньше заданного
	}
	low := t.Crit
	if t.Warn != nil {
		low = t.Warn
	}
	if !stateMetric[t.Metric] && low != nil && s.Value >= *low-Hysteresis {
		return b, hold
	}
	return b, ""
}

// Change — что произошло с тревогой при оценке (для уведомлений и журнала).
type Change struct {
	AlarmID  string
	Kind     string // opened | escalated | deescalated | closed
	Severity string
}

// Observe — оценить значения хоста по его порогам: обновить нарушения, открыть/изменить/закрыть тревоги.
func (st Store) Observe(ctx context.Context, tx pgx.Tx, tenant, asset string, samples []Sample, th map[string]Threshold) ([]Change, error) {
	out := []Change{}
	for _, s := range samples {
		t, ok := th[s.Metric]
		if !ok {
			continue
		}
		var b breach
		found := true
		e := tx.QueryRow(ctx, `SELECT warn_since,crit_since,last_at,last_value FROM monitoring.breaches WHERE tenant_id=$1 AND asset_uid=$2 AND metric=$3 AND label=$4 FOR UPDATE`,
			tenant, asset, s.Metric, s.Label).Scan(&b.WarnSince, &b.CritSince, &b.LastAt, &b.LastValue)
		if errors.Is(e, pgx.ErrNoRows) {
			found = false
		} else if e != nil {
			return out, e
		}
		if found && !s.At.After(b.LastAt) {
			continue // повтор или запоздавшее окно
		}
		nb, level := step(t, b, s)
		if _, e = tx.Exec(ctx, `INSERT INTO monitoring.breaches(tenant_id,asset_uid,metric,label,warn_since,crit_since,last_value,last_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8)
ON CONFLICT (tenant_id,asset_uid,metric,label) DO UPDATE SET warn_since=EXCLUDED.warn_since,crit_since=EXCLUDED.crit_since,last_value=EXCLUDED.last_value,last_at=EXCLUDED.last_at`,
			tenant, asset, s.Metric, s.Label, nb.WarnSince, nb.CritSince, nb.LastValue, nb.LastAt); e != nil {
			return out, e
		}
		var id, severity string
		var silencedUntil *time.Time
		e = tx.QueryRow(ctx, `SELECT alarm_id::text,severity,silenced_until FROM monitoring.alarms WHERE tenant_id=$1 AND asset_uid=$2 AND metric=$3 AND label=$4 AND state='open' FOR UPDATE`,
			tenant, asset, s.Metric, s.Label).Scan(&id, &severity, &silencedUntil)
		open := e == nil
		if e != nil && !errors.Is(e, pgx.ErrNoRows) {
			return out, e
		}
		// №248: окно тишины глушит и тревогу, открытую до его начала
		if open && level != "" && (silencedUntil == nil || !silencedUntil.After(s.At)) {
			if e = st.silenceOpen(ctx, tx, tenant, asset, id, s.At); e != nil {
				return out, e
			}
		}
		switch {
		case (level == "warn" || level == "crit") && !open:
			c, e := st.open(ctx, tx, tenant, asset, s, t, level)
			if e != nil {
				return out, e
			}
			out = append(out, c)
		case (level == "warn" || level == "crit") && level != severity:
			kind := "escalated"
			if level == "warn" {
				kind = "deescalated"
			}
			if _, e = tx.Exec(ctx, `UPDATE monitoring.alarms SET severity=$3,rule=$4,last_value=$5,revision=revision+1 WHERE tenant_id=$1 AND alarm_id=$2`, tenant, id, level, Rule(t, level), s.Value); e != nil {
				return out, e
			}
			if e = event(ctx, tx, tenant, id, kind, "monitoring", Rule(t, level)); e != nil {
				return out, e
			}
			out = append(out, Change{AlarmID: id, Kind: kind, Severity: level})
		case level == "" && open:
			if _, e = tx.Exec(ctx, `UPDATE monitoring.alarms SET state='closed',closed_at=$3,last_value=$4,revision=revision+1 WHERE tenant_id=$1 AND alarm_id=$2`, tenant, id, s.At, s.Value); e != nil {
				return out, e
			}
			if e = event(ctx, tx, tenant, id, "closed", "monitoring", "значение вернулось в норму: "+strconv.FormatFloat(s.Value, 'f', 1, 64)); e != nil {
				return out, e
			}
			out = append(out, Change{AlarmID: id, Kind: "closed", Severity: severity})
		case open:
			if _, e = tx.Exec(ctx, `UPDATE monitoring.alarms SET last_value=$3 WHERE tenant_id=$1 AND alarm_id=$2`, tenant, id, s.Value); e != nil {
				return out, e
			}
		}
	}
	for _, c := range out {
		if e := st.notify(ctx, tx, tenant, c); e != nil {
			return out, e
		}
	}
	return out, nil
}

// silenceOpen — если на хост сейчас действует окно тишины, заглушить уже открытую тревогу до конца окна.
func (st Store) silenceOpen(ctx context.Context, tx pgx.Tx, tenant, asset, id string, at time.Time) error {
	w, e := st.WindowAt(ctx, tx, tenant, asset, at)
	if e != nil || w == nil || w.Kind == "maintenance" {
		return e
	}
	if _, e = tx.Exec(ctx, `UPDATE monitoring.alarms SET silenced_until=$3,window_id=$4,revision=revision+1 WHERE tenant_id=$1 AND alarm_id=$2`, tenant, id, w.Until, w.ID); e != nil {
		return e
	}
	return event(ctx, tx, tenant, id, "silenced", "monitoring", "окно тишины до "+w.Until.UTC().Format("02.01 15:04")+" UTC")
}

func event(ctx context.Context, tx pgx.Tx, tenant, alarm, kind, actor, detail string) error {
	if len(detail) > 512 {
		detail = detail[:512]
	}
	_, e := tx.Exec(ctx, `INSERT INTO monitoring.alarm_events(tenant_id,alarm_id,kind,actor,detail) VALUES($1,$2,$3,$4,$5)`, tenant, alarm, kind, actor, detail)
	return e
}

// ActiveChange — изменение C49 (запланировано или идёт), окно которого сейчас покрывает хост или его систему.
func (Store) ActiveChange(ctx context.Context, tx pgx.Tx, tenant, asset string, at time.Time) (*string, error) {
	var id string
	e := tx.QueryRow(ctx, `SELECT w.ticket_id::text FROM itsm.change_windows w JOIN itsm.tickets t ON t.tenant_id=w.tenant_id AND t.ticket_id=w.ticket_id
WHERE w.tenant_id=$1 AND t.kind='change' AND t.state IN ('approved','scheduled','in_progress') AND $3 >= w.starts_at AND $3 < w.ends_at
AND EXISTS (SELECT 1 FROM itsm.ticket_links k WHERE k.tenant_id=w.tenant_id AND k.ticket_id=w.ticket_id AND ((k.target_kind='asset' AND k.target_id=$2)
 OR (k.target_kind='service' AND k.target_id IN (SELECT e.service_uid FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id
  JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id WHERE b.tenant_id=$1 AND b.asset_uid=$2 AND b.status='active' AND b.valid_to IS NULL))))
ORDER BY w.ends_at DESC LIMIT 1`, tenant, asset, at).Scan(&id)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	return &id, e
}

func (st Store) open(ctx context.Context, tx pgx.Tx, tenant, asset string, s Sample, t Threshold, level string) (Change, error) {
	id := identifier.New()
	opened := s.At
	suppressed, e := st.ActiveChange(ctx, tx, tenant, asset, s.At)
	if e != nil {
		return Change{}, e
	}
	var w *ActiveWindow
	if suppressed == nil {
		if w, e = st.WindowAt(ctx, tx, tenant, asset, s.At); e != nil {
			return Change{}, e
		}
	}
	var wid *string
	var silenced *time.Time
	maintenance := false
	if w != nil {
		wid, maintenance = &w.ID, w.Kind == "maintenance"
		if !maintenance {
			silenced = &w.Until
		}
	}
	if _, e = tx.Exec(ctx, `INSERT INTO monitoring.alarms(tenant_id,alarm_id,asset_uid,metric,label,severity,state,opened_at,last_value,rule,suppressed_by,window_id,window_maintenance,silenced_until)
VALUES($1,$2,$3,$4,$5,$6,'open',$7,$8,$9,$10,$11,$12,$13)`,
		tenant, id, asset, s.Metric, s.Label, level, opened, s.Value, Rule(t, level), suppressed, wid, maintenance, silenced); e != nil {
		return Change{}, e
	}
	if e = event(ctx, tx, tenant, id, "opened", "monitoring", Rule(t, level)+" · "+strconv.FormatFloat(s.Value, 'f', 1, 64)); e != nil {
		return Change{}, e
	}
	if maintenance {
		if e = event(ctx, tx, tenant, id, "suppressed", "monitoring", "окно обслуживания до "+w.Until.UTC().Format("02.01 15:04")+" UTC"); e != nil {
			return Change{}, e
		}
	} else if w != nil {
		if e = event(ctx, tx, tenant, id, "silenced", "monitoring", "окно тишины до "+w.Until.UTC().Format("02.01 15:04")+" UTC"); e != nil {
			return Change{}, e
		}
	}
	if suppressed != nil {
		var number string
		_ = tx.QueryRow(ctx, `SELECT number FROM itsm.tickets WHERE tenant_id=$1 AND ticket_id=$2`, tenant, *suppressed).Scan(&number)
		if e = event(ctx, tx, tenant, id, "suppressed", "monitoring", "окно обслуживания "+number); e != nil {
			return Change{}, e
		}
	}
	return Change{AlarmID: id, Kind: "opened", Severity: level}, nil
}

var changeEvent = map[string]string{"opened": "alarm.opened.v1", "escalated": "alarm.escalated.v1", "closed": "alarm.closed.v1"}

// notify — событие для подписок «Уведомлений» (webhook C31.03/C50.02). Подавленная окном изменения или заглушённая
// тревога не уведомляет; закрытие — только если об открытии уведомляли.
func (Store) notify(ctx context.Context, tx pgx.Tx, tenant string, c Change) error {
	typ, ok := changeEvent[c.Kind]
	if !ok {
		return nil
	}
	var asset, metric, state string
	var suppressed, silenced, notified bool
	var version int
	if e := tx.QueryRow(ctx, `SELECT asset_uid::text,metric,state,suppressed_by IS NOT NULL OR window_maintenance,COALESCE(silenced_until>now(),false),notified,
 (SELECT count(*) FROM monitoring.alarm_events v WHERE v.tenant_id=a.tenant_id AND v.alarm_id=a.alarm_id)::int+1
FROM monitoring.alarms a WHERE tenant_id=$1 AND alarm_id=$2`, tenant, c.AlarmID).Scan(&asset, &metric, &state, &suppressed, &silenced, &notified, &version); e != nil {
		return e
	}
	if suppressed || silenced || (c.Kind == "closed" && !notified) {
		return nil
	}
	if e := (messaging.Writer{}).Emit(ctx, tx, messaging.Event{Tenant: tenant, Producer: "Monitoring", Aggregate: "alarm", AssetID: c.AlarmID, Version: strconv.Itoa(version), Type: typ,
		Data: map[string]string{"alarm_id": c.AlarmID, "asset_uid": asset, "alarm_metric": metric, "severity": c.Severity, "state": state}}); e != nil {
		return e
	}
	if _, e := tx.Exec(ctx, `UPDATE monitoring.alarms SET notified=true WHERE tenant_id=$1 AND alarm_id=$2`, tenant, c.AlarmID); e != nil {
		return e
	}
	return event(ctx, tx, tenant, c.AlarmID, "notified", "monitoring", typ)
}

// ProbeTarget — адрес хоста для проверки доступности.
type ProbeTarget struct {
	AssetUID string
	Address  string
}

// ProbeTargets — хосты площадки collector с адресом из реестра хостов; minCriticality — «системы с критичностью не
// ниже» (any — все хосты площадки). Не больше 5000.
func (Store) ProbeTargets(ctx context.Context, tx pgx.Tx, tenant, site, minCriticality string) ([]ProbeTarget, error) {
	rows, e := tx.Query(ctx, `SELECT h.asset_uid::text,h.ip FROM cmdb.host_registry h WHERE h.tenant_id=$1 AND h.site_id=$2 AND h.ip<>''
AND ($3='any' OR EXISTS (SELECT 1 FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id AND c.retired_at IS NULL
 JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid AND s.retired_at IS NULL
 WHERE b.tenant_id=h.tenant_id AND b.asset_uid=h.asset_uid AND b.status='active' AND b.valid_to IS NULL
 AND array_position(ARRAY['unknown','low','medium','high','critical'],s.criticality) >= array_position(ARRAY['unknown','low','medium','high','critical'],$3)))
ORDER BY h.asset_uid LIMIT 5000`, tenant, site, minCriticality)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []ProbeTarget{}
	for rows.Next() {
		var t ProbeTarget
		if e = rows.Scan(&t.AssetUID, &t.Address); e != nil {
			return nil, e
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
