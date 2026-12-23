package monitoring

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// WindowObject — объект окна «Тишина и обслуживание» (макет 60).
type WindowObject struct {
	Kind string `json:"kind"`
	ID   string `json:"id"`
	Name string `json:"name"`
}

// Window — окно тишины (тревога открывается заглушённой) или обслуживания (тревога подавлена: не горит, без
// уведомлений и инцидентов). State: active — действует сейчас, planned — ещё не началось, ended — закончилось.
type Window struct {
	ID         *string        `json:"window_id"`
	Kind       string         `json:"kind"`
	Objects    []WindowObject `json:"objects"`
	StartsAt   time.Time      `json:"starts_at"`
	EndsAt     time.Time      `json:"ends_at"`
	Repeat     string         `json:"repeat"`
	State      string         `json:"state"`
	Author     string         `json:"author"`
	Suppressed int            `json:"suppressed_7d"`
	Revision   *string        `json:"revision"`
}

// WindowList — вкладка «Тишина и обслуживание»: окна (без снятых) и полоса счётчиков.
type WindowList struct {
	Items        []Window `json:"items"`
	Active       int      `json:"active"`
	Planned      int      `json:"planned"`
	Suppressed7d int      `json:"suppressed_7d"`
}

var windowKinds = map[string]bool{"site": true, "rack": true, "system": true, "environment": true, "component": true, "label": true, "host": true}

func validWindow(w Window) bool {
	if w.Kind != "maintenance" && w.Kind != "silence" || !map[string]bool{"once": true, "daily": true, "weekly": true}[w.Repeat] ||
		len(w.Objects) < 1 || len(w.Objects) > 50 || !w.EndsAt.After(w.StartsAt) || w.StartsAt.IsZero() {
		return false
	}
	d := w.EndsAt.Sub(w.StartsAt)
	if w.Repeat == "daily" && d >= 24*time.Hour || w.Repeat == "weekly" && d >= 7*24*time.Hour || w.Repeat == "once" && d > 366*24*time.Hour {
		return false
	}
	seen := map[string]bool{}
	for _, o := range w.Objects {
		if !windowKinds[o.Kind] || !identifier.Valid(o.ID) || seen[o.Kind+o.ID] {
			return false
		}
		seen[o.Kind+o.ID] = true
	}
	return true
}

// Windows — окна организации: действующие, затем запланированные, затем закончившиеся (за 30 дней).
func (Store) Windows(ctx context.Context, tx pgx.Tx, tenant string) (WindowList, error) {
	out := WindowList{Items: []Window{}}
	rows, e := tx.Query(ctx, `SELECT w.window_id::text,w.kind,w.starts_at,w.ends_at,w.repeat,
 CASE WHEN monitoring.window_active(w.starts_at,w.ends_at,w.repeat,now()) THEN 'active' WHEN w.starts_at>now() OR w.repeat<>'once' THEN 'planned' ELSE 'ended' END,
 COALESCE((SELECT u.username FROM access.users u WHERE u.tenant_id=w.tenant_id AND u.user_id::text=w.created_by),w.created_by),
 (SELECT count(*) FROM monitoring.alarms a WHERE a.tenant_id=w.tenant_id AND a.window_id=w.window_id AND a.opened_at>now()-interval '7 days')::int,
 w.revision::text,
 COALESCE((SELECT jsonb_agg(jsonb_build_object('kind',o.object_kind,'id',o.object_id::text,'name',o.name) ORDER BY array_position(ARRAY['site','rack','system','environment','component','label','host'],o.object_kind),o.name)
  FROM monitoring.window_objects o WHERE o.tenant_id=w.tenant_id AND o.window_id=w.window_id),'[]')
FROM monitoring.windows w WHERE w.tenant_id=$1 AND w.retired_at IS NULL AND (w.repeat<>'once' OR w.ends_at>now()-interval '30 days')
ORDER BY monitoring.window_active(w.starts_at,w.ends_at,w.repeat,now()) DESC,w.ends_at<=now() AND w.repeat='once',w.starts_at DESC LIMIT 500`, tenant)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var w Window
		if e = rows.Scan(&w.ID, &w.Kind, &w.StartsAt, &w.EndsAt, &w.Repeat, &w.State, &w.Author, &w.Suppressed, &w.Revision, &w.Objects); e != nil {
			return out, e
		}
		switch w.State {
		case "active":
			out.Active++
		case "planned":
			out.Planned++
		}
		out.Items = append(out.Items, w)
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	e = tx.QueryRow(ctx, `SELECT count(*) FROM monitoring.alarms WHERE tenant_id=$1 AND window_id IS NOT NULL AND opened_at>now()-interval '7 days'`, tenant).Scan(&out.Suppressed7d)
	return out, e
}

// SaveWindow — новое окно (window_id пуст) или правка (window_id и revision). Объекты проверяются по реестру,
// их имена сохраняются снимком.
func (Store) SaveWindow(ctx context.Context, tx pgx.Tx, tenant, actor string, w Window) (string, error) {
	if !validWindow(w) {
		return "", domain.Invalid
	}
	var id string
	if w.ID == nil {
		id = identifier.New()
		if _, e := tx.Exec(ctx, `INSERT INTO monitoring.windows(tenant_id,window_id,kind,starts_at,ends_at,repeat,created_by) VALUES($1,$2,$3,$4,$5,$6,$7)`,
			tenant, id, w.Kind, w.StartsAt, w.EndsAt, w.Repeat, actor); e != nil {
			return "", e
		}
	} else {
		if !identifier.Valid(*w.ID) || w.Revision == nil {
			return "", domain.Invalid
		}
		id = *w.ID
		tag, e := tx.Exec(ctx, `UPDATE monitoring.windows SET kind=$3,starts_at=$4,ends_at=$5,repeat=$6,revision=revision+1 WHERE tenant_id=$1 AND window_id=$2 AND retired_at IS NULL AND revision::text=$7`,
			tenant, id, w.Kind, w.StartsAt, w.EndsAt, w.Repeat, *w.Revision)
		if e != nil {
			return "", e
		}
		if tag.RowsAffected() == 0 {
			return "", domain.Conflict
		}
		if _, e = tx.Exec(ctx, `DELETE FROM monitoring.window_objects WHERE tenant_id=$1 AND window_id=$2`, tenant, id); e != nil {
			return "", e
		}
	}
	for _, o := range w.Objects {
		var name *string
		if e := tx.QueryRow(ctx, `SELECT left(CASE $2
 WHEN 'site' THEN (SELECT s.name FROM scope.sites s WHERE s.tenant_id=$1 AND s.site_id=$3::uuid)
 WHEN 'rack' THEN (SELECT r.name FROM infra.objects r WHERE r.tenant_id=$1 AND r.object_id=$3::uuid AND r.kind='rack')
 WHEN 'system' THEN (SELECT s.name FROM cmdb.services s WHERE s.tenant_id=$1 AND s.service_uid=$3::uuid)
 WHEN 'environment' THEN (SELECT s.name||' · '||e.name FROM cmdb.environments e JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid WHERE e.tenant_id=$1 AND e.environment_id=$3::uuid)
 WHEN 'component' THEN (SELECT s.name||' › '||c.name FROM cmdb.components c JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id
  JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid WHERE c.tenant_id=$1 AND c.component_id=$3::uuid)
 WHEN 'label' THEN (SELECT l.name FROM cmdb.labels l WHERE l.tenant_id=$1 AND l.label_id=$3::uuid AND l.retired_at IS NULL)
 WHEN 'host' THEN (SELECT COALESCE(NULLIF(b.display_name,''),(SELECT i.normalized_value FROM assets.asset_identifiers i WHERE i.tenant_id=a.tenant_id AND i.asset_uid=a.asset_uid
  AND i.kind='hostname' AND i.valid_to IS NULL ORDER BY i.valid_from DESC LIMIT 1),a.asset_uid::text) FROM assets.assets a
  LEFT JOIN assets.asset_business_fields b ON b.tenant_id=a.tenant_id AND b.asset_uid=a.asset_uid WHERE a.tenant_id=$1 AND a.asset_uid=$3::uuid) END,256)`,
			tenant, o.Kind, o.ID).Scan(&name); e != nil {
			return "", e
		}
		if name == nil || *name == "" {
			return "", domain.NotFound
		}
		if _, e := tx.Exec(ctx, `INSERT INTO monitoring.window_objects(tenant_id,window_id,object_kind,object_id,name) VALUES($1,$2,$3,$4,$5)`, tenant, id, o.Kind, o.ID, *name); e != nil {
			return "", e
		}
	}
	return id, nil
}

// RetireWindow — снять окно: новые тревоги больше не подавляются (подавленные отпустит ReleaseWindows).
func (Store) RetireWindow(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	tag, e := tx.Exec(ctx, `UPDATE monitoring.windows SET retired_at=now(),revision=revision+1 WHERE tenant_id=$1 AND window_id=$2 AND retired_at IS NULL`, tenant, id)
	if e == nil && tag.RowsAffected() == 0 {
		return domain.NotFound
	}
	if e != nil {
		return e
	}
	// №248: «Снять» тишину — её открытые тревоги снова активны
	_, e = tx.Exec(ctx, `UPDATE monitoring.alarms SET silenced_until=NULL,window_id=NULL,revision=revision+1 WHERE tenant_id=$1 AND window_id=$2 AND state='open' AND NOT window_maintenance AND silenced_until IS NOT NULL`, tenant, id)
	return e
}

// ActiveWindow — окно, действующее на хост в момент тревоги; Until — конец текущего повторения.
type ActiveWindow struct {
	ID, Kind string
	Until    time.Time
}

// WindowAt — окно, покрывающее хост в момент at: обслуживание сильнее тишины, из одинаковых — что дольше.
func (Store) WindowAt(ctx context.Context, tx pgx.Tx, tenant, asset string, at time.Time) (*ActiveWindow, error) {
	var w ActiveWindow
	e := tx.QueryRow(ctx, `SELECT w.window_id::text,w.kind,monitoring.window_until(w.starts_at,w.ends_at,w.repeat,$3) FROM monitoring.windows w
WHERE w.tenant_id=$1 AND w.retired_at IS NULL AND monitoring.window_active(w.starts_at,w.ends_at,w.repeat,$3) AND monitoring.window_covers(w.tenant_id,w.window_id,$2::uuid)
ORDER BY w.kind='maintenance' DESC,3 DESC LIMIT 1`, tenant, asset, at).Scan(&w.ID, &w.Kind, &w.Until)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	return &w, nil
}

// ReleaseWindows — окно обслуживания закончилось или снято, а тревога ещё открыта: она перестаёт быть подавленной
// (горит, уведомляет, попадает в правило «тревога → инцидент»). Возвращает число отпущенных.
func (st Store) ReleaseWindows(ctx context.Context, tx pgx.Tx, tenant string) (int, error) {
	rows, e := tx.Query(ctx, `UPDATE monitoring.alarms a SET window_maintenance=false,revision=a.revision+1 FROM monitoring.windows w
WHERE a.tenant_id=$1 AND a.state='open' AND a.window_maintenance AND w.tenant_id=a.tenant_id AND w.window_id=a.window_id
AND (w.retired_at IS NOT NULL OR NOT monitoring.window_active(w.starts_at,w.ends_at,w.repeat,now())) RETURNING a.alarm_id::text,a.severity`, tenant)
	if e != nil {
		return 0, e
	}
	var list []Change
	for rows.Next() {
		var c Change
		if e = rows.Scan(&c.AlarmID, &c.Severity); e != nil {
			rows.Close()
			return 0, e
		}
		c.Kind = "opened"
		list = append(list, c)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return 0, e
	}
	for _, c := range list {
		if e = event(ctx, tx, tenant, c.AlarmID, "released", "monitoring", "окно обслуживания закончилось"); e != nil {
			return 0, e
		}
		if e = st.notify(ctx, tx, tenant, c); e != nil {
			return 0, e
		}
	}
	return len(list), nil
}

// HostState — худшая открытая тревога хоста (авария сильнее предупреждения, из равных — раньше открытая)
// и окно, покрывающее его сейчас (макет 61, колонка «Состояние» в «Хостах»).
type HostState struct {
	Metric, Label, Severity string
	Value                   float64
	OpenedAt                *time.Time
	WindowKind              string
	WindowUntil             *time.Time
}

// HostStates — состояние для набора хостов (страница реестра); хосты без тревоги и окна в ответ не попадают.
func (Store) HostStates(ctx context.Context, tx pgx.Tx, tenant string, assets []string, at time.Time) (map[string]HostState, error) {
	out := map[string]HostState{}
	if len(assets) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT u::text,a.metric,a.label,a.severity,a.last_value,a.opened_at,w.kind,w.until FROM unnest($2::uuid[]) u
LEFT JOIN LATERAL (SELECT x.metric,x.label,x.severity,x.last_value,x.opened_at FROM monitoring.alarms x WHERE x.tenant_id=$1 AND x.asset_uid=u AND x.state='open'
 ORDER BY x.severity='crit' DESC,x.opened_at LIMIT 1) a ON true
LEFT JOIN LATERAL (SELECT y.kind,monitoring.window_until(y.starts_at,y.ends_at,y.repeat,$3) until FROM monitoring.windows y
 WHERE y.tenant_id=$1 AND y.retired_at IS NULL AND monitoring.window_active(y.starts_at,y.ends_at,y.repeat,$3) AND monitoring.window_covers(y.tenant_id,y.window_id,u)
 ORDER BY y.kind='maintenance' DESC,2 DESC LIMIT 1) w ON true
WHERE a.metric IS NOT NULL OR w.kind IS NOT NULL`, tenant, assets, at)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var uid string
		var m, l, sev, wk *string
		var v *float64
		var s HostState
		if e = rows.Scan(&uid, &m, &l, &sev, &v, &s.OpenedAt, &wk, &s.WindowUntil); e != nil {
			return nil, e
		}
		if m != nil {
			s.Metric, s.Label, s.Severity, s.Value = *m, *l, *sev, *v
		}
		if wk != nil {
			s.WindowKind = *wk
		}
		out[uid] = s
	}
	return out, rows.Err()
}
