package cmdb

import (
	"context"
	"encoding/json"
	"maps"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// C53.04 — проекция реестра хостов (cmdb.host_registry): строится приложением из активов, инвентаризации,
// ответственности и привязок РСМ; здесь — запись пачками, страница с фильтрами и сортировкой, счётчики и дерево.

type HostRegistryRow struct {
	AssetUID      string        `json:"asset_uid"`
	Name          string        `json:"name"`
	IP            string        `json:"ip"`
	OS            string        `json:"os"`
	OSFamily      string        `json:"os_family"`
	Class         string        `json:"asset_class"`
	SiteID        string        `json:"site_id"`
	SiteName      string        `json:"site_name"`
	Segment       string        `json:"segment"`
	AccountableID *string       `json:"accountable_id"`
	Accountable   string        `json:"accountable_name"`
	Team          string        `json:"team_name"`
	SiteFallback  bool          `json:"site_fallback"`
	SystemUID     *string       `json:"system_uid"`
	System        string        `json:"system_name"`
	Component     string        `json:"component_name"`
	SectionsOK    int           `json:"sections_ok"`
	SectionsTotal int           `json:"sections_total"`
	Sources       []string      `json:"sources"`
	Freshness     string        `json:"freshness"`
	LastInventory *time.Time    `json:"last_inventory_at"`
	CreatedAt     time.Time     `json:"created_at"`
	ComputedAt    time.Time     `json:"computed_at"`
	Labels        []LabelRef    `json:"labels"`    // C57.04: метки хоста (заполняет вызывающий)
	Platforms     []PlatformRef `json:"platforms"` // №162: системы-платформы хоста (заполняет вызывающий)
	// C58.12 (макет 31): основной пользователь — none (входов нет), auto (по входам за 30 дн), manual (закреплён),
	// unmatched (входы есть, сотрудник по учётной записи не найден)
	MainUserState      string  `json:"main_user_state"`
	MainUserID         *string `json:"main_user_id"`
	MainUserName       string  `json:"main_user_name"`
	MainUserDepartment string  `json:"main_user_department"`
	MainUserAccount    string  `json:"main_user_account"`
	AggregateState     string  `json:"-"`
	// Макет 61: колонка «Состояние» — худшая открытая тревога и окно тишины/обслуживания (заполняет вызывающий)
	Monitor *HostMonitor `json:"monitor,omitempty"`
	// S4: срок поддержки ОС — ended|soon|ok|unknown, как в «Хосты → Поддержка» (заполняет вызывающий)
	OSSupport string `json:"os_support,omitempty"`
}

// HostMonitor — состояние мониторинга хоста для строки реестра.
type HostMonitor struct {
	Alarm  *HostMonitorAlarm  `json:"alarm"`
	Window *HostMonitorWindow `json:"window"`
}

type HostMonitorAlarm struct {
	Metric   string    `json:"metric"`
	Label    string    `json:"label"`
	Severity string    `json:"severity"`
	Value    float64   `json:"value"`
	OpenedAt time.Time `json:"opened_at"`
}

type HostMonitorWindow struct {
	Kind  string    `json:"kind"`
	Until time.Time `json:"until"`
}

// SaveHostRegistry — upsert пачки строк (до 2000) одним запросом.
func (Store) SaveHostRegistry(ctx context.Context, tx pgx.Tx, tenant string, rows []HostRegistryRow) error {
	if len(rows) == 0 {
		return nil
	}
	if len(rows) > 2000 {
		return domain.Invalid
	}
	raw, e := json.Marshal(rows)
	if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, `INSERT INTO cmdb.host_registry(tenant_id,asset_uid,name,name_key,ip,os,os_family,asset_class,site_id,site_name,segment,accountable_id,accountable_name,team_name,site_fallback,system_uid,system_name,component_name,sections_ok,sections_total,sources,freshness,last_inventory_at,created_at,computed_at,main_user_state,main_user_id,main_user_name,main_user_department,main_user_account)
SELECT $1,x.asset_uid,x.name,lower(x.name),x.ip,x.os,x.os_family,x.asset_class,x.site_id,x.site_name,x.segment,x.accountable_id,x.accountable_name,x.team_name,x.site_fallback,x.system_uid,x.system_name,x.component_name,x.sections_ok,x.sections_total,COALESCE(x.sources,'{}'),x.freshness,x.last_inventory_at,x.created_at,x.computed_at,COALESCE(NULLIF(x.main_user_state,''),'none'),x.main_user_id,COALESCE(x.main_user_name,''),COALESCE(x.main_user_department,''),COALESCE(x.main_user_account,'')
FROM jsonb_to_recordset($2::jsonb) AS x(asset_uid uuid,name text,ip text,os text,os_family text,asset_class text,site_id uuid,site_name text,segment text,accountable_id uuid,accountable_name text,team_name text,site_fallback boolean,system_uid uuid,system_name text,component_name text,sections_ok int,sections_total int,sources text[],freshness text,last_inventory_at timestamptz,created_at timestamptz,computed_at timestamptz,main_user_state text,main_user_id uuid,main_user_name text,main_user_department text,main_user_account text)
WHERE EXISTS(SELECT 1 FROM assets.assets a WHERE a.tenant_id=$1 AND a.asset_uid=x.asset_uid)
ON CONFLICT (tenant_id,asset_uid) DO UPDATE SET name=excluded.name,name_key=excluded.name_key,ip=excluded.ip,os=excluded.os,os_family=excluded.os_family,asset_class=excluded.asset_class,site_id=excluded.site_id,site_name=excluded.site_name,segment=excluded.segment,
accountable_id=excluded.accountable_id,accountable_name=excluded.accountable_name,team_name=excluded.team_name,site_fallback=excluded.site_fallback,system_uid=excluded.system_uid,system_name=excluded.system_name,component_name=excluded.component_name,
sections_ok=excluded.sections_ok,sections_total=excluded.sections_total,sources=excluded.sources,freshness=excluded.freshness,last_inventory_at=excluded.last_inventory_at,created_at=excluded.created_at,computed_at=excluded.computed_at,
main_user_state=excluded.main_user_state,main_user_id=excluded.main_user_id,main_user_name=excluded.main_user_name,main_user_department=excluded.main_user_department,main_user_account=excluded.main_user_account`, tenant, string(raw))
	return e
}

// PruneHostRegistry — убрать строки активов, которых больше нет в реестре (слиты, выведены), или не обновлённые
// полным пересчётом, начатым в since.
func (Store) PruneHostRegistry(ctx context.Context, tx pgx.Tx, tenant string, since time.Time) error {
	_, e := tx.Exec(ctx, `DELETE FROM cmdb.host_registry h WHERE h.tenant_id=$1 AND (h.computed_at<$2 OR EXISTS(SELECT 1 FROM assets.assets a WHERE a.tenant_id=h.tenant_id AND a.asset_uid=h.asset_uid AND (a.merged_into IS NOT NULL OR a.retired_at IS NOT NULL)))`, tenant, since)
	return e
}

// RemoveHostRegistry — точечно убрать строки (слитые/выведенные при точечном обновлении).
func (Store) RemoveHostRegistry(ctx context.Context, tx pgx.Tx, tenant string, uids []string) error {
	if len(uids) == 0 {
		return nil
	}
	_, e := tx.Exec(ctx, `DELETE FROM cmdb.host_registry WHERE tenant_id=$1 AND asset_uid=ANY($2::uuid[])`, tenant, uids)
	return e
}

// HostRegistryClasses — прежние класс и время инвентаризации (чтобы не пересчитывать наблюдаемый класс без изменений).
func (Store) HostRegistryClasses(ctx context.Context, tx pgx.Tx, tenant string, uids []string) (map[string]HostRegistryRow, error) {
	out := map[string]HostRegistryRow{}
	rows, e := tx.Query(ctx, `SELECT asset_uid::text,asset_class,last_inventory_at FROM cmdb.host_registry WHERE tenant_id=$1 AND asset_uid=ANY($2::uuid[])`, tenant, uids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var r HostRegistryRow
		if e = rows.Scan(&r.AssetUID, &r.Class, &r.LastInventory); e != nil {
			return nil, e
		}
		out[r.AssetUID] = r
	}
	return out, rows.Err()
}

// HostFilter — фильтры плотного реестра. Пустое поле — без ограничения.
type HostFilter struct {
	// Assets — до 200 asset_uid через запятую (№246: «Показать в «Хостах»» из «Мониторинга»)
	Assets    string
	Query     string
	Site      string
	Segment   string
	Class     string
	OSFamily  string
	OS        string
	Owner     string // subject_id; "none" — резервная команда площадки (без назначенного ответственного)
	Team      string
	System    string // service_uid; "none" — вне систем
	Component string
	Freshness string            // fresh|stale|unknown|partial
	Label     string            // C57.04: label_id
	Alarm     string            // макет 61: open — есть открытая тревога; crit|warn — открытая тревога этой важности
	Fields    map[string]string // макет 34: field_id → значение поля актива; "" — не заполнено
	Sort      string            // name|ip|os|freshness|owner|system|last
	Desc      bool
	Offset    int
	Limit     int
}

var hostSorts = map[string]bool{"name": true, "ip": true, "os": true, "freshness": true, "owner": true, "system": true, "last": true, "user": true, "department": true, "state": true}

func validAssets(v string) bool {
	if v == "" {
		return true
	}
	ids := strings.Split(v, ",")
	for _, id := range ids {
		if !identifier.Valid(id) {
			return false
		}
	}
	return len(ids) <= 200
}

func (f HostFilter) valid() bool {
	okUUID := func(v string) bool { return v == "" || identifier.Valid(v) }
	return validFields(f.Fields) && len(f.Query) <= 200 && len(f.Segment) <= 256 && len(f.Class) <= 64 && len(f.OS) <= 512 && len(f.Team) <= 256 && len(f.Component) <= 256 &&
		okUUID(f.Site) && okUUID(f.Label) && validAssets(f.Assets) && (f.Alarm == "" || f.Alarm == "open" || f.Alarm == "crit" || f.Alarm == "warn") && (f.Owner == "none" || okUUID(f.Owner)) && (f.System == "none" || okUUID(f.System)) &&
		(f.OSFamily == "" || f.OSFamily == "windows" || f.OSFamily == "linux" || f.OSFamily == "macos" || f.OSFamily == "network" || f.OSFamily == "other" || f.OSFamily == "unknown") &&
		(f.Freshness == "" || f.Freshness == "fresh" || f.Freshness == "stale" || f.Freshness == "unknown" || f.Freshness == "partial") &&
		(f.Sort == "" || hostSorts[f.Sort]) && f.Offset >= 0 && f.Offset <= 1000000
}

// hostWhere — общий литеральный фрагмент условия ($1 tenant, $2..$12 фильтры); подставляется в запросы как есть.
// Условие фильтра ($1 tenant, $2..$12) повторено литералом в каждом запросе: динамический SQL в модулях запрещён.

func (f HostFilter) args(tenant string) []any {
	return []any{tenant, f.Query, f.Site, f.Segment, f.Class, f.OSFamily, f.OS, f.Owner, f.Team, f.System, f.Component, f.Freshness}
}

// HostRegistryPage — страница строк и число строк по фильтру.
func (Store) HostRegistryPage(ctx context.Context, tx pgx.Tx, tenant string, f HostFilter) ([]HostRegistryRow, int, error) {
	if !f.valid() {
		return nil, 0, domain.Invalid
	}
	if f.Limit != 100 && f.Limit != 250 && f.Limit != 500 {
		f.Limit = 100
	}
	if f.Sort == "" {
		f.Sort = "name"
	}
	args := append(f.args(tenant), f.Sort, f.Desc, f.Offset, f.Limit, f.Label, f.Alarm, f.Assets, FieldsArg(f.Fields))
	rows, e := tx.Query(ctx, `SELECT h.asset_uid::text,h.name,h.ip,h.os,h.os_family,h.asset_class,h.site_id::text,h.site_name,h.segment,h.accountable_id::text,h.accountable_name,h.team_name,h.site_fallback,
h.system_uid::text,h.system_name,h.component_name,h.sections_ok,h.sections_total,h.sources,h.freshness,h.last_inventory_at,h.created_at,h.computed_at,
h.main_user_state,h.main_user_id::text,h.main_user_name,h.main_user_department,h.main_user_account,count(*) OVER ()
FROM cmdb.host_registry h WHERE h.tenant_id=$1
AND ($2='' OR strpos(h.name_key,lower($2))>0 OR strpos(h.ip,$2)>0 OR strpos(lower(h.os),lower($2))>0 OR strpos(lower(h.main_user_name),lower($2))>0 OR strpos(lower(h.main_user_account),lower($2))>0)
AND ($3='' OR h.site_id::text=$3) AND ($4='' OR h.segment=$4) AND ($5='' OR h.asset_class=$5) AND ($6='' OR h.os_family=$6) AND ($7='' OR h.os=$7)
AND ($8='' OR ($8='none' AND h.site_fallback) OR h.accountable_id::text=$8) AND ($9='' OR h.team_name=$9)
AND ($10='' OR ($10='none' AND h.system_uid IS NULL) OR h.system_uid::text=$10) AND ($11='' OR h.component_name=$11 OR EXISTS(SELECT 1 FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id WHERE b.tenant_id=h.tenant_id AND b.asset_uid=h.asset_uid AND b.valid_to IS NULL AND b.status='active' AND (c.component_id::text=$11 OR c.environment_id::text=$11)))
AND ($12='' OR ($12='partial' AND h.freshness='fresh' AND h.sections_ok<h.sections_total) OR h.freshness=$12) AND ($17='' OR EXISTS(SELECT 1 FROM cmdb.label_links k WHERE k.tenant_id=h.tenant_id AND k.object_kind='host' AND k.object_id=h.asset_uid AND k.label_id::text=$17)) AND ($18='' OR EXISTS(SELECT 1 FROM monitoring.alarms ma WHERE ma.tenant_id=h.tenant_id AND ma.asset_uid=h.asset_uid AND ma.state='open' AND ($18='open' OR ma.severity=$18))) AND ($19='' OR h.asset_uid::text=ANY(string_to_array($19,','))) AND NOT EXISTS(SELECT 1 FROM jsonb_each_text(NULLIF($20,'')::jsonb) x LEFT JOIN cmdb.asset_fields d ON d.tenant_id=h.tenant_id AND d.field_id::text=x.key
 LEFT JOIN cmdb.asset_field_values v ON v.tenant_id=h.tenant_id AND v.field_id=d.field_id AND v.object_kind='host' AND v.object_id=h.asset_uid
 WHERE d.field_id IS NULL OR NOT CASE WHEN x.value='' THEN v.value IS NULL WHEN d.kind='text' THEN strpos(lower(COALESCE(v.value,'')),lower(x.value))>0 ELSE COALESCE(v.value=x.value,false) END)
ORDER BY
 CASE WHEN NOT $14 AND $13='name' THEN h.name_key END ASC, CASE WHEN $14 AND $13='name' THEN h.name_key END DESC,
 CASE WHEN NOT $14 AND $13='ip' THEN h.ip END ASC, CASE WHEN $14 AND $13='ip' THEN h.ip END DESC,
 CASE WHEN NOT $14 AND $13='os' THEN h.os END ASC, CASE WHEN $14 AND $13='os' THEN h.os END DESC,
 CASE WHEN NOT $14 AND $13='freshness' THEN h.freshness END ASC, CASE WHEN $14 AND $13='freshness' THEN h.freshness END DESC,
 CASE WHEN NOT $14 AND $13='owner' THEN h.accountable_name END ASC, CASE WHEN $14 AND $13='owner' THEN h.accountable_name END DESC,
 CASE WHEN NOT $14 AND $13='system' THEN h.system_name END ASC, CASE WHEN $14 AND $13='system' THEN h.system_name END DESC,
 CASE WHEN NOT $14 AND $13='last' THEN h.last_inventory_at END ASC NULLS FIRST, CASE WHEN $14 AND $13='last' THEN h.last_inventory_at END DESC NULLS LAST,
 CASE WHEN NOT $14 AND $13='user' THEN NULLIF(h.main_user_name,'') END ASC NULLS LAST, CASE WHEN $14 AND $13='user' THEN NULLIF(h.main_user_name,'') END DESC NULLS LAST,
 CASE WHEN NOT $14 AND $13='department' THEN NULLIF(h.main_user_department,'') END ASC NULLS LAST, CASE WHEN $14 AND $13='department' THEN NULLIF(h.main_user_department,'') END DESC NULLS LAST,
 CASE WHEN NOT $14 AND $13='state' THEN (SELECT COALESCE(max(CASE ma.severity WHEN 'crit' THEN 2 ELSE 1 END),0) FROM monitoring.alarms ma WHERE ma.tenant_id=h.tenant_id AND ma.asset_uid=h.asset_uid AND ma.state='open') END ASC, CASE WHEN $14 AND $13='state' THEN (SELECT COALESCE(max(CASE ma.severity WHEN 'crit' THEN 2 ELSE 1 END),0) FROM monitoring.alarms ma WHERE ma.tenant_id=h.tenant_id AND ma.asset_uid=h.asset_uid AND ma.state='open') END DESC,
 h.name_key,h.asset_uid OFFSET $15 LIMIT $16`, args...)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out, total := []HostRegistryRow{}, 0
	for rows.Next() {
		var r HostRegistryRow
		if e = rows.Scan(&r.AssetUID, &r.Name, &r.IP, &r.OS, &r.OSFamily, &r.Class, &r.SiteID, &r.SiteName, &r.Segment, &r.AccountableID, &r.Accountable, &r.Team, &r.SiteFallback,
			&r.SystemUID, &r.System, &r.Component, &r.SectionsOK, &r.SectionsTotal, &r.Sources, &r.Freshness, &r.LastInventory, &r.CreatedAt, &r.ComputedAt,
			&r.MainUserState, &r.MainUserID, &r.MainUserName, &r.MainUserDepartment, &r.MainUserAccount, &total); e != nil {
			return nil, 0, e
		}
		out = append(out, r)
	}
	if e = rows.Err(); e != nil {
		return nil, 0, e
	}
	if len(out) == 0 && f.Offset == 0 {
		total = 0
	} else if len(out) == 0 {
		if e = tx.QueryRow(ctx, `SELECT count(*) FROM cmdb.host_registry h WHERE h.tenant_id=$1
AND ($2='' OR strpos(h.name_key,lower($2))>0 OR strpos(h.ip,$2)>0 OR strpos(lower(h.os),lower($2))>0 OR strpos(lower(h.main_user_name),lower($2))>0 OR strpos(lower(h.main_user_account),lower($2))>0)
AND ($3='' OR h.site_id::text=$3) AND ($4='' OR h.segment=$4) AND ($5='' OR h.asset_class=$5) AND ($6='' OR h.os_family=$6) AND ($7='' OR h.os=$7)
AND ($8='' OR ($8='none' AND h.site_fallback) OR h.accountable_id::text=$8) AND ($9='' OR h.team_name=$9)
AND ($10='' OR ($10='none' AND h.system_uid IS NULL) OR h.system_uid::text=$10) AND ($11='' OR h.component_name=$11 OR EXISTS(SELECT 1 FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id WHERE b.tenant_id=h.tenant_id AND b.asset_uid=h.asset_uid AND b.valid_to IS NULL AND b.status='active' AND (c.component_id::text=$11 OR c.environment_id::text=$11)))
AND ($12='' OR ($12='partial' AND h.freshness='fresh' AND h.sections_ok<h.sections_total) OR h.freshness=$12) AND ($13='' OR EXISTS(SELECT 1 FROM cmdb.label_links k WHERE k.tenant_id=h.tenant_id AND k.object_kind='host' AND k.object_id=h.asset_uid AND k.label_id::text=$13)) AND ($14='' OR EXISTS(SELECT 1 FROM monitoring.alarms ma WHERE ma.tenant_id=h.tenant_id AND ma.asset_uid=h.asset_uid AND ma.state='open' AND ($14='open' OR ma.severity=$14))) AND ($15='' OR h.asset_uid::text=ANY(string_to_array($15,','))) AND NOT EXISTS(SELECT 1 FROM jsonb_each_text(NULLIF($16,'')::jsonb) x LEFT JOIN cmdb.asset_fields d ON d.tenant_id=h.tenant_id AND d.field_id::text=x.key
 LEFT JOIN cmdb.asset_field_values v ON v.tenant_id=h.tenant_id AND v.field_id=d.field_id AND v.object_kind='host' AND v.object_id=h.asset_uid
 WHERE d.field_id IS NULL OR NOT CASE WHEN x.value='' THEN v.value IS NULL WHEN d.kind='text' THEN strpos(lower(COALESCE(v.value,'')),lower(x.value))>0 ELSE COALESCE(v.value=x.value,false) END)`, append(f.args(tenant), f.Label, f.Alarm, f.Assets, FieldsArg(f.Fields))...).Scan(&total); e != nil {
			return nil, 0, e
		}
	}
	return out, total, nil
}

// HostRegistryUIDs — все хосты по фильтру (для «выбрать все по фильтру»; не больше limit).
func (Store) HostRegistryUIDs(ctx context.Context, tx pgx.Tx, tenant string, f HostFilter, limit int) ([]string, error) {
	if !f.valid() {
		return nil, domain.Invalid
	}
	rows, e := tx.Query(ctx, `SELECT h.asset_uid::text FROM cmdb.host_registry h WHERE h.tenant_id=$1
AND ($2='' OR strpos(h.name_key,lower($2))>0 OR strpos(h.ip,$2)>0 OR strpos(lower(h.os),lower($2))>0 OR strpos(lower(h.main_user_name),lower($2))>0 OR strpos(lower(h.main_user_account),lower($2))>0)
AND ($3='' OR h.site_id::text=$3) AND ($4='' OR h.segment=$4) AND ($5='' OR h.asset_class=$5) AND ($6='' OR h.os_family=$6) AND ($7='' OR h.os=$7)
AND ($8='' OR ($8='none' AND h.site_fallback) OR h.accountable_id::text=$8) AND ($9='' OR h.team_name=$9)
AND ($10='' OR ($10='none' AND h.system_uid IS NULL) OR h.system_uid::text=$10) AND ($11='' OR h.component_name=$11 OR EXISTS(SELECT 1 FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id WHERE b.tenant_id=h.tenant_id AND b.asset_uid=h.asset_uid AND b.valid_to IS NULL AND b.status='active' AND (c.component_id::text=$11 OR c.environment_id::text=$11)))
AND ($12='' OR ($12='partial' AND h.freshness='fresh' AND h.sections_ok<h.sections_total) OR h.freshness=$12) AND ($14='' OR EXISTS(SELECT 1 FROM cmdb.label_links k WHERE k.tenant_id=h.tenant_id AND k.object_kind='host' AND k.object_id=h.asset_uid AND k.label_id::text=$14)) AND ($15='' OR EXISTS(SELECT 1 FROM monitoring.alarms ma WHERE ma.tenant_id=h.tenant_id AND ma.asset_uid=h.asset_uid AND ma.state='open' AND ($15='open' OR ma.severity=$15))) AND ($16='' OR h.asset_uid::text=ANY(string_to_array($16,','))) AND NOT EXISTS(SELECT 1 FROM jsonb_each_text(NULLIF($17,'')::jsonb) x LEFT JOIN cmdb.asset_fields d ON d.tenant_id=h.tenant_id AND d.field_id::text=x.key
 LEFT JOIN cmdb.asset_field_values v ON v.tenant_id=h.tenant_id AND v.field_id=d.field_id AND v.object_kind='host' AND v.object_id=h.asset_uid
 WHERE d.field_id IS NULL OR NOT CASE WHEN x.value='' THEN v.value IS NULL WHEN d.kind='text' THEN strpos(lower(COALESCE(v.value,'')),lower(x.value))>0 ELSE COALESCE(v.value=x.value,false) END) ORDER BY h.name_key,h.asset_uid LIMIT $13`, append(f.args(tenant), limit, f.Label, f.Alarm, f.Assets, FieldsArg(f.Fields))...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var u string
		if e = rows.Scan(&u); e != nil {
			return nil, e
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// HostCounters — полоса счётчиков реестра (по всем хостам, без фильтра).
type HostCounters struct {
	Total      int        `json:"total"`
	Fresh      int        `json:"fresh"`
	Partial    int        `json:"partial"`
	Stale      int        `json:"stale"`
	Unknown    int        `json:"unknown"`
	NoOwner    int        `json:"without_owner"`
	New7d      int        `json:"new_7d"`
	ComputedAt *time.Time `json:"computed_at"`
}

func (Store) HostRegistryCounters(ctx context.Context, tx pgx.Tx, tenant string) (HostCounters, error) {
	var c HostCounters
	e := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER (WHERE freshness='fresh'),count(*) FILTER (WHERE freshness='fresh' AND sections_ok<sections_total),count(*) FILTER (WHERE freshness='stale'),
count(*) FILTER (WHERE freshness='unknown'),count(*) FILTER (WHERE site_fallback),count(*) FILTER (WHERE created_at>now()-interval '7 days'),max(computed_at)
FROM cmdb.host_registry WHERE tenant_id=$1`, tenant).Scan(&c.Total, &c.Fresh, &c.Partial, &c.Stale, &c.Unknown, &c.NoOwner, &c.New7d, &c.ComputedAt)
	return c, e
}

// HostTreeNode — узел дерева группировки (два уровня) с числом хостов.
type HostTreeNode struct {
	Key      string         `json:"key"`
	Label    string         `json:"label"`
	Count    int            `json:"count"`
	Children []HostTreeNode `json:"children"`
}

// systemTree — иерархия «система → среда → компонент» (макеты C53 6–8; хосты — строки реестра по выбранному узлу).
// Число у системы — хосты с этой основной системой (как фильтр system), у среды и компонента — хосты с действующей
// привязкой (хост может входить в несколько компонентов). Ключ среды и компонента — их идентификатор: фильтр
// component принимает имя компонента, идентификатор компонента или идентификатор среды. «Вне систем» — ключ none.
func systemTree(ctx context.Context, tx pgx.Tx, tenant string) ([]HostTreeNode, error) {
	rows, e := tx.Query(ctx, `WITH sys AS (SELECT h.system_uid,max(h.system_name) AS name,count(*) AS n FROM cmdb.host_registry h WHERE h.tenant_id=$1 AND h.system_uid IS NOT NULL GROUP BY 1),
bound AS (SELECT e.service_uid,e.environment_id,e.name AS env,e.kind,c.component_id,c.name AS comp,count(DISTINCT b.asset_uid) AS n
 FROM cmdb.environments e JOIN cmdb.components c ON c.tenant_id=e.tenant_id AND c.environment_id=e.environment_id AND c.retired_at IS NULL
 JOIN cmdb.bindings b ON b.tenant_id=c.tenant_id AND b.component_id=c.component_id AND b.valid_to IS NULL AND b.status='active'
 JOIN cmdb.host_registry h ON h.tenant_id=b.tenant_id AND h.asset_uid=b.asset_uid
 WHERE e.tenant_id=$1 AND e.retired_at IS NULL GROUP BY 1,2,3,4,5,6)
SELECT s.system_uid::text,s.name,s.n,COALESCE(b.environment_id::text,''),COALESCE(b.env,''),COALESCE(b.component_id::text,''),COALESCE(b.comp,''),COALESCE(b.n,0)
FROM sys s LEFT JOIN bound b ON b.service_uid=s.system_uid
ORDER BY lower(s.name),s.system_uid,CASE b.kind WHEN 'prod' THEN 0 WHEN 'dr' THEN 1 WHEN 'stage' THEN 2 WHEN 'test' THEN 3 WHEN 'dev' THEN 4 ELSE 5 END,lower(b.env),b.environment_id,lower(b.comp),b.component_id`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []HostTreeNode{}
	for rows.Next() {
		var sk, sl, ek, el, ck, cl string
		var sn, cn int
		if e = rows.Scan(&sk, &sl, &sn, &ek, &el, &ck, &cl, &cn); e != nil {
			return nil, e
		}
		if len(out) == 0 || out[len(out)-1].Key != sk {
			out = append(out, HostTreeNode{Key: sk, Label: sl, Count: sn, Children: []HostTreeNode{}})
		}
		s := &out[len(out)-1]
		if ek == "" {
			continue
		}
		if len(s.Children) == 0 || s.Children[len(s.Children)-1].Key != ek {
			s.Children = append(s.Children, HostTreeNode{Key: ek, Label: el, Children: []HostTreeNode{}})
		}
		env := &s.Children[len(s.Children)-1]
		env.Children = append(env.Children, HostTreeNode{Key: ck, Label: cl, Count: cn, Children: []HostTreeNode{}})
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	rows.Close()
	// у среды — хосты без повторов по её компонентам
	envRows, e := tx.Query(ctx, `SELECT c.environment_id::text,count(DISTINCT b.asset_uid) FROM cmdb.bindings b
JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id AND c.retired_at IS NULL
JOIN cmdb.host_registry h ON h.tenant_id=b.tenant_id AND h.asset_uid=b.asset_uid
WHERE b.tenant_id=$1 AND b.valid_to IS NULL AND b.status='active' GROUP BY 1`, tenant)
	if e != nil {
		return nil, e
	}
	envCount := map[string]int{}
	for envRows.Next() {
		var k string
		var n int
		if e = envRows.Scan(&k, &n); e != nil {
			envRows.Close()
			return nil, e
		}
		envCount[k] = n
	}
	envRows.Close()
	if e = envRows.Err(); e != nil {
		return nil, e
	}
	for i := range out {
		for j := range out[i].Children {
			out[i].Children[j].Count = envCount[out[i].Children[j].Key]
		}
	}
	var none int
	if e = tx.QueryRow(ctx, `SELECT count(*) FROM cmdb.host_registry WHERE tenant_id=$1 AND system_uid IS NULL`, tenant).Scan(&none); e != nil {
		return nil, e
	}
	if none > 0 {
		out = append(out, HostTreeNode{Key: "none", Label: "", Count: none, Children: []HostTreeNode{}})
	}
	return out, nil
}

// HostRegistryTree — дерево: site (площадка → сегмент), owner (команда → ответственный), system (система → среда → компонент),
// os (семейство → версия). Ключи узлов — значения фильтров (site_id/segment, team/owner_id, system_uid/component, family/os).
func (Store) HostRegistryTree(ctx context.Context, tx pgx.Tx, tenant, by string) ([]HostTreeNode, error) {
	var rows pgx.Rows
	var e error
	switch by {
	case "site":
		rows, e = tx.Query(ctx, `SELECT site_id::text,site_name,segment,segment,count(*) FROM cmdb.host_registry WHERE tenant_id=$1 GROUP BY 1,2,3,4 ORDER BY 2,3`, tenant)
	case "owner":
		rows, e = tx.Query(ctx, `SELECT team_name,team_name,COALESCE(accountable_id::text,''),accountable_name,count(*) FROM cmdb.host_registry WHERE tenant_id=$1 GROUP BY 1,2,3,4 ORDER BY 2,4`, tenant)
	case "system":
		return systemTree(ctx, tx, tenant)
	case "os":
		rows, e = tx.Query(ctx, `SELECT os_family,os_family,os,os,count(*) FROM cmdb.host_registry WHERE tenant_id=$1 GROUP BY 1,2,3,4 ORDER BY 2,3`, tenant)
	default:
		return nil, domain.Invalid
	}
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []HostTreeNode{}
	index := map[string]int{}
	for rows.Next() {
		var k1, l1, k2, l2 string
		var n int
		if e = rows.Scan(&k1, &l1, &k2, &l2, &n); e != nil {
			return nil, e
		}
		i, ok := index[k1]
		if !ok {
			i = len(out)
			index[k1] = i
			out = append(out, HostTreeNode{Key: k1, Label: l1, Children: []HostTreeNode{}})
		}
		out[i].Count += n
		out[i].Children = append(out[i].Children, HostTreeNode{Key: k2, Label: l2, Count: n, Children: []HostTreeNode{}})
	}
	return out, rows.Err()
}

// HostFacetValue — значение поля и число хостов (итоговый макет 19, панель «+ Фильтр»).
type HostFacetValue struct {
	Value string `json:"value"`
	Label string `json:"label"`
	Count int    `json:"count"`
}

var hostFacetFields = map[string]bool{"site": true, "segment": true, "class": true, "os_family": true, "os": true, "owner": true, "team": true, "system": true, "component": true, "freshness": true}

// HostRegistryFacet — значения поля с числом хостов с учётом остальных фильтров (собственное ограничение поля снимается).
func (Store) HostRegistryFacet(ctx context.Context, tx pgx.Tx, tenant string, f HostFilter, field string) ([]HostFacetValue, error) {
	if !hostFacetFields[field] && !identifier.Valid(field) {
		return nil, domain.Invalid
	}
	switch field {
	case "site":
		f.Site = ""
	case "segment":
		f.Segment = ""
	case "class":
		f.Class = ""
	case "os_family":
		f.OSFamily = ""
	case "os":
		f.OS = ""
	case "owner":
		f.Owner = ""
	case "team":
		f.Team = ""
	case "system":
		f.System = ""
	case "component":
		f.Component = ""
	case "freshness":
		f.Freshness = ""
	default: // поле актива
		if identifier.Valid(field) {
			rest := maps.Clone(f.Fields)
			delete(rest, field)
			f.Fields = rest
		}
	}
	if !f.valid() {
		return nil, domain.Invalid
	}
	args := append(f.args(tenant), field, f.Label, f.Alarm, f.Assets, FieldsArg(f.Fields))
	rows, e := tx.Query(ctx, `SELECT k,max(l),count(*) FROM (SELECT CASE $13 WHEN 'site' THEN COALESCE(h.site_id::text,'') WHEN 'segment' THEN COALESCE(h.segment,'') WHEN 'class' THEN COALESCE(h.asset_class,'')
 WHEN 'os_family' THEN COALESCE(h.os_family,'') WHEN 'os' THEN COALESCE(h.os,'') WHEN 'owner' THEN CASE WHEN h.site_fallback THEN 'none' ELSE COALESCE(h.accountable_id::text,'none') END
 WHEN 'team' THEN COALESCE(h.team_name,'') WHEN 'system' THEN COALESCE(h.system_uid::text,'none') WHEN 'component' THEN COALESCE(h.component_name,'')
 WHEN 'freshness' THEN CASE WHEN h.freshness='fresh' AND h.sections_ok<h.sections_total THEN 'partial' ELSE COALESCE(h.freshness,'') END ELSE COALESCE(fv.value,'') END k,
 CASE $13 WHEN 'site' THEN COALESCE(h.site_name,'') WHEN 'owner' THEN CASE WHEN h.site_fallback THEN '' ELSE COALESCE(h.accountable_name,'') END WHEN 'system' THEN COALESCE(h.system_name,'') ELSE COALESCE(fs.name,'') END l
FROM cmdb.host_registry h LEFT JOIN cmdb.asset_field_values fv ON fv.tenant_id=h.tenant_id AND fv.field_id::text=$13 AND fv.object_kind='host' AND fv.object_id=h.asset_uid
LEFT JOIN responsibility.subjects fs ON fs.tenant_id=h.tenant_id AND fs.subject_id::text=fv.value
WHERE h.tenant_id=$1
AND ($2='' OR strpos(h.name_key,lower($2))>0 OR strpos(h.ip,$2)>0 OR strpos(lower(h.os),lower($2))>0 OR strpos(lower(h.main_user_name),lower($2))>0 OR strpos(lower(h.main_user_account),lower($2))>0)
AND ($3='' OR h.site_id::text=$3) AND ($4='' OR h.segment=$4) AND ($5='' OR h.asset_class=$5) AND ($6='' OR h.os_family=$6) AND ($7='' OR h.os=$7)
AND ($8='' OR ($8='none' AND h.site_fallback) OR h.accountable_id::text=$8) AND ($9='' OR h.team_name=$9)
AND ($10='' OR ($10='none' AND h.system_uid IS NULL) OR h.system_uid::text=$10) AND ($11='' OR h.component_name=$11 OR EXISTS(SELECT 1 FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id WHERE b.tenant_id=h.tenant_id AND b.asset_uid=h.asset_uid AND b.valid_to IS NULL AND b.status='active' AND (c.component_id::text=$11 OR c.environment_id::text=$11)))
AND ($12='' OR ($12='partial' AND h.freshness='fresh' AND h.sections_ok<h.sections_total) OR h.freshness=$12) AND ($14='' OR EXISTS(SELECT 1 FROM cmdb.label_links k WHERE k.tenant_id=h.tenant_id AND k.object_kind='host' AND k.object_id=h.asset_uid AND k.label_id::text=$14)) AND ($15='' OR EXISTS(SELECT 1 FROM monitoring.alarms ma WHERE ma.tenant_id=h.tenant_id AND ma.asset_uid=h.asset_uid AND ma.state='open' AND ($15='open' OR ma.severity=$15))) AND ($16='' OR h.asset_uid::text=ANY(string_to_array($16,','))) AND NOT EXISTS(SELECT 1 FROM jsonb_each_text(NULLIF($17,'')::jsonb) x LEFT JOIN cmdb.asset_fields d ON d.tenant_id=h.tenant_id AND d.field_id::text=x.key
 LEFT JOIN cmdb.asset_field_values v ON v.tenant_id=h.tenant_id AND v.field_id=d.field_id AND v.object_kind='host' AND v.object_id=h.asset_uid
 WHERE d.field_id IS NULL OR NOT CASE WHEN x.value='' THEN v.value IS NULL WHEN d.kind='text' THEN strpos(lower(COALESCE(v.value,'')),lower(x.value))>0 ELSE COALESCE(v.value=x.value,false) END)) x
GROUP BY k ORDER BY 3 DESC,1 LIMIT 200`, args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []HostFacetValue{}
	for rows.Next() {
		var v HostFacetValue
		if e = rows.Scan(&v.Value, &v.Label, &v.Count); e != nil {
			return nil, e
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// ConflictCandidate — карточка-кандидат в очереди сверки (макет 51): имя, адрес и ОС из реестра хостов,
// выведенный из учёта актив — с пометкой (в реестре его уже нет, имя — из бизнес-полей).
type ConflictCandidate struct {
	AssetUID string `json:"asset_uid"`
	Name     string `json:"name"`
	IP       string `json:"ip"`
	OS       string `json:"os"`
	Retired  bool   `json:"retired"`
}

func (Store) ConflictCandidates(ctx context.Context, tx pgx.Tx, tenant string, uids []string) (map[string]ConflictCandidate, error) {
	out := map[string]ConflictCandidate{}
	rows, e := tx.Query(ctx, `SELECT a.asset_uid::text,COALESCE(NULLIF(h.name,''),NULLIF(b.display_name,''),''),COALESCE(h.ip,''),COALESCE(h.os,''),a.retired_at IS NOT NULL
FROM assets.assets a LEFT JOIN cmdb.host_registry h ON h.tenant_id=a.tenant_id AND h.asset_uid=a.asset_uid
LEFT JOIN assets.asset_business_fields b ON b.tenant_id=a.tenant_id AND b.asset_uid=a.asset_uid
WHERE a.tenant_id=$1 AND a.asset_uid=ANY($2::uuid[])`, tenant, uids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var c ConflictCandidate
		if e = rows.Scan(&c.AssetUID, &c.Name, &c.IP, &c.OS, &c.Retired); e != nil {
			return nil, e
		}
		out[c.AssetUID] = c
	}
	return out, rows.Err()
}
