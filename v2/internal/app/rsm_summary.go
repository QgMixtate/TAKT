package app

import (
	"context"
	"sort"
	"strings"
	"time"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/tsdb"
)

// Итоговый макет 57 «Состояние — сводка узла»: по выбранному узлу дерева (площадка, направление, система, среда,
// компонент; площадка может сужать остальные) — цвета хостов, актуальность, открытые тревоги, «не по эталону»,
// расхождения сверки и три худших хоста по ЦП, памяти и диску (последние значения за час из VictoriaMetrics).

type RSMWorstHost struct {
	AssetUID string   `json:"asset_uid"`
	Name     string   `json:"name"`
	Color    string   `json:"color"`
	CPU      *float64 `json:"cpu"`
	Memory   *float64 `json:"memory"`
	Disk     *float64 `json:"disk"`
	// уровень тревоги по каждой метрике: "", "warn" или "crit"
	CPULevel    string `json:"cpu_level"`
	MemoryLevel string `json:"memory_level"`
	DiskLevel   string `json:"disk_level"`
}

type RSMNodeSummary struct {
	Kind       string         `json:"kind"`
	ID         string         `json:"id"`
	Site       string         `json:"site"`
	Hosts      int            `json:"hosts"`
	Green      int            `json:"green"`
	Yellow     int            `json:"yellow"`
	Red        int            `json:"red"`
	Grey       int            `json:"grey"`
	Fresh      int            `json:"fresh"`
	Stale      int            `json:"stale"`
	Alarms     int            `json:"alarms"`
	AlarmsCrit int            `json:"alarms_crit"`
	Baseline   int            `json:"baseline"`
	Conflicts  int            `json:"conflicts"`
	Metrics    bool           `json:"metrics"`
	Worst      []RSMWorstHost `json:"worst"`
	ComputedAt *time.Time     `json:"computed_at"`
}

var summaryKinds = map[string]bool{"site": true, "direction": true, "system": true, "environment": true, "component": true}

func (r *Registry) RSMNodeSummary(ctx context.Context, id accessport.Identity, kind, node, site string) (RSMNodeSummary, error) {
	out := RSMNodeSummary{Kind: kind, ID: node, Site: site, Worst: []RSMWorstHost{}}
	// направление без id — «Без направления»
	if !summaryKinds[kind] || (node != "" && !identifier.Valid(node)) || (node == "" && kind != "direction") || len(site) > 256 {
		return out, domain.Invalid
	}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	var candidates []string
	if e = tx.QueryRow(ctx, `WITH h AS (SELECT a.asset_uid FROM assets.assets a LEFT JOIN scope.sites st ON st.tenant_id=a.tenant_id AND st.site_id=a.site_id
WHERE a.tenant_id=$1 AND a.merged_into IS NULL AND a.retired_at IS NULL AND ($4='' OR st.name=$4)
AND (($2='site' AND a.site_id=NULLIF($3,'')::uuid) OR ($2<>'site' AND EXISTS(SELECT 1 FROM cmdb.bindings b
 JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id AND c.retired_at IS NULL
 JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id AND e.retired_at IS NULL
 JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid AND s.retired_at IS NULL
 WHERE b.tenant_id=a.tenant_id AND b.asset_uid=a.asset_uid AND b.valid_to IS NULL AND b.status='active'
 AND (($2='component' AND c.component_id=NULLIF($3,'')::uuid) OR ($2='environment' AND e.environment_id=NULLIF($3,'')::uuid)
  OR ($2='system' AND s.service_uid=NULLIF($3,'')::uuid) OR ($2='direction' AND (s.direction_uid=NULLIF($3,'')::uuid OR ($3='' AND s.direction_uid IS NULL)))))))),
x AS (SELECT h.asset_uid,COALESCE(hs.color,'grey') color,COALESCE(hs.reasons,'[]'::jsonb) reasons,hs.last_inventory_at,hs.computed_at FROM h LEFT JOIN cmdb.host_states hs ON hs.tenant_id=$1 AND hs.asset_uid=h.asset_uid)
SELECT count(*),count(*) FILTER (WHERE color='green'),count(*) FILTER (WHERE color='yellow'),count(*) FILTER (WHERE color='red'),count(*) FILTER (WHERE color='grey'),
count(*) FILTER (WHERE last_inventory_at>now()-interval '24 hours'),
count(*) FILTER (WHERE reasons @> '[{"code":"INVENTORY_STALE"}]' OR reasons @> '[{"code":"INVENTORY_LOST"}]'),
count(*) FILTER (WHERE EXISTS(SELECT 1 FROM jsonb_array_elements(reasons) r WHERE r->>'code' LIKE 'BASELINE\_%')),
count(*) FILTER (WHERE reasons @> '[{"code":"RECONCILIATION_CONFLICT"}]'),
(SELECT count(*) FROM monitoring.alarms al WHERE al.tenant_id=$1 AND al.state='open' AND al.suppressed_by IS NULL AND NOT al.window_maintenance AND al.asset_uid IN (SELECT asset_uid FROM h)),
(SELECT count(*) FROM monitoring.alarms al WHERE al.tenant_id=$1 AND al.state='open' AND al.suppressed_by IS NULL AND NOT al.window_maintenance AND al.severity='crit' AND al.asset_uid IN (SELECT asset_uid FROM h)),
max(computed_at),
COALESCE((SELECT array_agg(asset_uid::text) FROM (SELECT asset_uid FROM x ORDER BY CASE color WHEN 'red' THEN 0 WHEN 'yellow' THEN 1 WHEN 'green' THEN 2 ELSE 3 END,asset_uid LIMIT 100) c),'{}')
FROM x`, id.TenantID, kind, node, site).Scan(&out.Hosts, &out.Green, &out.Yellow, &out.Red, &out.Grey, &out.Fresh, &out.Stale, &out.Baseline, &out.Conflicts,
		&out.Alarms, &out.AlarmsCrit, &out.ComputedAt, &candidates); e != nil {
		return out, e
	}
	if !r.Metrics.Configured() || len(candidates) == 0 {
		return out, tx.Commit(ctx)
	}
	out.Metrics = true
	values, e := r.lastHostMetrics(ctx, id.TenantID, candidates)
	if e != nil {
		// TSDB недоступна — сводка без худших хостов, остальное отдаём
		out.Metrics = false
		return out, tx.Commit(ctx)
	}
	type scored struct {
		uid   string
		score float64
		v     [3]*float64
	}
	list := []scored{}
	for _, uid := range candidates {
		v, ok := values[uid]
		if !ok {
			continue
		}
		s := scored{uid: uid, v: v, score: -1}
		for _, x := range v {
			if x != nil && *x > s.score {
				s.score = *x
			}
		}
		list = append(list, s)
	}
	sort.SliceStable(list, func(i, j int) bool { return list[i].score > list[j].score })
	if len(list) > 3 {
		list = list[:3]
	}
	uids := make([]string, len(list))
	for i, s := range list {
		uids[i] = s.uid
	}
	names, e := hostNames(ctx, tx, id.TenantID, uids)
	if e != nil {
		return out, e
	}
	colors := map[string]string{}
	levels := map[string]map[string]string{}
	rows, e := tx.Query(ctx, `SELECT h.asset_uid::text,COALESCE(hs.color,'grey'),COALESCE(al.metric,''),COALESCE(max(al.severity),'') FROM unnest($2::uuid[]) h(asset_uid)
LEFT JOIN cmdb.host_states hs ON hs.tenant_id=$1 AND hs.asset_uid=h.asset_uid
LEFT JOIN monitoring.alarms al ON al.tenant_id=$1 AND al.asset_uid=h.asset_uid AND al.state='open' AND al.suppressed_by IS NULL AND NOT al.window_maintenance AND al.metric IN ('cpu_pct','memory_pct','disk_used_pct')
GROUP BY 1,2,3`, id.TenantID, uids)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var uid, color, metric, sev string
		if e = rows.Scan(&uid, &color, &metric, &sev); e != nil {
			rows.Close()
			return out, e
		}
		colors[uid] = color
		if levels[uid] == nil {
			levels[uid] = map[string]string{}
		}
		if metric != "" {
			levels[uid][metric] = sev
		}
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	for _, s := range list {
		name := names[s.uid]
		if name == "" {
			name = s.uid
		}
		lv := levels[s.uid]
		out.Worst = append(out.Worst, RSMWorstHost{AssetUID: s.uid, Name: name, Color: colors[s.uid], CPU: s.v[0], Memory: s.v[1], Disk: s.v[2],
			CPULevel: lv["cpu_pct"], MemoryLevel: lv["memory_pct"], DiskLevel: lv["disk_used_pct"]})
	}
	return out, tx.Commit(ctx)
}

// lastHostMetrics — последние за час ЦП, память и самый заполненный диск по хостам (uid — проверенные UUID).
func (r *Registry) lastHostMetrics(ctx context.Context, tenant string, uids []string) (map[string][3]*float64, error) {
	out := map[string][3]*float64{}
	sel, e := tsdb.Match("takt_cpu_pct_avg|takt_memory_pct_avg|takt_disk_used_pct", map[string]string{"tenant": tenant})
	if e != nil {
		return nil, e
	}
	valid := make([]string, 0, len(uids))
	for _, u := range uids {
		if identifier.Valid(u) {
			valid = append(valid, u)
		}
	}
	if len(valid) == 0 {
		return out, nil
	}
	sel = strings.TrimSuffix(sel, "}") + `,asset=~"` + strings.Join(valid, "|") + `"}`
	series, e := r.Metrics.Query(ctx, "last_over_time("+sel+"[1h]) keep_metric_names", time.Now())
	if e != nil {
		return nil, e
	}
	for _, s := range series {
		if len(s.Points) == 0 {
			continue
		}
		uid := s.Labels["asset"]
		v := s.Points[0][1]
		cur := out[uid]
		k := -1
		switch s.Labels["__name__"] {
		case "takt_cpu_pct_avg":
			k = 0
		case "takt_memory_pct_avg":
			k = 1
		case "takt_disk_used_pct":
			k = 2
		}
		if k < 0 {
			continue
		}
		if cur[k] == nil || v > *cur[k] {
			x := v
			cur[k] = &x
		}
		out[uid] = cur
	}
	return out, nil
}
