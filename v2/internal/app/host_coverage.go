package app

import (
	"context"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// Итоговый макет 20 «Хосты → Покрытие»: по каждому хосту — агент, коллектор, AD, платформа, антивирус, мониторинг
// («yes» / «no» / «na» — не применяется), итоги по фильтру и быстрые фильтры «пробелов».

type HostCoverageRow struct {
	AssetUID   string `json:"asset_uid"`
	Name       string `json:"name"`
	System     string `json:"system"`
	Agent      string `json:"agent"`
	Collector  string `json:"collector"`
	AD         string `json:"ad"`
	Platform   string `json:"platform"`
	Antivirus  string `json:"antivirus"`
	Monitoring string `json:"monitoring"`
	Gaps       int    `json:"gaps"`
}

type HostCoverageTotal struct {
	Yes int `json:"yes"`
	No  int `json:"no"`
}

type HostCoveragePage struct {
	Total  int                          `json:"total"`
	Items  []HostCoverageRow            `json:"items"`
	Totals map[string]HostCoverageTotal `json:"totals"`
	Gaps   map[string]int               `json:"gaps"`
}

var coverageGaps = map[string]bool{"": true, "agent": true, "collector": true, "ad": true, "platform": true, "antivirus": true, "monitoring": true, "multi": true}

func (r *Registry) HostCoverage(ctx context.Context, id accessport.Identity, f cmdb.HostFilter, gap string, offset int) (HostCoveragePage, error) {
	out := HostCoveragePage{Items: []HostCoverageRow{}, Totals: map[string]HostCoverageTotal{}, Gaps: map[string]int{}}
	if !coverageGaps[gap] || offset < 0 || offset > 1000000 || len(f.Query) > 200 {
		return out, domain.Invalid
	}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	rows, e := tx.Query(ctx, `WITH c AS (SELECT h.asset_uid::text uid,h.name,COALESCE(h.system_name,'') sys,
 CASE WHEN 'agent'=ANY(h.sources) THEN 'yes' ELSE 'no' END agent,
 CASE WHEN h.sources && ARRAY['collector','ssh','winrm','snmp']::text[] OR EXISTS(SELECT 1 FROM sources.discovery_hosts d WHERE d.tenant_id=h.tenant_id AND d.asset_uid=h.asset_uid) THEN 'yes' ELSE 'no' END collector,
 CASE WHEN h.os_family<>'windows' THEN 'na' WHEN EXISTS(SELECT 1 FROM cmdb.platform_objects o WHERE o.tenant_id=h.tenant_id AND o.asset_uid=h.asset_uid AND o.kind='computer' AND o.removed_at IS NULL) THEN 'yes' ELSE 'no' END ad,
 CASE WHEN h.asset_class IN ('workstation','printer','network_device') THEN 'na' WHEN EXISTS(SELECT 1 FROM cmdb.platform_objects o WHERE o.tenant_id=h.tenant_id AND o.asset_uid=h.asset_uid AND o.kind IN ('vm','host') AND o.removed_at IS NULL) THEN 'yes' ELSE 'no' END platform,
 CASE WHEN h.os_family NOT IN ('windows','linux') THEN 'na' WHEN EXISTS(SELECT 1 FROM inventory.record_facts12 p WHERE p.tenant_id=h.tenant_id AND p.asset_uid=h.asset_uid AND p.section_name='protection' AND p.field_name='kind' AND p.value='"antivirus"'::jsonb) THEN 'yes' ELSE 'no' END antivirus,
 CASE WHEN h.os_family NOT IN ('linux','windows') THEN 'na' WHEN 'agent'=ANY(h.sources) AND h.os_family='linux' THEN 'yes' ELSE 'no' END monitoring
FROM cmdb.host_registry h WHERE h.tenant_id=$1
AND ($2='' OR strpos(h.name_key,lower($2))>0 OR strpos(h.ip,$2)>0 OR strpos(lower(COALESCE(h.system_name,'')),lower($2))>0)
AND ($3='' OR h.site_id::text=$3) AND ($4='' OR h.segment=$4) AND ($5='' OR h.asset_class=$5) AND ($6='' OR h.os_family=$6) AND ($7='' OR h.os=$7)
AND ($8='' OR ($8='none' AND h.site_fallback) OR h.accountable_id::text=$8) AND ($9='' OR h.team_name=$9)
AND ($10='' OR ($10='none' AND h.system_uid IS NULL) OR h.system_uid::text=$10) AND ($11='' OR h.component_name=$11)
AND ($12='' OR ($12='partial' AND h.freshness='fresh' AND h.sections_ok<h.sections_total) OR h.freshness=$12)
AND ($15='' OR EXISTS(SELECT 1 FROM cmdb.label_links k WHERE k.tenant_id=h.tenant_id AND k.object_kind='host' AND k.object_id=h.asset_uid AND k.label_id::text=$15)) AND NOT EXISTS(SELECT 1 FROM jsonb_each_text(NULLIF($16,'')::jsonb) x LEFT JOIN cmdb.asset_fields d ON d.tenant_id=h.tenant_id AND d.field_id::text=x.key
 LEFT JOIN cmdb.asset_field_values v ON v.tenant_id=h.tenant_id AND v.field_id=d.field_id AND v.object_kind='host' AND v.object_id=h.asset_uid
 WHERE d.field_id IS NULL OR NOT CASE WHEN x.value='' THEN v.value IS NULL WHEN d.kind='text' THEN strpos(lower(COALESCE(v.value,'')),lower(x.value))>0 ELSE COALESCE(v.value=x.value,false) END)),
g AS (SELECT c.*,(agent='no')::int+(collector='no')::int+(ad='no')::int+(platform='no')::int+(antivirus='no')::int+(monitoring='no')::int gaps FROM c),
t AS (SELECT count(*) n,
 count(*) FILTER (WHERE agent='yes') ay,count(*) FILTER (WHERE agent='no') an,count(*) FILTER (WHERE collector='yes') cy,count(*) FILTER (WHERE collector='no') cn,
 count(*) FILTER (WHERE ad='yes') dy,count(*) FILTER (WHERE ad='no') dn,count(*) FILTER (WHERE platform='yes') py,count(*) FILTER (WHERE platform='no') pn,
 count(*) FILTER (WHERE antivirus='yes') vy,count(*) FILTER (WHERE antivirus='no') vn,count(*) FILTER (WHERE monitoring='yes') my,count(*) FILTER (WHERE monitoring='no') mn,
 count(*) FILTER (WHERE gaps>=2) multi FROM g),
s AS (SELECT * FROM g WHERE $13='' OR ($13='agent' AND agent='no') OR ($13='collector' AND collector='no') OR ($13='ad' AND ad='no') OR ($13='platform' AND platform='no')
 OR ($13='antivirus' AND antivirus='no') OR ($13='monitoring' AND monitoring='no') OR ($13='multi' AND gaps>=2))
SELECT t.n,t.ay,t.an,t.cy,t.cn,t.dy,t.dn,t.py,t.pn,t.vy,t.vn,t.my,t.mn,t.multi,(SELECT count(*) FROM s),
 COALESCE(p.uid,''),COALESCE(p.name,''),COALESCE(p.sys,''),COALESCE(p.agent,''),COALESCE(p.collector,''),COALESCE(p.ad,''),COALESCE(p.platform,''),COALESCE(p.antivirus,''),COALESCE(p.monitoring,''),COALESCE(p.gaps,0)
FROM t LEFT JOIN LATERAL (SELECT * FROM s ORDER BY s.gaps DESC,lower(s.name),s.uid OFFSET $14 LIMIT 100) p ON true`,
		id.TenantID, f.Query, f.Site, f.Segment, f.Class, f.OSFamily, f.OS, f.Owner, f.Team, f.System, f.Component, f.Freshness, gap, offset, f.Label, cmdb.FieldsArg(f.Fields))
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var n, ay, an, cy, cn, dy, dn, py, pn, vy, vn, my, mn, multi int
		var x HostCoverageRow
		if e = rows.Scan(&n, &ay, &an, &cy, &cn, &dy, &dn, &py, &pn, &vy, &vn, &my, &mn, &multi, &out.Total, &x.AssetUID, &x.Name, &x.System, &x.Agent, &x.Collector, &x.AD, &x.Platform, &x.Antivirus, &x.Monitoring, &x.Gaps); e != nil {
			return out, e
		}
		out.Totals = map[string]HostCoverageTotal{"hosts": {Yes: n}, "agent": {ay, an}, "collector": {cy, cn}, "ad": {dy, dn}, "platform": {py, pn}, "antivirus": {vy, vn}, "monitoring": {my, mn}}
		out.Gaps = map[string]int{"agent": an, "collector": cn, "ad": dn, "platform": pn, "antivirus": vn, "monitoring": mn, "multi": multi}
		if x.AssetUID != "" {
			out.Items = append(out.Items, x)
		}
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}
