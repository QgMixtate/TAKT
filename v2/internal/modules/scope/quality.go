package scope

import (
	"context"
	"math"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.11 (итоговый макет 25): «Качество данных» площадки — три показателя по хостам реестра площадки:
//   - полнота — среднее заполнения «Система», «Ответственный», «Площадка и сегмент»; ответственный, унаследованный
//     от резервной команды площадки (site_fallback), — «не назначен» и не считается заполненным (№181);
//   - корректность — доля хостов без открытого расхождения сверки и без дубля (то же имя или IP у другого хоста);
//   - актуальность — доля хостов со сбором не старше 24 ч.
// Плюс заполнение полей (стойка — для физических хостов, критичность — для хостов в системах) и заполненность
// сегментов обнаружения (занято адресов, свободно, адреса без хоста в реестре).

// QualityField — заполнение поля: из скольких (Total) заполнено (Filled).
type QualityField struct {
	Field  string `json:"field"` // system | accountable | site_segment | rack | criticality
	Total  int    `json:"total"`
	Filled int    `json:"filled"`
}

// SiteQuality — показатели площадки (проценты — целые; nil, если хостов нет).
type SiteQuality struct {
	Site          string         `json:"site_id"`
	Name          string         `json:"name"`
	Hosts         int            `json:"hosts"`
	Completeness  *int           `json:"completeness"`
	Correctness   *int           `json:"correctness"`
	Freshness     *int           `json:"freshness"`
	Discrepancies int            `json:"discrepancies"`
	Duplicates    int            `json:"duplicates"`
	Fields        []QualityField `json:"fields"`
}

// SegmentFill — заполненность сегмента обнаружения.
type SegmentFill struct {
	Network      string `json:"network_id"`
	Name         string `json:"name"`
	CIDR         string `json:"cidr"`
	Capacity     int    `json:"capacity"`
	Used         int    `json:"used"`
	Free         int    `json:"free"`
	Unregistered int    `json:"unregistered"`
}

func pctOf(filled, total int) *int {
	if total <= 0 {
		return nil
	}
	v := int(math.Round(float64(filled) * 100 / float64(total)))
	return &v
}

// SitesQuality — показатели всех площадок организации (site = "") или одной.
func (Store) SitesQuality(ctx context.Context, tx pgx.Tx, tenant, site string) ([]SiteQuality, error) {
	if site != "" && !identifier.Valid(site) {
		return nil, domain.NotFound
	}
	rows, e := tx.Query(ctx, `WITH h AS (
 SELECT r.asset_uid,r.site_id,r.system_uid,r.accountable_id,r.site_fallback,r.segment,r.asset_class,r.last_inventory_at,
  count(*) OVER (PARTITION BY r.name_key)>1 OR (r.ip<>'' AND count(*) OVER (PARTITION BY NULLIF(r.ip,''))>1) AS dup
 FROM cmdb.host_registry r JOIN assets.assets a ON a.tenant_id=r.tenant_id AND a.asset_uid=r.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
 WHERE r.tenant_id=$1),
conf AS (SELECT DISTINCT c.conflict_id,u AS asset_uid FROM assets.reconciliation_conflicts c CROSS JOIN LATERAL unnest(c.candidate_asset_uids) u WHERE c.tenant_id=$1 AND c.state='open'),
x AS (SELECT h.*,EXISTS(SELECT 1 FROM conf WHERE conf.asset_uid=h.asset_uid) AS conflicted,
  h.asset_class<>'virtual_machine' AS physical,
  EXISTS(SELECT 1 FROM infra.placements p WHERE p.tenant_id=$1 AND p.item_kind='host' AND p.item_id=h.asset_uid AND p.valid_to IS NULL) AS placed,
  EXISTS(SELECT 1 FROM cmdb.services sv WHERE sv.tenant_id=$1 AND sv.service_uid=h.system_uid AND sv.criticality<>'unknown') AS critical
 FROM h)
SELECT s.site_id::text,s.name,count(x.asset_uid)::int,
 count(x.system_uid)::int,count(*) FILTER (WHERE x.accountable_id IS NOT NULL AND NOT x.site_fallback)::int,
 count(*) FILTER (WHERE x.asset_uid IS NOT NULL AND x.site_id IS NOT NULL AND x.segment<>'')::int,
 count(*) FILTER (WHERE x.physical)::int,count(*) FILTER (WHERE x.physical AND x.placed)::int,
 count(*) FILTER (WHERE x.critical)::int,
 count(*) FILTER (WHERE x.last_inventory_at>now()-interval '24 hours')::int,
 count(*) FILTER (WHERE x.dup)::int,
 (SELECT count(DISTINCT conf.conflict_id) FROM conf JOIN h h2 ON h2.asset_uid=conf.asset_uid WHERE h2.site_id=s.site_id)::int,
 count(*) FILTER (WHERE x.dup OR x.conflicted)::int
FROM scope.sites s LEFT JOIN x ON x.site_id=s.site_id
WHERE s.tenant_id=$1 AND ($2='' OR s.site_id::text=$2)
GROUP BY s.site_id,s.name ORDER BY lower(s.name),s.site_id`, tenant, site)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []SiteQuality{}
	for rows.Next() {
		var q SiteQuality
		var system, accountable, siteSegment, physical, placed, critical, fresh, bad int
		if e = rows.Scan(&q.Site, &q.Name, &q.Hosts, &system, &accountable, &siteSegment, &physical, &placed, &critical, &fresh, &q.Duplicates, &q.Discrepancies, &bad); e != nil {
			return nil, e
		}
		q.Fields = []QualityField{{"system", q.Hosts, system}, {"accountable", q.Hosts, accountable}, {"site_segment", q.Hosts, siteSegment},
			{"rack", physical, placed}, {"criticality", system, critical}}
		if q.Hosts > 0 {
			v := int(math.Round(float64(system+accountable+siteSegment) * 100 / float64(3*q.Hosts)))
			q.Completeness = &v
		}
		q.Correctness, q.Freshness = pctOf(q.Hosts-bad, q.Hosts), pctOf(fresh, q.Hosts)
		out = append(out, q)
	}
	if e = rows.Err(); e != nil {
		return nil, e
	}
	if site != "" && len(out) == 0 {
		return nil, domain.NotFound
	}
	return out, nil
}

// SegmentsFill — сегменты обнаружения площадки: ёмкость (адресов узлов), занято (присутствующие узлы), свободно и
// адреса без хоста в реестре (не взяты в учёт и не совпадают по IP с хостом реестра).
func (Store) SegmentsFill(ctx context.Context, tx pgx.Tx, tenant, site string) ([]SegmentFill, error) {
	rows, e := tx.Query(ctx, `SELECT n.network_id::text,n.name,n.cidr::text,
 GREATEST(1,(2^(32-masklen(n.cidr)))::bigint-CASE WHEN masklen(n.cidr)<=30 THEN 2 ELSE 0 END)::int,
 count(h.ip) FILTER (WHERE h.state='present')::int,
 count(h.ip) FILTER (WHERE h.state='present' AND h.asset_uid IS NULL AND NOT EXISTS(SELECT 1 FROM cmdb.host_registry r WHERE r.tenant_id=n.tenant_id AND r.ip=host(h.ip)))::int
FROM sources.discovery_networks n LEFT JOIN sources.discovery_hosts h ON h.tenant_id=n.tenant_id AND h.network_id=n.network_id
WHERE n.tenant_id=$1 AND n.site_id::text=$2 AND n.active
GROUP BY n.network_id,n.name,n.cidr ORDER BY lower(n.name),n.cidr`, tenant, site)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []SegmentFill{}
	for rows.Next() {
		var f SegmentFill
		if e = rows.Scan(&f.Network, &f.Name, &f.CIDR, &f.Capacity, &f.Used, &f.Unregistered); e != nil {
			return nil, e
		}
		f.Free = max(0, f.Capacity-f.Used)
		out = append(out, f)
	}
	return out, rows.Err()
}
