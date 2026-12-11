package cmdb

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Итоговый макет 04 «Системы — платформы»: состав платформы для правой панели — кластеры (с площадкой-ЦОД) →
// гипервизоры с числом ВМ и ВМ не в учёте, ВМ не в учёте с гипервизором, ВМ по системам.

type PlatformHostRow struct {
	Ref         string  `json:"ref"`
	Name        string  `json:"name"`
	AssetUID    *string `json:"asset_uid"`
	Maintenance bool    `json:"maintenance"`
	VMs         int     `json:"vms"`
	Unmatched   int     `json:"unmatched"`
}

type PlatformCluster struct {
	Name       string            `json:"name"`
	Datacenter string            `json:"datacenter"`
	VMs        int               `json:"vms"`
	Hosts      []PlatformHostRow `json:"hosts"`
}

type PlatformVMRef struct {
	Ref  string `json:"ref"`
	Name string `json:"name"`
	IP   string `json:"ip"`
	Host string `json:"host"`
}

type PlatformSystemCount struct {
	ServiceUID string `json:"service_uid"`
	Name       string `json:"name"`
	VMs        int    `json:"vms"`
}

type PlatformComposition struct {
	InstanceID     string                `json:"instance_id"`
	Product        string                `json:"product"`
	Clusters       []PlatformCluster     `json:"clusters"`
	Unmatched      []PlatformVMRef       `json:"unmatched"`
	UnmatchedTotal int                   `json:"unmatched_total"`
	BySystem       []PlatformSystemCount `json:"by_system"`
}

// PlatformComposition — состав экземпляра платформы (только действующие объекты; шаблоны ВМ не считаются).
func (Store) PlatformComposition(ctx context.Context, tx pgx.Tx, tenant, instance string) (PlatformComposition, error) {
	out := PlatformComposition{InstanceID: instance, Clusters: []PlatformCluster{}, Unmatched: []PlatformVMRef{}, BySystem: []PlatformSystemCount{}}
	if !identifier.Valid(instance) {
		return out, domain.Invalid
	}
	var n int
	if e := tx.QueryRow(ctx, `SELECT count(*),COALESCE((SELECT COALESCE(NULLIF(o.attrs->>'product',''),NULLIF(o.attrs->>'version','')) FROM cmdb.platform_objects o
 WHERE o.tenant_id=$1 AND o.instance_id=$2 AND o.kind IN ('datacenter','cluster') AND o.removed_at IS NULL AND COALESCE(o.attrs->>'product',o.attrs->>'version','')<>'' ORDER BY o.kind DESC,o.name LIMIT 1),'')
FROM cmdb.platform_instances WHERE tenant_id=$1 AND instance_id=$2`, tenant, instance).Scan(&n, &out.Product); e != nil {
		return out, e
	}
	if n == 0 {
		return out, domain.NotFound
	}
	rows, e := tx.Query(ctx, `WITH h AS (SELECT o.* FROM cmdb.platform_objects o WHERE o.tenant_id=$1 AND o.instance_id=$2 AND o.kind='host' AND o.removed_at IS NULL),
vm AS (SELECT r.to_ref host_ref,o.asset_uid FROM cmdb.platform_relations r JOIN cmdb.platform_objects o ON o.tenant_id=r.tenant_id AND o.instance_id=r.instance_id AND o.ref=r.from_ref
 WHERE r.tenant_id=$1 AND r.instance_id=$2 AND r.rel_type='runs_on' AND o.kind='vm' AND o.removed_at IS NULL AND COALESCE(o.attrs->>'template','false')<>'true')
SELECT COALESCE(c.name,''),COALESCE(dc.name,''),h.ref,h.name,h.asset_uid::text,COALESCE(h.attrs->>'maintenance','false')='true',
 (SELECT count(*) FROM vm WHERE vm.host_ref=h.ref),(SELECT count(*) FROM vm WHERE vm.host_ref=h.ref AND vm.asset_uid IS NULL)
FROM h LEFT JOIN LATERAL (SELECT co.ref,co.name FROM cmdb.platform_relations r JOIN cmdb.platform_objects co ON co.tenant_id=r.tenant_id AND co.instance_id=r.instance_id AND co.ref=r.to_ref AND co.kind='cluster'
 WHERE r.tenant_id=h.tenant_id AND r.instance_id=h.instance_id AND r.from_ref=h.ref AND r.rel_type='member_of' LIMIT 1) c ON true
LEFT JOIN LATERAL (SELECT d.name FROM cmdb.platform_relations r JOIN cmdb.platform_objects d ON d.tenant_id=r.tenant_id AND d.instance_id=r.instance_id AND d.ref=r.to_ref AND d.kind='datacenter'
 WHERE r.tenant_id=h.tenant_id AND r.instance_id=h.instance_id AND r.from_ref=COALESCE(c.ref,h.ref) AND r.rel_type='located_in' LIMIT 1) dc ON true
ORDER BY c.name IS NULL,dc.name,c.name,lower(h.name) LIMIT 2000`, tenant, instance)
	if e != nil {
		return out, e
	}
	idx := map[[2]string]int{}
	for rows.Next() {
		var cl, dc string
		var x PlatformHostRow
		if e = rows.Scan(&cl, &dc, &x.Ref, &x.Name, &x.AssetUID, &x.Maintenance, &x.VMs, &x.Unmatched); e != nil {
			rows.Close()
			return out, e
		}
		k := [2]string{dc, cl}
		i, ok := idx[k]
		if !ok {
			i = len(out.Clusters)
			idx[k] = i
			out.Clusters = append(out.Clusters, PlatformCluster{Name: cl, Datacenter: dc, Hosts: []PlatformHostRow{}})
		}
		out.Clusters[i].Hosts = append(out.Clusters[i].Hosts, x)
		out.Clusters[i].VMs += x.VMs
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	rows, e = tx.Query(ctx, `SELECT o.ref,o.name,COALESCE(o.attrs->>'ip',''),COALESCE(hv.name,''),count(*) OVER ()
FROM cmdb.platform_objects o LEFT JOIN LATERAL (SELECT t.name FROM cmdb.platform_relations r JOIN cmdb.platform_objects t ON t.tenant_id=r.tenant_id AND t.instance_id=r.instance_id AND t.ref=r.to_ref
 WHERE r.tenant_id=o.tenant_id AND r.instance_id=o.instance_id AND r.from_ref=o.ref AND r.rel_type='runs_on' LIMIT 1) hv ON true
WHERE o.tenant_id=$1 AND o.instance_id=$2 AND o.asset_uid IS NULL AND o.kind IN ('vm','computer','host','chassis') AND o.removed_at IS NULL AND COALESCE(o.attrs->>'template','false')<>'true'
ORDER BY o.kind<>'vm',lower(o.name) LIMIT 50`, tenant, instance)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var v PlatformVMRef
		if e = rows.Scan(&v.Ref, &v.Name, &v.IP, &v.Host, &out.UnmatchedTotal); e != nil {
			rows.Close()
			return out, e
		}
		out.Unmatched = append(out.Unmatched, v)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	rows, e = tx.Query(ctx, `SELECT s.service_uid::text,s.name,count(DISTINCT o.asset_uid)
FROM cmdb.platform_objects o JOIN cmdb.bindings bi ON bi.tenant_id=o.tenant_id AND bi.asset_uid=o.asset_uid AND bi.valid_to IS NULL AND bi.status='active'
JOIN cmdb.components c ON c.tenant_id=bi.tenant_id AND c.component_id=bi.component_id
JOIN cmdb.environments en ON en.tenant_id=c.tenant_id AND en.environment_id=c.environment_id JOIN cmdb.services s ON s.tenant_id=en.tenant_id AND s.service_uid=en.service_uid
WHERE o.tenant_id=$1 AND o.instance_id=$2 AND o.kind='vm' AND o.removed_at IS NULL AND o.asset_uid IS NOT NULL
GROUP BY s.service_uid,s.name ORDER BY 3 DESC,2 LIMIT 50`, tenant, instance)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var x PlatformSystemCount
		if e = rows.Scan(&x.ServiceUID, &x.Name, &x.VMs); e != nil {
			return out, e
		}
		out.BySystem = append(out.BySystem, x)
	}
	return out, rows.Err()
}
