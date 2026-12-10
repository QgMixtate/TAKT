package cmdb

import (
	"context"
	"errors"
	"strconv"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
)

// C57.04 — платформы в «Системах» (решение пользователя 02.12, макеты 13–15): экземпляр платформы после первого
// снимка становится системой с меткой «платформа · <вид>»; состав и сверка («не обследованы», «удалены») — из снимка;
// размещение хостов на гипервизорах и риски размещения.

var platformTitles = map[string]string{"kvm": "KVM", "vsphere": "vSphere", "ovirt": "zVirt / oVirt", "hyperv": "Hyper-V", "proxmox": "Proxmox", "ad": "Active Directory", "kubernetes": "Kubernetes",
	"yandex_cloud": "Yandex Cloud", "vk_cloud": "VK Cloud", "sber_cloud": "SberCloud"}

func platformSystemName(platform, name string) string {
	if platform == "ad" {
		return "Active Directory · " + name
	}
	if platform == "kubernetes" { // C58.13 (макет 37): система — сам кластер, вид — меткой и плашкой версии
		return name
	}
	if platform == "yandex_cloud" || platform == "vk_cloud" || platform == "sber_cloud" { // C58.14 (макет 36): «Yandex Cloud · prod»
		return platformTitles[platform] + " · " + name
	}
	return "Виртуализация · " + platformTitles[platform] + " " + name
}

// ensurePlatformSystem — система экземпляра платформы (создаётся один раз; выведенная вручную не создаётся заново) и
// метка «платформа · <вид>» на ней. Redfish (BMC) — не система: объекты инфраструктуры C55.
func (s Store) ensurePlatformSystem(ctx context.Context, tx pgx.Tx, tenant, instance, platform, name string) error {
	if _, ok := platformTitles[platform]; !ok {
		return nil
	}
	var svc *string
	if e := tx.QueryRow(ctx, "SELECT service_uid::text FROM cmdb.platform_instances WHERE tenant_id=$1 AND instance_id=$2 FOR UPDATE", tenant, instance).Scan(&svc); e != nil {
		return e
	}
	if svc != nil {
		return nil
	}
	actor := "platform:" + instance
	if len([]rune(name)) > 200 {
		name = string([]rune(name)[:200])
	}
	base := platformSystemName(platform, name)
	var created Service
	var e error
	for i := 1; i <= 5; i++ {
		n := base
		if i > 1 {
			n = base + " (" + strconv.Itoa(i) + ")"
		}
		created, e = s.CreateService(ctx, tx, tenant, actor, ServiceInput{Name: &n})
		if !errors.Is(e, domain.Conflict) {
			break
		}
	}
	if e != nil {
		return e
	}
	if _, e = tx.Exec(ctx, "UPDATE cmdb.platform_instances SET service_uid=$3 WHERE tenant_id=$1 AND instance_id=$2", tenant, instance, created.UID); e != nil {
		return e
	}
	label := "платформа · " + platformTitles[platform]
	var labelID string
	e = tx.QueryRow(ctx, "SELECT label_id::text FROM cmdb.labels WHERE tenant_id=$1 AND kind='platform' AND lower(name)=lower($2) AND retired_at IS NULL", tenant, label).Scan(&labelID)
	if errors.Is(e, pgx.ErrNoRows) {
		var l Label
		if l, e = s.createLabel(ctx, tx, tenant, actor, label, "blue", "platform"); e != nil {
			return e
		}
		labelID = l.ID
	} else if e != nil {
		return e
	}
	_, e = tx.Exec(ctx, "INSERT INTO cmdb.label_links(tenant_id,label_id,object_kind,object_id,created_by) VALUES($1,$2,'system',$3,$4) ON CONFLICT DO NOTHING", tenant, labelID, created.UID, actor)
	return e
}

// PlatformSummary — сводка платформы у системы-платформы.
type PlatformSummary struct {
	InstanceID   string     `json:"instance_id"`
	Platform     string     `json:"platform"`
	InstanceName string     `json:"instance_name"`
	LastSnapshot *time.Time `json:"last_snapshot_at"`
	Complete     bool       `json:"complete"`
	Hosts        int        `json:"hosts"`
	VMs          int        `json:"vms"`
	Computers    int        `json:"computers"`
	Unmatched    int        `json:"unmatched"` // ВМ и компьютеры AD, которых нет в реестре
	Removed      int        `json:"removed"`
	Errors       []string   `json:"errors"`
}

// PlatformSummaries — сводки платформ по системам (service_uid → сводка).
func (Store) PlatformSummaries(ctx context.Context, tx pgx.Tx, tenant string, services []string) (map[string]PlatformSummary, error) {
	out := map[string]PlatformSummary{}
	if len(services) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT p.service_uid::text,p.instance_id::text,p.platform,COALESCE(NULLIF(p.name,''),p.instance_key),p.last_snapshot_at,
 p.last_complete_at IS NOT NULL AND p.last_complete_at=p.last_snapshot_at,
 count(o.*) FILTER (WHERE o.kind='host' AND o.removed_at IS NULL),count(o.*) FILTER (WHERE o.kind='vm' AND o.removed_at IS NULL),
 count(o.*) FILTER (WHERE o.kind='computer' AND o.removed_at IS NULL),
 count(o.*) FILTER (WHERE o.kind IN ('vm','computer') AND o.removed_at IS NULL AND o.asset_uid IS NULL AND COALESCE(o.attrs->>'template','false')<>'true'),
 count(o.*) FILTER (WHERE o.removed_at IS NOT NULL),p.errors
FROM cmdb.platform_instances p LEFT JOIN cmdb.platform_objects o ON o.tenant_id=p.tenant_id AND o.instance_id=p.instance_id
WHERE p.tenant_id=$1 AND p.service_uid=ANY($2::uuid[]) GROUP BY p.tenant_id,p.instance_id`, tenant, services)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var svc string
		var x PlatformSummary
		var errs []string
		if e = rows.Scan(&svc, &x.InstanceID, &x.Platform, &x.InstanceName, &x.LastSnapshot, &x.Complete, &x.Hosts, &x.VMs, &x.Computers, &x.Unmatched, &x.Removed, &errs); e != nil {
			return nil, e
		}
		if errs == nil {
			errs = []string{}
		}
		x.Errors = errs
		out[svc] = x
	}
	return out, rows.Err()
}

// HostPlacement — где работает хост-ВМ: гипервизор и кластер из снимка платформы.
type HostPlacement struct {
	AssetUID      string  `json:"asset_uid"`
	Platform      string  `json:"platform"`
	InstanceName  string  `json:"instance_name"`
	Hypervisor    string  `json:"hypervisor"`
	HypervisorUID *string `json:"hypervisor_asset_uid"`
	Cluster       *string `json:"cluster"`
}

// Placements — размещение хостов-ВМ (asset_uid → гипервизор); физические хосты в ответ не попадают.
func (Store) Placements(ctx context.Context, tx pgx.Tx, tenant string, assets []string) (map[string]HostPlacement, error) {
	out := map[string]HostPlacement{}
	if len(assets) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT DISTINCT ON (vm.asset_uid) vm.asset_uid::text,p.platform,COALESCE(NULLIF(p.name,''),p.instance_key),h.name,h.asset_uid::text,
 (SELECT c.name FROM cmdb.platform_relations rc JOIN cmdb.platform_objects c ON c.tenant_id=rc.tenant_id AND c.instance_id=rc.instance_id AND c.ref=rc.to_ref AND c.kind='cluster'
  WHERE rc.tenant_id=h.tenant_id AND rc.instance_id=h.instance_id AND rc.from_ref=h.ref AND rc.rel_type='member_of' LIMIT 1)
FROM cmdb.platform_objects vm JOIN cmdb.platform_relations r ON r.tenant_id=vm.tenant_id AND r.instance_id=vm.instance_id AND r.from_ref=vm.ref AND r.rel_type='runs_on'
JOIN cmdb.platform_objects h ON h.tenant_id=r.tenant_id AND h.instance_id=r.instance_id AND h.ref=r.to_ref AND h.kind='host'
JOIN cmdb.platform_instances p ON p.tenant_id=vm.tenant_id AND p.instance_id=vm.instance_id
WHERE vm.tenant_id=$1 AND vm.kind='vm' AND vm.removed_at IS NULL AND vm.asset_uid=ANY($2::uuid[]) ORDER BY vm.asset_uid,vm.last_seen DESC`, tenant, assets)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var x HostPlacement
		if e = rows.Scan(&x.AssetUID, &x.Platform, &x.InstanceName, &x.Hypervisor, &x.HypervisorUID, &x.Cluster); e != nil {
			return nil, e
		}
		out[x.AssetUID] = x
	}
	return out, rows.Err()
}

// HypervisorVM — ВМ на гипервизоре: хост реестра, его система и компонент (основная привязка).
type HypervisorVM struct {
	Name        string  `json:"name"`
	State       string  `json:"state"`
	VCPU        *int    `json:"vcpu"`
	MemoryMB    *int    `json:"memory_mb"`
	AssetUID    *string `json:"asset_uid"`
	Template    bool    `json:"template"`
	ServiceUID  *string `json:"service_uid"`
	SystemName  *string `json:"system_name"`
	ComponentID *string `json:"component_id"`
	Component   *string `json:"component_name"`
}

// PlacementRisk — несколько хостов одного компонента на одном гипервизоре (отказ гипервизора остановит их все).
type PlacementRisk struct {
	ComponentID string `json:"component_id"`
	Component   string `json:"component_name"`
	ServiceUID  string `json:"service_uid"`
	SystemName  string `json:"system_name"`
	Here        int    `json:"hosts_here"`
	Total       int    `json:"hosts_total"`
}

// HypervisorPlacement — роль хоста-гипервизора: ВМ на нём (до limit) и риски размещения компонентов.
func (Store) HypervisorPlacement(ctx context.Context, tx pgx.Tx, tenant, asset string, limit int) (vms []HypervisorVM, total int, risks []PlacementRisk, e error) {
	vms, risks = []HypervisorVM{}, []PlacementRisk{}
	if !identifier.Valid(asset) {
		return vms, 0, risks, domain.Invalid
	}
	rows, e := tx.Query(ctx, `WITH hv AS (SELECT tenant_id,instance_id,ref FROM cmdb.platform_objects WHERE tenant_id=$1 AND asset_uid=$2 AND kind='host' AND removed_at IS NULL),
vm AS (SELECT o.* FROM hv JOIN cmdb.platform_relations r ON r.tenant_id=hv.tenant_id AND r.instance_id=hv.instance_id AND r.to_ref=hv.ref AND r.rel_type='runs_on'
 JOIN cmdb.platform_objects o ON o.tenant_id=r.tenant_id AND o.instance_id=r.instance_id AND o.ref=r.from_ref AND o.kind='vm' AND o.removed_at IS NULL)
SELECT vm.name,COALESCE(vm.attrs->>'state','other'),(vm.attrs->>'vcpu')::numeric::int,(vm.attrs->>'memory_mb')::numeric::int,vm.asset_uid::text,COALESCE(vm.attrs->>'template','false')='true',
 b.service_uid::text,b.system_name,b.component_id::text,b.component_name,count(*) OVER ()
FROM vm LEFT JOIN LATERAL (SELECT s.service_uid,s.name system_name,c.component_id,c.name component_name FROM cmdb.bindings bi JOIN cmdb.components c ON c.tenant_id=bi.tenant_id AND c.component_id=bi.component_id
 JOIN cmdb.environments en ON en.tenant_id=c.tenant_id AND en.environment_id=c.environment_id JOIN cmdb.services s ON s.tenant_id=en.tenant_id AND s.service_uid=en.service_uid
 WHERE bi.tenant_id=vm.tenant_id AND bi.asset_uid=vm.asset_uid AND bi.valid_to IS NULL AND bi.status='active' ORDER BY bi.is_primary DESC LIMIT 1) b ON true
ORDER BY vm.asset_uid IS NULL DESC,lower(vm.name) LIMIT $3`, tenant, asset, limit)
	if e != nil {
		return nil, 0, nil, e
	}
	for rows.Next() {
		var v HypervisorVM
		if e = rows.Scan(&v.Name, &v.State, &v.VCPU, &v.MemoryMB, &v.AssetUID, &v.Template, &v.ServiceUID, &v.SystemName, &v.ComponentID, &v.Component, &total); e != nil {
			rows.Close()
			return nil, 0, nil, e
		}
		vms = append(vms, v)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return nil, 0, nil, e
	}
	rows, e = tx.Query(ctx, `WITH hv AS (SELECT tenant_id,instance_id,ref FROM cmdb.platform_objects WHERE tenant_id=$1 AND asset_uid=$2 AND kind='host' AND removed_at IS NULL),
here AS (SELECT DISTINCT o.asset_uid FROM hv JOIN cmdb.platform_relations r ON r.tenant_id=hv.tenant_id AND r.instance_id=hv.instance_id AND r.to_ref=hv.ref AND r.rel_type='runs_on'
 JOIN cmdb.platform_objects o ON o.tenant_id=r.tenant_id AND o.instance_id=r.instance_id AND o.ref=r.from_ref AND o.kind='vm' AND o.removed_at IS NULL AND o.asset_uid IS NOT NULL)
SELECT c.component_id::text,c.name,s.service_uid::text,s.name,count(*) FILTER (WHERE bi.asset_uid IN (SELECT asset_uid FROM here)),count(*)
FROM cmdb.bindings bi JOIN cmdb.components c ON c.tenant_id=bi.tenant_id AND c.component_id=bi.component_id
JOIN cmdb.environments en ON en.tenant_id=c.tenant_id AND en.environment_id=c.environment_id JOIN cmdb.services s ON s.tenant_id=en.tenant_id AND s.service_uid=en.service_uid
WHERE bi.tenant_id=$1 AND bi.valid_to IS NULL AND bi.status='active' AND c.component_id IN (SELECT b2.component_id FROM cmdb.bindings b2 WHERE b2.tenant_id=$1 AND b2.valid_to IS NULL AND b2.status='active' AND b2.asset_uid IN (SELECT asset_uid FROM here))
GROUP BY c.component_id,c.name,s.service_uid,s.name HAVING count(*) FILTER (WHERE bi.asset_uid IN (SELECT asset_uid FROM here))>=2 ORDER BY 5 DESC,2 LIMIT 50`, tenant, asset)
	if e != nil {
		return nil, 0, nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var r PlacementRisk
		if e = rows.Scan(&r.ComponentID, &r.Component, &r.ServiceUID, &r.SystemName, &r.Here, &r.Total); e != nil {
			return nil, 0, nil, e
		}
		risks = append(risks, r)
	}
	return vms, total, risks, rows.Err()
}

// ComponentPlacement — размещение всех хостов компонента по гипервизорам (только хосты-ВМ из снимков платформ).
type PlacementGroup struct {
	Hypervisor    string   `json:"hypervisor"`
	HypervisorUID *string  `json:"hypervisor_asset_uid"`
	Cluster       *string  `json:"cluster"`
	Platform      string   `json:"platform"`
	Hosts         []string `json:"hosts"`
}

func (s Store) ComponentPlacement(ctx context.Context, tx pgx.Tx, tenant, component string) ([]PlacementGroup, int, error) {
	out := []PlacementGroup{}
	rows, e := tx.Query(ctx, "SELECT asset_uid::text FROM cmdb.bindings WHERE tenant_id=$1 AND component_id=$2 AND valid_to IS NULL AND status='active' LIMIT 5000", tenant, component)
	if e != nil {
		return out, 0, e
	}
	uids := []string{}
	for rows.Next() {
		var u string
		if e = rows.Scan(&u); e != nil {
			rows.Close()
			return out, 0, e
		}
		uids = append(uids, u)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, 0, e
	}
	m, e := s.Placements(ctx, tx, tenant, uids)
	if e != nil {
		return out, 0, e
	}
	idx := map[string]int{}
	for _, u := range uids {
		p, ok := m[u]
		if !ok {
			continue
		}
		k := p.Platform + "\x00" + p.InstanceName + "\x00" + p.Hypervisor
		i, seen := idx[k]
		if !seen {
			i = len(out)
			idx[k] = i
			out = append(out, PlacementGroup{Hypervisor: p.Hypervisor, HypervisorUID: p.HypervisorUID, Cluster: p.Cluster, Platform: p.Platform, Hosts: []string{}})
		}
		out[i].Hosts = append(out[i].Hosts, u)
	}
	return out, len(uids), nil
}

// PlatformRef — система-платформа, в снимке которой есть хост (№162: чип «◆ KVM mvp» в шапке и в «Хостах»).
type PlatformRef struct {
	ServiceUID string `json:"service_uid"`
	Name       string `json:"name"`
	Platform   string `json:"platform"`
}

// AssetPlatformSystems — системы-платформы хостов (asset_uid → до 8 систем): хост — гипервизор, ВМ или компьютер
// каталога в снимке платформы. Не привязка к компоненту: на цвет и состав систем не влияет.
func (Store) AssetPlatformSystems(ctx context.Context, tx pgx.Tx, tenant string, assets []string) (map[string][]PlatformRef, error) {
	out := map[string][]PlatformRef{}
	if len(assets) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT DISTINCT o.asset_uid::text,p.service_uid::text,s.name,p.platform FROM cmdb.platform_objects o
JOIN cmdb.platform_instances p ON p.tenant_id=o.tenant_id AND p.instance_id=o.instance_id
JOIN cmdb.services s ON s.tenant_id=p.tenant_id AND s.service_uid=p.service_uid AND s.retired_at IS NULL
WHERE o.tenant_id=$1 AND o.asset_uid=ANY($2::uuid[]) AND o.removed_at IS NULL AND o.kind IN ('host','vm','computer')
ORDER BY 1,3 LIMIT 20000`, tenant, assets)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var a string
		var x PlatformRef
		if e = rows.Scan(&a, &x.ServiceUID, &x.Name, &x.Platform); e != nil {
			return nil, e
		}
		if len(out[a]) < 8 {
			out[a] = append(out[a], x)
		}
	}
	return out, rows.Err()
}
