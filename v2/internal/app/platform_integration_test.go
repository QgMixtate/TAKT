//go:build integration

package app_test

import (
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C57.01: снимок платформы — объекты и связи записываются; ВМ сопоставляется с активом по BIOS UUID в форме с
// переставленными байтами (VMware); повтор снимка ничего не меняет; после 3 полных снимков без ВМ — «удалена».
func TestC57PlatformSnapshotMatchRepeatAndRemoval(t *testing.T) {
	f := registrySetup(t)
	f.ingest(t, f.observation("1")) // актив с machine_uuid 00000000-0000-4000-8000-000000000090
	var asset string
	if e := f.pool.QueryRow(f.ctx, "SELECT asset_uid::text FROM assets.assets WHERE tenant_id=$1 LIMIT 1", tenant).Scan(&asset); e != nil {
		t.Fatal(e)
	}
	swapped := "00000000-0000-0040-8000-000000000090"
	serial := "VMware-42 1a 2b"
	snap := func(complete bool, withVM bool) cmdb.PlatformSnapshot {
		s := cmdb.PlatformSnapshot{Major: 1, SnapshotID: identifier.New(), Tenant: tenant, Source: sourceID, Generation: generationID, Platform: "vsphere",
			Instance: "vc01.example", InstanceName: "vCenter", CollectedAt: time.Now().UTC().Truncate(time.Microsecond), Complete: complete, Errors: []string{},
			Objects: []cmdb.PlatformObject{
				{Ref: "domain-c7", Kind: "cluster", Name: "Prod", MACs: []string{}, Attrs: map[string]any{"ha": true, "drs": true}},
				{Ref: "host-10", Kind: "host", Name: "esx01", Serial: &serial, MACs: []string{}, Attrs: map[string]any{"version": "8.0.2", "cpus": 32.0}},
			},
			Relations: []cmdb.PlatformRelation{{From: "host-10", Type: "member_of", To: "domain-c7"}}}
		if withVM {
			s.Objects = append(s.Objects, cmdb.PlatformObject{Ref: "vm-42", Kind: "vm", Name: "host-one", BiosUUID: &swapped, MACs: []string{"aa:bb:cc:dd:ee:ff"}, Attrs: map[string]any{"vcpu": 4.0, "power": "poweredOn"}})
			s.Relations = append(s.Relations, cmdb.PlatformRelation{From: "vm-42", Type: "runs_on", To: "host-10"})
		}
		return s
	}
	save := func(s cmdb.PlatformSnapshot) cmdb.PlatformSnapshotResult {
		t.Helper()
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback(f.ctx)
		out, e := f.registry.CMDB.SavePlatformSnapshot(f.ctx, tx, s)
		if e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(f.ctx); e != nil {
			t.Fatal(e)
		}
		return out
	}
	first := snap(true, true)
	out := save(first)
	if out.Duplicate || out.Objects != 3 || out.Matched != 1 || out.Removed != 0 {
		t.Fatalf("first snapshot %+v", out)
	}
	if again := save(first); !again.Duplicate {
		t.Fatalf("repeat must be a no-op: %+v", again)
	}
	// C57.04: экземпляр платформы — система «Виртуализация · vSphere …» с меткой платформы (один раз); у ВМ — гипервизор
	var sysUID, sysName string
	if e := f.pool.QueryRow(f.ctx, "SELECT s.service_uid::text,s.name FROM cmdb.platform_instances p JOIN cmdb.services s ON s.tenant_id=p.tenant_id AND s.service_uid=p.service_uid WHERE p.instance_key='vc01.example'").Scan(&sysUID, &sysName); e != nil || sysName != "Виртуализация · vSphere vCenter" {
		t.Fatalf("platform system: %q %v", sysName, e)
	}
	var platformLabels int
	_ = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM cmdb.label_links k JOIN cmdb.labels l USING(tenant_id,label_id) WHERE k.object_id=$1 AND l.kind='platform' AND l.name='платформа · vSphere'", sysUID).Scan(&platformLabels)
	if platformLabels != 1 {
		t.Fatalf("platform label on the system: %d", platformLabels)
	}
	page, e := f.registry.RSMSystems(f.ctx, f.identity, cmdb.SystemFilter{Limit: 100})
	if e != nil {
		t.Fatal(e)
	}
	if nav, e := f.registry.RSMNav(f.ctx, f.identity); e != nil || nav.Systems != len(page.Items) {
		t.Fatalf("№192: nav systems %d, listed %d (%v)", nav.Systems, len(page.Items), e)
	}
	// решение пользователя 16.12: платформа — не система, в «Системах» её нет; сводка — в «Источники → Платформы»
	for _, it := range page.Items {
		if it.UID == sysUID {
			t.Fatal("platform system must not be listed in systems")
		}
	}
	txs, _ := f.pool.Begin(f.ctx)
	sums, e := f.registry.CMDB.PlatformSummaries(f.ctx, txs, tenant, []string{sysUID})
	txs.Rollback(f.ctx)
	summary := new(cmdb.PlatformSummary)
	if p, ok := sums[sysUID]; ok {
		*summary = p
	} else {
		summary = nil
	}
	if e != nil || summary == nil || summary.Platform != "vsphere" || summary.Hosts != 1 || summary.VMs != 1 || summary.Unmatched != 0 {
		t.Fatalf("platform summary in systems: %+v", summary)
	}
	tx0, _ := f.pool.Begin(f.ctx)
	placement, e := f.registry.CMDB.Placements(f.ctx, tx0, tenant, []string{asset})
	tx0.Rollback(f.ctx)
	if e != nil || placement[asset].Hypervisor != "esx01" || placement[asset].Cluster == nil || *placement[asset].Cluster != "Prod" {
		t.Fatalf("vm placement: %+v %v", placement, e)
	}
	// №162: ВМ знает свою систему-платформу (чип в шапке и в «Хостах»), это не привязка к компоненту
	tx1, _ := f.pool.Begin(f.ctx)
	refs, e := f.registry.CMDB.AssetPlatformSystems(f.ctx, tx1, tenant, []string{asset})
	tx1.Rollback(f.ctx)
	if e != nil || len(refs[asset]) != 1 || refs[asset][0].Platform != "vsphere" || !strings.Contains(refs[asset][0].Name, "vSphere") {
		t.Fatalf("platform systems of the vm: %+v %v", refs, e)
	}
	tx, _ := f.pool.Begin(f.ctx)
	items, e := f.registry.CMDB.AssetPlatform(f.ctx, tx, tenant, asset)
	tx.Rollback(f.ctx)
	if e != nil || len(items) != 1 || items[0].Object.Kind != "vm" || len(items[0].Links) != 1 || items[0].Links[0].Object.Name != "esx01" || items[0].Links[0].Type != "runs_on" {
		t.Fatalf("asset platform path %+v %v", items, e)
	}
	// ВМ пропала из платформы: два полных снимка — ещё на месте, третий — удалена
	for i, want := range []int{0, 0, 1} {
		time.Sleep(2 * time.Millisecond)
		if got := save(snap(true, false)); got.Removed != want {
			t.Fatalf("snapshot %d removed=%d want %d", i+1, got.Removed, want)
		}
	}
	var removed *time.Time
	var rels int
	_ = f.pool.QueryRow(f.ctx, "SELECT removed_at FROM cmdb.platform_objects WHERE ref='vm-42'").Scan(&removed)
	_ = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM cmdb.platform_relations WHERE from_ref='vm-42'").Scan(&rels)
	if removed == nil || rels != 0 {
		t.Fatalf("vm must be removed with its relations: removed=%v rels=%d", removed, rels)
	}
	tx, _ = f.pool.Begin(f.ctx)
	list, e := f.registry.CMDB.PlatformInstances(f.ctx, tx, tenant)
	tx.Rollback(f.ctx)
	if e != nil || len(list) != 1 || list[0].Objects["host"] != 1 || list[0].Objects["cluster"] != 1 || list[0].Removed != 1 || list[0].LastCompleteAt == nil {
		t.Fatalf("instances %+v %v", list, e)
	}
	// №151: хост KVM (ref "host") снимка цели сбора — сам узел цели: сопоставляется с активом её источника-агента без
	// BIOS UUID; у снимка без цели или другой платформы — нет
	collectorID, credID, targetID := identifier.New(), identifier.New(), identifier.New()
	for _, q := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", []any{tenant, collectorID, siteID, identifier.New()}},
		{"INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username) VALUES($1,$2,'kvm ro','ssh','scanprobe')", []any{tenant, credID}},
		{"INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id,host_key_sha256,host_key_origin,agent_source_id,state) VALUES($1,$2,$3,'10.0.0.2','ssh',22,$4,$5,'first_use',$6,'active')",
			[]any{tenant, targetID, collectorID, credID, "SHA256:" + strings.Repeat("A", 43), sourceID}},
	} {
		if _, e := f.pool.Exec(f.ctx, q.sql, q.args...); e != nil {
			t.Fatal(q.sql, e)
		}
	}
	kvm := func(target *string, platform string) cmdb.PlatformSnapshot {
		return cmdb.PlatformSnapshot{Major: 1, SnapshotID: identifier.New(), Tenant: tenant, Source: sourceID, Generation: generationID, Target: target, Platform: platform,
			Instance: "ssh:10.0.0.2:22:" + platform, InstanceName: "mvp", CollectedAt: time.Now().UTC().Truncate(time.Microsecond), Complete: true, Errors: []string{},
			Objects: []cmdb.PlatformObject{{Ref: "host", Kind: "host", Name: "mvp", MACs: []string{}, Attrs: map[string]any{}},
				{Ref: "vm:t31-web", Kind: "vm", Name: "t31-web", MACs: []string{}, Attrs: map[string]any{"state": "off", "vcpu": 2.0, "memory_mb": 1024.0}}},
			Relations: []cmdb.PlatformRelation{{From: "vm:t31-web", Type: "runs_on", To: "host"}}}
	}
	if got := save(kvm(&targetID, "kvm")); got.Matched != 1 {
		t.Fatalf("kvm host of the target must match its asset: %+v", got)
	}
	var hostAsset string
	_ = f.pool.QueryRow(f.ctx, "SELECT asset_uid::text FROM cmdb.platform_objects o JOIN cmdb.platform_instances i USING(tenant_id,instance_id) WHERE i.instance_key='ssh:10.0.0.2:22:kvm' AND o.ref='host'").Scan(&hostAsset)
	if hostAsset != asset {
		t.Fatalf("kvm host asset %q want %q", hostAsset, asset)
	}
	txh, _ := f.pool.Begin(f.ctx)
	vms, vmsTotal, risks, e := f.registry.CMDB.HypervisorPlacement(f.ctx, txh, tenant, asset, 200)
	txh.Rollback(f.ctx)
	if e != nil || vmsTotal != 1 || len(vms) != 1 || vms[0].Name != "t31-web" || vms[0].AssetUID != nil || vms[0].VCPU == nil || *vms[0].VCPU != 2 || len(risks) != 0 {
		t.Fatalf("hypervisor placement: %+v %d %+v %v", vms, vmsTotal, risks, e)
	}
	if got := save(kvm(nil, "kvm")); got.Matched != 0 {
		t.Fatalf("snapshot without target must not match the host: %+v", got)
	}
	if got := save(kvm(&targetID, "vsphere")); got.Matched != 0 {
		t.Fatalf("vsphere host is not the target node: %+v", got)
	}
	// №173: отдельный ESXi (один хост в снимке цели vsphere) — актив по адресу цели: узел обнаружения, взятый в учёт
	network := identifier.New()
	if _, e := f.pool.Exec(f.ctx, "INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'eth0','10.0.0.0/24',ARRAY['tcp'])", tenant, network, siteID, collectorID); e != nil {
		t.Fatal(e)
	}
	if _, e := f.pool.Exec(f.ctx, "INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,ports,first_seen,last_seen,last_run_id,state,disposition,asset_uid) VALUES($1,$2,'10.0.0.2','{443}',now(),now(),$3,'present','taken',$4)", tenant, network, identifier.New(), asset); e != nil {
		t.Fatal(e)
	}
	if got := save(kvm(&targetID, "vsphere")); got.Matched != 1 {
		t.Fatalf("standalone esxi host must match the asset at the target address: %+v", got)
	}
	txu, _ := f.pool.Begin(f.ctx)
	insts, e := f.registry.CMDB.PlatformInstances(f.ctx, txu, tenant)
	txu.Rollback(f.ctx)
	for _, it := range insts {
		if it.Instance == "ssh:10.0.0.2:22:vsphere" && it.Unmatched != 1 {
			t.Fatalf("unmatched must count vms only: %+v %v", it, e)
		}
	}
	txr, _ := f.pool.Begin(f.ctx)
	role, e := f.registry.CMDB.HypervisorRoleOf(f.ctx, txr, tenant, asset)
	txr.Rollback(f.ctx)
	if e != nil || role == nil || role.CPUCores != nil {
		t.Fatalf("hypervisor role: %+v %v", role, e)
	}
	// неполный снимок не считает пропуски; ВМ вернулась — снова на месте
	if got := save(snap(false, true)); got.Removed != 0 || got.Matched != 1 {
		t.Fatalf("partial snapshot %+v", got)
	}
	_ = f.pool.QueryRow(f.ctx, "SELECT removed_at FROM cmdb.platform_objects WHERE ref='vm-42'").Scan(&removed)
	if removed != nil {
		t.Fatal("returned vm must be restored")
	}
	// компьютер AD: сопоставляется по имени (FQDN → короткое), только если актив с таким именем единственный
	fqdn := "host-one.corp.example"
	ad := cmdb.PlatformSnapshot{Major: 1, SnapshotID: identifier.New(), Tenant: tenant, Source: tenant, Generation: tenant, Platform: "ad", Instance: "ldaps://dc/DC=corp",
		InstanceName: "DC=corp", CollectedAt: time.Now().UTC(), Complete: true, Errors: []string{}, Relations: []cmdb.PlatformRelation{},
		Objects: []cmdb.PlatformObject{{Ref: "ad:1", Kind: "computer", Name: "HOST-ONE", Hostname: &fqdn, MACs: []string{}, Attrs: map[string]any{"os": "Windows Server 2022", "disabled": false}},
			{Ref: "ad:2", Kind: "computer", Name: "GHOST", MACs: []string{}, Attrs: map[string]any{}}}}
	if got := save(ad); got.Matched != 1 || got.Objects != 2 {
		t.Fatalf("ad computers %+v", got)
	}
}
