//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C58.15 «Автосбор» (решение пользователя 10.12, вариант 1): после обследования сегмента центр сам заводит цели —
// способ по портам и первая учётка в области, платформа по порту и сертификату; без способа или учётки — минимальная
// запись в реестре с причиной; отказ входа автоцели — следующая учётка, кончились — «учётки не подошли»; новая учётка
// подхватывается; «не учитывать» и выключенный автосбор — без целей; расписание по умолчанию — раз в сутки.
func TestC58AutoCollect(t *testing.T) {
	f := registrySetup(t)
	machine, _ := machineService(t, f)
	f.registry.Machine = &app.MachineAPI{Sources: machine}
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	source, gen, key, fp := identifier.New(), identifier.New(), identifier.New(), strings.Repeat("a7", 32)
	pub, priv, _ := ed25519.GenerateKey(nil)
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, source, siteID, gen)
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, identifier.New(), source)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, source, gen)
	exec("INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", tenant, source, gen, key, scopeID, []byte(pub))
	network := identifier.New()
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes,origin,created_at) VALUES($1,$2,$3,$4,'eth0','10.58.15.0/24',ARRAY['tcp'],'reported',now()-interval '2 days')", tenant, network, siteID, source)
	cred := func(name, kind, scope string) string {
		id := identifier.New()
		if scope == "" {
			exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username) VALUES($1,$2,$3,$4,'reader')", tenant, id, name, kind)
		} else {
			exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username,scope_all,scope_networks) VALUES($1,$2,$3,$4,'reader',false,ARRAY[$5::uuid])", tenant, id, name, kind, scope)
		}
		return id
	}
	ssh1, ssh2 := cred("aaa ssh", "ssh", ""), cred("bbb ssh", "ssh", network)
	vsph := cred("vcenter ro", "vsphere", network)
	_ = cred("другая сеть", "winrm", identifier.New()) // вне области сегмента — не подходит

	scan := func(hosts []sources.FoundHost) {
		t.Helper()
		run := identifier.New()
		exec("INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by,state,claimed_at) VALUES($1,$2,$3,'manual','test','running',now())", tenant, run, network)
		r := sources.DiscoveryResult{Major: 1, ResultID: identifier.New(), Tenant: tenant, Source: source, Generation: gen, Run: run,
			StartedAt: time.Now().UTC().Add(-time.Minute), FinishedAt: time.Now().UTC(), Addresses: 256, Hosts: hosts, Errors: []string{}}
		payload, _ := json.Marshal(r)
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		raw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": key,
			"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, append([]byte(sources.DiscoverySignaturePrefix), canonical...)))})
		if _, e := machine.SubmitDiscovery(ctx, fp, raw); e != nil {
			t.Fatal("submit discovery", e)
		}
	}
	state := func(ip string) (st, take string) {
		t.Helper()
		var s, tk *string
		if e := f.pool.QueryRow(ctx, "SELECT auto_state,take_state FROM sources.discovery_hosts WHERE tenant_id=$1 AND network_id=$2 AND ip=$3::inet", tenant, network, ip).Scan(&s, &tk); e != nil {
			t.Fatal(ip, e)
		}
		if s != nil {
			st = *s
		}
		if tk != nil {
			take = *tk
		}
		return
	}
	type tgt struct {
		id, kind, cred, err string
		auto                bool
		tried               []string
	}
	target := func(ip string) (x tgt) {
		t.Helper()
		var e2 *string
		if e := f.pool.QueryRow(ctx, "SELECT target_id::text,kind,credential_id::text,auto,last_error,tried_credentials::text[] FROM sources.remote_targets WHERE tenant_id=$1 AND address=$2::inet",
			tenant, ip).Scan(&x.id, &x.kind, &x.cred, &x.auto, &e2, &x.tried); e != nil {
			return tgt{}
		}
		if e2 != nil {
			x.err = *e2
		}
		return
	}
	// «не учитывать» заранее — автосбор не трогает
	run0 := identifier.New()
	exec("INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by,state,finished_at) VALUES($1,$2,$3,'manual','test','done',now())", tenant, run0, network)
	exec("INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,first_seen,last_seen,last_run_id,state,ports,disposition,disposition_reason,disposition_by,disposition_at) VALUES($1,$2,'10.58.15.16',now(),now(),$3,'present','{22}','ignored','тест','test',now())", tenant, network, run0)
	cert := func(subject, issuer string) []sources.TLSCert {
		return []sources.TLSCert{{Port: 443, SHA256: strings.Repeat("c", 64), Subject: subject, Names: []string{subject}, Issuer: issuer, NotBefore: time.Now().Add(-time.Hour).UTC().Truncate(time.Second),
			NotAfter: time.Now().Add(300 * 24 * time.Hour).UTC().Truncate(time.Second), Key: "RSA 2048", SigHash: "SHA-256"}}
	}
	scan([]sources.FoundHost{
		{IP: "10.58.15.10", Ports: []int{22}},   // Linux: SSH, первая учётка в области
		{IP: "10.58.15.11", Ports: []int{5985}}, // Windows: учётки WinRM в области нет
		{IP: "10.58.15.12", Ports: []int{80}},   // нет способа
		{IP: "10.58.15.13", Ports: []int{443}, TLS: cert("vcsa01.corp.local", "VMware Engineering CA")}, // vCenter
		{IP: "10.58.15.14", Ports: []int{22, 6443}},                                                     // Kubernetes: учётки нет
		{IP: "10.58.15.16", Ports: []int{22}},                                                           // «не учитывать»
	})
	for ip, want := range map[string][2]string{
		"10.58.15.10": {sources.AutoTarget, ""}, "10.58.15.11": {sources.AutoNoCredential, "requested"}, "10.58.15.12": {sources.AutoNoMethod, "requested"},
		"10.58.15.13": {sources.AutoPlatform, ""}, "10.58.15.14": {sources.AutoPlatformNoCred, "requested"}, "10.58.15.16": {"", ""},
	} {
		if st, take := state(ip); st != want[0] || take != want[1] {
			t.Fatalf("%s: auto %q take %q, want %v", ip, st, take, want)
		}
	}
	// «Обнаружение»: представление «Нет учётки» (auto=problem) — узлы, где не хватило учётки
	{
		tx, _ := f.pool.Begin(ctx)
		items, total, e := (sources.Store{}).Devices(ctx, tx, tenant, sources.DeviceQuery{Auto: "problem", Limit: 50})
		tx.Rollback(ctx)
		if e != nil || total != 2 || items[0].IP != "10.58.15.11" || *items[0].AutoState != sources.AutoNoCredential || *items[0].AutoKind != "winrm" || items[1].IP != "10.58.15.14" {
			t.Fatalf("devices auto=problem %d %+v %v", total, items, e)
		}
	}
	if x := target("10.58.15.10"); x.kind != "ssh" || !x.auto || x.cred != ssh2 { // учётка сегмента — раньше учётки «все»
		t.Fatalf("ssh auto target %+v", x)
	}
	if x := target("10.58.15.13"); x.kind != "vsphere" || !x.auto || x.cred != vsph {
		t.Fatalf("vsphere auto target %+v", x)
	}
	if target("10.58.15.16").id != "" || target("10.58.15.11").id != "" {
		t.Fatal("ignored host and host without credential must have no target")
	}
	// узнавание платформ
	for _, c := range []struct {
		ports []int32
		certs []string
		ptr   string
		want  string
	}{
		{[]int32{8006}, nil, "", "proxmox"}, {[]int32{443}, []string{"CN=engine.corp.local oVirt CA"}, "", "ovirt"}, {[]int32{443}, nil, "zvirt-engine01.corp.local", "ovirt"},
		{[]int32{443}, []string{"CN=idrac-SRV01 Dell Inc."}, "", "redfish"}, {[]int32{443}, nil, "esxi03.corp.local", "vsphere"}, {[]int32{443}, []string{"CN=crm.corp.local"}, "crm.corp.local", ""},
		{[]int32{22}, []string{"VMware"}, "", ""},
	} {
		if got := sources.PlatformKind(c.ports, c.certs, c.ptr); got != c.want {
			t.Fatalf("platform %v %v %q: %q, want %q", c.ports, c.certs, c.ptr, got, c.want)
		}
	}

	// отказ входа автоцели — следующая учётка; кончились — «учётки не подошли» и минимальная запись
	x := target("10.58.15.10")
	if e := machine.TargetReport(ctx, fp, x.id, false, "ssh:auth_failed"); e != nil {
		t.Fatal(e)
	}
	if y := target("10.58.15.10"); y.cred != ssh1 || len(y.tried) != 1 || y.tried[0] != ssh2 || y.err != "" {
		t.Fatalf("rotated %+v", y)
	}
	if e := machine.TargetReport(ctx, fp, x.id, false, "ssh:auth_failed"); e != nil {
		t.Fatal(e)
	}
	if y := target("10.58.15.10"); y.err != sources.AutoCredsFailed {
		t.Fatalf("exhausted %+v", y)
	}
	if st, take := state("10.58.15.10"); st != sources.AutoCredsFailed || take != "requested" {
		t.Fatalf("exhausted host %q %q", st, take)
	}
	// новая учётка — при следующем отказе подхватывается; сеть не отвечает — не перебирается
	ssh3 := cred("ccc ssh", "ssh", "")
	if e := machine.TargetReport(ctx, fp, x.id, false, "ssh:host_unreachable"); e != nil {
		t.Fatal(e)
	}
	if y := target("10.58.15.10"); y.cred != ssh1 {
		t.Fatalf("unreachable must not rotate %+v", y)
	}
	if e := machine.TargetReport(ctx, fp, x.id, false, "ssh:auth_failed"); e != nil {
		t.Fatal(e)
	}
	if y := target("10.58.15.10"); y.cred != ssh3 {
		t.Fatalf("new credential picked %+v", y)
	}
	// №260: SNMP без профиля 1.2 — не отказ ключей: учётка остаётся, причина видна в цели
	snmp1, snmpT := cred("aaa snmp", "snmp", ""), identifier.New()
	cred("bbb snmp", "snmp", "")
	exec("INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id,auto) VALUES($1,$2,$3,'10.58.15.31','snmp',161,$4,true)", tenant, snmpT, source, snmp1)
	if e := machine.TargetReport(ctx, fp, snmpT, false, "collector:waiting_profile"); e != nil {
		t.Fatal(e)
	}
	if y := target("10.58.15.31"); y.cred != snmp1 || y.err != "collector:waiting_profile" {
		t.Fatalf("waiting profile must not rotate %+v", y)
	}
	exec("DELETE FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2", tenant, snmpT)
	// ручная цель не перебирается
	manual := identifier.New()
	exec("INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id,host_key_sha256,host_key_origin) VALUES($1,$2,$3,'10.58.15.30','ssh',22,$4,NULL,NULL)", tenant, manual, source, ssh1)
	if e := machine.TargetReport(ctx, fp, manual, false, "ssh:auth_failed"); e != nil {
		t.Fatal(e)
	}
	if y := target("10.58.15.30"); y.cred != ssh1 || y.auto {
		t.Fatalf("manual target %+v", y)
	}
	// учётку завели после обследования: повтор автосбора (сохранение учётки, «Собрать сейчас») заводит цель без нового обследования
	retry := func(assets []string) sources.AutoRetry {
		t.Helper()
		tx, _ := f.pool.Begin(ctx)
		defer tx.Rollback(ctx)
		r, e := (sources.Store{}).RetryAutoCollect(ctx, tx, tenant, assets)
		if e != nil {
			t.Fatal("retry", e)
		}
		_ = tx.Commit(ctx)
		return r
	}
	k8sAsset := identifier.New()
	exec("UPDATE sources.discovery_hosts SET asset_uid=$3 WHERE tenant_id=$1 AND network_id=$2 AND ip='10.58.15.14'", tenant, network, k8sAsset)
	if r := retry([]string{k8sAsset}); r.Targets != 0 || len(r.Missing) != 1 || r.Missing[0] != "kubernetes" {
		t.Fatalf("retry without credential %+v", r)
	}
	winrm := cred("win ro", "winrm", network)
	// .11 — новая цель WinRM; .10 — цель уже получила учётку «ccc ssh», состояние «учётки не подошли» обновляется
	if r := retry(nil); r.Targets != 2 || len(r.Missing) != 1 || r.Missing[0] != "kubernetes" {
		t.Fatalf("retry after credential %+v", r)
	}
	if y := target("10.58.15.11"); y.kind != "winrm" || y.cred != winrm || !y.auto {
		t.Fatalf("winrm target after retry %+v", y)
	}
	if st, _ := state("10.58.15.11"); st != sources.AutoTarget {
		t.Fatalf("winrm host after retry %q", st)
	}
	if st, _ := state("10.58.15.10"); st != sources.AutoTarget {
		t.Fatalf("ssh host after retry %q", st)
	}
	// Kubernetes: учётка появилась — «Собрать сейчас» по хосту заводит цель платформы; цель Kubernetes активна после сбора
	k8s := cred("k8s ro", "kubernetes", "")
	if r := retry([]string{k8sAsset}); r.Targets != 1 || len(r.Missing) != 0 {
		t.Fatalf("retry by asset %+v", r)
	}
	if y := target("10.58.15.14"); y.kind != "kubernetes" || y.cred != k8s || !y.auto {
		t.Fatalf("kubernetes auto target %+v", y)
	}
	if e := machine.TargetReport(ctx, fp, target("10.58.15.14").id, true, ""); e != nil {
		t.Fatal(e)
	}
	var k8sState string
	_ = f.pool.QueryRow(ctx, "SELECT state FROM sources.remote_targets WHERE tenant_id=$1 AND address='10.58.15.14'", tenant).Scan(&k8sState)
	if k8sState != "active" {
		t.Fatalf("kubernetes target after first snapshot: %s", k8sState)
	}

	// №170: ручная SSH-цель с отказом входа на ESXi не мешает цели платформы vSphere
	esxSSH := identifier.New()
	exec("INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id,last_error) VALUES($1,$2,$3,'10.58.15.40','ssh',22,$4,'ssh:auth_failed')", tenant, esxSSH, source, ssh1)
	exec("UPDATE sources.discovery_runs SET state='done' WHERE tenant_id=$1", tenant)
	scan([]sources.FoundHost{{IP: "10.58.15.40", Ports: []int{22, 443}, TLS: cert("esxi01.corp.local", "VMware Installer")}})
	kindAt := func(ip, kind string) (id string, auto bool) {
		t.Helper()
		_ = f.pool.QueryRow(ctx, "SELECT target_id::text,auto FROM sources.remote_targets WHERE tenant_id=$1 AND address=$2::inet AND kind=$3 AND state<>'disabled'", tenant, ip, kind).Scan(&id, &auto)
		return
	}
	if id, auto := kindAt("10.58.15.40", "vsphere"); id == "" || !auto {
		t.Fatal("ESXi with failing manual ssh target must get vsphere auto target")
	}
	if st, _ := state("10.58.15.40"); st != sources.AutoPlatform {
		t.Fatalf("ESXi state %q", st)
	}
	// №171: цель отключили — повтор автосбора («Собрать сейчас», сохранение учётки) заводит автоцель
	off42 := identifier.New()
	exec("INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id) VALUES($1,$2,$3,'10.58.15.42','ssh',22,$4)", tenant, off42, source, ssh1)
	exec("UPDATE sources.discovery_runs SET state='done' WHERE tenant_id=$1", tenant)
	scan([]sources.FoundHost{{IP: "10.58.15.42", Ports: []int{22}}})
	if st, _ := state("10.58.15.42"); st != sources.AutoTarget {
		t.Fatalf("host with manual target %q", st)
	}
	exec("UPDATE sources.remote_targets SET state='disabled' WHERE tenant_id=$1 AND target_id=$2", tenant, off42)
	if r := retry(nil); r.Targets < 1 {
		t.Fatalf("retry after disabled target %+v", r)
	}
	if id, auto := kindAt("10.58.15.42", "ssh"); id == "" || !auto {
		t.Fatal("disabled target: auto target expected after retry")
	}
	// №198: администратор отключил автоцель — автосостояние узла сброшено, повтор автосбора её не заводит снова
	auto42, _ := kindAt("10.58.15.42", "ssh")
	var rev42 string
	_ = f.pool.QueryRow(ctx, "SELECT revision::text FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2", tenant, auto42).Scan(&rev42)
	if tx, e := f.pool.Begin(ctx); e != nil {
		t.Fatal(e)
	} else {
		if _, e = (sources.Store{}).SetTargetState(ctx, tx, tenant, auto42, rev42, true, false); e != nil {
			t.Fatal(e)
		}
		_ = tx.Commit(ctx)
	}
	if st, _ := state("10.58.15.42"); st != "" {
		t.Fatalf("disabled auto target leaves auto_state %q", st)
	}
	if retry(nil); func() bool { id, _ := kindAt("10.58.15.42", "ssh"); return id != "" }() {
		t.Fatal("disabled auto target must not be recreated by retry")
	}
	// автосбор выключен у сегмента — новые узлы без целей
	var rev string
	_ = f.pool.QueryRow(ctx, "SELECT revision::text FROM sources.discovery_networks WHERE tenant_id=$1 AND network_id=$2", tenant, network).Scan(&rev)
	off := false
	tx, _ := f.pool.Begin(ctx)
	n, e := (sources.Store{}).PatchDiscoveryNetwork(ctx, tx, tenant, network, sources.DiscoveryNetworkPatch{Revision: rev, Auto: &off})
	if e != nil || n.Auto {
		t.Fatal("auto off", e, n.Auto)
	}
	_ = tx.Commit(ctx)
	scan([]sources.FoundHost{{IP: "10.58.15.20", Ports: []int{22}}})
	if target("10.58.15.20").id != "" {
		t.Fatal("auto collect off must not create targets")
	}
	if st, _ := state("10.58.15.20"); st != "" {
		t.Fatal("auto collect off must not set state", st)
	}
	// №172: «собрать подробно» на ESXi (22 и 443 с сертификатом VMware) заводит цель vSphere, а не SSH
	scan([]sources.FoundHost{{IP: "10.58.15.43", Ports: []int{22, 443}, TLS: cert("esxi02.corp.local", "VMware Installer")}})
	{
		tx, _ := f.pool.Begin(ctx)
		res, e := (sources.Store{}).CollectDevices(ctx, tx, tenant, []sources.DeviceRef{{Network: network, IP: "10.58.15.43"}}, sources.CollectInput{})
		_ = tx.Commit(ctx)
		if e != nil || len(res) != 1 || res[0].Result != "done" {
			t.Fatalf("collect ESXi %+v %v", res, e)
		}
		if id, _ := kindAt("10.58.15.43", "vsphere"); id == "" {
			t.Fatal("collect ESXi must create vsphere target")
		}
		if id, _ := kindAt("10.58.15.43", "ssh"); id != "" {
			t.Fatal("collect ESXi must not create ssh target")
		}
	}

	// расписание по умолчанию: сегмент старше последнего срока 23:00 UTC и без полного обследования с тех пор
	exec("UPDATE sources.discovery_runs SET requested_at=now()-interval '2 days',state='done' WHERE tenant_id=$1", tenant)
	tx, _ = f.pool.Begin(ctx)
	due, e := (sources.Store{}).DiscoveryDue(ctx, tx, tenant)
	_ = tx.Commit(ctx)
	if e != nil || due != 1 {
		t.Fatalf("default schedule queues the segment: %d %v", due, e)
	}
	tx, _ = f.pool.Begin(ctx)
	due, _ = (sources.Store{}).DiscoveryDue(ctx, tx, tenant)
	_ = tx.Commit(ctx)
	if due != 0 {
		t.Fatalf("default schedule must not repeat: %d", due)
	}
	// снятое расписание площадки — и по умолчанию не обследуется
	tx, _ = f.pool.Begin(ctx)
	if _, e = (sources.Store{}).SetSiteSchedule(ctx, tx, tenant, "test", siteID, sources.SiteScheduleInput{Revision: "0"}); e != nil {
		t.Fatal(e)
	}
	_ = tx.Commit(ctx)
	exec("UPDATE sources.discovery_runs SET requested_at=now()-interval '2 days',state='done' WHERE tenant_id=$1", tenant)
	tx, _ = f.pool.Begin(ctx)
	due, _ = (sources.Store{}).DiscoveryDue(ctx, tx, tenant)
	_ = tx.Commit(ctx)
	if due != 0 {
		t.Fatalf("removed schedule must stop the default: %d", due)
	}
	// 16.12: цель удалена администратором — автосбор не заводит её снова при следующем обследовании
	del := target("10.58.15.10")
	if del.id == "" {
		t.Fatal("no ssh auto target to delete")
	}
	tx, _ = f.pool.Begin(ctx)
	var drev string
	_ = tx.QueryRow(ctx, "SELECT revision::text FROM sources.remote_targets WHERE tenant_id=$1 AND target_id=$2", tenant, del.id).Scan(&drev)
	if _, ex, e := (sources.Store{}).DeleteTarget(ctx, tx, tenant, del.id, drev, "test"); e != nil || ex != 1 {
		t.Fatalf("delete target: excluded %d %v", ex, e)
	}
	_ = tx.Commit(ctx)
	exec("UPDATE sources.discovery_runs SET state='done' WHERE tenant_id=$1", tenant)
	scan([]sources.FoundHost{{IP: "10.58.15.10", Ports: []int{22}}})
	if x := target("10.58.15.10"); x.id != "" {
		t.Fatalf("deleted target must not come back by auto collect %+v", x)
	}
	tx, _ = f.pool.Begin(ctx)
	if r, e := (sources.Store{}).RetryAutoCollect(ctx, tx, tenant, nil); e != nil || target("10.58.15.10").id != "" {
		t.Fatalf("retry must skip excluded host %+v %v", r, e)
	}
	_ = tx.Rollback(ctx)
}
