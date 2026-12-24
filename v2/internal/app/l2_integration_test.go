//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C58.09: отчёт L2 устройства от collector — только своя SNMP-цель, подпись SURVEYSCAN-L2-V1; второй отчёт сдвигает
// счётчики (prev_*), сброс счётчика начинает отсчёт заново, опоздавший отчёт не откатывает.
func TestC58L2Report(t *testing.T) {
	f := registrySetup(t)
	machine, _ := machineService(t, f)
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	source, gen, key, fp := identifier.New(), identifier.New(), identifier.New(), strings.Repeat("c9", 32)
	pub, priv, _ := ed25519.GenerateKey(nil)
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, source, siteID, gen)
	collectorID := identifier.New()
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, collectorID, source)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, source, gen)
	exec("INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", tenant, source, gen, key, scopeID, []byte(pub))
	cred, target, sshTarget := identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username) VALUES($1,$2,'snmp-ro','snmp','takt')", tenant, cred)
	exec("INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id,state) VALUES($1,$2,$3,'10.0.0.1','snmp',161,$4,'active')", tenant, target, source, cred)
	sshCred := identifier.New()
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username) VALUES($1,$2,'ssh-ro','ssh','takt')", tenant, sshCred)
	exec("INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id,host_key_sha256,host_key_origin,state) VALUES($1,$2,$3,'10.0.0.2','ssh',22,$4,$5,'first_use','active')", tenant, sshTarget, source, sshCred, "SHA256:"+strings.Repeat("A", 43))
	u := func(v uint64) *uint64 { return &v }
	send := func(tg string, at time.Time, in, out uint64) error {
		r := contracts.L2Report{Major: 1, ReportID: identifier.New(), Tenant: tenant, Source: source, Generation: gen, Target: tg, CollectedAt: at, SysName: "msk1-core-sw01", SysDescr: "Huawei VRP",
			Ports: []contracts.L2Port{{Index: 1, Name: "XGE0/0/1", MAC: "52:54:00:00:00:01", SpeedMbps: 10000, AdminUp: true, OperUp: true, InOctets: u(in), OutOctets: u(out), LAG: 100},
				{Index: 100, Name: "Eth-Trunk1", MAC: "", SpeedMbps: 20000, AdminUp: true, OperUp: true}},
			Neighbors: []contracts.L2Neighbor{{LocalPort: 1, ChassisID: "52:54:00:aa:bb:cc", PortID: "XGE0/0/1", SysName: "msk1-core-sw02"}},
			MACs:      []contracts.L2MAC{{MAC: "52:54:00:12:34:56", IfIndex: 1, VLAN: 10}}}
		payload, _ := json.Marshal(r)
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		raw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": key,
			"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, append([]byte(contracts.L2SignaturePrefix), canonical...)))})
		_, e := machine.SubmitL2(ctx, fp, raw, time.Now())
		return e
	}
	now := time.Now().UTC().Truncate(time.Second)
	if e := send(target, now.Add(-10*time.Minute), 1000, 2000); e != nil {
		t.Fatal(e)
	}
	if e := send(target, now.Add(-5*time.Minute), 1000+75_000_000_000, 2000+15_000_000_000); e != nil {
		t.Fatal(e)
	}
	var prevIn, in float64
	var secs float64
	if e := f.pool.QueryRow(ctx, "SELECT prev_in,in_octets,extract(epoch from at-prev_at) FROM sources.l2_counters WHERE tenant_id=$1 AND target_id=$2 AND if_index=1", tenant, target).Scan(&prevIn, &in, &secs); e != nil || prevIn != 1000 || secs != 300 {
		t.Fatalf("counters shift %v %v %v %v", prevIn, in, secs, e)
	}
	if e := send(target, now.Add(-7*time.Minute), 1, 1); e != nil { // опоздавший — без изменений
		t.Fatal(e)
	}
	if e := send(target, now, 5, 5); e != nil { // сброс счётчика — отсчёт заново
		t.Fatal(e)
	}
	var reset bool
	if e := f.pool.QueryRow(ctx, "SELECT prev_at IS NULL FROM sources.l2_counters WHERE tenant_id=$1 AND target_id=$2 AND if_index=1", tenant, target).Scan(&reset); e != nil || !reset {
		t.Fatalf("counter reset %v %v", reset, e)
	}
	if e := send(sshTarget, now.Add(time.Second), 1, 1); !errors.Is(e, domain.Unauthorized) {
		t.Fatalf("not an SNMP target: %v", e)
	}
	// та же цель SSH, но за ней сетевое устройство (командная строка) — отчёт принимается
	device := identifier.New()
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'agent',$3,'active',$4)", tenant, device, siteID, identifier.New())
	exec("INSERT INTO sources.agents(tenant_id,agent_id,source_id,collector_id,inventory_platform,acquisition) VALUES($1,$2,$3,$4,'network/snmp','ssh')", tenant, identifier.New(), device, collectorID)
	exec("UPDATE sources.remote_targets SET agent_source_id=$3 WHERE tenant_id=$1 AND target_id=$2", tenant, sshTarget, device)
	if e := send(sshTarget, now.Add(time.Second), 1, 1); e != nil {
		t.Fatalf("network device over ssh: %v", e)
	}
	if e := send(identifier.New(), now.Add(time.Second), 1, 1); !errors.Is(e, domain.Unauthorized) {
		t.Fatalf("foreign target: %v", e)
	}
}

// C58.09: схема сети — связь двух коммутаторов по LLDP (по имени соседа), агрегат из двух портов (LACP), скорость
// агрегата и загрузка по счётчикам интерфейса агрегата; MAC хоста на access-порту не попадает в связи без актива.
func TestC58L2Topology(t *testing.T) {
	f := registrySetup(t)
	machine, _ := machineService(t, f)
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	source, gen, key, fp := identifier.New(), identifier.New(), identifier.New(), strings.Repeat("d9", 32)
	pub, priv, _ := ed25519.GenerateKey(nil)
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, source, siteID, gen)
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, identifier.New(), source)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, source, gen)
	exec("INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", tenant, source, gen, key, scopeID, []byte(pub))
	cred := identifier.New()
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username) VALUES($1,$2,'snmp-ro','snmp','takt')", tenant, cred)
	sw1, sw2 := identifier.New(), identifier.New()
	exec("INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id,state) VALUES($1,$2,$3,'10.0.0.1','snmp',161,$4,'active'),($1,$5,$3,'10.0.0.2','snmp',161,$4,'active')", tenant, sw1, source, cred, sw2)
	u := func(v uint64) *uint64 { return &v }
	send := func(tg, name, peer, mac string, at time.Time, out uint64) {
		t.Helper()
		r := contracts.L2Report{Major: 1, ReportID: identifier.New(), Tenant: tenant, Source: source, Generation: gen, Target: tg, CollectedAt: at, SysName: name + ".corp.local", SysDescr: "Huawei VRP",
			Ports: []contracts.L2Port{{Index: 1, Name: "XGE0/0/1", MAC: mac, SpeedMbps: 10000, AdminUp: true, OperUp: true, LAG: 100},
				{Index: 2, Name: "XGE0/0/2", MAC: mac, SpeedMbps: 10000, AdminUp: true, OperUp: true, LAG: 100},
				{Index: 3, Name: "GE0/0/3", MAC: mac, SpeedMbps: 1000, AdminUp: true, OperUp: true},
				{Index: 100, Name: "Eth-Trunk1", MAC: mac, SpeedMbps: 20000, AdminUp: true, OperUp: true, InOctets: u(0), OutOctets: u(out)}},
			Neighbors: []contracts.L2Neighbor{{LocalPort: 1, ChassisID: "chassis-" + peer, PortID: "XGE0/0/1", SysName: peer}, {LocalPort: 2, ChassisID: "chassis-" + peer, PortID: "XGE0/0/2", SysName: peer}},
			MACs:      []contracts.L2MAC{{MAC: "52:54:00:12:34:56", IfIndex: 3, VLAN: 10}}}
		payload, _ := json.Marshal(r)
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		raw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": key,
			"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, append([]byte(contracts.L2SignaturePrefix), canonical...)))})
		if _, e := machine.SubmitL2(ctx, fp, raw, time.Now()); e != nil {
			t.Fatal(e)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	send(sw1, "msk1-core-sw01", "msk1-core-sw02", "52:54:00:00:01:01", now.Add(-10*time.Minute), 0)
	send(sw1, "msk1-core-sw01", "msk1-core-sw02", "52:54:00:00:01:01", now.Add(-5*time.Minute), 375_000_000_000) // 50 % от 20 Гбит/с за 300 с
	send(sw2, "msk1-core-sw02", "msk1-core-sw01", "52:54:00:00:02:02", now.Add(-5*time.Minute), 0)
	topo, err := f.registry.Topology(ctx, f.identity)
	if err != nil {
		t.Fatal(err)
	}
	var link *app.TopologyLink
	for i, l := range topo.Links {
		if l.Layer == "L2" && (l.A == "dev:"+sw1 && l.B == "dev:"+sw2 || l.A == "dev:"+sw2 && l.B == "dev:"+sw1) {
			if link != nil {
				t.Fatalf("one link per device pair: %+v", topo.Links)
			}
			link = &topo.Links[i]
		}
	}
	if link == nil || link.LACP != 2 || link.SpeedMbps != 20000 || link.Load == nil || link.Load.Pct != 50 || link.Load.Window != 300 {
		t.Fatalf("core link %+v %+v", link, topo.Links)
	}
	labels := map[string]string{}
	for _, n := range topo.Nodes {
		labels[n.ID] = n.Label + "|" + n.Device
	}
	if labels["dev:"+sw1] != "msk1-core-sw01|switch" || labels["dev:"+sw2] != "msk1-core-sw02|switch" {
		t.Fatalf("switch nodes %+v", labels)
	}
	raw, _ := json.Marshal(topo)
	schemaRaw, _ := os.ReadFile("../../contracts/c22-topology.schema.json")
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(schemaRaw)))
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if e := compiler.AddResource("urn:surveyscan:c22:topology:1:0", doc); e != nil {
		t.Fatal(e)
	}
	schema, _ := compiler.Compile("urn:surveyscan:c22:topology:1:0")
	instance, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	if e := schema.Validate(instance); e != nil {
		t.Fatal("topology with L2 violates its contract:", e)
	}
}
