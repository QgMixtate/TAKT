//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/rand"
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
	"github.com/QgMixtate/surveyscan/v2/internal/modules/audit"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C58.10 (макет 24): «Без связей» — хосты площадки с данными L2 без связи L2 и причина (MAC только на транке — порт не
// найден; MAC нигде — нет LLDP и MAC; адрес вне сетей коллектора — за маршрутизатором; обнаруженное устройство с одним
// ping; цель SNMP без отчёта; коллектор не на связи); «Связать» добавляет ручную связь с портом, «Отвязать» убирает.
func TestC58Unlinked(t *testing.T) {
	f := registrySetup(t)
	if _, err := f.registry.ConfigureInventoryProtocol12(true); err != nil {
		t.Fatal(err)
	}
	machine, _ := machineService(t, f)
	pm := &sources.MachineService{Pool: f.pool, Audit: audit.Store{}}
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	host := func(name, ip, mac string) string {
		t.Helper()
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		source, generation := identifier.New(), identifier.New()
		if _, err := pm.RegisterPortable(ctx, "console", sources.PortableRegistration{Tenant: tenant, Site: siteID, Scope: scopeID, Source: source, Generation: generation, PublicKey: pub}); err != nil {
			t.Fatal(err)
		}
		o := testObservation12(t, f, "1")
		o.Origin = contracts.Origin{SourceID: source, SourceKind: "portable", GenerationID: generation}
		o.Record = contracts.SourceRecord{Namespace: "host", LocalID: "host:" + name}
		o.Clock = "estimated"
		o.Candidates = []contracts.Candidate{{Kind: "hostname", Namespace: "hostname.raw", Value: name}}
		for i := range o.Sections {
			switch o.Sections[i].Name {
			case "identity":
				o.Sections[i].Records = []map[string]any{{"hostname": name}}
			case "network":
				o.Sections[i].Records = []map[string]any{{"name": "eth0", "mac": mac, "addresses": []map[string]any{{"ip": ip, "prefix": 24}}}}
			case "routes_ports":
				o.Sections[i].Records = []map[string]any{}
			}
			o.Sections[i].Count = len(o.Sections[i].Records)
		}
		raw, _ := json.Marshal(o)
		report, err := f.registry.ImportPortable(ctx, pm, tenant, source, portablePackage(t, key, source, raw))
		if err != nil || len(report.Records) != 1 {
			t.Fatal("import", name, err, report)
		}
		return report.Records[0].AssetID
	}
	linked := host("srv-linked", "10.20.0.11", "02:00:00:00:00:11")
	trunk := host("srv-trunk", "10.20.0.12", "02:00:00:00:00:12")
	dark := host("srv-dark", "10.20.0.13", "02:00:00:00:00:13")
	far := host("srv-far", "10.99.0.5", "02:00:00:00:00:14")
	if e := f.registry.RefreshHostRegistry(ctx, tenant, []string{linked, trunk, dark, far}); e != nil {
		t.Fatal(e)
	}

	source, gen, key, fp := identifier.New(), identifier.New(), identifier.New(), strings.Repeat("e1", 32)
	pub, priv, _ := ed25519.GenerateKey(nil)
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id,last_contact_at) VALUES($1,$2,'collector',$3,'active',$4,now())", tenant, source, siteID, gen)
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, identifier.New(), source)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, source, gen)
	exec("INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", tenant, source, gen, key, scopeID, []byte(pub))
	network := identifier.New()
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'Серверы','10.20.0.0/24','{tcp,icmp}')", tenant, network, siteID, source)
	exec("INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,ports,icmp,first_seen,last_seen,last_run_id,state) VALUES($1,$2,'10.20.0.90','{}',true,now(),now(),$3,'present')", tenant, network, identifier.New())
	// ISSUES №180: площадка со сбором, но без коммутаторов SNMP — узлы всё равно «Без связей» (нет LLDP и MAC)
	if topo, err := f.registry.Topology(ctx, f.identity); err != nil {
		t.Fatal(err)
	} else {
		got := map[string]string{}
		for _, u := range topo.Unlinked {
			got[u.Node] = u.Reason
		}
		if got["host:"+dark] != "no_l2" || got["host:"+far] != "routed" || got["ip:10.20.0.90"] != "ping_only" {
			t.Fatalf("unlinked without SNMP: %v", got)
		}
		f.registry.InvalidateTopology(tenant)
	}
	cred := identifier.New()
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username) VALUES($1,$2,'snmp-ro','snmp','takt')", tenant, cred)
	sw, old := identifier.New(), identifier.New()
	exec("INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id,state) VALUES($1,$2,$3,'10.20.0.2','snmp',161,$4,'active'),($1,$5,$3,'10.20.0.250','snmp',161,$4,'active')", tenant, sw, source, cred, old)

	r := contracts.L2Report{Major: 1, ReportID: identifier.New(), Tenant: tenant, Source: source, Generation: gen, Target: sw, CollectedAt: time.Now().UTC().Truncate(time.Second), SysName: "msk1-acc-01", SysDescr: "Cisco IOS",
		Ports: []contracts.L2Port{{Index: 1, Name: "Gi0/0/1", MAC: "52:54:00:00:aa:01", SpeedMbps: 10000, AdminUp: true, OperUp: true},
			{Index: 2, Name: "Gi0/0/2", MAC: "52:54:00:00:aa:01", SpeedMbps: 1000, AdminUp: true, OperUp: true},
			{Index: 22, Name: "Gi0/0/22", MAC: "52:54:00:00:aa:01", SpeedMbps: 1000, AdminUp: true, OperUp: false}},
		Neighbors: []contracts.L2Neighbor{{LocalPort: 1, ChassisID: "chassis-core", PortID: "Te1/0/5", SysName: "msk1-core-sw01"}},
		MACs:      []contracts.L2MAC{{MAC: "02:00:00:00:00:11", IfIndex: 2, VLAN: 10}, {MAC: "02:00:00:00:00:12", IfIndex: 1, VLAN: 10}}}
	payload, _ := json.Marshal(r)
	canonical, _ := wire.Canonical(payload)
	sum := sha256.Sum256(canonical)
	raw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": key,
		"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, append([]byte(contracts.L2SignaturePrefix), canonical...)))})
	if _, e := machine.SubmitL2(ctx, fp, raw, time.Now()); e != nil {
		t.Fatal(e)
	}

	reasons := func() (map[string]string, []byte) {
		t.Helper()
		topo, err := f.registry.Topology(ctx, f.identity)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{}
		for _, u := range topo.Unlinked {
			if u.Site != siteID {
				t.Fatalf("unlinked outside site: %+v", u)
			}
			out[u.Node] = u.Reason
		}
		if len(topo.Switches) != 1 || topo.Switches[0].Target != sw || len(topo.Switches[0].Ports) != 3 || topo.Switches[0].Ports[2].Name != "Gi0/0/22" || topo.Switches[0].Ports[2].Up {
			t.Fatalf("switches %+v", topo.Switches)
		}
		b, _ := json.Marshal(topo)
		return out, b
	}
	got, body := reasons()
	want := map[string]string{"host:" + trunk: "port_unknown", "host:" + dark: "no_l2", "host:" + far: "routed", "ip:10.20.0.90": "ping_only", "target:" + old: "snmp_down"}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s: %q, all %v", k, got[k], got)
		}
	}
	if _, ok := got["host:"+linked]; ok {
		t.Fatalf("host with MAC on an access port is linked: %v", got)
	}
	schemaRaw, _ := os.ReadFile("../../contracts/c22-topology.schema.json")
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(schemaRaw)))
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if e := compiler.AddResource("urn:surveyscan:c22:topology:1:0", doc); e != nil {
		t.Fatal(e)
	}
	schema, _ := compiler.Compile("urn:surveyscan:c22:topology:1:0")
	instance, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(body)))
	if e := schema.Validate(instance); e != nil {
		t.Fatal("topology with unlinked violates its contract:", e)
	}

	// «Связать»: порт должен быть в отчёте; узел — актив или адрес обнаружения
	if _, e := f.registry.SetL2Link(ctx, f.identity, sources.ManualLinkInput{Asset: dark, Target: sw, Port: "Gi0/0/99"}); !errors.Is(e, domain.Invalid) {
		t.Fatalf("unknown port: %v", e)
	}
	if _, e := f.registry.SetL2Link(ctx, f.identity, sources.ManualLinkInput{Asset: dark, IP: "10.20.0.13", Target: sw, Port: "Gi0/0/22"}); !errors.Is(e, domain.Invalid) {
		t.Fatalf("both asset and ip: %v", e)
	}
	link, e := f.registry.SetL2Link(ctx, f.identity, sources.ManualLinkInput{Asset: dark, Target: sw, Port: "Gi0/0/22"})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = f.registry.SetL2Link(ctx, f.identity, sources.ManualLinkInput{IP: "10.20.0.90", Target: sw, Port: "Gi0/0/2"}); e != nil {
		t.Fatal(e)
	}
	got, _ = reasons()
	if _, ok := got["host:"+dark]; ok || got["ip:10.20.0.90"] != "" || got["host:"+trunk] != "port_unknown" {
		t.Fatalf("manually linked nodes remain unlinked: %v", got)
	}
	topo, _ := f.registry.Topology(ctx, f.identity)
	found := 0
	for _, l := range topo.Links {
		if l.Manual == link.ID && l.B == "host:"+dark && l.PortA == "Gi0/0/22" && l.Evidence[0].Source == "manual" {
			found++
		}
		if l.Manual != "" && l.B == "ip:10.20.0.90" {
			found++
		}
	}
	if found != 2 {
		t.Fatalf("manual links on the map: %+v", topo.Links)
	}
	var audited int
	if e = f.pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action='topology.l2_link_set'", tenant).Scan(&audited); e != nil || audited != 2 {
		t.Fatal("audit", audited, e)
	}
	// повторная связь того же узла заменяет прежнюю; «Отвязать» возвращает узел в список
	again, e := f.registry.SetL2Link(ctx, f.identity, sources.ManualLinkInput{Asset: dark, Target: sw, Port: "Gi0/0/2"})
	if e != nil || again.ID == link.ID {
		t.Fatal(e)
	}
	if e = f.registry.DeleteL2Link(ctx, f.identity, link.ID); !errors.Is(e, domain.NotFound) {
		t.Fatalf("replaced link: %v", e)
	}
	if e = f.registry.DeleteL2Link(ctx, f.identity, again.ID); e != nil {
		t.Fatal(e)
	}
	got, _ = reasons()
	if got["host:"+dark] != "no_l2" {
		t.Fatalf("after unlink: %v", got)
	}
	// коллектор без связи — причина у всех узлов площадки
	exec("UPDATE sources.sources SET last_contact_at=now()-interval '1 hour' WHERE tenant_id=$1 AND source_id=$2", tenant, source)
	f.registry.InvalidateTopology(tenant)
	got, _ = reasons()
	if got["host:"+far] != "collector_offline" || got["target:"+old] != "collector_offline" {
		t.Fatalf("offline collector: %v", got)
	}
}
