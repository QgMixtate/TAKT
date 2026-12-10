//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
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
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, identifier.New(), source)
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
	if e := send(identifier.New(), now.Add(time.Second), 1, 1); !errors.Is(e, domain.Unauthorized) {
		t.Fatalf("foreign target: %v", e)
	}
}
