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
	"github.com/QgMixtate/surveyscan/v2/internal/modules/monitoring"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C55.02 ч. 3: доступность ping/TCP — collector площадки получает адреса хостов систем по фильтру критичности, шлёт
// подписанные результаты; три минуты без ответа — авария «нет ответа», ответ — закрытие; чужие хосты и подпись не
// принимаются; фильтр «высокая» убирает хост средней системы.
func TestC55ProbesAvailability(t *testing.T) {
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
	f.ingest(t, f.observation("1")) // хост-один, 192.0.2.1
	var asset string
	if e := f.pool.QueryRow(ctx, "SELECT asset_uid::text FROM assets.assets WHERE tenant_id=$1 LIMIT 1", tenant).Scan(&asset); e != nil {
		t.Fatal(e)
	}
	system, env, comp := identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO cmdb.services(tenant_id,service_uid,name,criticality) VALUES($1,$2,'Биллинг','medium')", tenant, system)
	exec("INSERT INTO cmdb.environments(tenant_id,environment_id,service_uid,kind,name) VALUES($1,$2,$3,'prod','Прод')", tenant, env, system)
	exec("INSERT INTO cmdb.components(tenant_id,component_id,environment_id,name) VALUES($1,$2,$3,'СУБД')", tenant, comp, env)
	exec("INSERT INTO cmdb.bindings(tenant_id,binding_id,component_id,asset_uid,status,is_primary,origin,actor_ref) VALUES($1,$2,$3,$4,'active',true,'manual','test')", tenant, identifier.New(), comp, asset)
	if _, e := f.registry.RecomputeHostRegistry(ctx, tenant); e != nil {
		t.Fatal(e)
	}
	collectorSource, collectorGen, keyID := identifier.New(), identifier.New(), identifier.New()
	fp := strings.Repeat("c5", 32)
	pub, key, _ := ed25519.GenerateKey(nil)
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, collectorSource, siteID, collectorGen)
	exec("INSERT INTO sources.collectors(tenant_id,collector_id,source_id) VALUES($1,$2,$3)", tenant, identifier.New(), collectorSource)
	exec("INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,now()+interval '1 day')", fp, tenant, collectorSource, collectorGen)
	exec("INSERT INTO sources.ingest_bindings(tenant_id,source_id,generation_id,key_id,namespace,scope_id,public_key) VALUES($1,$2,$3,$4,'host',$5,$6)", tenant, collectorSource, collectorGen, keyID, scopeID, []byte(pub))
	targets, e := f.registry.ProbeTargets(ctx, fp)
	if e != nil || len(targets.Items) != 0 { // №225: хост вне сегментов и целей collector не проверяется
		t.Fatalf("out of scope targets %+v %v", targets, e)
	}
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'eth0','192.0.2.0/24',ARRAY['tcp'])", tenant, identifier.New(), siteID, collectorSource)
	targets, e = f.registry.ProbeTargets(ctx, fp)
	if e != nil || len(targets.Items) != 1 || targets.Items[0].AssetUID != asset || targets.Items[0].Address != "192.0.2.1" || targets.IntervalSeconds != 60 {
		t.Fatalf("targets %+v %v", targets, e)
	}
	sign := func(b contracts.ProbeBatch, prefix string) []byte {
		payload, _ := json.Marshal(b)
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		raw, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": keyID,
			"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, append([]byte(prefix), canonical...)))})
		return raw
	}
	now := time.Now().UTC()
	batch := func(at time.Time, reachable bool) contracts.ProbeBatch {
		m := "none"
		if reachable {
			m = "icmp"
		}
		return contracts.ProbeBatch{Major: 1, BatchID: identifier.New(), Tenant: tenant, Source: collectorSource, Generation: collectorGen, ProbedAt: at,
			Results: []contracts.ProbeResult{{AssetUID: asset, Address: "192.0.2.1", Reachable: reachable, Method: m}, {AssetUID: identifier.New(), Address: "192.0.2.77", Reachable: false, Method: "none"}}}
	}
	open := func() int {
		p, e := f.registry.AlarmList(ctx, f.identity, monitoring.AlarmFilter{State: "open", Metric: "unreachable", Limit: 10})
		if e != nil {
			t.Fatal(e)
		}
		return p.Total
	}
	for i := 0; i < 3; i++ {
		res, e := f.registry.SubmitProbes(ctx, fp, sign(batch(now.Add(time.Duration(i-4)*time.Minute), false), contracts.ProbesSignaturePrefix), now)
		if e != nil || res.Accepted != 1 {
			t.Fatalf("probe %d: %+v %v", i, res, e)
		}
		if want := map[bool]int{true: 1, false: 0}[i == 2]; open() != want {
			t.Fatalf("after %d failed probes: open=%d", i+1, open())
		}
	}
	p, _ := f.registry.AlarmList(ctx, f.identity, monitoring.AlarmFilter{State: "open", Limit: 10})
	if p.Items[0].Rule != "Нет ответа дольше 3 мин" || p.Items[0].Severity != "crit" {
		t.Fatalf("rule %+v", p.Items[0])
	}
	// №252: у хоста без имени в «Тревогах» и карточке — адрес, а не пусто
	exec("UPDATE assets.asset_identifiers SET valid_to=now() WHERE tenant_id=$1 AND asset_uid=$2 AND kind='hostname' AND valid_to IS NULL", tenant, asset)
	if p, _ = f.registry.AlarmList(ctx, f.identity, monitoring.AlarmFilter{State: "open", Limit: 10}); p.Items[0].HostName != "192.0.2.1" {
		t.Fatalf("unnamed host in alarms: %q", p.Items[0].HostName)
	}
	if o, e := f.registry.HostOverview(ctx, f.identity, asset); e != nil || o.Name == "" {
		t.Fatalf("unnamed host card: %q %v", o.Name, e)
	}
	if _, e = f.registry.SubmitProbes(ctx, fp, sign(batch(now.Add(-time.Minute), true), contracts.ProbesSignaturePrefix), now); e != nil || open() != 0 {
		t.Fatal("reply must close the alarm", e, open())
	}
	// №224/№225: тревога, по которой проверки больше не приходят (хост ушёл из сегментов), закрывается сама.
	exec("UPDATE monitoring.alarms SET state='open',closed_at=NULL WHERE tenant_id=$1 AND metric='unreachable'", tenant)
	exec("UPDATE monitoring.breaches SET last_at=now()-interval '1 hour' WHERE tenant_id=$1 AND metric='unreachable'", tenant)
	if _, e = f.registry.SubmitProbes(ctx, fp, sign(batch(now, false), contracts.ProbesSignaturePrefix), now); e != nil || open() != 0 {
		t.Fatal("stale alarm must close", e, open())
	}
	if _, e = f.registry.SubmitProbes(ctx, fp, sign(batch(now, false), contracts.PlatformSignaturePrefix), now); !errors.Is(e, domain.Invalid) {
		t.Fatal("foreign signature domain", e)
	}
	if _, e = f.registry.SubmitProbes(ctx, fp, sign(batch(now.Add(-20*time.Minute), false), contracts.ProbesSignaturePrefix), now); !errors.Is(e, domain.Invalid) {
		t.Fatal("stale batch", e)
	}
	if _, e = f.registry.ProbeTargets(ctx, strings.Repeat("d0", 32)); !errors.Is(e, domain.Unauthorized) {
		t.Fatal("unknown collector", e)
	}
	tx, _ := f.pool.Begin(ctx)
	s := monitoring.DefaultSettings
	s.ProbeMinCriticality = "high"
	if _, e = (monitoring.Store{}).SaveSettings(ctx, tx, tenant, "admin", s); e != nil {
		t.Fatal(e)
	}
	_ = tx.Commit(ctx)
	if targets, e = f.registry.ProbeTargets(ctx, fp); e != nil || len(targets.Items) != 0 {
		t.Fatalf("filter high: %+v %v", targets, e)
	}
	doc, _ := os.ReadFile("../../contracts/c55-metrics.schema.json")
	c := jsonschema.NewCompiler()
	sd, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
	_ = c.AddResource("urn:c55", sd)
	for def, v := range map[string]any{"ProbeTargets": contracts.ProbeTargets{IntervalSeconds: 60, Items: []contracts.ProbeTarget{{AssetUID: asset, Address: "192.0.2.1"}}}, "ProbeBatch": batch(now, true), "MonitoringSettings": s} {
		sch, err := c.Compile("urn:c55#/$defs/" + def)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(v)
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err = sch.Validate(inst); err != nil {
			t.Fatalf("%s violates c55: %v", def, err)
		}
	}
}
