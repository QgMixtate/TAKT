//go:build integration

package app_test

import (
	"fmt"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/inventory"
)

// C36.03: очистка журналов — удаляются только события, применённые нужными потребителями и без незавершённых
// доставок; неизменяемость событий вне транзакции очистки сохраняется; свежие наблюдения и аудит не трогаются.
func TestRetention(t *testing.T) {
	f := registrySetup(t)
	for i := range 3 {
		o := f.observation("1")
		mu := fmt.Sprintf("00000000-0000-4000-8000-%012d", 950+i)
		o.Record.LocalID = fmt.Sprintf("ret-%d", i)
		o.Candidates = []contracts.Candidate{{Kind: "machine_uuid", Namespace: "host", Value: mu}}
		o.Sections[0].Records = []map[string]any{{"hostname": fmt.Sprintf("ret-%d", i), "machine_uuid": mu}}
		f.ingest(t, o)
	}
	count := func(q string) (n int) { _ = f.pool.QueryRow(f.ctx, q).Scan(&n); return }
	events := count("SELECT count(*) FROM messaging.outbox_events")
	observations, audits := count("SELECT count(*) FROM inventory.observations"), count("SELECT count(*) FROM audit.audit_events")
	if events == 0 {
		t.Fatal("fixture must emit events")
	}
	policy := app.DefaultRetention
	policy.EventAge, policy.DeliveryAge = 0, 0
	// ничего не применено потребителем версий — ничего не удаляется
	if rep, err := f.registry.RunRetention(f.ctx, policy); err != nil || rep.Events != 0 {
		t.Fatal("unapplied events must stay", rep, err)
	}
	for {
		worked, err := f.registry.ConsumeOne(f.ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		if !worked {
			break
		}
	}
	// одно событие держит незавершённая доставка уведомления
	var held string
	_ = f.pool.QueryRow(f.ctx, "SELECT event_id::text FROM messaging.outbox_events ORDER BY occurred_at LIMIT 1").Scan(&held)
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO messaging.webhook_subscriptions(tenant_id,subscription_id,url,event_types,actor_ref) VALUES($1,gen_random_uuid(),'https://x.example.test/h',ARRAY['asset.created.v1'],'t')", tenant); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO messaging.consumer_checkpoints(tenant_id,consumer_name,event_id,state,attempts,applied_at) SELECT tenant_id,'webhook-fanout',event_id,'applied',1,now() FROM messaging.outbox_events"); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(f.ctx, "INSERT INTO messaging.webhook_deliveries(tenant_id,subscription_id,event_id) SELECT $1,subscription_id,$2 FROM messaging.webhook_subscriptions", tenant, held); err != nil {
		t.Fatal(err)
	}
	rep, err := f.registry.RunRetention(f.ctx, policy)
	if err != nil || rep.Events != int64(events-1) {
		t.Fatalf("applied events must be pruned except the one with a pending delivery: %+v %v (events %d)", rep, err, events)
	}
	if count("SELECT count(*) FROM messaging.outbox_events") != 1 || count("SELECT count(*) FROM messaging.outbox_events WHERE event_id='"+held+"'") != 1 {
		t.Fatal("held event must remain")
	}
	if count("SELECT count(*) FROM inventory.observations") != observations || count("SELECT count(*) FROM audit.audit_events") < audits {
		t.Fatal("fresh observations and audit must not be pruned")
	}
	// вне транзакции очистки событие по-прежнему нельзя удалить или изменить
	if _, err = f.pool.Exec(f.ctx, "DELETE FROM messaging.outbox_events"); err == nil {
		t.Fatal("outbox delete outside retention must be refused")
	}
	if _, err = f.pool.Exec(f.ctx, "UPDATE messaging.outbox_events SET event_type=event_type"); err == nil {
		t.Fatal("outbox update must be refused")
	}
}

// №87: наблюдения старше срока удаляются, кроме держащих текущие факты и последнего старше срока (опорного);
// вне очистки наблюдение не удаляется, карточка после очистки и пересборки та же.
func TestObservationRetention(t *testing.T) {
	f := registrySetup(t)
	var asset string
	for i := 1; i <= 6; i++ {
		o := f.observation(fmt.Sprint(i))
		o.Candidates = []contracts.Candidate{{Kind: "machine_uuid", Namespace: "host", Value: "00000000-0000-4000-8000-000000000987"}}
		o.Sections[0].Records = []map[string]any{{"hostname": fmt.Sprintf("old-%d", i), "machine_uuid": "00000000-0000-4000-8000-000000000987"}}
		o.CollectedAt = o.CollectedAt.Add(time.Duration(i) * time.Millisecond)
		for s := range o.Sections {
			o.Sections[s].CollectedAt = o.CollectedAt
		}
		asset = *f.ingest(t, o).AssetID
	}
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := f.pool.Exec(f.ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	left := func() (s string) {
		_ = f.pool.QueryRow(f.ctx, "SELECT string_agg(source_sequence::text,',' ORDER BY source_sequence::numeric) FROM inventory.observations").Scan(&s)
		return
	}
	facts := func() (s string) {
		_ = f.pool.QueryRow(f.ctx, "SELECT string_agg(section_name||fact_key||value,'|' ORDER BY section_name,fact_key) FROM inventory.current_facts WHERE asset_uid=$1", asset).Scan(&s)
		return
	}
	// состарить 1–4 (неизменяемость снимается только для подготовки данных)
	exec("ALTER TABLE inventory.observations DISABLE TRIGGER observation_immutable")
	exec("UPDATE inventory.observations SET received_at=now()-interval '40 days' WHERE source_sequence::numeric<=4")
	exec("ALTER TABLE inventory.observations ENABLE TRIGGER observation_immutable")
	// №285: наблюдения пришли доставками; у первого доставка без итога — оно остаётся, у остальных ссылка не мешает
	exec(`INSERT INTO imports.deliveries(tenant_id,delivery_id,digest,state) SELECT tenant_id,observation_id,encode(sha256('x'),'hex'),'completed' FROM inventory.observations`)
	exec(`INSERT INTO imports.delivery_payloads(tenant_id,delivery_id,principal_source,principal_generation,payload,digest,receipt) SELECT tenant_id,observation_id,source_id,generation_id,'x',encode(sha256('x'),'hex'),CASE WHEN source_sequence::numeric>1 THEN '{}'::jsonb END FROM inventory.observations`)
	exec(`INSERT INTO imports.import_checkpoints(tenant_id,delivery_id,record_key,state,observation_id,reason_code,result) SELECT tenant_id,observation_id,observation_id::text,'applied',observation_id,'T','{}' FROM inventory.observations`)
	before := facts()
	if rep, err := f.registry.RunRetention(f.ctx, app.DefaultRetention); err != nil || rep.Observations != 2 || left() != "1,4,5,6" {
		t.Fatalf("prune with checkpoints %+v %v, left %s", rep, err, left())
	}
	exec("UPDATE imports.delivery_payloads SET receipt='{}'")
	rep, err := f.registry.RunRetention(f.ctx, app.DefaultRetention)
	if err != nil || rep.Observations != 1 || left() != "4,5,6" {
		t.Fatalf("prune %+v %v, left %s", rep, err, left())
	}
	var orphans int
	_ = f.pool.QueryRow(f.ctx, "SELECT (SELECT count(*) FROM assets.observation_links)-3+(SELECT count(DISTINCT observation_id) FROM inventory.observation_sections)-3").Scan(&orphans)
	if orphans != 0 || before == "" || facts() != before {
		t.Fatalf("orphans %d, facts %q -> %q", orphans, before, facts())
	}
	tx, _ := f.pool.Begin(f.ctx)
	defer tx.Rollback(f.ctx)
	if _, err = (inventory.Store{}).Rebuild(f.ctx, tx, tenant, asset); err != nil {
		t.Fatal(err)
	}
	var rebuilt string
	_ = tx.QueryRow(f.ctx, "SELECT string_agg(section_name||fact_key||value,'|' ORDER BY section_name,fact_key) FROM inventory.current_facts WHERE asset_uid=$1", asset).Scan(&rebuilt)
	_ = tx.Rollback(f.ctx)
	if rebuilt != before {
		t.Fatalf("rebuild after prune %q -> %q", before, rebuilt)
	}
	// всё старое, но держит текущие факты — остаётся
	exec("ALTER TABLE inventory.observations DISABLE TRIGGER observation_immutable")
	exec("UPDATE inventory.observations SET received_at=now()-interval '40 days'")
	exec("ALTER TABLE inventory.observations ENABLE TRIGGER observation_immutable")
	if rep, err = f.registry.RunRetention(f.ctx, app.DefaultRetention); err != nil || left() != "6" || facts() != before {
		t.Fatalf("second prune %+v %v, left %s", rep, err, left())
	}
	if _, err = f.pool.Exec(f.ctx, "DELETE FROM inventory.observation_results"); err == nil {
		t.Fatal("evidence delete outside retention must be refused")
	}
}

// №266: сбор агентом с адресом карточки, заведённой обнаружением, дополняет её; другой MAC — другая машина.
func TestDiscoveredCardAdopted(t *testing.T) {
	f := registrySetup(t)
	send := func(local, ip, mac, uuid string) (string, string) {
		o := f.observation("1")
		o.Record.LocalID = local
		nic := map[string]any{"name": "eth0", "addresses": []any{map[string]any{"ip": ip, "prefix": 24}}}
		if mac != "" {
			nic["mac"] = mac
		}
		o.Candidates = []contracts.Candidate{}
		row := map[string]any{"hostname": "h-" + ip}
		if uuid != "" {
			o.Candidates = append(o.Candidates, contracts.Candidate{Kind: "machine_uuid", Namespace: "linux-machine-id", Value: uuid})
			row["machine_uuid"] = uuid
		} else {
			o.Candidates = append(o.Candidates, contracts.Candidate{Kind: "ipv4", Namespace: "site:" + o.Scope.SiteID, Value: ip})
			if mac != "" {
				o.Candidates = append(o.Candidates, contracts.Candidate{Kind: "mac", Namespace: "ethernet", Value: mac})
			}
		}
		o.Sections[0].Records = []map[string]any{row}
		o.Sections = append([]contracts.Section{o.Sections[0]}, contracts.Section{Name: "network", CollectedAt: o.CollectedAt, Status: "ok", Complete: true, Reason: "COLLECTED", Count: 1, Records: []map[string]any{nic}},
			contracts.Section{Name: "os", CollectedAt: o.CollectedAt, Status: "not_requested", Reason: "TEST", Records: []map[string]any{}})
		r := f.ingest(t, o)
		if r.AssetID == nil {
			t.Fatalf("%s: %+v", local, r)
		}
		return *r.AssetID, r.Reason
	}
	const seg = "discovered:00000000-0000-4000-8000-0000000000aa:"
	// свой сервер коллектора: MAC в обнаружении неизвестен
	own, _ := send(seg+"10.0.0.5", "10.0.0.5", "", "")
	if a, reason := send("host:own", "10.0.0.5", "aa:bb:cc:00:00:05", "00000000-0000-4000-8000-000000000005"); a != own || reason != "AUTO_DISCOVERED_MATCH" {
		t.Fatal("agent must complete the discovered card", a, own, reason)
	}
	// у карточки уже есть настоящий сбор — второй хост с тем же адресом её не занимает
	if a, _ := send("host:other", "10.0.0.5", "aa:bb:cc:00:00:55", "00000000-0000-4000-8000-000000000055"); a == own {
		t.Fatal("collected card must not be adopted twice")
	}
	same, _ := send(seg+"10.0.0.6", "10.0.0.6", "aa:bb:cc:00:00:06", "")
	if a, _ := send("host:moved", "10.0.0.6", "aa:bb:cc:00:00:66", "00000000-0000-4000-8000-000000000066"); a == same {
		t.Fatal("another MAC is another machine")
	}
	if a, _ := send("host:same", "10.0.0.6", "aa:bb:cc:00:00:06", "00000000-0000-4000-8000-000000000006"); a != same {
		t.Fatal("same MAC and address must complete the discovered card")
	}
}
