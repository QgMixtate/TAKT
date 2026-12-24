//go:build integration

package app_test

import (
	"errors"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// №284: одинаковая подсеть на двух площадках — два сегмента; актив, цель сбора и сканирование не путают площадки.
func TestSameSubnetOnTwoSites(t *testing.T) {
	f := registrySetup(t)
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	tx := func(fn func(pgx.Tx) error) error {
		x, e := f.pool.Begin(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer x.Rollback(ctx)
		if e = fn(x); e != nil {
			return e
		}
		return x.Commit(ctx)
	}
	f.ingest(t, f.observation("1")) // host-one, 192.0.2.1 на первой площадке
	var known string
	if e := f.pool.QueryRow(ctx, "SELECT asset_uid::text FROM assets.assets WHERE tenant_id=$1", tenant).Scan(&known); e != nil {
		t.Fatal(e)
	}
	site2 := identifier.New()
	exec("INSERT INTO scope.sites(tenant_id,site_id,name,fallback_subject_id) SELECT tenant_id,$2,'Вторая',fallback_subject_id FROM scope.sites WHERE tenant_id=$1 AND site_id=$3", tenant, site2, siteID)
	collector := func(site string) string {
		id := identifier.New()
		exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, id, site, identifier.New())
		return id
	}
	c1, c2, c3 := collector(siteID), collector(site2), collector(site2)
	report := func(c, site string) (out contracts.NetworksResult) {
		t.Helper()
		r := contracts.NetworksReport{Major: 1, ReportID: identifier.New(), Tenant: tenant, Source: c, CollectedAt: time.Now(), Platform: "linux", Routes: []contracts.NetworkRoute{}, Neighbors: []contracts.NetworkNeighbor{},
			Interfaces: []contracts.NetworkInterface{{Name: "eth0", Kind: "ethernet", Up: true, Addresses: []string{"192.0.2.5/24"}}}}
		if e := tx(func(x pgx.Tx) (e error) {
			out, e = sources.Store{}.ApplyNetworksReport(ctx, x, tenant, c, site, r, time.Now())
			return e
		}); e != nil {
			t.Fatal(e)
		}
		return out
	}
	if r := report(c1, siteID); r.Active != 1 {
		t.Fatalf("first site %+v", r)
	}
	// прежнее «не включать» действует, ждущее предложение снимается включением
	exec("INSERT INTO sources.segment_proposals(tenant_id,proposal_id,collector_id,site_id,cidr,reason,via,state,first_reported,last_reported) VALUES($1,$2,$3,$4,'192.0.2.0/24','other_collector','eth0','rejected',now(),now())", tenant, identifier.New(), c2, site2)
	if r := report(c2, site2); r.Active != 0 || r.Proposed != 1 {
		t.Fatalf("rejected network enabled %+v", r)
	}
	exec("UPDATE sources.segment_proposals SET state='proposed' WHERE tenant_id=$1", tenant)
	if r := report(c2, site2); r.Active != 1 {
		t.Fatalf("same subnet on another site %+v", r)
	}
	if r := report(c3, site2); r.Active != 0 || r.Proposed != 1 { // внутри площадки — по-прежнему «передать»
		t.Fatalf("second collector of the site %+v", r)
	}
	var proposals int
	var holder string
	if e := f.pool.QueryRow(ctx, "SELECT count(*),min(collector_id::text) FROM sources.segment_proposals WHERE tenant_id=$1", tenant).Scan(&proposals, &holder); e != nil || proposals != 1 || holder != c3 {
		t.Fatalf("proposals %d %s %v", proposals, holder, e)
	}
	net := map[string]string{}
	for _, c := range []string{c1, c2} {
		var id string
		if e := f.pool.QueryRow(ctx, "SELECT network_id::text FROM sources.discovery_networks WHERE tenant_id=$1 AND collector_id=$2", tenant, c).Scan(&id); e != nil {
			t.Fatal(e)
		}
		net[c] = id
		var run string
		if e := f.pool.QueryRow(ctx, "UPDATE sources.discovery_runs SET state='done',finished_at=now() WHERE tenant_id=$1 AND network_id=$2 RETURNING run_id::text", tenant, id).Scan(&run); e != nil {
			t.Fatal(e)
		}
		exec("INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,ports,first_seen,last_seen,last_run_id,state) VALUES($1,$2,'192.0.2.1','{22}',now(),now(),$3,'present')", tenant, id, run)
	}
	assets := func() map[string]string {
		t.Helper()
		got := map[string]string{}
		if e := tx(func(x pgx.Tx) error {
			list, _, e := sources.Store{}.Devices(ctx, x, tenant, sources.DeviceQuery{Limit: 10})
			for _, d := range list {
				if d.Asset != nil {
					got[d.Network] = *d.Asset
				} else {
					got[d.Network] = ""
				}
			}
			return e
		}); e != nil {
			t.Fatal(e)
		}
		return got
	}
	if got := assets(); got[net[c1]] != known || got[net[c2]] != "" || len(got) != 2 {
		t.Fatalf("host of the first site shown on the second: %v", got)
	}
	// цель сбора — одна на адрес площадки, на разных площадках — свои
	cred := identifier.New()
	exec("INSERT INTO sources.collect_credentials(tenant_id,credential_id,name,kind,username,scope_all) VALUES($1,$2,'snmp','snmp','x',true)", tenant, cred)
	target := func(c string) error {
		_, e := f.pool.Exec(ctx, "INSERT INTO sources.remote_targets(tenant_id,target_id,collector_id,address,kind,port,credential_id) VALUES($1,$2,$3,'192.0.2.1','snmp',161,$4)", tenant, identifier.New(), c, cred)
		return e
	}
	if e := errors.Join(target(c1), target(c2)); e != nil {
		t.Fatal("targets of two sites", e)
	}
	if target(c3) == nil {
		t.Fatal("two targets for one address of a site")
	}
	scan := func(c string) error {
		return tx(func(x pgx.Tx) error {
			_, e := sources.Store{}.ScanNow(ctx, x, tenant, "test", sources.ScanInput{Target: "192.0.2.1", Collector: c})
			return e
		})
	}
	if e := scan(""); !errors.Is(e, sources.ErrScanAmbiguous) {
		t.Fatal("ambiguous scan", e)
	}
	if e := scan(c2); e != nil {
		t.Fatal("scan by collector", e)
	}
	// сегмент первой площадки выключен — адрес снова один на всю организацию, как раньше
	exec("UPDATE sources.discovery_networks SET active=false WHERE tenant_id=$1 AND network_id=$2", tenant, net[c1])
	if got := assets(); got[net[c2]] != known {
		t.Fatalf("agent of a site without its own segment not matched: %v", got)
	}
}
