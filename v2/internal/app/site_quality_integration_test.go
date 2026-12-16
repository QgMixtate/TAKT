//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/audit"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.11 (макет 25): «Качество данных» площадки — дубль по IP делает оба хоста некорректными, актуальность по сбору за
// 24 ч, заполненность сегмента: занято (присутствующие узлы), свободно, адреса без хоста в реестре.
func TestC58SiteQuality(t *testing.T) {
	f := registrySetup(t)
	if _, err := f.registry.ConfigureInventoryProtocol12(true); err != nil {
		t.Fatal(err)
	}
	ctx := f.ctx
	pm := &sources.MachineService{Pool: f.pool, Audit: audit.Store{}}
	host := func(name, ip string) string {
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
				o.Sections[i].Records = []map[string]any{{"name": "eth0", "addresses": []map[string]any{{"ip": ip, "prefix": 24}}}}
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
	a, b := host("q-app-01", "10.20.0.11"), host("q-app-02", "10.20.0.11")
	if a == b {
		t.Fatal("hosts merged")
	}
	if e := f.registry.RefreshHostRegistry(ctx, tenant, []string{a, b}); e != nil {
		t.Fatal(e)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	collector := identifier.New()
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'collector',$3,'active',$4)", tenant, collector, siteID, identifier.New())
	network := identifier.New()
	exec("INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes) VALUES($1,$2,$3,$4,'app-prod','10.20.0.0/24','{tcp}')", tenant, network, siteID, collector)
	for _, x := range [][2]string{{"10.20.0.11", "present"}, {"10.20.0.90", "present"}, {"10.20.0.91", "missing"}} {
		exec("INSERT INTO sources.discovery_hosts(tenant_id,network_id,ip,first_seen,last_seen,last_run_id,state) VALUES($1,$2,$3,now(),now(),$4,$5)", tenant, network, x[0], identifier.New(), x[1])
	}
	// №181: ответственный от резерва площадки (site_fallback) — «не назначен»; сегмент заполнен независимо от ответственного
	exec("UPDATE cmdb.host_registry SET accountable_id=$3,site_fallback=true,segment='app-prod' WHERE tenant_id=$1 AND asset_uid=$2", tenant, a, identifier.New())
	exec("UPDATE cmdb.host_registry SET accountable_id=$3,site_fallback=false,segment='' WHERE tenant_id=$1 AND asset_uid=$2", tenant, b, identifier.New())

	tx, e := f.pool.Begin(ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(ctx)
	all, e := f.registry.Scope.SitesQuality(ctx, tx, tenant, "")
	if e != nil {
		t.Fatal(e)
	}
	found := false
	for _, s := range all {
		if s.Site != siteID {
			continue
		}
		found = true
		if s.Hosts != 2 || s.Duplicates != 2 || s.Correctness == nil || *s.Correctness != 0 || s.Freshness == nil || *s.Freshness != 100 || s.Completeness == nil || len(s.Fields) != 5 {
			t.Fatalf("site quality %+v", s)
		}
		if s.Fields[1].Field != "accountable" || s.Fields[1].Filled != 1 || s.Fields[2].Field != "site_segment" || s.Fields[2].Filled != 1 {
			t.Fatalf("№181 accountable/segment %+v", s.Fields)
		}
		if s.Fields[0].Field != "system" || s.Fields[0].Total != 2 || s.Fields[0].Filled != 0 || s.Fields[4].Field != "criticality" || s.Fields[4].Total != 0 {
			t.Fatalf("fields %+v", s.Fields)
		}
	}
	if !found {
		t.Fatalf("site missing: %+v", all)
	}
	segs, e := f.registry.Scope.SegmentsFill(ctx, tx, tenant, siteID)
	if e != nil || len(segs) != 1 || segs[0].Capacity != 254 || segs[0].Used != 2 || segs[0].Free != 252 || segs[0].Unregistered != 1 {
		t.Fatalf("segments %+v %v", segs, e)
	}
	one, e := f.registry.Scope.SitesQuality(ctx, tx, tenant, siteID)
	if e != nil || len(one) != 1 {
		t.Fatal(one, e)
	}
	body, _ := json.Marshal(map[string]any{"site": one[0], "segments": segs})
	list, _ := json.Marshal(map[string]any{"items": all})
	raw, _ := os.ReadFile("../../contracts/c58-sites.schema.json")
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if e := compiler.AddResource("urn:surveyscan:c58:sites:1:0", doc); e != nil {
		t.Fatal(e)
	}
	for name, payload := range map[string][]byte{"SiteQualityDetail": body, "SiteQualityList": list} {
		schema, e := compiler.Compile("urn:surveyscan:c58:sites:1:0#/$defs/" + name)
		if e != nil {
			t.Fatal(e)
		}
		instance, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(payload)))
		if e := schema.Validate(instance); e != nil {
			t.Fatal(name, "violates its contract:", e)
		}
	}
}
