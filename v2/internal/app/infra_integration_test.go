//go:build integration

package app_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/infra"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C55.03: помещение → стойка → хост и устройство по юнитам (пересечение и высота проверяются), дерево с цветом и
// кластерами C57, карточка стойки с «если отключится» (хост, ВМ на нём, системы), вывод только пустого, импорт CSV
// (создание, перенос, ошибки по строкам), права HTTP; ответы — по контракту c55-infra.
func TestC55InfraRacksImpactAndCSV(t *testing.T) {
	f := registrySetup(t)
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	f.ingest(t, f.observation("1"))
	var asset string
	if e := f.pool.QueryRow(ctx, "SELECT asset_uid::text FROM assets.assets WHERE tenant_id=$1 LIMIT 1", tenant).Scan(&asset); e != nil {
		t.Fatal(e)
	}
	system, env, comp, inst := identifier.New(), identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO cmdb.services(tenant_id,service_uid,name,criticality) VALUES($1,$2,'1С:ERP','high')", tenant, system)
	exec("INSERT INTO cmdb.environments(tenant_id,environment_id,service_uid,kind,name) VALUES($1,$2,$3,'prod','Прод')", tenant, env, system)
	exec("INSERT INTO cmdb.components(tenant_id,component_id,environment_id,name) VALUES($1,$2,$3,'Сервер приложений')", tenant, comp, env)
	exec("INSERT INTO cmdb.bindings(tenant_id,binding_id,component_id,asset_uid,status,is_primary,origin,actor_ref) VALUES($1,$2,$3,$4,'active',true,'manual','test')", tenant, identifier.New(), comp, asset)
	// хост — гипервизор KVM с одной ВМ (C57)
	exec("INSERT INTO cmdb.platform_instances(tenant_id,instance_id,platform,instance_key,name,source_id) VALUES($1,$2,'kvm','ssh:10.0.0.2:22:kvm','mvp',$3)", tenant, inst, sourceID)
	exec("INSERT INTO cmdb.platform_objects(tenant_id,instance_id,ref,kind,name,asset_uid,first_seen,last_seen) VALUES($1,$2,'host','host','mvp',$3,now(),now()),($1,$2,'vm:web','vm','t-web',NULL,now(),now())", tenant, inst, asset)
	exec("INSERT INTO cmdb.platform_relations(tenant_id,instance_id,from_ref,rel_type,to_ref,last_seen) VALUES($1,$2,'vm:web','runs_on','host',now())", tenant, inst)
	if _, e := f.registry.RecomputeRSMState(ctx, tenant); e != nil {
		t.Fatal(e)
	}
	if _, e := f.registry.RecomputeHostRegistry(ctx, tenant); e != nil {
		t.Fatal(e)
	}
	st := infra.Store{}
	var room, rack, storage infra.Object
	tx, _ := f.pool.Begin(ctx)
	h42 := 42
	var e error
	if room, e = st.Create(ctx, tx, tenant, "admin", "manual", infra.ObjectInput{Kind: "room", Name: "Машзал 2", SiteID: siteID}); e != nil {
		t.Fatal(e)
	}
	if rack, e = st.Create(ctx, tx, tenant, "admin", "manual", infra.ObjectInput{Kind: "rack", Name: "A04", SiteID: siteID, ParentID: &room.ID, HeightU: &h42}); e != nil {
		t.Fatal(e)
	}
	if storage, e = st.Create(ctx, tx, tenant, "admin", "manual", infra.ObjectInput{Kind: "storage", Name: "OceanStor 5310", SiteID: siteID, Model: "Huawei"}); e != nil {
		t.Fatal(e)
	}
	if _, e = st.Create(ctx, tx, tenant, "admin", "manual", infra.ObjectInput{Kind: "rack", Name: "a04", SiteID: siteID, ParentID: &room.ID, HeightU: &h42}); !errors.Is(e, domain.Conflict) {
		t.Fatal("duplicate rack name in a room", e)
	}
	tx.Rollback(ctx)
	tx, _ = f.pool.Begin(ctx)
	room, _ = st.Create(ctx, tx, tenant, "admin", "manual", infra.ObjectInput{Kind: "room", Name: "Машзал 2", SiteID: siteID})
	rack, _ = st.Create(ctx, tx, tenant, "admin", "manual", infra.ObjectInput{Kind: "rack", Name: "A04", SiteID: siteID, ParentID: &room.ID, HeightU: &h42})
	storage, _ = st.Create(ctx, tx, tenant, "admin", "manual", infra.ObjectInput{Kind: "storage", Name: "OceanStor 5310", SiteID: siteID, Model: "Huawei"})
	if _, e = st.Place(ctx, tx, tenant, "admin", rack.ID, infra.PlaceInput{ItemKind: "host", ItemID: asset, UnitFrom: 12, UnitTo: 13}); e != nil {
		t.Fatal(e)
	}
	if _, e = st.Place(ctx, tx, tenant, "admin", rack.ID, infra.PlaceInput{ItemKind: "object", ItemID: storage.ID, UnitFrom: 20, UnitTo: 23}); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []struct {
		in   infra.PlaceInput
		want error
	}{
		{infra.PlaceInput{ItemKind: "object", ItemID: storage.ID, UnitFrom: 13, UnitTo: 14}, domain.Conflict},
		{infra.PlaceInput{ItemKind: "object", ItemID: storage.ID, UnitFrom: 41, UnitTo: 43}, domain.Invalid},
		{infra.PlaceInput{ItemKind: "object", ItemID: room.ID, UnitFrom: 1, UnitTo: 1}, domain.Invalid},
	} {
		sp, _ := tx.Begin(ctx)
		if _, e = st.Place(ctx, sp, tenant, "admin", rack.ID, bad.in); !errors.Is(e, bad.want) {
			t.Fatalf("%+v: %v want %v", bad.in, e, bad.want)
		}
		sp.Rollback(ctx)
	}
	if e = tx.Commit(ctx); e != nil {
		t.Fatal(e)
	}
	tree, e := f.registry.InfraTree(ctx, f.identity, "", false)
	if e != nil {
		t.Fatal(e)
	}
	kinds := []string{}
	for _, n := range tree.Items {
		kinds = append(kinds, n.Kind+":"+n.Name)
	}
	got := strings.Join(kinds, " | ")
	if !strings.HasPrefix(got, "room:Машзал 2 | rack:A04 | storage:OceanStor 5310 | host:") || !strings.Contains(got, "platform:mvp") || tree.Items[3].Units != "U12–13" || tree.Items[3].Detail != "гипервизор · 1 ВМ" {
		t.Fatalf("tree: %s / %+v", got, tree.Items)
	}
	if tree.Items[1].Counts["host"] != 1 || tree.Items[1].Counts["vm"] != 1 || tree.Items[1].Color == "grey" {
		t.Fatalf("rack node %+v", tree.Items[1])
	}
	card, e := f.registry.InfraCard(ctx, f.identity, rack.ID)
	if e != nil || len(card.Units) != 2 || card.UsedU != 6 || card.RoomName == nil || *card.RoomName != "Машзал 2" || card.Impact.Physical != 1 || card.Impact.VMs != 1 ||
		card.Impact.Hosts != 2 || len(card.Impact.Systems) != 1 || card.Impact.Systems[0].Name != "1С:ERP" {
		t.Fatalf("rack card %+v %v", card, e)
	}
	roomCard, e := f.registry.InfraCard(ctx, f.identity, room.ID)
	if e != nil || len(roomCard.Racks) != 1 || roomCard.Impact.Physical != 1 {
		t.Fatalf("room card %+v %v", roomCard, e)
	}
	stCard, e := f.registry.InfraCard(ctx, f.identity, storage.ID)
	if e != nil || stCard.Rack == nil || stCard.Rack.Name != "A04" || stCard.Rack.UnitFrom != 20 {
		t.Fatalf("storage card %+v %v", stCard.Rack, e)
	}
	tx, _ = f.pool.Begin(ctx)
	if _, e = st.Update(ctx, tx, tenant, rack.ID, infra.ObjectPatch{Revision: rack.Revision, Retired: true}); !errors.Is(e, domain.Conflict) {
		t.Fatal("non-empty rack must not be retired", e)
	}
	tx.Rollback(ctx)
	// CSV: новая стойка B02 в том же помещении, хост по короткому имени переезжает, ИБП создаётся; ошибки по строкам
	var siteName string
	if e = f.pool.QueryRow(ctx, "SELECT name FROM scope.sites WHERE tenant_id=$1 AND site_id=$2", tenant, siteID).Scan(&siteName); e != nil {
		t.Fatal(e)
	}
	res, e := f.registry.InfraImport(ctx, f.identity, strings.ReplaceAll("site;room;rack;height_u;unit_from;unit_to;kind;name;model\n"+
		"Москва;Машзал 2;B02;42;5;5;host;host-one;\n"+
		"Москва;Машзал 2;B02;42;1;4;ups;APC SRT 6kVA;APC\n"+
		"Нет такой;Машзал 2;B02;42;7;7;host;host-one;\n"+
		"Москва;Машзал 2;B02;42;9;9;host;no-such-host;\n"+
		"Москва;Машзал 2;B02;42;3;3;switch;sw-1;\n", "Москва", siteName))
	if e != nil || res.Rows != 5 || res.Placed != 2 || res.Created != 2 || len(res.Errors) != 3 || res.Errors[0].Code != "SITE_NOT_FOUND" || res.Errors[1].Code != "HOST_NOT_FOUND" || res.Errors[2].Code != "UNITS_BUSY" {
		t.Fatalf("csv %+v %v", res, e)
	}
	card, _ = f.registry.InfraCard(ctx, f.identity, rack.ID)
	if card.Impact.Physical != 0 || len(card.Units) != 1 {
		t.Fatalf("host moved out of A04: %+v", card.Units)
	}
	// контракт и права HTTP
	c := jsonschema.NewCompiler()
	for _, file := range []string{"c55-metrics", "c55-infra"} {
		doc, _ := os.ReadFile("../../contracts/" + file + ".schema.json")
		d, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
		var head struct {
			ID string `json:"$id"`
		}
		_ = json.Unmarshal(doc, &head)
		if e := c.AddResource(head.ID, d); e != nil {
			t.Fatal(e)
		}
	}
	check := func(def string, raw []byte) {
		t.Helper()
		sch, err := c.Compile("urn:surveyscan:c55:infra:1:0#/$defs/" + def)
		if err != nil {
			t.Fatal(err)
		}
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err = sch.Validate(inst); err != nil {
			t.Fatalf("%s violates c55-infra: %v\n%s", def, err, raw)
		}
	}
	for _, u := range []struct{ name, role string }{{"op553", "operator"}, {"view553", "viewer"}} {
		if err := f.users.Provision(ctx, false, tenant, "", u.name, password, u.role); err != nil {
			t.Fatal(err)
		}
	}
	auth, _ := access.NewHTTP(f.users, "https://ui.example", false)
	handler, _ := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	as := func(user string) func(method, path, body string, want int, def string) []byte {
		b := newBrowser(t, server)
		session := b.login(t, user)
		return func(method, path, body string, want int, def string) []byte {
			t.Helper()
			code, raw, _ := b.request(t, method, path, body, session.CSRFToken, "https://ui.example", nil)
			if code != want {
				t.Fatalf("%s %s %s: want %d, got %d %s", method, path, user, want, code, raw)
			}
			if def != "" {
				check(def, raw)
			}
			return raw
		}
	}
	op, view := as("op553"), as("view553")
	view("GET", "/api/v1/infra/tree?problems=false", "", 200, "InfraTree")
	view("GET", "/api/v1/infra/tree?site="+siteID, "", 200, "InfraTree")
	view("GET", "/api/v1/infra/objects/"+rack.ID, "", 200, "InfraCard")
	view("POST", "/api/v1/infra/objects", `{"kind":"room","name":"Машзал 1","site_id":"`+siteID+`"}`, 403, "")
	var created infra.Object
	_ = json.Unmarshal(op("POST", "/api/v1/infra/objects", `{"kind":"rack","name":"A05","site_id":"`+siteID+`","parent_id":"`+room.ID+`","height_u":42}`, 201, "InfraObject"), &created)
	op("POST", "/api/v1/infra/objects", `{"kind":"rack","name":"A06","site_id":"`+siteID+`"}`, 422, "")
	var placed infra.Placement
	_ = json.Unmarshal(op("POST", "/api/v1/infra/objects/"+created.ID+"/placements", `{"item_kind":"host","item_id":"`+asset+`","unit_from":30,"unit_to":30}`, 201, "Placement"), &placed)
	op("POST", "/api/v1/infra/placements/"+placed.ID+"/remove", `{}`, 200, "")
	op("PATCH", "/api/v1/infra/objects/"+created.ID, `{"revision":"`+created.Revision+`","retired":true}`, 200, "InfraObject")
	op("POST", "/api/v1/infra/import", `{"csv":"site;rack;kind;name\n`+siteName+`;C01;;\n"}`, 200, "InfraImportResult")
}
