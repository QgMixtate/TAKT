//go:build integration

package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// rsmCaller — запросы с проверкой кода и схемы c54-rsm от имени пользователя.
func rsmCaller(t *testing.T, f *registryFixture, server *httptest.Server, user string) func(method, path, body string, want int, def string) []byte {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	raw, _ := os.ReadFile("../../contracts/c54-rsm.schema.json")
	d, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	id := d.(map[string]any)["$id"].(string)
	if e := c.AddResource(id, d); e != nil {
		t.Fatal(e)
	}
	b := newBrowser(t, server)
	session := b.login(t, user)
	return func(method, path, body string, want int, def string) []byte {
		t.Helper()
		code, raw, _ := b.request(t, method, path, body, session.CSRFToken, "https://ui.example", nil)
		if code != want {
			t.Fatalf("%s %s %s %s: want %d, got %d %.300s", method, path, body, user, want, code, raw)
		}
		if def != "" {
			sch, e := c.Compile(id + "#/$defs/" + def)
			if e != nil {
				t.Fatal(e)
			}
			inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if e = sch.Validate(inst); e != nil {
				t.Fatalf("%s: %v\n%s", def, e, raw)
			}
		}
		return raw
	}
}

// bareHost — хост с именем и резервным ответственным площадки, без сбора.
func bareHost(t *testing.T, f *registryFixture, name string) string {
	t.Helper()
	uid := identifier.New()
	tx, e := f.pool.Begin(f.ctx)
	if e != nil {
		t.Fatal(e)
	}
	defer tx.Rollback(f.ctx)
	for _, x := range []struct {
		sql  string
		args []any
	}{
		{"ALTER TABLE assets.assets DISABLE TRIGGER USER", nil},
		{"ALTER TABLE assets.asset_business_fields DISABLE TRIGGER USER", nil},
		{"INSERT INTO assets.assets(tenant_id,asset_uid,site_id,scope_id) VALUES($1,$2,$3,$4)", []any{tenant, uid, siteID, scopeID}},
		{"INSERT INTO assets.asset_business_fields(tenant_id,asset_uid,display_name) VALUES($1,$2,$3)", []any{tenant, uid, name}},
		{"INSERT INTO responsibility.responsibility_assignments(tenant_id,assignment_id,asset_uid,subject_id,role,reason_code,actor_ref) VALUES($1,$2,$3,'00000000-0000-4000-8000-000000000002','accountable','fallback','test')", []any{tenant, identifier.New(), uid}},
		{"ALTER TABLE assets.assets ENABLE TRIGGER USER", nil},
		{"ALTER TABLE assets.asset_business_fields ENABLE TRIGGER USER", nil},
	} {
		if _, e = tx.Exec(f.ctx, x.sql, x.args...); e != nil {
			t.Fatal(x.sql, e)
		}
	}
	if e = tx.Commit(f.ctx); e != nil {
		t.Fatal(e)
	}
	return uid
}

// Макет 34: справочник полей (права, повтор имени, правка без потери значений), значения на хосте и системе
// (уникальность, список, дата, сотрудник), фильтр и столбцы выгрузки, слияние хостов, удаление.
func TestAssetFields(t *testing.T) {
	f := registrySetup(t)
	uid, other := bareHost(t, f, "web-1"), bareHost(t, f, "web-2")
	for _, u := range []struct{ name, role string }{{"adm34", "admin"}, {"op34", "operator"}} {
		if e := f.users.Provision(f.ctx, false, tenant, "", u.name, password, u.role); e != nil {
			t.Fatal(e)
		}
	}
	auth, _ := access.NewHTTP(f.users, "https://ui.example", false)
	handler, _ := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	admin, op := rsmCaller(t, f, server, "adm34"), rsmCaller(t, f, server, "op34")

	const base = "/api/v1/asset-fields"
	field := func(name, kind, rest string) string {
		return `{"name":"` + name + `","kind":"` + kind + `",` + rest + `}`
	}
	const plain = `"unique":false,"options":[],"objects":["host"],"in_filters":true,"required":false`
	op("POST", base, field("Проект", "text", plain), 403, "")
	admin("POST", base, field("Проект", "list", plain), 422, "") // список без значений
	admin("POST", base, field("Договор", "contract", plain), 422, "")
	var list app.AssetFieldList
	add := func(name, kind, rest string) cmdb.AssetField {
		t.Helper()
		_ = json.Unmarshal(admin("POST", base, field(name, kind, rest), 200, "AssetFieldList"), &list)
		for _, x := range list.Items {
			if x.Name == name {
				return x
			}
		}
		t.Fatal("field is not in the list", name)
		return cmdb.AssetField{}
	}
	project := add("Проект", "list", `"unique":false,"options":["VDI","ЦОД-2"],"objects":["host","system"],"in_filters":true,"required":false`)
	inv := add("Инвентарный номер", "text", `"unique":true,"options":[],"objects":["host"],"in_filters":true,"required":false`)
	day := add("Ввод", "date", `"unique":false,"options":[],"objects":["host"],"in_filters":false,"required":false`)
	person := add("МОЛ", "person", plain)
	if raw := admin("POST", base, field("проект", "text", plain), 409, ""); !strings.Contains(string(raw), "FIELD_NAME_TAKEN") {
		t.Fatal(string(raw))
	}

	host := base + "/objects/host/" + uid
	set := func(field, value string) string { return `{"values":{"` + field + `":"` + value + `"}}` }
	op("PUT", host, set(project.ID, "другое"), 422, "")
	op("PUT", host, set(day.ID, "2026-02-30"), 422, "")
	op("PUT", host, set(person.ID, identifier.New()), 422, "")
	op("PUT", base+"/objects/host/"+identifier.New(), set(project.ID, "VDI"), 404, "")
	op("PUT", host, set(project.ID, "VDI"), 200, "ObjectFieldValues")
	op("PUT", host, set(inv.ID, "ИНВ-001"), 200, "ObjectFieldValues")
	op("PUT", host, set(day.ID, "2026-02-28"), 200, "ObjectFieldValues")
	op("GET", host, "", 200, "ObjectFieldValues")

	// второй хост: занятый номер (без учёта регистра) отклоняется; слияние переносит только пустые у целевого
	if raw := op("PUT", base+"/objects/host/"+other, set(inv.ID, "инв-001"), 409, ""); !strings.Contains(string(raw), "FIELD_VALUE_TAKEN") {
		t.Fatal(string(raw))
	}
	if _, e := f.registry.RecomputeHostRegistry(f.ctx, tenant); e != nil {
		t.Fatal(e)
	}
	hosts := func(filter string) int {
		t.Helper()
		var p app.HostRegistryPage
		_ = json.Unmarshal(op("GET", "/api/v1/hosts?fields="+url.QueryEscape(filter), "", 200, "HostRegistryPage"), &p)
		return p.Total
	}
	all := hosts(`{}`)
	for filter, want := range map[string]int{
		`{"` + project.ID + `":"VDI"}`:                         1,
		`{"` + project.ID + `":"ЦОД-2"}`:                       0,
		`{"` + project.ID + `":""}`:                            all - 1,
		`{"` + inv.ID + `":"нв-0","` + project.ID + `":"VDI"}`: 1, // текст — по части, условия вместе
		`{"` + identifier.New() + `":""}`:                      0, // поле удалили — не «все хосты»
	} {
		if n := hosts(filter); n != want {
			t.Fatalf("filter %s: %d, want %d", filter, n, want)
		}
	}
	op("GET", "/api/v1/hosts?fields=evil", "", 422, "")
	if raw := string(op("GET", "/api/v1/hosts/facets?field="+project.ID, "", 200, "HostFacets")); !strings.Contains(raw, `{"value":"VDI","label":"","count":1}`) {
		t.Fatal(raw)
	}
	op("GET", "/api/v1/hosts/coverage?fields="+url.QueryEscape(`{"`+project.ID+`":"VDI"}`), "", 200, "HostCoverage")
	csv := string(op("GET", "/api/v1/hosts.csv", "", 200, ""))
	if head := strings.SplitN(csv, "\n", 2)[0]; !strings.HasSuffix(head, "asset_uid;Инвентарный номер;МОЛ;Проект") || !strings.Contains(csv, ";ИНВ-001;;VDI") {
		t.Fatal(csv)
	}

	// системы
	var svc struct {
		UID string `json:"service_uid"`
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/services", `{"name":"Портал"}`, 201, ""), &svc)
	op("PUT", base+"/objects/system/"+svc.UID, set(inv.ID, "x"), 422, "") // поле только для хостов
	op("PUT", base+"/objects/system/"+svc.UID, set(project.ID, "ЦОД-2"), 200, "ObjectFieldValues")
	if raw := string(op("GET", "/api/v1/rsm/systems?fields="+url.QueryEscape(`{"`+project.ID+`":"ЦОД-2"}`), "", 200, "SystemPage")); strings.Count(raw, `"service_uid"`) != 1 {
		t.Fatal(raw)
	}

	// правка: значение в ходу и тип с данными не теряются
	put := func(rev, name, kind, rest string, want int) string {
		t.Helper()
		return string(admin("PUT", base+"/"+project.ID, `{"revision":"`+rev+`",`+field(name, kind, rest)[1:], want, ""))
	}
	const both = `"objects":["host","system"],"in_filters":true,"required":false`
	if raw := put("1", "Проект", "list", `"unique":false,"options":["VDI"],`+both, 409); !strings.Contains(raw, "FIELD_VALUE_IN_USE") {
		t.Fatal(raw)
	}
	if raw := put("1", "Проект", "text", `"unique":false,"options":[],`+both, 409); !strings.Contains(raw, "FIELD_HAS_VALUES") {
		t.Fatal(raw)
	}
	put("1", "Проекты", "list", `"unique":false,"options":["VDI","ЦОД-2","Новый"],`+both, 200)
	put("1", "Проект", "list", `"unique":false,"options":["VDI","ЦОД-2"],`+both, 412)

	// слияние: у целевого пусто — значение переходит, номер не задваивается
	if _, e := f.registry.MergeAssets(f.ctx, f.identity, app.MergeRequest{Target: other, Absorbed: uid}); e != nil {
		t.Fatal(e)
	}
	if raw := string(op("GET", base+"/objects/host/"+other, "", 200, "ObjectFieldValues")); !strings.Contains(raw, "ИНВ-001") || !strings.Contains(raw, "VDI") {
		t.Fatal(raw)
	}
	admin("DELETE", base+"/"+inv.ID+"?revision=9", "", 412, "")
	op("DELETE", base+"/"+inv.ID+"?revision=1", "", 403, "")
	_ = json.Unmarshal(admin("DELETE", base+"/"+inv.ID+"?revision=1", "", 200, "AssetFieldList"), &list)
	if len(list.Items) != 3 {
		t.Fatalf("%+v", list)
	}
}
