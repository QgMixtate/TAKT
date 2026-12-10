//go:build integration

package app_test

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/scope"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.01 (ISSUES №156): площадки из Web — список видят все, создаёт/меняет/удаляет только администратор; новая
// площадка получает одну сетевую область (иначе collector не зарегистрировать); имя уникально без учёта регистра;
// резервная команда — действующая команда; удалить можно только пустую; изменения — в аудите; ответы — по c58-sites.
func TestC58SitesAdmin(t *testing.T) {
	f := registrySetup(t)
	ctx := f.ctx
	doc, _ := os.ReadFile("../../contracts/c58-sites.schema.json")
	d, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
	c := jsonschema.NewCompiler()
	if e := c.AddResource("urn:surveyscan:c58:sites:1:0", d); e != nil {
		t.Fatal(e)
	}
	check := func(def string, raw []byte) {
		t.Helper()
		sch, err := c.Compile("urn:surveyscan:c58:sites:1:0#/$defs/" + def)
		if err != nil {
			t.Fatal(err)
		}
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err = sch.Validate(inst); err != nil {
			t.Fatalf("%s violates c58-sites: %v\n%s", def, err, raw)
		}
	}
	for _, u := range []struct{ name, role string }{{"op581", "operator"}, {"view581", "viewer"}} {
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
	admin, op, view := as("admin"), as("op581"), as("view581")
	team := "00000000-0000-4000-8000-000000000002"

	var list app.SiteList
	_ = json.Unmarshal(view("GET", "/api/v1/sites", "", 200, "SiteList"), &list)
	if len(list.Items) != 1 || list.Items[0].ID != siteID || list.Items[0].Agents != 0 {
		t.Fatalf("initial sites %+v", list)
	}
	body := `{"name":"Филиал Казань","fallback_subject_id":"` + team + `"}`
	view("POST", "/api/v1/sites", body, 403, "")
	op("POST", "/api/v1/sites", body, 403, "")
	var kazan scope.Site
	_ = json.Unmarshal(admin("POST", "/api/v1/sites", body, 201, "Site"), &kazan)
	if kazan.Name != "Филиал Казань" || kazan.FallbackID != team || kazan.Fallback == "" || kazan.Revision != "1" {
		t.Fatalf("created %+v", kazan)
	}
	var scopes int
	if e := f.pool.QueryRow(ctx, "SELECT count(*) FROM scope.network_scopes WHERE tenant_id=$1 AND site_id=$2", tenant, kazan.ID).Scan(&scopes); e != nil || scopes != 1 {
		t.Fatalf("network scopes of new site: %d %v", scopes, e)
	}
	admin("POST", "/api/v1/sites", `{"name":"  филиал казань ","fallback_subject_id":"`+team+`"}`, 409, "")
	admin("POST", "/api/v1/sites", `{"name":"Склад","fallback_subject_id":"`+identifier.New()+`"}`, 422, "")
	admin("POST", "/api/v1/sites", `{"name":"","fallback_subject_id":"`+team+`"}`, 422, "")
	admin("POST", "/api/v1/sites", `{"name":"Склад","fallback_subject_id":"`+team+`","extra":1}`, 400, "")

	var renamed scope.Site
	_ = json.Unmarshal(admin("PATCH", "/api/v1/sites/"+kazan.ID, `{"revision":"1","name":"Казань"}`, 200, "Site"), &renamed)
	if renamed.Name != "Казань" || renamed.Revision != "2" {
		t.Fatalf("renamed %+v", renamed)
	}
	admin("PATCH", "/api/v1/sites/"+kazan.ID, `{"revision":"1","name":"Казань-2"}`, 412, "")
	op("PATCH", "/api/v1/sites/"+kazan.ID, `{"revision":"2","name":"Казань-2"}`, 403, "")
	admin("PATCH", "/api/v1/sites/"+kazan.ID, `{"revision":"2"}`, 422, "")
	admin("PATCH", "/api/v1/sites/"+identifier.New(), `{"revision":"1","name":"Нет"}`, 404, "")
	_ = json.Unmarshal(view("GET", "/api/v1/sites", "", 200, "SiteList"), &list)
	if len(list.Items) != 2 || list.Total != 2 || list.Items[1].ID != kazan.ID || list.Items[1].Name != "Казань" {
		t.Fatalf("sites after rename %+v", list)
	}
	// фильтры, сортировка, страницы
	_ = json.Unmarshal(view("GET", "/api/v1/sites?q=%D0%BA%D0%B0%D0%B7&has=deletable", "", 200, "SiteList"), &list)
	if list.Total != 1 || list.Items[0].ID != kazan.ID || len(list.Items[0].Blockers) != 0 {
		t.Fatalf("filter q+deletable %+v", list)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/sites?sort=name&order=desc&limit=1", "", 200, "SiteList"), &list)
	if list.Total != 2 || len(list.Items) != 1 || list.Items[0].ID != kazan.ID {
		t.Fatalf("sort desc + limit %+v", list)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/sites?has=empty&fallback="+team+"&offset=5", "", 200, "SiteList"), &list)
	if list.Total == 0 || len(list.Items) != 0 {
		t.Fatalf("offset past end %+v", list)
	}
	for _, bad := range []string{"has=nope", "sort=nope", "order=up", "limit=0", "fallback=x", "unknown=1"} {
		view("GET", "/api/v1/sites?"+bad, "", 400, "")
	}

	// непустая площадка (источник и активы) не удаляется; пустая — удаляется вместе с сетевой областью
	var refused struct {
		Message string   `json:"message"`
		Details []string `json:"details"`
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/sites/"+siteID+"/delete", `{"revision":"1"}`, 409, "SiteNotEmpty"), &refused)
	if len(refused.Details) == 0 || !strings.Contains(refused.Message, "нельзя удалить") {
		t.Fatalf("not-empty explanation %+v", refused)
	}
	op("POST", "/api/v1/sites/"+kazan.ID+"/delete", `{"revision":"2"}`, 403, "")
	admin("POST", "/api/v1/sites/"+kazan.ID+"/delete", `{"revision":"1"}`, 412, "")
	admin("POST", "/api/v1/sites/"+kazan.ID+"/delete", `{"revision":"2"}`, 200, "")
	admin("POST", "/api/v1/sites/"+kazan.ID+"/delete", `{"revision":"2"}`, 404, "")
	if e := f.pool.QueryRow(ctx, "SELECT count(*) FROM scope.network_scopes WHERE tenant_id=$1 AND site_id=$2", tenant, kazan.ID).Scan(&scopes); e != nil || scopes != 0 {
		t.Fatalf("network scope left after delete: %d %v", scopes, e)
	}
	var audited int
	if e := f.pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND object_type='site' AND object_id=$2 AND action IN ('scope.site_created','scope.site_updated','scope.site_deleted')", tenant, kazan.ID).Scan(&audited); e != nil || audited != 3 {
		t.Fatalf("audit events %d %v", audited, e)
	}

	// C58.07 (макет 13): код и адрес, поиск по ним, точка состояния, системы и история площадки
	var spb scope.Site
	_ = json.Unmarshal(admin("POST", "/api/v1/sites", `{"name":"Офис СПб","fallback_subject_id":"`+team+`","code":"SPB-1","address":"Санкт-Петербург, Невский, 1"}`, 201, "Site"), &spb)
	if spb.Code != "SPB-1" || spb.Address != "Санкт-Петербург, Невский, 1" || spb.State != "unknown" || spb.Organization == "" {
		t.Fatalf("code/address/state %+v", spb)
	}
	admin("POST", "/api/v1/sites", `{"name":"Склад-2","fallback_subject_id":"`+team+`","address":"a\nb"}`, 422, "")
	_ = json.Unmarshal(admin("PATCH", "/api/v1/sites/"+spb.ID, `{"revision":"1","address":"СПб, Невский, 2"}`, 200, "Site"), &spb)
	if spb.Address != "СПб, Невский, 2" || spb.Code != "SPB-1" || spb.Revision != "2" {
		t.Fatalf("address patch %+v", spb)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/sites?q=%D0%BD%D0%B5%D0%B2%D1%81%D0%BA", "", 200, "SiteList"), &list)
	if list.Total != 1 || list.Items[0].ID != spb.ID {
		t.Fatalf("search by address %+v", list)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/sites?q=spb-1&state=unknown", "", 200, "SiteList"), &list)
	if list.Total != 1 || list.Items[0].ID != spb.ID {
		t.Fatalf("search by code + state %+v", list)
	}
	view("GET", "/api/v1/sites?state=nope", "", 400, "")
	// коллектор без связи — failure; системы площадки — по активным привязкам её хостов
	if _, e := f.pool.Exec(ctx, "INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id,last_contact_at) VALUES($1,$2,'collector',$3,'active',$4,now()-interval '3 hours')", tenant, identifier.New(), spb.ID, identifier.New()); e != nil {
		t.Fatal(e)
	}
	_ = json.Unmarshal(view("GET", "/api/v1/sites?state=failure", "", 200, "SiteList"), &list)
	if list.Total != 1 || list.Items[0].ID != spb.ID || list.Items[0].Offline != 1 || list.Items[0].OfflineSince == nil {
		t.Fatalf("offline collector → failure %+v", list)
	}
	var systems struct {
		Items []scope.SiteSystem `json:"items"`
		Total int                `json:"total"`
	}
	_ = json.Unmarshal(view("GET", "/api/v1/sites/"+spb.ID+"/systems", "", 200, "SiteSystemPage"), &systems)
	if systems.Total != 0 || len(systems.Items) != 0 {
		t.Fatalf("systems of empty site %+v", systems)
	}
	view("GET", "/api/v1/sites/"+identifier.New()+"/systems", "", 404, "")
	view("GET", "/api/v1/sites/"+spb.ID+"/systems?limit=501", "", 400, "")
	var history struct {
		Items []scope.SiteEvent `json:"items"`
		Total int               `json:"total"`
	}
	_ = json.Unmarshal(view("GET", "/api/v1/sites/"+spb.ID+"/history", "", 200, "SiteHistoryPage"), &history)
	if history.Total != 2 || history.Items[0].Action != "scope.site_updated" || history.Items[0].Actor != "admin" || history.Items[1].Action != "scope.site_created" {
		t.Fatalf("site history %+v", history)
	}

	// площадка, на которую ссылается только выведенный источник, — тоже «не пустая» (FK), транзакция не ломается
	var minsk scope.Site
	_ = json.Unmarshal(admin("POST", "/api/v1/sites", `{"name":"Минск","fallback_subject_id":"`+team+`"}`, 201, "Site"), &minsk)
	if _, e := f.pool.Exec(ctx, "INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'agent',$3,'revoked',$4)", tenant, identifier.New(), minsk.ID, identifier.New()); e != nil {
		t.Fatal(e)
	}
	_ = json.Unmarshal(admin("POST", "/api/v1/sites/"+minsk.ID+"/delete", `{"revision":"1"}`, 409, "SiteNotEmpty"), &refused)
	if len(refused.Details) != 1 || refused.Details[0] != "history" {
		t.Fatalf("retired source blocks deletion as history: %+v", refused)
	}
}
