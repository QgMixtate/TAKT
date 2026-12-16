//go:build integration

package app_test

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/responsibility"
)

// 16.12 (макет 55): «Оргструктура → Пользователи AD». Синхронизация запоминает всех людей каталога; в режиме
// people=selected в оргструктуру попадают только выбранные администратором, с командой и входом AD.
func TestDirectoryPeople(t *testing.T) {
	f := registrySetup(t)
	apply := func(d responsibility.Directory) {
		t.Helper()
		tx, err := f.pool.Begin(f.ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(f.ctx)
		if _, _, err = f.registry.Owners.SyncDirectory(f.ctx, tx, tenant, d, app.DirectoryActor); err == nil {
			err = tx.Commit(f.ctx)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	people := []responsibility.DirPerson{
		{GUID: "dp-1", Login: "dp.ivanov", Name: "Иванов Иван", Mail: "ivanov@corp.example", OU: "OU=ИТ,OU=Москва"},
		{GUID: "dp-2", Login: "dp.petrov", Name: "Петров Пётр", OU: "OU=ИТ,OU=Москва"},
		{GUID: "dp-3", Login: "dp.sidorova", Name: "Сидорова Анна", OU: "OU=Бухгалтерия"},
		{GUID: "dp-4", Login: "dp.off", Name: "Отключённый", OU: "OU=ИТ,OU=Москва", Disabled: true},
	}
	apply(responsibility.Directory{People: people, SelectedOnly: true})
	var n int
	if err := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM responsibility.subjects WHERE tenant_id=$1 AND external_id LIKE 'dp-%'", tenant).Scan(&n); err != nil || n != 0 {
		t.Fatal("selected mode must not create unselected people", n, err)
	}
	server, valid := loginServer(t, f)
	adm := newBrowser(t, server)
	csrf := adm.login(t, "admin").CSRFToken
	call := func(method, path, body string, want int) []byte {
		t.Helper()
		code, raw, _ := adm.request(t, method, path, body, csrf, "https://ui.example", nil)
		if code != want {
			t.Fatalf("%s %s: %d (want %d) %s", method, path, code, want, raw)
		}
		return raw
	}
	var page app.DirectoryPeoplePage
	get := func(q string) {
		t.Helper()
		raw := call("GET", "/api/v1/directory/people"+q, "", 200)
		valid("DirectoryPeoplePage", raw)
		page = app.DirectoryPeoplePage{}
		_ = json.Unmarshal(raw, &page)
	}
	get("")
	if page.Totals["all"] != 4 || page.Totals["not_added"] != 3 || page.Totals["disabled"] != 1 || page.Total != 4 || len(page.OUs) != 2 {
		t.Fatalf("totals: %+v", page)
	}
	get("?state=not_added&ou=OU%3D%D0%98%D0%A2%2COU%3D%D0%9C%D0%BE%D1%81%D0%BA%D0%B2%D0%B0")
	if page.Total != 2 || page.Items[0].Name != "Иванов Иван" || page.Items[0].OU != "OU=ИТ,OU=Москва" {
		t.Fatalf("filter: %+v", page)
	}
	get("?q=sidorova")
	if page.Total != 1 || page.Items[0].ExternalID != "dp-3" {
		t.Fatalf("search: %+v", page)
	}
	call("GET", "/api/v1/directory/people?state=bad", "", 400)
	// команда — локальная
	team := "Команда ИТ " + fmt.Sprint(n)
	contact := "it@corp.example"
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	ts, err := f.registry.Owners.CreateSubject(f.ctx, tx, tenant, responsibility.SubjectInput{Kind: "team", Name: &team, Contact: &contact})
	if err == nil {
		err = tx.Commit(f.ctx)
	}
	if err != nil {
		t.Fatal(err)
	}
	call("POST", "/api/v1/directory/people/add", `{"external_ids":["dp-4"]}`, 422)
	call("POST", "/api/v1/directory/people/add", `{"external_ids":["nope"]}`, 404)
	call("POST", "/api/v1/directory/people/add", `{"external_ids":[]}`, 422)
	raw := call("POST", "/api/v1/directory/people/add", fmt.Sprintf(`{"external_ids":["dp-1","dp-2"],"team_id":%q,"login_role":"viewer"}`, ts.ID), 200)
	valid("DirectoryPeopleAdded", raw)
	var added app.DirectoryPeopleAdded
	_ = json.Unmarshal(raw, &added)
	if added.Added != 2 || added.Logins != 2 {
		t.Fatalf("added: %s", raw)
	}
	get("?state=added")
	if page.Total != 2 || !page.Items[0].HasLogin || page.Items[0].SubjectID == nil || page.Totals["not_added"] != 1 {
		t.Fatalf("after add: %+v", page)
	}
	if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM responsibility.team_members WHERE tenant_id=$1 AND team_id=$2", tenant, ts.ID).Scan(&n); err != nil || n != 2 {
		t.Fatal("team members", n, err)
	}
	if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM access.users WHERE auth_source='directory' AND username IN ('ad.dp.ivanov','ad.dp.petrov') AND role='viewer'").Scan(&n); err != nil || n != 2 {
		t.Fatal("directory logins", n, err)
	}
	// повтор — без дублей
	call("POST", "/api/v1/directory/people/add", fmt.Sprintf(`{"external_ids":["dp-1"],"team_id":%q,"login_role":"viewer"}`, ts.ID), 200)
	// следующая полная синхронизация: выбранные остаются, невыбранные не заводятся, выбывшие из каталога удаляются из списка
	apply(responsibility.Directory{People: people[:2], SelectedOnly: true, Full: true})
	get("")
	if page.Totals["all"] != 2 || page.Totals["added"] != 2 {
		t.Fatalf("after full sync: %+v", page)
	}
	if err = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action='responsibility.directory_person_added'", tenant).Scan(&n); err != nil || n != 3 {
		t.Fatal("audit", n, err)
	}
}
