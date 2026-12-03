//go:build integration

package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// ISSUES №159 (макеты 20–21): «Вход в ТАКТ» в карточке сотрудника — локальная учётка с разовым паролем (показан один
// раз, годится только для смены пароля), роль и запрет входа (сессии отменяются), сброс, завершение сессий; учётка
// AD с ролью от администратора входит с основного экрана; выбывший из каталога больше не входит.
func loginServer(t *testing.T, f *registryFixture) (*httptest.Server, func(def string, raw []byte)) {
	t.Helper()
	auth, err := access.NewHTTP(f.users, "https://ui.example", false)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	schemaRaw, err := os.ReadFile("../../contracts/c27-ownership.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(schemaRaw)))
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err = compiler.AddResource("urn:surveyscan:c27:ownership:1:0", doc); err != nil {
		t.Fatal(err)
	}
	return server, func(def string, raw []byte) {
		t.Helper()
		schema, err := compiler.Compile("urn:surveyscan:c27:ownership:1:0#/$defs/" + def)
		if err != nil {
			t.Fatal(err)
		}
		inst, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err, string(raw))
		}
		if err = schema.Validate(inst); err != nil {
			t.Fatalf("%s violates c27: %v %s", def, err, raw)
		}
	}
}

type subjectLoginBrief struct {
	Role           string  `json:"role"`
	Enabled        bool    `json:"enabled"`
	Source         string  `json:"auth_source"`
	LastLogin      *string `json:"last_login_at"`
	ChangeRequired bool    `json:"password_change_required"`
}

func (f *registryFixture) sql(t *testing.T, q string) string {
	t.Helper()
	var out string
	if err := f.pool.QueryRow(f.ctx, "SELECT ("+q+")::text").Scan(&out); err != nil {
		t.Fatal(q, err)
	}
	return out
}

func TestI159SubjectLocalLogin(t *testing.T) {
	f := registrySetup(t)
	server, valid := loginServer(t, f)
	adm := newBrowser(t, server)
	admCSRF := adm.login(t, "admin").CSRFToken
	call := func(b browser, csrf, method, path, body string, want int) []byte {
		t.Helper()
		code, raw, _ := b.request(t, method, path, body, csrf, "https://ui.example", nil)
		if code != want {
			t.Fatalf("%s %s: %d (want %d) %s", method, path, code, want, raw)
		}
		return raw
	}
	var subj struct {
		Subject struct {
			ID string `json:"subject_id"`
		} `json:"subject"`
	}
	_ = json.Unmarshal(call(adm, admCSRF, "POST", "/api/v1/subjects", `{"kind":"person","name":"Ершова Анна","contact":"ershova@example.test"}`, 201), &subj)
	sid := subj.Subject.ID
	// без входа: login = null
	raw := call(adm, admCSRF, "GET", "/api/v1/subjects/"+sid+"/login", "", 200)
	valid("SubjectLoginDetail", raw)
	if !strings.Contains(string(raw), `"login":null`) {
		t.Fatal("no login yet", string(raw))
	}
	user := "e" + strings.ReplaceAll(identifier.New()[:8], "-", "")
	call(adm, admCSRF, "POST", "/api/v1/subjects/"+sid+"/login", `{"kind":"directory","role":"viewer"}`, 422) // не из AD
	call(adm, admCSRF, "POST", "/api/v1/subjects/"+sid+"/login", fmt.Sprintf(`{"kind":"local","role":"requester","username":%q}`, user), 422)
	raw = call(adm, admCSRF, "POST", "/api/v1/subjects/"+sid+"/login", fmt.Sprintf(`{"kind":"local","role":"viewer","username":%q}`, user), 201)
	valid("SubjectLoginDetail", raw)
	var d app.SubjectLoginDetail
	_ = json.Unmarshal(raw, &d)
	if d.OneTimePassword == nil || len(*d.OneTimePassword) != 19 || d.Login == nil || !d.Login.ChangeRequired || d.Login.Role != "viewer" || d.Login.Source != "local" {
		t.Fatalf("local login: %s", raw)
	}
	otp := *d.OneTimePassword
	call(adm, admCSRF, "POST", "/api/v1/subjects/"+sid+"/login", fmt.Sprintf(`{"kind":"local","role":"viewer","username":%q}`, user), 409)
	// разовый пароль нигде не хранится открытым текстом и не попадает в аудит
	if n := f.sql(t, "SELECT (SELECT count(*) FROM audit.audit_events WHERE safe_metadata::text LIKE '%"+otp+"%')+(SELECT count(*) FROM access.security_events WHERE object_id::text LIKE '%"+otp+"%')"); n != "0" {
		t.Fatal("one-time password in audit")
	}
	// вход разовым паролем: только смена пароля
	emp := newBrowser(t, server)
	login := func(b browser, pw string, want int) access.Session {
		t.Helper()
		code, body, _ := b.request(t, "POST", "/api/v1/auth/sessions", fmt.Sprintf(`{"username":%q,"password":%q}`, user, pw), "", "https://ui.example", nil)
		if code != want {
			t.Fatalf("login %d (want %d) %s", code, want, body)
		}
		var s access.Session
		_ = json.Unmarshal(body, &s)
		return s
	}
	s := login(emp, otp, 201)
	if len(s.Roles) != 1 || s.Roles[0] != "password_change" {
		t.Fatalf("one-time password session must only allow a password change: %+v", s)
	}
	call(emp, s.CSRFToken, "GET", "/api/v1/assets", "", 403)
	call(emp, s.CSRFToken, "POST", "/api/v1/auth/password", `{"current_password":"wrong-wrong-wrong","new_password":"новый пароль сотрудника 2026"}`, 422)
	call(emp, s.CSRFToken, "POST", "/api/v1/auth/password", fmt.Sprintf(`{"current_password":%q,"new_password":"short"}`, otp), 422)
	var after access.Session
	_ = json.Unmarshal(call(emp, s.CSRFToken, "POST", "/api/v1/auth/password", fmt.Sprintf(`{"current_password":%q,"new_password":"новый пароль сотрудника 2026"}`, otp), 200), &after)
	if len(after.Roles) != 1 || after.Roles[0] != "viewer" {
		t.Fatalf("after change: %+v", after)
	}
	call(emp, s.CSRFToken, "GET", "/api/v1/assets", "", 200) // та же сессия продолжает работу
	login(newBrowser(t, server), otp, 401)                   // разовый больше не годится
	login(newBrowser(t, server), "новый пароль сотрудника 2026", 201)
	// список «Оргструктуры»: роль и источник входа
	var list struct {
		Items []struct {
			ID    string             `json:"subject_id"`
			Login *subjectLoginBrief `json:"login"`
		} `json:"items"`
	}
	raw = call(adm, admCSRF, "GET", "/api/v1/subjects?kind=person&limit=200", "", 200)
	_ = json.Unmarshal(raw, &list)
	found := false
	for _, x := range list.Items {
		if x.ID == sid {
			found = x.Login != nil && x.Login.Role == "viewer" && x.Login.Source == "local" && !x.Login.ChangeRequired && x.Login.LastLogin != nil
		}
	}
	if !found {
		t.Fatalf("subject list must show the login: %s", raw)
	}
	// роль и запрет входа: сессии отменяются (ревизия)
	_ = json.Unmarshal(call(adm, admCSRF, "GET", "/api/v1/subjects/"+sid+"/login", "", 200), &d)
	call(adm, admCSRF, "PATCH", "/api/v1/subjects/"+sid+"/login", `{"revision":"1","role":"operator","enabled":true}`, 412)
	_ = json.Unmarshal(call(adm, admCSRF, "PATCH", "/api/v1/subjects/"+sid+"/login", fmt.Sprintf(`{"revision":%q,"role":"operator","enabled":false}`, d.Login.Revision), 200), &d)
	if d.Login.Role != "operator" || d.Login.Enabled {
		t.Fatalf("patch: %+v", d.Login)
	}
	call(emp, s.CSRFToken, "GET", "/api/v1/assets", "", 401)
	login(newBrowser(t, server), "новый пароль сотрудника 2026", 401)
	_ = json.Unmarshal(call(adm, admCSRF, "PATCH", "/api/v1/subjects/"+sid+"/login", fmt.Sprintf(`{"revision":%q,"role":"operator","enabled":true}`, d.Login.Revision), 200), &d)
	// сброс: новый разовый, прежний пароль не годится
	raw = call(adm, admCSRF, "POST", "/api/v1/subjects/"+sid+"/login/password-reset", `{}`, 200)
	valid("SubjectLoginDetail", raw)
	_ = json.Unmarshal(raw, &d)
	if d.OneTimePassword == nil || *d.OneTimePassword == otp || !d.Login.ChangeRequired {
		t.Fatalf("reset: %s", raw)
	}
	login(newBrowser(t, server), "новый пароль сотрудника 2026", 401)
	e2 := newBrowser(t, server)
	s2 := login(e2, *d.OneTimePassword, 201)
	raw = call(adm, admCSRF, "POST", "/api/v1/subjects/"+sid+"/login/sessions-end", `{}`, 200)
	_ = json.Unmarshal(raw, &d)
	if d.SessionsEnded < 1 {
		t.Fatalf("sessions end: %s", raw)
	}
	call(e2, s2.CSRFToken, "POST", "/api/v1/auth/password", `{"current_password":"x","new_password":"другой пароль сотрудника 2026"}`, 401)
	// оператор не управляет входом
	if err := f.users.Provision(f.ctx, false, tenant, "", "op159", password, "operator"); err != nil {
		t.Fatal(err)
	}
	op := newBrowser(t, server)
	opCSRF := op.login(t, "op159").CSRFToken
	call(op, opCSRF, "GET", "/api/v1/subjects/"+sid+"/login", "", 403)
	call(op, opCSRF, "POST", "/api/v1/subjects/"+sid+"/login/password-reset", `{}`, 403)
}

// AD: роль даёт администратор, вход — с основного экрана паролем каталога; выбывший из каталога не входит.
func TestI159SubjectDirectoryLogin(t *testing.T) {
	ld := ldapEnv(t)
	f := registrySetup(t)
	base := "ou=i" + strings.ReplaceAll(identifier.New()[:8], "-", "") + "," + ld["BASE_DN"]
	ldapAdmin(t, ld, "ldapadd", "dn: "+base+"\nobjectClass: organizationalUnit\n\ndn: uid=aksenova,"+base+"\nobjectClass: inetOrgPerson\nuid: aksenova\ncn: Мария Аксенова\nsn: Аксенова\ndisplayName: Мария Аксенова\nmail: aksenova@example.test\nuserPassword: Takt-aksenova-1\n\n")
	t.Cleanup(func() { ldapAdmin(t, ld, "ldapdelete", base+"\n", "-r") })
	d, err := app.NewDirectorySync(app.DirectorySyncConfig{TenantID: tenant, URL: ld["URL"], BaseDN: base, BindDN: ld["BIND_DN"], PasswordFile: ld["PASSWORD_FILE"], CAFile: ld["CA_FILE"],
		UserFilter: "(objectClass=inetOrgPerson)", GroupFilter: "(objectClass=groupOfNames)", GUIDAttribute: "entryUUID", LoginAttribute: "uid", ChangedAttribute: "modifyTimestamp"})
	if err != nil {
		t.Fatal(err)
	}
	f.registry.Directory = d
	if _, err = f.registry.SyncDirectory(f.ctx, true); err != nil {
		t.Fatal(err)
	}
	sid := f.sql(t, "SELECT subject_id::text FROM responsibility.subjects WHERE tenant_id='"+tenant+"' AND directory_login='aksenova'")
	server, valid := loginServer(t, f)
	adm := newBrowser(t, server)
	admCSRF := adm.login(t, "admin").CSRFToken
	mainLogin := func(pw string, want int) access.Session {
		t.Helper()
		code, body, _ := newBrowser(t, server).request(t, "POST", "/api/v1/auth/sessions", fmt.Sprintf(`{"username":"AWM\\aksenova","password":%q}`, pw), "", "https://ui.example", nil)
		if code != want {
			t.Fatalf("main login %d (want %d) %s", code, want, body)
		}
		var s access.Session
		_ = json.Unmarshal(body, &s)
		return s
	}
	code, raw, _ := adm.request(t, "POST", "/api/v1/subjects/"+sid+"/login", `{"kind":"directory","role":"operator"}`, admCSRF, "https://ui.example", nil)
	if code != 201 {
		t.Fatalf("directory login: %d %s", code, raw)
	}
	valid("SubjectLoginDetail", raw)
	if strings.Contains(string(raw), `"one_time_password":"`) {
		t.Fatal("no password for an AD login")
	}
	mainLogin("wrong", 401)
	if s := mainLogin("Takt-aksenova-1", 201); len(s.Roles) != 1 || s.Roles[0] != "operator" {
		t.Fatalf("AD login with the role from the administrator: %+v", s)
	}
	// выбыл из каталога → вход прекращается
	ldapAdmin(t, ld, "ldapdelete", "uid=aksenova,"+base+"\n")
	if _, err = f.registry.SyncDirectory(f.ctx, true); err != nil {
		t.Fatal(err)
	}
	if f.sql(t, "SELECT enabled::text FROM access.users u JOIN responsibility.subjects s ON s.user_id=u.user_id WHERE s.subject_id='"+sid+"'") != "false" {
		t.Fatal("departed AD employee must lose the login")
	}
}
