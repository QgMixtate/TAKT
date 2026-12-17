//go:build integration

package app_test

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// 16.12 (макет 56): «Оргструктура → Администраторы центра» — список, новый администратор с разовым паролем,
// сброс пароля, отключение (последнего — нельзя), завершение сессий, снятие прав; только для администратора.
func TestCenterAdmins(t *testing.T) {
	f := registrySetup(t)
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
	var page struct{ Items []app.CenterAdmin }
	raw := call("GET", "/api/v1/center-admins", "", 200)
	valid("CenterAdminPage", raw)
	_ = json.Unmarshal(raw, &page)
	var first *app.CenterAdmin
	for i := range page.Items {
		if page.Items[i].Username == "admin" {
			first = &page.Items[i]
		}
	}
	if first == nil || !first.Enabled || first.Sessions < 1 {
		t.Fatalf("bootstrap admin in list: %s", raw)
	}
	// последнего включённого администратора отключить нельзя
	enabled := 0
	for _, a := range page.Items {
		if a.Enabled {
			enabled++
		}
	}
	if enabled == 1 {
		call("PATCH", "/api/v1/center-admins/"+first.UserID, fmt.Sprintf(`{"revision":%q,"enabled":false}`, first.Revision), 409)
	}
	user := "ba" + strings.ReplaceAll(identifier.New()[:8], "-", "")
	call("POST", "/api/v1/center-admins", fmt.Sprintf(`{"username":%q,"name":""}`, user), 422)
	call("POST", "/api/v1/center-admins", `{"username":"Bad Name!","name":"x"}`, 422)
	raw = call("POST", "/api/v1/center-admins", fmt.Sprintf(`{"username":%q,"name":"Резервный администратор"}`, user), 201)
	valid("CenterAdminResult", raw)
	var r app.CenterAdminResult
	_ = json.Unmarshal(raw, &r)
	if r.OneTimePassword == nil || r.Admin == nil || !r.Admin.ChangeRequired || r.Admin.Name == nil || *r.Admin.Name != "Резервный администратор" || r.Admin.Source != "local" || r.Admin.CreatedAt == nil {
		t.Fatalf("created: %s", raw)
	}
	otp := *r.OneTimePassword
	call("POST", "/api/v1/center-admins", fmt.Sprintf(`{"username":%q,"name":"x"}`, user), 409)
	// разовым паролем — только смена пароля, после неё обычный вход администратором
	nb := newBrowser(t, server)
	next := "Backup-admin-password-16"
	code, body, _ := nb.request(t, "POST", "/api/v1/auth/password-change", fmt.Sprintf(`{"username":%q,"current_password":%q,"new_password":%q}`, user, otp, next), "", "https://ui.example", nil)
	if code != 201 && code != 200 {
		t.Fatalf("password change %d %s", code, body)
	}
	var s struct {
		CSRF  string   `json:"csrf_token"`
		Roles []string `json:"roles"`
	}
	_ = json.Unmarshal(body, &s)
	if len(s.Roles) == 0 || s.Roles[0] != "admin" {
		t.Fatalf("new admin session: %s", body)
	}
	if code, body, _ = nb.request(t, "GET", "/api/v1/center-admins", "", s.CSRF, "https://ui.example", nil); code != 200 {
		t.Fatalf("new admin sees admins: %d %s", code, body)
	}
	id := r.Admin.UserID
	raw = call("GET", "/api/v1/center-admins", "", 200)
	if !strings.Contains(string(raw), `"username":"`+user+`"`) || strings.Contains(string(raw), otp) || strings.Contains(string(raw), next) {
		t.Fatal("list after change", string(raw))
	}
	_ = json.Unmarshal(raw, &page)
	for _, a := range page.Items {
		if a.UserID == id {
			if a.ChangeRequired || a.PasswordSetAt == nil || a.Sessions != 1 {
				t.Fatalf("after own password: %+v", a)
			}
			r.Admin = &a
		}
	}
	// сброс: новый разовый, сессии нового администратора отменяются
	raw = call("POST", "/api/v1/center-admins/"+id+"/password-reset", `{}`, 200)
	valid("CenterAdminResult", raw)
	_ = json.Unmarshal(raw, &r)
	if r.OneTimePassword == nil || *r.OneTimePassword == otp || !r.Admin.ChangeRequired || r.Admin.Sessions != 0 {
		t.Fatalf("reset: %s", raw)
	}
	if code, _, _ = nb.request(t, "GET", "/api/v1/center-admins", "", s.CSRF, "https://ui.example", nil); code != 401 {
		t.Fatalf("session after reset: %d", code)
	}
	// отключить (уже не последний), включить, снять права
	call("PATCH", "/api/v1/center-admins/"+id, `{"revision":"1","enabled":false}`, 412)
	_ = json.Unmarshal(call("PATCH", "/api/v1/center-admins/"+id, fmt.Sprintf(`{"revision":%q,"enabled":false}`, r.Admin.Revision), 200), &r)
	if r.Admin.Enabled || r.Admin.DisabledAt == nil {
		t.Fatalf("disabled: %+v", r.Admin)
	}
	_ = json.Unmarshal(call("POST", "/api/v1/center-admins/"+id+"/sessions-end", `{}`, 200), &r)
	raw = call("PATCH", "/api/v1/center-admins/"+id, fmt.Sprintf(`{"revision":%q,"enabled":true,"admin":false}`, r.Admin.Revision), 200)
	valid("CenterAdminResult", raw)
	// №195: учётка со снятыми правами видна (admin:false), её можно вернуть или удалить
	_ = json.Unmarshal(raw, &r)
	if r.Admin == nil || r.Admin.Admin || !r.Admin.Enabled {
		t.Fatal("revoked admin must stay listed as former", string(raw))
	}
	if !strings.Contains(string(call("GET", "/api/v1/center-admins", "", 200)), `"username":"`+user+`"`) {
		t.Fatal("former admin missing from list")
	}
	call("POST", "/api/v1/center-admins/"+id+"/password-reset", `{}`, 404)
	_ = json.Unmarshal(call("PATCH", "/api/v1/center-admins/"+id, fmt.Sprintf(`{"revision":%q,"enabled":true,"admin":true}`, r.Admin.Revision), 200), &r)
	if !r.Admin.Admin {
		t.Fatalf("restored: %+v", r.Admin)
	}
	call("DELETE", "/api/v1/center-admins/"+first.UserID+"?revision="+first.Revision, "", 422) // себя — нельзя
	call("DELETE", "/api/v1/center-admins/"+id+"?revision=1", "", 412)
	raw = call("DELETE", "/api/v1/center-admins/"+id+"?revision="+r.Admin.Revision, "", 200)
	valid("CenterAdminResult", raw)
	if !strings.Contains(string(raw), `"admin":null`) || strings.Contains(string(call("GET", "/api/v1/center-admins", "", 200)), `"user_id":"`+id+`"`) {
		t.Fatal("removed admin still listed", string(raw))
	}
	if n := f.sql(t, "SELECT count(*) FROM access.users WHERE user_id='"+id+"' AND NOT enabled AND role='viewer' AND removed_at IS NOT NULL AND username<>'"+user+"'"); n != "1" {
		t.Fatal("removed login state", n)
	}
	if code, _, _ = newBrowser(t, server).request(t, "POST", "/api/v1/auth/sessions", fmt.Sprintf(`{"username":%q,"password":%q}`, user, next), "", "https://ui.example", nil); code != 401 {
		t.Fatal("removed login signs in", code)
	}
	// логин свободен для новой учётки
	call("POST", "/api/v1/center-admins", fmt.Sprintf(`{"username":%q,"name":"Снова"}`, user), 201)
	call("DELETE", "/api/v1/center-admins/"+id+"?revision="+r.Admin.Revision, "", 404)
	call("POST", "/api/v1/center-admins/"+identifier.New()+"/sessions-end", `{}`, 404)
	// пароли не попадают в аудит; действия записаны
	if n := f.sql(t, "SELECT count(*) FROM audit.audit_events WHERE safe_metadata::text LIKE '%"+otp+"%'"); n != "0" {
		t.Fatal("password in audit")
	}
	for _, a := range []string{"access.center_admin_created", "access.center_admin_password_reset", "access.center_admin_changed", "access.center_admin_sessions_ended", "access.center_admin_revoked", "access.center_admin_restored", "access.center_admin_removed"} {
		if n := f.sql(t, "SELECT count(*) FROM audit.audit_events WHERE action='"+a+"' AND object_id='"+id+"'"); n != "1" {
			t.Fatal("audit", a, n)
		}
	}
	// не администратор — 403
	if err := f.users.Provision(f.ctx, false, tenant, "", "op56", password, "operator"); err != nil {
		t.Fatal(err)
	}
	op := newBrowser(t, server)
	opCSRF := op.login(t, "op56").CSRFToken
	if code, _, _ := op.request(t, "GET", "/api/v1/center-admins", "", opCSRF, "https://ui.example", nil); code != 403 {
		t.Fatal("operator lists admins", code)
	}
	if code, _, _ := op.request(t, "POST", "/api/v1/center-admins", `{"username":"x1","name":"x"}`, opCSRF, "https://ui.example", nil); code != 403 {
		t.Fatal("operator creates admin", code)
	}
}
