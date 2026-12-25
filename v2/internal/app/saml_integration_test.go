//go:build integration

package app_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

type samlSP struct{ md *saml.EntityDescriptor }

func (s samlSP) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return s.md, nil
}

// samlIDP — сервер входа вместо ADFS: свой ключ, поля ответа — адреса claim, как у ADFS.
func samlIDP(t *testing.T, md *saml.EntityDescriptor) *saml.IdentityProvider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ADFS Signing"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	at := func(s string) url.URL { u, _ := url.Parse(s); return *u }
	return &saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: at("https://adfs.example/trust"), SSOURL: at("https://adfs.example/adfs/ls/"), ServiceProviderProvider: samlSP{md}}
}

func samlAnswer(t *testing.T, idp *saml.IdentityProvider, location, upn string) string {
	t.Helper()
	r, err := saml.NewIdpAuthnRequest(idp, httptest.NewRequest("GET", location, nil))
	if err == nil {
		err = r.Validate()
	}
	if err != nil {
		t.Fatal(err)
	}
	s := &saml.Session{ID: identifier.New(), CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour), Index: "1", NameID: upn,
		CustomAttributes: []saml.Attribute{{Name: "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn", Values: []saml.AttributeValue{{Type: "xs:string", Value: upn}}}}}
	if err = (saml.DefaultAssertionMaker{}).MakeAssertion(r, s); err != nil {
		t.Fatal(err)
	}
	form, err := r.PostBinding()
	if err != nil {
		t.Fatal(err)
	}
	return url.Values{"SAMLResponse": {form.SAMLResponse}}.Encode()
}

// S9: настройка из метаданных, вход, портал без роли, отказы (чужая подпись, повтор, чужой браузер, другой домен,
// отключённая учётка), запрет пароля AD, проверка без сессии.
func TestSAMLLogin(t *testing.T) {
	ld := ldapEnv(t)
	f := registrySetup(t)
	base := "ou=s" + strings.ReplaceAll(identifier.New()[:8], "-", "") + "," + ld["BASE_DN"]
	seed := "dn: " + base + "\nobjectClass: organizationalUnit\n\n"
	for _, p := range [][2]string{{"aksenova", "Аксенова Мария"}, {"gusev", "Гусев Павел"}, {"belov", "Белов Иван"}} {
		seed += fmt.Sprintf("dn: uid=%s,%s\nobjectClass: inetOrgPerson\nuid: %s\ncn: %s\nsn: %s\ndisplayName: %s\nmail: %s@mail.test\nuserPassword: Portal-%s-1\n\n", p[0], base, p[0], p[1], p[1], p[1], p[0], p[0])
	}
	ldapAdmin(t, ld, "ldapadd", seed)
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
	for _, role := range []string{"admin", "viewer"} {
		if err = f.users.Provision(f.ctx, false, tenant, "", "sso-"+role, password, role); err != nil {
			t.Fatal(err)
		}
	}
	auth, err := access.NewHTTP(f.users, "https://ui.example", false)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	fresh := func() browser {
		b := newBrowser(t, server)
		b.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return b
	}
	call := func(b browser, csrf, method, path, body string, want int) []byte {
		t.Helper()
		code, raw, _ := b.request(t, method, path, body, csrf, "https://ui.example", nil)
		if code != want {
			t.Fatalf("%s %s: %d (want %d) %s", method, path, code, want, raw)
		}
		return raw
	}
	resp, err := server.Client().Get(server.URL + "/saml")
	if err != nil {
		t.Fatal(err)
	}
	var md saml.EntityDescriptor
	err = xml.NewDecoder(resp.Body).Decode(&md)
	resp.Body.Close()
	if err != nil || md.EntityID != "https://ui.example/saml" {
		t.Fatal("sp metadata", err, md.EntityID)
	}
	idp := samlIDP(t, &md)
	idpXML, _ := xml.Marshal(idp.Metadata())
	if _, err = samlsp.ParseMetadata(idpXML); err != nil {
		t.Fatal(err)
	}

	admin, viewer := fresh(), fresh()
	root := admin.login(t, "sso-admin")
	csrf, viewerCSRF := root.CSRFToken, viewer.login(t, "sso-viewer").CSRFToken
	var got app.SSOServer
	body, _ := json.Marshal(map[string]string{"xml": string(idpXML)})
	_ = json.Unmarshal(call(admin, csrf, "POST", "/api/v1/sso/metadata", string(body), 200), &got)
	call(admin, csrf, "POST", "/api/v1/sso/metadata", `{"xml":"<html/>"}`, 422)
	call(admin, csrf, "POST", "/api/v1/sso/metadata", `{"url":"http://adfs.example/x"}`, 422) // только https
	settings := access.SAMLSettings{Title: "corp.local", EntityID: got.EntityID, SSOURL: got.SSOURL, Certificates: got.Certificates, ResponseField: "upn", EmployeeField: "login", NoRole: "deny"}
	revision := ""
	save := func(enabled bool) {
		t.Helper()
		body, _ := json.Marshal(app.SSOUpdate{Revision: revision, Enabled: enabled, Settings: settings})
		var v app.SSOView
		_ = json.Unmarshal(call(admin, csrf, "PUT", "/api/v1/sso", string(body), 200), &v)
		revision = *v.Revision
	}
	methods := func(want string) {
		t.Helper()
		if raw := strings.TrimSpace(string(call(fresh(), "", "GET", "/api/v1/auth/methods", "", 200))); raw != want {
			t.Fatalf("methods %s, want %s", raw, want)
		}
	}
	save(false)
	methods(`{"sso":null,"ad_password":true}`)
	if _, _, h := fresh().request(t, "GET", "/saml/login", "", "", "", nil); h.Get("Location") != "/?sso=failed" {
		t.Fatal("switched off sso must not start", h.Get("Location"))
	}
	call(viewer, viewerCSRF, "GET", "/api/v1/sso", "", 403)
	stale, _ := json.Marshal(app.SSOUpdate{Revision: "77", Enabled: true, Settings: settings})
	call(admin, csrf, "PUT", "/api/v1/sso", string(stale), 412)

	start := func(b browser) string {
		t.Helper()
		code, _, h := b.request(t, "GET", "/saml/login", "", "", "", nil)
		if cookie := h.Get("Set-Cookie"); code != 303 || !strings.HasPrefix(h.Get("Location"), "https://adfs.example/adfs/ls/?") || !strings.Contains(cookie, "HttpOnly") || !strings.Contains(cookie, "SameSite=None") || !strings.Contains(cookie, "Secure") {
			t.Fatal("start", code, h)
		}
		return h.Get("Location")
	}
	post := func(b browser, form string) (string, string, http.Header) {
		t.Helper()
		_, raw, h := b.request(t, "POST", "/saml/acs", form, "", "https://adfs.example", map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
		return h.Get("Location"), string(raw), h
	}
	login := func(upn, want string) (browser, access.Session) {
		t.Helper()
		b := fresh()
		to, _, _ := post(b, samlAnswer(t, idp, start(b), upn))
		if to != want {
			t.Fatalf("%s → %s, want %s", upn, to, want)
		}
		var s access.Session
		code := 401
		if want == "/" {
			code = 200
		}
		_ = json.Unmarshal(call(b, "", "GET", "/api/v1/auth/session-restore", "", code), &s)
		return b, s
	}

	save(true)
	methods(`{"sso":"corp.local","ad_password":true}`)
	login("gusev@example.test", "/?sso=no_role")
	tx, err := f.pool.Begin(f.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(f.ctx)
	if _, err = f.users.CreateDirectoryLogin(f.ctx, tx, accessport.Identity{TenantID: tenant, UserID: root.UserID}, "aksenova", "operator"); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(f.ctx); err != nil {
		t.Fatal(err)
	}
	if _, s := login("Aksenova@example.test", "/"); len(s.Roles) != 1 || s.Roles[0] != "operator" {
		t.Fatalf("staff role %+v", s.Roles)
	}
	// тот же логин в чужом домене, без домена, неизвестный — не наш сотрудник
	for _, upn := range []string{"aksenova@partner.test", "aksenova", `CORP\aksenova`, "nobody@example.test", "*@example.test"} {
		login(upn, "/?sso=not_found")
	}
	// повтор ответа, чужой браузер, браузер без начатого входа
	b := fresh()
	form := samlAnswer(t, idp, start(b), "aksenova@example.test")
	other := fresh()
	start(other)
	if to, _, _ := post(other, form); to != "/?sso=failed" {
		t.Fatal("answer for another browser", to)
	}
	if to, _, _ := post(fresh(), form); to != "/?sso=expired" {
		t.Fatal("answer without a request", to)
	}
	acs, _ := url.Parse(server.URL + "/saml/acs")
	kept := b.client.Jar.Cookies(acs)
	if to, _, _ := post(b, form); to != "/" {
		t.Fatal("good answer", to)
	}
	b.client.Jar.SetCookies(acs, []*http.Cookie{{Name: kept[0].Name, Value: kept[0].Value, Path: "/saml", Secure: true}})
	if to, _, _ := post(b, form); to != "/?sso=failed" {
		t.Fatal("replayed answer", to)
	}
	// подписал другой ключ
	b = fresh()
	if to, _, h := post(b, samlAnswer(t, samlIDP(t, &md), start(b), "aksenova@example.test")); to != "/?sso=failed" || strings.Contains(strings.Join(h.Values("Set-Cookie"), ""), "surveyscan_session") {
		t.Fatal("foreign signature", to)
	}
	// по e-mail; без роли — портал; пароль AD закрыт
	settings.EmployeeField, settings.NoRole, settings.DenyADPassword = "email", "portal", true
	save(true)
	methods(`{"sso":"corp.local","ad_password":false}`)
	if _, s := login("gusev@mail.test", "/"); len(s.Roles) != 1 || s.Roles[0] != "requester" {
		t.Fatalf("portal role %+v", s.Roles)
	}
	call(fresh(), "", "POST", "/api/v1/auth/directory-sessions", `{"login":"gusev","password":"Portal-gusev-1"}`, 401)
	call(fresh(), "", "POST", "/api/v1/auth/sessions", `{"username":"aksenova","password":"Portal-aksenova-1"}`, 401)
	settings.DenyADPassword = false
	save(true)
	call(fresh(), "", "POST", "/api/v1/auth/directory-sessions", `{"login":"gusev","password":"Portal-gusev-1"}`, 201)
	// отключённая администратором учётка не входит и в портал
	if _, err = f.pool.Exec(f.ctx, "UPDATE access.users SET enabled=false WHERE auth_source='directory' AND username LIKE '%aksenova'"); err != nil {
		t.Fatal(err)
	}
	login("aksenova@mail.test", "/?sso=no_role")
	// проверка из «Интеграций»: результат страницей, сессия администратора не меняется, пробный ответ входа не даёт
	var test struct{ URL string }
	_ = json.Unmarshal(call(admin, csrf, "POST", "/api/v1/sso/test", "", 200), &test)
	to, page, h := post(admin, samlAnswer(t, idp, test.URL, "belov@mail.test"))
	if to != "" || !strings.Contains(page, "Вход возможен: Белов Иван — портал сотрудника") || strings.Contains(strings.Join(h.Values("Set-Cookie"), ""), "surveyscan_session") {
		t.Fatal("test login", to, page)
	}
	// ADFS сменил сертификат подписи: суточное обновление по адресу берёт новый; другой сервер по тому же адресу — нет
	next, answer := samlIDP(t, &md), []byte{}
	answer, _ = xml.Marshal(next.Metadata())
	mdServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(answer) }))
	defer mdServer.Close()
	refresh := func() *access.SAMLStored {
		t.Helper()
		if _, err = f.pool.Exec(f.ctx, "UPDATE access.saml_settings SET checked_at=now()-interval '2 days',settings=jsonb_set(settings,'{metadata_url}',to_jsonb($1::text))", mdServer.URL); err != nil {
			t.Fatal(err)
		}
		f.registry.RefreshSSO(f.ctx, func(string) {})
		stored, err := f.users.SAMLSettings(f.ctx, "")
		if err != nil || time.Since(stored.Checked) > time.Hour {
			t.Fatal("refresh", err, stored)
		}
		return stored
	}
	rolled := refresh()
	if rolled.Settings.Certificates[0] == got.Certificates[0] {
		t.Fatal("new signing certificate is not taken")
	}
	idp = next
	login("gusev@mail.test", "/")
	foreign := samlIDP(t, &md)
	foreign.MetadataURL.Host = "evil.example"
	answer, _ = xml.Marshal(foreign.Metadata())
	if refresh().Settings.Certificates[0] != rolled.Settings.Certificates[0] {
		t.Fatal("another server must not replace the certificate")
	}
	var view app.SSOView
	_ = json.Unmarshal(call(admin, csrf, "GET", "/api/v1/sso", "", 200), &view)
	if len(view.Logins) != 10 || view.Logins[0].Name != "Гусев Павел" || view.Logins[0].Result != "ok" || view.Logins[1].Name != "Белов Иван" || view.Logins[1].Result != "test" || view.Logins[2].Result != "no_role" || len(view.Periods) != 1 {
		t.Fatalf("view %+v", view)
	}
}
