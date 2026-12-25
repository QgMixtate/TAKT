package app

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/go-ldap/ldap/v3"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/responsibility"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// S9 (макеты 79–80) — единый вход SAML 2.0 через сервер входа заказчика (ADFS). Подпись, срок, получателя и связь с
// запросом проверяет crewjam/saml; здесь — привязка к браузеру, повтор, сопоставление с сотрудником и роль.
// Сотрудника ищет служебная учётка в AD по полному имени входа: одинаковый логин в другом домене не подходит.

const (
	samlCookie      = "takt_sso"
	samlLoginTime   = 10 * time.Minute // от нажатия кнопки до возврата с сервера входа
	samlMetadataMax = 1 << 20
)

type SSOPeriod struct {
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
}

type SSOServer struct {
	EntityID     string      `json:"entity_id"`
	SSOURL       string      `json:"sso_url"`
	Certificates []string    `json:"certificates"`
	Periods      []SSOPeriod `json:"periods"` // в порядке certificates
}

type SSOView struct {
	Tenant   string               `json:"tenant_id"`
	Revision *string              `json:"revision"`
	Enabled  bool                 `json:"enabled"`
	Settings *access.SAMLSettings `json:"settings"`
	Periods  []SSOPeriod          `json:"periods"`
	SPEntity string               `json:"sp_entity_id"`
	SPACS    string               `json:"sp_acs_url"`
	Logins   []access.SAMLLogin   `json:"logins"`
}

type SSOUpdate struct {
	Revision string              `json:"revision"`
	Enabled  bool                `json:"enabled"`
	Settings access.SAMLSettings `json:"settings"`
}

type LoginMethods struct {
	SSO        *string `json:"sso"`         // название для кнопки; null — единого входа нет
	ADPassword bool    `json:"ad_password"` // вход паролем AD разрешён
}

func samlCertificates(list []string) ([]SSOPeriod, error) {
	out := make([]SSOPeriod, 0, len(list))
	for _, c := range list {
		der, e := base64.StdEncoding.DecodeString(c)
		if e != nil {
			return nil, domain.Invalid
		}
		cert, e := x509.ParseCertificate(der)
		if e != nil {
			return nil, domain.Invalid
		}
		out = append(out, SSOPeriod{cert.NotBefore.UTC(), cert.NotAfter.UTC()})
	}
	return out, nil
}

// webAddress — адрес сервера входа: https (http — только у центра разработки, который сам на http).
func webAddress(raw, origin string) bool {
	u, e := url.Parse(raw)
	return e == nil && len(raw) <= 2048 && u.Host != "" && u.User == nil && u.Fragment == "" && (u.Scheme == "https" || u.Scheme == "http" && strings.HasPrefix(origin, "http://"))
}

func validSAML(s access.SAMLSettings, origin string) ([]SSOPeriod, error) {
	if s.Title == "" || len(s.Title) > 128 || s.EntityID == "" || len(s.EntityID) > 1024 || !webAddress(s.SSOURL, origin) || s.MetadataURL != "" && !webAddress(s.MetadataURL, origin) ||
		len(s.Certificates) == 0 || len(s.Certificates) > 5 || !slices.Contains([]string{"upn", "email", "nameid"}, s.ResponseField) ||
		!slices.Contains([]string{"login", "email"}, s.EmployeeField) || !slices.Contains([]string{"deny", "portal"}, s.NoRole) {
		return nil, domain.Invalid
	}
	return samlCertificates(s.Certificates)
}

// samlProvider — ТАКТ как поставщик услуги. s == nil — только собственные метаданные.
func samlProvider(origin string, s *access.SAMLSettings) (*saml.ServiceProvider, error) {
	base, e := url.Parse(origin + "/saml")
	if e != nil {
		return nil, e
	}
	sp := &saml.ServiceProvider{EntityID: base.String(), MetadataURL: *base, AcsURL: *base.JoinPath("acs"), MetadataOmitValidUntil: true,
		AuthnNameIDFormat: saml.UnspecifiedNameIDFormat, RejectSHA1Signatures: true, AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		ClientAddress: func(*http.Request) string { return "" }} // за прокси адрес сотрудника ADFS видит другим
	if s == nil {
		return sp, nil
	}
	keys := []saml.KeyDescriptor{}
	for _, c := range s.Certificates {
		keys = append(keys, saml.KeyDescriptor{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{X509Certificates: []saml.X509Certificate{{Data: c}}}}})
	}
	sp.IDPMetadata = &saml.EntityDescriptor{EntityID: s.EntityID, IDPSSODescriptors: []saml.IDPSSODescriptor{{
		SSODescriptor:        saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{KeyDescriptors: keys}},
		SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: s.SSOURL}}}}}
	return sp, nil
}

// parseSSOMetadata берёт из метаданных ADFS только то, что нужно для входа.
func parseSSOMetadata(raw []byte, origin string) (SSOServer, error) {
	out := SSOServer{Certificates: []string{}}
	md, e := samlsp.ParseMetadata(raw)
	if e != nil {
		return out, domain.Invalid
	}
	out.EntityID = md.EntityID
	for _, d := range md.IDPSSODescriptors {
		for _, s := range d.SingleSignOnServices {
			if s.Binding == saml.HTTPRedirectBinding && out.SSOURL == "" {
				out.SSOURL = s.Location
			}
		}
		for _, k := range d.KeyDescriptors {
			if k.Use == "encryption" {
				continue
			}
			for _, c := range k.KeyInfo.X509Data.X509Certificates {
				if v := strings.Join(strings.Fields(c.Data), ""); !slices.Contains(out.Certificates, v) {
					out.Certificates = append(out.Certificates, v)
				}
			}
		}
	}
	if out.EntityID == "" || !webAddress(out.SSOURL, origin) || len(out.Certificates) == 0 || len(out.Certificates) > 5 {
		return out, domain.Invalid
	}
	out.Periods, e = samlCertificates(out.Certificates)
	return out, e
}

var errSSOFetch = errors.New("metadata address unavailable")

// fetchSSOMetadata читает метаданные по адресу: сертификат сервера — системные УЦ, затем УЦ каталога AD.
func (r *Registry) fetchSSOMetadata(ctx context.Context, tenant, address, origin string) (SSOServer, error) {
	if !webAddress(address, origin) {
		return SSOServer{}, domain.Invalid
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	get := func(roots *x509.CertPool) (*http.Response, error) {
		req, e := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if e != nil {
			return nil, e
		}
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots}, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		return client.Do(req)
	}
	resp, e := get(nil)
	if unknown := (x509.UnknownAuthorityError{}); errors.As(e, &unknown) {
		if d, _, de := r.directoryFor(ctx, tenant); de == nil && d != nil && d.tls.RootCAs != nil {
			resp, e = get(d.tls.RootCAs)
		}
	}
	if e != nil {
		return SSOServer{}, errSSOFetch
	}
	defer resp.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(resp.Body, samlMetadataMax+1))
	if e != nil || resp.StatusCode != http.StatusOK || len(raw) > samlMetadataMax {
		return SSOServer{}, errSSOFetch
	}
	return parseSSOMetadata(raw, origin)
}

// RefreshSSO раз в сутки перечитывает метаданные: ADFS сам меняет сертификат подписи и заранее публикует следующий.
// Идентификатор сервера не меняется — другой сервер по тому же адресу не принимается.
func (r *Registry) RefreshSSO(ctx context.Context, log func(string)) {
	if r.Accounts == nil {
		return
	}
	stored, e := r.Accounts.SAMLSettings(ctx, "")
	if e != nil || stored == nil || stored.Settings.MetadataURL == "" || time.Since(stored.Checked) < 24*time.Hour {
		return
	}
	s := stored.Settings
	origin := "https://"
	if strings.HasPrefix(s.MetadataURL, "http://") {
		origin = "http://" // разрешено при сохранении: центр разработки
	}
	got, e := r.fetchSSOMetadata(ctx, stored.Tenant, s.MetadataURL, origin)
	if e == nil && got.EntityID != s.EntityID {
		e = errors.New("another entity id")
	}
	if e == nil && (got.SSOURL != s.SSOURL || !slices.Equal(got.Certificates, s.Certificates)) {
		s.SSOURL, s.Certificates = got.SSOURL, got.Certificates
		tx, te := r.Pool.Begin(ctx)
		if e = te; e == nil {
			defer tx.Rollback(ctx)
			if e = r.Accounts.PutSAMLSettings(ctx, tx, stored.Tenant, stored.Revision, DirectoryActor, true, s); e == nil {
				if e = r.Audit.Record(ctx, tx, stored.Tenant, DirectoryActor, "access.sso_metadata_refreshed", "sso_settings", stored.Tenant); e == nil {
					e = tx.Commit(ctx)
				}
			}
		}
	}
	if e != nil {
		log("sso metadata refresh failed: " + e.Error())
	}
	if e = r.Accounts.SAMLChecked(ctx, stored.Tenant); e != nil {
		log("sso metadata refresh: " + e.Error())
	}
}

func (r *Registry) SSOGet(ctx context.Context, id accessport.Identity, origin string) (SSOView, error) {
	out := SSOView{Tenant: id.TenantID, Periods: []SSOPeriod{}, SPEntity: origin + "/saml", SPACS: origin + "/saml/acs"}
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	if out.Logins, e = r.Accounts.SAMLLogins(ctx, tx, id.TenantID); e != nil {
		return out, e
	}
	stored, e := r.Accounts.SAMLSettings(ctx, id.TenantID)
	if e != nil || stored == nil {
		return out, e
	}
	out.Revision, out.Enabled, out.Settings = &stored.Revision, stored.Enabled, &stored.Settings
	if out.Periods, e = samlCertificates(stored.Settings.Certificates); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

func (r *Registry) SSOPut(ctx context.Context, id accessport.Identity, u SSOUpdate, origin string) error {
	u.Settings.Title = strings.TrimSpace(u.Settings.Title)
	if _, e := validSAML(u.Settings, origin); e != nil {
		return e
	}
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	if e = r.Accounts.PutSAMLSettings(ctx, tx, id.TenantID, u.Revision, id.UserID, u.Enabled, u.Settings); e != nil {
		return e
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "access.sso_settings_saved", "sso_settings", id.TenantID); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// Секрет запроса живёт только в браузере, а идентификатор запроса — его хэш: перехваченное подтверждение в другом
// браузере не подойдёт. «test.<организация>.» перед секретом — проверка из «Интеграций»: сессию она не выдаёт.
func samlRequestID(secret string) string {
	h := sha256.Sum256([]byte("takt-saml:" + secret))
	return "id-" + hex.EncodeToString(h[:])
}

func startSAML(w http.ResponseWriter, sp *saml.ServiceProvider, sso, test string) (string, error) {
	raw := make([]byte, 32)
	if _, e := rand.Read(raw); e != nil {
		return "", e
	}
	secret := hex.EncodeToString(raw)
	req, e := sp.MakeAuthenticationRequest(sso, saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if e != nil {
		return "", e
	}
	req.ID = samlRequestID(secret)
	target, e := req.Redirect("", sp)
	if e != nil {
		return "", e
	}
	if test != "" {
		secret = "test." + test + "." + secret
	}
	// ответ приходит переходом с другого сайта: такая cookie без SameSite=None не дойдёт
	http.SetCookie(w, &http.Cookie{Name: samlCookie, Value: secret, Path: "/saml", HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode, MaxAge: int(samlLoginTime.Seconds())})
	return target.String(), nil
}

// samlValue — единственное значение нужного поля подтверждения; ADFS называет поля адресами claim.
func samlValue(a *saml.Assertion, field string) string {
	if field == "nameid" {
		if a.Subject == nil || a.Subject.NameID == nil {
			return ""
		}
		return strings.TrimSpace(a.Subject.NameID.Value)
	}
	names := map[string][]string{"upn": {"upn", "userprincipalname"}, "email": {"emailaddress", "email", "mail"}}[field]
	found := []string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			name := strings.ToLower(at.Name)
			name = name[strings.LastIndex(name, "/")+1:]
			if !slices.Contains(names, name) {
				continue
			}
			for _, v := range at.Values {
				if x := strings.TrimSpace(v.Value); x != "" && !slices.Contains(found, x) {
					found = append(found, x)
				}
			}
		}
	}
	if len(found) != 1 {
		return ""
	}
	return found[0]
}

// Find — сотрудник по подтверждённому сервером входа имени: ровно одна включённая запись каталога.
func (d *DirectorySync) Find(value, field string) (guid, login string, err error) {
	if value == "" || len(value) > 256 {
		return "", "", ErrDirectoryLogin
	}
	c, e := d.connect()
	if e != nil {
		return "", "", e
	}
	defer c.Close()
	cfg := d.Config
	local, suffix, full := strings.Cut(value, "@")
	match := "(mail=" + ldap.EscapeFilter(value) + ")"
	if field == "login" {
		match = "(|(userPrincipalName=" + ldap.EscapeFilter(value) + ")(" + cfg.LoginAttribute + "=" + ldap.EscapeFilter(local) + "))"
	}
	users, e := d.search(c, cfg.BaseDN, ldap.ScopeWholeSubtree, "(&"+cfg.UserFilter+match+")", []string{cfg.GUIDAttribute, cfg.LoginAttribute, "userPrincipalName", "userAccountControl"})
	if e != nil {
		return "", "", e
	}
	for _, u := range users {
		name := u.GetAttributeValue(cfg.LoginAttribute)
		if field == "login" && full {
			upn := u.GetAttributeValue("userPrincipalName")
			if upn == "" { // UPN не задан — AD считает его «логин@домен»
				upn = name + "@" + dnDomain(cfg.BaseDN)
			}
			if !strings.EqualFold(upn, local+"@"+suffix) {
				continue
			}
		}
		if guid != "" {
			return "", "", ErrDirectoryLogin
		}
		if accountDisabled(u) {
			return "", "", ErrDirectoryLogin
		}
		guid, login = d.guid(u), name
	}
	if guid == "" || login == "" {
		return "", "", ErrDirectoryLogin
	}
	return guid, login, nil
}

func dnDomain(dn string) string {
	parsed, e := ldap.ParseDN(dn)
	if e != nil {
		return ""
	}
	parts := []string{}
	for _, rdn := range parsed.RDNs {
		for _, a := range rdn.Attributes {
			if strings.EqualFold(a.Type, "dc") {
				parts = append(parts, a.Value)
			}
		}
	}
	return strings.Join(parts, ".")
}

// samlFailure — причина отказа библиотеки для проверки из «Интеграций» (без содержимого ответа).
func samlFailure(e error) string {
	var bad *saml.InvalidResponseError
	if errors.As(e, &bad) {
		e = bad.PrivateErr
	}
	for _, x := range []struct {
		e    error
		text string
	}{{saml.ErrUntrustedCertificate, "сертификат подписи не из метаданных сервера входа"}, {saml.ErrCertificateNotValidNow, "сертификат подписи сервера входа истёк"}, {saml.ErrInvalidSignature, "подпись ответа неверна"},
		{saml.ErrExpired, "ответ просрочен: сверьте часы серверов"}, {saml.ErrNotYetValid, "ответ ещё не действует: сверьте часы серверов"}, {saml.ErrIssuerMismatch, "ответил другой сервер входа"},
		{saml.ErrAudienceMismatch, "ответ выдан для другого приложения: проверьте идентификатор ТАКТ"}, {saml.ErrDestinationMismatch, "ответ выдан для другого адреса: проверьте адрес ответа"},
		{saml.ErrRequestIDMismatch, "ответ не на этот запрос"}, {saml.ErrDecryptionFailed, "ответ зашифрован: отключите шифрование на сервере входа"}} {
		if errors.Is(e, x.e) {
			return x.text
		}
	}
	return "сервер входа отказал или прислал неполный ответ"
}

var ssoResults = map[string]string{"not_found": "сотрудник не найден", "no_role": "нет роли в ТАКТ", "directory": "каталог AD недоступен", "failed": "вход не выполнен"}
var ssoRoles = map[string]string{"admin": "администратор", "operator": "оператор", "viewer": "просмотр"}
var ssoPage = template.Must(template.New("sso").Parse(`<!doctype html><html lang="ru"><meta charset="utf-8"><title>Проверка входа</title><h1>Проверка входа</h1><p>{{.}}</p><p>Вкладку можно закрыть.</p></html>`))

// samlLogin — от подтверждённого имени до сотрудника и его роли; пустая роль и «заявитель» — портал.
func (r *Registry) samlLogin(ctx context.Context, tenant string, s access.SAMLSettings, value string) (c responsibility.DirectoryCandidate, login, role, result string) {
	d, _, e := r.directoryFor(ctx, tenant)
	if e != nil || d == nil {
		return c, "", "", "directory"
	}
	guid, login, e := d.Find(value, s.EmployeeField)
	if errors.Is(e, ErrDirectoryLogin) {
		return c, "", "", "not_found"
	}
	if e != nil {
		return c, "", "", "directory"
	}
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return c, "", "", "failed"
	}
	list, e := r.Owners.DirectoryLoginCandidates(ctx, tx, login)
	tx.Rollback(ctx)
	if e != nil {
		return c, "", "", "failed"
	}
	i := slices.IndexFunc(list, func(x responsibility.DirectoryCandidate) bool {
		return x.Tenant == tenant && strings.EqualFold(x.ExternalID, guid)
	})
	if i < 0 {
		return c, "", "", "not_found"
	}
	c = list[i]
	role, e = r.Accounts.DirectoryRole(ctx, tenant, login)
	switch {
	case errors.Is(e, access.ErrAuth):
		return c, login, "", "no_role" // учётка отключена администратором
	case e != nil:
		return c, login, "", "failed"
	case (role == "" || role == "requester") && s.NoRole != "portal":
		return c, login, "", "no_role"
	}
	return c, login, role, "ok"
}

// samlHandlers — страницы /saml (без сессии): метаданные ТАКТ, начало входа и ответ сервера входа.
func (r *Registry) samlHandlers(auth *access.HTTP) map[string]http.HandlerFunc {
	back := func(w http.ResponseWriter, req *http.Request, code string) {
		target := "/"
		if code != "" {
			target += "?sso=" + code
		}
		w.Header().Set("Cache-Control", "no-store")
		http.Redirect(w, req, target, http.StatusSeeOther)
	}
	return map[string]http.HandlerFunc{
		"GET /api/v1/auth/methods": func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel := context.WithTimeout(req.Context(), 5*time.Second)
			defer cancel()
			out := LoginMethods{ADPassword: true}
			stored, e := r.Accounts.SAMLSettings(ctx, "")
			if e != nil {
				access.Fail(w, e)
				return
			}
			if stored != nil {
				out.SSO, out.ADPassword = &stored.Settings.Title, !stored.Settings.DenyADPassword
			}
			registryJSON(w, out)
		},
		"GET /saml": func(w http.ResponseWriter, req *http.Request) {
			sp, e := samlProvider(auth.Origin(), nil)
			var raw []byte
			if e == nil {
				raw, e = xml.MarshalIndent(sp.Metadata(), "", " ")
			}
			if e != nil {
				access.Fail(w, e)
				return
			}
			w.Header().Set("Content-Type", "application/samlmetadata+xml")
			w.Header().Set("Content-Disposition", `attachment; filename="takt-saml.xml"`)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			_, _ = w.Write(append([]byte(xml.Header), raw...))
		},
		"GET /saml/login": func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel := context.WithTimeout(req.Context(), 5*time.Second)
			defer cancel()
			stored, e := r.Accounts.SAMLSettings(ctx, "")
			if e != nil || stored == nil {
				back(w, req, "failed")
				return
			}
			sp, e := samlProvider(auth.Origin(), &stored.Settings)
			target := ""
			if e == nil {
				target, e = startSAML(w, sp, stored.Settings.SSOURL, "")
			}
			if e != nil {
				back(w, req, "failed")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, req, target, http.StatusSeeOther)
		},
		"POST /saml/acs": func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel := context.WithTimeout(req.Context(), 9*time.Second)
			defer cancel()
			req.Body = http.MaxBytesReader(w, req.Body, samlMetadataMax)
			cookies := req.CookiesNamed(samlCookie)
			http.SetCookie(w, &http.Cookie{Name: samlCookie, Path: "/saml", HttpOnly: true, Secure: true, SameSite: http.SameSiteNoneMode, MaxAge: -1})
			if len(cookies) != 1 || req.ParseForm() != nil {
				back(w, req, "expired")
				return
			}
			secret, test := strings.CutPrefix(cookies[0].Value, "test.")
			tenant := ""
			if test { // проверять можно и выключенный вход: организация названа перед секретом
				tenant, secret, _ = strings.Cut(secret, ".")
			}
			fail := func(code, text string) {
				if !test {
					back(w, req, code)
					return
				}
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				w.Header().Set("Cache-Control", "no-store")
				_ = ssoPage.Execute(w, text)
			}
			if test && tenant == "" {
				fail("failed", "вход не выполнен")
				return
			}
			stored, e := r.Accounts.SAMLSettings(ctx, tenant)
			if e != nil || stored == nil {
				fail("failed", "единый вход не настроен")
				return
			}
			sp, e := samlProvider(auth.Origin(), &stored.Settings)
			if e != nil {
				fail("failed", "вход не выполнен")
				return
			}
			a, e := sp.ParseResponse(req, []string{samlRequestID(secret)})
			if e != nil {
				why := samlFailure(e)
				fmt.Println("sso response rejected: " + why)
				fail("failed", "Вход не выполнен: "+why)
				return
			}
			value := samlValue(a, stored.Settings.ResponseField)
			name := value
			if name == "" {
				name = "—"
			}
			if e = r.Accounts.StartSAMLLogin(ctx, stored.Tenant, a.ID, name); e != nil {
				fail("failed", "вход не выполнен: ответ уже использован")
				return
			}
			var c responsibility.DirectoryCandidate
			login, role, result := "", "", "not_found"
			// имя без «@» принимается только как NameID: у UPN и e-mail домен обязателен
			if value != "" && (strings.Contains(value, "@") || stored.Settings.ResponseField == "nameid") {
				c, login, role, result = r.samlLogin(ctx, stored.Tenant, stored.Settings, value)
			}
			if c.Name != "" {
				name = c.Name
			}
			staff := ssoRoles[role] != ""
			var session access.Session
			var raw string
			if result == "ok" && test {
				result = "test"
			} else if result == "ok" {
				if session, raw, e = r.directorySession(ctx, auth, c, login, staff, "sso.login"); e != nil {
					result = "failed"
				}
			}
			if e = r.Accounts.FinishSAMLLogin(ctx, stored.Tenant, a.ID, name, result); e != nil {
				result = "failed"
			}
			switch result {
			case "ok":
				auth.SetCookie(w, session, raw)
				back(w, req, "")
			case "test":
				as := ssoRoles[role]
				if as == "" {
					as = "портал сотрудника"
				}
				fail("", "Вход возможен: "+name+" — "+as)
			case "not_found":
				fail(result, "Сотрудник не найден: "+name)
			default:
				fail(result, "Вход не выполнен: "+ssoResults[result]+" ("+name+")")
			}
		},
	}
}

// ssoHandlers — «Интеграции → Единый вход» (sources:admin).
func (r *Registry) ssoHandlers(auth *access.HTTP) map[string]http.Handler {
	origin := auth.Origin()
	view := func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, e error) {
		var out SSOView
		if e == nil {
			out, e = r.SSOGet(ctx, id, origin)
		}
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, out)
	}
	return map[string]http.Handler{
		"GET /api/v1/sso": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			view(w, req, ctx, id, nil)
		}),
		"PUT /api/v1/sso": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body SSOUpdate
			if !readOperationBody(w, req, &body) {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			view(w, req, ctx, id, r.SSOPut(ctx, id, body, origin))
		}),
		"POST /api/v1/sso/metadata": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct {
				URL string `json:"url"`
				XML string `json:"xml"`
			}
			d := json.NewDecoder(http.MaxBytesReader(w, req.Body, samlMetadataMax))
			d.DisallowUnknownFields()
			if d.Decode(&body) != nil || (body.URL == "") == (body.XML == "") {
				access.APIError(w, 400, "INVALID_BODY")
				return
			}
			id, _ := access.Identity(req.Context())
			var out SSOServer
			var e error
			if body.URL != "" {
				out, e = r.fetchSSOMetadata(req.Context(), id.TenantID, body.URL, origin)
			} else {
				out, e = parseSSOMetadata([]byte(body.XML), origin)
			}
			switch {
			case errors.Is(e, errSSOFetch):
				access.APIError(w, 422, "SSO_METADATA_UNAVAILABLE")
			case e != nil:
				access.APIError(w, 422, "SSO_METADATA_INVALID")
			default:
				registryJSON(w, out)
			}
		}),
		"POST /api/v1/sso/test": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			stored, e := r.Accounts.SAMLSettings(ctx, id.TenantID)
			if e == nil && stored == nil {
				e = domain.NotFound
			}
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			sp, e := samlProvider(origin, &stored.Settings)
			target := ""
			if e == nil {
				target, e = startSAML(w, sp, stored.Settings.SSOURL, id.TenantID)
			}
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			registryJSON(w, struct {
				URL string `json:"url"`
			}{target})
		}),
	}
}
