//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/buildinfo"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/license"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// C56.03 шаг 2: встроенная пробная, загрузка файла (подпись, установка), модуль вне лицензии — 403, лимит площадок,
// лимит активов (новые узлы ждут и попадают в учёт, когда лимит позволит), «только чтение» после срока — сбор идёт.
func TestLicenseInCenter(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, evil, _ := ed25519.GenerateKey(rand.Reader)
	license.TrustKeysForTest(pub)
	t.Cleanup(func() { license.TrustKeysForTest() })
	f := registrySetup(t)
	server, _ := loginServer(t, f)
	adm := newBrowser(t, server)
	csrf := adm.login(t, "admin").CSRFToken
	call := func(method, path, body string, want int, code string) []byte {
		t.Helper()
		status, raw, _ := adm.request(t, method, path, body, csrf, "https://ui.example", nil)
		if status != want || code != "" && !strings.Contains(string(raw), `"code":"`+code+`"`) {
			t.Fatalf("%s %s: %d %s (want %d %s)", method, path, status, raw, want, code)
		}
		return raw
	}
	schemaRaw, _ := os.ReadFile("../../contracts/c56-license.schema.json")
	doc, e := jsonschema.UnmarshalJSON(strings.NewReader(string(schemaRaw)))
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if e != nil || compiler.AddResource("urn:surveyscan:c56:license:1:0", doc) != nil {
		t.Fatal("c56-license schema", e)
	}
	usage, e := compiler.Compile("urn:surveyscan:c56:license:1:0#/$defs/LicenseUsage")
	if e != nil {
		t.Fatal(e)
	}
	state := func() (s struct {
		license.State
		Tenant  string `json:"tenant_id"`
		Assets  int    `json:"assets"`
		Sites   int    `json:"sites"`
		Waiting int    `json:"assets_waiting"`
		Warn    bool   `json:"assets_warn"`
	}) {
		t.Helper()
		raw := call("GET", "/api/v1/license", "", 200, "")
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if e := usage.Validate(inst); e != nil {
			t.Fatalf("LicenseUsage: %v %s", e, raw)
		}
		_ = json.Unmarshal(raw, &s)
		return s
	}
	s := state()
	if s.Kind != "builtin_trial" || s.Mode != license.Active || s.Limits != (license.Limits{Assets: 250, Sites: 3}) || s.Tenant != tenant || s.Sites != 1 {
		t.Fatalf("встроенная пробная: %+v", s)
	}
	call("GET", "/api/v1/warehouse/stock", "", 200, "") // пробная — все модули

	now := time.Now().UTC().Truncate(time.Second)
	file := func(k ed25519.PrivateKey, mutate func(*license.License)) string {
		l := license.License{Format: license.Format, ID: identifier.New(), Customer: "ООО Тест", TenantID: tenant, Kind: "commercial", IssuedAt: now,
			NotBefore: now.Add(-time.Hour), ExpiresAt: now.Add(365 * 24 * time.Hour), Modules: []string{"discovery"},
			Limits: license.Limits{Assets: s.Assets + 1, Sites: 1}, Versions: license.Versions{ToMajor: 9}}
		if mutate != nil {
			mutate(&l)
		}
		raw, e := license.Sign(l, k)
		if e != nil {
			t.Fatal(e)
		}
		return string(raw)
	}
	call("PUT", "/api/v1/license", file(evil, nil), 422, "LICENSE_SIGNATURE")
	call("PUT", "/api/v1/license", file(key, func(l *license.License) { l.TenantID = identifier.New() }), 422, "LICENSE_TENANT")
	call("PUT", "/api/v1/license", file(key, func(l *license.License) { l.Versions = license.Versions{FromMajor: 50, ToMajor: 60} }), 422, "LICENSE_VERSION")
	call("PUT", "/api/v1/license", `{"payload":"x"}`, 422, "LICENSE_FORMAT")
	call("PUT", "/api/v1/license", `{"format":"nope"}`, 422, "LICENSE_FORMAT")
	call("PUT", "/api/v1/license", "not json", 422, "LICENSE_FORMAT")
	if !strings.HasPrefix(buildinfo.Version, "0.") {
		t.Fatalf("версия сборки теста: %s", buildinfo.Version)
	}
	call("PUT", "/api/v1/license", file(key, nil), 200, "")
	if s = state(); s.Kind != "commercial" || s.Customer != "ООО Тест" || s.Limits.Sites != 1 {
		t.Fatalf("рабочая: %+v", s)
	}
	var audited int
	if e := f.pool.QueryRow(f.ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action='license.uploaded'", tenant).Scan(&audited); e != nil || audited != 1 {
		t.Fatalf("аудит загрузки: %d %v", audited, e)
	}

	// модули вне лицензии — 403 и на чтение; ядро и включённый модуль — как обычно
	call("GET", "/api/v1/warehouse/stock", "", 403, "MODULE_NOT_LICENSED")
	call("GET", "/api/v1/itsm/tickets", "", 403, "MODULE_NOT_LICENSED")
	call("GET", "/api/v1/monitoring/overview", "", 403, "MODULE_NOT_LICENSED")
	call("GET", "/api/v1/sites", "", 200, "")
	if status, raw, _ := adm.request(t, "GET", "/api/v1/discovery/runs", "", csrf, "https://ui.example", nil); status == 403 {
		t.Fatalf("включённый модуль: %s", raw)
	}

	// лимит площадок: 1 из 1
	call("POST", "/api/v1/sites", `{"name":"Филиал","fallback_subject_id":"00000000-0000-4000-8000-000000000002"}`, 403, "LICENSE_LIMIT_REACHED")

	// лимит активов: ещё один новый узел встаёт в учёт, следующий ждёт
	other := func(local, uuid, host string) contracts.Observation {
		o := f.observation("1")
		o.Record.LocalID = local
		o.Candidates = []contracts.Candidate{{Kind: "machine_uuid", Namespace: "host", Value: uuid}, {Kind: "hostname", Namespace: "dns", Value: host}}
		o.Sections = o.Sections[1:]
		return o
	}
	if r := f.ingest(t, other("host-a", "00000000-0000-4000-8000-0000000000a1", "host-a")); r.Disposition != "applied" {
		t.Fatalf("в пределах лимита: %+v", r)
	}
	r := f.ingest(t, other("host-b", "00000000-0000-4000-8000-0000000000b1", "host-b"))
	if r.Disposition != "recorded_pending_resolution" || r.Reason != "LICENSE_LIMIT" || r.AssetID != nil {
		t.Fatalf("сверх лимита: %+v", r)
	}
	if s = state(); s.Waiting != 1 || !s.Warn || s.Assets != s.Limits.Assets {
		t.Fatalf("ждущие и предупреждение: %+v", s)
	}
	call("PUT", "/api/v1/license", file(key, func(l *license.License) { l.Limits.Assets = 0 }), 200, "")
	o := other("host-b", "00000000-0000-4000-8000-0000000000b1", "host-b")
	o.Sequence = "2"
	if r = f.ingest(t, o); r.Disposition != "applied" || r.AssetID == nil {
		t.Fatalf("лимит снят — ждавший узел в учёте: %+v", r)
	}
	if s = state(); s.Waiting != 0 {
		t.Fatalf("ждущих не осталось: %+v", s)
	}

	// срок и льготные 30 дней прошли — только чтение: изменения отклоняются, чтение и сбор работают, лицензию загрузить можно
	call("PUT", "/api/v1/license", file(key, func(l *license.License) {
		l.NotBefore, l.ExpiresAt, l.Limits = now.Add(-100*24*time.Hour), now.Add(-31*24*time.Hour), license.Limits{}
	}), 200, "")
	if s = state(); s.Mode != license.ReadOnly {
		t.Fatalf("только чтение: %+v", s)
	}
	call("POST", "/api/v1/sites", `{"name":"Филиал","fallback_subject_id":"00000000-0000-4000-8000-000000000002"}`, 403, "LICENSE_READ_ONLY")
	call("GET", "/api/v1/sites", "", 200, "")
	if r = f.ingest(t, other("host-c", "00000000-0000-4000-8000-0000000000c1", "host-c")); r.Disposition != "applied" {
		t.Fatalf("сбор в режиме только чтения: %+v", r)
	}
	call("PUT", "/api/v1/license", file(key, func(l *license.License) { l.Limits = license.Limits{} }), 200, "")
	call("POST", "/api/v1/sites", `{"name":"Филиал","fallback_subject_id":"00000000-0000-4000-8000-000000000002"}`, 201, "")
}
