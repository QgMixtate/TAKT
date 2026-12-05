package usercli

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func invoke(ctx context.Context, args ...string) (int, string, string) {
	var out, err bytes.Buffer
	code := Run(ctx, args, &out, &err)
	return code, out.String(), err.String()
}
func TestLoginPrivateContextAndRemoteLogout(t *testing.T) {
	tenant, user := identifier.New(), identifier.New()
	var revoked atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/sessions":
			if r.Header.Get("Origin") == "" {
				t.Error("login origin missing")
			}
			http.SetCookie(w, &http.Cookie{Name: "surveyscan_session", Value: "synthetic-cookie"})
			w.WriteHeader(201)
			_ = json.NewEncoder(w).Encode(map[string]any{"tenant_id": tenant, "user_id": user, "csrf_token": "synthetic-csrf", "expires_at": time.Now().Add(time.Hour)})
		case "/api/v1/auth/session":
			if r.Header.Get("Cookie") != "surveyscan_session=synthetic-cookie" || r.Header.Get("X-CSRF-Token") != "synthetic-csrf" {
				t.Error("logout authentication missing")
			}
			revoked.Store(true)
			w.WriteHeader(204)
		default:
			t.Error("unexpected endpoint")
			w.WriteHeader(404)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	password := filepath.Join(dir, "password")
	if e := os.WriteFile(password, []byte("synthetic-password"), 0600); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "context.json")
	code, out, err := invoke(context.Background(), "login", "--context-file", path, "--server", server.URL, "--dev-loopback-http", "--username", "test", "--password-file", password)
	if code != 0 || strings.Contains(out+err, "synthetic-") {
		t.Fatal("login failed or leaked credentials", code, out, err)
	}
	info, e := os.Stat(path)
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("context not private", e)
	}
	code, out, err = invoke(context.Background(), "context", "show", "--context-file", path)
	if code != 0 || !strings.Contains(out, tenant) || strings.Contains(out+err, "synthetic-") {
		t.Fatal("context show exposed secret")
	}
	code, _, _ = invoke(context.Background(), "login", "--context-file", path, "--server", server.URL, "--dev-loopback-http", "--username", "test", "--password-file", password)
	if code != 2 {
		t.Fatal("existing context overwritten")
	}
	code, _, err = invoke(context.Background(), "logout", "--context-file", path)
	if code != 0 || !revoked.Load() {
		t.Fatal("logout did not revoke remote session", err)
	}
	if _, e = os.Stat(path); !os.IsNotExist(e) {
		t.Fatal("logout retained credential file")
	}
}
func TestFailuresAndRedirectNeverEchoOrForwardCredential(t *testing.T) {
	var received atomic.Int32
	destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { received.Add(1) }))
	defer destination.Close()
	var redirect atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if redirect.Load() {
			http.Redirect(w, r, destination.URL, 302)
			return
		}
		w.WriteHeader(403)
		_, _ = w.Write([]byte("synthetic-secret-from-error"))
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "context.json")
	p := profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=synthetic-secret", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}
	if e := writeNew(path, p); e != nil {
		t.Fatal(e)
	}
	code, out, err := invoke(context.Background(), "assets", "get", "--context-file", path, "--id", identifier.New())
	if code != 3 || strings.Contains(out+err, "synthetic-secret") {
		t.Fatal("API error leaked response/credential", code, out, err)
	}
	// A forbidden logout must retain the context so it can be retried, unlike an expired401.
	code, _, _ = invoke(context.Background(), "logout", "--context-file", path)
	if code != 3 {
		t.Fatal("forbidden logout succeeded")
	}
	if _, e := os.Stat(path); e != nil {
		t.Fatal("forbidden logout removed context")
	}
	redirect.Store(true)
	code, _, _ = invoke(context.Background(), "assets", "list", "--context-file", path)
	if code != 6 || received.Load() != 0 {
		t.Fatal("redirect forwarded credentials")
	}
	if e := os.Chmod(path, 0644); e != nil {
		t.Fatal(e)
	}
	code, _, _ = invoke(context.Background(), "context", "show", "--context-file", path)
	if code != 2 {
		t.Fatal("public context accepted")
	}
}
func TestOriginValidationAndTimeout(t *testing.T) {
	for _, p := range []profile{{Server: "http://example.invalid", DevHTTP: true}, {Server: "https://user:password@example.invalid"}, {Server: "https://example.invalid/api"}, {Server: "http://127.0.0.1:1"}} {
		if c, e := client(p); e == nil {
			c.CloseIdleConnections()
			t.Fatal("unsafe origin accepted")
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer server.Close()
	p := profile{Server: server.URL, DevHTTP: true}
	c, e := client(p)
	if e != nil {
		t.Fatal(e)
	}
	defer c.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Millisecond)
	defer cancel()
	_, _, e = call(ctx, c, p, "GET", "/wait", nil)
	if e == nil {
		t.Fatal("timeout ignored")
	}
}

func TestTableOutputWhitelistsFieldsAndRemovesTerminalControls(t *testing.T) {
	var out bytes.Buffer
	raw := []byte(`{"items":[{"asset_uid":"test-id","observed_hostname":"host\u001b[31m\nname","freshness":"fresh","cookie":"must-not-print"}],"next_cursor":null}`)
	if e := render(&out, raw, "assets list", "table"); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(out.String(), "\x1b") || strings.Contains(out.String(), "must-not-print") || !strings.Contains(out.String(), "ASSET_UID") {
		t.Fatal("table leaked extra fields or terminal controls", out.String())
	}
}

// C23.03: CLI отправляет пакет как есть (zip), с сессией, Origin и CSRF; ответ печатается; ошибки — коды выхода.
func TestPortableImportUploadsPackage(t *testing.T) {
	source := identifier.New()
	pkg := bytes.Repeat([]byte("PK\x03\x04synthetic"), 1000)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/api/v1/sources/"+source+"/portable-import" || r.Header.Get("Content-Type") != "application/zip" || r.Header.Get("X-CSRF-Token") != "csrf" || r.Header.Get("Origin") == "" || r.Header.Get("Cookie") == "" {
			w.WriteHeader(400)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if !bytes.Equal(body, pkg) {
			w.WriteHeader(422)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"source_id":"` + source + `","records":[{"observation_id":"x","disposition":"applied"}],"complete":true,"remaining":0}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, "audit.zip")
	if e := os.WriteFile(file, pkg, 0o600); e != nil {
		t.Fatal(e)
	}
	code, out, err := invoke(context.Background(), "sources", "portable-import", "--context-file", path, "--id", source, "--package", file)
	if code != 0 || !strings.Contains(out, `"applied"`) {
		t.Fatal("upload failed", code, out, err)
	}
	if code, _, _ = invoke(context.Background(), "sources", "portable-import", "--context-file", path, "--id", "bad", "--package", file); code != 2 {
		t.Fatal("invalid source id must be an argument error", code)
	}
	if code, _, _ = invoke(context.Background(), "sources", "portable-import", "--context-file", path, "--id", source, "--package", filepath.Join(dir, "missing.zip")); code != 2 {
		t.Fatal("missing package must be an argument error", code)
	}
	if code, _, _ = invoke(context.Background(), "sources", "portable-import", "--context-file", path, "--id", identifier.New(), "--package", file); code != 6 {
		t.Fatal("server rejection must map to API failure exit code", code)
	}
}

// Большой пакет центр обрабатывает частями: CLI повторяет загрузку до complete=true и объединяет итог.
func TestPortableImportResumesUntilComplete(t *testing.T) {
	source := identifier.New()
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "application/json")
		if calls.Add(1) == 1 {
			_, _ = w.Write([]byte(`{"source_id":"` + source + `","records":[{"observation_id":"a","disposition":"applied","asset_id":"u1"}],"complete":false,"remaining":1}`))
			return
		}
		_, _ = w.Write([]byte(`{"source_id":"` + source + `","records":[{"observation_id":"a","disposition":"duplicate","asset_id":"u1"},{"observation_id":"b","disposition":"applied","asset_id":"u2"}],"complete":true,"remaining":0}`))
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	file := filepath.Join(dir, "audit.zip")
	if e := os.WriteFile(file, []byte("PK"), 0o600); e != nil {
		t.Fatal(e)
	}
	code, out, err := invoke(context.Background(), "sources", "portable-import", "--context-file", path, "--id", source, "--package", file)
	if code != 0 || calls.Load() != 2 {
		t.Fatal("must resume until complete", code, calls.Load(), err)
	}
	var r struct {
		Records []struct {
			ID          string `json:"observation_id"`
			Disposition string `json:"disposition"`
		} `json:"records"`
		Complete bool `json:"complete"`
		Attempts int  `json:"attempts"`
	}
	if e := json.Unmarshal([]byte(out), &r); e != nil || !r.Complete || r.Attempts != 2 || len(r.Records) != 2 || r.Records[0].Disposition != "applied" || r.Records[1].Disposition != "applied" {
		t.Fatal("merged report must keep first non-duplicate result per record:", out)
	}
}

// C25.02: команды очереди разбора — список по состоянию и решение с CSRF и телом JSON.
func TestReconciliationCommands(t *testing.T) {
	conflict, asset := identifier.New(), identifier.New()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/reconciliation/conflicts" && r.URL.Query().Get("state") == "dismissed":
			_, _ = w.Write([]byte(`{"items":[],"next_cursor":null}`))
		case r.Method == "POST" && r.URL.Path == "/api/v1/reconciliation/conflicts/"+conflict+"/resolve" && r.Header.Get("X-CSRF-Token") == "csrf":
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["action"] != "attach" || body["asset_uid"] != asset {
				w.WriteHeader(422)
				return
			}
			_, _ = w.Write([]byte(`{"conflict_id":"` + conflict + `","action":"attach","asset_uid":"` + asset + `","replayed_observations":1}`))
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	if code, out, err := invoke(context.Background(), "reconciliation", "list", "--context-file", path, "--state", "dismissed"); code != 0 || !strings.Contains(out, "items") {
		t.Fatal("list", code, out, err)
	}
	if code, out, err := invoke(context.Background(), "reconciliation", "resolve", "--context-file", path, "--id", conflict, "--action", "attach", "--asset", asset); code != 0 || !strings.Contains(out, "replayed_observations") {
		t.Fatal("resolve", code, out, err)
	}
	if code, _, _ := invoke(context.Background(), "reconciliation", "resolve", "--context-file", path, "--id", "bad", "--action", "attach"); code != 2 {
		t.Fatal("invalid id must be an argument error", code)
	}
	if code, _, _ := invoke(context.Background(), "reconciliation", "list", "--context-file", path, "--state", "weird"); code != 2 {
		t.Fatal("invalid state must be an argument error", code)
	}
}

// W2 (C42.03): склад из CLI — чтение экземпляров с фильтром и операция из JSON-файла (POST с CSRF, тело как есть).
func TestWarehouseCommands(t *testing.T) {
	holder := identifier.New()
	var posted map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/warehouse/units" && r.URL.Query().Get("holder") == holder:
			_, _ = w.Write([]byte(`{"items":[{"unit_id":"u","item_name":"Ноутбук","serial":"SN-1","inventory_no":null,"state":"issued","location_id":null,"holder_id":"` + holder + `","asset_uid":null}]}`))
		case r.Method == "POST" && r.URL.Path == "/api/v1/warehouse/movements" && r.Header.Get("X-CSRF-Token") == "csrf":
			_ = json.NewDecoder(r.Body).Decode(&posted)
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"movement_id":"m","kind":"issue","act_no":"2026-000001","occurred_at":"2026-11-15T00:00:00Z","basis":"Заявка"}`))
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	dir := t.TempDir()
	path := filepath.Join(dir, "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	code, out, _ := invoke(context.Background(), "warehouse", "units", "--context-file", path, "--holder", holder, "--output", "table")
	if code != 0 || !strings.Contains(out, "SN-1") || !strings.Contains(out, "issued") {
		t.Fatal("units by holder", code, out)
	}
	if code, _, _ = invoke(context.Background(), "warehouse", "units", "--context-file", path, "--holder", "bad"); code != 2 {
		t.Fatal("invalid holder id must be an argument error", code)
	}
	op := filepath.Join(dir, "op.json")
	_ = os.WriteFile(op, []byte(`{"kind":"issue","basis":"Заявка","from_location":"`+identifier.New()+`","to_holder":"`+holder+`","lines":[{"unit_id":"`+identifier.New()+`"}]}`), 0o600)
	code, out, _ = invoke(context.Background(), "warehouse", "move", "--context-file", path, "--operation-file", op, "--output", "table")
	if code != 0 || !strings.Contains(out, "2026-000001") || posted["kind"] != "issue" {
		t.Fatal("move", code, out, posted)
	}
	_ = os.WriteFile(op, []byte(`not json`), 0o600)
	if code, _, _ = invoke(context.Background(), "warehouse", "move", "--context-file", path, "--operation-file", op); code != 2 {
		t.Fatal("broken operation file must be an argument error", code)
	}
}

// C58.01: площадки — список с фильтрами (таблица), создание, переименование с ревизией, удаление; отказ 409 — код 6.
func TestSiteCommands(t *testing.T) {
	site, team := identifier.New(), identifier.New()
	var bodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		row := `{"site_id":"` + site + `","name":"Казань","fallback_subject_id":"` + team + `","fallback_name":"ИТ","revision":"2","collectors":1,"agents":0,"assets":3,"networks":0,"infra_objects":0,"blockers":["collectors","assets"]}`
		var b map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&b)
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/sites" && r.URL.Query().Get("has") == "collectors" && r.URL.Query().Get("sort") == "assets" && r.URL.Query().Get("limit") == "50":
			_, _ = w.Write([]byte(`{"items":[` + row + `],"total":1}`))
		case r.Method == "POST" && r.URL.Path == "/api/v1/sites" && r.Header.Get("X-CSRF-Token") == "csrf":
			bodies = append(bodies, b)
			w.WriteHeader(201)
			_, _ = w.Write([]byte(row))
		case r.Method == "PATCH" && r.URL.Path == "/api/v1/sites/"+site:
			bodies = append(bodies, b)
			_, _ = w.Write([]byte(row))
		case r.Method == "POST" && r.URL.Path == "/api/v1/sites/"+site+"/delete":
			bodies = append(bodies, b)
			w.WriteHeader(409)
			_, _ = w.Write([]byte(`{"code":"SITE_NOT_EMPTY","message":"x","request_id":"r","details":["collectors"]}`))
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	code, out, _ := invoke(context.Background(), "site", "list", "--context-file", path, "--has", "collectors", "--sort", "assets", "--output", "table")
	if code != 0 || !strings.Contains(out, "Казань") || !strings.Contains(out, "BLOCKERS") {
		t.Fatal("site list", code, out)
	}
	if code, _, _ = invoke(context.Background(), "site", "create", "--context-file", path, "--name", "Казань", "--fallback", team); code != 0 || bodies[0]["name"] != "Казань" || bodies[0]["fallback_subject_id"] != team {
		t.Fatal("site create", code, bodies)
	}
	if code, _, _ = invoke(context.Background(), "site", "rename", "--context-file", path, "--id", site, "--revision", "2", "--name", "Казань-1"); code != 0 || bodies[1]["revision"] != "2" || bodies[1]["name"] != "Казань-1" {
		t.Fatal("site rename", code, bodies)
	}
	if code, _, _ = invoke(context.Background(), "site", "rename", "--context-file", path, "--id", site, "--name", "x"); code != 2 {
		t.Fatal("rename without revision must be an argument error", code)
	}
	if code, _, _ = invoke(context.Background(), "site", "delete", "--context-file", path, "--id", site, "--revision", "2"); code != 6 || bodies[2]["revision"] != "2" {
		t.Fatal("refused delete", code, bodies)
	}
	if code, _, _ = invoke(context.Background(), "site", "create", "--context-file", path, "--name", "Y", "--fallback", "bad"); code != 2 {
		t.Fatal("invalid fallback id must be an argument error", code)
	}
}

// C58.02: сегменты — список с фильтрами (таблица), предложения, «включить» частями, «не включать».
func TestSegmentCommands(t *testing.T) {
	collector, proposal := identifier.New(), identifier.New()
	var bodies []map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var b map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&b)
		}
		q := r.URL.Query()
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/segments" && q.Get("collector") == collector && q.Get("stale") == "true" && q.Get("origin") == "reported" && q.Get("state") == "" && q.Get("q") == "10.0.0.5":
			_, _ = w.Write([]byte(`{"items":[{"network_id":"n","cidr":"10.0.0.0/24","name":"eth0 10.0.0.0/24","site_name":"Москва","collector_id":"` + collector + `","origin":"reported","active":true,"stale":true,"present_hosts":4,"revision":"1"}],"total":1}`))
		case r.Method == "GET" && r.URL.Path == "/api/v1/segments/proposals" && q.Get("reason") == "too_wide" && q.Get("state") == "":
			_, _ = w.Write([]byte(`{"items":[{"proposal_id":"` + proposal + `","cidr":"10.20.0.0/16","reason":"too_wide","via":"eth1","site_name":"Москва","collector_id":"c","state":"proposed","last_reported":"x","revision":"1"}],"total":1}`))
		case r.Method == "POST" && r.URL.Path == "/api/v1/segments/proposals/"+proposal+"/accept":
			bodies = append(bodies, b)
			_, _ = w.Write([]byte(`{"network_ids":["a","b"]}`))
		case r.Method == "POST" && r.URL.Path == "/api/v1/segments/proposals/"+proposal+"/reject":
			bodies = append(bodies, b)
			_, _ = w.Write([]byte(`{"done":true}`))
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	code, out, _ := invoke(context.Background(), "segment", "list", "--context-file", path, "--collector", collector, "--stale", "--origin", "reported", "--q", "10.0.0.5", "--output", "table")
	if code != 0 || !strings.Contains(out, "10.0.0.0/24") || !strings.Contains(out, "STALE") {
		t.Fatal("segment list", code, out)
	}
	code, out, _ = invoke(context.Background(), "segment", "proposals", "--context-file", path, "--reason", "too_wide", "--output", "table")
	if code != 0 || !strings.Contains(out, "10.20.0.0/16") {
		t.Fatal("segment proposals", code, out)
	}
	if code, _, _ = invoke(context.Background(), "segment", "accept", "--context-file", path, "--id", proposal, "--revision", "1", "--cidrs", "10.20.4.0/22,10.20.8.0/22"); code != 0 {
		t.Fatal("accept", code)
	}
	if parts, _ := bodies[0]["cidrs"].([]any); len(parts) != 2 || bodies[0]["revision"] != "1" {
		t.Fatal("accept body", bodies)
	}
	if code, _, _ = invoke(context.Background(), "segment", "reject", "--context-file", path, "--id", proposal, "--revision", "2"); code != 0 || bodies[1]["revision"] != "2" {
		t.Fatal("reject", code, bodies)
	}
	if code, _, _ = invoke(context.Background(), "segment", "accept", "--context-file", path, "--id", "bad", "--revision", "1"); code != 2 {
		t.Fatal("invalid proposal id must be an argument error", code)
	}
}

// C58.03: «Сканировать сейчас», «Обнаружить всё», ход обнаружений, расписание площадки.
func TestDiscoveryCommands(t *testing.T) {
	site, collector := identifier.New(), identifier.New()
	var bodies []map[string]any
	var runsQuery url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var b map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&b)
		}
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/v1/discovery/scan":
			bodies = append(bodies, b)
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"run_id":"r","network_id":"n","network_name":"eth0","collector_id":"c","cidr":"10.0.0.0/24","range_from":"10.0.0.10","range_to":"10.0.0.20","addresses":11,"state":"queued"}`))
		case r.Method == "POST" && r.URL.Path == "/api/v1/discovery/scan-all":
			bodies = append(bodies, b)
			w.WriteHeader(202)
			_, _ = w.Write([]byte(`{"segments":3,"queued":2,"busy":1,"run_ids":["a","b"]}`))
		case r.Method == "GET" && r.URL.Path == "/api/v1/discovery/runs":
			runsQuery = r.URL.Query()
			_, _ = w.Write([]byte(`{"items":[{"run_id":"r","cidr":"10.0.0.0/24","range_from":"10.0.0.10","range_to":"10.0.0.20","site_name":"Москва","trigger":"scan","state":"queued","requested_at":"t","found":null,"new_hosts":null,"missing":null}],"total":1}`))
		case r.Method == "PUT" && r.URL.Path == "/api/v1/discovery/site-schedules/"+site:
			bodies = append(bodies, b)
			_, _ = w.Write([]byte(`{"site_id":"` + site + `","site_name":"Москва","schedule_minutes":null,"active":false,"segments":2,"revision":"2"}`))
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	code, out, _ := invoke(context.Background(), "discovery", "scan", "--context-file", path, "--target", "10.0.0.10-20", "--probes", "tcp,icmp", "--output", "table")
	if code != 0 || !strings.Contains(out, "10.0.0.20") || bodies[0]["target"] != "10.0.0.10-20" || len(bodies[0]["probes"].([]any)) != 2 {
		t.Fatal("scan", code, out, bodies)
	}
	if code, _, _ = invoke(context.Background(), "discovery", "scan-all", "--context-file", path, "--site", site); code != 0 || bodies[1]["site_id"] != site {
		t.Fatal("scan-all", code, bodies)
	}
	code, out, _ = invoke(context.Background(), "discovery", "runs", "--context-file", path, "--collector", collector, "--output", "table")
	if code != 0 || runsQuery.Get("state") != "" || runsQuery.Get("collector") != collector || !strings.Contains(out, "10.0.0.10-10.0.0.20") {
		t.Fatal("runs without explicit state", code, out, runsQuery)
	}
	if code, _, _ = invoke(context.Background(), "discovery", "runs", "--context-file", path, "--state", "open"); code != 0 || runsQuery.Get("state") != "open" {
		t.Fatal("runs open", code, runsQuery)
	}
	if code, _, _ = invoke(context.Background(), "discovery", "schedule", "--context-file", path, "--site", site, "--revision", "1", "--minutes", "off"); code != 0 || bodies[2]["schedule_minutes"] != nil || bodies[2]["revision"] != "1" {
		t.Fatal("schedule off", code, bodies)
	}
	if code, _, _ = invoke(context.Background(), "discovery", "schedule", "--context-file", path, "--site", site, "--revision", "1", "--minutes", "hourly"); code != 2 {
		t.Fatal("bad minutes must be an argument error", code)
	}
}

// C58.04: «Обнаруженные устройства» — список с фильтрами (таблица) и групповые действия по сегменту и адресам.
func TestDeviceCommands(t *testing.T) {
	network, component := identifier.New(), identifier.New()
	var bodies []map[string]any
	var paths []string
	var query url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		var b map[string]any
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&b)
		}
		switch {
		case r.Method == "GET" && r.URL.Path == "/api/v1/discovery/devices":
			query = r.URL.Query()
			_, _ = w.Write([]byte(`{"items":[{"ip":"10.0.0.10","ptr_name":"srv10.lab","kind":"linux","ports":[22],"network_name":"eth0","site_name":"Москва","disposition":"new","asset_uid":null,"systems":[],"last_seen":"t"}],"total":1}`))
		case r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/v1/discovery/devices/"):
			bodies, paths = append(bodies, b), append(paths, r.URL.Path)
			_, _ = w.Write([]byte(`{"items":[{"network_id":"` + network + `","ip":"10.0.0.10","result":"done","code":"REQUESTED"}],"done":1}`))
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	code, out, _ := invoke(context.Background(), "device", "list", "--context-file", path, "--kind", "linux", "--port", "22", "--in-registry", "false", "--q", "10.0.0.0/24", "--output", "table")
	if code != 0 || !strings.Contains(out, "srv10.lab") || query.Get("kind") != "linux" || query.Get("port") != "22" || query.Get("in_registry") != "false" || query.Get("q") != "10.0.0.0/24" {
		t.Fatal("device list", code, out, query)
	}
	code, out, _ = invoke(context.Background(), "device", "take", "--context-file", path, "--network", network, "--ips", "10.0.0.10, 10.0.0.11", "--component", component, "--output", "table")
	items, _ := bodies[0]["items"].([]any)
	if code != 0 || paths[0] != "/api/v1/discovery/devices/take" || len(items) != 2 || bodies[0]["component_id"] != component || !strings.Contains(out, "REQUESTED") {
		t.Fatal("device take", code, out, bodies)
	}
	if code, _, _ = invoke(context.Background(), "device", "ignore", "--context-file", path, "--network", network, "--ips", "10.0.0.12", "--reason", "гостевой принтер"); code != 0 || bodies[1]["reason"] != "гостевой принтер" {
		t.Fatal("device ignore", code, bodies)
	}
	if code, _, _ = invoke(context.Background(), "device", "collect", "--context-file", path, "--ips", "10.0.0.12"); code != 2 {
		t.Fatal("collect without segment must be an argument error", code)
	}
	if code, _, _ = invoke(context.Background(), "device", "erase", "--context-file", path, "--network", network, "--ips", "10.0.0.12"); code != 2 {
		t.Fatal("unknown action", code)
	}
}

// C58.05: «Установить агент» группой, список заданий (без явного --state — без фильтра), отмена.
func TestInstallCommands(t *testing.T) {
	network, install := identifier.New(), identifier.New()
	var paths []string
	var query url.Values
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		paths = append(paths, r.Method+" "+r.URL.Path)
		switch {
		case r.Method == "POST" && r.URL.Path == "/api/v1/discovery/devices/install":
			_, _ = w.Write([]byte(`{"items":[{"network_id":"` + network + `","ip":"10.0.0.10","result":"done","code":"QUEUED","install_id":"` + install + `"}],"done":1}`))
		case r.Method == "GET" && r.URL.Path == "/api/v1/discovery/installs":
			query = r.URL.Query()
			_, _ = w.Write([]byte(`{"items":[{"install_id":"` + install + `","ip":"10.0.0.10","kind":"ssh","site_name":"Москва","state":"queued","step":null,"problem":null,"agent_source_id":null,"requested_at":"t"}],"total":1}`))
		case r.Method == "POST" && r.URL.Path == "/api/v1/discovery/installs/"+install+"/cancel":
			_, _ = w.Write([]byte(`{"install_id":"` + install + `","state":"cancelled"}`))
		default:
			w.WriteHeader(400)
		}
	}))
	defer server.Close()
	path := filepath.Join(t.TempDir(), "context.json")
	if e := writeNew(path, profile{Version: 1, Server: server.URL, DevHTTP: true, Tenant: identifier.New(), User: identifier.New(), Cookie: "surveyscan_session=s", CSRF: "csrf", Expires: time.Now().Add(time.Hour)}); e != nil {
		t.Fatal(e)
	}
	code, out, _ := invoke(context.Background(), "device", "install", "--context-file", path, "--network", network, "--ips", "10.0.0.10", "--output", "table")
	if code != 0 || !strings.Contains(out, "QUEUED") || !strings.Contains(out, install) {
		t.Fatal("device install", code, out)
	}
	code, out, _ = invoke(context.Background(), "install", "list", "--context-file", path, "--output", "table")
	if code != 0 || query.Get("state") != "" || !strings.Contains(out, "10.0.0.10") {
		t.Fatal("install list", code, out, query)
	}
	if code, out, _ = invoke(context.Background(), "install", "cancel", "--context-file", path, "--id", install); code != 0 || !strings.Contains(out, "cancelled") {
		t.Fatal("install cancel", code, out)
	}
	if code, _, _ = invoke(context.Background(), "install", "cancel", "--context-file", path, "--id", "x"); code != 2 {
		t.Fatal("invalid id", code)
	}
}
