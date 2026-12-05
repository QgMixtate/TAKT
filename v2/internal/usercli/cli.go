// Package usercli implements a human API client, without database or machine credentials.
package usercli

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/diskspool"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/machinecred"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/privatefile"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

type profile struct {
	Version int       `json:"version"`
	Server  string    `json:"server"`
	CA      string    `json:"ca_file"`
	DevHTTP bool      `json:"dev_loopback_http"`
	Tenant  string    `json:"tenant_id"`
	User    string    `json:"user_id"`
	Cookie  string    `json:"cookie"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires_at"`
}
type failure struct {
	status int
	code   string
}

func (f failure) Error() string           { return f.code }
func fail(code int, message string) error { return failure{code, message} }

// portablePackage — тело загрузки portable-пакета (zip), отправляется как есть.
type portablePackage []byte

const (
	portableMaxBytes      = 128 << 20 // как portable.DefaultLimits().MaxPackageBytes у центра
	portableUploadTimeout = 6 * time.Minute
	portableMaxAttempts   = 50
)

// uploadPortable отправляет пакет, пока центр не ответит complete=true: большой пакет центр обрабатывает частями
// в пределах бюджета запроса, а повтор того же пакета продолжает с места остановки (обработанное — duplicate).
// Итог объединяет записи всех попыток: для каждой записи — первый результат, отличный от duplicate.
func uploadPortable(ctx context.Context, c *http.Client, p profile, source string, pkg []byte) ([]byte, error) {
	type record struct {
		ID          string `json:"observation_id"`
		Disposition string `json:"disposition"`
		AssetID     string `json:"asset_id,omitempty"`
		Reason      string `json:"reason_code,omitempty"`
	}
	type report struct {
		SourceID  string   `json:"source_id"`
		Records   []record `json:"records"`
		Complete  bool     `json:"complete"`
		Remaining int      `json:"remaining"`
		Attempts  int      `json:"attempts"`
	}
	merged := report{Records: []record{}}
	index := map[string]int{}
	for attempt := 1; attempt <= portableMaxAttempts; attempt++ {
		raw, _, e := call(ctx, c, p, "POST", "/api/v1/sources/"+source+"/portable-import", portablePackage(pkg))
		if e != nil {
			return nil, e
		}
		var r report
		if json.Unmarshal(raw, &r) != nil {
			return nil, fail(5, "INVALID_RESPONSE")
		}
		merged.SourceID, merged.Complete, merged.Remaining, merged.Attempts = r.SourceID, r.Complete, r.Remaining, attempt
		for _, rec := range r.Records {
			if i, seen := index[rec.ID]; seen {
				if merged.Records[i].Disposition == "duplicate" && rec.Disposition != "duplicate" {
					merged.Records[i] = rec
				}
				continue
			}
			index[rec.ID] = len(merged.Records)
			merged.Records = append(merged.Records, rec)
		}
		if r.Complete {
			break
		}
	}
	if !merged.Complete {
		return nil, fail(5, "PORTABLE_IMPORT_INCOMPLETE")
	}
	return json.Marshal(merged)
}

func client(p profile) (*http.Client, error) {
	u, e := url.Parse(p.Server)
	if e != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" {
		return nil, fail(2, "INVALID_SERVER_ORIGIN")
	}
	loop := u.Hostname() == "127.0.0.1" || u.Hostname() == "localhost" || u.Hostname() == "::1"
	if u.Scheme != "https" && !(u.Scheme == "http" && p.DevHTTP && loop) {
		return nil, fail(2, "HTTPS_REQUIRED")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if p.CA != "" {
		raw, e := boundedFile(p.CA, 65536)
		if e != nil || len(raw) > 65536 {
			return nil, fail(2, "INVALID_CA_FILE")
		}
		roots, e := x509.SystemCertPool()
		if e != nil {
			roots = x509.NewCertPool()
		}
		if !roots.AppendCertsFromPEM(raw) {
			return nil, fail(2, "INVALID_CA_FILE")
		}
		transport.TLSClientConfig.RootCAs = roots
	}
	return &http.Client{Timeout: 15 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}
func call(ctx context.Context, c *http.Client, p profile, method, path string, body any, extra ...http.Header) ([]byte, *http.Response, error) {
	var input io.Reader
	contentType := "application/json"
	if pkg, ok := body.(portablePackage); ok {
		input, contentType = bytes.NewReader(pkg), "application/zip"
	} else if body != nil {
		raw, e := json.Marshal(body)
		if e != nil {
			return nil, nil, fail(2, "INVALID_REQUEST")
		}
		input = bytes.NewReader(raw)
	}
	r, e := http.NewRequestWithContext(ctx, method, p.Server+path, input)
	if e != nil {
		return nil, nil, fail(2, "INVALID_REQUEST")
	}
	for _, headers := range extra {
		for key, values := range headers {
			r.Header[key] = values
		}
	}
	r.Header.Set("Accept", "application/json")
	if body != nil {
		r.Header.Set("Content-Type", contentType)
	}
	if p.Cookie != "" {
		r.Header.Set("Cookie", p.Cookie)
	}
	if method != "GET" {
		r.Header.Set("Origin", p.Server)
		if p.CSRF != "" {
			r.Header.Set("X-CSRF-Token", p.CSRF)
		}
	}
	response, e := c.Do(r)
	if e != nil {
		return nil, nil, fail(5, "NETWORK_OR_TLS_UNAVAILABLE")
	}
	defer response.Body.Close()
	raw, e := io.ReadAll(io.LimitReader(response.Body, 2*1048576+1))
	if e != nil || len(raw) > 2*1048576 {
		return nil, response, fail(5, "INVALID_RESPONSE")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		exit := 6
		switch response.StatusCode {
		case 401, 403:
			exit = 3
		case 404:
			exit = 4
		case 429, 502, 503, 504:
			exit = 5
		}
		return nil, response, fail(exit, fmt.Sprintf("HTTP_%d", response.StatusCode))
	}
	if len(raw) > 0 && !json.Valid(raw) {
		return nil, response, fail(5, "INVALID_JSON_RESPONSE")
	}
	return raw, response, nil
}
func boundedFile(path string, limit int64) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errors.New("bounded regular file required")
	}
	raw, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil || int64(len(raw)) > limit {
		return nil, errors.New("input too large")
	}
	return raw, nil
}
func emit(w io.Writer, v any) error {
	if e := json.NewEncoder(w).Encode(v); e != nil {
		return fail(5, "OUTPUT_UNAVAILABLE")
	}
	return nil
}
func show(w io.Writer, p profile) error {
	return emit(w, map[string]any{"server": p.Server, "tenant_id": p.Tenant, "user_id": p.User, "expires_at": p.Expires, "expired": !time.Now().Before(p.Expires)})
}
func writeNew(path string, p profile) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return fail(2, "CONTEXT_UNAVAILABLE")
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return fail(2, "CONTEXT_UNAVAILABLE")
	}
	f, e := os.CreateTemp(dir, ".surveyscan-context-*")
	if e != nil {
		return fail(2, "CONTEXT_UNAVAILABLE")
	}
	defer os.Remove(f.Name())
	if _, e = f.Write(raw); e != nil {
		f.Close()
		return fail(2, "CONTEXT_UNAVAILABLE")
	}
	if e = f.Sync(); e != nil {
		f.Close()
		return fail(2, "CONTEXT_UNAVAILABLE")
	}
	if e = f.Close(); e != nil {
		return fail(2, "CONTEXT_UNAVAILABLE")
	}
	// Publish only a complete private file; never overwrite an existing tenant/session context.
	if e = os.Link(f.Name(), path); e != nil {
		return fail(2, "CONTEXT_ALREADY_EXISTS_OR_UNAVAILABLE")
	}
	if e = diskspool.SyncDir(dir); e != nil {
		return fail(2, "CONTEXT_DURABILITY_UNAVAILABLE")
	}
	return nil
}
func read(path string) (profile, error) {
	var p profile
	exists, e := machinecred.ReadOptional(path, &p)
	if e != nil || !exists || p.Version != 1 || !identifier.Valid(p.Tenant) || !identifier.Valid(p.User) || !strings.HasPrefix(p.Cookie, "surveyscan_session=") || strings.ContainsAny(p.Cookie+p.CSRF, "\r\n\x00") || len(p.Cookie) > 4096 || p.CSRF == "" {
		return p, fail(2, "INVALID_PRIVATE_CONTEXT")
	}
	return p, nil
}
func execute(ctx context.Context, args []string, out io.Writer) error {
	if len(args) == 1 && (args[0] == "help" || args[0] == "--help") {
		return emit(out, map[string]any{"commands": []string{"login --server URL --username USER --password-file PRIVATE --context-file PRIVATE [--ca-file CA]", "context show --context-file PRIVATE", "assets list --context-file PRIVATE [--limit 1..200 --cursor CURSOR]", "assets get --context-file PRIVATE --id UUID", "sources list|get|status --context-file PRIVATE [--id UUID]", "profiles get --context-file PRIVATE --id UUID", "profiles set --context-file PRIVATE --id UUID --revision REV --profile-file JSON", "sources portable-import --context-file PRIVATE --id SOURCE_UUID --package FILE", "reconciliation list --context-file PRIVATE [--state open|resolved|dismissed]", "reconciliation resolve --context-file PRIVATE --id CONFLICT_UUID --action attach|create_asset|confirm|dismiss [--asset ASSET_UUID] [--revision REV]", "diagnostics --context-file PRIVATE", "local-status --diagnostics-file PRIVATE", "status --context-file PRIVATE", "logout --context-file PRIVATE", "version", "warehouse units|stock|movements|verify --context-file PRIVATE [--state S --holder ID --asset ID]", "warehouse act --context-file PRIVATE --id MOVEMENT", "warehouse move --context-file PRIVATE --operation-file OPERATION.json", "site list --context-file PRIVATE [--q TEXT --has collectors|agents|assets|networks|infra_objects|empty|deletable --sort name|fallback|collectors|agents|assets|networks|infra_objects --order asc|desc --limit 1..500]", "site create --context-file PRIVATE --name NAME --fallback TEAM_SUBJECT_UUID", "site rename --context-file PRIVATE --id SITE_UUID --revision REV --name NAME [--fallback TEAM_SUBJECT_UUID]", "site delete --context-file PRIVATE --id SITE_UUID --revision REV", "segment list --context-file PRIVATE [--site ID --collector ID --origin manual|reported --state active|inactive --stale --q TEXT|IP|CIDR --sort name|cidr|site|origin|reported_at|created_at|present_hosts|last_run_at --order asc|desc --limit 1..500]", "segment proposals --context-file PRIVATE [--site ID --collector ID --reason routed|too_wide|other_collector --state proposed|accepted|rejected|all --q IP|CIDR]", "segment accept --context-file PRIVATE --id PROPOSAL_UUID --revision REV [--cidrs A/22,B/22] [--name NAME]", "segment reject --context-file PRIVATE --id PROPOSAL_UUID --revision REV", "discovery scan --context-file PRIVATE --target IP|IP-IP|IP-N|CIDR [--collector ID] [--probes tcp,arp,icmp]", "discovery scan-all --context-file PRIVATE [--site ID | --collector ID]", "discovery runs --context-file PRIVATE [--site ID --collector ID --state queued|running|done|failed|open --trigger manual|schedule|all|site_schedule|scan --limit 1..500]", "discovery schedule --context-file PRIVATE --site ID --revision REV --minutes 60..10080|off", "device list --context-file PRIVATE [--site ID --collector ID --network ID --q IP|RANGE|CIDR|NAME --kind windows|linux|network|web|unknown --disposition new|taken|ignored --port N --in-registry true|false --bound true|false --sort ip|ptr|first_seen|last_seen --limit 1..500]", "device ignore|unignore|collect|take|bind|install --context-file PRIVATE --network SEGMENT_ID --ips IP,IP,... [--reason TEXT] [--kind auto|ssh|winrm|snmp --credential ID] [--component COMPONENT_ID]", "install list --context-file PRIVATE [--site ID --collector ID --state queued|running|done|failed|cancelled|open --q IP|CIDR]", "install cancel --context-file PRIVATE --id INSTALL_UUID"}, "output": "JSON by default; --output table for resource commands", "exit_codes": map[string]int{"success": 0, "arguments_or_private_context": 2, "authentication_or_policy": 3, "not_found": 4, "network_tls_timeout_or_dependency": 5, "other_api_failure": 6}})
	}
	if len(args) == 0 {
		return fail(2, "COMMAND_REQUIRED")
	}
	operation := args[0]
	args = args[1:]
	if operation == "assets" || operation == "sources" || operation == "context" || operation == "profiles" || operation == "reconciliation" || operation == "warehouse" || operation == "site" || operation == "segment" || operation == "discovery" || operation == "device" || operation == "install" {
		if len(args) == 0 {
			return fail(2, "SUBCOMMAND_REQUIRED")
		}
		operation += " " + args[0]
		args = args[1:]
	}
	f := flag.NewFlagSet(operation, flag.ContinueOnError)
	f.SetOutput(io.Discard)
	contextFile := f.String("context-file", "", "")
	diagnosticsFile := f.String("diagnostics-file", "", "")
	server := f.String("server", "", "")
	username := f.String("username", "", "")
	password := f.String("password-file", "", "")
	ca := f.String("ca-file", "", "")
	devHTTP := f.Bool("dev-loopback-http", false, "")
	id := f.String("id", "", "")
	limit := f.Int("limit", 50, "")
	cursor := f.String("cursor", "", "")
	optionsFile := f.String("profile-file", "", "")
	revision := f.String("revision", "", "")
	packageFile := f.String("package", "", "")
	state := f.String("state", "open", "")
	action := f.String("action", "", "")
	asset := f.String("asset", "", "")
	holder := f.String("holder", "", "")
	operationFile := f.String("operation-file", "", "")
	format := f.String("output", "json", "")
	name := f.String("name", "", "")
	fallback := f.String("fallback", "", "")
	q := f.String("q", "", "")
	has := f.String("has", "", "")
	sortBy := f.String("sort", "", "")
	order := f.String("order", "", "")
	siteID := f.String("site", "", "")
	collectorID := f.String("collector", "", "")
	origin := f.String("origin", "", "")
	reason := f.String("reason", "", "")
	stale := f.Bool("stale", false, "")
	cidrs := f.String("cidrs", "", "")
	target := f.String("target", "", "")
	probes := f.String("probes", "", "")
	trigger := f.String("trigger", "", "")
	minutes := f.String("minutes", "", "")
	networkID := f.String("network", "", "")
	ips := f.String("ips", "", "")
	kind := f.String("kind", "", "")
	credential := f.String("credential", "", "")
	component := f.String("component", "", "")
	port := f.Int("port", 0, "")
	inRegistry := f.String("in-registry", "", "")
	bound := f.String("bound", "", "")
	disposition := f.String("disposition", "", "")
	if f.Parse(args) != nil || f.NArg() != 0 || (*contextFile == "" && operation != "local-status") {
		return fail(2, "INVALID_ARGUMENTS")
	}
	if *format != "json" && *format != "table" {
		return fail(2, "INVALID_OUTPUT_FORMAT")
	}
	if *format == "table" && (operation == "login" || operation == "logout" || operation == "context show" || operation == "local-status") {
		return fail(2, "TABLE_OUTPUT_NOT_SUPPORTED_FOR_COMMAND")
	}
	if operation == "local-status" {
		var d contracts.RuntimeDiagnostics
		exists, e := machinecred.ReadOptional(*diagnosticsFile, &d)
		if e != nil || !exists || d.Collected.IsZero() || d.CertificateExpires.IsZero() {
			return fail(2, "INVALID_DIAGNOSTICS_FILE")
		}
		raw, _ := json.Marshal(d)
		v, e := wire.New()
		if e != nil || v.Validate("RuntimeDiagnostics", raw) != nil {
			return fail(2, "INVALID_DIAGNOSTICS_FILE")
		}
		return emit(out, d)
	}
	if operation != "login" && (*server != "" || *username != "" || *password != "" || *ca != "" || *devHTTP) {
		return fail(2, "LOGIN_FLAGS_NOT_ALLOWED")
	}
	if operation == "login" {
		if _, e := os.Lstat(*contextFile); !os.IsNotExist(e) {
			return fail(2, "CONTEXT_ALREADY_EXISTS_OR_UNAVAILABLE")
		}
		p := profile{Version: 1, Server: *server, CA: *ca, DevHTTP: *devHTTP}
		c, e := client(p)
		if e != nil {
			return e
		}
		defer c.CloseIdleConnections()
		raw, e := privatefile.Read(*password, 1026)
		if e != nil || len(raw) == 0 || *username == "" {
			return fail(2, "PRIVATE_PASSWORD_FILE_REQUIRED")
		}
		secret := strings.TrimRight(string(raw), "\r\n")
		if len(secret) == 0 || len(secret) > 1024 {
			return fail(2, "INVALID_PASSWORD_FILE")
		}
		body, response, e := call(ctx, c, p, "POST", "/api/v1/auth/sessions", map[string]string{"username": *username, "password": secret})
		if e != nil {
			return e
		}
		var session struct {
			Tenant  string    `json:"tenant_id"`
			User    string    `json:"user_id"`
			Expires time.Time `json:"expires_at"`
			CSRF    string    `json:"csrf_token"`
		}
		if json.Unmarshal(body, &session) != nil || !identifier.Valid(session.Tenant) || !identifier.Valid(session.User) || session.CSRF == "" || !time.Now().Before(session.Expires) {
			return fail(5, "INVALID_SESSION_RESPONSE")
		}
		for _, cookie := range response.Cookies() {
			if cookie.Name == "surveyscan_session" {
				if p.Cookie != "" {
					return fail(5, "INVALID_SESSION_COOKIE")
				}
				p.Cookie = cookie.Name + "=" + cookie.Value
			}
		}
		if p.Cookie == "" {
			return fail(5, "SESSION_COOKIE_MISSING")
		}
		p.Tenant = session.Tenant
		p.User = session.User
		p.CSRF = session.CSRF
		p.Expires = session.Expires
		if e = writeNew(*contextFile, p); e != nil {
			_, _, _ = call(ctx, c, p, "DELETE", "/api/v1/auth/session", nil)
			return e
		}
		return show(out, p)
	}
	p, e := read(*contextFile)
	if e != nil {
		return e
	}
	if operation == "context show" {
		return show(out, p)
	}
	c, e := client(p)
	if e != nil {
		return e
	}
	defer c.CloseIdleConnections()
	if operation == "logout" {
		_, _, e = call(ctx, c, p, "DELETE", "/api/v1/auth/session", nil)
		var rejected failure
		if e != nil && (!errors.As(e, &rejected) || rejected.code != "HTTP_401") {
			return e
		}
		if e = os.Remove(*contextFile); e != nil {
			return fail(2, "CONTEXT_UNAVAILABLE")
		}
		if e = diskspool.SyncDir(filepath.Dir(*contextFile)); e != nil {
			return fail(2, "CONTEXT_DURABILITY_UNAVAILABLE")
		}
		return emit(out, map[string]bool{"logged_out": true})
	}
	if !time.Now().Before(p.Expires) {
		return fail(3, "SESSION_EXPIRED")
	}
	if operation == "profiles get" || operation == "profiles set" {
		if !identifier.Valid(*id) {
			return fail(2, "INVALID_RESOURCE_ID")
		}
		method := "GET"
		var body any
		headers := http.Header{}
		if operation == "profiles set" {
			method = "PATCH"
			raw, e := boundedFile(*optionsFile, 4096)
			if e != nil || len(raw) > 4096 || !json.Valid(raw) || *revision == "" {
				return fail(2, "INVALID_PROFILE_FILE_OR_REVISION")
			}
			body = json.RawMessage(raw)
			headers.Set("If-Match", fmt.Sprintf(`"profile:%s:%s"`, *id, *revision))
		}
		raw, _, e := call(ctx, c, p, method, "/api/v1/sources/"+*id+"/profile", body, headers)
		if e != nil {
			return e
		}
		if e = render(out, raw, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	if operation == "reconciliation list" || operation == "reconciliation resolve" {
		// C25.02: очередь ручного разбора конфликтов сопоставления
		var raw []byte
		if operation == "reconciliation list" {
			if *state != "open" && *state != "resolved" && *state != "dismissed" {
				return fail(2, "INVALID_STATE")
			}
			raw, _, e = call(ctx, c, p, "GET", "/api/v1/reconciliation/conflicts?state="+*state+"&limit=100", nil)
		} else {
			if !identifier.Valid(*id) || *action == "" || *asset != "" && !identifier.Valid(*asset) {
				return fail(2, "INVALID_ARGUMENTS")
			}
			body := map[string]string{"action": *action}
			if *asset != "" {
				body["asset_uid"] = *asset
			}
			if *revision != "" {
				body["revision"] = *revision
			}
			raw, _, e = call(ctx, c, p, "POST", "/api/v1/reconciliation/conflicts/"+*id+"/resolve", body)
		}
		if e != nil {
			return e
		}
		if e = render(out, raw, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	if strings.HasPrefix(operation, "warehouse ") {
		// W2 (C42.03): склад из командной строки — чтение и операция из JSON-файла (формат API POST /api/v1/warehouse/movements)
		method, path := "GET", ""
		var body any
		q := url.Values{}
		for k, v := range map[string]string{"state": *state, "holder": *holder, "asset": *asset} {
			if v != "" && !(k == "state" && v == "open") {
				if k != "state" && !identifier.Valid(v) {
					return fail(2, "INVALID_RESOURCE_ID")
				}
				q.Set(k, v)
			}
		}
		switch operation {
		case "warehouse units":
			path = "/api/v1/warehouse/units?" + q.Encode()
		case "warehouse stock":
			path = "/api/v1/warehouse/stock"
		case "warehouse movements":
			q.Del("state")
			q.Del("holder")
			path = "/api/v1/warehouse/movements?" + q.Encode()
		case "warehouse act":
			if !identifier.Valid(*id) {
				return fail(2, "INVALID_RESOURCE_ID")
			}
			path = "/api/v1/warehouse/movements/" + *id
		case "warehouse verify":
			path = "/api/v1/warehouse/verify"
		case "warehouse move":
			raw, e := boundedFile(*operationFile, 1<<20)
			var op map[string]any
			if e != nil || json.Unmarshal(raw, &op) != nil {
				return fail(2, "INVALID_OPERATION_FILE")
			}
			method, path, body = "POST", "/api/v1/warehouse/movements", op
		default:
			return fail(2, "UNKNOWN_COMMAND")
		}
		raw, _, e := call(ctx, c, p, method, strings.TrimSuffix(path, "?"), body)
		if e != nil {
			return e
		}
		if e = render(out, raw, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	if strings.HasPrefix(operation, "site ") {
		// C58.01 (№156): площадки из командной строки — тот же API, что Web «Площадки» (изменения — администратор).
		method, path := "GET", ""
		var body any
		if operation != "site list" && operation != "site create" && !identifier.Valid(*id) {
			return fail(2, "INVALID_RESOURCE_ID")
		}
		if *fallback != "" && !identifier.Valid(*fallback) {
			return fail(2, "INVALID_RESOURCE_ID")
		}
		switch operation {
		case "site list":
			v := url.Values{}
			for k, x := range map[string]string{"q": *q, "has": *has, "sort": *sortBy, "order": *order} {
				if x != "" {
					v.Set(k, x)
				}
			}
			if *limit < 1 || *limit > 500 {
				return fail(2, "INVALID_PAGINATION")
			}
			v.Set("limit", fmt.Sprint(*limit))
			path = "/api/v1/sites?" + v.Encode()
		case "site create":
			if *name == "" || *fallback == "" {
				return fail(2, "INVALID_ARGUMENTS")
			}
			method, path, body = "POST", "/api/v1/sites", map[string]string{"name": *name, "fallback_subject_id": *fallback}
		case "site rename":
			if *revision == "" || (*name == "" && *fallback == "") {
				return fail(2, "INVALID_ARGUMENTS")
			}
			patch := map[string]string{"revision": *revision}
			if *name != "" {
				patch["name"] = *name
			}
			if *fallback != "" {
				patch["fallback_subject_id"] = *fallback
			}
			method, path, body = "PATCH", "/api/v1/sites/"+*id, patch
		case "site delete":
			if *revision == "" {
				return fail(2, "INVALID_ARGUMENTS")
			}
			method, path, body = "POST", "/api/v1/sites/"+*id+"/delete", map[string]string{"revision": *revision}
		default:
			return fail(2, "UNKNOWN_COMMAND")
		}
		raw, _, e := call(ctx, c, p, method, path, body)
		if e != nil {
			return e
		}
		if e = render(out, raw, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	if strings.HasPrefix(operation, "segment ") {
		// C58.02: сегменты площадки и «найдены, включить?» — тот же API, что Web «Обнаружение» (решения — администратор).
		method, path := "GET", ""
		var body any
		for _, v := range []string{*siteID, *collectorID} {
			if v != "" && !identifier.Valid(v) {
				return fail(2, "INVALID_RESOURCE_ID")
			}
		}
		if (operation == "segment accept" || operation == "segment reject") && (!identifier.Valid(*id) || *revision == "") {
			return fail(2, "INVALID_ARGUMENTS")
		}
		if *limit < 1 || *limit > 500 {
			return fail(2, "INVALID_PAGINATION")
		}
		v := url.Values{"limit": []string{fmt.Sprint(*limit)}}
		for k, x := range map[string]string{"site": *siteID, "collector": *collectorID, "q": *q, "sort": *sortBy, "order": *order} {
			if x != "" {
				v.Set(k, x)
			}
		}
		switch operation {
		case "segment list":
			for k, x := range map[string]string{"origin": *origin, "state": *state} {
				if x != "" && !(k == "state" && x == "open") {
					v.Set(k, x)
				}
			}
			if *stale {
				v.Set("stale", "true")
			}
			path = "/api/v1/segments?" + v.Encode()
		case "segment proposals":
			if *reason != "" {
				v.Set("reason", *reason)
			}
			if *state != "" && *state != "open" {
				v.Set("state", *state)
			}
			path = "/api/v1/segments/proposals?" + v.Encode()
		case "segment accept":
			in := map[string]any{"revision": *revision}
			if *cidrs != "" {
				in["cidrs"] = strings.Split(*cidrs, ",")
			}
			if *name != "" {
				in["name"] = *name
			}
			method, path, body = "POST", "/api/v1/segments/proposals/"+*id+"/accept", in
		case "segment reject":
			method, path, body = "POST", "/api/v1/segments/proposals/"+*id+"/reject", map[string]string{"revision": *revision}
		default:
			return fail(2, "UNKNOWN_COMMAND")
		}
		raw, _, e := call(ctx, c, p, method, path, body)
		if e != nil {
			return e
		}
		if e = render(out, raw, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	if strings.HasPrefix(operation, "discovery ") {
		// C58.03: «Сканировать сейчас», «Обнаружить всё», ход обнаружений, расписание площадки (оператор).
		method, path := "GET", ""
		var body any
		for _, v := range []string{*siteID, *collectorID} {
			if v != "" && !identifier.Valid(v) {
				return fail(2, "INVALID_RESOURCE_ID")
			}
		}
		switch operation {
		case "discovery scan":
			if *target == "" {
				return fail(2, "INVALID_ARGUMENTS")
			}
			in := map[string]any{"target": *target}
			if *collectorID != "" {
				in["collector_id"] = *collectorID
			}
			if *probes != "" {
				in["probes"] = strings.Split(*probes, ",")
			}
			method, path, body = "POST", "/api/v1/discovery/scan", in
		case "discovery scan-all":
			in := map[string]string{}
			if *siteID != "" {
				in["site_id"] = *siteID
			}
			if *collectorID != "" {
				in["collector_id"] = *collectorID
			}
			method, path, body = "POST", "/api/v1/discovery/scan-all", in
		case "discovery runs":
			if *limit < 1 || *limit > 500 {
				return fail(2, "INVALID_PAGINATION")
			}
			v := url.Values{"limit": []string{fmt.Sprint(*limit)}}
			for k, x := range map[string]string{"site": *siteID, "collector": *collectorID, "trigger": *trigger, "sort": *sortBy, "order": *order} {
				if x != "" {
					v.Set(k, x)
				}
			}
			f.Visit(func(x *flag.Flag) { // --state задан явно (по умолчанию у общего флага — «open» для разбора конфликтов)
				if x.Name == "state" {
					v.Set("state", *state)
				}
			})
			path = "/api/v1/discovery/runs?" + v.Encode()
		case "discovery schedule":
			if !identifier.Valid(*siteID) || *revision == "" || *minutes == "" {
				return fail(2, "INVALID_ARGUMENTS")
			}
			in := map[string]any{"revision": *revision, "schedule_minutes": nil}
			if *minutes != "off" {
				n, e := strconv.Atoi(*minutes)
				if e != nil {
					return fail(2, "INVALID_ARGUMENTS")
				}
				in["schedule_minutes"] = n
			}
			method, path, body = "PUT", "/api/v1/discovery/site-schedules/"+*siteID, in
		default:
			return fail(2, "UNKNOWN_COMMAND")
		}
		raw, _, e := call(ctx, c, p, method, path, body)
		if e != nil {
			return e
		}
		if e = render(out, raw, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	if strings.HasPrefix(operation, "install ") {
		// C58.05: задания «Установить агент» — список и отмена ожидающего.
		for _, v := range []string{*siteID, *collectorID} {
			if v != "" && !identifier.Valid(v) {
				return fail(2, "INVALID_RESOURCE_ID")
			}
		}
		method, path := "GET", ""
		var body any
		switch operation {
		case "install list":
			if *limit < 1 || *limit > 500 {
				return fail(2, "INVALID_PAGINATION")
			}
			v := url.Values{"limit": []string{fmt.Sprint(*limit)}}
			for k, x := range map[string]string{"site": *siteID, "collector": *collectorID, "q": *q, "sort": *sortBy, "order": *order} {
				if x != "" {
					v.Set(k, x)
				}
			}
			f.Visit(func(x *flag.Flag) {
				if x.Name == "state" {
					v.Set("state", *state)
				}
			})
			path = "/api/v1/discovery/installs?" + v.Encode()
		case "install cancel":
			if !identifier.Valid(*id) {
				return fail(2, "INVALID_RESOURCE_ID")
			}
			method, path, body = "POST", "/api/v1/discovery/installs/"+*id+"/cancel", map[string]string{}
		default:
			return fail(2, "UNKNOWN_COMMAND")
		}
		raw, _, e := call(ctx, c, p, method, path, body)
		if e != nil {
			return e
		}
		if e = render(out, raw, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	if strings.HasPrefix(operation, "device ") {
		// C58.04: «Обнаруженные устройства» — список с фильтрами и групповые действия.
		for _, v := range []string{*siteID, *collectorID, *networkID, *credential, *component} {
			if v != "" && !identifier.Valid(v) {
				return fail(2, "INVALID_RESOURCE_ID")
			}
		}
		method, path := "POST", ""
		var body any
		if operation == "device list" {
			if *limit < 1 || *limit > 500 {
				return fail(2, "INVALID_PAGINATION")
			}
			v := url.Values{"limit": []string{fmt.Sprint(*limit)}}
			for k, x := range map[string]string{"site": *siteID, "collector": *collectorID, "network": *networkID, "q": *q, "kind": *kind, "disposition": *disposition,
				"in_registry": *inRegistry, "bound": *bound, "sort": *sortBy, "order": *order} {
				if x != "" {
					v.Set(k, x)
				}
			}
			if *port > 0 {
				v.Set("port", fmt.Sprint(*port))
			}
			method, path = "GET", "/api/v1/discovery/devices?"+v.Encode()
		} else {
			action := strings.TrimPrefix(operation, "device ")
			if action != "ignore" && action != "unignore" && action != "collect" && action != "take" && action != "bind" && action != "install" {
				return fail(2, "UNKNOWN_COMMAND")
			}
			if !identifier.Valid(*networkID) || *ips == "" {
				return fail(2, "INVALID_ARGUMENTS")
			}
			items := []map[string]string{}
			for _, ip := range strings.Split(*ips, ",") {
				items = append(items, map[string]string{"network_id": *networkID, "ip": strings.TrimSpace(ip)})
			}
			in := map[string]any{"items": items}
			for k, x := range map[string]string{"reason": *reason, "kind": *kind, "credential_id": *credential, "component_id": *component} {
				if x != "" {
					in[k] = x
				}
			}
			path, body = "/api/v1/discovery/devices/"+action, in
		}
		raw, _, e := call(ctx, c, p, method, path, body)
		if e != nil {
			return e
		}
		if e = render(out, raw, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	if operation == "sources portable-import" {
		// C23.03: загрузка portable-пакета; центр проверяет подписи сам, повтор того же пакета не создаёт дублей.
		if !identifier.Valid(*id) {
			return fail(2, "INVALID_RESOURCE_ID")
		}
		raw, e := boundedFile(*packageFile, portableMaxBytes)
		if e != nil {
			return fail(2, "INVALID_PACKAGE_FILE")
		}
		c.Timeout = portableUploadTimeout
		result, e := uploadPortable(ctx, c, p, *id, raw)
		if e != nil {
			return e
		}
		if e = render(out, result, operation, *format); e != nil {
			return fail(5, "OUTPUT_UNAVAILABLE")
		}
		return nil
	}
	var path string
	switch operation {
	case "assets list", "sources list":
		if *limit < 1 || *limit > 200 || len(*cursor) > 2048 {
			return fail(2, "INVALID_PAGINATION")
		}
		query := url.Values{"limit": []string{fmt.Sprint(*limit)}}
		if *cursor != "" {
			query.Set("cursor", *cursor)
		}
		path = "/api/v1/" + strings.Fields(operation)[0] + "?" + query.Encode()
	case "assets get", "sources get", "sources status":
		if !identifier.Valid(*id) {
			return fail(2, "INVALID_RESOURCE_ID")
		}
		path = "/api/v1/" + strings.Fields(operation)[0] + "/" + *id
	case "diagnostics":
		path = "/api/v1/diagnostics"
	case "status":
		path = "/health/ready"
	default:
		return fail(2, "UNKNOWN_COMMAND")
	}
	raw, _, e := call(ctx, c, p, "GET", path, nil)
	if e != nil {
		return e
	}
	if e = render(out, raw, operation, *format); e != nil {
		return fail(5, "OUTPUT_UNAVAILABLE")
	}
	return nil
}

// Run returns stable process exit codes; errors never echo response bodies or supplied credentials.
func Run(ctx context.Context, args []string, out, errOut io.Writer) int {
	e := execute(ctx, args, out)
	if e == nil {
		return 0
	}
	var f failure
	if !errors.As(e, &f) {
		f = failure{5, "OPERATION_UNAVAILABLE"}
	}
	_ = emit(errOut, map[string]string{"error": f.code})
	return f.status
}
