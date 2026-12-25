package app

import (
	"encoding/json"
	"fmt"
	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"net/http"
	"strings"
)

// NewHTTP связывает реализации auth с fail-closed gates будущих доменных handlers.
func NewHTTP(auth *access.HTTP, health http.Handler, registry ...*Registry) (http.Handler, error) {
	mux := http.NewServeMux()
	if len(registry) > 0 && registry[0] != nil {
		auth.Directory = registry[0].directoryMainLogin(auth) // №159: учётка AD — и с основного экрана входа
		if registry[0].Accounts != nil {
			auth.Gate = registry[0].licenseGate // C56.03
		}
	}
	auth.Register(mux)
	if len(registry) > 0 && registry[0] != nil {
		mux.HandleFunc("POST /api/v1/auth/directory-sessions", registry[0].directoryLoginHandler(auth)) // портал: вход по AD
		for route, handler := range registry[0].samlHandlers(auth) {                                    // S9: единый вход
			mux.HandleFunc(route, handler)
		}
	}
	mux.HandleFunc("GET /api/v1/contracts/c12", func(w http.ResponseWriter, r *http.Request) {
		b, e := contracts.Files.ReadFile("c12.openapi.json")
		if e != nil {
			access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("GET /api/v1/contracts/c15", func(w http.ResponseWriter, req *http.Request) {
		b, err := contracts.C15API12Files.ReadFile("c15.openapi.json")
		if err != nil {
			access.APIError(w, 503, "TEMPORARILY_UNAVAILABLE")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(b)
	})
	implementations := map[string]http.Handler{}
	if len(registry) > 0 && registry[0] != nil {
		implementations = registry[0].Handlers()
		if registry[0].Machine != nil {
			mux.Handle("GET /api/v1/sources/{source_id}/profile", auth.Wrap("sources:read", false, http.HandlerFunc(registry[0].Machine.humanProfile)))
			mux.Handle("PATCH /api/v1/sources/{source_id}/profile", auth.Wrap("sources:admin", true, http.HandlerFunc(registry[0].Machine.humanProfile)))
			mux.HandleFunc("POST /api/v1/machine/profile", registry[0].Machine.machineProfile)
			mux.HandleFunc("POST /api/v1/machine/inventory-profile", registry[0].Machine.inventoryProfile12)
			mux.Handle("GET /api/v1/sources/{source_id}/inventory-profile", auth.Wrap("sources:read", false, http.HandlerFunc(registry[0].Machine.humanInventoryProfile12)))
			mux.HandleFunc("POST /api/v1/machine/inventory-capabilities", registry[0].Machine.inventoryCapabilities)
			mux.HandleFunc("POST /api/v1/machine/discovery-jobs", registry[0].Machine.discoveryMachine)
			mux.HandleFunc("POST /api/v1/machine/discovery-results", registry[0].Machine.discoveryMachine)
			mux.HandleFunc("POST /api/v1/machine/discovery-progress", registry[0].Machine.discoveryMachine)
			mux.HandleFunc("POST /api/v1/machine/networks", registry[0].Machine.networksMachine)   // C58.02
			mux.HandleFunc("POST /api/v1/machine/l2-reports", registry[0].Machine.l2Machine)       // C58.09
			mux.HandleFunc("POST /api/v1/machine/discovery-take", registry[0].Machine.takeMachine) // C58.04
			mux.HandleFunc("POST /api/v1/machine/agent-installs", registry[0].installMachine)      // C58.05
			mux.HandleFunc("POST /api/v1/machine/agent-installs/{install_id}/report", registry[0].installMachine)
			mux.HandleFunc("GET /api/v1/machine/installers/{name}", registry[0].installMachine)
			mux.HandleFunc("POST /api/v1/machine/platform-snapshots", registry[0].platformMachine)
			mux.HandleFunc("POST /api/v1/machine/metrics", registry[0].metricsMachine)
			mux.HandleFunc("POST /api/v1/machine/probe-targets", registry[0].probeMachine)
			mux.HandleFunc("POST /api/v1/machine/probe-results", registry[0].probeMachine)
			mux.HandleFunc("POST /api/v1/machine/collect-targets", registry[0].collectMachine)
			for _, op := range []string{"grant", "secret", "report", "hostkey", "tlscert"} {
				mux.HandleFunc("POST /api/v1/machine/collect-targets/{target_id}/"+op, registry[0].collectMachine)
			}
			mux.Handle("GET /api/v1/diagnostics", auth.Wrap("sources:read", false, http.HandlerFunc(registry[0].Machine.diagnostics)))
			mux.Handle("GET /api/v1/metrics", auth.Wrap("sources:read", false, http.HandlerFunc(registry[0].Machine.diagnostics)))
		}
		mux.Handle("GET /api/v1/assets/{asset_uid}/inventory", auth.Wrap("assets:read", false, registry[0].inventoryHandler()))
		mux.Handle("GET /api/v1/assets/{asset_uid}/inventory/facts/{section}", auth.Wrap("assets:read", false, registry[0].inventoryRecordsHandler12()))
		mux.Handle("GET /api/v1/reconciliation/conflicts", auth.Wrap("assets:read", false, registry[0].conflictsHandler()))
		mux.Handle("POST /api/v1/reconciliation/conflicts/{conflict_id}/resolve", auth.Wrap("assets:write", false, registry[0].resolveConflictHandler()))
		mux.Handle("GET /api/v1/search", auth.Wrap("assets:read", false, registry[0].searchHandler()))
		mux.Handle("POST /api/v1/search/rebuild", auth.Wrap("sources:admin", false, registry[0].searchRebuildHandler()))
		for route, handler := range registry[0].csvHandlers() {
			permission := "assets:write"
			if route[:4] == "GET " {
				permission = "assets:read"
			}
			mux.Handle(route, auth.Wrap(permission, false, registry[0].refreshHostAfter(route, handler)))
		}
		for route, d := range registry[0].targetHandlers() {
			mux.Handle(route, auth.Wrap(d.permission, false, registry[0].refreshHostAfter(route, d.handler)))
		}
		for route, d := range registry[0].collectHandlers() {
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].discoveryHandlers() {
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].reportHandlers() { // свои отчёты (24.12)
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].cloudHandlers() { // C58.14
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].segmentHandlers() { // C58.02
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].installHandlers() { // C58.05
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].directoryPeopleHandlers() { // 16.12: «Пользователи AD» (макет 55)
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].licenseHandlers() { // C56.03: «Администрирование → Лицензия»
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].centerAdminHandlers() { // 16.12: администраторы центра (макет 56)
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].remoteInstallHandlers() { // 16.12: установка агента/collector центром
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].warehouseHandlers() {
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, d := range registry[0].itsmHandlers() {
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, handler := range registry[0].directorySettingsHandlers() {
			mux.Handle(route, auth.Wrap("sources:admin", false, handler))
		}
		for route, d := range registry[0].announcementHandlers() {
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, handler := range registry[0].mailHandlers() {
			mux.Handle(route, auth.Wrap("sources:admin", false, handler))
		}
		for route, handler := range registry[0].ssoHandlers(auth) {
			mux.Handle(route, auth.Wrap("sources:admin", false, handler))
		}
		for route, handler := range registry[0].webhookHandlers() {
			mux.Handle(route, auth.Wrap("sources:admin", false, handler))
		}
		for route, r := range registry[0].directoryHandlers() {
			mux.Handle(route, auth.Wrap(r.permission, false, r.handler))
		}
		for route, r := range registry[0].ownershipHandlers() {
			mux.Handle(route, auth.Wrap(r.permission, false, registry[0].refreshHostAfter(route, r.handler)))
		}
		for route, d := range registry[0].rsmHandlers() { // C54: РСМ — отдельный модуль (лицензирование C56)
			mux.Handle(route, auth.Wrap(d.permission, false, d.handler))
		}
		for route, handler := range registry[0].cmdbHandlers() {
			permission := "assets:write"
			if route[:4] == "GET " {
				permission = "assets:read"
			}
			mux.Handle(route, auth.Wrap(permission, false, handler))
		}
		mux.Handle("GET /api/v1/assets/{asset_uid}/source-records", auth.Wrap("assets:read", false, registry[0].sourceRecordsHandler()))
		mux.Handle("GET /api/v1/assets/{asset_uid}/presence", auth.Wrap("assets:read", false, registry[0].presenceHandler()))
		mux.Handle("POST /api/v1/assets/merge", auth.Wrap("assets:write", false, registry[0].mergeHandler()))
		mux.Handle("POST /api/v1/assets/{asset_uid}/split", auth.Wrap("assets:write", false, registry[0].splitHandler()))
		mux.Handle("GET /api/v1/topology", auth.Wrap("assets:read", false, registry[0].topologyHandler()))
		for route, handler := range registry[0].networkMapHandlers() {
			permission := "assets:write"
			if route[:4] == "GET " {
				permission = "assets:read"
			}
			mux.Handle(route, auth.Wrap(permission, false, handler))
		}
		for route, handler := range registry[0].registrationHandlers() {
			mux.Handle(route, auth.Wrap("sources:admin", false, handler))
		}
		for route, handler := range registry[0].installersHandlers() { // C52.04: файлы установки — админ и оператор
			mux.Handle(route, auth.Wrap("installers:download", true, handler))
		}
		mux.Handle("GET /api/v1/registration/ca", registry[0].registrationCA())     // C52.01: без входа
		mux.Handle("POST /api/v1/registration", registry[0].registrationRegister()) // C52.01: без входа, код
		mux.Handle("POST /api/v1/sources/{source_id}/portable-import", auth.Wrap("sources:admin", false, registry[0].portableImportHandler()))
		mux.Handle("GET /api/v1/sources/{source_id}/portable-discovery", auth.Wrap("sources:read", false, registry[0].portableDiscoveryHandler()))
		mux.Handle("GET /api/v1/sources/portable-scopes", auth.Wrap("sources:admin", false, registry[0].portableScopesHandler()))
		mux.Handle("POST /api/v1/sources/portable", auth.Wrap("sources:admin", false, registry[0].portableRegisterHandler()))
		mux.Handle("POST /api/v1/sources/portable-encryption", auth.Wrap("sources:admin", false, registry[0].portableEncryptionHandler()))
		if registry[0].Machine != nil {
			for operation, handler := range registry[0].Machine.human() {
				implementations[operation] = handler
			}
		}
	}
	var api struct {
		Paths map[string]map[string]struct {
			OperationID string `json:"operationId"`
		} `json:"paths"`
	}
	b, e := contracts.Files.ReadFile("openapi.json")
	if e != nil {
		return nil, e
	}
	if e = json.Unmarshal(b, &api); e != nil {
		return nil, e
	}
	policies := map[string]string{"listAssets": "assets:read", "getAsset": "assets:read", "patchAssetBusiness": "assets:write", "listSources": "sources:read", "getSource": "sources:read", "createEnrollmentGrant": "sources:admin", "resetSourceGeneration": "sources:admin", "createInventoryJob": "jobs:write", "getJob": "jobs:read", "cancelJob": "jobs:write", "revokeSource": "sources:admin"}
	for path, methods := range api.Paths {
		for method, op := range methods {
			if strings.HasPrefix(path, "/health/") || strings.HasPrefix(path, "/api/v1/auth/") {
				continue
			}
			pattern := strings.ToUpper(method) + " " + path
			if strings.HasPrefix(path, "/api/v1/machine/") {
				if len(registry) > 0 && registry[0] != nil && registry[0].Machine != nil {
					mux.Handle(pattern, registry[0].Machine.machine(op.OperationID))
				} else {
					mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) { access.APIError(w, 401, "AUTHENTICATION_REQUIRED") })
				}
				continue
			}
			action, ok := policies[op.OperationID]
			if !ok {
				return nil, fmt.Errorf("missing authorization policy: %s", op.OperationID)
			}
			handler, implemented := implementations[op.OperationID]
			if !implemented {
				handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { access.APIError(w, 501, "CAPABILITY_NOT_ENABLED") })
			}
			mux.Handle(pattern, auth.Wrap(action, false, handler))
		}
	}
	mux.Handle("/health/", health)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { access.APIError(w, 404, "NOT_FOUND") })
	return mux, nil
}
