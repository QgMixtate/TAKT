//go:build integration

package app_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/audit"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// C54.04: API РСМ через HTTP с сессией браузера — каждый ответ по контракту c54-rsm.schema.json: направление,
// поля системы с ревизией, среда, компонент с эталоном, правило → предложение после приёма наблюдения →
// подтверждение, массовая привязка, пересчёт состояния, обзор, список и дерево системы, компонент с хостами,
// «вне систем», РСМ в карточке хоста, основная/снятие привязки, снятие правила, проход правил, импорт (предпросмотр).
func TestC54RSMHTTP(t *testing.T) {
	f := registrySetup(t)
	ctx := f.ctx
	if _, err := f.registry.ConfigureInventoryProtocol12(true); err != nil {
		t.Fatal(err)
	}
	machine := &sources.MachineService{Pool: f.pool, Audit: audit.Store{}}
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	source, generation := identifier.New(), identifier.New()
	if _, err := machine.RegisterPortable(ctx, "console", sources.PortableRegistration{Tenant: tenant, Site: siteID, Scope: scopeID, Source: source, Generation: generation, PublicKey: pub}); err != nil {
		t.Fatal(err)
	}
	seq := 0
	host := func(name string) string {
		seq++
		o := testObservation12(t, f, strconv.Itoa(seq))
		o.Origin = contracts.Origin{SourceID: source, SourceKind: "portable", GenerationID: generation}
		o.Record = contracts.SourceRecord{Namespace: "host", LocalID: "host:" + name}
		o.Clock = "estimated"
		o.Candidates = []contracts.Candidate{{Kind: "machine_uuid", Namespace: "linux-machine-id", Value: "4c4c4544-0000-1000-8000-" + identifier.New()[24:]}, {Kind: "hostname", Namespace: "hostname.raw", Value: name}}
		raw, _ := json.Marshal(o)
		report, err := f.registry.ImportPortable(ctx, machine, tenant, source, portablePackage(t, key, source, raw))
		if err != nil || len(report.Records) != 1 || report.Records[0].Disposition != "applied" {
			t.Fatal(err, report)
		}
		return report.Records[0].AssetID
	}
	schemaRaw, err := os.ReadFile("../../contracts/c54-rsm.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(schemaRaw)))
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	if err = compiler.AddResource("urn:surveyscan:c54:rsm:1:0", doc); err != nil {
		t.Fatal(err)
	}
	valid := func(def string, raw []byte) {
		t.Helper()
		schema, err := compiler.Compile("urn:surveyscan:c54:rsm:1:0#/$defs/" + def)
		if err != nil {
			t.Fatal(err)
		}
		instance, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatal(err)
		}
		if err = schema.Validate(instance); err != nil {
			t.Fatalf("%s violates contract: %v\n%s", def, err, raw)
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
	b := newBrowser(t, server)
	session := b.login(t, "admin")
	get := func(path, def string) []byte {
		t.Helper()
		code, raw, _ := b.request(t, "GET", path, "", "", "", nil)
		if code != 200 {
			t.Fatalf("GET %s: %d %s", path, code, raw)
		}
		valid(def, raw)
		return raw
	}
	send := func(method, path, body string, want int, def string) []byte {
		t.Helper()
		code, raw, _ := b.request(t, method, path, body, session.CSRFToken, "https://ui.example", nil)
		if code != want {
			t.Fatalf("%s %s %s: want %d, got %d %s", method, path, body, want, code, raw)
		}
		if def != "" {
			valid(def, raw)
		}
		return raw
	}
	var service struct {
		UID      string `json:"service_uid"`
		Revision string `json:"revision"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/services", `{"name":"CRM","criticality":"high"}`, 201, ""), &service)
	var dir struct {
		UID string `json:"direction_uid"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/rsm/directions", `{"name":"Продажи"}`, 201, "DirectionCreated"), &dir)
	send("POST", "/api/v1/rsm/directions", `{"name":"продажи"}`, 409, "")
	send("PATCH", "/api/v1/rsm/systems/"+service.UID, `{"revision":"`+service.Revision+`","direction_uid":"`+dir.UID+`","business_owner":"Коммерческий департамент"}`, 200, "System")
	send("PATCH", "/api/v1/rsm/systems/"+service.UID, `{"revision":"`+service.Revision+`","business_owner":"x"}`, 412, "")
	// №242: направление с системой не удаляется, пустое — удаляется, имя снова свободно, назначить его нельзя
	send("POST", "/api/v1/rsm/directions/"+dir.UID+"/retire", `{}`, 409, "")
	var spare struct {
		UID string `json:"direction_uid"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/rsm/directions", `{"name":"Лишнее"}`, 201, "DirectionCreated"), &spare)
	send("POST", "/api/v1/rsm/directions/"+spare.UID+"/retire", `{}`, 200, "")
	send("POST", "/api/v1/rsm/directions/"+spare.UID+"/retire", `{}`, 404, "")
	var current struct {
		System struct {
			Revision string `json:"revision"`
		} `json:"system"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems/"+service.UID, "SystemDetail"), &current)
	send("PATCH", "/api/v1/rsm/systems/"+service.UID, `{"revision":"`+current.System.Revision+`","direction_uid":"`+spare.UID+`"}`, 404, "")
	if raw := get("/api/v1/rsm/directions", "DirectionList"); strings.Contains(string(raw), spare.UID) || !strings.Contains(string(raw), dir.UID) {
		t.Fatalf("directions after retire: %s", raw)
	}
	var env struct {
		ID string `json:"environment_id"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/rsm/systems/"+service.UID+"/environments", `{"kind":"prod","name":"Прод"}`, 201, "Environment"), &env)
	send("POST", "/api/v1/rsm/systems/"+service.UID+"/environments", `{"kind":"qa","name":"QA"}`, 422, "")
	var comp struct {
		ID string `json:"component_id"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/rsm/environments/"+env.ID+"/components", `{"name":"Сервер приложений","critical":true,"baseline":{"software":{"Sample":""}}}`, 201, "Component"), &comp)
	var rule struct {
		ID string `json:"rule_id"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/rsm/components/"+comp.ID+"/rules", `{"kind":"hostname_glob","pattern":"crm-app-*","mode":"propose"}`, 201, "Rule"), &rule)
	send("POST", "/api/v1/rsm/components/"+comp.ID+"/rules", `{"kind":"ad_ou","pattern":"OU=x"}`, 422, "")
	// ISSUES №95: образец «класс/семейство ОС» принимается; класс не из справочника — 422
	var classRule struct {
		ID      string `json:"rule_id"`
		Pattern string `json:"pattern"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/rsm/components/"+comp.ID+"/rules", `{"kind":"asset_class","pattern":"virtual_machine/windows"}`, 201, "Rule"), &classRule)
	if classRule.Pattern != "virtual_machine/windows" {
		t.Fatalf("class rule: %+v", classRule)
	}
	send("POST", "/api/v1/rsm/components/"+comp.ID+"/rules", `{"kind":"asset_class","pattern":"laptop"}`, 422, "")
	send("POST", "/api/v1/rsm/rules/"+classRule.ID+"/retire", `{}`, 200, "RuleRetired")

	h1, h2, loose := host("crm-app-01"), host("crm-db-01"), host("orphan-01")
	var proposals struct {
		Items []struct {
			Binding struct {
				ID string `json:"binding_id"`
			} `json:"binding"`
			AssetName string `json:"asset_name"`
		} `json:"items"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/proposals", "ProposalList"), &proposals)
	if len(proposals.Items) != 1 || proposals.Items[0].AssetName != "crm-app-01" {
		t.Fatalf("proposal after ingest: %+v", proposals)
	}
	send("POST", "/api/v1/rsm/proposals/"+proposals.Items[0].Binding.ID+"/confirm", `{}`, 200, "Binding")
	send("POST", "/api/v1/rsm/proposals/"+proposals.Items[0].Binding.ID+"/confirm", `{}`, 404, "")
	var bulk struct {
		Bound int `json:"bound"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/rsm/components/"+comp.ID+"/bindings", `{"asset_uids":["`+h2+`","`+h1+`"]}`, 200, "BindResult"), &bulk)
	if bulk.Bound != 1 {
		t.Fatalf("bulk bind: %+v", bulk)
	}
	send("POST", "/api/v1/rsm/recompute", `{}`, 200, "StateResult")
	var overview struct {
		State *struct {
			Unassigned int `json:"unassigned"`
		} `json:"state"`
		Directions []struct {
			State *struct{ Hosts int } `json:"state"`
		} `json:"directions"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/overview", "Overview"), &overview)
	if overview.State == nil || overview.State.Unassigned < 1 || len(overview.Directions) != 1 || overview.Directions[0].State == nil || overview.Directions[0].State.Hosts != 2 {
		t.Fatalf("overview: %+v", overview)
	}
	get("/api/v1/rsm/directions", "DirectionList")
	// C53.02: фильтры списка, счётчики сводки, состав системы для правой панели
	var page struct {
		Items []struct {
			Owner *string `json:"business_owner"`
			State struct {
				Fresh    int            `json:"fresh"`
				Problems map[string]int `json:"problems"`
			} `json:"state"`
		} `json:"items"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems?criticality=high,critical&env=prod&direction="+dir.UID, "SystemPage"), &page)
	if len(page.Items) != 1 || page.Items[0].Owner == nil || page.Items[0].State.Fresh != 2 {
		t.Fatalf("filtered systems: %+v", page)
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems?no_owner=true&criticality=high", "SystemPage"), &page)
	if len(page.Items) != 0 {
		t.Fatalf("system with owner must not match no_owner: %+v", page)
	}
	// C53.07: поиск систем по имени/владельцу
	_ = json.Unmarshal(get("/api/v1/rsm/systems?q=no-such-system-zz", "SystemPage"), &page)
	if len(page.Items) != 0 {
		t.Fatalf("q must filter systems: %+v", page)
	}
	if code, _, _ := b.request(t, "GET", "/api/v1/rsm/systems?q="+strings.Repeat("x", 201), "", "", "", nil); code != 422 {
		t.Fatalf("long q: %d", code)
	}
	get("/api/v1/rsm/components?filter=no_baseline", "ComponentPage")
	if code, _, _ := b.request(t, "GET", "/api/v1/rsm/components?filter=bogus", "", "", "", nil); code != 422 {
		t.Fatalf("bad component filter: %d", code)
	}
	if code, raw, _ := b.request(t, "GET", "/api/v1/org/overview", "", "", "", nil); code != 200 || !strings.Contains(string(raw), `"members"`) {
		t.Fatalf("org overview: %d %s", code, raw)
	}
	if code, _, _ := b.request(t, "GET", "/api/v1/rsm/systems?criticality=huge", "", "", "", nil); code != 422 {
		t.Fatalf("unknown criticality: %d", code)
	}
	var counters struct {
		Counters struct {
			Systems  int `json:"systems"`
			Critical int `json:"critical"`
		} `json:"counters"`
		Unassigned int `json:"unassigned"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/overview", "Overview"), &counters)
	if counters.Counters.Systems < 1 || counters.Counters.Critical < 1 || counters.Unassigned < 1 {
		t.Fatalf("overview counters: %+v", counters)
	}
	var comp2 struct {
		Sites        int `json:"sites"`
		Environments []struct {
			Components []struct {
				Hosts []struct {
					Name string `json:"name"`
				} `json:"hosts"`
				More int `json:"more"`
			} `json:"components"`
		} `json:"environments"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems/"+service.UID+"/composition", "Composition"), &comp2)
	if comp2.Sites != 1 || len(comp2.Environments) != 1 || len(comp2.Environments[0].Components[0].Hosts) != 2 {
		t.Fatalf("composition: %+v", comp2)
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems/"+service.UID+"/composition?q=crm-db", "Composition"), &comp2)
	if len(comp2.Environments) != 1 || len(comp2.Environments[0].Components[0].Hosts) != 1 || comp2.Environments[0].Components[0].Hosts[0].Name != "crm-db-01" {
		t.Fatalf("composition search: %+v", comp2)
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems/"+service.UID+"/composition?q=nothing-here", "Composition"), &comp2)
	if len(comp2.Environments) != 0 {
		t.Fatalf("composition search without hits: %+v", comp2)
	}
	// C53.03: карточки системы и компонента
	var card struct {
		Direction *string  `json:"direction_name"`
		EnvKinds  []string `json:"env_kinds"`
		Matrix    []struct {
			Name  string `json:"name"`
			Cells map[string]struct {
				Hosts int `json:"hosts"`
			} `json:"cells"`
		} `json:"matrix"`
		Changes []struct {
			Object string `json:"object_type"`
		} `json:"changes"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems/"+service.UID+"/card", "SystemCard"), &card)
	if card.Direction == nil || *card.Direction != "Продажи" || len(card.EnvKinds) != 1 || len(card.Matrix) != 1 || card.Matrix[0].Cells["prod"].Hosts != 2 || len(card.Changes) == 0 {
		t.Fatalf("system card: %+v", card)
	}
	var cc struct {
		Matched  int `json:"matched"`
		Baseline []struct {
			Key        string `json:"key"`
			Deviations int    `json:"deviations"`
		} `json:"baseline_summary"`
		Hosts []struct {
			Name   string            `json:"name"`
			Site   string            `json:"site"`
			Values map[string]string `json:"values"`
		} `json:"hosts"`
		Sites []struct {
			Count int `json:"count"`
		} `json:"sites"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/components/"+comp.ID+"/card", "ComponentCard"), &cc)
	if cc.Matched != 2 || len(cc.Baseline) != 1 || cc.Baseline[0].Key != "software:Sample" || cc.Baseline[0].Deviations != 0 || len(cc.Sites) != 1 || cc.Sites[0].Count != 2 || cc.Hosts[0].Site == "" {
		t.Fatalf("component card: %+v", cc)
	}
	_ = json.Unmarshal(get("/api/v1/rsm/components/"+comp.ID+"/card?q=crm-db", "ComponentCard"), &cc)
	// C53.03: функции под элементы макетов
	var nav struct {
		Systems, Components, Hosts, Sites int
	}
	_ = json.Unmarshal(get("/api/v1/rsm/nav", "Nav"), &nav)
	if nav.Systems < 1 || nav.Components < 1 || nav.Hosts < 3 || nav.Sites < 1 {
		t.Fatalf("nav: %+v", nav)
	}
	var cl struct {
		Items []struct {
			System string `json:"system_name"`
		} `json:"items"`
		Total int `json:"total"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/components?q=crm", "ComponentPage"), &cl)
	if cl.Total != 1 || cl.Items[0].System != "CRM" {
		t.Fatalf("components list: %+v", cl)
	}
	var revComp struct {
		Revision string `json:"revision"`
	}
	_ = json.Unmarshal(send("GET", "/api/v1/rsm/components/"+comp.ID+"/card", "", 200, ""), &struct{}{})
	var cdet struct {
		Component struct {
			Revision string `json:"revision"`
		} `json:"component"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/components/"+comp.ID+"/card", "ComponentCard"), &cdet)
	_ = json.Unmarshal(send("PATCH", "/api/v1/rsm/components/"+comp.ID, `{"revision":"`+cdet.Component.Revision+`","role":"кластер серверов CRM","baseline":{"software":{"Sample":""},"os":"Windows"}}`, 200, "Component"), &revComp)
	send("PATCH", "/api/v1/rsm/components/"+comp.ID, `{"revision":"`+cdet.Component.Revision+`","role":"x"}`, 412, "")
	var sw struct {
		Products []struct {
			Name string `json:"name"`
		} `json:"products"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems/"+service.UID+"/software", "SoftwarePage"), &sw)
	if len(sw.Products) == 0 || sw.Products[0].Name != "Sample" {
		t.Fatalf("software: %+v", sw)
	}
	get("/api/v1/rsm/components/"+comp.ID+"/software?q=samp", "SoftwarePage")
	get("/api/v1/rsm/systems/"+service.UID+"/tickets", "TicketList")
	get("/api/v1/rsm/components/"+comp.ID+"/changes", "ChangeList")
	// карточка хоста (макет 9)
	var ho struct {
		Name     string `json:"name"`
		IP       string `json:"ip"`
		Sections []struct {
			Name   string `json:"name"`
			Status string `json:"status"`
		} `json:"sections"`
		Bindings []json.RawMessage `json:"bindings"`
		Software int               `json:"software_count"`
		Digest   struct {
			Top []struct {
				Name string `json:"name"`
			} `json:"software_top"`
		} `json:"digest"` // итоговый макет 08
	}
	_ = json.Unmarshal(get("/api/v1/assets/"+h2+"/overview", "HostOverview"), &ho)
	if ho.Name != "crm-db-01" || len(ho.Sections) != 12 || ho.Sections[0].Name != "identity" || ho.Sections[0].Status == "unknown" || len(ho.Bindings) != 1 || ho.Software < 1 || len(ho.Digest.Top) == 0 {
		t.Fatalf("host overview: %+v", ho)
	}
	// C53.07: сводка источника для «Что / сколько» — portable видит свои хосты, целей сбора нет
	var so struct {
		Items []struct {
			SourceID    string          `json:"source_id"`
			Hosts       int             `json:"hosts"`
			CollectedBy json.RawMessage `json:"collected_by"`
			Problems    []struct {
				Section string `json:"section"`
				Hosts   int    `json:"hosts"`
			} `json:"problems"`
		} `json:"items"`
	}
	_ = json.Unmarshal(get("/api/v1/sources/overview?ids="+source+","+identifier.New(), "SourceOverviewList"), &so)
	if len(so.Items) != 1 || so.Items[0].SourceID != source || so.Items[0].Hosts < 1 || string(so.Items[0].CollectedBy) != "null" {
		t.Fatalf("sources overview: %+v", so)
	}
	// №103: «не собрано» — те же пары раздел/хост, что в последней попытке источника со статусом «недоступен»
	var unavailable, listed int
	if err := f.pool.QueryRow(ctx, "SELECT count(*) FROM inventory.record_section_source_state12 WHERE tenant_id=$1 AND source_id=$2 AND last_status='unavailable'", tenant, source).Scan(&unavailable); err != nil {
		t.Fatal(err)
	}
	for _, p := range so.Items[0].Problems {
		listed += p.Hosts
	}
	if so.Items[0].Problems == nil || listed != unavailable {
		t.Fatalf("sources overview problems: %+v, unavailable %d", so.Items[0].Problems, unavailable)
	}
	t.Logf("source problems: %+v", so.Items[0].Problems)
	if code, _, _ := b.request(t, "GET", "/api/v1/sources/overview?ids=bad", "", "", "", nil); code != 400 {
		t.Fatalf("sources overview bad ids: %d", code)
	}
	get("/api/v1/assets/"+h2+"/tickets", "TicketList")
	send("POST", "/api/v1/assets/"+h2+"/collect", `{}`, 200, "CollectResult")
	var coll struct {
		Hosts int `json:"hosts"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/rsm/systems/"+service.UID+"/collect", `{}`, 200, "CollectResult"), &coll)
	if coll.Hosts != 2 {
		t.Fatalf("collect: %+v", coll)
	}
	if code, raw, _ := b.request(t, "GET", "/api/v1/rsm/components/"+comp.ID+"/hosts.csv", "", "", "", nil); code != 200 || !strings.Contains(string(raw), "crm-db-01") || !strings.Contains(string(raw), "host;asset_uid;ip") {
		t.Fatalf("hosts csv: %d %s", code, raw)
	}
	if cc.Matched != 1 || cc.Hosts[0].Name != "crm-db-01" || cc.Hosts[0].Values["software:Sample"] == "" {
		t.Fatalf("component card filter: %+v", cc)
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems/"+service.UID+"/composition?q=nothing-here", "Composition"), &comp2)
	if len(comp2.Environments) != 0 {
		t.Fatalf("composition search without hits: %+v", comp2)
	}
	get("/api/v1/rsm/systems?limit=10", "SystemPage")
	get("/api/v1/rsm/systems?color=red", "SystemPage")
	if code, _, _ := b.request(t, "GET", "/api/v1/rsm/systems?color=pink", "", "", "", nil); code != 422 {
		t.Fatalf("unknown color filter: %d", code)
	}
	var detail struct {
		Environments []struct {
			Components []struct {
				State *struct{ Hosts int } `json:"state"`
			} `json:"components"`
		} `json:"environments"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/systems/"+service.UID, "SystemDetail"), &detail)
	if len(detail.Environments) != 1 || len(detail.Environments[0].Components) != 1 || detail.Environments[0].Components[0].State.Hosts != 2 {
		t.Fatalf("system tree: %+v", detail)
	}
	var cd struct {
		Hosts []struct {
			AssetUID  string `json:"asset_uid"`
			Name      string `json:"name"`
			BindingID string `json:"binding_id"`
			Primary   bool   `json:"is_primary"`
		} `json:"hosts"`
		Rules []json.RawMessage `json:"rules"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/components/"+comp.ID+"?limit=1", "ComponentDetail"), &cd)
	if len(cd.Hosts) != 1 || len(cd.Rules) != 1 || cd.Hosts[0].Name == "" || !cd.Hosts[0].Primary {
		t.Fatalf("component detail: %+v", cd)
	}
	var un struct {
		Items []struct {
			AssetUID string `json:"asset_uid"`
		} `json:"items"`
	}
	_ = json.Unmarshal(get("/api/v1/rsm/unassigned?limit=500", "UnassignedPage"), &un)
	found := false
	for _, x := range un.Items {
		found = found || x.AssetUID == loose
	}
	if !found {
		t.Fatal("loose host missing from unassigned")
	}
	var ar struct {
		State    json.RawMessage `json:"state"`
		Bindings []struct {
			Binding struct {
				ID string `json:"binding_id"`
			} `json:"binding"`
			System string `json:"system_name"`
		} `json:"bindings"`
	}
	_ = json.Unmarshal(get("/api/v1/assets/"+h2+"/rsm", "AssetRSM"), &ar)
	if len(ar.Bindings) != 1 || ar.Bindings[0].System != "CRM" || string(ar.State) == "null" {
		t.Fatalf("asset rsm: %+v", ar)
	}
	send("POST", "/api/v1/rsm/bindings/"+ar.Bindings[0].Binding.ID+"/primary", `{}`, 200, "Binding")
	send("POST", "/api/v1/rsm/bindings/"+ar.Bindings[0].Binding.ID+"/unbind", `{}`, 200, "Done")
	send("POST", "/api/v1/rsm/bindings/"+ar.Bindings[0].Binding.ID+"/unbind", `{}`, 404, "")
	send("POST", "/api/v1/rsm/rules/apply", `{}`, 200, "RuleRunResult")
	send("POST", "/api/v1/rsm/rules/"+rule.ID+"/retire", `{}`, 200, "RuleRetired")
	csv := "surveyscan-rsm-bindings;1\r\nsystem;environment;component;host\r\nCRM;Прод;Сервер приложений;crm-db-01\r\n"
	code, raw, _ := b.request(t, "POST", "/api/v1/rsm/import.csv?dry_run=true", csv, session.CSRFToken, "https://ui.example", map[string]string{"Content-Type": "text/csv; charset=utf-8"})
	if code != 200 {
		t.Fatalf("import dry run: %d %s", code, raw)
	}
	valid("ImportResult", raw)
	if !strings.Contains(string(raw), `"will_bind"`) {
		t.Fatalf("dry run must offer the unbound host: %s", raw)
	}
	// C53.04: плотный реестр хостов — проекция, фильтры, сортировка, счётчики, дерево, CSV, массовые операции
	if n, err := f.registry.RecomputeHostRegistry(ctx, tenant); err != nil || n < 2 {
		t.Fatalf("host registry recompute: %d %v", n, err)
	}
	var hp struct {
		Items []struct {
			UID    string `json:"asset_uid"`
			Name   string `json:"name"`
			System string `json:"system_name"`
			Owner  string `json:"accountable_name"`
		} `json:"items"`
		Total    int `json:"total"`
		Counters struct {
			Total int `json:"total"`
		} `json:"counters"`
	}
	_ = json.Unmarshal(get("/api/v1/hosts?q=crm-db&sort=name&dir=desc&limit=250", "HostRegistryPage"), &hp)
	if hp.Total != 1 || len(hp.Items) != 1 || hp.Items[0].Name != "crm-db-01" || hp.Counters.Total < 2 || hp.Items[0].Owner == "" {
		t.Fatalf("hosts page: %+v", hp)
	}
	// итоговый макет 19: значения поля с числом хостов; собственное ограничение поля не сужает его значения
	var fc struct {
		Items []struct {
			Value string `json:"value"`
			Count int    `json:"count"`
		} `json:"items"`
	}
	_ = json.Unmarshal(get("/api/v1/hosts/facets?field=system&system=none", "HostFacets"), &fc)
	if len(fc.Items) < 2 {
		t.Fatalf("host facets must ignore their own field: %+v", fc)
	}
	_ = json.Unmarshal(get("/api/v1/hosts/facets?field=freshness&q=crm-db", "HostFacets"), &fc)
	if len(fc.Items) == 0 || fc.Items[0].Count < 1 {
		t.Fatalf("host facets by freshness: %+v", fc)
	}
	// итоговый макет 20: покрытие по фильтру и быстрый фильтр «без агента»
	var cv struct {
		Total int            `json:"total"`
		Gaps  map[string]int `json:"gaps"`
		Items []struct {
			Agent string `json:"agent"`
		} `json:"items"`
	}
	_ = json.Unmarshal(get("/api/v1/hosts/coverage", "HostCoverage"), &cv)
	if cv.Total < 2 || len(cv.Items) != cv.Total {
		t.Fatalf("host coverage: %+v", cv)
	}
	noAgent := cv.Gaps["agent"]
	_ = json.Unmarshal(get("/api/v1/hosts/coverage?gap=agent", "HostCoverage"), &cv)
	if cv.Total != noAgent {
		t.Fatalf("coverage gap filter: %d != %d", cv.Total, noAgent)
	}
	for _, x := range cv.Items {
		if x.Agent != "no" {
			t.Fatalf("gap=agent returned a host with an agent: %+v", cv.Items)
		}
	}
	// итоговые макеты 22–23: срок поддержки ОС; неизвестная ОС — «unknown», без выдуманной даты
	var sp struct {
		Total    int            `json:"total"`
		Counters map[string]int `json:"counters"`
	}
	_ = json.Unmarshal(get("/api/v1/hosts/support", "HostSupport"), &sp)
	if sp.Total < 2 || sp.Counters["ended"]+sp.Counters["soon"]+sp.Counters["ok"]+sp.Counters["unknown"] != sp.Total {
		t.Fatalf("host support: %+v", sp)
	}
	if code, _, _ := b.request(t, "GET", "/api/v1/hosts/support?state=bogus", "", "", "", nil); code != 422 && code != 400 {
		t.Fatal("unknown support state", code)
	}
	if code, _, _ := b.request(t, "GET", "/api/v1/hosts/facets?field=bogus", "", "", "", nil); code != 422 && code != 400 {
		t.Fatal("unknown facet field", code)
	}
	_ = json.Unmarshal(get("/api/v1/hosts?system=none", "HostRegistryPage"), &hp)
	for _, x := range hp.Items {
		if x.System != "" {
			t.Fatalf("system=none must list hosts outside systems: %+v", hp)
		}
	}
	get("/api/v1/rsm/health/sites", "SiteHealthList")
	// итоговый макет 57: сводка узла — цвета хостов сходятся с числом хостов, у среды и направления те же хосты
	type nodeSummary struct {
		Hosts, Green, Yellow, Red, Grey, Fresh, Stale, Alarms, Baseline int
		Worst                                                           []any `json:"worst"`
	}
	var ss, se, sd nodeSummary
	_ = json.Unmarshal(get("/api/v1/rsm/summary?kind=system&id="+service.UID, "NodeSummary"), &ss)
	if ss.Hosts < 1 || ss.Green+ss.Yellow+ss.Red+ss.Grey != ss.Hosts || ss.Worst == nil {
		t.Fatalf("system summary: %+v", ss)
	}
	_ = json.Unmarshal(get("/api/v1/rsm/summary?kind=environment&id="+env.ID, "NodeSummary"), &se)
	_ = json.Unmarshal(get("/api/v1/rsm/summary?kind=direction&id="+dir.UID, "NodeSummary"), &sd)
	if se.Hosts != ss.Hosts || sd.Hosts < ss.Hosts {
		t.Fatalf("environment/direction summary: %+v %+v %+v", ss, se, sd)
	}
	get("/api/v1/rsm/summary?kind=component&id="+comp.ID+"&site=nowhere", "NodeSummary")
	get("/api/v1/rsm/summary?kind=direction", "NodeSummary")
	for _, bad := range []string{"kind=host&id=" + service.UID, "kind=system&id=x", "kind=system", "kind=system&id=" + service.UID + "&extra=1"} {
		if code, _, _ := b.request(t, "GET", "/api/v1/rsm/summary?"+bad, "", "", "", nil); code != 400 && code != 422 {
			t.Fatal("bad summary query", bad, code)
		}
	}
	for _, by := range []string{"site", "owner", "system", "os"} {
		get("/api/v1/hosts/tree?by="+by, "HostTree")
	}
	// 3c: дерево «система → среда → компонент»; узел среды и компонента фильтрует реестр по действующим привязкам
	type treeNode struct {
		Key      string     `json:"key"`
		Label    string     `json:"label"`
		Count    int        `json:"count"`
		Children []treeNode `json:"children"`
	}
	var st struct {
		Nodes []treeNode `json:"nodes"`
	}
	_ = json.Unmarshal(get("/api/v1/hosts/tree?by=system", "HostTree"), &st)
	levels := 0
	for _, s := range st.Nodes {
		for _, env := range s.Children {
			levels++
			if env.Count == 0 || len(env.Children) == 0 {
				t.Fatalf("environment node without hosts or components: %+v", env)
			}
			_ = json.Unmarshal(get("/api/v1/hosts?component="+env.Key, "HostRegistryPage"), &hp)
			if hp.Total != env.Count {
				t.Fatalf("environment %s: tree %d, registry %d", env.Label, env.Count, hp.Total)
			}
			for _, c := range env.Children {
				_ = json.Unmarshal(get("/api/v1/hosts?component="+c.Key, "HostRegistryPage"), &hp)
				if hp.Total != c.Count || c.Count == 0 {
					t.Fatalf("component %s: tree %d, registry %d", c.Label, c.Count, hp.Total)
				}
			}
		}
	}
	if levels == 0 {
		t.Fatalf("system tree has no environment level: %+v", st.Nodes)
	}
	for _, bad := range []string{"/api/v1/hosts?limit=7", "/api/v1/hosts?sort=evil", "/api/v1/hosts?freshness=x", "/api/v1/hosts/tree?by=x", "/api/v1/hosts?owner=1"} {
		if code, _, _ := b.request(t, "GET", bad, "", "", "", nil); code != 422 {
			t.Fatalf("%s: want 422, got %d", bad, code)
		}
	}
	if code, raw, _ := b.request(t, "GET", "/api/v1/hosts.csv?q=crm", "", "", "", nil); code != 200 || !strings.Contains(string(raw), "crm-db-01") || !strings.HasPrefix(string(raw), "\ufeffИмя;IP") {
		t.Fatalf("hosts csv: %d %s", code, raw)
	}
	send("POST", "/api/v1/hosts/collect", `{"filter":{"q":"crm-db"}}`, 200, "HostBulkResult")
	send("POST", "/api/v1/hosts/collect", `{"filter":{"evil":"1"}}`, 422, "")
	var subject struct {
		S struct {
			ID string `json:"subject_id"`
		} `json:"subject"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/subjects", `{"kind":"team","name":"Команда реестра","contact":"team@example.test"}`, 201, ""), &subject)
	var assigned struct {
		Applied int `json:"applied"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/hosts/assign", `{"asset_uids":["`+h2+`"],"role":"accountable","subject_id":"`+subject.S.ID+`"}`, 200, "HostBulkResult"), &assigned)
	_ = json.Unmarshal(get("/api/v1/hosts?q=crm-db", "HostRegistryPage"), &hp)
	if assigned.Applied != 1 || len(hp.Items) != 1 || hp.Items[0].Owner != "Команда реестра" {
		t.Fatalf("bulk assign must refresh the registry row: %+v %+v", assigned, hp)
	}
	// C57.04: метки — справочник ведёт администратор, ставит оператор; фильтры систем и хостов
	var label struct {
		ID       string `json:"label_id"`
		Revision string `json:"revision"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/labels", `{"name":"КИИ","color":"magenta"}`, 201, "Label"), &label)
	send("POST", "/api/v1/labels", `{"name":"кии","color":"blue"}`, 409, "")
	send("POST", "/api/v1/labels", `{"name":"x","color":"pink"}`, 422, "")
	var other struct {
		ID string `json:"label_id"`
	}
	_ = json.Unmarshal(send("POST", "/api/v1/labels", `{"name":"На вывод","color":"grey"}`, 201, "Label"), &other)
	get("/api/v1/labels", "LabelPage")
	send("PUT", "/api/v1/labels/objects/system/"+service.UID, `{"label_ids":["`+label.ID+`"]}`, 200, "ObjectLabels")
	send("PUT", "/api/v1/labels/objects/component/"+comp.ID, `{"label_ids":["`+label.ID+`","`+other.ID+`"]}`, 200, "ObjectLabels")
	send("PUT", "/api/v1/labels/objects/host/"+h2, `{"label_ids":["`+label.ID+`"]}`, 200, "ObjectLabels")
	send("PUT", "/api/v1/labels/objects/host/"+identifier.New(), `{"label_ids":[]}`, 404, "")
	send("PUT", "/api/v1/labels/objects/rack/"+h2, `{"label_ids":[]}`, 422, "")
	send("PUT", "/api/v1/labels/objects/host/"+h2, `{"label_ids":["`+identifier.New()+`"]}`, 422, "")
	if raw := get("/api/v1/rsm/systems?label="+label.ID, "SystemPage"); !strings.Contains(string(raw), `"name":"КИИ"`) || !strings.Contains(string(raw), `"name":"CRM"`) {
		t.Fatalf("systems by label: %s", raw)
	}
	if raw := get("/api/v1/rsm/systems?label="+other.ID, "SystemPage"); strings.Contains(string(raw), `"service_uid"`) {
		t.Fatalf("no system has this label: %s", raw)
	}
	if raw := get("/api/v1/rsm/systems/"+service.UID+"/card", "SystemCard"); !strings.Contains(string(raw), `"labels":[{`) {
		t.Fatalf("system card labels: %s", raw)
	}
	if raw := get("/api/v1/rsm/components/"+comp.ID+"/card", "ComponentCard"); strings.Count(string(raw), `"label_id"`) != 2 {
		t.Fatalf("component card labels: %s", raw)
	}
	if raw := get("/api/v1/assets/"+h2+"/rsm", "AssetRSM"); !strings.Contains(string(raw), `"name":"КИИ"`) {
		t.Fatalf("host labels: %s", raw)
	}
	_ = json.Unmarshal(get("/api/v1/hosts?label="+label.ID, "HostRegistryPage"), &hp)
	if hp.Total != 1 || hp.Items[0].UID != h2 {
		t.Fatalf("hosts by label: %+v", hp)
	}
	// оператор ставит метки, но не ведёт справочник
	if err := f.users.Provision(ctx, false, tenant, "", "op57", password, "operator"); err != nil {
		t.Fatal(err)
	}
	ob := newBrowser(t, server)
	opSession := ob.login(t, "op57")
	if code, _, _ := ob.request(t, "POST", "/api/v1/labels", `{"name":"Пилот","color":"teal"}`, opSession.CSRFToken, "https://ui.example", nil); code != 403 {
		t.Fatalf("operator must not create labels: %d", code)
	}
	if code, raw, _ := ob.request(t, "PUT", "/api/v1/labels/objects/host/"+h2, `{"label_ids":[]}`, opSession.CSRFToken, "https://ui.example", nil); code != 200 || !strings.Contains(string(raw), `"labels":[]`) {
		t.Fatalf("operator sets labels: %d %s", code, raw)
	}
	// вывод метки снимает её со всех объектов
	send("PATCH", "/api/v1/labels/"+label.ID, `{"revision":"`+label.Revision+`","retired":true}`, 200, "Label")
	if raw := get("/api/v1/rsm/components/"+comp.ID+"/card", "ComponentCard"); strings.Count(string(raw), `"label_id"`) != 1 {
		t.Fatalf("retired label must be removed: %s", raw)
	}
	send("PUT", "/api/v1/labels/objects/system/"+service.UID, `{"label_ids":["`+label.ID+`"]}`, 422, "")

	// №295: вывод системы закрывает её правила и привязки; основной становится оставшаяся привязка; «Хосты» — сразу
	otherUID, keepEnv, keepComp, goneRule := identifier.New(), identifier.New(), identifier.New(), identifier.New()
	for _, x := range []struct {
		sql  string
		args []any
	}{
		{"INSERT INTO cmdb.services(tenant_id,service_uid,name) VALUES($1,$2,'Остаётся')", []any{tenant, otherUID}},
		{"INSERT INTO cmdb.environments(tenant_id,environment_id,service_uid,kind,name) VALUES($1,$2,$3,'prod','Прод')", []any{tenant, keepEnv, otherUID}},
		{"INSERT INTO cmdb.components(tenant_id,component_id,environment_id,name) VALUES($1,$2,$3,'Веб')", []any{tenant, keepComp, keepEnv}},
		{"INSERT INTO cmdb.binding_rules(tenant_id,rule_id,component_id,kind,pattern,mode) VALUES($1,$2,$3,'hostname_glob','never-*','auto')", []any{tenant, goneRule, comp.ID}},
		{"UPDATE cmdb.bindings SET valid_to=now(),is_primary=false WHERE tenant_id=$1 AND asset_uid=$2 AND valid_to IS NULL", []any{tenant, h2}},
		{"INSERT INTO cmdb.bindings(tenant_id,binding_id,component_id,asset_uid,status,is_primary,origin,actor_ref) VALUES($1,$2,$3,$4,'active',true,'manual','test')", []any{tenant, identifier.New(), comp.ID, h2}},
		{"INSERT INTO cmdb.bindings(tenant_id,binding_id,component_id,asset_uid,status,is_primary,origin,actor_ref) VALUES($1,$2,$3,$4,'active',false,'manual','test')", []any{tenant, identifier.New(), keepComp, h2}},
	} {
		if _, e := f.pool.Exec(ctx, x.sql, x.args...); e != nil {
			t.Fatal(x.sql, e)
		}
	}
	if e := f.registry.RefreshHostRegistry(ctx, tenant, []string{h2}); e != nil {
		t.Fatal(e)
	}
	var rev string
	if e := f.pool.QueryRow(ctx, "SELECT revision::text FROM cmdb.services WHERE tenant_id=$1 AND service_uid=$2", tenant, service.UID).Scan(&rev); e != nil {
		t.Fatal(e)
	}
	send("PATCH", "/api/v1/services/"+service.UID, `{"revision":"`+rev+`","retire":true}`, 200, "")
	var left, rules int
	var primary bool
	var system string
	if e := f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM cmdb.bindings b JOIN cmdb.components c USING(tenant_id,component_id) JOIN cmdb.environments v USING(tenant_id,environment_id)
 WHERE b.tenant_id=$1 AND v.service_uid=$2 AND b.valid_to IS NULL),(SELECT count(*) FROM cmdb.binding_rules WHERE tenant_id=$1 AND rule_id=$3 AND retired_at IS NULL),
 (SELECT is_primary FROM cmdb.bindings WHERE tenant_id=$1 AND asset_uid=$4 AND valid_to IS NULL),(SELECT system_uid::text FROM cmdb.host_registry WHERE tenant_id=$1 AND asset_uid=$4)`,
		tenant, service.UID, goneRule, h2).Scan(&left, &rules, &primary, &system); e != nil || left != 0 || rules != 0 || !primary || system != otherUID {
		t.Fatalf("retired system must release hosts: bindings %d rules %d primary %v system %s %v", left, rules, primary, system, e)
	}
}
