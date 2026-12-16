//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/audit"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.12 (макет 31): основной пользователь хоста — по входам за 30 дн (строки users_groups kind=logon, C15) и логину
// каталога сотрудника; подразделение — его команда; давний вход не считается; «Закрепить вручную» и снятие; реестр
// хостов хранит результат (колонки, поиск, сортировка).
func TestC58MainUser(t *testing.T) {
	f := registrySetup(t)
	if _, err := f.registry.ConfigureInventoryProtocol12(true); err != nil {
		t.Fatal(err)
	}
	ctx := f.ctx
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	now := time.Now().UTC().Truncate(time.Second)
	ts := func(d time.Duration) string { return now.Add(-d).Format("2006-01-02T15:04:05Z") }
	pm := &sources.MachineService{Pool: f.pool, Audit: audit.Store{}}
	host := func(name string, logons []map[string]any) string {
		t.Helper()
		pub, key, _ := ed25519.GenerateKey(rand.Reader)
		source, generation := identifier.New(), identifier.New()
		if _, err := pm.RegisterPortable(ctx, "console", sources.PortableRegistration{Tenant: tenant, Site: siteID, Scope: scopeID, Source: source, Generation: generation, PublicKey: pub}); err != nil {
			t.Fatal(err)
		}
		o := testObservation12(t, f, "1")
		o.Origin = contracts.Origin{SourceID: source, SourceKind: "portable", GenerationID: generation}
		o.Record = contracts.SourceRecord{Namespace: "host", LocalID: "host:" + name}
		o.Clock = "estimated"
		o.Candidates = []contracts.Candidate{{Kind: "hostname", Namespace: "hostname.raw", Value: name}}
		for i := range o.Sections {
			switch o.Sections[i].Name {
			case "identity":
				o.Sections[i].Records = []map[string]any{{"hostname": name}}
			case "users_groups":
				o.Sections[i].Records = logons
				o.Sections[i].Status, o.Sections[i].Reason = "partial", "COLLECTED"
			}
			o.Sections[i].Count = len(o.Sections[i].Records)
		}
		raw, _ := json.Marshal(o)
		report, err := f.registry.ImportPortable(ctx, pm, tenant, source, portablePackage(t, key, source, raw))
		if err != nil || len(report.Records) != 1 {
			t.Fatal("import", name, err, report)
		}
		return report.Records[0].AssetID
	}
	pc := host("msk1-pc-1187", []map[string]any{
		{"kind": "logon", "name": `CORP\o.smirnova`, "sid": "S-1-5-21-1-1104", "days": 21, "last": ts(time.Hour)},
		{"kind": "logon", "name": `CORP\it.support`, "days": 2, "last": ts(7 * 24 * time.Hour)},
		{"kind": "logon", "name": `CORP\old.user`, "days": 30, "last": ts(40 * 24 * time.Hour)}, // давний — не за 30 дн
	})
	stranger := host("msk1-pc-1190", []map[string]any{{"kind": "logon", "name": "guest", "days": 3, "last": ts(time.Hour)}})
	none := host("kzn-pc-0217", []map[string]any{})

	smirnova, petrov, team := identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO responsibility.subjects(tenant_id,subject_id,kind,name,contact,origin,external_id,directory_login) VALUES($1,$2,'person','Смирнова Ольга Викторовна','o.smirnova@corp.ru','ldap','guid-1','O.Smirnova'),($1,$3,'person','Петров Алексей','a.petrov@corp.ru','ldap','guid-2','a.petrov')", tenant, smirnova, petrov)
	exec("INSERT INTO responsibility.subjects(tenant_id,subject_id,kind,name,contact) VALUES($1,$2,'team','Бухгалтерия','buh@corp.ru')", tenant, team)
	exec("INSERT INTO responsibility.team_members(tenant_id,team_id,person_id,actor_ref) VALUES($1,$2,$3,'test')", tenant, team, smirnova)
	if e := f.registry.RefreshHostRegistry(ctx, tenant, []string{pc, stranger, none}); e != nil {
		t.Fatal(e)
	}
	m, e := f.registry.HostMainUser(ctx, f.identity, pc)
	if e != nil || m.State != "auto" || m.SubjectID == nil || *m.SubjectID != smirnova || m.Name != "Смирнова Ольга Викторовна" || m.Department != "Бухгалтерия" || m.Account != `CORP\o.smirnova` || len(m.Logons) != 2 || m.Logons[0].Days != 21 {
		t.Fatalf("auto main user %+v %v", m, e)
	}
	if m, _ = f.registry.HostMainUser(ctx, f.identity, stranger); m.State != "unmatched" || m.Account != "guest" || m.SubjectID != nil {
		t.Fatalf("unmatched %+v", m)
	}
	if m, _ = f.registry.HostMainUser(ctx, f.identity, none); m.State != "none" || len(m.Logons) != 0 {
		t.Fatalf("none %+v", m)
	}
	var state, name, dept, account string
	if e = f.pool.QueryRow(ctx, "SELECT main_user_state,main_user_name,main_user_department,main_user_account FROM cmdb.host_registry WHERE tenant_id=$1 AND asset_uid=$2", tenant, pc).Scan(&state, &name, &dept, &account); e != nil || state != "auto" || name != "Смирнова Ольга Викторовна" || dept != "Бухгалтерия" || account != `CORP\o.smirnova` {
		t.Fatal("registry row", state, name, dept, account, e)
	}
	// закрепить вручную другого сотрудника; не человек — отказ; снять — снова по входам
	if _, e = f.registry.PinHostMainUser(ctx, f.identity, pc, team); !errors.Is(e, domain.Invalid) {
		t.Fatalf("team pinned: %v", e)
	}
	m, e = f.registry.PinHostMainUser(ctx, f.identity, pc, petrov)
	if e != nil || m.State != "manual" || *m.SubjectID != petrov || m.PinnedAt == nil || m.Account != "" {
		t.Fatalf("manual %+v %v", m, e)
	}
	if e = f.pool.QueryRow(ctx, "SELECT main_user_state,main_user_name FROM cmdb.host_registry WHERE tenant_id=$1 AND asset_uid=$2", tenant, pc).Scan(&state, &name); e != nil || state != "manual" || name != "Петров Алексей" {
		t.Fatal("registry after pin", state, name, e)
	}
	body, _ := json.Marshal(m)
	raw, _ := os.ReadFile("../../contracts/c54-rsm.schema.json")
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	var id struct {
		ID string `json:"$id"`
	}
	_ = json.Unmarshal(raw, &id)
	if e := compiler.AddResource(id.ID, doc); e != nil {
		t.Fatal(e)
	}
	schema, e := compiler.Compile(id.ID + "#/$defs/HostMainUser")
	if e != nil {
		t.Fatal(e)
	}
	instance, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(body)))
	if e := schema.Validate(instance); e != nil {
		t.Fatal("main user violates its contract:", e)
	}
	if m, e = f.registry.PinHostMainUser(ctx, f.identity, pc, ""); e != nil || m.State != "auto" || *m.SubjectID != smirnova {
		t.Fatalf("unpinned %+v %v", m, e)
	}
	var audited int
	if e = f.pool.QueryRow(ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action IN ('host.main_user_pinned','host.main_user_unpinned')", tenant).Scan(&audited); e != nil || audited != 2 {
		t.Fatal("audit", audited, e)
	}
	// макеты 39–42: строки раздела профиля целиком (record_key → поля) — по контракту HostProfileRows
	rowsOut, e := f.registry.HostProfileRows(ctx, f.identity, pc, "users_groups")
	if e != nil || len(rowsOut.Rows) != 3 || rowsOut.Truncated {
		t.Fatalf("profile rows %+v %v", rowsOut, e)
	}
	for _, row := range rowsOut.Rows {
		if string(row.Fields["kind"]) != `"logon"` || len(row.Fields["name"]) == 0 {
			t.Fatalf("profile row %+v", row)
		}
	}
	if empty, e := f.registry.HostProfileRows(ctx, f.identity, none, "users_groups"); e != nil || len(empty.Rows) != 0 {
		t.Fatalf("empty profile %+v %v", empty, e)
	}
	body, _ = json.Marshal(rowsOut)
	rowsSchema, e := compiler.Compile(id.ID + "#/$defs/HostProfileRows")
	if e != nil {
		t.Fatal(e)
	}
	instance, _ = jsonschema.UnmarshalJSON(strings.NewReader(string(body)))
	if e := rowsSchema.Validate(instance); e != nil {
		t.Fatal("profile rows violate contract:", e)
	}
}
