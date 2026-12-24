//go:build integration

package app_test

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/reports"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Свои отчёты: шаблон с ревизией, форма Word с метками, файл из формы и таблиц, права (просмотр строит, но не правит)
// и аудит каждой выгрузки.
func TestReportsTemplatesFormAndFiles(t *testing.T) {
	f := registrySetup(t)
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	raw, _ := os.ReadFile("../../contracts/reports.schema.json")
	d, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if e := c.AddResource("urn:surveyscan:reports:1:0", d); e != nil {
		t.Fatal(e)
	}
	check := func(def string, raw []byte) {
		t.Helper()
		sch, e := c.Compile("urn:surveyscan:reports:1:0#/$defs/" + def)
		if e != nil {
			t.Fatal(e)
		}
		inst, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if e = sch.Validate(inst); e != nil {
			t.Fatalf("%s: %v\n%s", def, e, raw)
		}
	}
	for _, u := range []struct{ name, role string }{{"oprep", "operator"}, {"viewrep", "viewer"}} {
		if e := f.users.Provision(f.ctx, false, tenant, "", u.name, password, u.role); e != nil {
			t.Fatal(e)
		}
	}
	auth, _ := access.NewHTTP(f.users, "https://ui.example", false)
	handler, _ := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	server := httptest.NewTLSServer(handler)
	defer server.Close()
	as := func(user string) func(method, path, body string, want int, def string) []byte {
		b := newBrowser(t, server)
		session := b.login(t, user)
		return func(method, path, body string, want int, def string) []byte {
			t.Helper()
			code, raw, _ := b.request(t, method, path, body, session.CSRFToken, "https://ui.example", nil)
			if code != want {
				t.Fatalf("%s %s %s: want %d, got %d %.300s", method, path, user, want, code, raw)
			}
			if def != "" {
				check(def, raw)
			}
			return raw
		}
	}
	op, view := as("oprep"), as("viewrep")
	const base = "/api/v1/reports/templates"
	body := `{"name":"Паспорт ЦОД","blocks":[{"kind":"number","title":"В аварии","dataset":"hosts","filters":{"alarm":["crit"]}},{"kind":"table","title":"Хосты","dataset":"hosts","columns":["name","ip"],"filters":{"site":["ЦОД"]}},{"kind":"map","title":"Схема","site":"` + identifier.New() + `"},{"kind":"signatures","title":"Подписи","signers":[["Администратор","И. Иванов"]]}]}`
	view("POST", base, body, 403, "")
	var tpl reports.Template
	_ = json.Unmarshal(op("POST", base, body, 201, "ReportTemplate"), &tpl)
	op("POST", base, body, 409, "")
	op("POST", base, `{"name":"x","blocks":[{"kind":"table","title":"","dataset":"hosts; DROP","columns":["a"]}]}`, 422, "")
	op("PUT", base+"/"+tpl.ID, `{"revision":"9","name":"y","blocks":[{"kind":"text","title":""}]}`, 412, "")
	_ = json.Unmarshal(op("PUT", base+"/"+tpl.ID, `{"revision":"1","name":"Паспорт","blocks":[{"kind":"text","title":"","text":"т"}]}`, 200, "ReportTemplate"), &tpl)
	view("GET", base, "", 200, "ReportTemplateList")

	// файл: своё оформление; он же служит формой с меткой в тексте
	file := func(format, template, text string) string {
		return `{"format":"` + format + `","template_id":"` + template + `","personal":true,"values":{"дата":"24.12.2026"},"title":"Отчёт/1","blocks":[{"kind":"text","title":"Вывод","text":"` + text + `"},{"kind":"table","title":"Хосты","columns":["Имя"],"rows":[["web-1"]]}]}`
	}
	form := view("POST", "/api/v1/reports/files", file("docx", tpl.ID, "На {{дата}}: {{Хост}}"), 200, "")
	view("POST", "/api/v1/reports/files", file("xlsx", tpl.ID, ""), 200, "")
	view("POST", "/api/v1/reports/files", file("form", tpl.ID, ""), 404, "")
	view("PUT", base+"/"+tpl.ID+"/form?revision=2&name=f.docx", string(form), 403, "")
	op("PUT", base+"/"+tpl.ID+"/form?revision=2&name=f.docx", "PK", 422, "")
	_ = json.Unmarshal(op("PUT", base+"/"+tpl.ID+"/form?revision=2&name=f.docx", string(form), 200, "ReportTemplate"), &tpl)
	if tpl.FormName == nil || strings.Join(tpl.FormMarks, "|") != "дата|Хост" {
		t.Fatalf("form %+v", tpl)
	}
	filled := view("POST", "/api/v1/reports/files", file("form", tpl.ID, "x"), 200, "")
	z, e := zip.NewReader(bytes.NewReader(filled), int64(len(filled)))
	if e != nil {
		t.Fatal(e)
	}
	doc, _ := z.Open("word/document.xml")
	text, _ := io.ReadAll(doc)
	if !strings.Contains(string(text), "На 24.12.2026: {{Хост}}") {
		t.Fatalf("%.2000s", text)
	}
	view("POST", "/api/v1/reports/files", `{"format":"docx","personal":false,"title":"x","blocks":[{"kind":"map","image":"AAAA"}]}`, 422, "")
	_ = json.Unmarshal(op("DELETE", base+"/"+tpl.ID+"/form?revision="+tpl.Revision, "", 200, "ReportTemplate"), &tpl)
	op("DELETE", base+"/"+tpl.ID+"?revision="+tpl.Revision, "", 200, "")
	var exported int
	if e = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action='report.exported_personal'", tenant).Scan(&exported); e != nil || exported != 3 {
		t.Fatal("every export is audited", exported, e)
	}
}
