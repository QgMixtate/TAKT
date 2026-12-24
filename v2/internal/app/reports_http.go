package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/reports"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/report"
)

// Свои отчёты (решение 24.12). Шаблоны ведут администратор и оператор (assets:write), строит любой, кто видит данные:
// строки и схему собирает браузер из обычных API по правам пользователя, центр делает из них файл и пишет выгрузку в аудит.

const maxReportBody = 32 << 20 // совпадает с лимитом в deploy/nginx.conf

type ReportFile struct {
	Format     string            `json:"format"` // docx | xlsx | form (форма шаблона)
	TemplateID string            `json:"template_id,omitempty"`
	Personal   bool              `json:"personal"` // в отчёте есть персональные данные — отдельное событие аудита
	Values     map[string]string `json:"values,omitempty"`
	report.Doc
}

// reportBody — тело больше обычного лимита: срок чтения и ответа увеличены.
func reportBody(w http.ResponseWriter, req *http.Request, limit int64) ([]byte, bool) {
	deadline := time.Now().Add(2 * time.Minute)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(deadline)
	_ = rc.SetWriteDeadline(deadline)
	raw, e := io.ReadAll(http.MaxBytesReader(w, req.Body, limit))
	if errors.As(e, new(*http.MaxBytesError)) {
		access.APIError(w, 413, "REPORT_TOO_LARGE")
		return nil, false
	}
	if e != nil {
		access.APIError(w, 400, "INVALID_BODY")
		return nil, false
	}
	return raw, true
}

func reportError(w http.ResponseWriter, req *http.Request, e error) {
	switch {
	case errors.Is(e, report.ErrForm):
		access.APIError(w, 422, "REPORT_FORM_INVALID")
	case errors.Is(e, report.ErrDocument):
		access.APIError(w, 422, "REPORT_INVALID")
	default:
		cmdbError(w, req, e)
	}
}

func (r *Registry) reportHandlers() map[string]route51 {
	write := func(action string, status int, fn func(w http.ResponseWriter, req *http.Request) (func(context.Context, pgx.Tx, accessport.Identity) (reports.Template, error), bool)) route51 {
		return route51{"assets:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			do, ok := fn(w, req)
			if !ok {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			var out reports.Template
			e := r.monitoringWrite(ctx, id, action, "report_template", func(tx pgx.Tx) (string, error) {
				var e error
				out, e = do(ctx, tx, id)
				return out.ID, e
			})
			if e != nil {
				reportError(w, req, e)
				return
			}
			registryJSONStatus(w, status, out)
		})}
	}
	type apply = func(context.Context, pgx.Tx, accessport.Identity) (reports.Template, error)
	h := map[string]route51{}
	h["GET /api/v1/reports/templates"] = route51{"assets:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		tx, e := r.readTx(ctx, id)
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		defer tx.Rollback(ctx)
		items, e := r.Reports.List(ctx, tx, id.TenantID)
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, map[string]any{"items": items})
	})}
	h["POST /api/v1/reports/templates"] = write("report.template_created", 201, func(w http.ResponseWriter, req *http.Request) (apply, bool) {
		var in reports.Input
		return func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (reports.Template, error) {
			return r.Reports.Create(ctx, tx, id.TenantID, id.UserID, in)
		}, readOperationBody(w, req, &in)
	})
	h["PUT /api/v1/reports/templates/{template_id}"] = write("report.template_updated", 200, func(w http.ResponseWriter, req *http.Request) (apply, bool) {
		var in reports.Input
		return func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (reports.Template, error) {
			return r.Reports.Update(ctx, tx, id.TenantID, id.UserID, req.PathValue("template_id"), in)
		}, readOperationBody(w, req, &in)
	})
	h["DELETE /api/v1/reports/templates/{template_id}"] = write("report.template_deleted", 200, func(w http.ResponseWriter, req *http.Request) (apply, bool) {
		q, ok := queryOnly(w, req, "revision")
		return func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (reports.Template, error) {
			uid := req.PathValue("template_id")
			return reports.Template{ID: uid, Blocks: []reports.Block{}, FormMarks: []string{}, Revision: q.Get("revision")}, r.Reports.Delete(ctx, tx, id.TenantID, uid, q.Get("revision"))
		}, ok
	})
	h["PUT /api/v1/reports/templates/{template_id}/form"] = write("report.form_saved", 200, func(w http.ResponseWriter, req *http.Request) (apply, bool) {
		q, ok := queryOnly(w, req, "revision", "name")
		if !ok {
			return nil, false
		}
		form, ok := reportBody(w, req, reports.MaxForm)
		if !ok {
			return nil, false
		}
		marks, e := report.Marks(form)
		if e != nil {
			reportError(w, req, e)
			return nil, false
		}
		return func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (reports.Template, error) {
			return r.Reports.SetForm(ctx, tx, id.TenantID, id.UserID, req.PathValue("template_id"), q.Get("revision"), q.Get("name"), form, marks)
		}, true
	})
	h["DELETE /api/v1/reports/templates/{template_id}/form"] = write("report.form_deleted", 200, func(w http.ResponseWriter, req *http.Request) (apply, bool) {
		q, ok := queryOnly(w, req, "revision")
		return func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (reports.Template, error) {
			return r.Reports.SetForm(ctx, tx, id.TenantID, id.UserID, req.PathValue("template_id"), q.Get("revision"), "", nil, nil)
		}, ok
	})
	h["POST /api/v1/reports/files"] = route51{"assets:read", http.HandlerFunc(r.reportFile)}
	return h
}

func (r *Registry) reportFile(w http.ResponseWriter, req *http.Request) {
	if _, ok := queryOnly(w, req); !ok {
		return
	}
	raw, ok := reportBody(w, req, maxReportBody)
	if !ok {
		return
	}
	var in ReportFile
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if dec.Decode(&in) != nil {
		access.APIError(w, 400, "INVALID_BODY")
		return
	}
	if in.TemplateID != "" && !identifier.Valid(in.TemplateID) {
		reportError(w, req, domain.NotFound)
		return
	}
	ctx, cancel, id := cmdbContext(req)
	defer cancel()
	form, e := r.reportExported(ctx, id, in)
	if e != nil {
		reportError(w, req, e)
		return
	}
	mime, ext := "application/vnd.openxmlformats-officedocument.wordprocessingml.document", ".docx"
	var file []byte
	missing := []string{}
	switch in.Format {
	case "docx":
		file, e = report.Docx(in.Doc)
	case "xlsx":
		mime, ext = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", ".xlsx"
		file, e = report.Xlsx(in.Doc)
	case "form":
		file, missing, e = report.Fill(form, in.Doc, in.Values)
	default:
		e = domain.Invalid
	}
	if e != nil {
		reportError(w, req, e)
		return
	}
	left, _ := json.Marshal(missing[:min(len(missing), 20)])
	w.Header().Set("Content-Type", mime)
	w.Header().Set("Content-Disposition", `attachment; filename="report`+ext+`"; filename*=UTF-8''`+url.PathEscape(in.Title+ext))
	w.Header().Set("X-Report-Missing", url.PathEscape(string(left))) // метки формы, для которых нет блока
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_, _ = w.Write(file)
}

// reportExported проверяет право, читает форму (для format=form) и записывает выгрузку в аудит до выдачи файла.
func (r *Registry) reportExported(ctx context.Context, id accessport.Identity, in ReportFile) ([]byte, error) {
	if e := in.Validate(); e != nil {
		return nil, e
	}
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	if _, e = r.Auth.Authorize(ctx, tx, id.CredentialID, id.TenantID, "assets:read"); e != nil {
		return nil, e
	}
	var form []byte
	if in.Format == "form" {
		if form, e = r.Reports.Form(ctx, tx, id.TenantID, in.TemplateID); e != nil {
			return nil, e
		}
	}
	action, ref := "report.exported", in.TemplateID
	if in.Personal {
		action = "report.exported_personal"
	}
	if ref == "" {
		ref = id.TenantID // несохранённый отчёт
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "report_template", ref); e != nil {
		return nil, e
	}
	return form, tx.Commit(ctx)
}
