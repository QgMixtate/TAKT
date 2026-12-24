package app

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/itsm"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/messaging"
)

// S6 (макеты 76–77): объявления читают все сотрудники ИТ, публикуют оператор и администратор. На портал уходит только
// текст и сроки: системы, тревога и автор заявителю не раскрываются.

type PortalAnnouncement struct {
	Kind      string     `json:"kind"`
	Title     string     `json:"title"`
	Text      string     `json:"text"`
	StartsAt  time.Time  `json:"starts_at"`
	EndsAt    *time.Time `json:"ends_at"`
	UpdatedAt *time.Time `json:"updated_at"`
}

func (r *Registry) announcementHandlers() map[string]route51 {
	st := itsm.Store{}
	h := map[string]route51{}
	view := func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
		items, e := st.Announcements(ctx, tx, id.TenantID)
		if e != nil {
			return nil, e
		}
		ready, e := (messaging.Mail{}).Mails(ctx, tx, id.TenantID, "announcement")
		return map[string]any{"items": items, "mail_ready": ready}, e
	}
	read := func(route, permission string, fn func(context.Context, pgx.Tx, accessport.Identity) (any, error)) {
		h[route] = route51{permission, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); ok {
				r.itsmDo(w, req, 200, permission, fn)
			}
		})}
	}
	write := func(route, action string, status int, body func() any, fn func(ctx context.Context, tx pgx.Tx, id accessport.Identity, ref string, body any) (string, error)) {
		h[route] = route51{"itsm:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			b := body()
			if !readOperationBody(w, req, b) {
				return
			}
			r.itsmDo(w, req, status, "itsm:write", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				ref := req.PathValue("announcement_id")
				if ref != "" && !identifier.Valid(ref) {
					return nil, domain.NotFound
				}
				ref, e := fn(ctx, tx, id, ref, b)
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, "announcement", ref)
				}
				if e != nil {
					return nil, e
				}
				return view(ctx, tx, id)
			})
		})}
	}
	save := func(ctx context.Context, tx pgx.Tx, id accessport.Identity, ref string, body any) (string, error) {
		return st.SaveAnnouncement(ctx, tx, id.TenantID, "user:"+id.UserID, ref, *body.(*itsm.AnnouncementInput))
	}
	input := func() any { return &itsm.AnnouncementInput{} }
	type closing struct {
		Revision string `json:"revision"`
	}
	read("GET /api/v1/announcements", "itsm:read", view)
	write("POST /api/v1/announcements", "itsm.announcement_published", 201, input, save)
	write("PUT /api/v1/announcements/{announcement_id}", "itsm.announcement_changed", 200, input, save)
	write("POST /api/v1/announcements/{announcement_id}/close", "itsm.announcement_closed", 200, func() any { return &closing{} }, func(ctx context.Context, tx pgx.Tx, id accessport.Identity, ref string, body any) (string, error) {
		return ref, st.CloseAnnouncement(ctx, tx, id.TenantID, "user:"+id.UserID, ref, body.(*closing).Revision)
	})
	read("GET /api/v1/portal/announcements", "itsm:portal", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
		items, e := st.Announcements(ctx, tx, id.TenantID)
		out := []PortalAnnouncement{}
		for _, a := range items {
			if a.OnPortal {
				out = append(out, PortalAnnouncement{a.Kind, a.Title, a.Text, a.StartsAt, a.EndsAt, a.UpdatedAt})
			}
		}
		return map[string]any{"items": out}, e
	})
	return h
}

var announcementKinds = map[string]string{"outage": "Сбой", "work": "Работы", "info": "Сообщение"}

// announcementItem — письмо об объявлении.
func announcementItem(a itsm.Announcement, now time.Time, loc *time.Location) mailItem {
	at := func(t time.Time) string { return t.In(loc).Format("02.01 15:04") }
	x := mailItem{criticality: []string{}, letter: MailLetter{Subject: announcementKinds[a.Kind] + ": " + a.Title, At: now, Action: &MailLine{Text: "Открыть ТАКТ"}}}
	if a.Text != "" {
		x.letter.Lines = append(x.letter.Lines, MailLine{Text: a.Text})
	}
	names := []string{}
	for _, s := range a.Systems {
		names, x.criticality = append(names, s.Name), append(x.criticality, s.Criticality)
	}
	if len(names) > 0 {
		x.letter.Lines = append(x.letter.Lines, MailLine{Label: "Системы", Text: strings.Join(names, ", ")})
	}
	x.letter.Lines = append(x.letter.Lines, MailLine{Label: "Начало", Text: at(a.StartsAt)})
	if a.EndsAt != nil {
		x.letter.Lines = append(x.letter.Lines, MailLine{Label: "Окончание", Text: at(*a.EndsAt)})
	}
	x.row = MailLine{Text: joinDot(x.letter.Subject, "с "+at(a.StartsAt))}
	return x
}
