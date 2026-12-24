package itsm

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// S6 (макеты 76–77) — объявления. Действует: не завершено вручную и срок не прошёл; будущие работы видны заранее.

type AnnouncementInput struct {
	Kind     string     `json:"kind"`
	Title    string     `json:"title"`
	Text     string     `json:"text"`
	Systems  []string   `json:"systems"`
	AlarmID  *string    `json:"alarm_id"`
	StartsAt time.Time  `json:"starts_at"`
	EndsAt   *time.Time `json:"ends_at"` // nil — завершается вручную
	OnPortal bool       `json:"on_portal"`
	OnState  bool       `json:"on_state"`
	ByMail   bool       `json:"by_mail"`
	Revision string     `json:"revision"` // "" — новое
}

type AnnouncementSystem struct {
	ID          string `json:"service_uid"`
	Name        string `json:"name"`
	Criticality string `json:"-"`
}

type Announcement struct {
	ID        string               `json:"announcement_id"`
	Kind      string               `json:"kind"`
	Title     string               `json:"title"`
	Text      string               `json:"text"`
	Systems   []AnnouncementSystem `json:"systems"`
	AlarmID   *string              `json:"alarm_id"`
	StartsAt  time.Time            `json:"starts_at"`
	EndsAt    *time.Time           `json:"ends_at"`
	OnPortal  bool                 `json:"on_portal"`
	OnState   bool                 `json:"on_state"`
	ByMail    bool                 `json:"by_mail"`
	Revision  string               `json:"revision"`
	UpdatedAt *time.Time           `json:"updated_at"` // nil — после публикации не менялось
}

// Announcements — действующие: сбои, работы, сообщения; внутри вида — свежие сверху.
func (st Store) Announcements(ctx context.Context, tx pgx.Tx, tenant string) ([]Announcement, error) {
	return st.MailAnnouncements(ctx, tx, tenant, "", "")
}

// MailAnnouncements — действующие объявления, у которых письмо включено транзакциями [seen, upto); "" — все действующие.
func (Store) MailAnnouncements(ctx context.Context, tx pgx.Tx, tenant, seen, upto string) ([]Announcement, error) {
	rows, e := tx.Query(ctx, `SELECT a.announcement_id::text,a.kind,a.title,a.body,a.alarm_id::text,a.starts_at,a.ends_at,a.on_portal,a.on_state,a.mail_xid IS NOT NULL,a.revision::text,CASE WHEN a.revision>1 THEN a.updated_at END,
COALESCE(s.ids,'{}'),COALESCE(s.names,'{}'),COALESCE(s.crit,'{}') FROM itsm.announcements a
LEFT JOIN LATERAL (SELECT array_agg(v.service_uid::text ORDER BY v.name) ids,array_agg(v.name ORDER BY v.name) names,array_agg(v.criticality ORDER BY v.name) crit FROM cmdb.services v WHERE v.tenant_id=a.tenant_id AND v.service_uid=ANY(a.systems)) s ON true
WHERE a.tenant_id=$1 AND a.closed_at IS NULL AND (a.ends_at IS NULL OR a.ends_at>now())
AND ($2='' OR a.mail_xid>=NULLIF($2,'')::xid8 AND a.mail_xid<NULLIF($3,'')::xid8)
ORDER BY array_position(ARRAY['outage','work','info'],a.kind),a.starts_at DESC,a.announcement_id LIMIT 200`, tenant, seen, upto)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []Announcement{}
	for rows.Next() {
		var a Announcement
		var ids, names, crit []string
		if e = rows.Scan(&a.ID, &a.Kind, &a.Title, &a.Text, &a.AlarmID, &a.StartsAt, &a.EndsAt, &a.OnPortal, &a.OnState, &a.ByMail, &a.Revision, &a.UpdatedAt, &ids, &names, &crit); e != nil {
			return nil, e
		}
		a.Systems = []AnnouncementSystem{}
		for i := range ids {
			a.Systems = append(a.Systems, AnnouncementSystem{ids[i], names[i], crit[i]})
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (in *AnnouncementInput) valid() bool {
	in.Title, in.Text = strings.TrimSpace(in.Title), strings.TrimSpace(in.Text)
	if !slices.Contains([]string{"outage", "work", "info"}, in.Kind) || in.Title == "" || len([]rune(in.Title)) > 256 || len([]rune(in.Text)) > 4000 || strings.ContainsAny(in.Title, "\r\n\x00") || strings.Contains(in.Text, "\x00") ||
		in.StartsAt.IsZero() || in.EndsAt != nil && (!in.EndsAt.After(in.StartsAt) || !in.EndsAt.After(time.Now())) || !in.OnPortal && !in.OnState && !in.ByMail || len(in.Systems) > 50 || in.AlarmID != nil && !identifier.Valid(*in.AlarmID) {
		return false
	}
	for i, id := range in.Systems {
		if !identifier.Valid(id) || slices.Contains(in.Systems[:i], id) {
			return false
		}
	}
	return true
}

// SaveAnnouncement публикует (id "") или меняет действующее объявление. Письмо отправляется один раз: правка его не повторяет.
func (Store) SaveAnnouncement(ctx context.Context, tx pgx.Tx, tenant, actor, id string, in AnnouncementInput) (string, error) {
	if !in.valid() {
		return "", domain.Invalid
	}
	if in.Systems == nil {
		in.Systems = []string{}
	}
	var known bool
	// тревога, удалённая после публикации, правке не мешает
	if e := tx.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM unnest($2::text[]::uuid[]) x WHERE NOT EXISTS(SELECT 1 FROM cmdb.services s WHERE s.tenant_id=$1 AND s.service_uid=x))
AND ($3::text::uuid IS NULL OR EXISTS(SELECT 1 FROM monitoring.alarms m WHERE m.tenant_id=$1 AND m.alarm_id=$3::text::uuid) OR EXISTS(SELECT 1 FROM itsm.announcements a WHERE a.tenant_id=$1 AND a.announcement_id=NULLIF($4,'')::uuid AND a.alarm_id=$3::text::uuid))`,
		tenant, in.Systems, in.AlarmID, id).Scan(&known); e != nil {
		return "", e
	}
	if !known {
		return "", domain.Invalid
	}
	if id == "" {
		id = identifier.New()
		_, e := tx.Exec(ctx, `INSERT INTO itsm.announcements(tenant_id,announcement_id,kind,title,body,systems,alarm_id,starts_at,ends_at,on_portal,on_state,mail_xid,actor_ref)
VALUES($1,$2,$3,$4,$5,$6::text[]::uuid[],$7::text::uuid,$8,$9,$10,$11,CASE WHEN $12 THEN pg_current_xact_id() END,$13)`, tenant, id, in.Kind, in.Title, in.Text, in.Systems, in.AlarmID, in.StartsAt, in.EndsAt, in.OnPortal, in.OnState, in.ByMail, actor)
		return id, e
	}
	tag, e := tx.Exec(ctx, `UPDATE itsm.announcements SET kind=$4,title=$5,body=$6,systems=$7::text[]::uuid[],alarm_id=$8::text::uuid,starts_at=$9,ends_at=$10,on_portal=$11,on_state=$12,
mail_xid=CASE WHEN $13 THEN COALESCE(mail_xid,pg_current_xact_id()) ELSE mail_xid END,actor_ref=$14,revision=revision+1,updated_at=now()
WHERE tenant_id=$1 AND announcement_id=$2 AND revision::text=$3 AND closed_at IS NULL`, tenant, id, in.Revision, in.Kind, in.Title, in.Text, in.Systems, in.AlarmID, in.StartsAt, in.EndsAt, in.OnPortal, in.OnState, in.ByMail, actor)
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.Revision
	}
	return id, e
}

func (Store) CloseAnnouncement(ctx context.Context, tx pgx.Tx, tenant, actor, id, revision string) error {
	tag, e := tx.Exec(ctx, "UPDATE itsm.announcements SET closed_at=now(),updated_at=now(),actor_ref=$4,revision=revision+1 WHERE tenant_id=$1 AND announcement_id=$2 AND revision::text=$3 AND closed_at IS NULL", tenant, id, revision, actor)
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.Revision
	}
	return e
}
