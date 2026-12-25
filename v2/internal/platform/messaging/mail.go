package messaging

import (
	"context"
	"encoding/json"
	"errors"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// S3 (макеты 74–75): хранение почтовых рассылок и писем. Содержание писем собирает app.

// MailMaxAttempts — около суток повторов при недоступном сервере.
const MailMaxAttempts = 28

// MailEvents — события рассылок.
var MailEvents = []string{"alarm_crit", "alarm_warn", "alarm_closed", "certificate", "source_lost", "announcement"}

type MailRecipient struct {
	Kind string `json:"kind"`           // subject — человек или команда; owner — ответственная группа; all — все сотрудники; address — адрес
	ID   string `json:"id,omitempty"`   // subject_id или адрес
	Name string `json:"name,omitempty"` // только в ответах
}

type MailRule struct {
	ID          string          `json:"rule_id"`
	Events      []string        `json:"events"`
	Criticality []string        `json:"criticality"`
	Sites       []string        `json:"sites"`
	Frequency   string          `json:"frequency"`
	Recipients  []MailRecipient `json:"recipients"`
	Active      bool            `json:"active"`
	Revision    string          `json:"revision"` // "" — новая рассылка
}

type MailRuleRow struct {
	MailRule
	SentToday int        `json:"sent_today"`
	LastSent  *time.Time `json:"last_sent_at"`
}

func distinctOf(list, allowed []string) bool {
	seen := map[string]bool{}
	for _, v := range list {
		if seen[v] || allowed != nil && !slices.Contains(allowed, v) || allowed == nil && !identifier.Valid(v) {
			return false
		}
		seen[v] = true
	}
	return true
}

func (r *MailRule) valid() bool {
	if len(r.Events) == 0 || !distinctOf(r.Events, MailEvents) || len(r.Sites) > 200 || !distinctOf(r.Sites, nil) ||
		!distinctOf(r.Criticality, []string{"unknown", "low", "medium", "high", "critical"}) || !slices.Contains([]string{"now", "daily", "weekly"}, r.Frequency) ||
		len(r.Recipients) == 0 || len(r.Recipients) > 50 {
		return false
	}
	for i := range r.Recipients {
		x := &r.Recipients[i]
		x.Name = ""
		switch x.Kind {
		case "owner", "all":
			if x.ID != "" {
				return false
			}
		case "subject":
			if !identifier.Valid(x.ID) {
				return false
			}
		case "address":
			if !ValidMailAddress(x.ID) {
				return false
			}
		default:
			return false
		}
	}
	if r.Criticality == nil {
		r.Criticality = []string{}
	}
	if r.Sites == nil {
		r.Sites = []string{}
	}
	return true
}

// ValidMailAddress — один голый адрес без имени.
func ValidMailAddress(v string) bool {
	a, e := mail.ParseAddress(v)
	return e == nil && a.Name == "" && a.Address == v && len(v) <= 320 && !strings.ContainsAny(v, "\r\n<> ")
}

type Mail struct{}

type MailSettingsRow struct {
	Settings    json.RawMessage
	Revision    string
	LastOK      *time.Time
	LastError   *string
	LastErrorAt *time.Time
}

func (Mail) Settings(ctx context.Context, tx pgx.Tx, tenant string) (*MailSettingsRow, error) {
	var s MailSettingsRow
	e := tx.QueryRow(ctx, "SELECT settings,revision::text,last_ok_at,last_error,last_error_at FROM messaging.mail_settings WHERE tenant_id=$1", tenant).Scan(&s.Settings, &s.Revision, &s.LastOK, &s.LastError, &s.LastErrorAt)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, nil
	}
	return &s, e
}

// PutSettings: revision "" — первая настройка; рассылки начинаются с этого момента.
func (Mail) PutSettings(ctx context.Context, tx pgx.Tx, tenant, revision string, raw []byte, actor string) error {
	if revision == "" {
		tag, e := tx.Exec(ctx, "INSERT INTO messaging.mail_settings(tenant_id,settings,actor_ref) VALUES($1,$2,$3) ON CONFLICT DO NOTHING", tenant, string(raw), actor)
		if e == nil && tag.RowsAffected() != 1 {
			e = domain.Revision
		}
		if e == nil {
			_, e = tx.Exec(ctx, "UPDATE messaging.mail_rules SET seen_xid=pg_current_xact_id(),planned_at=NULL,next_at=now() WHERE tenant_id=$1", tenant)
		}
		return e
	}
	tag, e := tx.Exec(ctx, "UPDATE messaging.mail_settings SET settings=$3,actor_ref=$4,revision=revision+1,last_ok_at=NULL,last_error=NULL,last_error_at=NULL WHERE tenant_id=$1 AND revision::text=$2", tenant, revision, string(raw), actor)
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.Revision
	}
	return e
}

// ServerState — итог последнего обращения к почтовому серверу ("" — успех).
func (Mail) ServerState(ctx context.Context, pool *pgxpool.Pool, tenant, failure string) error {
	_, e := pool.Exec(ctx, `UPDATE messaging.mail_settings SET last_ok_at=CASE WHEN $2='' THEN now() ELSE last_ok_at END,last_error=NULLIF($2,''),last_error_at=CASE WHEN $2='' THEN NULL ELSE now() END WHERE tenant_id=$1`, tenant, cut(failure, 512))
	return e
}

func cut(s string, n int) string {
	r := []rune(strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "?"))
	return string(r[:min(len(r), n)])
}

func scanMailRule(rows pgx.Row, extra ...any) (MailRule, error) {
	var r MailRule
	var recipients []byte
	e := rows.Scan(append([]any{&r.ID, &r.Events, &r.Criticality, &r.Sites, &r.Frequency, &recipients, &r.Active, &r.Revision}, extra...)...)
	if e == nil {
		e = json.Unmarshal(recipients, &r.Recipients)
	}
	return r, e
}

func (Mail) Rules(ctx context.Context, tx pgx.Tx, tenant string) ([]MailRuleRow, error) {
	rows, e := tx.Query(ctx, `SELECT r.rule_id::text,r.events,r.criticality,r.sites::text[],r.frequency,r.recipients,r.active,r.revision::text,
(SELECT count(*) FROM messaging.mail_letters l WHERE l.tenant_id=r.tenant_id AND l.rule_id=r.rule_id AND l.state='sent' AND l.sent_at>now()-interval '24 hours')::int,
(SELECT max(l.sent_at) FROM messaging.mail_letters l WHERE l.tenant_id=r.tenant_id AND l.rule_id=r.rule_id AND l.state='sent')
FROM messaging.mail_rules r WHERE r.tenant_id=$1 ORDER BY r.created_at,r.rule_id`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []MailRuleRow{}
	for rows.Next() {
		var x MailRuleRow
		if x.MailRule, e = scanMailRule(rows, &x.SentToday, &x.LastSent); e != nil {
			return nil, e
		}
		out = append(out, x)
	}
	return out, rows.Err()
}

// SaveRule создаёт (Revision "") или меняет рассылку. Включение и смена событий начинают отсчёт заново: прошлое не рассылается.
func (Mail) SaveRule(ctx context.Context, tx pgx.Tx, tenant, actor string, r MailRule) (string, error) {
	if !r.valid() {
		return "", domain.Invalid
	}
	recipients, _ := json.Marshal(r.Recipients)
	if r.Revision == "" {
		var n int
		if e := tx.QueryRow(ctx, "SELECT count(*) FROM messaging.mail_rules WHERE tenant_id=$1", tenant).Scan(&n); e != nil {
			return "", e
		}
		if n >= 200 {
			return "", domain.Conflict
		}
		id := identifier.New()
		_, e := tx.Exec(ctx, "INSERT INTO messaging.mail_rules(tenant_id,rule_id,events,criticality,sites,frequency,recipients,active,actor_ref) VALUES($1,$2,$3,$4,$5::text[]::uuid[],$6,$7,$8,$9)",
			tenant, id, r.Events, r.Criticality, r.Sites, r.Frequency, string(recipients), r.Active, actor)
		return id, e
	}
	if !identifier.Valid(r.ID) {
		return "", domain.NotFound
	}
	tag, e := tx.Exec(ctx, `UPDATE messaging.mail_rules SET events=$4,criticality=$5,sites=$6::text[]::uuid[],frequency=$7,recipients=$8,active=$9,actor_ref=$10,revision=revision+1,
seen_xid=CASE WHEN $9 AND (NOT active OR events<>$4) THEN pg_current_xact_id() ELSE seen_xid END,
planned_at=CASE WHEN $9 AND (NOT active OR events<>$4 OR frequency<>$7) THEN NULL ELSE planned_at END,
next_at=CASE WHEN $9 AND (NOT active OR events<>$4 OR frequency<>$7) THEN now() ELSE next_at END WHERE tenant_id=$1 AND rule_id=$2 AND revision::text=$3`,
		tenant, r.ID, r.Revision, r.Events, r.Criticality, r.Sites, r.Frequency, string(recipients), r.Active, actor)
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.Revision
	}
	return r.ID, e
}

func (Mail) DeleteRule(ctx context.Context, tx pgx.Tx, tenant, id string) error {
	if !identifier.Valid(id) {
		return domain.NotFound
	}
	if _, e := tx.Exec(ctx, "DELETE FROM messaging.mail_letters WHERE tenant_id=$1 AND rule_id=$2 AND state='pending'", tenant, id); e != nil {
		return e
	}
	tag, e := tx.Exec(ctx, "DELETE FROM messaging.mail_rules WHERE tenant_id=$1 AND rule_id=$2", tenant, id)
	if e == nil && tag.RowsAffected() != 1 {
		e = domain.NotFound
	}
	return e
}

// Mails — настроена почта и включена рассылка с этим событием.
func (Mail) Mails(ctx context.Context, tx pgx.Tx, tenant, event string) (ok bool, e error) {
	e = tx.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM messaging.mail_rules r JOIN messaging.mail_settings s USING(tenant_id) WHERE r.tenant_id=$1 AND r.active AND $2=ANY(r.events))", tenant, event).Scan(&ok)
	return ok, e
}

type MailLetterRow struct {
	ID        string    `json:"letter_id"`
	At        time.Time `json:"at"`
	Subject   string    `json:"subject"`
	Recipient string    `json:"recipient"`
	State     string    `json:"state"`
	Error     *string   `json:"error"`
}

func (Mail) Letters(ctx context.Context, tx pgx.Tx, tenant string, limit int) ([]MailLetterRow, error) {
	rows, e := tx.Query(ctx, "SELECT letter_id::text,COALESCE(sent_at,created_at),subject,recipient,state,error FROM messaging.mail_letters WHERE tenant_id=$1 ORDER BY created_at DESC,letter_id LIMIT $2", tenant, limit)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []MailLetterRow{}
	for rows.Next() {
		var l MailLetterRow
		if e = rows.Scan(&l.ID, &l.At, &l.Subject, &l.Recipient, &l.State, &l.Error); e != nil {
			return nil, e
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// MailPlan — созревшая рассылка: события (seen_xid, граница], время прошлого прохода (nil — первый) и текущее.
type MailPlan struct {
	Tenant string
	Rule   MailRule
	Since  *time.Time
	Now    time.Time
	Events []MailEvent
	Seen   string // граница транзакций [Seen, Upto) — для объявлений
	Upto   string
}
type MailEvent struct{ Type, AlarmID, Severity string }

// PlanMail берёт одну созревшую рассылку тенанта с настроенной почтой, отдаёт её build и сдвигает границу той же транзакцией;
// next — время следующего прохода. Первый проход сводки только назначает время: события ждут её. false — созревших нет.
func PlanMail(ctx context.Context, pool *pgxpool.Pool, build func(context.Context, pgx.Tx, MailPlan) (next time.Time, e error)) (bool, error) {
	tx, e := pool.Begin(ctx)
	if e != nil {
		return false, e
	}
	defer tx.Rollback(ctx)
	var p MailPlan
	var seen, upto string
	// граница новее текущего счётчика транзакций (база восстановлена из копии) начинается заново
	p.Rule, e = scanMailRule(tx.QueryRow(ctx, `SELECT r.rule_id::text,r.events,r.criticality,r.sites::text[],r.frequency,r.recipients,r.active,r.revision::text,r.tenant_id::text,r.planned_at,clock_timestamp(),
CASE WHEN r.seen_xid>pg_current_xact_id() THEN pg_snapshot_xmin(pg_current_snapshot()) ELSE r.seen_xid END::text,pg_snapshot_xmin(pg_current_snapshot())::text
FROM messaging.mail_rules r JOIN messaging.mail_settings s ON s.tenant_id=r.tenant_id WHERE r.active AND r.next_at<=now() ORDER BY r.next_at LIMIT 1 FOR UPDATE OF r SKIP LOCKED`), &p.Tenant, &p.Since, &p.Now, &seen, &upto)
	if errors.Is(e, pgx.ErrNoRows) {
		return false, nil
	}
	if e != nil {
		return false, e
	}
	rows, e := tx.Query(ctx, `SELECT event_type,aggregate_id::text,COALESCE(payload->>'severity','') FROM messaging.outbox_events
WHERE tenant_id=$1 AND event_type IN ('alarm.opened.v1','alarm.escalated.v1','alarm.closed.v1') AND transaction_id>=$2::text::xid8 AND transaction_id<$3::text::xid8 ORDER BY occurred_at,event_id`, p.Tenant, seen, upto)
	if e != nil {
		return false, e
	}
	for rows.Next() {
		var ev MailEvent
		if e = rows.Scan(&ev.Type, &ev.AlarmID, &ev.Severity); e != nil {
			rows.Close()
			return false, e
		}
		p.Events = append(p.Events, ev)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return false, e
	}
	p.Seen, p.Upto = seen, upto
	next, e := build(ctx, tx, p)
	if e != nil {
		return false, e
	}
	if p.Since == nil && p.Rule.Frequency != "now" {
		upto = seen
	}
	if _, e = tx.Exec(ctx, "UPDATE messaging.mail_rules SET seen_xid=GREATEST($3::text::xid8,$4::text::xid8),planned_at=$5,next_at=$6 WHERE tenant_id=$1 AND rule_id=$2", p.Tenant, p.Rule.ID, seen, upto, p.Now, next); e != nil {
		return false, e
	}
	return true, tx.Commit(ctx)
}

type ChatChannel struct {
	ID   string `json:"channel_id"`
	Name string `json:"name"`
}

// Channels — каналы Mattermost организации (адреса — в хранилище секретов).
func (Mail) Channels(ctx context.Context, tx pgx.Tx, tenant string) ([]ChatChannel, error) {
	rows, e := tx.Query(ctx, "SELECT channel_id::text,name FROM messaging.chat_channels WHERE tenant_id=$1 ORDER BY lower(name)", tenant)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[ChatChannel])
}

// AddChannel — новый канал; false — имя занято.
func (Mail) AddChannel(ctx context.Context, tx pgx.Tx, tenant, name, actor string) (string, bool, error) {
	id := identifier.New()
	tag, e := tx.Exec(ctx, "INSERT INTO messaging.chat_channels(tenant_id,channel_id,name,actor_ref) VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING", tenant, id, name, actor)
	return id, e == nil && tag.RowsAffected() == 1, e
}

// KeepChannels удаляет каналы, которых нет среди used, и отдаёт удалённые.
func (Mail) KeepChannels(ctx context.Context, tx pgx.Tx, tenant string, used []string) ([]string, error) {
	rows, e := tx.Query(ctx, "DELETE FROM messaging.chat_channels WHERE tenant_id=$1 AND NOT (channel_id=ANY($2::uuid[])) RETURNING channel_id::text", tenant, used)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// MailRun — одна отправка подписки: письма всех получателей с одним временем.
type MailRun struct {
	At    time.Time `json:"at"`
	Hosts int       `json:"hosts"`
	State string    `json:"state"` // sent | pending | failed
	Error *string   `json:"error"`
}

func (Mail) Runs(ctx context.Context, tx pgx.Tx, tenant, rule string, limit int) ([]MailRun, error) {
	rows, e := tx.Query(ctx, `SELECT created_at,max(COALESCE((letter->>'hosts')::int,0)),CASE WHEN bool_or(state='failed') THEN 'failed' WHEN bool_or(state='pending') THEN 'pending' ELSE 'sent' END,min(error)
FROM messaging.mail_letters WHERE tenant_id=$1 AND rule_id=$2 GROUP BY created_at ORDER BY created_at DESC LIMIT $3`, tenant, rule, limit)
	if e != nil {
		return nil, e
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[MailRun])
}

// QueueChat ставит письмо в канал: та же очередь и повторы, что у почты.
func QueueChat(ctx context.Context, tx pgx.Tx, tenant, rule string, c ChatChannel, subject string, letter []byte) error {
	_, e := tx.Exec(ctx, "INSERT INTO messaging.mail_letters(tenant_id,letter_id,rule_id,recipient,subject,letter,channel_id) VALUES($1,$2,$3,$4,$5,$6,$7)", tenant, identifier.New(), rule, "Mattermost · "+c.Name, cut(subject, 512), string(letter), c.ID)
	return e
}

// QueueLetter ставит письмо в очередь; получатель "" — адреса нет, это видно в журнале.
func QueueLetter(ctx context.Context, tx pgx.Tx, tenant, rule, recipient, subject string, letter []byte) error {
	state, failure := "pending", (*string)(nil)
	if recipient == "" {
		text := "у получателей рассылки нет адреса почты"
		state, failure = "failed", &text
	}
	_, e := tx.Exec(ctx, "INSERT INTO messaging.mail_letters(tenant_id,letter_id,rule_id,recipient,subject,letter,state,error) VALUES($1,$2,$3,$4,$5,$6,$7,$8)", tenant, identifier.New(), rule, recipient, cut(subject, 512), string(letter), state, failure)
	return e
}

type MailJob struct {
	Tenant, ID, Recipient, Subject string
	Letter                         []byte
	Channel                        *string // канал Mattermost вместо почтового адреса
	Created                        time.Time
	Attempts                       int
}

// ClaimLetters берёт созревшие письма одного тенанта и арендует их на lease. Массовые письма (bulk) уступают остальным.
func ClaimLetters(ctx context.Context, pool *pgxpool.Pool, max int, lease time.Duration) ([]MailJob, error) {
	rows, e := pool.Query(ctx, `UPDATE messaging.mail_letters l SET next_attempt_at=clock_timestamp()+$2*interval '1 second' FROM
(SELECT tenant_id,letter_id FROM messaging.mail_letters WHERE state='pending' AND next_attempt_at<=clock_timestamp()
 AND tenant_id=(SELECT tenant_id FROM messaging.mail_letters WHERE state='pending' AND next_attempt_at<=clock_timestamp() ORDER BY next_attempt_at LIMIT 1)
 ORDER BY letter->'bulk' IS NOT NULL,next_attempt_at LIMIT $1 FOR UPDATE SKIP LOCKED) d
WHERE l.tenant_id=d.tenant_id AND l.letter_id=d.letter_id RETURNING l.tenant_id::text,l.letter_id::text,l.recipient,l.subject,l.letter,l.created_at,l.attempts,l.channel_id::text`, max, lease.Seconds())
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []MailJob{}
	for rows.Next() {
		var j MailJob
		if e = rows.Scan(&j.Tenant, &j.ID, &j.Recipient, &j.Subject, &j.Letter, &j.Created, &j.Attempts, &j.Channel); e != nil {
			return nil, e
		}
		out = append(out, j)
	}
	return out, rows.Err()
}

// FinishLetter — итог отправки: "" — принято; permanent — сервер отклонил адрес или письмо, повтора нет.
func FinishLetter(ctx context.Context, pool *pgxpool.Pool, j MailJob, failure string, permanent bool) error {
	if failure == "" {
		_, e := pool.Exec(ctx, "UPDATE messaging.mail_letters SET state='sent',attempts=attempts+1,error=NULL,sent_at=clock_timestamp() WHERE tenant_id=$1 AND letter_id=$2 AND state='pending'", j.Tenant, j.ID)
		return e
	}
	state := "pending"
	if permanent || j.Attempts+1 >= MailMaxAttempts {
		state = "failed"
	}
	_, e := pool.Exec(ctx, "UPDATE messaging.mail_letters SET state=$3,attempts=attempts+1,error=$4,next_attempt_at=clock_timestamp()+$5*interval '1 second' WHERE tenant_id=$1 AND letter_id=$2 AND state='pending'",
		j.Tenant, j.ID, state, cut(failure, 512), WebhookBackoff(j.Attempts+1).Seconds())
	return e
}

// PruneLetters удаляет журнал старше age.
func PruneLetters(ctx context.Context, pool *pgxpool.Pool, age time.Duration) error {
	_, e := pool.Exec(ctx, "DELETE FROM messaging.mail_letters WHERE state<>'pending' AND created_at<now()-$1*interval '1 second'", age.Seconds())
	return e
}
