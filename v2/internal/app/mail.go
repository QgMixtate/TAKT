package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/itsm"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/monitoring"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/messaging"
)

// S3 (макеты 74–75) — письма: тревоги (события outbox), сертификаты и источники без связи (проверка по расписанию рассылки).
// Права — sources:admin. Пароль почтового сервера — в хранилище секретов, обратно не показывается.

const (
	mailPasswordKey = "smtp-password"
	mailCertDays    = 30
	mailBurst       = 20  // больше писем за проход — одно сводное: массовый сбой не превращается в сотни писем
	mailDigestRows  = 200 // строк в сводке
	mailHour        = 9   // время сводок, часовой пояс — из рабочего времени организации
)

type MailServerView struct {
	SecretsAvailable bool         `json:"secrets_available"`
	Revision         *string      `json:"revision"`
	Settings         MailSettings `json:"settings"`
	PasswordSet      bool         `json:"password_set"`
	CANotAfter       *time.Time   `json:"ca_not_after"`
	LastOK           *time.Time   `json:"last_ok_at"`
	LastError        *string      `json:"last_error"`
}

type MailView struct {
	Tenant  string                    `json:"tenant_id"`
	Server  MailServerView            `json:"server"`
	Rules   []messaging.MailRuleRow   `json:"rules"`
	Letters []messaging.MailLetterRow `json:"letters"`
}

type MailServerUpdate struct {
	Revision string       `json:"revision"` // "" — первая настройка
	Settings MailSettings `json:"settings"`
	Password *string      `json:"password,omitempty"` // только запись; нет — прежний
}

type MailPreview struct {
	Letter *MailLetter `json:"letter"` // null — подходящих событий ещё не было
}

type MailTestResult struct {
	OK        bool    `json:"ok"`
	Recipient string  `json:"recipient"`
	Error     *string `json:"error"`
}

// mailItem — одно событие для письма. owner — ответственная группа (системы, иначе хоста), assets — для условий.
type mailItem struct {
	criticality        []string // объявление: критичность его систем; nil — системы берутся по хосту
	asset, site, owner string
	letter             MailLetter
	row                MailLine
}

func (r *Registry) mailLocation(ctx context.Context, tx pgx.Tx, tenant string) (*time.Location, error) {
	s, e := (itsm.Store{}).SLA(ctx, tx, tenant)
	if e != nil {
		return nil, e
	}
	return time.LoadLocation(s.Hours.Timezone)
}

// nextMail — время следующего прохода рассылки.
func nextMail(frequency string, now time.Time, loc *time.Location) time.Time {
	if frequency == "now" {
		return now.Add(10 * time.Second)
	}
	l := now.In(loc)
	next := time.Date(l.Year(), l.Month(), l.Day(), mailHour, 0, 0, 0, loc)
	for !next.After(now) || frequency == "weekly" && next.Weekday() != time.Monday {
		next = time.Date(next.Year(), next.Month(), next.Day()+1, mailHour, 0, 0, 0, loc)
	}
	return next
}

// mailAlarmWanted — подходит ли событие тревоги рассылке. «Закрыта» — только для выбранных уровней, если они выбраны.
func mailAlarmWanted(events []string, typ, severity string) bool {
	level := "alarm_" + severity
	if typ != "alarm.closed.v1" {
		return slices.Contains(events, level)
	}
	return slices.Contains(events, "alarm_closed") && (slices.Contains(events, level) || !slices.Contains(events, "alarm_crit") && !slices.Contains(events, "alarm_warn"))
}

func alarmShort(host string, a monitoring.Alarm) string {
	value := strconv.FormatFloat(a.LastValue, 'f', 0, 64) + " %"
	switch a.Metric {
	case "unreachable":
		return host + " не отвечает"
	case "service_down":
		return host + ": служба остановлена · " + a.Label
	case "cpu_pct":
		return host + ": ЦП " + value
	case "memory_pct":
		return host + ": память " + value
	}
	return host + ": диск " + a.Label + " " + value
}

// mailHost — хост письма: адрес, площадка, главная система с резервом, ответственная группа.
type mailHostInfo struct {
	name, ip, site, siteName, owner, ownerName     string
	system, systemName, criticality, env, compName string
	total, down                                    int
}

func (r *Registry) mailHosts(ctx context.Context, tx pgx.Tx, tenant string, uids []string) (map[string]mailHostInfo, error) {
	out := map[string]mailHostInfo{}
	if len(uids) == 0 {
		return out, nil
	}
	names, e := hostNames(ctx, tx, tenant, uids)
	if e != nil {
		return nil, e
	}
	rows, e := tx.Query(ctx, `SELECT u.uid::text,COALESCE(h.ip,''),COALESCE(h.site_id::text,''),COALESCE(h.site_name,''),COALESCE(o.subject_id::text,''),COALESCE(o.name,''),
COALESCE(m.service_uid::text,''),COALESCE(m.system_name,''),COALESCE(m.criticality,''),COALESCE(m.env,''),COALESCE(m.component,''),COALESCE(m.total,0)::int,COALESCE(m.down,0)::int
FROM unnest($2::uuid[]) AS u(uid) LEFT JOIN cmdb.host_registry h ON h.tenant_id=$1 AND h.asset_uid=u.uid
LEFT JOIN LATERAL (SELECT s.service_uid,s.name AS system_name,s.criticality,s.it_subject_id,e.name AS env,c.name AS component,
 (SELECT count(*) FROM cmdb.bindings x WHERE x.tenant_id=c.tenant_id AND x.component_id=c.component_id AND x.status='active' AND x.valid_to IS NULL) AS total,
 (SELECT count(*) FROM cmdb.bindings x WHERE x.tenant_id=c.tenant_id AND x.component_id=c.component_id AND x.status='active' AND x.valid_to IS NULL
  AND EXISTS(SELECT 1 FROM monitoring.alarms a WHERE a.tenant_id=x.tenant_id AND a.asset_uid=x.asset_uid AND a.state='open' AND a.severity='crit')) AS down
 FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id
 JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid
 WHERE b.tenant_id=$1 AND b.asset_uid=u.uid AND b.status='active' AND b.valid_to IS NULL AND c.retired_at IS NULL AND s.retired_at IS NULL
 ORDER BY array_position(ARRAY['critical','high','medium','low','unknown'],s.criticality),s.name,c.name LIMIT 1) m ON true
LEFT JOIN responsibility.subjects o ON o.tenant_id=$1 AND o.subject_id=COALESCE(m.it_subject_id,h.accountable_id)`, tenant, uids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var uid string
		var h mailHostInfo
		if e = rows.Scan(&uid, &h.ip, &h.site, &h.siteName, &h.owner, &h.ownerName, &h.system, &h.systemName, &h.criticality, &h.env, &h.compName, &h.total, &h.down); e != nil {
			return nil, e
		}
		h.name = names[uid]
		if h.name == "" {
			h.name = uid[:8]
		}
		out[uid] = h
	}
	return out, rows.Err()
}

func (h mailHostInfo) lines(uid string) []MailLine {
	out := []MailLine{{Label: "Хост", Text: h.name, URL: "#/assets/host/" + uid, Extra: h.ip}}
	if h.system != "" {
		out = append(out, MailLine{Label: "Система", Text: h.systemName, URL: "#/systems/system/" + h.system, Extra: "среда " + strings.ToLower(h.env) + " · " + h.compName})
	}
	return out
}

func joinDot(parts ...string) string {
	return strings.Join(slices.DeleteFunc(parts, func(s string) bool { return s == "" }), " · ")
}

func systemHost(system, rest string) string {
	if system == "" {
		return rest
	}
	return system + " — " + rest
}

// alarmItem — письмо о тревоге (макет 75).
func alarmItem(a monitoring.Alarm, h mailHostInfo, closed bool) mailItem {
	word, at := "Предупреждение", a.OpenedAt
	if a.Severity == "crit" {
		word = "Авария"
	}
	if closed {
		word = "Закрыта"
		if a.ClosedAt != nil {
			at = *a.ClosedAt
		}
	}
	what := systemHost(h.systemName, alarmShort(h.name, a))
	link := "#/alarms/alarm/" + a.ID
	lines := append(h.lines(a.AssetUID), MailLine{Label: "Тревога", Text: joinDot(a.Rule, a.Label)})
	if closed && a.ClosedAt != nil {
		lines = append(lines, MailLine{Label: "Длилась", Text: fmt.Sprintf("%d мин", int(a.ClosedAt.Sub(a.OpenedAt).Minutes()))})
	}
	if h.total > 1 {
		lines = append(lines, MailLine{Label: "Резерв", Text: fmt.Sprintf("работает %d из %d", h.total-h.down, h.total)})
	}
	if h.ownerName != "" {
		lines = append(lines, MailLine{Label: "Ответственная группа", Text: h.ownerName})
	}
	return mailItem{asset: a.AssetUID, site: h.site, owner: h.owner,
		letter: MailLetter{Subject: word + ": " + what, At: at, Lines: lines, Action: &MailLine{Text: "Открыть тревогу", URL: link}},
		row:    MailLine{Text: word + ": " + what, URL: link}}
}

// alarmItems — письма по событиям; повторы одной тревоги за проход сводятся к последнему.
func (r *Registry) alarmItems(ctx context.Context, tx pgx.Tx, tenant string, rule messaging.MailRule, events []messaging.MailEvent) ([]mailItem, error) {
	closed, ids := map[string]bool{}, []string{}
	for _, ev := range events {
		if !mailAlarmWanted(rule.Events, ev.Type, ev.Severity) {
			continue
		}
		if _, ok := closed[ev.AlarmID]; !ok {
			ids = append(ids, ev.AlarmID)
		}
		closed[ev.AlarmID] = ev.Type == "alarm.closed.v1"
	}
	alarms, uids := []monitoring.Alarm{}, []string{}
	for _, id := range ids {
		a, _, e := r.Monitoring.Alarm(ctx, tx, tenant, id)
		if errors.Is(e, domain.NotFound) {
			continue
		}
		if e != nil {
			return nil, e
		}
		alarms = append(alarms, a)
		if !slices.Contains(uids, a.AssetUID) {
			uids = append(uids, a.AssetUID)
		}
	}
	hosts, e := r.mailHosts(ctx, tx, tenant, uids)
	if e != nil {
		return nil, e
	}
	out := []mailItem{}
	for _, a := range alarms {
		out = append(out, alarmItem(a, hosts[a.AssetUID], closed[a.ID]))
	}
	return out, nil
}

// shortcut: 500 ближайших по сроку, больше — когда у организации столько истекает за месяц.
// certItems — сертификаты, истекающие за 30 дн. since — только новые с этого времени («сразу»); nil — все («сводка»).
func (r *Registry) certItems(ctx context.Context, tx pgx.Tx, tenant string, since *time.Time, now time.Time, loc *time.Location) ([]mailItem, error) {
	list, _, _, e := (sources.Store{}).Certificates(ctx, tx, tenant, sources.CertQuery{View: "expiring", Sort: "not_after", Limit: 500})
	if e != nil {
		return nil, e
	}
	uids := []string{}
	for _, c := range list {
		if c.Asset != nil {
			uids = append(uids, *c.Asset)
		}
	}
	hosts, e := r.mailHosts(ctx, tx, tenant, uids)
	if e != nil {
		return nil, e
	}
	out := []mailItem{}
	for _, c := range list {
		if entered := c.NotAfter.AddDate(0, 0, -mailCertDays); since != nil && !entered.After(*since) && !c.FirstSeen.After(*since) {
			continue
		}
		var h mailHostInfo
		uid := ""
		if c.Asset != nil {
			uid, h = *c.Asset, hosts[*c.Asset]
		}
		if h.site == "" {
			h.siteName = c.Site
		}
		name, address, until := c.Subject, c.IP+":"+strconv.Itoa(c.Port), c.NotAfter.In(loc).Format("02.01.2006")
		if len(c.Names) > 0 {
			name = c.Names[0]
		}
		lines := []MailLine{{Label: "Сертификат", Text: name, Extra: "до " + until}, {Label: "Адрес", Text: address, Extra: h.siteName}, {Label: "Издатель", Text: c.Issuer}}
		if uid != "" {
			lines = append(lines, h.lines(uid)...)
		}
		if h.ownerName != "" {
			lines = append(lines, MailLine{Label: "Ответственная группа", Text: h.ownerName})
		}
		out = append(out, mailItem{asset: uid, site: h.site, owner: h.owner,
			letter: MailLetter{Subject: "Сертификат истекает " + until + ": " + name, At: now, Lines: lines, Action: &MailLine{Text: "Открыть сертификаты", URL: "#/discovery/certs"}},
			row:    MailLine{Text: joinDot("до "+until, name, address, h.systemName), URL: "#/discovery/certs"}})
	}
	return out, nil
}

// lostItems — источники без связи (правило экрана «Источники»); since — потерявшие связь с этого времени, nil — все.
func (r *Registry) lostItems(ctx context.Context, tx pgx.Tx, tenant string, since *time.Time, now time.Time, loc *time.Location) ([]mailItem, error) {
	rows, e := tx.Query(ctx, sourceScreenBase+` SELECT name,source_kind,COALESCE(site_id::text,''),site_name,last_contact_at FROM b
WHERE link='silent' AND last_contact_at IS NOT NULL AND ($2::timestamptz IS NULL OR last_contact_at+CASE WHEN source_kind='collector' THEN interval '1 hour' ELSE interval '24 hours' END>$2) ORDER BY last_contact_at DESC LIMIT 1000`, tenant, since)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []mailItem{}
	for rows.Next() {
		var name, kind, site, siteName string
		var last time.Time
		if e = rows.Scan(&name, &kind, &site, &siteName, &last); e != nil {
			return nil, e
		}
		word := "агент"
		if kind == "collector" {
			word = "коллектор"
		}
		at := last.In(loc).Format("02.01 15:04")
		out = append(out, mailItem{site: site,
			letter: MailLetter{Subject: "Нет связи: " + word + " " + name, At: now, Lines: []MailLine{{Label: "Источник", Text: name, Extra: word}, {Label: "Площадка", Text: siteName}, {Label: "Последняя связь", Text: at}},
				Action: &MailLine{Text: "Открыть источники", URL: "#/sources"}},
			row: MailLine{Text: joinDot(word+" "+name, siteName, "связь "+at), URL: "#/sources"}})
	}
	return out, rows.Err()
}

// matchItems — условия рассылки: критичность любой системы хоста и площадка.
func matchItems(ctx context.Context, tx pgx.Tx, tenant string, rule messaging.MailRule, items []mailItem) ([]mailItem, error) {
	if len(rule.Criticality) == 0 && len(rule.Sites) == 0 {
		return items, nil
	}
	uids := []string{}
	for _, x := range items {
		if x.asset != "" {
			uids = append(uids, x.asset)
		}
	}
	systems, e := alarmSystems(ctx, tx, tenant, uids)
	if e != nil {
		return nil, e
	}
	return slices.DeleteFunc(items, func(x mailItem) bool {
		if len(rule.Sites) > 0 && !slices.Contains(rule.Sites, x.site) {
			return true
		}
		if x.criticality != nil {
			return len(rule.Criticality) > 0 && !slices.ContainsFunc(x.criticality, func(c string) bool { return slices.Contains(rule.Criticality, c) })
		}
		return len(rule.Criticality) > 0 && !slices.ContainsFunc(systems[x.asset], func(s AlarmSystem) bool { return slices.Contains(rule.Criticality, s.Criticality) })
	}), nil
}

// subjectMail — адреса человека или команды: у команды — свой адрес, иначе адреса участников.
func subjectMail(ctx context.Context, tx pgx.Tx, tenant, subject string) ([]string, error) {
	rows, e := tx.Query(ctx, `SELECT x.member,s.contact,COALESCE(p.mail,'') FROM (SELECT $2::uuid AS id,false AS member UNION ALL SELECT person_id,true FROM responsibility.team_members WHERE tenant_id=$1 AND team_id=$2 AND valid_to IS NULL) x
JOIN responsibility.subjects s ON s.tenant_id=$1 AND s.subject_id=x.id AND s.active LEFT JOIN responsibility.directory_people p ON p.tenant_id=$1 AND p.external_id=s.external_id AND s.origin='ldap' AND s.kind='person'
ORDER BY x.member,s.name`, tenant, subject)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	own, members := []string{}, []string{}
	for rows.Next() {
		var member bool
		var contact, mail string
		if e = rows.Scan(&member, &contact, &mail); e != nil {
			return nil, e
		}
		address := personMail(contact, mail)
		if address == "" {
			continue
		}
		if member {
			members = append(members, address)
		} else {
			own = append(own, address)
		}
	}
	if len(own) > 0 {
		return own, rows.Err()
	}
	return members, rows.Err()
}

// personMail — адрес из контакта, иначе из каталога AD; "" — адреса нет.
func personMail(contact, directory string) string {
	for _, v := range []string{contact, directory} {
		if v = strings.TrimSpace(v); messaging.ValidMailAddress(v) {
			return v
		}
	}
	return ""
}

// staffMail — адреса всех действующих сотрудников.
func staffMail(ctx context.Context, tx pgx.Tx, tenant string) ([]string, error) {
	rows, e := tx.Query(ctx, `SELECT s.contact,COALESCE(p.mail,'') FROM responsibility.subjects s LEFT JOIN responsibility.directory_people p ON p.tenant_id=$1 AND p.external_id=s.external_id AND s.origin='ldap'
WHERE s.tenant_id=$1 AND s.kind='person' AND s.active ORDER BY s.name`, tenant)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var contact, mail string
		if e = rows.Scan(&contact, &mail); e != nil {
			return nil, e
		}
		if a := personMail(contact, mail); a != "" {
			out = append(out, a)
		}
	}
	return out, rows.Err()
}

// digestTitle — тема сводки.
func digestTitle(rule messaging.MailRule, n int) string {
	period := map[string]string{"daily": " за сутки", "weekly": " за неделю"}[rule.Frequency]
	title := "События" + period
	only := func(events ...string) bool {
		return !slices.ContainsFunc(rule.Events, func(e string) bool { return !slices.Contains(events, e) })
	}
	switch {
	case only("alarm_warn", "alarm_closed") && slices.Contains(rule.Events, "alarm_warn"):
		title = "Предупреждения" + period
	case only("alarm_crit", "alarm_closed") && slices.Contains(rule.Events, "alarm_crit"):
		title = "Аварии" + period
	case only("alarm_crit", "alarm_warn", "alarm_closed"):
		title = "Тревоги" + period
	case only("certificate"):
		title = "Сертификаты истекают за 30 дн"
	case only("announcement"):
		title = "Объявления" + period
	case only("source_lost"):
		title = "Источники без связи"
	}
	return title + ": " + strconv.Itoa(n)
}

// mailSubjects — получатели-люди и команды существуют.
func mailSubjects(ctx context.Context, tx pgx.Tx, tenant string, recipients []messaging.MailRecipient) error {
	subjects := []string{}
	for _, x := range recipients {
		if x.Kind == "subject" {
			if !identifier.Valid(x.ID) {
				return domain.Invalid
			}
			if !slices.Contains(subjects, x.ID) {
				subjects = append(subjects, x.ID)
			}
		}
	}
	var known int
	e := tx.QueryRow(ctx, "SELECT count(*) FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=ANY($2::uuid[])", tenant, subjects).Scan(&known)
	if e == nil && known != len(subjects) {
		e = domain.Invalid
	}
	return e
}

// planMail — письма одного прохода рассылки.
func (r *Registry) planMail(ctx context.Context, tx pgx.Tx, p messaging.MailPlan) (time.Time, error) {
	loc, e := r.mailLocation(ctx, tx, p.Tenant)
	if e != nil {
		return time.Time{}, e
	}
	next, digest := nextMail(p.Rule.Frequency, p.Now, loc), p.Rule.Frequency != "now"
	if !digest && !slices.ContainsFunc(p.Rule.Events, func(e string) bool { return strings.HasPrefix(e, "alarm_") || e == "announcement" }) {
		next = p.Now.Add(time.Minute)
	}
	if digest && p.Since == nil {
		return next, nil
	}
	items, e := r.alarmItems(ctx, tx, p.Tenant, p.Rule, p.Events)
	if e != nil {
		return next, e
	}
	if slices.Contains(p.Rule.Events, "announcement") {
		list, e := (itsm.Store{}).MailAnnouncements(ctx, tx, p.Tenant, p.Seen, p.Upto)
		if e != nil {
			return next, e
		}
		for _, a := range list {
			items = append(items, announcementItem(a, p.Now, loc))
		}
	}
	if digest || p.Since != nil {
		since := p.Since
		if digest {
			since = nil
		}
		for event, load := range map[string]func(context.Context, pgx.Tx, string, *time.Time, time.Time, *time.Location) ([]mailItem, error){"certificate": r.certItems, "source_lost": r.lostItems} {
			if !slices.Contains(p.Rule.Events, event) {
				continue
			}
			more, e := load(ctx, tx, p.Tenant, since, p.Now, loc)
			if e != nil {
				return next, e
			}
			items = append(items, more...)
		}
	}
	if items, e = matchItems(ctx, tx, p.Tenant, p.Rule, items); e != nil || len(items) == 0 {
		return next, e
	}
	// общие получатели видят всё, ответственная группа — только своё
	common, byOwner, order, inbox := []string{}, map[string][]string{}, []string{}, map[string][]mailItem{}
	ownerRule, bulk := false, false
	for _, x := range p.Rule.Recipients {
		switch x.Kind {
		case "address":
			common = append(common, x.ID)
		case "owner":
			ownerRule = true
		case "all":
			bulk = true
			list, e := staffMail(ctx, tx, p.Tenant)
			if e != nil {
				return next, e
			}
			common = append(common, list...)
		default:
			list, e := subjectMail(ctx, tx, p.Tenant, x.ID)
			if e != nil {
				return next, e
			}
			common = append(common, list...)
		}
	}
	for _, x := range items {
		to := slices.Clone(common)
		if ownerRule && x.owner != "" {
			if _, ok := byOwner[x.owner]; !ok {
				if byOwner[x.owner], e = subjectMail(ctx, tx, p.Tenant, x.owner); e != nil {
					return next, e
				}
			}
			to = append(to, byOwner[x.owner]...)
		}
		if len(to) == 0 {
			to = []string{""} // видно в журнале: адреса нет
		}
		seen := map[string]bool{}
		for _, a := range to {
			k := strings.ToLower(a)
			if seen[k] {
				continue
			}
			seen[k] = true
			if inbox[k] == nil {
				order = append(order, a)
			}
			inbox[k] = append(inbox[k], x)
		}
	}
	for _, to := range order {
		list := inbox[strings.ToLower(to)]
		letters := []MailLetter{}
		if digest || len(list) > mailBurst {
			d := MailLetter{Subject: digestTitle(p.Rule, len(list)), At: p.Now}
			for _, x := range list[:min(len(list), mailDigestRows)] {
				d.Lines = append(d.Lines, x.row)
			}
			if n := len(list) - mailDigestRows; n > 0 {
				d.Lines = append(d.Lines, MailLine{Text: "Ещё " + strconv.Itoa(n)})
			}
			letters = append(letters, d)
		} else {
			for _, x := range list {
				letters = append(letters, x.letter)
			}
		}
		for _, l := range letters {
			l.Bulk = bulk
			raw, e := json.Marshal(l)
			if e != nil {
				return next, e
			}
			if e = messaging.QueueLetter(ctx, tx, p.Tenant, p.Rule.ID, to, l.Subject, raw); e != nil {
				return next, e
			}
		}
	}
	return next, nil
}

// MailPass — один проход: созревшие рассылки, затем отправка очереди.
func (r *Registry) MailPass(ctx context.Context) error {
	for {
		if more, e := messaging.PlanMail(ctx, r.Pool, r.planMail); e != nil {
			return e
		} else if !more {
			break
		}
	}
	for {
		jobs, e := messaging.ClaimLetters(ctx, r.Pool, 50, 30*time.Minute)
		if e != nil || len(jobs) == 0 {
			return e
		}
		if e = r.sendLetters(ctx, jobs); e != nil {
			return e
		}
	}
}

func (r *Registry) mailServer(ctx context.Context, tenant string) (s MailSettings, password string, loc *time.Location, e error) {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return s, "", nil, e
	}
	defer tx.Rollback(ctx)
	row, e := (messaging.Mail{}).Settings(ctx, tx, tenant)
	if e != nil {
		return s, "", nil, e
	}
	if row == nil {
		return s, "", nil, domain.NotFound
	}
	if e = json.Unmarshal(row.Settings, &s); e != nil {
		return s, "", nil, e
	}
	if loc, e = r.mailLocation(ctx, tx, tenant); e != nil || s.Username == "" {
		return s, "", loc, e
	}
	if r.Secrets == nil {
		return s, "", loc, ErrSecretsUnavailable
	}
	raw, ok, e := r.Secrets.Get(ctx, tenant, mailPasswordKey)
	if e == nil && !ok {
		e = errors.New("пароль почтового сервера не задан")
	}
	return s, string(raw), loc, e
}

// sendLetters отправляет письма одного тенанта одним соединением; обрыв — одно переподключение, дальше повтор позже.
func (r *Registry) sendLetters(ctx context.Context, jobs []messaging.MailJob) error {
	tenant := jobs[0].Tenant
	chat := slices.DeleteFunc(slices.Clone(jobs), func(j messaging.MailJob) bool { return j.Channel == nil })
	if e := r.sendChats(ctx, chat); e != nil {
		return e
	}
	if jobs = slices.DeleteFunc(slices.Clone(jobs), func(j messaging.MailJob) bool { return j.Channel != nil }); len(jobs) == 0 {
		return nil
	}
	s, password, loc, failure := r.mailServer(ctx, tenant)
	var c *mailClient
	if failure == nil {
		c, failure = dialMail(ctx, s, password)
	}
	redialed := false
	for _, j := range jobs {
		var letter MailLetter
		var permanent bool
		e := failure
		if e == nil {
			if e = json.Unmarshal(j.Letter, &letter); e == nil {
				var message []byte
				if message, e = letter.message(s, j.Recipient, j.ID, loc); e == nil {
					permanent, e = c.send(j.Recipient, message)
					var reply *textproto.Error
					if e != nil && !errors.As(e, &reply) {
						c.c.Close()
						if c = nil; redialed {
							failure = e
						} else if c, failure = dialMail(ctx, s, password); failure == nil {
							redialed = true
						}
					}
				}
			}
		}
		text := ""
		if e != nil {
			text = e.Error()
		}
		if e = messaging.FinishLetter(ctx, r.Pool, j, text, permanent); e != nil {
			return e
		}
	}
	if c != nil {
		_ = c.c.Quit()
	}
	text := ""
	if failure != nil {
		text = failure.Error()
	}
	return (messaging.Mail{}).ServerState(ctx, r.Pool, tenant, text)
}

func (r *Registry) MailMaintain(ctx context.Context, log func(string)) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		if e := r.MailPass(ctx); e != nil && ctx.Err() == nil {
			log("mail pass failed: " + e.Error())
		}
	}
}

func (r *Registry) MailGet(ctx context.Context, id accessport.Identity) (MailView, error) {
	out := MailView{Tenant: id.TenantID, Server: MailServerView{SecretsAvailable: r.Secrets != nil, Settings: MailSettings{Port: 587, Security: "starttls"}}}
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	m := messaging.Mail{}
	row, e := m.Settings(ctx, tx, id.TenantID)
	if e != nil {
		return out, e
	}
	if row != nil {
		v := &out.Server
		if e = json.Unmarshal(row.Settings, &v.Settings); e != nil {
			return out, e
		}
		v.Revision, v.LastOK, v.LastError = &row.Revision, row.LastOK, row.LastError
		if r.Secrets != nil {
			if _, v.PasswordSet, e = r.Secrets.Get(ctx, id.TenantID, mailPasswordKey); e != nil {
				return out, e
			}
		}
		certs, _ := v.Settings.certs()
		for _, c := range certs {
			if v.CANotAfter == nil || c.NotAfter.Before(*v.CANotAfter) {
				v.CANotAfter = &c.NotAfter
			}
		}
	}
	if out.Rules, e = m.Rules(ctx, tx, id.TenantID); e != nil {
		return out, e
	}
	names, e := r.recipientNames(ctx, tx, id.TenantID, out.Rules)
	if e != nil {
		return out, e
	}
	for i := range out.Rules {
		for j := range out.Rules[i].Recipients {
			x := &out.Rules[i].Recipients[j]
			x.Name = names[x.ID]
		}
	}
	if out.Letters, e = m.Letters(ctx, tx, id.TenantID, 200); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

func (r *Registry) recipientNames(ctx context.Context, tx pgx.Tx, tenant string, rules []messaging.MailRuleRow) (map[string]string, error) {
	ids := []string{}
	for _, x := range rules {
		for _, y := range x.Recipients {
			if y.Kind == "subject" {
				ids = append(ids, y.ID)
			}
		}
	}
	rows, e := tx.Query(ctx, "SELECT subject_id::text,name FROM responsibility.subjects WHERE tenant_id=$1 AND subject_id=ANY($2::uuid[])", tenant, ids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var id, name string
		if e = rows.Scan(&id, &name); e != nil {
			return nil, e
		}
		out[id] = name
	}
	return out, rows.Err()
}

// mailPassword — введённый пароль или сохранённый. Сохранённый не отправляется на другой сервер и под другим логином.
func (r *Registry) mailPassword(ctx context.Context, tx pgx.Tx, tenant string, u MailServerUpdate) (string, error) {
	if u.Settings.Username == "" {
		return "", nil
	}
	if u.Password != nil {
		if len(*u.Password) == 0 || len(*u.Password) > 1024 {
			return "", domain.Invalid
		}
		return *u.Password, nil
	}
	row, e := (messaging.Mail{}).Settings(ctx, tx, tenant)
	if e != nil {
		return "", e
	}
	var old MailSettings
	if row == nil || r.Secrets == nil || json.Unmarshal(row.Settings, &old) != nil || old.Host != u.Settings.Host || old.Username != u.Settings.Username {
		return "", domain.Invalid
	}
	raw, ok, e := r.Secrets.Get(ctx, tenant, mailPasswordKey)
	if e == nil && !ok {
		e = domain.Invalid
	}
	return string(raw), e
}

func (r *Registry) MailServerPut(ctx context.Context, id accessport.Identity, u MailServerUpdate) error {
	if e := u.Settings.validate(); e != nil {
		return e
	}
	if u.Settings.Username != "" && r.Secrets == nil {
		return domain.Conflict
	}
	return r.mailWrite(ctx, id, "messaging.mail_server_saved", "mail_settings", func(tx pgx.Tx) (string, error) {
		if _, e := r.mailPassword(ctx, tx, id.TenantID, u); e != nil {
			return "", e
		}
		raw, _ := json.Marshal(u.Settings)
		e := (messaging.Mail{}).PutSettings(ctx, tx, id.TenantID, u.Revision, raw, id.UserID)
		if e == nil && u.Settings.Username != "" && u.Password != nil {
			e = r.Secrets.Put(ctx, id.TenantID, mailPasswordKey, []byte(*u.Password)) // до фиксации: сбой записи не меняет настройки
		}
		return id.TenantID, e
	})
}

func (r *Registry) mailWrite(ctx context.Context, id accessport.Identity, action, object string, fn func(pgx.Tx) (string, error)) error {
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	ref, e := fn(tx)
	if e != nil {
		return e
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, action, object, ref); e != nil {
		return e
	}
	return tx.Commit(ctx)
}

func (r *Registry) MailRuleSave(ctx context.Context, id accessport.Identity, rule messaging.MailRule) error {
	return r.mailWrite(ctx, id, "messaging.mail_rule_saved", "mail_rule", func(tx pgx.Tx) (string, error) {
		if e := mailSubjects(ctx, tx, id.TenantID, rule.Recipients); e != nil {
			return "", e
		}
		return (messaging.Mail{}).SaveRule(ctx, tx, id.TenantID, id.UserID, rule)
	})
}

// MailRulePreview — письмо по последнему подходящему событию.
func (r *Registry) MailRulePreview(ctx context.Context, id accessport.Identity, rule messaging.MailRule) (MailPreview, error) {
	var out MailPreview
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	loc, e := r.mailLocation(ctx, tx, id.TenantID)
	if e != nil {
		return out, e
	}
	levels := []string{}
	for _, v := range []string{"crit", "warn"} {
		if slices.Contains(rule.Events, "alarm_"+v) || len(rule.Events) == 1 && rule.Events[0] == "alarm_closed" {
			levels = append(levels, v)
		}
	}
	var items []mailItem
	if len(levels) > 0 {
		rows, e := tx.Query(ctx, "SELECT alarm_id::text,severity FROM monitoring.alarms WHERE tenant_id=$1 AND severity=ANY($2) AND (state='closed' OR NOT $3) ORDER BY opened_at DESC LIMIT 100", id.TenantID, levels, len(rule.Events) == 1 && rule.Events[0] == "alarm_closed")
		if e != nil {
			return out, e
		}
		events := []messaging.MailEvent{}
		for rows.Next() {
			ev := messaging.MailEvent{Type: "alarm.opened.v1"}
			if len(rule.Events) == 1 && rule.Events[0] == "alarm_closed" {
				ev.Type = "alarm.closed.v1"
			}
			if e = rows.Scan(&ev.AlarmID, &ev.Severity); e != nil {
				rows.Close()
				return out, e
			}
			events = append(events, ev)
		}
		rows.Close()
		if e = rows.Err(); e != nil {
			return out, e
		}
		if items, e = r.alarmItems(ctx, tx, id.TenantID, rule, events); e != nil {
			return out, e
		}
	}
	now := time.Now()
	if len(items) == 0 && slices.Contains(rule.Events, "certificate") {
		if items, e = r.certItems(ctx, tx, id.TenantID, nil, now, loc); e != nil {
			return out, e
		}
	}
	if len(items) == 0 && slices.Contains(rule.Events, "source_lost") {
		if items, e = r.lostItems(ctx, tx, id.TenantID, nil, now, loc); e != nil {
			return out, e
		}
	}
	if len(items) == 0 && slices.Contains(rule.Events, "announcement") {
		list, e := (itsm.Store{}).Announcements(ctx, tx, id.TenantID)
		if e != nil {
			return out, e
		}
		for _, a := range list {
			items = append(items, announcementItem(a, now, loc))
		}
	}
	if items, e = matchItems(ctx, tx, id.TenantID, rule, items); e != nil || len(items) == 0 {
		return out, e
	}
	l := items[0].letter
	if rule.Frequency != "now" {
		n := min(len(items), 5)
		l = MailLetter{Subject: digestTitle(rule, n), At: now}
		for _, x := range items[:n] {
			l.Lines = append(l.Lines, x.row)
		}
	}
	out.Letter = &l
	return out, nil
}

// mailTest отправляет письмо на адрес вошедшего администратора, а если его нет — на адрес отправителя.
func (r *Registry) mailTest(ctx context.Context, id accessport.Identity, s MailSettings, password string, loc *time.Location, letter MailLetter) (MailTestResult, error) {
	var out MailTestResult
	tx, e := r.adminTx(ctx, id, "sources:admin")
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	var subject string
	e = tx.QueryRow(ctx, "SELECT subject_id::text FROM responsibility.subjects WHERE tenant_id=$1 AND user_id=$2 AND active", id.TenantID, id.UserID).Scan(&subject)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return out, e
	}
	if e == nil {
		list, e := subjectMail(ctx, tx, id.TenantID, subject)
		if e != nil {
			return out, e
		}
		if len(list) > 0 {
			out.Recipient = list[0]
		}
	}
	if e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "messaging.mail_test", "mail_settings", id.TenantID); e != nil {
		return out, e
	}
	if e = tx.Commit(ctx); e != nil {
		return out, e
	}
	c, e := dialMail(ctx, s, password)
	if e == nil {
		if out.Recipient == "" {
			out.Recipient = c.from
		}
		var message []byte
		if message, e = letter.message(s, out.Recipient, identifier.New(), loc); e == nil {
			_, e = c.send(out.Recipient, message)
		}
		_ = c.c.Quit()
	}
	if e != nil {
		text := e.Error()
		out.Error = &text
	}
	out.OK = e == nil
	return out, nil
}

func (r *Registry) mailHandlers() map[string]http.Handler {
	view := func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, e error) {
		var out MailView
		if e == nil {
			out, e = r.MailGet(ctx, id)
		}
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, out)
	}
	return map[string]http.Handler{
		"GET /api/v1/mail": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			view(w, req, ctx, id, nil)
		}),
		"PUT /api/v1/mail/server": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body MailServerUpdate
			if !readOperationBody(w, req, &body) {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			view(w, req, ctx, id, r.MailServerPut(ctx, id, body))
		}),
		"POST /api/v1/mail/server/test": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body MailServerUpdate
			if !readOperationBody(w, req, &body) {
				return
			}
			ctx, cancel := assetOperationContext(w, req)
			defer cancel()
			id, _ := access.Identity(req.Context())
			e := body.Settings.validate()
			var password string
			loc := time.UTC
			if e == nil {
				var tx pgx.Tx
				if tx, e = r.adminTx(ctx, id, "sources:admin"); e == nil {
					if password, e = r.mailPassword(ctx, tx, id.TenantID, body); e == nil {
						loc, e = r.mailLocation(ctx, tx, id.TenantID)
					}
					tx.Rollback(ctx)
				}
			}
			var out MailTestResult
			if e == nil {
				out, e = r.mailTest(ctx, id, body.Settings, password, loc, MailLetter{Subject: "Пробное письмо", At: time.Now(), Lines: []MailLine{{Label: "Почтовый сервер", Text: body.Settings.Host}}, Action: &MailLine{Text: "Открыть ТАКТ"}})
			}
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			registryJSON(w, out)
		}),
		"PUT /api/v1/mail/rules": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body messaging.MailRule
			if !readOperationBody(w, req, &body) {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			view(w, req, ctx, id, r.MailRuleSave(ctx, id, body))
		}),
		"DELETE /api/v1/mail/rules/{rule_id}": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			uid := req.PathValue("rule_id")
			view(w, req, ctx, id, r.mailWrite(ctx, id, "messaging.mail_rule_deleted", "mail_rule", func(tx pgx.Tx) (string, error) {
				return uid, (messaging.Mail{}).DeleteRule(ctx, tx, id.TenantID, uid)
			}))
		}),
		"POST /api/v1/mail/rules/preview": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body messaging.MailRule
			if !readOperationBody(w, req, &body) {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			out, e := r.MailRulePreview(ctx, id, body)
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			registryJSON(w, out)
		}),
		"POST /api/v1/mail/rules/test": http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body messaging.MailRule
			if !readOperationBody(w, req, &body) {
				return
			}
			ctx, cancel := assetOperationContext(w, req)
			defer cancel()
			id, _ := access.Identity(req.Context())
			p, e := r.MailRulePreview(ctx, id, body)
			if e == nil && p.Letter == nil {
				e = domain.NotFound
			}
			var out MailTestResult
			if e == nil {
				var s MailSettings
				var password string
				var loc *time.Location
				if s, password, loc, e = r.mailServer(ctx, id.TenantID); e == nil {
					out, e = r.mailTest(ctx, id, s, password, loc, *p.Letter)
				}
			}
			if e != nil {
				cmdbError(w, req, e)
				return
			}
			registryJSON(w, out)
		}),
	}
}
