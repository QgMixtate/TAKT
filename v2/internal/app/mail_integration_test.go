//go:build integration

package app_test

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/mail"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/itsm"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/messaging"
)

type smtpLetter struct{ to, text string }

// fakeSMTP — почтовый сервер со STARTTLS и входом; ящики bad@… отклоняет.
type fakeSMTP struct {
	mu      sync.Mutex
	letters []smtpLetter
	auth    []string
}

func (f *fakeSMTP) take() []smtpLetter {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.letters
	f.letters = nil
	return out
}

func (f *fakeSMTP) serve(conn net.Conn, conf *tls.Config) {
	defer func() { conn.Close() }()
	r := bufio.NewReader(conn)
	say := func(s string) { fmt.Fprintf(conn, "%s\r\n", s) }
	say("220 test")
	secure, to := false, ""
	for {
		line, e := r.ReadString('\n')
		if e != nil {
			return
		}
		line = strings.TrimSpace(line)
		switch verb := strings.ToUpper(strings.SplitN(line, " ", 2)[0]); verb {
		case "EHLO":
			if secure {
				say("250-test\r\n250 AUTH LOGIN")
			} else {
				say("250-test\r\n250 STARTTLS")
			}
		case "STARTTLS":
			say("220 go")
			t := tls.Server(conn, conf)
			if t.Handshake() != nil {
				return
			}
			conn, r, secure = t, bufio.NewReader(t), true
		case "AUTH":
			for _, ask := range []string{"Username:", "Password:"} {
				say("334 " + base64.StdEncoding.EncodeToString([]byte(ask)))
				line, _ = r.ReadString('\n')
				v, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(line))
				f.mu.Lock()
				f.auth = append(f.auth, string(v))
				f.mu.Unlock()
			}
			say("235 ok")
		case "RCPT":
			to = strings.Trim(strings.SplitN(line, ":", 2)[1], "<>")
			if strings.HasPrefix(to, "bad@") {
				say("550 no such mailbox")
			} else {
				say("250 ok")
			}
		case "DATA":
			say("354 go")
			var b strings.Builder
			for {
				if line, e = r.ReadString('\n'); e != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
				b.WriteString(line)
			}
			f.mu.Lock()
			f.letters = append(f.letters, smtpLetter{to, b.String()})
			f.mu.Unlock()
			say("250 accepted")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (f *fakeSMTP) listen(t *testing.T, conf *tls.Config) net.Listener {
	t.Helper()
	listener, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			c, e := listener.Accept()
			if e != nil {
				return
			}
			go f.serve(c, conf)
		}
	}()
	return listener
}

// settled ждёт, пока зафиксированное станет видно рассылкам: их граница — самая старая открытая транзакция всего сервера БД,
// её могут держать соседние тесты.
func settled(t *testing.T, f *registryFixture) {
	t.Helper()
	var xid string
	if e := f.pool.QueryRow(f.ctx, "SELECT pg_current_xact_id()::text").Scan(&xid); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 400; i++ {
		var done bool
		if e := f.pool.QueryRow(f.ctx, "SELECT pg_snapshot_xmin(pg_current_snapshot())>$1::text::xid8", xid).Scan(&done); e != nil {
			t.Fatal(e)
		}
		if done {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("transactions did not settle")
}

func mailText(t *testing.T, raw string) (string, string) {
	t.Helper()
	m, e := mail.ReadMessage(strings.NewReader(raw))
	if e != nil {
		t.Fatal(e)
	}
	subject := strings.ReplaceAll(m.Header.Get("Subject"), "\r\n", "")
	body, _ := io.ReadAll(m.Body)
	part := strings.SplitN(strings.SplitN(string(body), "\r\n\r\n", 2)[1], "\r\n--", 2)[0]
	text, e := base64.StdEncoding.DecodeString(strings.ReplaceAll(part, "\r\n", ""))
	if e != nil {
		t.Fatal(e)
	}
	return subject, string(text)
}

// S3: настройка сервера (пароль не возвращается и не уходит на другой сервер), тревога → письмо один раз по условиям,
// ответственной группе — через участников, отказ сервера виден в журнале без повтора, сводка — по расписанию,
// источник без связи — одно письмо, права — только администратор.
func TestS3Mail(t *testing.T) {
	env := c31Setup(t)
	f, call := env.f, env.call
	f.registry.Secrets = app.FileSecrets{Dir: t.TempDir()}
	const urn = "urn:surveyscan:c31:integrations:1:0"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(f.ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	certs := httptest.NewTLSServer(nil)
	defer certs.Close()
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs.Certificate().Raw}))
	smtpd := &fakeSMTP{}
	listener := smtpd.listen(t, &tls.Config{Certificates: certs.TLS.Certificates})
	port := listener.Addr().(*net.TCPAddr).Port
	server := func(host, revision, password string) string {
		body := map[string]any{"revision": revision, "settings": map[string]any{"host": host, "port": port, "security": "starttls", "from": "ТАКТ <takt@corp.example>", "username": "svc-mail", "ca_name": "ca.pem", "ca_pem": ca, "base_url": "https://takt.example/"}}
		if password != "" {
			body["password"] = password
		}
		raw, _ := json.Marshal(body)
		return string(raw)
	}
	view := func(raw []byte) app.MailView {
		t.Helper()
		env.valid(urn, "MailView", raw)
		var v app.MailView
		if e := json.Unmarshal(raw, &v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	pass := func() {
		t.Helper()
		settled(t, f)
		exec("UPDATE messaging.mail_rules SET next_at=now()-interval '1 second' WHERE frequency='now'")
		if e := f.registry.MailPass(f.ctx); e != nil {
			t.Fatal(e)
		}
	}
	call(env.op, "GET", "/api/v1/mail", "", 403)
	view(call(env.admin, "GET", "/api/v1/mail", "", 200))
	call(env.admin, "PUT", "/api/v1/mail/server", server("127.0.0.1", "", ""), 422) // первый раз пароль обязателен
	raw := call(env.admin, "PUT", "/api/v1/mail/server", server("127.0.0.1", "", "mail-secret-1"), 200)
	if v := view(raw); !v.Server.PasswordSet || v.Server.Settings.BaseURL != "https://takt.example" || v.Server.CANotAfter == nil || bytes.Contains(raw, []byte("mail-secret-1")) {
		t.Fatalf("server %s", raw)
	}
	call(env.admin, "POST", "/api/v1/mail/server/test", server("localhost", "", ""), 422) // сохранённый пароль — только прежнему серверу
	raw = call(env.admin, "POST", "/api/v1/mail/server/test", server("127.0.0.1", "", ""), 200)
	env.valid(urn, "MailTestResult", raw)
	if got := smtpd.take(); !bytes.Contains(raw, []byte(`"ok":true`)) || len(got) != 1 || got[0].to != "takt@corp.example" || strings.Join(smtpd.auth, "|") != "svc-mail|mail-secret-1" {
		t.Fatalf("test letter %s %+v", raw, got)
	}

	asset := env.asset(1)
	team, person, system, environment, comp := identifier.New(), identifier.New(), identifier.New(), identifier.New(), identifier.New()
	exec("INSERT INTO responsibility.subjects(tenant_id,subject_id,kind,name,contact) VALUES($1,$2,'team','Группа СУБД','чат'),($1,$3,'person','Петров','petrov@corp.example')", tenant, team, person)
	exec("INSERT INTO responsibility.team_members(tenant_id,team_id,person_id,actor_ref) VALUES($1,$2,$3,'test')", tenant, team, person)
	exec("INSERT INTO cmdb.services(tenant_id,service_uid,name,criticality,it_subject_id) VALUES($1,$2,'1С <ERP>','high',$3)", tenant, system, team)
	exec("INSERT INTO cmdb.environments(tenant_id,environment_id,service_uid,kind,name) VALUES($1,$2,$3,'prod','Прод')", tenant, environment, system)
	exec("INSERT INTO cmdb.components(tenant_id,component_id,environment_id,name) VALUES($1,$2,$3,'СУБД')", tenant, comp, environment)
	exec("INSERT INTO cmdb.bindings(tenant_id,binding_id,component_id,asset_uid,status,is_primary,origin,actor_ref) VALUES($1,$2,$3,$4,'active',true,'manual','test')", tenant, identifier.New(), comp, asset)
	version := 0
	emit := func(alarm, typ, severity string) {
		t.Helper()
		version++
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback(f.ctx)
		if e = (messaging.Writer{}).Emit(f.ctx, tx, messaging.Event{Tenant: tenant, Producer: "Monitoring", Aggregate: "alarm", AssetID: alarm, Version: fmt.Sprint(version), Type: typ,
			Data: map[string]string{"alarm_id": alarm, "asset_uid": asset, "alarm_metric": "unreachable", "severity": severity, "state": "open"}}); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(f.ctx); e != nil {
			t.Fatal(e)
		}
	}
	alarm := func(metric, severity string) string {
		id := identifier.New()
		exec("INSERT INTO monitoring.alarms(tenant_id,alarm_id,asset_uid,metric,label,severity,state,opened_at,last_value,rule) VALUES($1,$2,$3,$4,'',$5,'open',now(),1,'Нет ответа дольше 3 мин')", tenant, id, asset, metric, severity)
		return id
	}
	first := alarm("unreachable", "crit")
	emit(first, "alarm.opened.v1", "crit") // до рассылки — не рассылается
	rule := func(id, revision, events, frequency, criticality, recipients string) string {
		return fmt.Sprintf(`{"rule_id":%q,"events":[%s],"criticality":[%s],"sites":[],"frequency":%q,"recipients":[%s],"active":true,"revision":%q}`, id, events, criticality, frequency, recipients, revision)
	}
	owner, address := `{"kind":"owner"}`, func(a string) string { return `{"kind":"address","id":"` + a + `"}` }
	call(env.op, "PUT", "/api/v1/mail/rules", rule("", "", `"alarm_crit"`, "now", "", owner), 403)
	for _, bad := range []string{rule("", "", `"alarm_crit"`, "now", "", address(`x@y\r\nBcc: z@y`)), rule("", "", "", "now", "", owner), rule("", "", `"alarm_crit"`, "now", "", ""), rule("", "", `"alarm_crit"`, "now", "", `{"kind":"subject","id":"`+identifier.New()+`"}`)} {
		call(env.admin, "PUT", "/api/v1/mail/rules", bad, 422)
	}
	raw = call(env.admin, "POST", "/api/v1/mail/rules/preview", rule("", "", `"alarm_crit"`, "now", `"high"`, owner), 200)
	env.valid(urn, "MailPreview", raw)
	if !bytes.Contains(raw, []byte("не отвечает")) {
		t.Fatalf("preview %s", raw)
	}
	call(env.admin, "PUT", "/api/v1/mail/rules", rule("", "", `"alarm_crit","alarm_closed"`, "now", `"high"`, owner+","+address("duty@corp.example")+","+address("bad@corp.example")), 200)
	call(env.admin, "PUT", "/api/v1/mail/rules", rule("", "", `"alarm_crit"`, "now", `"low"`, address("low@corp.example")), 200)
	call(env.admin, "PUT", "/api/v1/mail/rules", rule("", "", `"alarm_warn"`, "daily", "", address("day@corp.example")), 200)
	pass()
	if got := smtpd.take(); len(got) != 0 {
		t.Fatalf("history was sent: %+v", got)
	}
	emit(first, "alarm.escalated.v1", "crit")
	emit(alarm("cpu_pct", "warn"), "alarm.opened.v1", "warn")
	pass()
	got := smtpd.take()
	if len(got) != 2 || got[0].to+got[1].to != "petrov@corp.exampleduty@corp.example" && got[0].to+got[1].to != "duty@corp.examplepetrov@corp.example" {
		t.Fatalf("alarm letters %+v", got)
	}
	_, text := mailText(t, got[0].text)
	for _, want := range []string{"Авария: 1С <ERP> — ", "не отвечает", "среда прод · СУБД", "Ответственная группа: Группа СУБД", "https://takt.example/#/alarms/alarm/" + first} {
		if !strings.Contains(text, want) {
			t.Fatalf("no %q in %s", want, text)
		}
	}
	pass()
	if got = smtpd.take(); len(got) != 0 {
		t.Fatalf("sent twice: %+v", got)
	}
	v := view(call(env.admin, "GET", "/api/v1/mail", "", 200))
	failed := 0
	for _, l := range v.Letters {
		if l.State == "failed" && l.Recipient == "bad@corp.example" && l.Error != nil && strings.HasPrefix(*l.Error, "550") {
			failed++
		}
	}
	if failed != 1 || len(v.Letters) != 3 || v.Rules[0].SentToday != 2 || v.Server.LastOK == nil {
		t.Fatalf("journal %+v", v)
	}

	// сводка: предупреждение дождалось своего времени и ушло одним письмом
	exec("UPDATE messaging.mail_rules SET next_at=now()-interval '1 second' WHERE frequency='daily'")
	pass()
	if got = smtpd.take(); len(got) != 1 || got[0].to != "day@corp.example" {
		t.Fatalf("digest %+v", got)
	}
	if _, text = mailText(t, got[0].text); !strings.Contains(text, "Предупреждения за сутки: 1") || !strings.Contains(text, "ЦП") {
		t.Fatal(text)
	}

	// источник без связи: одно письмо в момент потери
	exec("INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id,last_contact_at) VALUES($1,$2,'collector',$3,'active',$4,now())", tenant, identifier.New(), siteID, identifier.New())
	call(env.admin, "PUT", "/api/v1/mail/rules", rule("", "", `"source_lost"`, "now", "", address("infra@corp.example")), 200)
	pass()
	smtpd.take()
	exec("UPDATE messaging.mail_rules SET planned_at=now()-interval '2 minutes' WHERE events='{source_lost}'")
	exec("UPDATE sources.sources SET last_contact_at=now()-interval '61 minutes' WHERE tenant_id=$1 AND source_kind='collector'", tenant)
	pass()
	lost := smtpd.take()
	pass()
	if again := smtpd.take(); len(lost) != 1 || len(again) != 0 {
		t.Fatalf("lost %+v again %+v", lost, again)
	}

	// сервер недоступен: письмо остаётся в очереди
	listener.Close()
	emit(first, "alarm.closed.v1", "crit")
	pass()
	v = view(call(env.admin, "GET", "/api/v1/mail", "", 200))
	if v.Letters[0].State != "pending" || v.Letters[0].Error == nil || v.Server.LastError == nil {
		t.Fatalf("queue %+v %+v", v.Letters[0], v.Server)
	}
	for _, r := range v.Rules {
		view(call(env.admin, "DELETE", "/api/v1/mail/rules/"+r.ID, "", 200))
	}
}

// S6: объявление публикует оператор, всем сотрудникам письмо уходит один раз (правка его не повторяет) и по условию
// критичности; завершённое и просроченное не показываются; устаревшая правка отклоняется.
func TestS6Announcements(t *testing.T) {
	env := c31Setup(t)
	f, call := env.f, env.call
	const mailURN, urn = "urn:surveyscan:c31:integrations:1:0", "urn:surveyscan:w3:itsm:1:0"
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(f.ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	type list struct {
		Items []itsm.Announcement `json:"items"`
		Ready bool                `json:"mail_ready"`
	}
	view := func(raw []byte) list {
		t.Helper()
		env.valid(urn, "AnnouncementList", raw)
		var v list
		if e := json.Unmarshal(raw, &v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	system := identifier.New()
	exec("INSERT INTO cmdb.services(tenant_id,service_uid,name,criticality) VALUES($1,$2,'1С:ERP','high')", tenant, system)
	exec("UPDATE responsibility.subjects SET contact='нет' WHERE tenant_id=$1", tenant)
	exec("INSERT INTO responsibility.subjects(tenant_id,subject_id,kind,name,contact,active) VALUES($1,$2,'person','Аксенова','aks@corp.example',true),($1,$3,'person','Борисов','bor@corp.example',true),($1,$4,'person','Уволенный','old@corp.example',false),($1,$5,'team','Группа','team@corp.example',true)",
		tenant, identifier.New(), identifier.New(), identifier.New(), identifier.New())
	smtpd := &fakeSMTP{}
	port := smtpd.listen(t, nil).Addr().(*net.TCPAddr).Port
	body := func(title, revision, ends string, mail bool, systems string) string {
		return fmt.Sprintf(`{"kind":"outage","title":%q,"text":"Отчёты до 10 минут","systems":[%s],"alarm_id":null,"starts_at":"2026-12-24T08:41:00Z","ends_at":%s,"on_portal":true,"on_state":true,"by_mail":%t,"revision":%q}`, title, systems, ends, mail, revision)
	}
	quoted := `"` + system + `"`
	call(env.watcher, "POST", "/api/v1/announcements", body("x", "", "null", false, ""), 403)
	for _, bad := range []string{body(" ", "", "null", false, ""), body("x", "", `"2026-12-24T08:00:00Z"`, false, ""), body("x", "", "null", false, `"`+identifier.New()+`"`), body("x", "", "null", false, quoted+","+quoted)} {
		call(env.op, "POST", "/api/v1/announcements", bad, 422)
	}
	if v := view(call(env.op, "POST", "/api/v1/announcements", body("до рассылки", "", "null", true, ""), 201)); v.Ready || len(v.Items) != 1 {
		t.Fatalf("list %+v", v)
	}
	call(env.admin, "PUT", "/api/v1/mail/server", fmt.Sprintf(`{"revision":"","settings":{"host":"127.0.0.1","port":%d,"security":"none","from":"takt@corp.example","username":"","ca_name":"","ca_pem":"","base_url":"https://takt.example"}}`, port), 200)
	rule := func(criticality, recipients string) {
		env.valid(mailURN, "MailView", call(env.admin, "PUT", "/api/v1/mail/rules", fmt.Sprintf(`{"rule_id":"","events":["announcement"],"criticality":[%s],"sites":[],"frequency":"now","recipients":[%s],"active":true,"revision":""}`, criticality, recipients), 200))
	}
	rule("", `{"kind":"all"}`)
	rule(`"high"`, `{"kind":"address","id":"high@corp.example"}`)
	pass := func(want ...string) []smtpLetter {
		t.Helper()
		settled(t, f)
		exec("UPDATE messaging.mail_rules SET next_at=now()-interval '1 second'")
		if e := f.registry.MailPass(f.ctx); e != nil {
			t.Fatal(e)
		}
		got, to := smtpd.take(), []string{}
		for _, l := range got {
			to = append(to, l.to)
		}
		slices.Sort(to)
		if !slices.Equal(to, want) {
			t.Fatalf("letters to %v, want %v", to, want)
		}
		return got
	}
	pass()
	v := view(call(env.op, "POST", "/api/v1/announcements", body("1С:ERP работает медленно", "", "null", true, quoted), 201))
	if !v.Ready || len(v.Items) != 2 || len(v.Items[0].Systems)+len(v.Items[1].Systems) != 1 {
		t.Fatalf("list %+v", v)
	}
	got := pass("aks@corp.example", "bor@corp.example", "high@corp.example")
	if subject, text := mailText(t, got[0].text); subject == "" || !strings.Contains(text, "Сбой: 1С:ERP работает медленно") || !strings.Contains(text, "Отчёты до 10 минут") {
		t.Fatalf("%s %s", subject, text)
	}
	a := v.Items[slices.IndexFunc(v.Items, func(a itsm.Announcement) bool { return len(a.Systems) == 1 })]
	path := "/api/v1/announcements/" + a.ID
	v = view(call(env.op, "PUT", path, body("1С:ERP восстановлена", a.Revision, "null", true, quoted), 200))
	call(env.op, "PUT", path, body("поздно", a.Revision, "null", true, quoted), 412)
	view(call(env.op, "POST", "/api/v1/announcements", body("без письма", "", "null", false, quoted), 201))
	pass()
	env.valid(mailURN, "MailPreview", call(env.admin, "POST", "/api/v1/mail/rules/preview", `{"rule_id":"","events":["announcement"],"criticality":[],"sites":[],"frequency":"now","recipients":[{"kind":"all"}],"active":true,"revision":""}`, 200))
	a = v.Items[slices.IndexFunc(v.Items, func(x itsm.Announcement) bool { return x.ID == a.ID })]
	if a.UpdatedAt == nil {
		t.Fatal("no updated_at")
	}
	if v = view(call(env.op, "POST", path+"/close", fmt.Sprintf(`{"revision":%q}`, a.Revision), 200)); len(v.Items) != 2 {
		t.Fatalf("closed is shown %+v", v)
	}
	exec("UPDATE itsm.announcements SET ends_at=now()-interval '1 second'")
	if v = view(call(env.watcher, "GET", "/api/v1/announcements", "", 200)); len(v.Items) != 0 {
		t.Fatalf("expired is shown %+v", v)
	}
}
