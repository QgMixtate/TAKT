//go:build integration

package app_test

import (
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// Макеты 29–30: первый проход только запоминает строки; на новом хосте срабатывают ответственный, метка и обращение,
// письмо и сообщение в канал уходят один раз; «раз в 7 дн», сбой правила, права, адрес канала не отдаётся.
func TestHostViews(t *testing.T) {
	env := c31Setup(t)
	f := env.f
	f.registry.Secrets = app.FileSecrets{Dir: t.TempDir()}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, e := f.pool.Exec(f.ctx, sql, args...); e != nil {
			t.Fatal(sql, e)
		}
	}
	count := func(sql string, args ...any) (n int) {
		t.Helper()
		if e := f.pool.QueryRow(f.ctx, sql, args...).Scan(&n); e != nil {
			t.Fatal(sql, e)
		}
		return n
	}
	const urn = "urn:surveyscan:c54:rsm:1:0"
	call := func(b c31Client, method, path string, body any, want int, def string) []byte {
		t.Helper()
		text, ok := body.(string)
		if !ok {
			raw, _ := json.Marshal(body)
			text = string(raw)
		}
		raw := env.call(b, method, path, text, want)
		if def != "" {
			env.valid(urn, def, raw)
		}
		return raw
	}
	var mu sync.Mutex
	chat, answer := []string{}, 200
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		chat = append(chat, string(raw))
		w.WriteHeader(answer)
	}))
	defer hook.Close()
	messages := func() []string { mu.Lock(); defer mu.Unlock(); out := chat; chat = nil; return out }
	certs := httptest.NewTLSServer(nil)
	defer certs.Close()
	smtpd := &fakeSMTP{}
	port := smtpd.listen(t, &tls.Config{Certificates: certs.TLS.Certificates}).Addr().(*net.TCPAddr).Port

	bareHost(t, f, "old-1")
	team, label := identifier.New(), identifier.New()
	exec("INSERT INTO responsibility.subjects(tenant_id,subject_id,kind,name,contact) VALUES($1,$2,'team','ИТ-поддержка','help@corp.example')", tenant, team)
	exec("INSERT INTO cmdb.labels(tenant_id,label_id,name,color,kind) VALUES($1,$2,'проверить','blue','user')", tenant, label)
	pass := func() {
		t.Helper()
		if _, e := f.registry.RecomputeHostRegistry(f.ctx, tenant); e != nil {
			t.Fatal(e)
		}
		exec("UPDATE cmdb.host_view_subscriptions SET next_at=now()-interval '1 second'")
		if e := f.registry.HostViewsPass(f.ctx); e != nil {
			t.Fatal(e)
		}
	}
	list := func(raw []byte) (v app.HostViewList) {
		t.Helper()
		if e := json.Unmarshal(raw, &v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	m := func(kv ...string) map[string]string {
		out := map[string]string{}
		for i := 0; i < len(kv); i += 2 {
			out[kv[i]] = kv[i+1]
		}
		return out
	}
	const base = "/api/v1/host-views"
	view := cmdb.HostViewInput{Name: "Прод", Filter: m(), Labels: m()}
	call(env.admin, "POST", base, cmdb.HostViewInput{Name: "x", Filter: m("nope", "1")}, 422, "")
	v := list(call(env.op, "POST", base, view, 200, "HostViewList")).Items[0]
	call(env.op, "POST", base, view, 409, "")
	rules := base + "/" + v.ID + "/rules"
	p := func(s string) *string { return &s }
	three := 3
	rule := func(action string) cmdb.HostViewRuleInput {
		in := cmdb.HostViewRuleInput{Condition: m("q", "new"), Labels: m(), Action: action, Once7d: true, Enabled: true, Subject: &team}
		if action == "label" {
			in.Subject, in.Label = nil, &label
		}
		if action == "ticket" {
			in.Priority = &three
		}
		return in
	}
	bad := rule("owner")
	bad.Subject = p(identifier.New())
	call(env.op, "POST", rules, bad, 422, "")
	bad = rule("owner")
	bad.Condition = m("asset", identifier.New())
	call(env.op, "POST", rules, bad, 422, "")
	for _, a := range []string{"owner", "label", "ticket"} {
		call(env.op, "POST", rules, rule(a), 200, "HostViewList")
	}

	sub := base + "/" + v.ID + "/subscription"
	call(env.op, "GET", sub, "", 403, "")
	call(env.admin, "GET", sub, "", 200, "HostViewSubscriptionCard")
	secret := hook.URL + "/hooks/very-secret"
	body := map[string]any{"frequency": "now", "revision": "", "recipients": []any{m("kind", "subject", "id", team)}, "channels": []any{m("name", "#infra", "url", secret)}}
	raw := call(env.admin, "PUT", sub, body, 200, "HostViewSubscriptionCard")
	if strings.Contains(string(raw), "very-secret") {
		t.Fatal("адрес канала в ответе")
	}
	var card app.ViewSubscriptionCard
	_ = json.Unmarshal(raw, &card)
	if card.Subscription == nil || card.Subscription.Recipients[0].Name != "ИТ-поддержка" || len(card.Channels) != 1 {
		t.Fatalf("card %s", raw)
	}
	call(env.admin, "PUT", sub, body, 409, "") // подписка уже есть
	if count("SELECT count(*) FROM audit.audit_events a WHERE position('very-secret' in a::text)>0")+count("SELECT count(*) FROM cmdb.changes c WHERE position('very-secret' in c::text)>0") != 0 {
		t.Fatal("адрес канала в журнале")
	}

	pass() // исходный состав
	if n := count("SELECT count(*) FROM messaging.mail_letters") + count("SELECT count(*) FROM itsm.tickets") + count("SELECT count(*) FROM cmdb.host_view_hits"); n != 0 {
		t.Fatalf("на исходных строках сработало %d", n)
	}
	fresh := bareHost(t, f, "new-@channel")
	pass()
	if n := count("SELECT count(*) FROM responsibility.responsibility_assignments WHERE asset_uid=$1 AND subject_id=$2 AND role='accountable'", fresh, team); n != 1 {
		t.Fatalf("ответственный %d", n)
	}
	if n := count("SELECT count(*) FROM itsm.tickets WHERE title LIKE 'Новый хост: new-%' AND priority=3"); n != 1 {
		t.Fatalf("обращений %d", n)
	}
	got := list(call(env.op, "GET", base, "", 200, "HostViewList")).Items[0]
	for _, r := range got.Rules {
		if r.Hosts != 1 || r.LastRun == nil || r.LastError != nil {
			t.Fatalf("правило %+v", r)
		}
	}
	if got.Recipients != 2 {
		t.Fatalf("получателей %d", got.Recipients)
	}
	if e := f.registry.MailPass(f.ctx); e != nil { // почта не настроена: канал всё равно получает
		t.Fatal(e)
	}
	if x := messages(); len(x) != 1 || !strings.Contains(x[0], "Новые хосты: 1") || strings.Contains(x[0], "@channel") {
		t.Fatalf("канал %q", x)
	}
	pass()
	if n := count("SELECT count(*) FROM messaging.mail_letters"); n != 2 {
		t.Fatalf("писем %d", n)
	}
	_ = json.Unmarshal(call(env.admin, "GET", sub, "", 200, "HostViewSubscriptionCard"), &card)
	if len(card.Letters) != 1 || card.Letters[0].Hosts != 1 {
		t.Fatalf("журнал %+v", card.Letters)
	}

	// ушёл и вернулся в течение 7 дней: строка новая, но правила второй раз не срабатывают
	exec("DELETE FROM cmdb.host_view_rows WHERE asset_uid=$1", fresh)
	pass()
	if n := count("SELECT count(*) FROM itsm.tickets"); n != 1 {
		t.Fatalf("повторное обращение: %d", n)
	}
	// метка выведена: ошибка в правиле, остальные работают
	exec("UPDATE cmdb.labels SET retired_at=now() WHERE label_id=$1", label)
	bareHost(t, f, "new-2")
	pass()
	failed := 0
	for _, r := range list(call(env.op, "GET", base, "", 200, "HostViewList")).Items[0].Rules {
		if r.LastError != nil {
			failed++
		} else if r.Hosts != 2 {
			t.Fatalf("правило %+v", r)
		}
	}
	if failed != 1 {
		t.Fatalf("ошибок %d", failed)
	}

	// «Проверить»: каналу — сообщение, при отказе — текст без адреса; письма без сервера — ошибка строкой
	mu.Lock()
	answer = 500
	mu.Unlock()
	messages()
	body["name"] = "Прод"
	body["channels"] = []any{m("name", "#infra", "channel_id", card.Channels[0].ID)}
	raw = call(env.admin, "POST", base+"/subscription/test", body, 200, "HostViewTestResult")
	if s := string(raw); !strings.Contains(s, "Mattermost ответил 500") || !strings.Contains(s, "не настроен") || strings.Contains(s, "very-secret") || len(messages()) != 1 {
		t.Fatalf("проба %s", raw)
	}
	raw, _ = json.Marshal(map[string]any{"revision": "", "password": "pw", "settings": map[string]any{"host": "127.0.0.1", "port": port, "security": "starttls", "from": "takt@corp.example", "username": "svc", "ca_name": "ca.pem", "base_url": "https://takt.example",
		"ca_pem": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certs.Certificate().Raw}))}})
	call(env.admin, "PUT", "/api/v1/mail/server", string(raw), 200, "")
	raw = call(env.admin, "POST", base+"/subscription/test", body, 200, "HostViewTestResult")
	if len(smtpd.take()) != 1 {
		t.Fatalf("пробное письмо %s", raw)
	}

	// «Проверить» правила — пересечение с представлением; смена фильтра начинает наблюдение заново
	if raw = call(env.op, "POST", base+"/check", map[string]any{"filter": m(), "condition": m("q", "new")}, 200, "HostViewCheck"); !strings.Contains(string(raw), `"hosts":2`) {
		t.Fatalf("проверка %s", raw)
	}
	view.Filter = m("q", "new")
	in, _ := json.Marshal(view)
	call(env.op, "PUT", base+"/"+v.ID, `{"revision":"1",`+string(in[1:]), 200, "HostViewList")
	if n := count("SELECT count(*) FROM cmdb.host_view_rows"); n != 0 {
		t.Fatalf("строки %d", n)
	}
	call(env.op, "DELETE", rules+"/"+got.Rules[0].ID+"?revision=9", "", 412, "")
	call(env.op, "DELETE", rules+"/"+got.Rules[0].ID+"?revision=1", "", 200, "HostViewList")
	call(env.admin, "DELETE", sub+"?revision=1", "", 200, "HostViewSubscriptionCard")
	if n := count("SELECT count(*) FROM messaging.chat_channels"); n != 0 {
		t.Fatalf("каналы %d", n)
	}
	call(env.op, "DELETE", base+"/"+v.ID+"?revision=2", "", 200, "HostViewList")
}
