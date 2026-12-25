package app

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/itsm"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/messaging"
	"github.com/jackc/pgx/v5"
)

// Макеты 29–30: «Правила» и «Подписка» представления «Хостов». Правила — assets:write, подписка — sources:admin
// (адреса и каналы). Проход раз в минуту: новые строки → действия правил → письма и сообщения подписок.

const hostViewActor = "host-views"

type HostViewList struct {
	Items []cmdb.HostView `json:"items"`
}

type SubscriptionChannel struct {
	ID   string `json:"channel_id,omitempty"`
	Name string `json:"name"`
	URL  string `json:"url,omitempty"` // новый канал: входящий вебхук Mattermost, обратно не отдаётся
}

type ViewSubscription struct {
	Frequency  string                    `json:"frequency"`
	Recipients []messaging.MailRecipient `json:"recipients"`
	Channels   []SubscriptionChannel     `json:"channels"`
	Revision   string                    `json:"revision"` // "" — подписки ещё нет
}

type ViewSubscriptionCard struct {
	Subscription     *ViewSubscription       `json:"subscription"`
	Channels         []messaging.ChatChannel `json:"channels"` // заведённые в организации
	Letters          []messaging.MailRun     `json:"letters"`
	SecretsAvailable bool                    `json:"secrets_available"`
}

type ViewTestResult struct {
	Items []MailTestResult `json:"items"`
}

type HostViewCheck struct {
	Hosts int `json:"hosts"`
}

// viewFilter — отбор представления или правила; незнакомый ключ — ошибка, а не «без фильтра».
func viewFilter(f map[string]string) (cmdb.HostFilter, error) {
	for k := range f {
		if !slices.Contains(hostFilterKeys, k) {
			return cmdb.HostFilter{}, domain.Invalid
		}
	}
	return hostFilterOf(func(k string) string { return f[k] }), nil
}

// viewUIDs — хосты отбора; ok=false — больше предела наблюдения.
func (r *Registry) viewUIDs(ctx context.Context, tx pgx.Tx, tenant string, f map[string]string) (uids []string, ok bool, err error) {
	filter, e := viewFilter(f)
	if e != nil {
		return nil, false, e
	}
	uids, e = r.CMDB.HostRegistryUIDs(ctx, tx, tenant, filter, cmdb.HostViewMax+1)
	return uids, len(uids) <= cmdb.HostViewMax, e
}

// checkView — фильтр годен и не шире предела.
func (r *Registry) checkView(ctx context.Context, tx pgx.Tx, tenant string, f map[string]string) error {
	_, ok, e := r.viewUIDs(ctx, tx, tenant, f)
	if e == nil && !ok {
		e = cmdb.FieldError{Code: "VIEW_TOO_BIG"}
	}
	return e
}

func (r *Registry) checkCondition(ctx context.Context, tx pgx.Tx, tenant string, f map[string]string) error {
	if f["asset"] != "" { // ключ занят: правило применяется к новым строкам
		return domain.Invalid
	}
	filter, e := viewFilter(f)
	if e == nil {
		_, e = r.CMDB.HostRegistryUIDs(ctx, tx, tenant, filter, 1)
	}
	return e
}

func (r *Registry) hostViewHandlers(h map[string]rsmRoute, read rsmRead, write rsmWriteRoute, reply rsmReply) {
	list := func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, e error) {
		out := HostViewList{}
		if e == nil {
			var tx pgx.Tx
			if tx, e = r.readTx(ctx, id); e == nil {
				out.Items, e = r.CMDB.HostViews(ctx, tx, id.TenantID)
				tx.Rollback(ctx)
			}
		}
		reply(w, req, out, e)
	}
	h["GET /api/v1/host-views"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); ok {
			list(w, req, ctx, id, nil)
		}
	})
	type viewBody struct {
		Revision string `json:"revision,omitempty"`
		cmdb.HostViewInput
	}
	type ruleBody struct {
		Revision string `json:"revision,omitempty"`
		cmdb.HostViewRuleInput
	}
	// правки отвечают новым списком представлений
	change := func(action, object string, into func() any, fn func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, b any) (string, error)) rsmRoute {
		return write(into, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, b any) {
			list(w, req, ctx, id, r.rsmWrite(ctx, id, action, object, func(tx pgx.Tx) (string, error) { return fn(req, ctx, tx, id, b) }))
		})
	}
	remove := func(permission, action, object string, done func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, e error), fn func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, revision string) error) rsmRoute {
		return rsmRoute{permission, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			q, ok := queryOnly(w, req, "revision")
			if !ok {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			done(w, req, ctx, id, r.rsmWrite(ctx, id, action, object, func(tx pgx.Tx) (string, error) {
				return req.PathValue("view_id"), fn(req, ctx, tx, id, q.Get("revision"))
			}))
		})}
	}
	view, rule := func() any { return &viewBody{} }, func() any { return &ruleBody{} }
	h["POST /api/v1/host-views"] = change("host_view_created", "host_view", view, func(_ *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, b any) (string, error) {
		in := b.(*viewBody).HostViewInput
		if e := r.checkView(ctx, tx, id.TenantID, in.Filter); e != nil {
			return "", e
		}
		return r.CMDB.CreateHostView(ctx, tx, id.TenantID, id.UserID, in)
	})
	h["PUT /api/v1/host-views/{view_id}"] = change("host_view_updated", "host_view", view, func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, b any) (string, error) {
		in, uid := b.(*viewBody), req.PathValue("view_id")
		if e := r.checkView(ctx, tx, id.TenantID, in.Filter); e != nil {
			return "", e
		}
		return uid, r.CMDB.UpdateHostView(ctx, tx, id.TenantID, uid, in.Revision, id.UserID, in.HostViewInput)
	})
	h["DELETE /api/v1/host-views/{view_id}"] = remove("assets:write", "host_view_deleted", "host_view", list, func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, revision string) error {
		if e := r.CMDB.DeleteHostView(ctx, tx, id.TenantID, req.PathValue("view_id"), revision, id.UserID); e != nil {
			return e
		}
		return r.dropChannels(ctx, tx, id.TenantID)
	})
	h["POST /api/v1/host-views/{view_id}/rules"] = change("host_view_rule_created", "host_view_rule", rule, func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, b any) (string, error) {
		in := b.(*ruleBody).HostViewRuleInput
		if e := r.checkCondition(ctx, tx, id.TenantID, in.Condition); e != nil {
			return "", e
		}
		return r.CMDB.CreateHostViewRule(ctx, tx, id.TenantID, req.PathValue("view_id"), id.UserID, in)
	})
	h["PUT /api/v1/host-views/{view_id}/rules/{rule_id}"] = change("host_view_rule_updated", "host_view_rule", rule, func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, b any) (string, error) {
		in, uid := b.(*ruleBody), req.PathValue("rule_id")
		if e := r.checkCondition(ctx, tx, id.TenantID, in.Condition); e != nil {
			return "", e
		}
		return uid, r.CMDB.UpdateHostViewRule(ctx, tx, id.TenantID, req.PathValue("view_id"), uid, in.Revision, id.UserID, in.HostViewRuleInput)
	})
	h["DELETE /api/v1/host-views/{view_id}/rules/{rule_id}"] = remove("assets:write", "host_view_rule_deleted", "host_view_rule", list, func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, revision string) error {
		return r.CMDB.DeleteHostViewRule(ctx, tx, id.TenantID, req.PathValue("view_id"), req.PathValue("rule_id"), revision, id.UserID)
	})
	type checkBody struct {
		Filter    map[string]string `json:"filter"`
		Condition map[string]string `json:"condition"`
	}
	// «Проверить» правила: сколько строк представления подходит под условие сейчас; ничего не меняет
	h["POST /api/v1/host-views/check"] = write(func() any { return &checkBody{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, b any) {
		in, out := b.(*checkBody), HostViewCheck{}
		tx, e := r.readTx(ctx, id)
		if e == nil {
			defer tx.Rollback(ctx)
			var rows, match []string
			if rows, _, e = r.viewUIDs(ctx, tx, id.TenantID, in.Filter); e == nil {
				match, _, e = r.viewUIDs(ctx, tx, id.TenantID, in.Condition)
			}
			has := make(map[string]bool, len(match))
			for _, u := range match {
				has[u] = true
			}
			for _, u := range rows {
				if has[u] {
					out.Hosts++
				}
			}
		}
		reply(w, req, out, e)
	})
	card := func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, e error) {
		var out ViewSubscriptionCard
		if e == nil {
			out, e = r.viewSubscription(ctx, id, req.PathValue("view_id"))
		}
		reply(w, req, out, e)
	}
	get := read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); ok {
			card(w, req, ctx, id, nil)
		}
	})
	get.permission = "sources:admin"
	h["GET /api/v1/host-views/{view_id}/subscription"] = get
	sub := func() any { return &ViewSubscription{} }
	put := write(sub, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, b any) {
		uid := req.PathValue("view_id")
		card(w, req, ctx, id, r.rsmWrite(ctx, id, "host_view_subscribed", "host_view", func(tx pgx.Tx) (string, error) {
			return uid, r.saveSubscription(ctx, tx, id, uid, *b.(*ViewSubscription))
		}))
	})
	put.permission = "sources:admin"
	h["PUT /api/v1/host-views/{view_id}/subscription"] = put
	h["DELETE /api/v1/host-views/{view_id}/subscription"] = remove("sources:admin", "host_view_unsubscribed", "host_view", card, func(req *http.Request, ctx context.Context, tx pgx.Tx, id accessport.Identity, revision string) error {
		if e := r.CMDB.DeleteHostViewSubscription(ctx, tx, id.TenantID, req.PathValue("view_id"), revision, id.UserID); e != nil {
			return e
		}
		return r.dropChannels(ctx, tx, id.TenantID)
	})
	type testBody struct {
		Name string `json:"name"`
		ViewSubscription
	}
	test := write(func() any { return &testBody{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, b any) {
		in := b.(*testBody)
		out, e := r.testSubscription(ctx, id, in.Name, in.ViewSubscription)
		reply(w, req, out, e)
	})
	test.permission = "sources:admin"
	h["POST /api/v1/host-views/subscription/test"] = test
}

func chatSecret(channel string) string { return "mattermost-" + channel }

// dropChannels удаляет каналы без подписок; адрес в хранилище затирается.
func (r *Registry) dropChannels(ctx context.Context, tx pgx.Tx, tenant string) error {
	used, e := r.CMDB.UsedChannels(ctx, tx, tenant)
	if e != nil {
		return e
	}
	gone, e := (messaging.Mail{}).KeepChannels(ctx, tx, tenant, used)
	if e != nil || r.Secrets == nil {
		return e
	}
	for _, c := range gone {
		if e = r.Secrets.Put(ctx, tenant, chatSecret(c), []byte("removed")); e != nil {
			return e
		}
	}
	return nil
}

func (in *ViewSubscription) valid() bool {
	if len(in.Recipients) > 50 || len(in.Channels) > 5 || len(in.Recipients)+len(in.Channels) == 0 {
		return false
	}
	seen := map[string]bool{}
	for i := range in.Recipients {
		x := &in.Recipients[i]
		x.Name = ""
		k := strings.ToLower(x.Kind + ":" + x.ID)
		if seen[k] || x.Kind != "subject" && (x.Kind != "address" || !messaging.ValidMailAddress(x.ID)) {
			return false
		}
		seen[k] = true
	}
	for i := range in.Channels {
		c := &in.Channels[i]
		c.Name = strings.TrimSpace(c.Name)
		n := len([]rune(c.Name))
		if n < 1 || n > 64 || strings.ContainsAny(c.Name, "\r\n\t") || (c.ID == "") == (c.URL == "") || c.URL != "" && !validWebhookURL(c.URL) || seen["c:"+strings.ToLower(c.Name)] {
			return false
		}
		seen["c:"+strings.ToLower(c.Name)] = true
	}
	return in.Frequency == "now" || in.Frequency == "daily" || in.Frequency == "weekly"
}

func (r *Registry) saveSubscription(ctx context.Context, tx pgx.Tx, id accessport.Identity, view string, in ViewSubscription) error {
	if !in.valid() {
		return domain.Invalid
	}
	if e := mailSubjects(ctx, tx, id.TenantID, in.Recipients); e != nil {
		return e
	}
	m := messaging.Mail{}
	known, e := m.Channels(ctx, tx, id.TenantID)
	if e != nil {
		return e
	}
	channels := []string{}
	for _, c := range in.Channels {
		if c.ID != "" {
			if !slices.ContainsFunc(known, func(k messaging.ChatChannel) bool { return k.ID == c.ID }) {
				return domain.Invalid
			}
			channels = append(channels, c.ID)
			continue
		}
		if r.Secrets == nil {
			return domain.Conflict
		}
		uid, ok, e := m.AddChannel(ctx, tx, id.TenantID, c.Name, id.UserID)
		if e == nil && !ok {
			e = cmdb.FieldError{Code: "CHANNEL_NAME_TAKEN"}
		}
		if e == nil {
			e = r.Secrets.Put(ctx, id.TenantID, chatSecret(uid), []byte(c.URL)) // до фиксации: без адреса канал не появляется
		}
		if e != nil {
			return e
		}
		channels = append(channels, uid)
	}
	loc, e := r.mailLocation(ctx, tx, id.TenantID)
	if e != nil {
		return e
	}
	if in.Recipients == nil {
		in.Recipients = []messaging.MailRecipient{}
	}
	raw, e := json.Marshal(in.Recipients)
	if e != nil {
		return e
	}
	if e = r.CMDB.SaveHostViewSubscription(ctx, tx, id.TenantID, view, id.UserID, cmdb.HostViewSubscription{Frequency: in.Frequency, Recipients: raw, Channels: channels, Revision: in.Revision, Next: nextMail(in.Frequency, time.Now(), loc)}); e != nil {
		return e
	}
	return r.dropChannels(ctx, tx, id.TenantID)
}

func (r *Registry) viewSubscription(ctx context.Context, id accessport.Identity, view string) (ViewSubscriptionCard, error) {
	out := ViewSubscriptionCard{SecretsAvailable: r.Secrets != nil}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	s, e := r.CMDB.HostViewSubscription(ctx, tx, id.TenantID, view)
	if e != nil {
		return out, e
	}
	m := messaging.Mail{}
	if out.Channels, e = m.Channels(ctx, tx, id.TenantID); e != nil {
		return out, e
	}
	if out.Letters, e = m.Runs(ctx, tx, id.TenantID, view, 5); e != nil || s == nil {
		return out, e
	}
	v := ViewSubscription{Frequency: s.Frequency, Revision: s.Revision, Channels: []SubscriptionChannel{}}
	if e = json.Unmarshal(s.Recipients, &v.Recipients); e != nil {
		return out, e
	}
	names, e := r.recipientNames(ctx, tx, id.TenantID, []messaging.MailRuleRow{{MailRule: messaging.MailRule{Recipients: v.Recipients}}})
	if e != nil {
		return out, e
	}
	for i := range v.Recipients {
		v.Recipients[i].Name = names[v.Recipients[i].ID]
	}
	for _, c := range out.Channels {
		if slices.Contains(s.Channels, c.ID) {
			v.Channels = append(v.Channels, SubscriptionChannel{ID: c.ID, Name: c.Name})
		}
	}
	out.Subscription = &v
	return out, nil
}

// testSubscription — пробное письмо вошедшему администратору и пробное сообщение в каждый канал. Ничего не сохраняет.
func (r *Registry) testSubscription(ctx context.Context, id accessport.Identity, name string, in ViewSubscription) (ViewTestResult, error) {
	out := ViewTestResult{Items: []MailTestResult{}}
	if !in.valid() || len(name) > 512 {
		return out, domain.Invalid
	}
	letter := MailLetter{Subject: "Проверка подписки «" + name + "»", At: time.Now(), Lines: []MailLine{{Label: "Представление", Text: name}}, Action: &MailLine{Text: "Открыть хосты", URL: "#/assets"}}
	text := func(e error) *string {
		if e == nil {
			return nil
		}
		s := e.Error()
		return &s
	}
	base := r.baseURL(ctx, id.TenantID)
	out.Items = make([]MailTestResult, len(in.Channels), len(in.Channels)+1)
	var wg sync.WaitGroup
	for i, c := range in.Channels {
		wg.Go(func() {
			e := error(nil)
			if c.URL != "" {
				e = postChat(ctx, c.URL, letter, base)
			} else {
				e = r.sendChat(ctx, id.TenantID, c.ID, letter, base)
			}
			out.Items[i] = MailTestResult{OK: e == nil, Recipient: "Mattermost · " + c.Name, Error: text(e)}
		})
	}
	var mail *MailTestResult
	var failure error
	if len(in.Recipients) > 0 {
		s, password, loc, e := r.mailServer(ctx, id.TenantID)
		switch {
		case errors.Is(e, domain.NotFound):
			mail = &MailTestResult{Recipient: "Почта", Error: text(errors.New("почтовый сервер не настроен"))}
		case e != nil:
			mail = &MailTestResult{Recipient: "Почта", Error: text(e)}
		default:
			var m MailTestResult
			if m, failure = r.mailTest(ctx, id, s, password, loc, letter); failure == nil {
				mail = &m
			}
		}
	}
	wg.Wait()
	if mail != nil {
		out.Items = append(out.Items, *mail)
	}
	return out, failure
}

// baseURL — адрес ТАКТ для ссылок из настроек почты; "" — не задан.
func (r *Registry) baseURL(ctx context.Context, tenant string) string {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return ""
	}
	defer tx.Rollback(ctx)
	var s MailSettings
	if row, e := (messaging.Mail{}).Settings(ctx, tx, tenant); e != nil || row == nil || json.Unmarshal(row.Settings, &s) != nil {
		return ""
	}
	return s.BaseURL
}

var chatClient = outboundClient()

// имена хостов приходят из сбора: разметка и упоминания (@channel) в них не должны срабатывать
var chatEscape = strings.NewReplacer(`\`, `\\`, "*", `\*`, "_", `\_`, "`", "\\`", "[", `\[`, "]", `\]`, "(", `\(`, ")", `\)`, "~", `\~`, "|", `\|`, "#", `\#`, "<", `\<`, ">", `\>`, "@", "@\u200b", "\r", " ", "\n", " ")

func chatText(l MailLetter, base string) string {
	link := func(x MailLine) string {
		if x.URL == "" || base == "" {
			return chatEscape.Replace(x.Text)
		}
		return "[" + chatEscape.Replace(x.Text) + "](" + base + "/" + x.URL + ")"
	}
	b := "**" + chatEscape.Replace(l.Subject) + "**\n"
	const rows = 30 // в чат — первые строки, остальное по ссылке
	for _, x := range l.Lines[:min(rows, len(l.Lines))] {
		b += "- "
		if x.Label != "" {
			b += chatEscape.Replace(x.Label) + ": "
		}
		b += link(x)
		if x.Extra != "" {
			b += " · " + chatEscape.Replace(x.Extra)
		}
		b += "\n"
	}
	if n := len(l.Lines) - rows; n > 0 {
		b += "- ещё " + strconv.Itoa(n) + "\n"
	}
	if l.Action != nil && base != "" {
		b += "\n" + link(*l.Action)
	}
	return b
}

// postChat — одно сообщение во входящий вебхук Mattermost; адрес в тексты ошибок не попадает.
func postChat(ctx context.Context, address string, l MailLetter, base string) error {
	raw, e := json.Marshal(map[string]string{"text": chatText(l, base)})
	if e != nil {
		return e
	}
	req, e := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(raw))
	if e != nil {
		return errors.New("неверный адрес вебхука")
	}
	req.Header.Set("Content-Type", "application/json")
	resp, e := chatClient.Do(req)
	if e != nil {
		var ue *url.Error
		if errors.As(e, &ue) {
			e = ue.Err
		}
		return e
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("Mattermost ответил %d", resp.StatusCode)
	}
	return nil
}

func (r *Registry) sendChat(ctx context.Context, tenant, channel string, l MailLetter, base string) error {
	if r.Secrets == nil {
		return ErrSecretsUnavailable
	}
	raw, ok, e := r.Secrets.Get(ctx, tenant, chatSecret(channel))
	if e != nil {
		return e
	}
	if !ok || !validWebhookURL(string(raw)) {
		return errors.New("канал удалён")
	}
	return postChat(ctx, string(raw), l, base)
}

func (r *Registry) sendChats(ctx context.Context, jobs []messaging.MailJob) error {
	if len(jobs) == 0 {
		return nil
	}
	base := r.baseURL(ctx, jobs[0].Tenant)
	for _, j := range jobs {
		var l MailLetter
		e := json.Unmarshal(j.Letter, &l)
		if e == nil {
			e = r.sendChat(ctx, j.Tenant, *j.Channel, l, base)
		}
		failure := ""
		if e != nil {
			failure = e.Error()
		}
		if e = messaging.FinishLetter(ctx, r.Pool, j, failure, false); e != nil {
			return e
		}
	}
	return nil
}

func (r *Registry) HostViewsMaintain(ctx context.Context, log func(string)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if e := r.HostViewsPass(ctx); e != nil && ctx.Err() == nil {
			log("host views pass failed: " + e.Error())
		}
	}
}

// HostViewsPass — один проход по наблюдаемым представлениям; сбой одного не мешает остальным.
func (r *Registry) HostViewsPass(ctx context.Context) error {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	watched, stale, e := r.CMDB.WatchedHostViews(ctx, tx)
	for _, v := range stale {
		if e == nil {
			e = r.CMDB.ForgetHostView(ctx, tx, v[0], v[1])
		}
	}
	if e == nil {
		e = tx.Commit(ctx)
	}
	tx.Rollback(ctx)
	if e != nil {
		return e
	}
	var failed error
	for _, v := range watched {
		task, done := context.WithTimeout(ctx, time.Minute)
		if e := r.hostViewPass(task, v[0], v[1]); e != nil {
			failed = errors.Join(failed, fmt.Errorf("view %s: %w", v[1], e))
		}
		done()
	}
	return failed
}

func (r *Registry) hostViewPass(ctx context.Context, tenant, view string) error {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	// порядок блокировок — как у правок из Web: реестр, затем представление; иначе — взаимная блокировка.
	// shortcut: приём наблюдений тенанта ждёт прохода (доли секунды на тысячах строк); отдельная блокировка — когда станет заметно.
	if e = lockRegistry(ctx, tx, tenant); e != nil {
		return e
	}
	v, e := r.CMDB.LockHostView(ctx, tx, tenant, view)
	if e != nil || v == nil {
		return e
	}
	uids, ok, e := r.viewUIDs(ctx, tx, tenant, v.Filter)
	if e != nil {
		return e
	}
	if !ok {
		return cmdb.FieldError{Code: "VIEW_TOO_BIG"}
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	fresh, e := r.CMDB.TrackHostView(ctx, tx, tenant, view, uids, now)
	if e != nil {
		return e
	}
	touched := []string{}
	if len(fresh) > 0 {
		views, e := r.CMDB.HostViews(ctx, tx, tenant)
		if e != nil {
			return e
		}
		for _, x := range views {
			if x.ID != view {
				continue
			}
			for _, rule := range x.Rules {
				if !rule.Enabled {
					continue
				}
				done, e := r.applyViewRule(ctx, tx, tenant, x, rule, fresh, now)
				if e != nil {
					return e
				}
				touched = append(touched, done...)
			}
		}
	}
	if e = r.sendViewSubscription(ctx, tx, tenant, view, v.Name, now); e != nil {
		return e
	}
	if e = tx.Commit(ctx); e != nil {
		return e
	}
	slices.Sort(touched) // на одном хосте могли сработать несколько правил
	return r.RefreshHostRegistry(ctx, tenant, slices.Compact(touched))
}

// applyViewRule: отказ по данным (метка выведена, получатель выбыл) записывается в правило и не мешает остальным;
// сбой базы отменяет проход целиком — новые строки останутся новыми до следующего.
func (r *Registry) applyViewRule(ctx context.Context, tx pgx.Tx, tenant string, view cmdb.HostView, rule cmdb.HostViewRule, fresh []string, now time.Time) ([]string, error) {
	filter, e := viewFilter(rule.Condition)
	if e != nil {
		return nil, e
	}
	filter.Assets, filter.Limit = strings.Join(fresh, ","), 250
	hosts, _, e := r.CMDB.HostRegistryPage(ctx, tx, tenant, filter)
	if e != nil {
		return nil, e
	}
	if rule.Once7d && len(hosts) > 0 {
		uids := make([]string, len(hosts))
		for i, h := range hosts {
			uids[i] = h.AssetUID
		}
		recent, e := r.CMDB.RecentHits(ctx, tx, tenant, rule.ID, uids, now.AddDate(0, 0, -7))
		if e != nil {
			return nil, e
		}
		hosts = slices.DeleteFunc(hosts, func(h cmdb.HostRegistryRow) bool { return slices.Contains(recent, h.AssetUID) })
	}
	if len(hosts) == 0 {
		return nil, nil
	}
	sp, e := tx.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer sp.Rollback(ctx)
	done, e := r.viewAction(ctx, sp, tenant, view, rule, hosts)
	if e == nil {
		if e = sp.Commit(ctx); e == nil {
			e = r.CMDB.RuleDone(ctx, tx, tenant, rule.ID, done, nil, now)
		}
		return done, e
	}
	if !errors.Is(e, domain.Invalid) && !errors.Is(e, domain.NotFound) && !errors.Is(e, domain.Conflict) {
		return nil, e
	}
	if e = sp.Rollback(ctx); e != nil {
		return nil, e
	}
	text := "Действие не выполнено: получатель выбыл"
	if rule.Action == "label" {
		text = "Действие не выполнено: метка выведена или на хосте уже 16 меток"
	}
	return nil, r.CMDB.RuleDone(ctx, tx, tenant, rule.ID, nil, &text, now)
}

func (r *Registry) viewAction(ctx context.Context, tx pgx.Tx, tenant string, view cmdb.HostView, rule cmdb.HostViewRule, hosts []cmdb.HostRegistryRow) ([]string, error) {
	done := []string{}
	switch rule.Action {
	case "owner": // только там, где ответственный не назначен (действует резерв площадки)
		free := []string{}
		for _, h := range hosts {
			if h.SiteFallback {
				free = append(free, h.AssetUID)
			}
		}
		_, versions, e := r.Assets.GetMany(ctx, tx, tenant, free)
		if e != nil {
			return nil, e
		}
		id := accessport.Identity{TenantID: tenant, UserID: hostViewActor}
		note := "Правило представления «" + view.Name + "»"
		for _, u := range free {
			version, ok := versions[u]
			if !ok {
				continue
			}
			changed, e := r.assignLocked(ctx, tx, id, u, version, "accountable", *rule.Subject, &note)
			if e != nil {
				return nil, e
			}
			if changed {
				done = append(done, u)
			}
		}
	case "label":
		for _, h := range hosts {
			added, e := r.CMDB.AddHostLabel(ctx, tx, tenant, h.AssetUID, *rule.Label, hostViewActor)
			if e != nil {
				return nil, e
			}
			if added {
				done = append(done, h.AssetUID)
			}
		}
	case "ticket": // одно обращение на проход со списком хостов
		lines := []string{}
		for _, h := range hosts {
			done = append(done, h.AssetUID)
			lines = append(lines, joinDot(viewHostName(h), h.IP, h.OS))
		}
		level := map[int][2]int{1: {1, 1}, 2: {1, 2}, 3: {2, 2}, 4: {3, 3}}[*rule.Priority]
		in := itsm.Input{Kind: "incident", Impact: level[0], Urgency: level[1], Subject: *rule.Subject, Title: "Новые хосты: " + strconv.Itoa(len(hosts)) + " — «" + view.Name + "»",
			Description: "Создано правилом представления «" + view.Name + "».\n" + strings.Join(lines, "\n")}
		if len(hosts) == 1 {
			in.Title, in.Asset = "Новый хост: "+viewHostName(hosts[0])+" — «"+view.Name+"»", hosts[0].AssetUID
		}
		in.Title = string([]rune(in.Title)[:min(250, len([]rune(in.Title)))])
		if text := []rune(in.Description); len(text) > 7900 {
			in.Description = string(text[:7900]) + "…"
		}
		if _, e := (itsm.Store{}).Create(ctx, tx, tenant, hostViewActor, in); e != nil {
			return nil, e
		}
	}
	return done, nil
}

func viewHostName(h cmdb.HostRegistryRow) string {
	if h.Name != "" {
		return h.Name
	}
	if h.IP != "" {
		return h.IP
	}
	return h.AssetUID[:8]
}

// sendViewSubscription ставит в очередь письма о строках, появившихся после прошлой отправки.
func (r *Registry) sendViewSubscription(ctx context.Context, tx pgx.Tx, tenant, view, name string, now time.Time) error {
	s, e := r.CMDB.HostViewSubscription(ctx, tx, tenant, view)
	if e != nil || s == nil || s.Next.After(now) {
		return e
	}
	loc, e := r.mailLocation(ctx, tx, tenant)
	if e != nil {
		return e
	}
	uids, e := r.CMDB.HostViewNew(ctx, tx, tenant, view, s.Planned)
	if e != nil {
		return e
	}
	if e = r.CMDB.HostViewSent(ctx, tx, tenant, view, now, nextMail(s.Frequency, now, loc)); e != nil || len(uids) == 0 {
		return e
	}
	hosts, _, e := r.CMDB.HostRegistryPage(ctx, tx, tenant, cmdb.HostFilter{Assets: strings.Join(uids[:min(len(uids), mailDigestRows)], ","), Limit: 250})
	if e != nil {
		return e
	}
	l := MailLetter{Subject: "Новые хосты: " + strconv.Itoa(len(uids)) + " — «" + name + "»", At: now, Hosts: len(uids), Action: &MailLine{Text: "Открыть хосты", URL: "#/assets"}}
	for _, h := range hosts {
		l.Lines = append(l.Lines, MailLine{Text: viewHostName(h), URL: "#/assets/host/" + h.AssetUID, Extra: joinDot(h.IP, h.OS)})
	}
	if n := len(uids) - len(hosts); n > 0 {
		l.Lines = append(l.Lines, MailLine{Text: "Ещё " + strconv.Itoa(n)})
	}
	raw, e := json.Marshal(l)
	if e != nil {
		return e
	}
	var recipients []messaging.MailRecipient
	if e = json.Unmarshal(s.Recipients, &recipients); e != nil {
		return e
	}
	to := []string{}
	for _, x := range recipients {
		list := []string{x.ID}
		if x.Kind == "subject" {
			if list, e = subjectMail(ctx, tx, tenant, x.ID); e != nil {
				return e
			}
		}
		for _, a := range list {
			if !slices.ContainsFunc(to, func(b string) bool { return strings.EqualFold(a, b) }) {
				to = append(to, a)
			}
		}
	}
	if len(recipients) > 0 && len(to) == 0 {
		to = append(to, "") // видно в журнале: адреса нет
	}
	for _, a := range to {
		if e = messaging.QueueLetter(ctx, tx, tenant, view, a, l.Subject, raw); e != nil {
			return e
		}
	}
	channels, e := (messaging.Mail{}).Channels(ctx, tx, tenant)
	if e != nil {
		return e
	}
	for _, c := range channels {
		if slices.Contains(s.Channels, c.ID) {
			if e = messaging.QueueChat(ctx, tx, tenant, view, c, l.Subject, raw); e != nil {
				return e
			}
		}
	}
	return nil
}
