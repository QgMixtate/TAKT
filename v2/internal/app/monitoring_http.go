package app

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/itsm"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/monitoring"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
)

// C55.02 — тревоги и пороги (макеты 18–19). Список и карточка тревоги — assets:read; подтвердить/заглушить —
// assets:write; пороги и правило «тревога → инцидент» — assets:admin.

type AlarmSystem struct {
	UID           string `json:"system_uid"`
	Name          string `json:"system_name"`
	Criticality   string `json:"criticality"`
	ComponentID   string `json:"component_id"`
	ComponentName string `json:"component_name"`
}

type AlarmView struct {
	monitoring.Alarm
	HostName string        `json:"host_name"`
	SiteName string        `json:"site_name"`
	Systems  []AlarmSystem `json:"systems"`
}

type AlarmPage struct {
	Items    []AlarmView         `json:"items"`
	Total    int                 `json:"total"`
	Counters monitoring.Counters `json:"counters"`
}

type AlarmDetail struct {
	Alarm  AlarmView               `json:"alarm"`
	Events []monitoring.AlarmEvent `json:"events"`
}

type ThresholdList struct {
	Items    []monitoring.Threshold `json:"items"`
	Settings monitoring.Settings    `json:"settings"`
	// №186: хранилище рядов (metrics_url) задано — иначе «Мониторинг не настроен», как в карточке хоста
	MetricsConfigured bool `json:"metrics_configured"`
}

// IncidentRuleList — правила «тревога → инцидент» по порядку проверки.
type IncidentRuleList struct {
	Items []monitoring.IncidentRule `json:"items"`
}

var critRank = map[string]int{"unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

// alarmSystems — системы и компоненты хостов (по действующим привязкам), критичные — первыми.
func alarmSystems(ctx context.Context, tx pgx.Tx, tenant string, uids []string) (map[string][]AlarmSystem, error) {
	out := map[string][]AlarmSystem{}
	if len(uids) == 0 {
		return out, nil
	}
	rows, e := tx.Query(ctx, `SELECT b.asset_uid::text,s.service_uid::text,s.name,s.criticality,c.component_id::text,c.name FROM cmdb.bindings b
JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id
JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid
WHERE b.tenant_id=$1 AND b.asset_uid=ANY($2::uuid[]) AND b.status='active' AND b.valid_to IS NULL AND c.retired_at IS NULL
ORDER BY b.asset_uid,array_position(ARRAY['critical','high','medium','low','unknown'],s.criticality),s.name,c.name`, tenant, uids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var uid string
		var s AlarmSystem
		if e = rows.Scan(&uid, &s.UID, &s.Name, &s.Criticality, &s.ComponentID, &s.ComponentName); e != nil {
			return nil, e
		}
		out[uid] = append(out[uid], s)
	}
	return out, rows.Err()
}

// alarmSites — площадки хостов из реестра.
func alarmSites(ctx context.Context, tx pgx.Tx, tenant string, uids []string) (map[string]string, error) {
	rows, e := tx.Query(ctx, "SELECT asset_uid::text,COALESCE(site_name,'') FROM cmdb.host_registry WHERE tenant_id=$1 AND asset_uid=ANY($2::uuid[])", tenant, uids)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	out := map[string]string{}
	for rows.Next() {
		var uid, site string
		if e = rows.Scan(&uid, &site); e != nil {
			return nil, e
		}
		out[uid] = site
	}
	return out, rows.Err()
}

func (r *Registry) alarmViews(ctx context.Context, tx pgx.Tx, tenant string, list []monitoring.Alarm) ([]AlarmView, error) {
	uids := []string{}
	for _, a := range list {
		uids = append(uids, a.AssetUID)
	}
	names, e := hostNames(ctx, tx, tenant, uids)
	if e != nil {
		return nil, e
	}
	systems, e := alarmSystems(ctx, tx, tenant, uids)
	if e != nil {
		return nil, e
	}
	sites, e := alarmSites(ctx, tx, tenant, uids)
	if e != nil {
		return nil, e
	}
	out := make([]AlarmView, 0, len(list))
	for _, a := range list {
		s := systems[a.AssetUID]
		if s == nil {
			s = []AlarmSystem{}
		}
		out = append(out, AlarmView{Alarm: a, HostName: names[a.AssetUID], SiteName: sites[a.AssetUID], Systems: s})
	}
	return out, nil
}

func (r *Registry) monitoringHandlers(h map[string]rsmRoute, read rsmRead, write rsmWriteRoute, reply rsmReply) {
	admin := func(into func() any, fn func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any)) rsmRoute {
		route := write(into, fn)
		route.permission = "assets:admin"
		return route
	}
	h["GET /api/v1/monitoring/alarms"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		q, ok := queryOnly(w, req, "state", "severity", "asset", "system", "criticality", "metric", "view", "offset", "limit")
		if !ok {
			return
		}
		offset, limit, ok := offsetLimit(w, q)
		if !ok {
			return
		}
		f := monitoring.AlarmFilter{State: q.Get("state"), Severity: q.Get("severity"), Asset: q.Get("asset"), System: q.Get("system"), MinCriticality: q.Get("criticality"),
			Metric: q.Get("metric"), View: q.Get("view"), Offset: offset, Limit: limit}
		if f.State == "" {
			f.State = "open"
		}
		out, e := r.AlarmList(ctx, id, f)
		reply(w, req, out, e)
	})
	h["GET /api/v1/monitoring/alarms/{alarm_id}"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		out, e := r.AlarmDetail(ctx, id, req.PathValue("alarm_id"))
		reply(w, req, out, e)
	})
	type alarmAction struct {
		Revision string `json:"revision"`
		Minutes  int    `json:"minutes,omitempty"`
	}
	act := func(action string) rsmRoute {
		return write(func() any { return &alarmAction{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
			b := body.(*alarmAction)
			uid := req.PathValue("alarm_id")
			e := r.monitoringWrite(ctx, id, "monitoring.alarm_"+action, "alarm", func(tx pgx.Tx) (string, error) {
				if action == "acknowledged" {
					return uid, r.Monitoring.Acknowledge(ctx, tx, id.TenantID, id.UserID, uid, b.Revision)
				}
				return uid, r.Monitoring.Silence(ctx, tx, id.TenantID, id.UserID, uid, b.Revision, b.Minutes)
			})
			if e != nil {
				reply(w, req, nil, e)
				return
			}
			out, e := r.AlarmDetail(ctx, id, uid)
			reply(w, req, out, e)
		})
	}
	h["POST /api/v1/monitoring/alarms/{alarm_id}/acknowledge"] = act("acknowledged")
	h["POST /api/v1/monitoring/alarms/{alarm_id}/silence"] = act("silenced")
	h["GET /api/v1/monitoring/thresholds"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		out := ThresholdList{MetricsConfigured: r.Metrics != nil}
		tx, e := r.readTx(ctx, id)
		if e == nil {
			defer tx.Rollback(ctx)
			if out.Items, e = r.Monitoring.Thresholds(ctx, tx, id.TenantID); e == nil {
				out.Settings, e = r.Monitoring.Settings(ctx, tx, id.TenantID)
			}
		}
		reply(w, req, out, e)
	})
	h["PUT /api/v1/monitoring/thresholds"] = admin(func() any { return &monitoring.Threshold{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		in := *body.(*monitoring.Threshold)
		var out monitoring.Threshold
		e := r.monitoringWrite(ctx, id, "monitoring.threshold_saved", "threshold", func(tx pgx.Tx) (string, error) {
			var e error
			if out, e = r.Monitoring.SaveThreshold(ctx, tx, id.TenantID, id.UserID, in); e != nil || out.RuleID == nil {
				return "", e
			}
			return *out.RuleID, nil
		})
		reply(w, req, out, e)
	})
	h["POST /api/v1/monitoring/thresholds/{rule_id}/retire"] = admin(func() any { return &struct{}{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, _ any) {
		uid := req.PathValue("rule_id")
		e := r.monitoringWrite(ctx, id, "monitoring.threshold_retired", "threshold", func(tx pgx.Tx) (string, error) {
			return uid, r.Monitoring.RetireThreshold(ctx, tx, id.TenantID, uid)
		})
		reply(w, req, map[string]bool{"done": true}, e)
	})
	h["GET /api/v1/monitoring/windows"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		var out monitoring.WindowList
		tx, e := r.readTx(ctx, id)
		if e == nil {
			defer tx.Rollback(ctx)
			out, e = r.Monitoring.Windows(ctx, tx, id.TenantID)
		}
		reply(w, req, out, e)
	})
	h["PUT /api/v1/monitoring/windows"] = admin(func() any { return &monitoring.Window{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		in := *body.(*monitoring.Window)
		var uid string
		e := r.monitoringWrite(ctx, id, "monitoring.window_saved", "monitoring_window", func(tx pgx.Tx) (string, error) {
			var e error
			uid, e = r.Monitoring.SaveWindow(ctx, tx, id.TenantID, id.UserID, in)
			return uid, e
		})
		reply(w, req, map[string]string{"window_id": uid}, e)
	})
	h["POST /api/v1/monitoring/windows/{window_id}/retire"] = admin(func() any { return &struct{}{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, _ any) {
		uid := req.PathValue("window_id")
		e := r.monitoringWrite(ctx, id, "monitoring.window_retired", "monitoring_window", func(tx pgx.Tx) (string, error) {
			return uid, r.Monitoring.RetireWindow(ctx, tx, id.TenantID, uid)
		})
		reply(w, req, map[string]bool{"done": true}, e)
	})
	h["GET /api/v1/monitoring/incident-rules"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		var out IncidentRuleList
		tx, e := r.readTx(ctx, id)
		if e == nil {
			defer tx.Rollback(ctx)
			out.Items, e = r.Monitoring.IncidentRules(ctx, tx, id.TenantID)
		}
		reply(w, req, out, e)
	})
	h["PUT /api/v1/monitoring/incident-rules"] = admin(func() any { return &monitoring.IncidentRule{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		in := *body.(*monitoring.IncidentRule)
		var uid string
		e := r.monitoringWrite(ctx, id, "monitoring.incident_rule_saved", "incident_rule", func(tx pgx.Tx) (string, error) {
			var e error
			uid, e = r.Monitoring.SaveIncidentRule(ctx, tx, id.TenantID, id.UserID, in)
			return uid, e
		})
		reply(w, req, map[string]string{"rule_id": uid}, e)
	})
	type ruleOrder struct {
		IDs []string `json:"rule_ids"`
	}
	h["PUT /api/v1/monitoring/incident-rules/order"] = admin(func() any { return &ruleOrder{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		e := r.monitoringWrite(ctx, id, "monitoring.incident_rules_ordered", "incident_rule", func(tx pgx.Tx) (string, error) {
			return id.TenantID, r.Monitoring.OrderIncidentRules(ctx, tx, id.TenantID, id.UserID, body.(*ruleOrder).IDs)
		})
		reply(w, req, map[string]bool{"done": true}, e)
	})
	h["POST /api/v1/monitoring/incident-rules/{rule_id}/retire"] = admin(func() any { return &struct{}{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, _ any) {
		uid := req.PathValue("rule_id")
		e := r.monitoringWrite(ctx, id, "monitoring.incident_rule_retired", "incident_rule", func(tx pgx.Tx) (string, error) {
			return uid, r.Monitoring.RetireIncidentRule(ctx, tx, id.TenantID, id.UserID, uid)
		})
		reply(w, req, map[string]bool{"done": true}, e)
	})
	h["PUT /api/v1/monitoring/settings"] = admin(func() any { return &monitoring.Settings{} }, func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity, body any) {
		in := *body.(*monitoring.Settings)
		var out monitoring.Settings
		e := r.monitoringWrite(ctx, id, "monitoring.settings_saved", "monitoring_settings", func(tx pgx.Tx) (string, error) {
			var e error
			out, e = r.Monitoring.SaveSettings(ctx, tx, id.TenantID, id.UserID, in)
			return id.TenantID, e
		})
		reply(w, req, out, e)
	})
}

// AlarmList — страница тревог со счётчиками (макет 18).
func (r *Registry) AlarmList(ctx context.Context, id accessport.Identity, f monitoring.AlarmFilter) (AlarmPage, error) {
	out := AlarmPage{Items: []AlarmView{}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	list, total, e := r.Monitoring.Alarms(ctx, tx, id.TenantID, f)
	if e != nil {
		return out, e
	}
	out.Total = total
	if out.Items, e = r.alarmViews(ctx, tx, id.TenantID, list); e != nil {
		return out, e
	}
	out.Counters, e = r.Monitoring.Counters(ctx, tx, id.TenantID)
	return out, e
}

// AlarmDetail — тревога с историей.
func (r *Registry) AlarmDetail(ctx context.Context, id accessport.Identity, uid string) (AlarmDetail, error) {
	var out AlarmDetail
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	a, events, e := r.Monitoring.Alarm(ctx, tx, id.TenantID, uid)
	if e != nil {
		return out, e
	}
	views, e := r.alarmViews(ctx, tx, id.TenantID, []monitoring.Alarm{a})
	if e != nil {
		return out, e
	}
	out.Alarm, out.Events = views[0], events
	return out, nil
}

// monitoringWrite — как rsmWrite, со своим именем действия в журнале аудита.
func (r *Registry) monitoringWrite(ctx context.Context, id accessport.Identity, action, object string, fn func(tx pgx.Tx) (string, error)) error {
	tx, e := r.assetOperationTx(ctx, id)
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

// MonitoringIncidents — правила «тревога → инцидент» (№268) сверху вниз: подошедшая тревога попадает в незакрытый
// инцидент своей системы (без системы — хоста), если он моложе срока объединения правила, иначе создаётся новый
// инцидент C47. Возвращает число созданных и привязанных.
func (r *Registry) MonitoringIncidents(ctx context.Context, tenant string) (created, linked int, err error) {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return 0, 0, e
	}
	defer tx.Rollback(ctx)
	if _, e = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('monitoring_incidents:'||$1::text,0))", tenant); e != nil {
		return 0, 0, e
	}
	rules, e := r.Monitoring.IncidentRules(ctx, tx, tenant)
	if e != nil {
		return 0, 0, e
	}
	for _, rule := range rules {
		if !rule.Enabled {
			continue
		}
		c, l, e := r.applyIncidentRule(ctx, tx, tenant, rule)
		if e != nil {
			return 0, 0, e
		}
		created, linked = created+c, linked+l
	}
	return created, linked, tx.Commit(ctx)
}

func (r *Registry) applyIncidentRule(ctx context.Context, tx pgx.Tx, tenant string, rule monitoring.IncidentRule) (created, linked int, err error) {
	list, e := r.Monitoring.IncidentCandidates(ctx, tx, tenant, rule)
	if e != nil || len(list) == 0 {
		return 0, 0, e
	}
	uids := []string{}
	for _, c := range list {
		uids = append(uids, c.AssetUID)
	}
	names, e := hostNames(ctx, tx, tenant, uids)
	if e != nil {
		return 0, 0, e
	}
	st := itsm.Store{}
	for _, c := range list {
		what := c.Rule
		if c.Label != "" {
			what += " · " + c.Label
		}
		host := names[c.AssetUID]
		if host == "" {
			host = c.AssetUID
		}
		in := itsm.Input{Kind: "incident", Impact: rule.Impact, Urgency: rule.Urgency, Asset: c.AssetUID}
		kind, target, system := "asset", c.AssetUID, "не определена"
		if c.SystemUID != nil {
			kind, target, system = "service", *c.SystemUID, *c.SystemName+" ("+*c.ComponentName+")"
			in.Service = target
		}
		if rule.MergeMinutes > 0 {
			existing, e := r.Monitoring.RecentIncident(ctx, tx, tenant, kind, target, rule.MergeMinutes)
			if e != nil {
				return 0, 0, e
			}
			if existing != nil {
				d, e := st.Comment(ctx, tx, tenant, "monitoring", *existing, "Новая тревога: "+what+" — "+host, false)
				if e != nil {
					return 0, 0, e
				}
				if e = r.Monitoring.SetIncident(ctx, tx, tenant, c.AlarmID, *existing, d.Number, rule, false); e != nil {
					return 0, 0, e
				}
				linked++
				continue
			}
		}
		in.Title = "Тревога: " + what + " — " + host
		if len([]rune(in.Title)) > 250 {
			in.Title = string([]rune(in.Title)[:250])
		}
		in.Description = "Создан правилом мониторинга «" + rule.Name + "».\nХост: " + host + "\nСистема: " + system + "\nТревога: " + what + "\nОткрыта: " + c.OpenedAt.UTC().Format(time.RFC3339)
		switch {
		case rule.Assignee == "subject":
			in.Subject = *rule.SubjectID
		case rule.Assignee == "system" && c.SystemSubjectID != nil:
			in.Subject = *c.SystemSubjectID
		}
		d, e := st.Create(ctx, tx, tenant, "monitoring", in)
		if in.Subject != "" && errors.Is(e, domain.Invalid) { // получатель выбыл — инцидент важнее назначения
			in.Subject = ""
			d, e = st.Create(ctx, tx, tenant, "monitoring", in)
		}
		if e != nil {
			return 0, 0, e
		}
		if e = r.Monitoring.SetIncident(ctx, tx, tenant, c.AlarmID, d.ID, d.Number, rule, true); e != nil {
			return 0, 0, e
		}
		created++
	}
	return created, linked, nil
}

// commentClosed — закрытие тревоги с инцидентом: по правилу — ничего, комментарий или решение, когда закрылась последняя.
func (r *Registry) commentClosed(ctx context.Context, tx pgx.Tx, tenant string, changes []monitoring.Change) error {
	st := itsm.Store{}
	for _, c := range changes {
		if c.Kind != "closed" {
			continue
		}
		a, _, e := r.Monitoring.Alarm(ctx, tx, tenant, c.AlarmID)
		if e != nil {
			return e
		}
		if a.Incident == nil || a.Incident.State == "closed" || a.Incident.State == "cancelled" {
			continue
		}
		policy, last, e := r.Monitoring.ClosePolicy(ctx, tx, tenant, c.AlarmID)
		if e != nil {
			return e
		}
		if policy == "none" {
			continue
		}
		what := a.Rule
		if a.Label != "" {
			what += " · " + a.Label
		}
		d, e := st.Comment(ctx, tx, tenant, "monitoring", a.Incident.ID, "Тревога закрыта (значение в норме): "+what, false)
		if e != nil {
			return e
		}
		if policy == "resolve" && last && d.State != "resolved" {
			if _, e = st.Transition(ctx, tx, tenant, "monitoring", d.ID, d.Revision, "resolved", "Все тревоги инцидента закрылись: значения в норме."); e != nil {
				return e
			}
		}
	}
	return nil
}

// MonitoringMaintain — раз в минуту: правила «тревога → инцидент» по организациям с открытыми тревогами.
func (r *Registry) MonitoringMaintain(ctx context.Context, log func(string)) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		task, done := context.WithTimeout(ctx, 50*time.Second)
		var tenants []string
		rows, e := r.Pool.Query(task, "SELECT DISTINCT tenant_id::text FROM monitoring.alarms WHERE state='open' AND incident_id IS NULL")
		if e == nil {
			for rows.Next() {
				var x string
				if e = rows.Scan(&x); e != nil {
					break
				}
				tenants = append(tenants, x)
			}
			rows.Close()
		}
		if e != nil {
			log("monitoring incidents: tenants unavailable: " + e.Error())
		}
		r.releaseWindows(task, log)
		for _, tenant := range tenants {
			if c, l, e := r.MonitoringIncidents(task, tenant); e != nil {
				log("monitoring incidents failed: " + e.Error())
			} else if c+l > 0 {
				log("monitoring incidents: created " + strconv.Itoa(c) + ", linked " + strconv.Itoa(l))
			}
		}
		done()
	}
}

// releaseWindows — окна обслуживания закончились или сняты: открытые тревоги под ними перестают быть подавленными.
func (r *Registry) releaseWindows(ctx context.Context, log func(string)) {
	var tenants []string
	rows, e := r.Pool.Query(ctx, "SELECT DISTINCT tenant_id::text FROM monitoring.alarms WHERE state='open' AND window_maintenance")
	if e == nil {
		for rows.Next() {
			var x string
			if e = rows.Scan(&x); e != nil {
				break
			}
			tenants = append(tenants, x)
		}
		rows.Close()
	}
	if e != nil {
		log("monitoring windows: tenants unavailable: " + e.Error())
		return
	}
	for _, tenant := range tenants {
		tx, e := r.Pool.Begin(ctx)
		if e != nil {
			log("monitoring windows failed: " + e.Error())
			return
		}
		n, e := r.Monitoring.ReleaseWindows(ctx, tx, tenant)
		if e == nil {
			e = tx.Commit(ctx)
		}
		tx.Rollback(ctx)
		if e != nil {
			log("monitoring windows failed: " + e.Error())
		} else if n > 0 {
			log("monitoring windows: released " + strconv.Itoa(n))
		}
	}
}

// monitoringOpen — фильтр открытых тревог одного хоста (для карточек инфраструктуры).
func monitoringOpen(asset string) monitoring.AlarmFilter {
	return monitoring.AlarmFilter{State: "open", Asset: asset, Limit: 20}
}
