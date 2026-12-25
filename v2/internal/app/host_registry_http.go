package app

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C53.04 — плотный реестр хостов: страница (фильтры, сортировка, 100/250/500), счётчики, дерево группировки,
// выгрузка CSV по фильтру, массовые «назначить ответственного» и «собрать сейчас» (по выбору или по фильтру).

type HostRegistryPage struct {
	Items    []cmdb.HostRegistryRow `json:"items"`
	Total    int                    `json:"total"`
	Offset   int                    `json:"offset"`
	Limit    int                    `json:"limit"`
	Counters cmdb.HostCounters      `json:"counters"`
}

type HostTree struct {
	By    string              `json:"by"`
	Nodes []cmdb.HostTreeNode `json:"nodes"`
}

// HostBulkRequest — выбор хостов: явный список (до 1000) или фильтр реестра (берутся первые 1000 по имени).
type HostBulkRequest struct {
	AssetUIDs []string          `json:"asset_uids,omitempty"`
	Filter    map[string]string `json:"filter,omitempty"`
	Role      string            `json:"role,omitempty"`
	Subject   string            `json:"subject_id,omitempty"`
}

type HostBulkResult struct {
	Hosts     int `json:"hosts"`
	Applied   int `json:"applied"`
	Unchanged int `json:"unchanged"`
	Requested int `json:"requested"`
	Agents    int `json:"agents"`
	NoTarget  int `json:"no_target"`
}

const hostBulkMax = 1000

var hostFilterKeys = []string{"q", "site", "segment", "class", "os_family", "os", "owner", "team", "system", "component", "freshness", "label", "alarm", "asset", "fields"}

// fieldsOf — фильтр по полям актива: JSON {field_id: значение}; негодный — заведомо неверный ключ (422), а не «без фильтра».
func fieldsOf(raw string) map[string]string {
	if raw == "" {
		return nil
	}
	out := map[string]string{}
	if json.Unmarshal([]byte(raw), &out) != nil {
		return map[string]string{"": ""}
	}
	return out
}

func hostFilterOf(get func(string) string) cmdb.HostFilter {
	return cmdb.HostFilter{Query: strings.TrimSpace(get("q")), Site: get("site"), Segment: get("segment"), Class: get("class"), OSFamily: get("os_family"), OS: get("os"),
		Owner: get("owner"), Team: get("team"), System: get("system"), Component: get("component"), Freshness: get("freshness"), Label: get("label"), Alarm: get("alarm"), Assets: get("asset"), Fields: fieldsOf(get("fields"))}
}

func (r *Registry) HostRegistry(ctx context.Context, id accessport.Identity, f cmdb.HostFilter) (HostRegistryPage, error) {
	out := HostRegistryPage{Items: []cmdb.HostRegistryRow{}, Offset: f.Offset, Limit: f.Limit}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	if out.Items, out.Total, e = r.CMDB.HostRegistryPage(ctx, tx, id.TenantID, f); e != nil {
		return out, e
	}
	uids := make([]string, len(out.Items))
	for i, x := range out.Items {
		uids[i] = x.AssetUID
	}
	labels, e := r.CMDB.ObjectLabels(ctx, tx, id.TenantID, "host", uids)
	if e != nil {
		return out, e
	}
	platforms, e := r.CMDB.AssetPlatformSystems(ctx, tx, id.TenantID, uids)
	if e != nil {
		return out, e
	}
	now := time.Now()
	states, e := r.Monitoring.HostStates(ctx, tx, id.TenantID, uids, now)
	if e != nil {
		return out, e
	}
	for i := range out.Items {
		if st, ok := states[out.Items[i].AssetUID]; ok {
			m := &cmdb.HostMonitor{}
			if st.Metric != "" && st.OpenedAt != nil {
				m.Alarm = &cmdb.HostMonitorAlarm{Metric: st.Metric, Label: st.Label, Severity: st.Severity, Value: st.Value, OpenedAt: st.OpenedAt.UTC()}
			}
			if st.WindowKind != "" && st.WindowUntil != nil {
				m.Window = &cmdb.HostMonitorWindow{Kind: st.WindowKind, Until: st.WindowUntil.UTC()}
			}
			out.Items[i].Monitor = m
		}
		out.Items[i].OSSupport = osSupport(out.Items[i].OS, now)
		out.Items[i].Labels = labels[out.Items[i].AssetUID]
		out.Items[i].Platforms = platforms[out.Items[i].AssetUID]
		if out.Items[i].Platforms == nil {
			out.Items[i].Platforms = []cmdb.PlatformRef{}
		}
	}
	if out.Limit != 250 && out.Limit != 500 {
		out.Limit = 100
	}
	if out.Counters, e = r.CMDB.HostRegistryCounters(ctx, tx, id.TenantID); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

func (r *Registry) HostRegistryTree(ctx context.Context, id accessport.Identity, by string) (HostTree, error) {
	out := HostTree{By: by}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	if out.Nodes, e = r.CMDB.HostRegistryTree(ctx, tx, id.TenantID, by); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

// hostBulkUIDs — хосты массовой операции: явный список (проверенные UUID) или фильтр реестра.
func (r *Registry) hostBulkUIDs(ctx context.Context, id accessport.Identity, req HostBulkRequest) ([]string, error) {
	if len(req.AssetUIDs) > 0 {
		if len(req.AssetUIDs) > hostBulkMax || req.Filter != nil {
			return nil, domain.Invalid
		}
		seen := map[string]bool{}
		out := []string{}
		for _, u := range req.AssetUIDs {
			if !identifier.Valid(u) {
				return nil, domain.Invalid
			}
			if !seen[u] {
				seen[u] = true
				out = append(out, u)
			}
		}
		return out, nil
	}
	if req.Filter == nil {
		return nil, domain.Invalid
	}
	for k := range req.Filter {
		known := false
		for _, x := range hostFilterKeys {
			known = known || x == k
		}
		if !known {
			return nil, domain.Invalid
		}
	}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	uids, e := r.CMDB.HostRegistryUIDs(ctx, tx, id.TenantID, hostFilterOf(func(k string) string { return req.Filter[k] }), hostBulkMax)
	if e != nil {
		return nil, e
	}
	return uids, tx.Commit(ctx)
}

// HostBulkAssign — назначить роль выбранным хостам по их текущим версиям (пачками по 200, как массовое назначение).
func (r *Registry) HostBulkAssign(ctx context.Context, id accessport.Identity, req HostBulkRequest) (HostBulkResult, error) {
	out := HostBulkResult{}
	uids, e := r.hostBulkUIDs(ctx, id, req)
	if e != nil {
		return out, e
	}
	out.Hosts = len(uids)
	for i := 0; i < len(uids); i += 200 {
		batch := uids[i:min(i+200, len(uids))]
		tx, e := r.readTx(ctx, id)
		if e != nil {
			return out, e
		}
		_, versions, e := r.Assets.GetMany(ctx, tx, id.TenantID, batch)
		tx.Rollback(ctx)
		if e != nil {
			return out, e
		}
		items := []BulkItem{}
		for _, u := range batch {
			if v, ok := versions[u]; ok {
				items = append(items, BulkItem{Asset: u, ExpectedVersion: v})
			}
		}
		if len(items) == 0 {
			continue
		}
		res, e := r.BulkAssign(ctx, id, BulkAssignRequest{Role: req.Role, Subject: req.Subject, Items: items})
		if e != nil {
			return out, e
		}
		out.Applied += res.Applied
		out.Unchanged += res.Unchanged
		_ = r.RefreshHostRegistry(ctx, id.TenantID, batch)
	}
	return out, nil
}

// HostBulkCollect — запросить внеочередной сбор у целей выбранных хостов.
func (r *Registry) HostBulkCollect(ctx context.Context, id accessport.Identity, req HostBulkRequest) (HostBulkResult, error) {
	out := HostBulkResult{}
	uids, e := r.hostBulkUIDs(ctx, id, req)
	if e != nil {
		return out, e
	}
	out.Hosts = len(uids)
	for _, u := range uids {
		res, e := r.RSMCollect(ctx, id, "asset", u)
		if e != nil {
			return out, e
		}
		out.Requested += res.Requested + res.Recent
		out.Agents += res.Agents
		out.NoTarget += res.NoTarget
	}
	return out, nil
}

// HostRegistryCSV — выгрузка по фильтру (до 100 тыс. строк) с BOM и «;» для Excel.
func (r *Registry) HostRegistryCSV(ctx context.Context, id accessport.Identity, f cmdb.HostFilter, w http.ResponseWriter) error {
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Disposition", `attachment; filename="hosts.csv"`)
	fields, e := r.csvFields(ctx, tx, id.TenantID)
	if e != nil {
		return e
	}
	_, _ = w.Write([]byte("\ufeff"))
	c := csv.NewWriter(w)
	c.Comma = ';'
	head := []string{"Имя", "IP", "ОС", "Тип", "Площадка", "Сегмент", "Актуальность", "Разделы", "Источники", "Ответственный", "Команда", "Система", "Компонент", "Последний сбор", "asset_uid"}
	for _, f := range fields {
		head = append(head, csvCell(f.Name))
	}
	_ = c.Write(head)
	f.Limit = 500
	for f.Offset = 0; f.Offset < 100000; f.Offset += 500 {
		rows, _, e := r.CMDB.HostRegistryPage(ctx, tx, id.TenantID, f)
		if e != nil {
			return e
		}
		values := map[string][]cmdb.FieldValue{}
		if len(fields) > 0 {
			uids := make([]string, len(rows))
			for i, x := range rows {
				uids[i] = x.AssetUID
			}
			if values, e = r.CMDB.ObjectFields(ctx, tx, id.TenantID, "host", uids); e != nil {
				return e
			}
		}
		for _, x := range rows {
			last := ""
			if x.LastInventory != nil {
				last = x.LastInventory.UTC().Format(time.RFC3339)
			}
			row := []string{x.Name, x.IP, x.OS, x.Class, x.SiteName, x.Segment, x.Freshness, strconv.Itoa(x.SectionsOK) + "/" + strconv.Itoa(x.SectionsTotal), strings.Join(x.Sources, ","), x.Accountable, x.Team, x.System, x.Component, last, x.AssetUID}
			for _, v := range values[x.AssetUID] {
				if v.InFilters {
					row = append(row, csvCell(v.Name))
				}
			}
			_ = c.Write(row)
		}
		if len(rows) < 500 {
			break
		}
	}
	c.Flush()
	return tx.Commit(ctx)
}

func (r *Registry) hostRegistryHandlers(h map[string]rsmRoute) {
	read := func(fn func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity)) rsmRoute {
		return rsmRoute{"assets:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			fn(w, req, ctx, id)
		})}
	}
	reply := func(w http.ResponseWriter, req *http.Request, out any, e error) {
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, out)
	}
	filter := func(w http.ResponseWriter, req *http.Request, extra ...string) (cmdb.HostFilter, url.Values, bool) {
		q, ok := queryOnly(w, req, append(append([]string{}, hostFilterKeys...), extra...)...)
		if !ok {
			return cmdb.HostFilter{}, nil, false
		}
		return hostFilterOf(q.Get), q, true
	}
	h["GET /api/v1/hosts"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		f, q, ok := filter(w, req, "sort", "dir", "offset", "limit")
		if !ok {
			return
		}
		var e error
		if v := q.Get("offset"); v != "" {
			if f.Offset, e = strconv.Atoi(v); e != nil {
				cmdbError(w, req, domain.Invalid)
				return
			}
		}
		if v := q.Get("limit"); v != "" {
			if f.Limit, e = strconv.Atoi(v); e != nil || (f.Limit != 100 && f.Limit != 250 && f.Limit != 500) {
				cmdbError(w, req, domain.Invalid)
				return
			}
		}
		f.Sort, f.Desc = q.Get("sort"), q.Get("dir") == "desc"
		if d := q.Get("dir"); d != "" && d != "asc" && d != "desc" {
			cmdbError(w, req, domain.Invalid)
			return
		}
		out, e := r.HostRegistry(ctx, id, f)
		reply(w, req, out, e)
	})
	// итоговый макет 19: значения поля для панели «+ Фильтр» с числом хостов по остальным фильтрам
	h["GET /api/v1/hosts/facets"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		f, q, ok := filter(w, req, "field")
		if !ok {
			return
		}
		tx, e := r.readTx(ctx, id)
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		defer tx.Rollback(ctx)
		items, e := r.CMDB.HostRegistryFacet(ctx, tx, id.TenantID, f, q.Get("field"))
		reply(w, req, map[string]any{"field": q.Get("field"), "items": items}, e)
	})
	// итоговый макет 20: «Хосты → Покрытие»
	h["GET /api/v1/hosts/coverage"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		f, q, ok := filter(w, req, "gap", "offset")
		if !ok {
			return
		}
		offset := 0
		if v := q.Get("offset"); v != "" {
			var e error
			if offset, e = strconv.Atoi(v); e != nil {
				cmdbError(w, req, domain.Invalid)
				return
			}
		}
		out, e := r.HostCoverage(ctx, id, f, q.Get("gap"), offset)
		reply(w, req, out, e)
	})
	// итоговые макеты 22–23: «Хосты → Поддержка»
	h["GET /api/v1/hosts/support"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		q, ok := queryOnly(w, req, "q", "state", "offset")
		if !ok {
			return
		}
		offset := 0
		if v := q.Get("offset"); v != "" {
			var e error
			if offset, e = strconv.Atoi(v); e != nil {
				cmdbError(w, req, domain.Invalid)
				return
			}
		}
		out, e := r.HostSupport(ctx, id, q.Get("q"), q.Get("state"), offset)
		reply(w, req, out, e)
	})
	h["GET /api/v1/hosts/tree"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		q, ok := queryOnly(w, req, "by")
		if !ok {
			return
		}
		out, e := r.HostRegistryTree(ctx, id, q.Get("by"))
		reply(w, req, out, e)
	})
	h["GET /api/v1/hosts.csv"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		f, q, ok := filter(w, req, "sort", "dir")
		if !ok {
			return
		}
		f.Sort, f.Desc = q.Get("sort"), q.Get("dir") == "desc"
		if e := r.HostRegistryCSV(ctx, id, f, w); e != nil {
			cmdbError(w, req, e)
		}
	})
	write := func(permission string, fn func(ctx context.Context, id accessport.Identity, body HostBulkRequest) (HostBulkResult, error)) rsmRoute {
		return rsmRoute{permission, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body HostBulkRequest
			if !readOperationBody(w, req, &body) {
				return
			}
			ctx, cancel, id := cmdbContext(req)
			defer cancel()
			out, e := fn(ctx, id, body)
			reply(w, req, out, e)
		})}
	}
	h["GET /api/v1/rsm/health/sites"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		out, e := r.RSMSiteHealth(ctx, id)
		reply(w, req, out, e)
	})
	// итоговый макет 57: сводка выбранного узла дерева «Состояния»
	h["GET /api/v1/rsm/summary"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		q, ok := queryOnly(w, req, "kind", "id", "site")
		if !ok {
			return
		}
		out, e := r.RSMNodeSummary(ctx, id, q.Get("kind"), q.Get("id"), q.Get("site"))
		reply(w, req, out, e)
	})
	// C58.12 (макет 31): основной пользователь хоста — входы за 30 дн, «Закрепить вручную» и снятие закрепления
	h["GET /api/v1/hosts/{asset_uid}/main-user"] = read(func(w http.ResponseWriter, req *http.Request, ctx context.Context, id accessport.Identity) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		out, e := r.HostMainUser(ctx, id, req.PathValue("asset_uid"))
		reply(w, req, out, e)
	})
	h["PUT /api/v1/hosts/{asset_uid}/main-user"] = rsmRoute{"assets:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var body struct {
			Subject string `json:"subject_id"`
		}
		if !readOperationBody(w, req, &body) {
			return
		}
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		if body.Subject == "" {
			access.APIError(w, 400, "INVALID_BODY")
			return
		}
		out, e := r.PinHostMainUser(ctx, id, req.PathValue("asset_uid"), body.Subject)
		reply(w, req, out, e)
	})}
	h["DELETE /api/v1/hosts/{asset_uid}/main-user"] = rsmRoute{"assets:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		out, e := r.PinHostMainUser(ctx, id, req.PathValue("asset_uid"), "")
		reply(w, req, out, e)
	})}
	h["POST /api/v1/hosts/assign"] = write("assets:write", r.HostBulkAssign)
	h["POST /api/v1/hosts/collect"] = write("assets:write", r.HostBulkCollect)
}

// RSMSiteHealth — разрез «Здоровья» по площадкам (C53.06): цвета хостов площадки и системы, чьи хосты на ней.
type RSMSiteSystem struct {
	UID         string `json:"service_uid"`
	Name        string `json:"name"`
	Criticality string `json:"criticality"`
	Hosts       int    `json:"hosts"`
	Green       int    `json:"green"`
	Yellow      int    `json:"yellow"`
	Red         int    `json:"red"`
	Grey        int    `json:"grey"`
}

type RSMSiteHealth struct {
	SiteID  string          `json:"site_id"`
	Name    string          `json:"name"`
	Hosts   int             `json:"hosts"`
	Green   int             `json:"green"`
	Yellow  int             `json:"yellow"`
	Red     int             `json:"red"`
	Grey    int             `json:"grey"`
	Systems []RSMSiteSystem `json:"systems"`
}

type RSMSiteHealthList struct {
	Items []RSMSiteHealth `json:"items"`
}

func (r *Registry) RSMSiteHealth(ctx context.Context, id accessport.Identity) (RSMSiteHealthList, error) {
	out := RSMSiteHealthList{Items: []RSMSiteHealth{}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	// все площадки, в т. ч. без коллектора и хостов (пользователь 16.12: «новая площадка всё равно должна появиться»)
	rows, e := tx.Query(ctx, `SELECT st.site_id::text,st.name,count(a.asset_uid),count(a.asset_uid) FILTER (WHERE COALESCE(hs.color,'grey')='green'),count(a.asset_uid) FILTER (WHERE hs.color='yellow'),count(a.asset_uid) FILTER (WHERE hs.color='red'),count(a.asset_uid) FILTER (WHERE COALESCE(hs.color,'grey')='grey')
FROM scope.sites st LEFT JOIN assets.assets a ON a.tenant_id=st.tenant_id AND a.site_id=st.site_id AND a.merged_into IS NULL AND a.retired_at IS NULL
LEFT JOIN cmdb.host_states hs ON hs.tenant_id=a.tenant_id AND hs.asset_uid=a.asset_uid
WHERE st.tenant_id=$1 GROUP BY 1,2 ORDER BY count(a.asset_uid) FILTER (WHERE hs.color='red') DESC,2`, id.TenantID)
	if e != nil {
		return out, e
	}
	index := map[string]int{}
	for rows.Next() {
		var s RSMSiteHealth
		if e = rows.Scan(&s.SiteID, &s.Name, &s.Hosts, &s.Green, &s.Yellow, &s.Red, &s.Grey); e != nil {
			rows.Close()
			return out, e
		}
		s.Systems = []RSMSiteSystem{}
		index[s.SiteID] = len(out.Items)
		out.Items = append(out.Items, s)
	}
	rows.Close()
	rows, e = tx.Query(ctx, `SELECT a.site_id::text,s.service_uid::text,s.name,s.criticality,count(DISTINCT a.asset_uid),count(DISTINCT a.asset_uid) FILTER (WHERE COALESCE(hs.color,'grey')='green'),
count(DISTINCT a.asset_uid) FILTER (WHERE hs.color='yellow'),count(DISTINCT a.asset_uid) FILTER (WHERE hs.color='red'),count(DISTINCT a.asset_uid) FILTER (WHERE COALESCE(hs.color,'grey')='grey')
FROM cmdb.bindings b JOIN cmdb.components c ON c.tenant_id=b.tenant_id AND c.component_id=b.component_id AND c.retired_at IS NULL
JOIN cmdb.environments e ON e.tenant_id=c.tenant_id AND e.environment_id=c.environment_id AND e.retired_at IS NULL
JOIN cmdb.services s ON s.tenant_id=e.tenant_id AND s.service_uid=e.service_uid AND s.retired_at IS NULL
JOIN assets.assets a ON a.tenant_id=b.tenant_id AND a.asset_uid=b.asset_uid AND a.merged_into IS NULL AND a.retired_at IS NULL
LEFT JOIN cmdb.host_states hs ON hs.tenant_id=a.tenant_id AND hs.asset_uid=a.asset_uid
WHERE b.tenant_id=$1 AND NOT EXISTS(SELECT 1 FROM cmdb.platform_instances pi WHERE pi.tenant_id=s.tenant_id AND pi.service_uid=s.service_uid) AND b.valid_to IS NULL AND b.status='active' GROUP BY 1,2,3,4 ORDER BY 8 DESC,7 DESC,3`, id.TenantID)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var site string
		var x RSMSiteSystem
		if e = rows.Scan(&site, &x.UID, &x.Name, &x.Criticality, &x.Hosts, &x.Green, &x.Yellow, &x.Red, &x.Grey); e != nil {
			return out, e
		}
		if i, ok := index[site]; ok {
			out.Items[i].Systems = append(out.Items[i].Systems, x)
		}
	}
	if e = rows.Err(); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}
