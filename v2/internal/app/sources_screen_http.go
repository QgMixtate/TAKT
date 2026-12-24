package app

// 16.12 (макеты 45–46, приняты пользователем): «Источники → Источники». Список коллекторов, агентов и носителей
// автономного аудита по всей организации (не по странице): имя, вид, площадка, последняя связь, последний сбор;
// сводка сверху, фильтры и сортировка на сервере. Панель источника и окно «Удалить коллектор» берут сводку
// одного источника: цели сбора, сегменты, хосты и сколько из них видно только через него.
// Записи целей сбора (агент с acquisition ssh/winrm) здесь не показываются — они во вкладке «Цели сбора».
// Версия — как источник сам сообщает её в User-Agent heartbeat (№193, C03 не меняется); старые сборки — null.

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

type SourceScreenTotals struct {
	All              int `json:"all"`
	Collectors       int `json:"collectors"`
	CollectorsSilent int `json:"collectors_silent"`
	Agents           int `json:"agents"`
	AgentsSilent     int `json:"agents_silent"`
	Portable         int `json:"portable"`
	Disabled         int `json:"disabled"`
}

type SourceScreenRow struct {
	SourceID      string     `json:"source_id"`
	Kind          string     `json:"source_kind"`
	Name          string     `json:"name"`
	SiteID        string     `json:"site_id"`
	SiteName      string     `json:"site_name"`
	State         string     `json:"state"`
	Link          string     `json:"link"`
	LastContactAt *time.Time `json:"last_contact_at"`
	LastCollectAt *time.Time `json:"last_collect_at"`
	Targets       int        `json:"targets"`
	Hosts         int        `json:"hosts"`
	Version       *string    `json:"version"`
}

type SourceScreenPage struct {
	Totals SourceScreenTotals `json:"totals"`
	Total  int                `json:"total"`
	Items  []SourceScreenRow  `json:"items"`
}

type SourceSummary struct {
	SourceScreenRow
	Segments    []string `json:"segments"`
	SoleHosts   int      `json:"sole_hosts"`
	TargetError int      `json:"target_errors"`
}

// связь: коллектор молчит больше часа, агент — больше суток; носитель на связь не выходит (пакеты загружаются)
var sourceScreenBase = `WITH b0 AS (SELECT s.*,` + sources.ContactSQL("s") + ` AS contact_at FROM sources.sources s WHERE s.tenant_id=$1),
b AS (SELECT s.tenant_id,s.source_id,s.source_kind,s.site_id,s.state,s.contact_at AS last_contact_at,s.reported_version,
 -- №193: сбор профиля 1.2 отмечается в inventory_progress (по поколению), а не в sources.sources
 GREATEST(s.last_successful_inventory_at,(SELECT max(p.last_successful_inventory_at) FROM sources.inventory_progress p WHERE p.tenant_id=s.tenant_id AND p.source_id=s.source_id)) AS last_successful_inventory_at,COALESCE(st.name,'') AS site_name,
 CASE WHEN s.state IN ('disabled','revoked') THEN 'off' WHEN s.source_kind='portable' THEN 'upload'
  WHEN s.state='pending' THEN 'pending'
  WHEN s.contact_at IS NULL OR s.contact_at < now()-CASE WHEN s.source_kind='collector' THEN interval '1 hour' ELSE interval '24 hours' END THEN 'silent'
  ELSE 'online' END AS link,
 COALESCE((SELECT u.hostname FROM sources.registration_uses u WHERE u.tenant_id=s.tenant_id AND u.source_id=s.source_id ORDER BY u.registered_at DESC LIMIT 1),
  (SELECT i.normalized_value FROM assets.source_records r JOIN assets.asset_identifiers i ON i.tenant_id=r.tenant_id AND i.asset_uid=r.asset_uid AND i.kind='hostname' AND i.valid_to IS NULL
   WHERE r.tenant_id=s.tenant_id AND r.source_id=s.source_id AND s.source_kind='agent' ORDER BY i.normalized_value LIMIT 1),
  CASE s.source_kind WHEN 'collector' THEN 'коллектор ' WHEN 'agent' THEN 'агент ' ELSE 'носитель ' END||left(s.source_id::text,8)) AS name
FROM b0 s LEFT JOIN scope.sites st ON st.tenant_id=s.tenant_id AND st.site_id=s.site_id
WHERE s.tenant_id=$1 AND s.removed_at IS NULL
 AND NOT EXISTS (SELECT 1 FROM sources.agents a WHERE a.tenant_id=s.tenant_id AND a.source_id=s.source_id AND a.acquisition<>'agent'))`

type sourceScreenQuery struct {
	Q, Kind, Link, Site, Sort string
	Desc                      bool
	Offset, Limit             int
}

func (r *Registry) SourcesScreen(ctx context.Context, id accessport.Identity, q sourceScreenQuery) (SourceScreenPage, error) {
	out := SourceScreenPage{Items: []SourceScreenRow{}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	t := &out.Totals
	if e = tx.QueryRow(ctx, sourceScreenBase+` SELECT count(*),count(*) FILTER (WHERE source_kind='collector'),count(*) FILTER (WHERE source_kind='collector' AND link='silent'),
 count(*) FILTER (WHERE source_kind='agent'),count(*) FILTER (WHERE source_kind='agent' AND link='silent'),count(*) FILTER (WHERE source_kind='portable'),count(*) FILTER (WHERE link='off') FROM b`, id.TenantID).
		Scan(&t.All, &t.Collectors, &t.CollectorsSilent, &t.Agents, &t.AgentsSilent, &t.Portable, &t.Disabled); e != nil {
		return out, e
	}
	order := map[string]string{"name": "lower(name)", "kind": "source_kind", "site": "lower(site_name)", "last_contact": "last_contact_at", "last_collect": "last_collect"}[q.Sort]
	if order == "" {
		order = "last_contact_at"
	}
	dir := " ASC NULLS FIRST"
	if q.Desc {
		dir = " DESC NULLS LAST"
	}
	rows, e := tx.Query(ctx, sourceScreenBase+`, f AS (SELECT b.*,
 CASE WHEN source_kind='collector' THEN COALESCE((SELECT max(t.last_collected_at) FROM sources.remote_targets t WHERE t.tenant_id=b.tenant_id AND t.collector_id=b.source_id),last_successful_inventory_at)
  WHEN source_kind='portable' THEN COALESCE(last_successful_inventory_at,(SELECT max(o.collected_at) FROM inventory.observations o WHERE o.tenant_id=b.tenant_id AND o.source_id=b.source_id))
  ELSE last_successful_inventory_at END AS last_collect,
 count(*) OVER () AS total
FROM b WHERE ($2='' OR source_kind=$2) AND ($3='' OR link=$3) AND ($4='' OR site_id::text=$4)
 AND ($5='' OR strpos(lower(name),$5)>0 OR strpos(lower(site_name),$5)>0 OR strpos(source_id::text,$5)>0)
ORDER BY `+order+dir+`,lower(name),source_id OFFSET $6 LIMIT $7)
SELECT f.source_id::text,f.source_kind,f.name,f.site_id::text,f.site_name,f.state,f.link,f.last_contact_at,f.last_collect,f.reported_version,
 (SELECT count(*) FROM sources.remote_targets t WHERE t.tenant_id=f.tenant_id AND t.collector_id=f.source_id)::int,
 (SELECT count(DISTINCT r.asset_uid) FROM assets.source_records r WHERE r.tenant_id=f.tenant_id AND r.source_id=f.source_id AND r.asset_uid IS NOT NULL)::int,
 f.total::int FROM f ORDER BY `+strings.ReplaceAll(order, "last_collect", "f.last_collect")+dir+`,lower(f.name),f.source_id`,
		id.TenantID, q.Kind, q.Link, q.Site, strings.ToLower(strings.TrimSpace(q.Q)), q.Offset, q.Limit)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var x SourceScreenRow
		if e = rows.Scan(&x.SourceID, &x.Kind, &x.Name, &x.SiteID, &x.SiteName, &x.State, &x.Link, &x.LastContactAt, &x.LastCollectAt, &x.Version, &x.Targets, &x.Hosts, &out.Total); e != nil {
			return out, e
		}
		x.LastContactAt, x.LastCollectAt = utcPtr(x.LastContactAt), utcPtr(x.LastCollectAt)
		out.Items = append(out.Items, x)
	}
	return out, rows.Err()
}

func utcPtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC()
	return &u
}

// SourceSummary — панель источника и окно удаления: что остановится и какие хосты останутся без источника.
func (r *Registry) SourceSummary(ctx context.Context, id accessport.Identity, source string) (SourceSummary, error) {
	var out SourceSummary
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	e = tx.QueryRow(ctx, sourceScreenBase+`
SELECT b.source_id::text,b.source_kind,b.name,b.site_id::text,b.site_name,b.state,b.link,b.last_contact_at,b.reported_version,
 CASE WHEN b.source_kind='collector' THEN COALESCE((SELECT max(t.last_collected_at) FROM sources.remote_targets t WHERE t.tenant_id=b.tenant_id AND t.collector_id=b.source_id),b.last_successful_inventory_at)
  WHEN b.source_kind='portable' THEN COALESCE(b.last_successful_inventory_at,(SELECT max(o.collected_at) FROM inventory.observations o WHERE o.tenant_id=b.tenant_id AND o.source_id=b.source_id))
  ELSE b.last_successful_inventory_at END,
 (SELECT count(*) FROM sources.remote_targets t WHERE t.tenant_id=b.tenant_id AND t.collector_id=b.source_id)::int,
 (SELECT count(*) FROM sources.remote_targets t WHERE t.tenant_id=b.tenant_id AND t.collector_id=b.source_id AND t.last_error IS NOT NULL AND t.state<>'disabled')::int,
 COALESCE((SELECT array_agg(n.name ORDER BY n.name) FROM sources.discovery_networks n WHERE n.tenant_id=b.tenant_id AND n.collector_id=b.source_id AND n.active),'{}')
FROM b WHERE b.source_id=$2::uuid`, id.TenantID, source).Scan(&out.SourceID, &out.Kind, &out.Name, &out.SiteID, &out.SiteName, &out.State, &out.Link, &out.LastContactAt, &out.Version, &out.LastCollectAt, &out.Targets, &out.TargetError, &out.Segments)
	if e == pgx.ErrNoRows {
		return out, domain.NotFound
	}
	if e != nil {
		return out, e
	}
	out.LastContactAt, out.LastCollectAt = utcPtr(out.LastContactAt), utcPtr(out.LastCollectAt)
	// хосты источника: его записи и, у коллектора, записи его целей сбора; «только от него» — у хоста нет записей
	// других действующих источников
	e = tx.QueryRow(ctx, `WITH mine AS (SELECT $2::uuid AS sid UNION SELECT t.agent_source_id FROM sources.remote_targets t WHERE t.tenant_id=$1 AND t.collector_id=$2::uuid AND t.agent_source_id IS NOT NULL),
h AS (SELECT DISTINCT r.asset_uid FROM assets.source_records r JOIN mine m ON m.sid=r.source_id JOIN assets.assets a ON a.tenant_id=r.tenant_id AND a.asset_uid=r.asset_uid AND a.retired_at IS NULL WHERE r.tenant_id=$1)
SELECT (SELECT count(*) FROM h)::int,
 (SELECT count(*) FROM h WHERE NOT EXISTS (SELECT 1 FROM assets.source_records o JOIN sources.sources s ON s.tenant_id=o.tenant_id AND s.source_id=o.source_id AND s.state='active' AND s.removed_at IS NULL
   WHERE o.tenant_id=$1 AND o.asset_uid=h.asset_uid AND o.source_id NOT IN (SELECT sid FROM mine)))::int`, id.TenantID, source).Scan(&out.Hosts, &out.SoleHosts)
	return out, e
}

func (r *Registry) sourceScreenHandlers(h map[string]rsmRoute) {
	h["GET /api/v1/sources/screen"] = rsmRoute{"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		v, ok := queryOnly(w, req, "q", "kind", "link", "site", "sort", "order", "offset", "limit")
		if !ok {
			return
		}
		q := sourceScreenQuery{Q: v.Get("q"), Kind: v.Get("kind"), Link: v.Get("link"), Site: v.Get("site"), Sort: v.Get("sort"), Desc: v.Get("order") == "desc", Limit: 50}
		kinds := map[string]bool{"": true, "collector": true, "agent": true, "portable": true}
		links := map[string]bool{"": true, "online": true, "silent": true, "off": true, "upload": true, "pending": true}
		sorts := map[string]bool{"": true, "name": true, "kind": true, "site": true, "last_contact": true, "last_collect": true}
		bad := !kinds[q.Kind] || !links[q.Link] || !sorts[q.Sort] || (q.Site != "" && !identifier.Valid(q.Site)) || len(q.Q) > 128 || (v.Get("order") != "" && v.Get("order") != "asc" && v.Get("order") != "desc")
		for k, p := range map[string]*int{"offset": &q.Offset, "limit": &q.Limit} {
			if s := v.Get(k); s != "" {
				n, err := strconv.Atoi(s)
				if err != nil || n < 0 || (k == "limit" && (n < 1 || n > 200)) || n > 10000000 {
					bad = true
				}
				*p = n
			}
		}
		if bad {
			access.APIError(w, 400, "INVALID_QUERY")
			return
		}
		if v.Get("sort") == "" && v.Get("order") == "" {
			q.Sort, q.Desc = "last_contact", true
		}
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		out, e := r.SourcesScreen(ctx, id, q)
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, out)
	})}
	h["GET /api/v1/sources/{source_id}/summary"] = rsmRoute{"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		sid := req.PathValue("source_id")
		if !identifier.Valid(sid) {
			access.APIError(w, 404, "NOT_FOUND")
			return
		}
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		out, e := r.SourceSummary(ctx, id, sid)
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, out)
	})}
}

// 16.12 (макет 47): подписи к целям сбора — имя хоста (по источнику-цели), имя учётных данных и коллектора.
// Права — sources:read: имена учёток видны и без доступа к их настройке; секреты не участвуют.
type TargetLabel struct {
	TargetID      string  `json:"target_id"`
	Host          *string `json:"host"`
	Credential    string  `json:"credential_name"`
	CollectorName string  `json:"collector_name"`
}

type TargetLabelPage struct {
	Items []TargetLabel `json:"items"`
}

func (r *Registry) TargetLabels(ctx context.Context, id accessport.Identity) (TargetLabelPage, error) {
	out := TargetLabelPage{Items: []TargetLabel{}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	rows, e := tx.Query(ctx, sourceScreenBase+`
SELECT t.target_id::text,
 COALESCE((SELECT i.normalized_value FROM assets.source_records sr JOIN assets.asset_identifiers i ON i.tenant_id=sr.tenant_id AND i.asset_uid=sr.asset_uid AND i.kind='hostname' AND i.valid_to IS NULL
  WHERE sr.tenant_id=t.tenant_id AND sr.source_id=t.agent_source_id ORDER BY i.normalized_value LIMIT 1),
  -- №197: цель платформы (vSphere/ESXi, KVM) — единственный хост снимка, иначе имя экземпляра платформы
  (SELECT CASE WHEN count(*)=1 THEN max(COALESCE(NULLIF(o.hostname,''),NULLIF(o.name,''))) END FROM cmdb.platform_instances pi JOIN cmdb.platform_objects o ON o.tenant_id=pi.tenant_id AND o.instance_id=pi.instance_id
   WHERE pi.tenant_id=t.tenant_id AND pi.target_id=t.target_id AND o.kind='host' AND o.removed_at IS NULL),
  (SELECT NULLIF(pi.name,'') FROM cmdb.platform_instances pi WHERE pi.tenant_id=t.tenant_id AND pi.target_id=t.target_id ORDER BY pi.last_snapshot_at DESC NULLS LAST LIMIT 1),
  -- хост реестра с этим адресом
  (SELECT h.name FROM assets.asset_identifiers i JOIN cmdb.host_registry h ON h.tenant_id=i.tenant_id AND h.asset_uid=i.asset_uid
   WHERE i.tenant_id=t.tenant_id AND i.kind='ipv4' AND i.valid_to IS NULL AND i.normalized_value=host(t.address) AND sources.same_place(t.tenant_id,h.site_id,t.address,t.site_id) ORDER BY h.name LIMIT 1)),
 COALESCE((SELECT c.name FROM sources.collect_credentials c WHERE c.tenant_id=t.tenant_id AND c.credential_id=t.credential_id),''),
 COALESCE((SELECT b.name FROM b WHERE b.source_id=t.collector_id),'коллектор '||left(t.collector_id::text,8))
FROM sources.remote_targets t WHERE t.tenant_id=$1 ORDER BY t.address`, id.TenantID)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var x TargetLabel
		if e := rows.Scan(&x.TargetID, &x.Host, &x.Credential, &x.CollectorName); e != nil {
			return out, e
		}
		out.Items = append(out.Items, x)
	}
	return out, rows.Err()
}

func (r *Registry) targetLabelHandlers(h map[string]rsmRoute) {
	h["GET /api/v1/sources/targets/labels"] = rsmRoute{"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		out, e := r.TargetLabels(ctx, id)
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, out)
	})}
}

// 16.12 (макет 48): сводка по учётным данным — сколько целей сбора ими пользуются, на скольких последний сбор
// завершился ошибкой, когда был последний успешный сбор и вид секрета («ключ», «пароль», «SHA/AES»). Сам секрет
// не возвращается; вид читается из хранилища и равен null, если хранилище недоступно или секрет не задан.
type CredentialStat struct {
	CredentialID string     `json:"credential_id"`
	Targets      int        `json:"targets"`
	Failing      int        `json:"failing"`
	LastOKAt     *time.Time `json:"last_ok_at"`
	SecretForm   *string    `json:"secret_form"`
}

type CredentialStatPage struct {
	Items []CredentialStat `json:"items"`
}

func secretForm(kind string, raw []byte) *string {
	var s CollectSecret
	if json.Unmarshal(raw, &s) != nil {
		return nil
	}
	v := ""
	switch {
	case s.PrivateKey != "":
		v = "ключ"
	case s.Password != "":
		v = "пароль"
	case s.AuthProtocol != "":
		v = s.AuthProtocol
		if s.PrivProtocol != "" {
			v += "/" + s.PrivProtocol
		}
	case s.AuthKey != "":
		v = "SHA"
	case s.Community != "":
		v = "SNMPv2c"
	}
	if v == "" {
		return nil
	}
	return &v
}

func (r *Registry) CredentialStats(ctx context.Context, id accessport.Identity) (CredentialStatPage, error) {
	out := CredentialStatPage{Items: []CredentialStat{}}
	tx, e := r.readTx(ctx, id)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	rows, e := tx.Query(ctx, `SELECT c.credential_id::text, c.kind,
 count(t.target_id)::int,
 count(t.target_id) FILTER (WHERE t.last_error IS NOT NULL AND t.state<>'disabled')::int,
 max(t.last_collected_at)
FROM sources.collect_credentials c LEFT JOIN sources.remote_targets t ON t.tenant_id=c.tenant_id AND t.credential_id=c.credential_id
WHERE c.tenant_id=$1 GROUP BY c.credential_id, c.kind ORDER BY c.credential_id`, id.TenantID)
	if e != nil {
		return out, e
	}
	kinds := map[string]string{}
	for rows.Next() {
		var x CredentialStat
		var kind string
		if e := rows.Scan(&x.CredentialID, &kind, &x.Targets, &x.Failing, &x.LastOKAt); e != nil {
			rows.Close()
			return out, e
		}
		kinds[x.CredentialID] = kind
		out.Items = append(out.Items, x)
	}
	rows.Close()
	if e := rows.Err(); e != nil {
		return out, e
	}
	if r.Secrets != nil {
		for i := range out.Items {
			raw, ok, e := r.Secrets.Get(ctx, id.TenantID, sources.CredentialSecretKey(out.Items[i].CredentialID))
			if e == nil && ok {
				out.Items[i].SecretForm = secretForm(kinds[out.Items[i].CredentialID], raw)
			}
		}
	}
	return out, nil
}

func (r *Registry) credentialStatHandlers(h map[string]rsmRoute) {
	h["GET /api/v1/sources/credentials/stats"] = rsmRoute{"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if _, ok := queryOnly(w, req); !ok {
			return
		}
		ctx, cancel, id := cmdbContext(req)
		defer cancel()
		out, e := r.CredentialStats(ctx, id)
		if e != nil {
			cmdbError(w, req, e)
			return
		}
		registryJSON(w, out)
	})}
}
