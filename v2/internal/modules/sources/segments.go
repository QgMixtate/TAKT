package sources

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.02 (decisions/C58-collector-discovery.md, раздел 4): сегменты площадки из отчёта сетей collector.
// Сети интерфейсов /22…/30 — сразу активный сегмент (решение пользователя 04.12, вопрос 2); loopback, link-local,
// IPv6, виртуальные интерфейсы (docker, мосты, туннели, VPN) и /31–/32 — отсекаются; шире /22 и за маршрутизатором,
// а также сеть, уже закреплённая за другим collector, — «найдены, включить?». Сканирование — только по сегментам.

// SegmentCandidate — сеть из отчёта и решение по ней.
type SegmentCandidate struct {
	CIDR      string `json:"cidr"`
	Interface string `json:"interface"`
	Via       string `json:"via"`    // шлюз маршрута (для routed)
	Decision  string `json:"-"`      // active|propose|ignore
	Reason    string `json:"reason"` // interface|routed|too_wide|loopback|link_local|ipv6|virtual_interface|point_to_point|default_route|down
}

// virtualPrefixes — имена интерфейсов контейнеров, мостов виртуализации, туннелей и VPN.
var virtualPrefixes = []string{"docker", "br-", "veth", "virbr", "vnet", "cni", "flannel", "cali", "vxlan", "weave", "kube", "tun", "tap", "wg", "ppp", "lxc", "lxd", "podman", "zt", "tailscale", "isatap", "teredo"}

func virtualInterface(i contracts.NetworkInterface) bool {
	if i.Kind == "virtual" || i.Kind == "tunnel" || i.Kind == "loopback" {
		return true
	}
	n := strings.ToLower(i.Name)
	for _, p := range virtualPrefixes {
		if strings.HasPrefix(n, p) {
			return true
		}
	}
	return n == "lo" || strings.Contains(n, "loopback") || strings.Contains(n, "vethernet") || strings.Contains(n, "virtualbox") || strings.Contains(n, "vmware")
}

// ClassifyNetworks — решения по сетям отчёта (без обращения к БД): сначала интерфейсы, затем маршруты через шлюз.
func ClassifyNetworks(r contracts.NetworksReport) []SegmentCandidate {
	out := []SegmentCandidate{}
	seen := map[string]bool{}
	add := func(c SegmentCandidate) {
		key := c.CIDR + "|" + c.Decision
		if c.Decision != "ignore" {
			key = c.CIDR
		}
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, c)
	}
	ifaces := map[string]contracts.NetworkInterface{}
	for _, i := range r.Interfaces {
		ifaces[i.Name] = i
		for _, a := range i.Addresses {
			p, e := netip.ParsePrefix(a)
			if e != nil {
				continue
			}
			c := SegmentCandidate{CIDR: p.Masked().String(), Interface: i.Name, Decision: "ignore"}
			switch {
			case !p.Addr().Is4():
				c.Reason = "ipv6"
			case p.Addr().IsLoopback():
				c.Reason = "loopback"
			case p.Addr().IsLinkLocalUnicast():
				c.Reason = "link_local"
			case virtualInterface(i):
				c.Reason = "virtual_interface"
			case !i.Up:
				c.Reason = "down"
			case p.Bits() > 30:
				c.Reason = "point_to_point"
			case p.Bits() < DiscoveryMaxPrefix:
				c.Decision, c.Reason = "propose", "too_wide"
			default:
				c.Decision, c.Reason = "active", "interface"
			}
			add(c)
		}
	}
	for _, x := range r.Routes {
		p, e := netip.ParsePrefix(x.Prefix)
		if e != nil || x.Gateway == "" {
			continue // подключённые напрямую — уже из интерфейсов
		}
		c := SegmentCandidate{CIDR: p.String(), Interface: x.Interface, Via: x.Gateway, Decision: "ignore"}
		i, known := ifaces[x.Interface]
		switch {
		case !p.Addr().Is4():
			c.Reason = "ipv6"
		case p.Bits() == 0:
			c.Reason = "default_route"
		case p.Addr().IsLoopback():
			c.Reason = "loopback"
		case p.Addr().IsLinkLocalUnicast():
			c.Reason = "link_local"
		case known && virtualInterface(i):
			c.Reason = "virtual_interface"
		case p.Bits() < 8:
			c.Reason = "too_wide"
		case p.Bits() > 30:
			c.Reason = "point_to_point"
		case p.Bits() < DiscoveryMaxPrefix:
			c.Decision, c.Reason = "propose", "too_wide"
		default:
			c.Decision, c.Reason = "propose", "routed"
		}
		add(c)
	}
	return out
}

// ApplyNetworksReport — сохранить последний отчёт collector и разложить сети на сегменты и предложения.
func (Store) ApplyNetworksReport(ctx context.Context, tx pgx.Tx, tenant, collector, site string, r contracts.NetworksReport, now time.Time) (contracts.NetworksResult, error) {
	out := contracts.NetworksResult{ReportID: r.ReportID}
	if e := lockSegments(ctx, tx, tenant); e != nil {
		return out, e
	}
	// повтор того же отчёта (или более старый) не меняет состояние
	var prevID string
	var prevAt time.Time
	e := tx.QueryRow(ctx, `SELECT report_id::text,collected_at FROM sources.collector_network_reports WHERE tenant_id=$1 AND collector_id=$2 FOR UPDATE`, tenant, collector).Scan(&prevID, &prevAt)
	if e != nil && !errors.Is(e, pgx.ErrNoRows) {
		return out, e
	}
	if e == nil && (prevID == r.ReportID || r.CollectedAt.Before(prevAt)) {
		return out, nil
	}
	list := ClassifyNetworks(r)
	ignored := []SegmentCandidate{}
	for _, c := range list {
		switch c.Decision {
		case "ignore":
			ignored = append(ignored, c)
			out.Ignored++
		case "active":
			added, e := reportedSegment(ctx, tx, tenant, collector, site, c, now)
			if e != nil {
				return out, e
			}
			if added {
				out.Active++
			} else {
				out.Proposed++
			}
		case "propose":
			if e := propose(ctx, tx, tenant, collector, site, c.CIDR, c.Reason, firstNonEmpty(c.Via, c.Interface), now); e != nil {
				return out, e
			}
			out.Proposed++
		}
	}
	ifaces, _ := json.Marshal(r.Interfaces)
	routes, _ := json.Marshal(r.Routes)
	neighbors, _ := json.Marshal(r.Neighbors)
	ign, _ := json.Marshal(ignored)
	_, e = tx.Exec(ctx, `INSERT INTO sources.collector_network_reports(tenant_id,collector_id,report_id,platform,collected_at,received_at,interfaces,routes,neighbors,ignored,os_name)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''))
ON CONFLICT (tenant_id,collector_id) DO UPDATE SET report_id=EXCLUDED.report_id,platform=EXCLUDED.platform,collected_at=EXCLUDED.collected_at,received_at=EXCLUDED.received_at,
interfaces=EXCLUDED.interfaces,routes=EXCLUDED.routes,neighbors=EXCLUDED.neighbors,ignored=EXCLUDED.ignored,os_name=EXCLUDED.os_name`,
		tenant, collector, r.ReportID, r.Platform, r.CollectedAt, now, ifaces, routes, neighbors, ign, r.OSName)
	return out, e
}

// lockSegments — сегменты организации меняются по одному (отчёты collector, решения администратора): CIDR активного
// сегмента уникален в пределах площадки (№284), а решение «свой / чужой / новый» читает и пишет несколько строк.
func lockSegments(ctx context.Context, tx pgx.Tx, tenant string) error {
	_, e := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,0))", "segments:"+tenant)
	return e
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// reportedSegment — сеть интерфейса: уже есть у этого collector — отметить, что сообщена (выключенную администратором
// не включаем); у другого collector этой площадки — предложение «передать»; иначе — новый активный сегмент. true — сегмент этого collector.
func reportedSegment(ctx context.Context, tx pgx.Tx, tenant, collector, site string, c SegmentCandidate, now time.Time) (bool, error) {
	tag, e := tx.Exec(ctx, `UPDATE sources.discovery_networks SET reported_at=$4,interface=COALESCE(interface,$5) WHERE tenant_id=$1 AND collector_id=$2 AND cidr=$3::cidr`, tenant, collector, c.CIDR, now, c.Interface)
	if e != nil {
		return false, e
	}
	if tag.RowsAffected() > 0 {
		return true, nil
	}
	var other bool
	if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.discovery_networks WHERE tenant_id=$1 AND site_id=$4 AND cidr=$2::cidr AND active AND collector_id<>$3)`, tenant, c.CIDR, collector, site).Scan(&other); e != nil {
		return false, e
	}
	if other {
		return false, propose(ctx, tx, tenant, collector, site, c.CIDR, "other_collector", c.Interface, now)
	}
	// «не включать» остаётся в силе; ждущее решения предложение больше не нужно — сеть включается сама
	var rejected bool
	if e = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.segment_proposals WHERE tenant_id=$1 AND collector_id=$2 AND cidr=$3::cidr AND state='rejected')`, tenant, collector, c.CIDR).Scan(&rejected); e != nil {
		return false, e
	}
	if rejected {
		return false, propose(ctx, tx, tenant, collector, site, c.CIDR, "other_collector", c.Interface, now)
	}
	if _, e = tx.Exec(ctx, `DELETE FROM sources.segment_proposals WHERE tenant_id=$1 AND collector_id=$2 AND cidr=$3::cidr AND state='proposed'`, tenant, collector, c.CIDR); e != nil {
		return false, e
	}
	network := identifier.New()
	if _, e = tx.Exec(ctx, `INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes,origin,interface,reported_at)
VALUES($1,$2,$3,$4,$5,$6::cidr,ARRAY['tcp','arp','icmp'],'reported',$7,$8)`, tenant, network, site, collector, c.Interface+" "+c.CIDR, c.CIDR, c.Interface, now); e != nil {
		return false, e
	}
	// №213: «установил коллектор → вижу узлы» — новый сегмент своей подсети обследуется сразу
	_, e = tx.Exec(ctx, `INSERT INTO sources.discovery_runs(tenant_id,run_id,network_id,trigger,requested_by) VALUES($1,$2,$3,'new_segment','collector')`, tenant, identifier.New(), network)
	return e == nil, e
}

// propose — «найдены, включить?»: новое предложение или отметка, что сеть снова сообщена (отклонённое остаётся отклонённым).
func propose(ctx context.Context, tx pgx.Tx, tenant, collector, site, cidr, reason, via string, now time.Time) error {
	// уже включённые части этой сети у этого collector — сообщены
	if _, e := tx.Exec(ctx, `UPDATE sources.discovery_networks SET reported_at=$4 WHERE tenant_id=$1 AND collector_id=$2 AND cidr <<= $3::cidr AND origin='reported'`, tenant, collector, cidr, now); e != nil {
		return e
	}
	_, e := tx.Exec(ctx, `INSERT INTO sources.segment_proposals(tenant_id,proposal_id,collector_id,site_id,cidr,reason,via,first_reported,last_reported)
VALUES($1,$2,$3,$4,$5::cidr,$6,$7,$8,$8)
ON CONFLICT (tenant_id,collector_id,cidr) DO UPDATE SET last_reported=EXCLUDED.last_reported,via=EXCLUDED.via,site_id=EXCLUDED.site_id,
reason=CASE WHEN sources.segment_proposals.state='proposed' THEN EXCLUDED.reason ELSE sources.segment_proposals.reason END`,
		tenant, identifier.New(), collector, site, cidr, reason, via, now)
	return e
}

// Segment — сегмент площадки (подсеть обнаружения C51 с происхождением C58) для списка с фильтрами.
type Segment struct {
	ID          string     `json:"network_id"`
	Site        string     `json:"site_id"`
	SiteName    string     `json:"site_name"`
	Collector   string     `json:"collector_id"`
	Name        string     `json:"name"`
	CIDR        string     `json:"cidr"`
	Origin      string     `json:"origin"`
	Interface   *string    `json:"interface"`
	Active      bool       `json:"active"`
	Probes      []string   `json:"probes"`
	Schedule    *int       `json:"schedule_minutes"`
	ReportedAt  *time.Time `json:"reported_at"`
	Stale       bool       `json:"stale"` // collector прислал отчёт позже и этой сети в нём не было
	Present     int        `json:"present_hosts"`
	New         int        `json:"new_hosts"` // C58.06: в сети и не разобраны (не в учёте и не игнорированы)
	Missing     int        `json:"missing_hosts"`
	LastRunAt   *time.Time `json:"last_run_at"`
	LastRunDone *string    `json:"last_run_state"`
	// C58.07 (макет 13, «Учётные данные»): способы учёток сбора, в область которых входит сегмент (ssh|winrm|snmp)
	Credentials []string  `json:"credentials"`
	AutoCollect bool      `json:"auto_collect"` // C58.15: автосбор найденных узлов
	Revision    string    `json:"revision"`
	CreatedAt   time.Time `json:"created_at"`
}

type SegmentQuery struct {
	Site, Collector, Origin, State, Q string
	Credential                        string // ssh|winrm|snmp — есть учётка этого способа; none — нет ни одной
	Stale                             bool
	Sort                              string // name|cidr|site|origin|reported_at|created_at|present_hosts|last_run_at
	Desc                              bool
	Offset, Limit                     int
}

var segmentSorts = map[string]bool{"": true, "name": true, "cidr": true, "site": true, "origin": true, "reported_at": true, "created_at": true, "present_hosts": true, "new_hosts": true, "last_run_at": true}

// ValidSegmentQuery — известные значения фильтров.
func ValidSegmentQuery(q SegmentQuery) bool {
	return segmentSorts[q.Sort] && (q.Site == "" || identifier.Valid(q.Site)) && (q.Collector == "" || identifier.Valid(q.Collector)) &&
		(q.Origin == "" || q.Origin == "manual" || q.Origin == "reported") &&
		(q.Credential == "" || q.Credential == "ssh" || q.Credential == "winrm" || q.Credential == "snmp" || q.Credential == "none") && (q.State == "" || q.State == "active" || q.State == "inactive") &&
		len(q.Q) <= 128 && q.Offset >= 0 && q.Limit >= 1 && q.Limit <= 500
}

// Segments — сегменты с фильтрами: q — часть имени, адрес внутри сегмента (10.0.0.5) или подсеть (10.0.0.0/16 —
// сегменты внутри неё). Сортировка и страницы — в SQL (сегментов может быть тысячи).
func (Store) Segments(ctx context.Context, tx pgx.Tx, tenant string, q SegmentQuery) ([]Segment, int, error) {
	ip, net := "", ""
	if a, e := netip.ParseAddr(strings.TrimSpace(q.Q)); e == nil && a.Is4() {
		ip = a.String()
	} else if p, e := netip.ParsePrefix(strings.TrimSpace(q.Q)); e == nil && p.Addr().Is4() {
		net = p.Masked().String()
	}
	text := ""
	if ip == "" && net == "" {
		text = strings.ToLower(strings.TrimSpace(q.Q))
	}
	rows, e := tx.Query(ctx, `WITH s AS (
SELECT n.network_id::text AS id,n.site_id::text AS site,COALESCE(st.name,'') AS site_name,n.collector_id::text AS collector,n.name,n.cidr,host(n.cidr)||'/'||masklen(n.cidr) AS cidr_text,
 n.origin,n.interface,n.active,n.probes,n.schedule_minutes,n.reported_at,n.auto_collect,
 (n.origin='reported' AND r.collected_at IS NOT NULL AND (n.reported_at IS NULL OR n.reported_at < r.received_at)) AS stale,
 (SELECT count(*) FROM sources.discovery_hosts h WHERE h.tenant_id=n.tenant_id AND h.network_id=n.network_id AND h.state='present')::int AS present,
 (SELECT count(*) FROM sources.discovery_hosts h WHERE h.tenant_id=n.tenant_id AND h.network_id=n.network_id AND h.state='missing')::int AS missing,
 (SELECT count(*) FROM sources.discovery_hosts h WHERE h.tenant_id=n.tenant_id AND h.network_id=n.network_id AND h.state='present' AND h.disposition='new' AND h.asset_uid IS NULL)::int AS new_hosts,
 lr.requested_at AS last_run_at,lr.state AS last_run_state,n.revision::text AS revision,n.created_at,
 (SELECT COALESCE(array_agg(DISTINCT c.kind ORDER BY c.kind),'{}') FROM sources.collect_credentials c WHERE c.tenant_id=n.tenant_id AND c.active AND c.purpose='collect' AND c.kind NOT IN ('yandex_cloud','vk_cloud','sber_cloud')
  AND (c.scope_all OR n.collector_id=ANY(c.scope_collectors) OR n.network_id=ANY(c.scope_networks))) AS creds
FROM sources.discovery_networks n
LEFT JOIN scope.sites st ON st.tenant_id=n.tenant_id AND st.site_id=n.site_id
LEFT JOIN sources.collector_network_reports r ON r.tenant_id=n.tenant_id AND r.collector_id=n.collector_id
LEFT JOIN LATERAL (SELECT x.requested_at,x.state FROM sources.discovery_runs x WHERE x.tenant_id=n.tenant_id AND x.network_id=n.network_id ORDER BY x.requested_at DESC LIMIT 1) lr ON true
WHERE n.tenant_id=$1 AND ($2='' OR n.site_id::text=$2) AND ($3='' OR n.collector_id::text=$3) AND ($4='' OR n.origin=$4)
 AND ($5='' OR n.active=($5='active')) AND ($6='' OR n.cidr >>= NULLIF($6,'')::inet) AND ($7='' OR n.cidr <<= NULLIF($7,'')::cidr)
 AND ($8='' OR position($8 in lower(n.name))>0 OR position($8 in lower(COALESCE(st.name,'')))>0))
SELECT id,site,site_name,collector,name,cidr_text,origin,interface,active,probes,schedule_minutes,reported_at,auto_collect,stale,present,missing,new_hosts,last_run_at,last_run_state,revision,created_at,creds,count(*) OVER()
FROM s WHERE (NOT $9 OR stale) AND ($14='' OR ($14='none' AND cardinality(creds)=0) OR $14=ANY(creds))
ORDER BY
 CASE WHEN $10='name' AND NOT $11 THEN lower(name) END, CASE WHEN $10='name' AND $11 THEN lower(name) END DESC,
 CASE WHEN $10 IN ('','cidr') AND NOT $11 THEN cidr END, CASE WHEN $10 IN ('','cidr') AND $11 THEN cidr END DESC,
 CASE WHEN $10='site' AND NOT $11 THEN lower(site_name) END, CASE WHEN $10='site' AND $11 THEN lower(site_name) END DESC,
 CASE WHEN $10='origin' AND NOT $11 THEN origin END, CASE WHEN $10='origin' AND $11 THEN origin END DESC,
 CASE WHEN $10='reported_at' AND NOT $11 THEN reported_at END, CASE WHEN $10='reported_at' AND $11 THEN reported_at END DESC NULLS LAST,
 CASE WHEN $10='created_at' AND NOT $11 THEN created_at END, CASE WHEN $10='created_at' AND $11 THEN created_at END DESC,
 CASE WHEN $10='present_hosts' AND NOT $11 THEN present END, CASE WHEN $10='present_hosts' AND $11 THEN present END DESC,
 CASE WHEN $10='new_hosts' AND NOT $11 THEN new_hosts END, CASE WHEN $10='new_hosts' AND $11 THEN new_hosts END DESC,
 CASE WHEN $10='last_run_at' AND NOT $11 THEN last_run_at END, CASE WHEN $10='last_run_at' AND $11 THEN last_run_at END DESC NULLS LAST,
 cidr,id
OFFSET $12 LIMIT $13`, tenant, q.Site, q.Collector, q.Origin, q.State, ip, net, text, q.Stale, q.Sort, q.Desc, q.Offset, q.Limit, q.Credential)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out, total := []Segment{}, 0
	for rows.Next() {
		var s Segment
		var sched *int32
		if e = rows.Scan(&s.ID, &s.Site, &s.SiteName, &s.Collector, &s.Name, &s.CIDR, &s.Origin, &s.Interface, &s.Active, &s.Probes, &sched, &s.ReportedAt, &s.AutoCollect, &s.Stale,
			&s.Present, &s.Missing, &s.New, &s.LastRunAt, &s.LastRunDone, &s.Revision, &s.CreatedAt, &s.Credentials, &total); e != nil {
			return nil, 0, e
		}
		if sched != nil {
			v := int(*sched)
			s.Schedule = &v
		}
		out = append(out, s)
	}
	if e = rows.Err(); e != nil {
		return nil, 0, e
	}
	if len(out) == 0 && q.Offset > 0 { // страница за концом — общее число отдельно
		_, total, e = Store{}.Segments(ctx, tx, tenant, SegmentQuery{Site: q.Site, Collector: q.Collector, Origin: q.Origin, State: q.State, Q: q.Q, Stale: q.Stale, Sort: q.Sort, Limit: 1})
	}
	return out, total, e
}

// SegmentProposal — «найдены, включить?».
type SegmentProposal struct {
	ID            string     `json:"proposal_id"`
	Collector     string     `json:"collector_id"`
	Site          string     `json:"site_id"`
	SiteName      string     `json:"site_name"`
	CIDR          string     `json:"cidr"`
	Reason        string     `json:"reason"` // routed|too_wide|other_collector
	Via           string     `json:"via"`
	State         string     `json:"state"`
	FirstReported time.Time  `json:"first_reported"`
	LastReported  time.Time  `json:"last_reported"`
	DecidedBy     *string    `json:"decided_by"`
	DecidedAt     *time.Time `json:"decided_at"`
	Networks      []string   `json:"network_ids"`
	Holder        *string    `json:"holder_collector_id"` // для other_collector — чей сегмент сейчас
	Revision      string     `json:"revision"`
}

type ProposalQuery struct {
	Site, Collector, Reason, State, Q string
	Sort                              string // last_reported|first_reported|cidr|site|reason
	Desc                              bool
	Offset, Limit                     int
}

func ValidProposalQuery(q ProposalQuery) bool {
	sorts := map[string]bool{"": true, "last_reported": true, "first_reported": true, "cidr": true, "site": true, "reason": true}
	return sorts[q.Sort] && (q.Site == "" || identifier.Valid(q.Site)) && (q.Collector == "" || identifier.Valid(q.Collector)) &&
		(q.Reason == "" || q.Reason == "routed" || q.Reason == "too_wide" || q.Reason == "other_collector") &&
		(q.State == "" || q.State == "proposed" || q.State == "accepted" || q.State == "rejected" || q.State == "all") && len(q.Q) <= 128 &&
		q.Offset >= 0 && q.Limit >= 1 && q.Limit <= 500
}

// SegmentProposals — предложения (по умолчанию только ждущие решения); q — адрес внутри или подсеть.
func (Store) SegmentProposals(ctx context.Context, tx pgx.Tx, tenant string, q ProposalQuery) ([]SegmentProposal, int, error) {
	state := q.State
	if state == "" {
		state = "proposed"
	}
	if state == "all" {
		state = ""
	}
	ip, net := "", ""
	if a, e := netip.ParseAddr(strings.TrimSpace(q.Q)); e == nil && a.Is4() {
		ip = a.String()
	} else if p, e := netip.ParsePrefix(strings.TrimSpace(q.Q)); e == nil && p.Addr().Is4() {
		net = p.Masked().String()
	} else if strings.TrimSpace(q.Q) != "" {
		return []SegmentProposal{}, 0, nil
	}
	rows, e := tx.Query(ctx, `SELECT p.proposal_id::text,p.collector_id::text,p.site_id::text,COALESCE(st.name,''),host(p.cidr)||'/'||masklen(p.cidr),p.reason,p.via,p.state,
 p.first_reported,p.last_reported,p.decided_by,p.decided_at,p.network_ids::text[],
 (SELECT n.collector_id::text FROM sources.discovery_networks n WHERE n.tenant_id=p.tenant_id AND n.site_id=p.site_id AND n.cidr=p.cidr AND n.active AND n.collector_id<>p.collector_id LIMIT 1),
 p.revision::text,count(*) OVER()
FROM sources.segment_proposals p LEFT JOIN scope.sites st ON st.tenant_id=p.tenant_id AND st.site_id=p.site_id
WHERE p.tenant_id=$1 AND ($2='' OR p.site_id::text=$2) AND ($3='' OR p.collector_id::text=$3) AND ($4='' OR p.reason=$4) AND ($5='' OR p.state=$5)
 AND ($6='' OR p.cidr >>= NULLIF($6,'')::inet) AND ($7='' OR p.cidr <<= NULLIF($7,'')::cidr)
ORDER BY
 CASE WHEN $8 IN ('','last_reported') AND NOT $9 THEN p.last_reported END DESC, CASE WHEN $8 IN ('','last_reported') AND $9 THEN p.last_reported END,
 CASE WHEN $8='first_reported' AND NOT $9 THEN p.first_reported END, CASE WHEN $8='first_reported' AND $9 THEN p.first_reported END DESC,
 CASE WHEN $8='cidr' AND NOT $9 THEN p.cidr END, CASE WHEN $8='cidr' AND $9 THEN p.cidr END DESC,
 CASE WHEN $8='site' AND NOT $9 THEN lower(st.name) END, CASE WHEN $8='site' AND $9 THEN lower(st.name) END DESC,
 CASE WHEN $8='reason' AND NOT $9 THEN p.reason END, CASE WHEN $8='reason' AND $9 THEN p.reason END DESC,
 p.cidr,p.proposal_id
OFFSET $10 LIMIT $11`, tenant, q.Site, q.Collector, q.Reason, state, ip, net, q.Sort, q.Desc, q.Offset, q.Limit)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	out, total := []SegmentProposal{}, 0
	for rows.Next() {
		var p SegmentProposal
		if e = rows.Scan(&p.ID, &p.Collector, &p.Site, &p.SiteName, &p.CIDR, &p.Reason, &p.Via, &p.State, &p.FirstReported, &p.LastReported, &p.DecidedBy, &p.DecidedAt,
			&p.Networks, &p.Holder, &p.Revision, &total); e != nil {
			return nil, 0, e
		}
		if p.Networks == nil {
			p.Networks = []string{}
		}
		out = append(out, p)
	}
	return out, total, rows.Err()
}

func (st Store) proposal(ctx context.Context, tx pgx.Tx, tenant, id string) (SegmentProposal, error) {
	if !identifier.Valid(id) {
		return SegmentProposal{}, domain.NotFound
	}
	var p SegmentProposal
	e := tx.QueryRow(ctx, `SELECT p.proposal_id::text,p.collector_id::text,p.site_id::text,host(p.cidr)||'/'||masklen(p.cidr),p.reason,p.via,p.state,p.revision::text
FROM sources.segment_proposals p WHERE p.tenant_id=$1 AND p.proposal_id=$2 FOR UPDATE`, tenant, id).Scan(&p.ID, &p.Collector, &p.Site, &p.CIDR, &p.Reason, &p.Via, &p.State, &p.Revision)
	if errors.Is(e, pgx.ErrNoRows) {
		return p, domain.NotFound
	}
	return p, e
}

// AcceptInput — решение «включить»: для too_wide — части не шире /22 внутри предложенной сети (1–16);
// для routed — можно указать часть или оставить пусто (вся сеть); для other_collector — перенос сегмента к этому collector.
type AcceptInput struct {
	Revision string   `json:"revision"`
	CIDRs    []string `json:"cidrs,omitempty"`
	Name     string   `json:"name,omitempty"`
}

// ErrSegmentBusy — у переносимого сегмента идёт обследование.
var ErrSegmentBusy = errors.New("segment has an open discovery run")

// AcceptProposal — включить предложенную сеть: новые сегменты (TCP+ICMP; ARP — только для своих сетей collector) или
// перенос сегмента другого collector к этому. Возвращает id сегментов.
func (st Store) AcceptProposal(ctx context.Context, tx pgx.Tx, tenant, actor, id string, in AcceptInput) ([]string, error) {
	if e := lockSegments(ctx, tx, tenant); e != nil {
		return nil, e
	}
	p, e := st.proposal(ctx, tx, tenant, id)
	if e != nil {
		return nil, e
	}
	if p.Revision != in.Revision {
		return nil, domain.Revision
	}
	if p.State == "accepted" {
		return nil, domain.Conflict
	}
	parent := netip.MustParsePrefix(p.CIDR)
	ids := []string{}
	if p.Reason == "other_collector" {
		if len(in.CIDRs) > 0 {
			return nil, domain.Invalid
		}
		var nid string
		var busy bool
		e = tx.QueryRow(ctx, `SELECT n.network_id::text,EXISTS(SELECT 1 FROM sources.discovery_runs r WHERE r.tenant_id=n.tenant_id AND r.network_id=n.network_id AND r.state IN ('queued','running'))
FROM sources.discovery_networks n WHERE n.tenant_id=$1 AND n.cidr=$2::cidr AND n.site_id=$3 AND n.active FOR UPDATE OF n`, tenant, p.CIDR, p.Site).Scan(&nid, &busy)
		if errors.Is(e, pgx.ErrNoRows) { // сегмент тем временем выключили — заводим как новый
			p.Reason = "routed"
		} else if e != nil {
			return nil, e
		} else if busy {
			return nil, ErrSegmentBusy
		} else {
			if _, e = tx.Exec(ctx, `UPDATE sources.discovery_networks SET collector_id=$3,site_id=$4,origin='reported',interface=NULLIF($5,''),reported_at=now(),revision=revision+1 WHERE tenant_id=$1 AND network_id=$2`,
				tenant, nid, p.Collector, p.Site, p.Via); e != nil {
				return nil, discoveryConflict(e)
			}
			ids = append(ids, nid)
		}
	}
	if p.Reason != "other_collector" {
		parts := in.CIDRs
		if len(parts) == 0 {
			if parent.Bits() < DiscoveryMaxPrefix {
				return nil, domain.Invalid // шире /22 — администратор выбирает части
			}
			parts = []string{p.CIDR}
		}
		if len(parts) > 16 {
			return nil, domain.Invalid
		}
		probes := []string{"tcp", "icmp"}
		for _, raw := range parts {
			part, ok := parseNetwork(raw)
			if !ok || !parent.Contains(part.Addr()) || part.Bits() < parent.Bits() {
				return nil, domain.Invalid
			}
			name := strings.TrimSpace(in.Name)
			if name == "" {
				name = "через " + p.Via
			}
			if strings.TrimSpace(in.Name) == "" || len(parts) > 1 {
				name += " " + part.String()
			}
			if len([]rune(name)) > 128 {
				return nil, domain.Invalid
			}
			nid := identifier.New()
			if _, e = tx.Exec(ctx, `INSERT INTO sources.discovery_networks(tenant_id,network_id,site_id,collector_id,name,cidr,probes,origin,reported_at)
VALUES($1,$2,$3,$4,$5,$6::cidr,$7,'reported',now())`, tenant, nid, p.Site, p.Collector, name, part.String(), probes); e != nil {
				return nil, discoveryConflict(e)
			}
			ids = append(ids, nid)
		}
	}
	sort.Strings(ids)
	_, e = tx.Exec(ctx, `UPDATE sources.segment_proposals SET state='accepted',decided_by=$3,decided_at=now(),network_ids=$4::uuid[],revision=revision+1 WHERE tenant_id=$1 AND proposal_id=$2`, tenant, id, actor, ids)
	return ids, e
}

// RejectProposal — «не включать»: следующие отчёты сеть не предлагают снова (отметка last_reported обновляется).
func (st Store) RejectProposal(ctx context.Context, tx pgx.Tx, tenant, actor, id, revision string) error {
	p, e := st.proposal(ctx, tx, tenant, id)
	if e != nil {
		return e
	}
	if p.Revision != revision {
		return domain.Revision
	}
	if p.State != "proposed" {
		return domain.Conflict
	}
	_, e = tx.Exec(ctx, `UPDATE sources.segment_proposals SET state='rejected',decided_by=$3,decided_at=now(),revision=revision+1 WHERE tenant_id=$1 AND proposal_id=$2`, tenant, id, actor)
	return e
}

// CollectorNetworks — последний отчёт сетей collector (интерфейсы, маршруты, соседи, отсечённые сети).
type CollectorNetworks struct {
	Collector   string                       `json:"collector_id"`
	ReportID    string                       `json:"report_id"`
	Platform    string                       `json:"platform"`
	CollectedAt time.Time                    `json:"collected_at"`
	ReceivedAt  time.Time                    `json:"received_at"`
	Interfaces  []contracts.NetworkInterface `json:"interfaces"`
	Routes      []contracts.NetworkRoute     `json:"routes"`
	Neighbors   []contracts.NetworkNeighbor  `json:"neighbors"`
	Ignored     []SegmentCandidate           `json:"ignored"`
}

func (Store) CollectorNetworks(ctx context.Context, tx pgx.Tx, tenant, collector string) (CollectorNetworks, error) {
	out := CollectorNetworks{Collector: collector}
	if !identifier.Valid(collector) {
		return out, domain.NotFound
	}
	var i, r, n, ig []byte
	e := tx.QueryRow(ctx, `SELECT report_id::text,platform,collected_at,received_at,interfaces,routes,neighbors,ignored FROM sources.collector_network_reports WHERE tenant_id=$1 AND collector_id=$2`,
		tenant, collector).Scan(&out.ReportID, &out.Platform, &out.CollectedAt, &out.ReceivedAt, &i, &r, &n, &ig)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, domain.NotFound
	}
	if e != nil {
		return out, e
	}
	if json.Unmarshal(i, &out.Interfaces) != nil || json.Unmarshal(r, &out.Routes) != nil || json.Unmarshal(n, &out.Neighbors) != nil || json.Unmarshal(ig, &out.Ignored) != nil {
		return out, errors.New("stored networks report unreadable")
	}
	return out, nil
}
