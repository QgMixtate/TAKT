package sources

import (
	"context"
	"encoding/json"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.06 — коллекторы для экранов «Обнаружение» и «Площадки» (макеты 22–23): имя (с регистрации), адрес и платформа
// (из отчёта сетей), связь (последний контакт не старше 5 мин), сегменты, новые устройства, последнее обнаружение.

// CollectorOnline — связь есть, если контакт был не раньше этого.
const CollectorOnline = 5 * time.Minute

type Collector struct {
	ID          string     `json:"collector_id"`
	Name        string     `json:"name"`
	Site        string     `json:"site_id"`
	SiteName    string     `json:"site_name"`
	State       string     `json:"state"`
	Online      bool       `json:"online"`
	LastContact *time.Time `json:"last_contact_at"`
	Address     *string    `json:"address"`
	Platform    *string    `json:"platform"`
	ReportedAt  *time.Time `json:"networks_reported_at"`
	Segments    int        `json:"segments"`
	Devices     int        `json:"devices"`
	New         int        `json:"new_hosts"`
	Proposals   int        `json:"proposals"`
	LastRunAt   *time.Time `json:"last_run_at"`
	// C58.07 (макеты 13–14): ОС из отчёта о сетях, учёток сбора в области collector, последнее завершённое
	// обследование (начало и длительность — «02:00 · 4 мин»), сводка «Не в учёте» по его сегментам.
	OSName         *string    `json:"os_name"`
	Credentials    int        `json:"credentials"`
	LastDoneAt     *time.Time `json:"last_done_at"`
	LastDoneSecond *int       `json:"last_done_seconds"`
}

type CollectorQuery struct {
	Site, Q, Online string
	Sort            string // name|site|last_contact|new_hosts|segments
	Desc            bool
	Offset, Limit   int
}

func ValidCollectorQuery(q CollectorQuery) bool {
	sorts := map[string]bool{"": true, "name": true, "site": true, "last_contact": true, "new_hosts": true, "segments": true}
	return (q.Site == "" || identifier.Valid(q.Site)) && (q.Online == "" || q.Online == "true" || q.Online == "false") && sorts[q.Sort] && len(q.Q) <= 128 &&
		q.Offset >= 0 && q.Limit >= 1 && q.Limit <= 500
}

// reportAddress — первый IPv4 не-loopback адрес работающего не виртуального интерфейса из отчёта сетей.
func reportAddress(raw []byte) *string {
	var ifs []contracts.NetworkInterface
	if json.Unmarshal(raw, &ifs) != nil {
		return nil
	}
	for _, i := range ifs {
		if !i.Up || virtualInterface(i) {
			continue
		}
		for _, a := range i.Addresses {
			if p, e := netip.ParsePrefix(a); e == nil && p.Addr().Is4() && !p.Addr().IsLoopback() && !p.Addr().IsLinkLocalUnicast() {
				s := p.Addr().String()
				return &s
			}
		}
	}
	return nil
}

// Collectors — коллекторы организации (кроме отозванных) с фильтрами; q — часть имени или адреса.
func (Store) Collectors(ctx context.Context, tx pgx.Tx, tenant string, q CollectorQuery) ([]Collector, int, error) {
	rows, e := tx.Query(ctx, `SELECT s.source_id::text,COALESCE((SELECT u.hostname FROM sources.registration_uses u WHERE u.tenant_id=s.tenant_id AND u.source_id=s.source_id LIMIT 1),''),
 s.site_id::text,COALESCE(st.name,''),s.state,GREATEST(s.last_contact_at,
 (SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=s.tenant_id AND h.source_id=s.source_id AND h.generation_id=s.generation_id),
 (SELECT d.received_at FROM sources.runtime_diagnostics d WHERE d.tenant_id=s.tenant_id AND d.source_id=s.source_id AND d.generation_id=s.generation_id),
 (SELECT n.received_at FROM sources.collector_network_reports n WHERE n.tenant_id=s.tenant_id AND n.collector_id=s.source_id)),r.platform,r.received_at,r.interfaces,
 (SELECT count(*) FROM sources.discovery_networks n WHERE n.tenant_id=s.tenant_id AND n.collector_id=s.source_id AND n.active)::int,
 (SELECT count(*) FROM sources.discovery_hosts h JOIN sources.discovery_networks n USING(tenant_id,network_id) WHERE h.tenant_id=s.tenant_id AND n.collector_id=s.source_id AND n.active AND h.state='present')::int,
 (SELECT count(*) FROM sources.discovery_hosts h JOIN sources.discovery_networks n USING(tenant_id,network_id) WHERE h.tenant_id=s.tenant_id AND n.collector_id=s.source_id AND n.active AND h.state='present' AND h.disposition='new' AND h.asset_uid IS NULL)::int,
 (SELECT count(*) FROM sources.segment_proposals p WHERE p.tenant_id=s.tenant_id AND p.collector_id=s.source_id AND p.state='proposed')::int,
 (SELECT max(x.requested_at) FROM sources.discovery_runs x JOIN sources.discovery_networks n USING(tenant_id,network_id) WHERE x.tenant_id=s.tenant_id AND n.collector_id=s.source_id),
 r.os_name,
 (SELECT count(*) FROM sources.collect_credentials c WHERE c.tenant_id=s.tenant_id AND c.active AND c.purpose='collect' AND c.kind NOT IN ('yandex_cloud','vk_cloud','sber_cloud') AND (c.scope_all OR s.source_id=ANY(c.scope_collectors)
   OR EXISTS(SELECT 1 FROM sources.discovery_networks n WHERE n.tenant_id=s.tenant_id AND n.collector_id=s.source_id AND n.active AND n.network_id=ANY(c.scope_networks))))::int,
 ld.claimed_at,ld.secs
FROM sources.sources s
LEFT JOIN LATERAL (SELECT x.claimed_at,GREATEST(0,extract(epoch FROM x.finished_at-x.claimed_at))::int AS secs FROM sources.discovery_runs x JOIN sources.discovery_networks n USING(tenant_id,network_id)
  WHERE x.tenant_id=s.tenant_id AND n.collector_id=s.source_id AND x.state='done' AND x.claimed_at IS NOT NULL AND x.finished_at IS NOT NULL ORDER BY x.finished_at DESC LIMIT 1) ld ON true LEFT JOIN scope.sites st ON st.tenant_id=s.tenant_id AND st.site_id=s.site_id
LEFT JOIN sources.collector_network_reports r ON r.tenant_id=s.tenant_id AND r.collector_id=s.source_id
WHERE s.tenant_id=$1 AND s.source_kind='collector' AND s.state IN ('pending','active','disabled') AND ($2='' OR s.site_id::text=$2)`, tenant, q.Site)
	if e != nil {
		return nil, 0, e
	}
	defer rows.Close()
	all := []Collector{}
	now := time.Now()
	for rows.Next() {
		var c Collector
		var ifs []byte
		if e = rows.Scan(&c.ID, &c.Name, &c.Site, &c.SiteName, &c.State, &c.LastContact, &c.Platform, &c.ReportedAt, &ifs, &c.Segments, &c.Devices, &c.New, &c.Proposals, &c.LastRunAt, &c.OSName, &c.Credentials, &c.LastDoneAt, &c.LastDoneSecond); e != nil {
			return nil, 0, e
		}
		if c.Name == "" {
			c.Name = "коллектор " + c.ID[:8]
		}
		c.Address = reportAddress(ifs)
		c.Online = c.State == "active" && c.LastContact != nil && now.Sub(*c.LastContact) <= CollectorOnline
		all = append(all, c)
	}
	if e = rows.Err(); e != nil {
		return nil, 0, e
	}
	needle := strings.ToLower(strings.TrimSpace(q.Q))
	out := []Collector{}
	for _, c := range all {
		if needle != "" && !strings.Contains(strings.ToLower(c.Name), needle) && (c.Address == nil || !strings.Contains(*c.Address, needle)) {
			continue
		}
		if q.Online != "" && c.Online != (q.Online == "true") {
			continue
		}
		out = append(out, c)
	}
	less := func(a, b Collector) bool {
		switch q.Sort {
		case "site":
			if a.SiteName != b.SiteName {
				return strings.ToLower(a.SiteName) < strings.ToLower(b.SiteName)
			}
		case "last_contact":
			at, bt := time.Time{}, time.Time{}
			if a.LastContact != nil {
				at = *a.LastContact
			}
			if b.LastContact != nil {
				bt = *b.LastContact
			}
			if !at.Equal(bt) {
				return at.Before(bt)
			}
		case "new_hosts":
			if a.New != b.New {
				return a.New < b.New
			}
		case "segments":
			if a.Segments != b.Segments {
				return a.Segments < b.Segments
			}
		}
		if strings.ToLower(a.Name) != strings.ToLower(b.Name) {
			return strings.ToLower(a.Name) < strings.ToLower(b.Name)
		}
		return a.ID < b.ID
	}
	sortCollectors(out, func(i, j int) bool {
		if q.Desc {
			return less(out[j], out[i])
		}
		return less(out[i], out[j])
	})
	total := len(out)
	if q.Offset >= total {
		return []Collector{}, total, nil
	}
	return out[q.Offset:min(total, q.Offset+q.Limit)], total, nil
}

func sortCollectors(c []Collector, less func(i, j int) bool) { sort.SliceStable(c, less) }

// ContactSQL — последний контакт источника с алиасом a таблицы sources.sources: столбец обновляют не все пути связи,
// поэтому берётся наибольшее из него, пульса текущего поколения, диагностики и отчёта о сетях (ISSUES №175).
func ContactSQL(a string) string {
	return `GREATEST(` + a + `.last_contact_at,
 (SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=` + a + `.tenant_id AND h.source_id=` + a + `.source_id AND h.generation_id=` + a + `.generation_id),
 (SELECT d.received_at FROM sources.runtime_diagnostics d WHERE d.tenant_id=` + a + `.tenant_id AND d.source_id=` + a + `.source_id AND d.generation_id=` + a + `.generation_id),
 (SELECT n.received_at FROM sources.collector_network_reports n WHERE n.tenant_id=` + a + `.tenant_id AND n.collector_id=` + a + `.source_id))`
}
