package sources

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

// C58.10 (итоговый макет 24): «Без связей» на схеме сети — ручная связь узла с портом коммутатора и сведения, по
// которым центр объясняет, почему узел без связи (коллектор не на связи, SNMP не отвечает, только ping, за
// маршрутизатором).

// ManualLink — связь, заданная вручную: хост реестра (Asset) или обнаруженное устройство (IP) — порт коммутатора.
type ManualLink struct {
	ID     string  `json:"link_id"`
	Asset  *string `json:"asset_uid,omitempty"`
	IP     *string `json:"ip,omitempty"`
	Target string  `json:"target_id"`
	Port   string  `json:"port"`
}

// ManualLinkInput — «Связать»: один из asset_uid / ip, коммутатор (цель SNMP с отчётом L2) и его порт.
type ManualLinkInput struct {
	Asset  string `json:"asset_uid,omitempty"`
	IP     string `json:"ip,omitempty"`
	Target string `json:"target_id"`
	Port   string `json:"port"`
}

// SetManualLink создаёт связь (прежняя ручная связь того же узла заменяется). Порт должен быть в последнем отчёте L2.
func (Store) SetManualLink(ctx context.Context, tx pgx.Tx, tenant, actor string, in ManualLinkInput) (ManualLink, error) {
	var out ManualLink
	in.Port = strings.TrimSpace(in.Port)
	if (in.Asset == "") == (in.IP == "") || in.Asset != "" && !identifier.Valid(in.Asset) || !identifier.Valid(in.Target) || in.Port == "" || len(in.Port) > 64 || !identifier.Valid(actor) {
		return out, domain.Invalid
	}
	if in.IP != "" {
		a, e := netip.ParseAddr(in.IP)
		if e != nil || !a.Is4() {
			return out, domain.Invalid
		}
		in.IP = a.String()
	}
	var ok bool
	if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM sources.l2_devices d WHERE d.tenant_id=$1 AND d.target_id=$2 AND EXISTS(SELECT 1 FROM jsonb_array_elements(d.ports) p WHERE p->>'name'=$3))`,
		tenant, in.Target, in.Port).Scan(&ok); e != nil {
		return out, e
	}
	if !ok {
		return out, domain.Invalid
	}
	if in.Asset != "" {
		if e := tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM assets.assets WHERE tenant_id=$1 AND asset_uid=$2 AND merged_into IS NULL AND retired_at IS NULL)`, tenant, in.Asset).Scan(&ok); e != nil {
			return out, e
		}
		if !ok {
			return out, domain.NotFound
		}
	}
	if _, e := tx.Exec(ctx, `DELETE FROM sources.l2_manual_links WHERE tenant_id=$1 AND (asset_uid::text=$2 OR host(ip)=$3
 AND target_id IN (SELECT o.target_id FROM sources.remote_targets o JOIN sources.remote_targets t ON t.tenant_id=o.tenant_id AND t.site_id=o.site_id WHERE t.tenant_id=$1 AND t.target_id=$4))`, tenant, in.Asset, in.IP, in.Target); e != nil {
		return out, e
	}
	out = ManualLink{ID: identifier.New(), Target: in.Target, Port: in.Port}
	if in.Asset != "" {
		out.Asset = &in.Asset
	} else {
		out.IP = &in.IP
	}
	_, e := tx.Exec(ctx, `INSERT INTO sources.l2_manual_links(tenant_id,link_id,asset_uid,ip,target_id,port,created_by,created_at) VALUES($1,$2,NULLIF($3,'')::uuid,NULLIF($4,'')::inet,$5,$6,$7,$8)`,
		tenant, out.ID, in.Asset, in.IP, in.Target, in.Port, actor, time.Now().UTC())
	return out, e
}

// DeleteManualLink — «Отвязать».
func (Store) DeleteManualLink(ctx context.Context, tx pgx.Tx, tenant, link string) error {
	if !identifier.Valid(link) {
		return domain.Invalid
	}
	tag, e := tx.Exec(ctx, `DELETE FROM sources.l2_manual_links WHERE tenant_id=$1 AND link_id=$2`, tenant, link)
	if e == nil && tag.RowsAffected() == 0 {
		return domain.NotFound
	}
	return e
}

// SNMPTarget — цель сбора SNMP (сетевое устройство) и её последний результат.
type SNMPTarget struct {
	Target    string
	Address   string
	Site      string
	Reported  bool
	LastError string
}

// DiscoveredDevice — устройство из обнаружения вне реестра (не взято в учёт, не скрыто).
type DiscoveredDevice struct {
	IP    string
	MAC   string
	Name  string
	Site  string
	Ports int
	ICMP  bool
}

// L2Context — данные для причин «без связи» и ручные связи.
type L2Context struct {
	Manual       []ManualLink
	SNMP         []SNMPTarget
	OfflineSites map[string]bool // у площадки есть коллекторы, но ни один не на связи
	Networks     map[string][]netip.Prefix
	Discovered   []DiscoveredDevice
	HostSite     map[string]string // актив → площадка (реестр хостов)
	HostIP       map[string]string // актив → основной IP (реестр хостов)
}

const discoveredLimit = 20000

func (Store) L2Context(ctx context.Context, tx pgx.Tx, tenant string, assets []string) (L2Context, error) {
	out := L2Context{OfflineSites: map[string]bool{}, Networks: map[string][]netip.Prefix{}, HostSite: map[string]string{}, HostIP: map[string]string{}}
	rows, e := tx.Query(ctx, `SELECT link_id::text,asset_uid::text,host(ip),target_id::text,port FROM sources.l2_manual_links WHERE tenant_id=$1 ORDER BY created_at,link_id`, tenant)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var m ManualLink
		if e = rows.Scan(&m.ID, &m.Asset, &m.IP, &m.Target, &m.Port); e != nil {
			rows.Close()
			return out, e
		}
		out.Manual = append(out.Manual, m)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	rows, e = tx.Query(ctx, `SELECT t.target_id::text,host(t.address),COALESCE(s.site_id::text,''),EXISTS(SELECT 1 FROM sources.l2_devices d WHERE d.tenant_id=t.tenant_id AND d.target_id=t.target_id),COALESCE(t.last_error,'')
FROM sources.remote_targets t LEFT JOIN sources.sources s ON s.tenant_id=t.tenant_id AND s.source_id=t.collector_id
WHERE t.tenant_id=$1 AND (t.kind='snmp' OR t.kind='ssh' AND EXISTS(SELECT 1 FROM sources.agents a WHERE a.tenant_id=t.tenant_id AND a.source_id=t.agent_source_id AND a.inventory_platform='network/snmp')) AND t.state<>'disabled' ORDER BY t.address`, tenant)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var t SNMPTarget
		if e = rows.Scan(&t.Target, &t.Address, &t.Site, &t.Reported, &t.LastError); e != nil {
			rows.Close()
			return out, e
		}
		out.SNMP = append(out.SNMP, t)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	rows, e = tx.Query(ctx, `SELECT s.site_id::text FROM sources.sources s WHERE s.tenant_id=$1 AND s.source_kind='collector' AND s.state IN ('pending','active') AND s.site_id IS NOT NULL
GROUP BY s.site_id HAVING bool_and(s.state<>'active' OR COALESCE(GREATEST(s.last_contact_at,
 (SELECT h.last_contact_at FROM sources.heartbeat_state h WHERE h.tenant_id=s.tenant_id AND h.source_id=s.source_id AND h.generation_id=s.generation_id),
 (SELECT d.received_at FROM sources.runtime_diagnostics d WHERE d.tenant_id=s.tenant_id AND d.source_id=s.source_id AND d.generation_id=s.generation_id),
 (SELECT n.received_at FROM sources.collector_network_reports n WHERE n.tenant_id=s.tenant_id AND n.collector_id=s.source_id)),'-infinity') < now()-make_interval(secs=>$2))`, tenant, CollectorOnline.Seconds())
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var s string
		if e = rows.Scan(&s); e != nil {
			rows.Close()
			return out, e
		}
		out.OfflineSites[s] = true
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	rows, e = tx.Query(ctx, `SELECT site_id::text,cidr::text FROM sources.discovery_networks WHERE tenant_id=$1 AND active AND site_id IS NOT NULL`, tenant)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var s, c string
		if e = rows.Scan(&s, &c); e != nil {
			rows.Close()
			return out, e
		}
		if p, err := netip.ParsePrefix(c); err == nil {
			out.Networks[s] = append(out.Networks[s], p.Masked())
		}
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	rows, e = tx.Query(ctx, `SELECT DISTINCT ON (h.ip,n.site_id) host(h.ip),COALESCE(h.mac,''),COALESCE(h.ptr_name,''),COALESCE(n.site_id::text,''),cardinality(h.ports),h.icmp
FROM sources.discovery_hosts h JOIN sources.discovery_networks n ON n.tenant_id=h.tenant_id AND n.network_id=h.network_id
WHERE h.tenant_id=$1 AND n.active AND h.state='present' AND h.disposition='new' AND h.asset_uid IS NULL AND n.site_id IS NOT NULL
ORDER BY h.ip,n.site_id,h.last_seen DESC LIMIT $2`, tenant, discoveredLimit)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var d DiscoveredDevice
		if e = rows.Scan(&d.IP, &d.MAC, &d.Name, &d.Site, &d.Ports, &d.ICMP); e != nil {
			rows.Close()
			return out, e
		}
		out.Discovered = append(out.Discovered, d)
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	if len(assets) == 0 {
		return out, nil
	}
	rows, e = tx.Query(ctx, `SELECT asset_uid::text,site_id::text,ip FROM cmdb.host_registry WHERE tenant_id=$1 AND asset_uid=ANY($2::uuid[])`, tenant, assets)
	if e != nil {
		return out, e
	}
	defer rows.Close()
	for rows.Next() {
		var a, s, ip string
		if e = rows.Scan(&a, &s, &ip); e != nil {
			return out, e
		}
		out.HostSite[a], out.HostIP[a] = s, ip
	}
	return out, rows.Err()
}
