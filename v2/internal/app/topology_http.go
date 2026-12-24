package app

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/inventory"
	"github.com/QgMixtate/surveyscan/v2/internal/topology"
	"github.com/jackc/pgx/v5"
)

// Схема сети L3 из наблюдаемых фактов (C22). Только чтение; ничего не опрашивает в сети.
const topologyMaxAssets = 2000

type TopologyNode struct {
	ID     string `json:"id"`
	Kind   string `json:"kind"` // host | subnet | gateway
	Label  string `json:"label"`
	Detail string `json:"detail,omitempty"`
	Asset  string `json:"asset_uid,omitempty"`
	Router bool   `json:"router,omitempty"`
	Device string `json:"device,omitempty"`  // C22.04: тип устройства по фактам (только для host)
	Site   string `json:"site_id,omitempty"` // C58.09: площадка коллектора — у устройств из отчётов L2
}

type TopologyEvidence struct {
	Source string `json:"source"`
	Detail string `json:"detail"`
	Origin string `json:"origin,omitempty"`
}

type TopologyLink struct {
	A         string             `json:"a"`
	B         string             `json:"b"`
	Role      string             `json:"role,omitempty"` // gateway
	Layer     string             `json:"layer"`
	Level     string             `json:"confidence"`
	Evidence  []TopologyEvidence `json:"evidence"`
	Conflicts []string           `json:"conflicts,omitempty"`
	// C58.09: связь сетевых устройств из отчётов L2 — порты концов, скорость (Мбит/с), агрегат LACP (число каналов)
	// и загрузка по счётчикам порта
	PortA     string    `json:"port_a,omitempty"`
	PortB     string    `json:"port_b,omitempty"`
	SpeedMbps uint64    `json:"speed_mbps,omitempty"`
	LACP      int       `json:"lacp,omitempty"`
	Load      *LinkLoad `json:"load,omitempty"`
	Manual    string    `json:"manual_link_id,omitempty"` // C58.10: связь задана вручную («Связать»)
}

// TopologyUnlinked — C58.10 (макет 24): узел площадки с данными L2 без связи L2 и причина.
type TopologyUnlinked struct {
	Node   string `json:"node"`
	Label  string `json:"label"`
	IP     string `json:"ip"`
	Site   string `json:"site_id"`
	Asset  string `json:"asset_uid,omitempty"`
	Reason string `json:"reason"` // no_l2 | port_unknown | ping_only | routed | snmp_down | collector_offline
}

// TopologySwitch — коммутатор с отчётом L2 и его порты (для «Связать»).
type TopologySwitch struct {
	Node   string       `json:"node"`
	Target string       `json:"target_id"`
	Label  string       `json:"label"`
	Site   string       `json:"site_id"`
	Ports  []SwitchPort `json:"ports"`
}

type SwitchPort struct {
	Name  string `json:"name"`
	Up    bool   `json:"up"`
	Speed uint64 `json:"speed_mbps"`
}

type Topology struct {
	Tenant    string         `json:"tenant_id"`
	Generated time.Time      `json:"generated_at"`
	Nodes     []TopologyNode `json:"nodes"`
	Links     []TopologyLink `json:"links"`
	Truncated bool           `json:"truncated"`
	Hosts     int            `json:"hosts_with_network_facts"`
	// C58.10: «Без связей» и коммутаторы с портами — только площадки с данными L2 (отчёты или цели SNMP)
	Unlinked          []TopologyUnlinked `json:"unlinked,omitempty"`
	UnlinkedTruncated bool               `json:"unlinked_truncated,omitempty"`
	Switches          []TopologySwitch   `json:"switches,omitempty"`
}

// C30.03: схема строится по всем сетевым фактам тенанта — дорого (стенд нагрузки: p50 24 с при 2 000 хостах и
// 100 пользователях). Результат кэшируется на тенант на topologyCacheTTL, одновременные запросы ждут одно вычисление;
// права проверяются на каждом запросе, возраст схемы виден в generated_at.
const topologyCacheTTL = 30 * time.Second

type topologyEntry struct {
	at    time.Time
	value Topology
	err   error
	ready chan struct{}
}

type topologyCache struct {
	mu      sync.Mutex
	entries map[string]*topologyEntry // текущее (возможно, ещё считающееся) вычисление
	last    map[string]*topologyEntry // последнее успешное — отдаётся во время пересчёта
}

func (r *Registry) Topology(ctx context.Context, id accessport.Identity) (Topology, error) {
	tx, e := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted}) // авторизация обновляет сессию — не read-only
	if e != nil {
		return Topology{}, e
	}
	if _, e = r.Auth.Authorize(ctx, tx, id.CredentialID, id.TenantID, "assets:read"); e != nil {
		tx.Rollback(ctx)
		return Topology{}, e
	}
	if e = tx.Commit(ctx); e != nil {
		return Topology{}, e
	}
	c := &r.topology
	c.mu.Lock()
	if c.entries == nil {
		c.entries, c.last = map[string]*topologyEntry{}, map[string]*topologyEntry{}
	}
	entry := c.entries[id.TenantID]
	if entry == nil || isDone(entry.ready) && (entry.err != nil || time.Since(entry.at) > topologyCacheTTL) {
		if entry != nil && entry.err == nil {
			c.last[id.TenantID] = entry // устаревшая схема отдаётся, пока считается новая
		}
		next := &topologyEntry{ready: make(chan struct{})}
		c.entries[id.TenantID] = next
		go func() {
			compute, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			next.value, next.err = r.computeTopology(compute, id.TenantID)
			next.at = time.Now()
			close(next.ready)
		}()
		entry = next
	}
	stale := c.last[id.TenantID]
	c.mu.Unlock()
	if !isDone(entry.ready) && stale != nil {
		return stale.value, nil
	}
	select {
	case <-entry.ready:
		return entry.value, entry.err
	case <-ctx.Done():
		return Topology{}, ctx.Err()
	}
}

func isDone(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func (r *Registry) computeTopology(ctx context.Context, tenant string) (Topology, error) {
	out := Topology{Tenant: tenant, Generated: time.Now().UTC(), Nodes: []TopologyNode{}, Links: []TopologyLink{}}
	tx, e := r.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	hosts, truncated, e := r.Inventory.NetworkHosts(ctx, tx, tenant, topologyMaxAssets)
	if e != nil {
		return out, e
	}
	out.Truncated, out.Hosts = truncated, len(hosts)
	segments := []topology.Segment{}
	rows, e := tx.Query(ctx, `SELECT cidr::text,site_id::text FROM sources.discovery_networks WHERE tenant_id=$1 AND active ORDER BY created_at,network_id`, tenant)
	if e != nil {
		return out, e
	}
	for rows.Next() {
		var c, site string
		if e = rows.Scan(&c, &site); e != nil {
			rows.Close()
			return out, e
		}
		if p, err := netip.ParsePrefix(c); err == nil {
			segments = append(segments, topology.Segment{Prefix: p, Site: site})
		}
	}
	rows.Close()
	if e = rows.Err(); e != nil {
		return out, e
	}
	graph := topology.BuildL3Segments(l3Hosts(hosts), segments)
	assets := []string{}
	for _, n := range graph.Nodes {
		if n.Kind == "host" {
			assets = append(assets, n.ID[len("host:"):])
		}
	}
	hints, e := r.Inventory.DeviceHints(ctx, tx, tenant, assets)
	if e != nil {
		return out, e
	}
	for _, n := range graph.Nodes {
		node := TopologyNode{ID: n.ID, Kind: n.Kind, Label: n.Label, Detail: n.Detail, Router: n.Router}
		if n.Kind == "host" {
			node.Asset = n.ID[len("host:"):]
			node.Device = hints[node.Asset].Class
			if node.Device == "network" { // узел без ОС, собранный по SNMP: маршрутизатор, если шлюз для других
				node.Device = map[bool]string{true: "router", false: "switch"}[n.Router]
			}
		}
		out.Nodes = append(out.Nodes, node)
	}
	for _, l := range graph.Links {
		link := TopologyLink{A: l.A.Node, B: l.B.Node, Role: l.B.Port, Layer: l.Layer, Level: string(l.Level), Conflicts: l.Conflicts, Evidence: []TopologyEvidence{}}
		for _, ev := range l.Evidence {
			item := TopologyEvidence{Source: ev.Source, Detail: ev.Detail}
			if ev.Source == "interface-address" {
				item.Origin = ev.Device
			}
			link.Evidence = append(link.Evidence, item)
		}
		out.Links = append(out.Links, link)
	}
	if e = r.addL2(ctx, tx, tenant, hosts, &out); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

func l3Hosts(hosts []inventory.NetworkHost) []topology.L3Host {
	out := make([]topology.L3Host, 0, len(hosts))
	for _, h := range hosts {
		l := topology.L3Host{ID: h.Asset, Name: h.Hostname, OS: h.OS, Site: h.Site}
		seen := map[netip.Addr]bool{}
		who := h.Hostname
		if who == "" {
			who = h.Asset[:8]
		}
		gateway := func(raw, detail string) {
			detail = who + ": " + detail
			if a, err := netip.ParseAddr(raw); err == nil && !seen[a] {
				seen[a] = true
				l.Gateways = append(l.Gateways, topology.L3Gateway{Addr: a, Detail: detail})
			}
		}
		for _, i := range h.Interfaces {
			li := topology.L3Interface{Name: i.Name, MAC: i.MAC, Source: i.Source}
			for _, a := range i.Addresses {
				if p, err := netip.ParsePrefix(a.IP + "/" + strconv.Itoa(a.Prefix)); err == nil {
					li.Addrs = append(li.Addrs, p)
				}
			}
			l.Interfaces = append(l.Interfaces, li)
			for _, g := range i.Gateways {
				gateway(g, "шлюз в настройках интерфейса "+i.Name)
			}
		}
		for _, r := range h.Routes {
			if r.Destination == "0.0.0.0/0" || r.Destination == "::/0" {
				gateway(r.Gateway, "маршрут по умолчанию via "+r.Gateway+" ("+r.Interface+")")
			}
		}
		out = append(out, l)
	}
	return out
}

func (r *Registry) topologyHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.RawQuery != "" {
			access.APIError(w, 400, "INVALID_QUERY")
			return
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(req.Context()), 20*time.Second)
		defer cancel()
		id, _ := access.Identity(req.Context())
		out, e := r.Topology(ctx, id)
		if e != nil {
			registryError(w, e)
			return
		}
		registryJSON(w, out)
	})
}
