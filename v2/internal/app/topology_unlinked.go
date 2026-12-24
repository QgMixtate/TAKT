package app

import (
	"net/netip"
	"slices"
	"sort"
	"strings"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/inventory"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
)

// C58.10 (итоговый макет 24): ручные связи «Связать», коммутаторы с портами и «Без связей · N» — узлы площадок с
// данными L2 (отчёты коммутаторов или цели SNMP), у которых нет ни одной связи L2. Причина — первая подходящая:
// коллектор площадки не на связи → SNMP устройства не отвечает → только ответ на ping → MAC есть в таблицах, но порт
// не найден (только на транках) → за маршрутизатором (адрес вне сетей коллекторов площадки или MAC не виден) → нет
// LLDP и MAC в таблицах.

const unlinkedLimit = 5000

var unlinkedOrder = map[string]int{"no_l2": 0, "port_unknown": 1, "ping_only": 2, "routed": 3, "snmp_down": 4, "collector_offline": 5}

type l2State struct {
	out    *Topology
	devs   []sources.L2Device
	nodeOf map[string]string
	known  map[string]int
	ctx    sources.L2Context
	hosts  []inventory.NetworkHost
}

// at — ключ адреса: сам адрес, а если он есть в сегментах ещё и другой площадки — вместе с площадкой (№284).
func (s *l2State) at(site, ip string) string {
	a, e := netip.ParseAddr(ip)
	if e != nil {
		return ip
	}
	own, other := false, false
	for x, nets := range s.ctx.Networks {
		if slices.ContainsFunc(nets, func(p netip.Prefix) bool { return p.Contains(a) }) {
			own, other = own || x == site, other || x != site
		}
	}
	if own && other {
		return ip + "%" + site
	}
	return ip
}

func (s *l2State) addNode(n TopologyNode) {
	if _, ok := s.known[n.ID]; ok {
		return
	}
	s.known[n.ID] = len(s.out.Nodes)
	s.out.Nodes = append(s.out.Nodes, n)
}

func (s *l2State) switchNode(d *sources.L2Device) string {
	id := s.nodeOf[d.Target]
	label := shortName(d.SysName)
	if label == "" {
		label = d.Address
	}
	n := TopologyNode{ID: id, Kind: "host", Label: label, Detail: d.Address, Device: "switch", Site: d.Site}
	if d.Asset != nil {
		n.Asset = *d.Asset
	}
	s.addNode(n)
	return id
}

// manual — ручные связи: коммутатор (порт) → хост реестра или обнаруженное устройство.
func (s *l2State) manual() {
	names := map[string]string{}
	for _, d := range s.ctx.Discovered {
		names[s.at(d.Site, d.IP)] = d.Name
	}
	for _, m := range s.ctx.Manual {
		d := devByTarget(s.devs, m.Target)
		if d == nil {
			continue
		}
		sw := s.switchNode(d)
		var node string
		switch {
		case m.Asset != nil:
			node = "host:" + *m.Asset
			if _, ok := s.known[node]; !ok {
				continue // актив вне схемы (нет сетевых фактов или усечено)
			}
		case m.IP != nil:
			node = "ip:" + s.at(d.Site, *m.IP)
			label := names[s.at(d.Site, *m.IP)]
			if label == "" {
				label = *m.IP
			}
			s.addNode(TopologyNode{ID: node, Kind: "host", Label: label, Detail: *m.IP, Device: "unknown", Site: d.Site})
		default:
			continue
		}
		link := TopologyLink{A: sw, B: node, Layer: "L2", Level: "confirmed", PortA: m.Port, Manual: m.ID,
			Evidence: []TopologyEvidence{{Source: "manual", Detail: "связано вручную: " + m.Port}}}
		for _, p := range d.Ports {
			if p.Name != m.Port {
				continue
			}
			link.SpeedMbps = p.SpeedMbps
			if ld, ok := d.Load[p.Index]; ok && p.SpeedMbps > 0 {
				capBps := float64(p.SpeedMbps) * 1e6
				link.Load = &LinkLoad{ABBps: ld.OutBps, BABps: ld.InBps, ABPct: pct(ld.OutBps, capBps), BAPct: pct(ld.InBps, capBps), Window: int(ld.Window), At: ld.At}
				link.Load.Pct = max(link.Load.ABPct, link.Load.BAPct)
			}
		}
		s.out.Links = append(s.out.Links, link)
	}
}

// switches — коммутаторы с отчётом L2 и их порты (по номеру интерфейса).
func (s *l2State) switches() {
	for i := range s.devs {
		d := &s.devs[i]
		label := shortName(d.SysName)
		if j, ok := s.known[s.nodeOf[d.Target]]; ok {
			label = s.out.Nodes[j].Label
		}
		if label == "" {
			label = d.Address
		}
		ports := make([]SwitchPort, 0, len(d.Ports))
		sorted := make([]int, 0, len(d.Ports))
		for k := range d.Ports {
			sorted = append(sorted, k)
		}
		sort.SliceStable(sorted, func(a, b int) bool { return d.Ports[sorted[a]].Index < d.Ports[sorted[b]].Index })
		for _, k := range sorted {
			p := d.Ports[k]
			if p.Name == "" || len(p.Name) > 64 || len(ports) >= 2048 {
				continue
			}
			ports = append(ports, SwitchPort{Name: p.Name, Up: p.OperUp, Speed: p.SpeedMbps})
		}
		s.out.Switches = append(s.out.Switches, TopologySwitch{Node: s.nodeOf[d.Target], Target: d.Target, Label: label, Site: d.Site, Ports: ports})
	}
	sort.SliceStable(s.out.Switches, func(a, b int) bool { return s.out.Switches[a].Label < s.out.Switches[b].Label })
}

func (s *l2State) unlinked() {
	sites := map[string]bool{}
	for _, d := range s.devs {
		if d.Site != "" {
			sites[d.Site] = true
		}
	}
	snmpBad := map[string]sources.SNMPTarget{}
	for _, t := range s.ctx.SNMP {
		if t.Site != "" {
			sites[t.Site] = true
		}
		if !t.Reported || t.LastError != "" {
			snmpBad[s.at(t.Site, t.Address)] = t
		}
	}
	for site := range s.ctx.Networks { // площадка со сбором (сегменты), но без L2 — схема тоже неполная (№180)
		sites[site] = true
	}
	if len(sites) == 0 {
		return
	}
	linked := map[string]bool{}
	for _, l := range s.out.Links {
		if l.Layer == "L2" {
			linked[l.A], linked[l.B] = true, true
		}
	}
	fdb := map[string]bool{}
	for _, d := range s.devs {
		for _, m := range d.MACs {
			fdb[strings.ToLower(m.MAC)] = true
		}
	}
	macs, ips := map[string][]string{}, map[string]string{}
	for _, h := range s.hosts {
		for _, i := range h.Interfaces {
			if i.MAC != "" {
				macs[h.Asset] = append(macs[h.Asset], strings.ToLower(i.MAC))
			}
			for _, a := range i.Addresses {
				if p, e := netip.ParseAddr(a.IP); e == nil && p.Is4() && !p.IsLoopback() && ips[h.Asset] == "" {
					ips[h.Asset] = p.String()
				}
			}
		}
	}
	routed := func(site, ip string) bool {
		a, e := netip.ParseAddr(ip)
		nets := s.ctx.Networks[site]
		if e != nil || len(nets) == 0 {
			return false
		}
		for _, p := range nets {
			if p.Contains(a) {
				return false
			}
		}
		return true
	}
	reason := func(site, ip string, mac []string, pingOnly, noMAC bool) string {
		switch {
		case s.ctx.OfflineSites[site]:
			return "collector_offline"
		case snmpBad[s.at(site, ip)].Target != "":
			return "snmp_down"
		case pingOnly:
			return "ping_only"
		}
		for _, m := range mac {
			if fdb[m] {
				return "port_unknown"
			}
		}
		if noMAC || routed(site, ip) {
			return "routed"
		}
		return "no_l2"
	}
	items := []TopologyUnlinked{}
	registryIP := map[string]bool{}
	registered := func(site, ip string) bool { return registryIP[s.at(site, ip)] || registryIP[ip] }
	for _, n := range s.out.Nodes {
		if n.Kind != "host" || n.Asset == "" || strings.HasPrefix(n.ID, "ext:") {
			continue
		}
		ip := s.ctx.HostIP[n.Asset]
		if ip == "" {
			ip = ips[n.Asset]
		}
		if ip == "" {
			ip = n.Detail
		}
		site := s.ctx.HostSite[n.Asset]
		if site == "" {
			site = n.Site
		}
		registryIP[s.at(site, ip)] = true
		if !sites[site] || linked[n.ID] {
			continue
		}
		items = append(items, TopologyUnlinked{Node: n.ID, Label: n.Label, IP: ip, Site: site, Asset: n.Asset, Reason: reason(site, ip, macs[n.Asset], false, false)})
	}
	for _, t := range s.ctx.SNMP { // устройство SNMP без отчёта, не известное схеме как хост
		if t.Site == "" || !sites[t.Site] || registered(t.Site, t.Address) || t.Reported && t.LastError == "" {
			continue
		}
		if t.Reported {
			if d := devByTarget(s.devs, t.Target); d != nil && linked[s.nodeOf[d.Target]] {
				continue
			}
		}
		registryIP[s.at(t.Site, t.Address)] = true
		label := t.Address
		if d := devByTarget(s.devs, t.Target); d != nil && shortName(d.SysName) != "" {
			label = shortName(d.SysName)
		}
		r := "snmp_down"
		if s.ctx.OfflineSites[t.Site] {
			r = "collector_offline"
		}
		items = append(items, TopologyUnlinked{Node: "target:" + t.Target, Label: label, IP: t.Address, Site: t.Site, Reason: r})
	}
	for _, d := range s.ctx.Discovered {
		if !sites[d.Site] || registered(d.Site, d.IP) || linked["ip:"+s.at(d.Site, d.IP)] {
			continue
		}
		label := d.Name
		if label == "" {
			label = d.IP
		}
		mac := []string{}
		if d.MAC != "" {
			mac = append(mac, strings.ToLower(d.MAC))
		}
		items = append(items, TopologyUnlinked{Node: "ip:" + s.at(d.Site, d.IP), Label: label, IP: d.IP, Site: d.Site, Reason: reason(d.Site, d.IP, mac, d.Ports == 0 && d.ICMP, d.MAC == "")})
	}
	sort.SliceStable(items, func(a, b int) bool {
		if items[a].Reason != items[b].Reason {
			return unlinkedOrder[items[a].Reason] < unlinkedOrder[items[b].Reason]
		}
		return items[a].Label < items[b].Label
	})
	if len(items) > unlinkedLimit {
		items, s.out.UnlinkedTruncated = items[:unlinkedLimit], true
	}
	s.out.Unlinked = items
}
