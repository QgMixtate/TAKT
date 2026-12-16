package app

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/inventory"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/snmpnet"
	"github.com/QgMixtate/surveyscan/v2/internal/topology"
)

// C58.09 (итоговый макет 12): связи сетевых устройств из отчётов L2 collector — LLDP между устройствами и MAC хостов на
// access-портах (topology.Build). Устройство с активом — тот же узел, что и в схеме L3 (host:<актив>), без актива —
// dev:<цель>; сосед LLDP без отчёта — ext:<chassis>. У связи — порты, скорость, агрегат LACP и загрузка по счётчикам.

// LinkLoad — загрузка канала: доли скорости в направлениях A→B (out порта A) и B→A (in порта A), окно — секунды между
// двумя отчётами; Pct — наибольшая из двух (для цвета и подписи на схеме).
type LinkLoad struct {
	ABPct  float64   `json:"ab_pct"`
	BAPct  float64   `json:"ba_pct"`
	ABBps  float64   `json:"ab_bps"`
	BABps  float64   `json:"ba_bps"`
	Pct    float64   `json:"pct"`
	Window int       `json:"window_seconds"`
	At     time.Time `json:"at"`
}

type l2Port struct {
	dev   *sources.L2Device
	index int
	name  string
	speed uint64
	lag   int
}

func (r *Registry) addL2(ctx context.Context, tx pgx.Tx, tenant string, hosts []inventory.NetworkHost, out *Topology) error {
	devs, e := src51.L2Devices(ctx, tx, tenant)
	if e != nil {
		return e
	}
	assets := []string{}
	for _, n := range out.Nodes {
		if n.Kind == "host" && n.Asset != "" {
			assets = append(assets, n.Asset)
		}
	}
	l2c, e := src51.L2Context(ctx, tx, tenant, assets) // C58.10: ручные связи и причины «без связей»
	if e != nil {
		return e
	}
	if len(devs) == 0 && len(l2c.SNMP) == 0 {
		// ISSUES №180: на площадке без коммутаторов SNMP схема всё равно неполная — узлы площадок со сбором
		// (сегменты обнаружения) попадают в «Без связей» с причиной «нет LLDP и MAC в таблицах»
		if len(l2c.Networks) > 0 {
			(&l2State{out: out, ctx: l2c, hosts: hosts}).unlinked()
		}
		return nil
	}
	nodeOf := map[string]string{} // цель → узел схемы
	known := map[string]int{}     // узел → индекс в out.Nodes
	for i, n := range out.Nodes {
		known[n.ID] = i
	}
	bySys := map[string]string{} // короткое имя устройства → цель
	ports := map[string]map[string]l2Port{}
	input := make([]topology.Device, 0, len(devs))
	for k := range devs {
		d := &devs[k]
		id := "dev:" + d.Target
		if d.Asset != nil {
			id = "host:" + *d.Asset
		}
		nodeOf[d.Target] = id
		bySys[shortName(d.SysName)] = d.Target
		ports[d.Target] = map[string]l2Port{}
		res := snmpnet.Result{System: snmpnet.System{Name: d.SysName, Descr: d.SysDescr}}
		for _, p := range d.Ports {
			res.Interfaces = append(res.Interfaces, snmpnet.Interface{Index: p.Index, Name: p.Name, Alias: p.Alias, MAC: p.MAC, SpeedMbps: p.SpeedMbps, AdminUp: p.AdminUp, OperUp: p.OperUp, LAG: p.LAG})
			ports[d.Target][p.Name] = l2Port{dev: d, index: p.Index, name: p.Name, speed: p.SpeedMbps, lag: p.LAG}
		}
		for _, m := range d.MACs {
			res.FDB = append(res.FDB, snmpnet.FDBEntry{MAC: m.MAC, IfIndex: m.IfIndex, VLAN: m.VLAN, Status: 3})
		}
		input = append(input, topology.Device{ID: d.Target, Result: res})
	}
	// сосед LLDP с именем известного устройства — то же устройство (chassis id часто не совпадает с MAC портов)
	for k := range input {
		for _, n := range devs[k].Neighbors {
			nb := snmpnet.Neighbor{LocalPort: n.LocalPort, ChassisID: n.ChassisID, PortID: n.PortID, PortDesc: n.PortDesc, SysName: n.SysName}
			if t, ok := bySys[shortName(n.SysName)]; ok && t != devs[k].Target {
				for _, p := range devs[indexOf(devs, t)].Ports {
					if p.MAC != "" {
						nb.ChassisID = p.MAC
						break
					}
				}
			}
			input[k].Result.Neighbors = append(input[k].Result.Neighbors, nb)
		}
	}
	macHost := map[string]string{}
	for _, h := range hosts {
		for _, i := range h.Interfaces {
			if i.MAC != "" {
				macHost[strings.ToLower(i.MAC)] = "host:" + h.Asset
			}
		}
	}
	graph := topology.Build(input, 2)
	hostByName := map[string]string{} // короткое имя хоста схемы L3 → узел (сосед LLDP с агентом — тот же узел)
	for _, n := range out.Nodes {
		if n.Kind == "host" {
			hostByName[shortName(n.Label)] = n.ID
		}
	}
	extOwner := map[string]string{} // ext:<chassis> → устройство, которое его видит
	for _, d := range devs {
		for _, n := range d.Neighbors {
			if _, ok := extOwner["ext:"+n.ChassisID]; !ok {
				extOwner["ext:"+n.ChassisID] = d.Target
			}
		}
	}
	node := func(ep topology.Endpoint) (string, bool) {
		switch {
		case strings.HasPrefix(ep.Node, "ext:"):
			if id, ok := hostByName[extName(devs, extOwner[ep.Node], ep.Node)]; ok {
				return id, true
			}
			return ep.Node, true
		case strings.HasPrefix(ep.Node, "mac:"):
			id, ok := macHost[strings.TrimPrefix(ep.Node, "mac:")]
			return id, ok
		case strings.HasPrefix(ep.Node, "subnet:"):
			return ep.Node, true
		}
		id, ok := nodeOf[ep.Node]
		return id, ok
	}
	ensure := func(id string, ep topology.Endpoint, label string) {
		if _, ok := known[id]; ok {
			if i := known[id]; out.Nodes[i].Device == "" || out.Nodes[i].Device == "unknown" {
				if _, dev := nodeOf[ep.Node]; dev {
					out.Nodes[i].Device = "switch"
				}
			}
			return
		}
		n := TopologyNode{ID: id, Kind: "host", Label: label, Device: "switch"}
		if strings.HasPrefix(id, "host:") {
			n.Asset = strings.TrimPrefix(id, "host:")
		}
		if d := devByTarget(devs, ep.Node); d != nil {
			n.Detail, n.Site = d.Address, d.Site
			if d.Asset != nil {
				n.Asset = *d.Asset
			}
		}
		if strings.HasPrefix(id, "ext:") {
			n.Device = "unknown"
		}
		known[id] = len(out.Nodes)
		out.Nodes = append(out.Nodes, n)
	}
	type pair struct{ a, b string }
	merged := map[pair]*TopologyLink{}
	order := []pair{}
	for _, l := range graph.Links {
		if l.Layer != "L2" {
			continue
		}
		a, okA := node(l.A)
		b, okB := node(l.B)
		if !okA || !okB || a == b {
			continue
		}
		la, lb := label(devs, l.A), label(devs, l.B)
		if strings.HasPrefix(l.B.Node, "ext:") {
			lb = extName(devs, l.A.Node, l.B.Node)
		}
		ensure(a, l.A, la)
		if !strings.HasPrefix(l.B.Node, "mac:") {
			ensure(b, l.B, lb)
		}
		pa, pb := ports[l.A.Node][l.A.Port], ports[l.B.Node][l.B.Port]
		key := pair{a, b}
		if b < a {
			key = pair{b, a}
		}
		link := merged[key]
		if link == nil {
			link = &TopologyLink{A: a, B: b, Layer: "L2", Level: string(l.Level), Conflicts: l.Conflicts, Evidence: []TopologyEvidence{}, PortA: l.A.Port, PortB: l.B.Port}
			merged[key] = link
			order = append(order, key)
		} else { // второй канал между теми же устройствами — агрегат (LACP), если порты в одном агрегате
			if link.LACP == 0 {
				link.LACP = 1
			}
			link.LACP++
		}
		for _, ev := range l.Evidence {
			link.Evidence = append(link.Evidence, TopologyEvidence{Source: ev.Source, Detail: ev.Detail})
		}
		// порты, скорость и загрузка — по обеим сторонам (у какой из них есть отчёт и счётчики, зависит от порядка
		// обхода); порт в агрегате заменяется интерфейсом агрегата (LACP); стороны — относительно A/B связи
		sideA, sideB := pa, pb
		if a != link.A {
			sideA, sideB = pb, pa
		}
		agg := func(p l2Port) l2Port {
			if p.dev == nil || p.lag <= 0 {
				return p
			}
			if link.LACP == 0 {
				link.LACP = 1
			}
			for _, x := range p.dev.Ports {
				if x.Index == p.lag {
					return l2Port{dev: p.dev, index: x.Index, name: x.Name, speed: x.SpeedMbps}
				}
			}
			return p
		}
		sideA, sideB = agg(sideA), agg(sideB)
		if sideA.dev != nil && sideA.lag == 0 && sideA.name != "" {
			link.PortA = sideA.name
		}
		if sideB.dev != nil && sideB.lag == 0 && sideB.name != "" {
			link.PortB = sideB.name
		}
		link.SpeedMbps = max(link.SpeedMbps, sideA.speed, sideB.speed)
		for i, p := range []l2Port{sideA, sideB} {
			if p.dev == nil || p.speed == 0 {
				continue
			}
			ld, ok := p.dev.Load[p.index]
			if !ok || link.Load != nil && (ld.At.Before(link.Load.At) || ld.At.Equal(link.Load.At) && max(ld.InBps, ld.OutBps)/(float64(p.speed)*1e6)*100 <= link.Load.Pct) {
				continue
			}
			capBps := float64(p.speed) * 1e6
			ab, ba := ld.OutBps, ld.InBps // порт стороны A: out — к B, in — от B
			if i == 1 {
				ab, ba = ba, ab
			}
			link.Load = &LinkLoad{ABBps: ab, BABps: ba, ABPct: pct(ab, capBps), BAPct: pct(ba, capBps), Window: int(ld.Window), At: ld.At}
			link.Load.Pct = max(link.Load.ABPct, link.Load.BAPct)
		}
	}
	for _, k := range order {
		if merged[k].LACP < 2 { // один канал агрегата виден — не агрегат на схеме (C22: lacp ≥ 2)
			merged[k].LACP = 0
		}
		out.Links = append(out.Links, *merged[k])
	}
	st := &l2State{out: out, devs: devs, nodeOf: nodeOf, known: known, ctx: l2c, hosts: hosts}
	st.manual()
	st.switches()
	st.unlinked()
	return nil
}

func pct(bps, capBps float64) float64 {
	v := bps / capBps * 100
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return float64(int(v*10+0.5)) / 10
}

func shortName(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexByte(s, '.'); i > 0 {
		if _, e := netip.ParseAddr(s); e != nil {
			s = s[:i]
		}
	}
	return s
}

func indexOf(devs []sources.L2Device, target string) int {
	for i := range devs {
		if devs[i].Target == target {
			return i
		}
	}
	return 0
}

func devByTarget(devs []sources.L2Device, target string) *sources.L2Device {
	for i := range devs {
		if devs[i].Target == target {
			return &devs[i]
		}
	}
	return nil
}

func label(devs []sources.L2Device, ep topology.Endpoint) string {
	if d := devByTarget(devs, ep.Node); d != nil {
		if n := shortName(d.SysName); n != "" {
			return n
		}
		return d.Address
	}
	return strings.TrimPrefix(strings.TrimPrefix(ep.Node, "ext:"), "mac:")
}

// extName — имя соседа LLDP без отчёта (из отчёта устройства, которое его видит).
func extName(devs []sources.L2Device, target, ext string) string {
	chassis := strings.TrimPrefix(ext, "ext:")
	if d := devByTarget(devs, target); d != nil {
		for _, n := range d.Neighbors {
			if n.ChassisID == chassis && n.SysName != "" {
				return shortName(n.SysName)
			}
		}
	}
	return chassis
}
