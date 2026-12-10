package snmpnet

import (
	"sort"
	"strings"

	"github.com/QgMixtate/surveyscan/v2/contracts"
)

// L2 — порты, соседи LLDP и таблица MAC устройства для отчёта L2 collector (C58.09, contracts.L2Report): поля
// идентичности (отчёт, организация, collector, цель, время) заполняет отправитель. Строки обрезаются по пределам контракта.
func L2(r Result) contracts.L2Report {
	out := contracts.L2Report{Major: 1, SysName: clipText(r.System.Name, 255), SysDescr: clipText(r.System.Descr, 512),
		Ports: []contracts.L2Port{}, Neighbors: []contracts.L2Neighbor{}, MACs: []contracts.L2MAC{}}
	for _, i := range r.Interfaces {
		if len(out.Ports) >= 1024 || i.Index < 1 {
			continue
		}
		p := contracts.L2Port{Index: i.Index, Name: clipText(ifName(i), 64), Alias: clipText(i.Alias, 128), MAC: i.MAC, SpeedMbps: min(i.SpeedMbps, 4000000),
			AdminUp: i.AdminUp, OperUp: i.OperUp, LAG: i.LAG}
		if i.Counters {
			in, o := i.InOctets, i.OutOctets
			p.InOctets, p.OutOctets = &in, &o
		}
		out.Ports = append(out.Ports, p)
	}
	for _, n := range r.Neighbors {
		chassis := clipText(n.ChassisID, 64)
		if len(out.Neighbors) >= 512 || n.LocalPort < 1 || chassis == "" {
			continue
		}
		out.Neighbors = append(out.Neighbors, contracts.L2Neighbor{LocalPort: n.LocalPort, ChassisID: chassis, PortID: clipText(n.PortID, 64), PortDesc: clipText(n.PortDesc, 128), SysName: clipText(n.SysName, 255)})
	}
	for _, f := range r.FDB {
		if len(out.MACs) >= 16384 || f.MAC == "" || (f.Status != 0 && f.Status != 3) || f.VLAN < 0 || f.VLAN > 4094 { // 3 — learned
			continue
		}
		out.MACs = append(out.MACs, contracts.L2MAC{MAC: f.MAC, IfIndex: max(f.IfIndex, 0), VLAN: f.VLAN})
	}
	sort.Slice(out.Ports, func(a, b int) bool { return out.Ports[a].Index < out.Ports[b].Index })
	return out
}

func ifName(i Interface) string {
	if i.Name != "" {
		return i.Name
	}
	return i.Descr
}

func clipText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	for len(s) > n {
		s = s[:len(s)-1]
	}
	return strings.ToValidUTF8(s, "")
}
