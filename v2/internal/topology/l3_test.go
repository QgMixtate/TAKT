package topology

import (
	"net/netip"
	"strings"
	"testing"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func TestBuildL3SubnetsGatewaysAndConflicts(t *testing.T) {
	g := BuildL3([]L3Host{
		{ID: "a", Name: "app", Interfaces: []L3Interface{{Name: "eth0", Addrs: []netip.Prefix{pfx("10.0.0.10/24"), pfx("127.0.0.1/8"), pfx("fe80::1/64")}}},
			Gateways: []L3Gateway{{Addr: netip.MustParseAddr("10.0.0.1"), Detail: "default via 10.0.0.1"}}},
		{ID: "r", Name: "router", Interfaces: []L3Interface{{Name: "lan", Addrs: []netip.Prefix{pfx("10.0.0.1/24")}}, {Name: "dmz", Addrs: []netip.Prefix{pfx("10.0.1.1/24")}}}},
		{ID: "b", Name: "web", Interfaces: []L3Interface{{Name: "eth0", Addrs: []netip.Prefix{pfx("10.0.1.20/24")}}},
			Gateways: []L3Gateway{{Addr: netip.MustParseAddr("10.0.1.254"), Detail: "default via 10.0.1.254"}, {Addr: netip.MustParseAddr("192.168.9.1")}}},
		{ID: "c", Name: "clone", Interfaces: []L3Interface{{Name: "eth0", Addrs: []netip.Prefix{pfx("10.0.1.20/24")}}}},
	})
	nodes := map[string]Node{}
	for _, n := range g.Nodes {
		nodes[n.ID] = n
	}
	for _, id := range []string{"host:a", "host:r", "host:b", "host:c", "subnet:10.0.0.0/24", "subnet:10.0.1.0/24", "gw:10.0.1.254"} {
		if _, ok := nodes[id]; !ok {
			t.Fatal("missing node", id, g.Nodes)
		}
	}
	if _, ok := nodes["subnet:127.0.0.0/8"]; ok {
		t.Fatal("loopback must be ignored")
	}
	if _, ok := nodes["gw:192.168.9.1"]; ok {
		t.Fatal("gateway outside host subnets must not be linked")
	}
	if !nodes["host:r"].Router {
		t.Fatal("gateway matching an inventoried asset must mark it as router")
	}
	var routerLink, conflicts int
	for _, l := range g.Links {
		if l.A.Node == "subnet:10.0.0.0/24" && l.B.Node == "host:r" && l.Level == Probable {
			routerLink++
		}
		for _, c := range l.Conflicts {
			if strings.Contains(c, "10.0.1.20") {
				conflicts++
			}
		}
	}
	if routerLink != 1 || conflicts != 2 {
		t.Fatalf("router link=%d conflicts=%d %+v", routerLink, conflicts, g.Links)
	}
}

// №199: маска /16 с интерфейса и сегмент площадки /24 — одна подсеть сегмента, без второго яруса /16.
func TestBuildL3SegmentNarrowsInterfaceMask(t *testing.T) {
	g := BuildL3Segments([]L3Host{
		{ID: "a", Name: "a", Interfaces: []L3Interface{{Name: "eth0", Addrs: []netip.Prefix{pfx("10.170.108.5/16")}}}},
		{ID: "b", Name: "b", Interfaces: []L3Interface{{Name: "eth0", Addrs: []netip.Prefix{pfx("10.170.108.6/24")}}}},
		{ID: "c", Name: "c", Interfaces: []L3Interface{{Name: "eth0", Addrs: []netip.Prefix{pfx("10.170.5.6/16")}}}},
	}, []Segment{{Prefix: pfx("10.170.108.0/24")}})
	got := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "subnet" {
			got[n.Label] = true
		}
	}
	if !got["10.170.108.0/24"] || !got["10.170.0.0/16"] || len(got) != 2 {
		t.Fatalf("subnets %v", got)
	}
	for _, l := range g.Links {
		if l.A.Node == "host:a" && l.B.Node != "subnet:10.170.108.0/24" {
			t.Fatalf("host a in %s", l.B.Node)
		}
	}
}

// №284: одна и та же подсеть на двух площадках — две подсети с двумя шлюзами, одинаковый IP не конфликт.
// Первая по времени площадка сохраняет обычные идентификаторы (позиции на схемах).
func TestSameSubnetOnTwoSites(t *testing.T) {
	host := func(id, site string) L3Host {
		return L3Host{ID: id, Name: id, Site: site, Interfaces: []L3Interface{{Name: "eth0", Addrs: []netip.Prefix{pfx("192.168.1.10/24")}}}, Gateways: []L3Gateway{{Addr: netip.MustParseAddr("192.168.1.1")}}}
	}
	net := pfx("192.168.1.0/24")
	g := BuildL3Segments([]L3Host{host("a", "s1"), host("b", "s2")}, []Segment{{net, "s1"}, {net, "s2"}})
	got := map[string]bool{}
	for _, n := range g.Nodes {
		got[n.ID] = true
	}
	for _, id := range []string{"subnet:192.168.1.0/24", "subnet:192.168.1.0/24%s2", "gw:192.168.1.1", "gw:192.168.1.1%s2"} {
		if !got[id] {
			t.Fatalf("no node %s: %v", id, got)
		}
	}
	for _, l := range g.Links {
		if len(l.Conflicts) > 0 {
			t.Fatalf("false conflict %+v", l)
		}
	}
	// хост площадки без своего сегмента остаётся в общей подсети, и там повтор IP — конфликт
	g = BuildL3Segments([]L3Host{host("a", "s1"), host("c", "s3")}, []Segment{{net, "s1"}, {net, "s2"}})
	conflicts := 0
	for _, l := range g.Links {
		conflicts += len(l.Conflicts)
	}
	if conflicts != 2 {
		t.Fatalf("real conflict lost: %+v", g.Links)
	}
}
