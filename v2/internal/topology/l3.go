package topology

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
)

// L3Host — актив с наблюдаемыми интерфейсами (из инвентаризации агентов/SSH/WinRM/portable).
type L3Host struct {
	ID, Name, OS string
	Site         string // площадка: одинаковые подсети разных площадок — разные узлы (№284)
	Interfaces   []L3Interface
	Gateways     []L3Gateway // шлюзы из маршрутов (0.0.0.0/0, ::/0) и настроек интерфейсов
}

type L3Interface struct {
	Name, MAC, Source string
	Addrs             []netip.Prefix // адрес хоста с длиной префикса (не маскированный)
}

type L3Gateway struct {
	Addr   netip.Addr
	Detail string // откуда известен шлюз
}

// Segment — сеть обнаружения площадки.
type Segment struct {
	Prefix netip.Prefix
	Site   string
}

// Node — узел схемы: host:<asset>, subnet:<cidr>, gw:<ip>; та же сеть на другой площадке — с «%<площадка>» в конце.
type Node struct {
	ID     string
	Kind   string // host | subnet | gateway
	Label  string
	Detail string
	Router bool // host, который является шлюзом для других
}

// L3Graph — схема L3, построенная только из наблюдаемых фактов. Рёбра несут доказательства и уверенность.
type L3Graph struct {
	Nodes []Node
	Links []Link
}

// usable: адрес участвует в схеме, если это не loopback/link-local/multicast/unspecified и префикс осмыслен.
func usable(p netip.Prefix) bool {
	a := p.Addr()
	if !p.IsValid() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsMulticast() || a.IsUnspecified() || a.IsInterfaceLocalMulticast() {
		return false
	}
	if a.Is4() {
		return p.Bits() >= 8 && p.Bits() <= 30
	}
	return p.Bits() >= 32 && p.Bits() <= 64
}

// hostLocal — интерфейсы, адреса которых живут только внутри хоста (мосты контейнеров и виртуализации): одни и те же
// 172.17.0.1/16 есть на каждом хосте с docker — это не сеть и не конфликт IP (стенд №21, ISSUES №65).
func hostLocal(name string) bool {
	n := strings.ToLower(name)
	if n == "docker0" || n == "lxcbr0" || n == "lxdbr0" || n == "podman0" || n == "cni0" || n == "flannel.1" || n == "kube-bridge" {
		return true
	}
	for _, prefix := range []string{"br-", "veth", "virbr", "cali", "vxlan.calico", "tunl", "weave", "vethernet (wsl"} {
		if strings.HasPrefix(n, prefix) {
			return true
		}
	}
	return false
}

// BuildL3 строит схему: хост — подсеть (адрес на интерфейсе), подсеть — шлюз (маршрут по умолчанию/настройка).
// Шлюз, совпавший с адресом известного актива, становится этим активом (роль маршрутизатора), иначе — узел gw.
// Один IP у нескольких активов не склеивается, а помечается конфликтом на ребре.
func BuildL3(hosts []L3Host) L3Graph { return BuildL3Segments(hosts, nil) }

// BuildL3Segments — как BuildL3, но адрес внутри известного сегмента (сеть обнаружения площадки) уже маски с
// интерфейса относится к сегменту: «10.170.108.5/16» на хосте и сегмент 10.170.108.0/24 — одна подсеть /24, а не два
// яруса «10.170.0.0/16» и «10.170.108.0/24» (ISSUES №199).
// №284: сегменты — в порядке заведения; адрес, который есть у нескольких площадок, у первой из них сохраняет обычный
// идентификатор узла (позиции на сохранённых схемах не сбиваются), у остальных получает площадку.
func BuildL3Segments(hosts []L3Host, segments []Segment) L3Graph {
	zone := func(h L3Host, a netip.Addr) string {
		first := true
		for _, sg := range segments {
			if !sg.Prefix.Contains(a) {
				continue
			}
			if sg.Site == h.Site {
				if first {
					return ""
				}
				return "%" + h.Site
			}
			first = false
		}
		return ""
	}
	// подсеть адреса: самый узкий сегмент своей площадки (без него — любой), но не шире маски интерфейса
	subnetOf := func(h L3Host, p netip.Prefix) (string, string) {
		subnet, own := p.Masked(), false
		for _, sg := range segments {
			if mine := sg.Site == h.Site; sg.Prefix.Contains(p.Addr()) && sg.Prefix.Bits() > p.Bits() && (mine && !own || mine == own && sg.Prefix.Bits() > subnet.Bits()) {
				subnet, own = sg.Prefix.Masked(), mine
			}
		}
		return "subnet:" + subnet.String() + zone(h, p.Addr()), subnet.String()
	}
	var g L3Graph
	nodes := map[string]*Node{}
	add := func(n Node) *Node {
		if existing := nodes[n.ID]; existing != nil {
			return existing
		}
		nodes[n.ID] = &n
		return nodes[n.ID]
	}
	type place struct {
		ip   netip.Addr
		zone string
	}
	owners := map[place][]string{} // IP на площадке → активы
	type membership struct{ host, subnet, detail, source string }
	var members []membership
	for _, h := range hosts {
		label := h.Name
		if label == "" {
			label = "Без имени"
		}
		add(Node{ID: "host:" + h.ID, Kind: "host", Label: label, Detail: h.OS})
		for _, i := range h.Interfaces {
			if hostLocal(i.Name) {
				continue
			}
			for _, p := range i.Addrs {
				if !usable(p) {
					continue
				}
				id, label := subnetOf(h, p)
				add(Node{ID: id, Kind: "subnet", Label: label})
				at := place{p.Addr(), zone(h, p.Addr())}
				owners[at] = append(owners[at], h.ID)
				members = append(members, membership{h.ID, id, fmt.Sprintf("%s %s", i.Name, p), i.Source})
			}
		}
	}
	links := map[string]*Link{}
	link := func(layer string, a, b Endpoint, ev Evidence, level Confidence) *Link {
		key := layer + "|" + a.Node + "|" + a.Port + "|" + b.Node
		l := links[key]
		if l == nil {
			l = &Link{Layer: layer, A: a, B: b, Level: level}
			links[key] = l
		}
		l.Evidence = append(l.Evidence, ev)
		return l
	}
	for _, m := range members {
		link("L3", Endpoint{Node: "host:" + m.host}, Endpoint{Node: m.subnet}, Evidence{Source: "interface-address", Device: m.source, Detail: m.detail}, Probable)
	}
	for at, list := range owners {
		uniq := map[string]bool{}
		for _, id := range list {
			uniq[id] = true
		}
		if len(uniq) < 2 {
			continue
		}
		ids := make([]string, 0, len(uniq))
		for id := range uniq {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		for _, l := range links {
			for _, id := range ids {
				if l.A.Node == "host:"+id {
					for _, ev := range l.Evidence {
						if p, err := netip.ParsePrefix(lastField(ev.Detail)); err == nil && p.Addr() == at.ip {
							l.Conflicts = append(l.Conflicts, fmt.Sprintf("IP %s наблюдается у %d активов", at.ip, len(ids)))
						}
					}
				}
			}
		}
	}
	for _, h := range hosts {
		// подсети хоста — чтобы привязать шлюз к той, в которой он лежит
		var own []netip.Prefix
		for _, i := range h.Interfaces {
			for _, p := range i.Addrs {
				if usable(p) {
					own = append(own, p)
				}
			}
		}
		for _, gw := range h.Gateways {
			if !gw.Addr.IsValid() || gw.Addr.IsUnspecified() {
				continue
			}
			subnet := ""
			for _, p := range own {
				if p.Contains(gw.Addr) {
					subnet, _ = subnetOf(h, p)
					break
				}
			}
			if subnet == "" {
				continue // шлюз вне известных подсетей хоста — связь не выводится
			}
			at := place{gw.Addr, zone(h, gw.Addr)}
			target := "gw:" + gw.Addr.String() + at.zone
			level := Weak
			if ids := owners[at]; len(ids) == 1 {
				target = "host:" + ids[0]
				nodes[target].Router = true
				level = Probable
			} else {
				add(Node{ID: target, Kind: "gateway", Label: gw.Addr.String(), Detail: "шлюз (устройство не инвентаризовано)"})
			}
			link("L3", Endpoint{Node: subnet}, Endpoint{Node: target, Port: "gateway"}, Evidence{Source: "route", Device: h.ID, Detail: gw.Detail}, level)
		}
	}
	for _, n := range nodes {
		g.Nodes = append(g.Nodes, *n)
	}
	sort.Slice(g.Nodes, func(i, j int) bool { return g.Nodes[i].ID < g.Nodes[j].ID })
	for _, l := range links {
		g.Links = append(g.Links, *l)
	}
	sort.Slice(g.Links, func(i, j int) bool {
		if g.Links[i].A.Node != g.Links[j].A.Node {
			return g.Links[i].A.Node < g.Links[j].A.Node
		}
		return g.Links[i].B.Node < g.Links[j].B.Node
	})
	return g
}

func lastField(s string) string {
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == ' ' {
			return s[i+1:]
		}
	}
	return s
}
