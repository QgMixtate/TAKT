package netcli

import (
	"hash/fnv"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/snmpnet"
)

// Разбор вывода. Форматы Cisco, Huawei, MikroTik и часть Eltex сверены с шаблонами ntc-templates (Apache-2.0);
// незнакомая строка пропускается, значения не выдумываются.

// index — постоянный номер порта: командная строка ifIndex не печатает, а порядок строк меняется с новыми портами.
func index(name string) int {
	h := fnv.New32a()
	_, _ = h.Write([]byte(strings.ToLower(name)))
	return int(h.Sum32()&0x7fffffff) | 1
}

// ports — порты по полному и сокращённому имени (Gi1/0/1 → GigabitEthernet1/0/1).
type ports struct{ list []snmpnet.Interface }

func (p *ports) add(name string) *snmpnet.Interface {
	p.list = append(p.list, snmpnet.Interface{Name: name, Index: index(name)})
	return &p.list[len(p.list)-1]
}

var portName = regexp.MustCompile(`^([A-Za-z][A-Za-z\- ]*?) ?(\d[\d/.:]*)$`)
var shortKinds = map[string]string{"ge": "gigabitethernet", "xge": "xgigabitethernet", "eth": "ethernet"}

func (p *ports) find(name string) *snmpnet.Interface {
	name = strings.TrimSpace(name)
	for i := range p.list {
		if strings.EqualFold(p.list[i].Name, name) {
			return &p.list[i]
		}
	}
	short := portName.FindStringSubmatch(name)
	if short == nil {
		return nil
	}
	kind := strings.ToLower(short[1])
	if full, ok := shortKinds[kind]; ok {
		kind = full
	}
	for i := range p.list {
		if full := portName.FindStringSubmatch(p.list[i].Name); full != nil && full[2] == short[2] && strings.HasPrefix(strings.ToLower(full[1]), kind) {
			return &p.list[i]
		}
	}
	return nil
}

func (p *ports) index(name string) int {
	if i := p.find(name); i != nil {
		return i.Index
	}
	return 0
}

// mac — aabb.ccdd.eeff, aabb-ccdd-eeff, AA:BB:CC:DD:EE:FF → aa:bb:cc:dd:ee:ff; "" — не MAC.
func mac(s string) string {
	h := strings.ToLower(strings.NewReplacer(".", "", "-", "", ":", "").Replace(strings.TrimSpace(s)))
	if len(h) != 12 || strings.Trim(h, "0123456789abcdef") != "" || h == "000000000000" {
		return ""
	}
	return h[:2] + ":" + h[2:4] + ":" + h[4:6] + ":" + h[6:8] + ":" + h[8:10] + ":" + h[10:]
}

func chassis(s string) string {
	if m := mac(s); m != "" {
		return m
	}
	return strings.TrimSpace(s)
}

func num(s string) uint64 { n, _ := strconv.ParseUint(s, 10, 64); return n }

func first(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return strings.TrimSpace(m[1])
	}
	return ""
}

// after — значение строки «Ключ: значение»; "" — другая строка.
func after(line, key string) string {
	k, v, ok := strings.Cut(line, ":")
	if !ok || !strings.EqualFold(strings.Join(strings.Fields(k), " "), key) {
		return ""
	}
	return strings.TrimSpace(v)
}

func addr(i *snmpnet.Interface, s string) {
	if p, e := netip.ParsePrefix(s); e == nil && !p.Addr().IsUnspecified() {
		i.Addresses = append(i.Addresses, p)
	}
}

func arp(r *snmpnet.Result, ip, hw string, port int) {
	a, e := netip.ParseAddr(ip)
	if e == nil && mac(hw) != "" && port > 0 {
		r.ARP = append(r.ARP, snmpnet.ARPEntry{IfIndex: port, IP: a, MAC: mac(hw)})
	}
}

func fdb(r *snmpnet.Result, hw string, vlan string, port int, learned bool) {
	if m := mac(hw); m != "" && port > 0 && learned {
		v, _ := strconv.Atoi(vlan)
		r.FDB = append(r.FDB, snmpnet.FDBEntry{MAC: m, IfIndex: port, VLAN: v, Status: 3})
	}
}

// dropPhantoms — соседи без идентификатора устройства или неизвестного порта на схему не идут.
func dropPhantoms(in []snmpnet.Neighbor) []snmpnet.Neighbor {
	out := in[:0]
	for _, n := range in {
		if n.LocalPort > 0 && n.ChassisID != "" {
			out = append(out, n)
		}
	}
	return out
}

var (
	ciscoName   = regexp.MustCompile(`(?m)^\s*(\S+) uptime is `)
	ciscoDescr  = regexp.MustCompile(`(?m)^(Cisco .*Version [^,\n]+)`)
	ciscoPID    = regexp.MustCompile(`^PID:\s*([^,]*?)\s*,.*SN:\s*(\S*)`)
	ciscoInv    = regexp.MustCompile(`^NAME:\s*"([^"]*)"`)
	ciscoPort   = regexp.MustCompile(`^(\S+) is (.+?), line protocol is (\S+)`)
	ciscoMAC    = regexp.MustCompile(`address is ([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})`)
	ciscoMTU    = regexp.MustCompile(`^\s+MTU (\d+) bytes.*BW (\d+) Kbit`)
	ciscoIP     = regexp.MustCompile(`^\s+(?:Internet address is|Secondary address) (\d+\.\d+\.\d+\.\d+/\d+)`)
	ciscoIn     = regexp.MustCompile(`packets input, (\d+) bytes`)
	ciscoOut    = regexp.MustCompile(`packets output, (\d+) bytes`)
	ciscoFDB    = regexp.MustCompile(`(?i)^\W*(\d+)\s+([0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4})\s+(dynamic|static)\b.*?(\S+)\s*$`)
	ciscoCDP    = regexp.MustCompile(`^Interface: ([^,]+),\s+Port ID \(outgoing port\): (.+)`)
	ciscoModel  = regexp.MustCompile(`(?mi)^cisco (\S+) \(.+\) processor`)
	ciscoSerial = regexp.MustCompile(`(?m)^Processor board ID (\S+)`)
)

func parseCisco(out map[string]string, prompt string) snmpnet.Result {
	var r snmpnet.Result
	version := out["show version"]
	r.System = snmpnet.System{Name: first(ciscoName, version), Descr: first(ciscoDescr, version)}
	if r.System.Name == "" {
		r.System.Name = prompt
	}
	name := ""
	for _, l := range strings.Split(out["show inventory"], "\n") {
		if m := ciscoInv.FindStringSubmatch(l); m != nil {
			name = m[1]
		} else if m := ciscoPID.FindStringSubmatch(l); m != nil {
			// шасси и члены стека; модули, блоки питания и трансиверы — не отдельные устройства
			low := strings.ToLower(name)
			if low == "chassis" || strings.HasPrefix(low, "switch ") && !strings.ContainsAny(low, "-/") || strings.Trim(low, "0123456789") == "" {
				r.Units = append(r.Units, snmpnet.Unit{Name: name, Vendor: "Cisco", Model: m[1], Serial: m[2]})
			}
		}
	}
	if u := (snmpnet.Unit{Name: "chassis", Vendor: "Cisco", Model: first(ciscoModel, version), Serial: first(ciscoSerial, version)}); len(r.Units) == 0 && (u.Model != "" || u.Serial != "") {
		r.Units = append(r.Units, u)
	}
	p := &ports{}
	var i *snmpnet.Interface
	members := map[int][]string{}
	in := false
	for _, l := range strings.Split(out["show interfaces"], "\n") {
		if m := ciscoPort.FindStringSubmatch(l); m != nil {
			i, in = p.add(m[1]), false
			i.AdminUp, i.OperUp = !strings.Contains(m[2], "administratively"), m[3] == "up"
			continue
		}
		if i == nil {
			continue
		}
		if v := first(ciscoMAC, l); v != "" {
			i.MAC = mac(v)
		} else if v := after(l, "Description"); v != "" {
			i.Alias = v
		} else if m := ciscoMTU.FindStringSubmatch(l); m != nil {
			i.MTU, i.SpeedMbps = int(num(m[1])), num(m[2])/1000
		} else if v := first(ciscoIP, l); v != "" {
			addr(i, v)
		} else if v := first(ciscoIn, l); v != "" {
			i.InOctets, in = num(v), true
		} else if v := first(ciscoOut, l); v != "" {
			i.OutOctets, i.Counters = num(v), in
		} else if _, v, ok := strings.Cut(l, "Members in this channel:"); ok {
			members[i.Index] = strings.Fields(v)
		}
	}
	setLAG(p, members)
	for _, l := range strings.Split(out["show ip arp"], "\n") {
		if f := strings.Fields(l); len(f) >= 6 && f[0] == "Internet" {
			arp(&r, f[1], f[3], p.index(f[5]))
		}
	}
	for _, l := range strings.Split(out["show mac address-table"], "\n") {
		if m := ciscoFDB.FindStringSubmatch(strings.TrimSpace(l)); m != nil {
			fdb(&r, m[2], m[1], p.index(m[4]), strings.EqualFold(m[3], "dynamic"))
		}
	}
	seen := map[int]bool{}
	var n *snmpnet.Neighbor
	for _, l := range strings.Split(out["show lldp neighbors detail"], "\n") {
		if v := after(l, "Local Intf"); v != "" {
			r.Neighbors = append(r.Neighbors, snmpnet.Neighbor{LocalPort: p.index(v)})
			n = &r.Neighbors[len(r.Neighbors)-1]
			seen[n.LocalPort] = true
		} else if n != nil {
			lldpLine(n, l, "Chassis id", "Port id", "Port Description", "System Name")
		}
	}
	// CDP — для портов, где соседа по LLDP нет; идентификатор устройства у CDP — его имя
	n = nil
	device := ""
	for _, l := range strings.Split(out["show cdp neighbors detail"], "\n") {
		if v := after(l, "Device ID"); v != "" {
			device = v
		} else if m := ciscoCDP.FindStringSubmatch(l); m != nil && !seen[p.index(m[1])] {
			r.Neighbors = append(r.Neighbors, snmpnet.Neighbor{LocalPort: p.index(m[1]), ChassisID: device, SysName: device, PortID: strings.TrimSpace(m[2]), PortDesc: strings.TrimSpace(m[2])})
		}
	}
	r.Neighbors, r.Interfaces = dropPhantoms(r.Neighbors), p.list
	return r
}

func lldpLine(n *snmpnet.Neighbor, l, chassisKey, portKey, descKey, nameKey string) {
	if v := after(l, chassisKey); v != "" {
		n.ChassisID = chassis(v)
	} else if v := after(l, portKey); v != "" {
		n.PortID = chassis(v)
	} else if v := after(l, descKey); v != "" {
		n.PortDesc = v
	} else if v := after(l, nameKey); v != "" && v != "--" {
		n.SysName = v
	}
}

func setLAG(p *ports, members map[int][]string) {
	for lag, names := range members {
		for _, n := range names {
			if i := p.find(n); i != nil && i.Index != lag {
				i.LAG = lag
			}
		}
	}
}

var (
	vrpDescr  = regexp.MustCompile(`(?m)^(VRP .*)$`)
	vrpModel  = regexp.MustCompile(`(?mi)^\s*(?:huawei|quidway) (.+?) (?:router )?uptime is`)
	vrpPort   = regexp.MustCompile(`^\s*(\S+) current state ?: ?(.+?)\s*(?:\(ifindex: ?\d+\))?\s*$`)
	vrpLine   = regexp.MustCompile(`^\s*Line protocol current state ?: ?(\S+)`)
	vrpMAC    = regexp.MustCompile(`(?i)Hardware address is ([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})`)
	vrpMTU    = regexp.MustCompile(`The Maximum (?:Transmit Unit|Frame Length) is (\d+)`)
	vrpIP     = regexp.MustCompile(`Internet Address is (?:allocated by DHCP, |negotiated, )?(\d+\.\d+\.\d+\.\d+/\d+)`)
	vrpSpeed  = regexp.MustCompile(`^\s*Speed ?: ?(\d+)`)
	vrpIn     = regexp.MustCompile(`(?i)^\s*Input\s*:\s*\d+\s+packets,\s+(\d+)\s+bytes`)
	vrpOut    = regexp.MustCompile(`(?i)^\s*Output\s*:\s*\d+\s+packets,\s+(\d+)\s+bytes`)
	vrpMember = regexp.MustCompile(`^\s*(\S+\d+/\S+)\s+(?:UP|DOWN)\s+\d+\s*$`)
	vrpFDB    = regexp.MustCompile(`(?i)^\s*([0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4})\s+(\d+)\S*\s+(\S+)\s+(\S+)`)
	vrpLLDP   = regexp.MustCompile(`^\s*(\S+) has \d+ neighbor`)
	vrpSerial = regexp.MustCompile(`^\s*(\d+)\s+(?:-\s+)?(\S{10,})\s+\d{4}-\d{2}-\d{2}`)
)

func parseHuawei(out map[string]string, prompt string) snmpnet.Result {
	version := out["display version"]
	r := snmpnet.Result{System: snmpnet.System{Name: prompt, Descr: "Huawei " + first(vrpDescr, version)}}
	model := first(vrpModel, version)
	for _, l := range strings.Split(out["display device manufacture-info"], "\n") {
		if m := vrpSerial.FindStringSubmatch(l); m != nil {
			r.Units = append(r.Units, snmpnet.Unit{Name: "slot " + m[1], Vendor: "Huawei", Model: model, Serial: m[2]})
		}
	}
	if len(r.Units) == 0 && model != "" {
		r.Units = []snmpnet.Unit{{Name: "chassis", Vendor: "Huawei", Model: model}}
	}
	p := &ports{}
	var i *snmpnet.Interface
	members := map[int][]string{}
	in := false
	for _, l := range strings.Split(out["display interface"], "\n") {
		if m := vrpPort.FindStringSubmatch(l); m != nil && m[1] != "protocol" {
			i, in = p.add(m[1]), false
			i.AdminUp = !strings.Contains(strings.ToLower(m[2]), "administratively")
			continue
		}
		if i == nil {
			continue
		}
		if v := first(vrpLine, l); v != "" {
			i.OperUp = strings.EqualFold(v, "up")
		} else if v := after(l, "Description"); v != "" {
			i.Alias = v
		} else if v := first(vrpMAC, l); v != "" {
			i.MAC = mac(v)
		} else if v := first(vrpIP, l); v != "" {
			addr(i, v)
		} else if v := first(vrpSpeed, l); v != "" {
			i.SpeedMbps = num(v)
		} else if v := first(vrpIn, l); v != "" {
			i.InOctets, in = num(v), true
		} else if v := first(vrpOut, l); v != "" {
			i.OutOctets, i.Counters = num(v), in
		} else if v := first(vrpMember, l); v != "" {
			members[i.Index] = append(members[i.Index], v)
		}
		if v := first(vrpMTU, l); v != "" {
			i.MTU = int(num(v))
		}
	}
	setLAG(p, members)
	for _, l := range strings.Split(out["display arp all"], "\n") {
		f := strings.Fields(l)
		for k := 2; k < len(f); k++ { // срок есть не у всех строк: порт — первое знакомое имя
			if n := p.index(f[k]); n > 0 {
				arp(&r, f[0], f[1], n)
				break
			}
		}
	}
	for _, l := range strings.Split(out["display mac-address"], "\n") {
		if m := vrpFDB.FindStringSubmatch(l); m != nil {
			fdb(&r, m[1], m[2], p.index(m[3]), strings.EqualFold(m[4], "dynamic"))
		}
	}
	port := 0
	for _, l := range strings.Split(out["display lldp neighbor"], "\n") {
		if v := first(vrpLLDP, l); v != "" {
			port = p.index(v)
		} else if after(l, "Neighbor index") != "" {
			r.Neighbors = append(r.Neighbors, snmpnet.Neighbor{LocalPort: port})
		} else if len(r.Neighbors) > 0 {
			lldpLine(&r.Neighbors[len(r.Neighbors)-1], l, "Chassis ID", "Port ID", "Port description", "System name")
		}
	}
	r.Neighbors, r.Interfaces = dropPhantoms(r.Neighbors), p.list
	return r
}

var (
	eltexUnit = regexp.MustCompile(`(?i)^\s*(\d+)\s+[0-9a-f:]{17}\s+\S+\s+(\S+)\s*$`)
	eltexPort = regexp.MustCompile(`^\s*((?:gi|te|fa|tw|hu|fo|xg|po|oob|vlan)\S*\d\S*|\d{1,4})\s+(?:(?:Trunk|Access|General|Customer)(?:\s*\(\d+\))?\s+)?(Up|Down)\s+(Up|Down|Not Present)\s*(.*?)\s*$`)
	eltexIP   = regexp.MustCompile(`(?i)^\s*(\d+\.\d+\.\d+\.\d+/\d+)\s+(vlan \d+|\S+)`)
	eltexARP  = regexp.MustCompile(`(?i)^\s*(vlan \d+)?\s*(\S+)?\s+(\d+\.\d+\.\d+\.\d+)\s+([0-9a-f:]{17})\s`)
	eltexLLDP = regexp.MustCompile(`(?i)^((?:gi|te|fa|tw|hu|fo|xg)\S+)\s+(\S+)\s+(\S+)\s+(.*?)\s*$`)
	eltexFDB  = regexp.MustCompile(`(?i)^\s*(\d+)\s+([0-9a-f:]{17})\s+(\S+)\s+(\S+)`)
	eltexSW   = regexp.MustCompile(`(?mi)^\s*(?:SW version|Version)\s*:?\s+(\S+)`)
)

func parseEltex(out map[string]string, prompt string) snmpnet.Result {
	r := snmpnet.Result{System: snmpnet.System{Name: prompt}}
	model, serial := "", ""
	for _, l := range strings.Split(out["show system"], "\n") {
		if v := after(l, "System Name"); v != "" {
			r.System.Name = v
		} else if v := after(l, "System Location"); v != "" {
			r.System.Location = v
		} else if v := after(l, "System Description"); v != "" {
			model = strings.Fields(v)[0]
			r.System.Descr = strings.TrimSpace("Eltex " + v + " " + first(eltexSW, out["show version"]))
		}
	}
	for _, l := range strings.Split(out["show system id"], "\n") {
		if m := eltexUnit.FindStringSubmatch(l); m != nil {
			r.Units = append(r.Units, snmpnet.Unit{Name: "unit " + m[1], Vendor: "Eltex", Model: model, Serial: m[2]})
		} else if v := after(l, "Serial number"); v != "" {
			serial = v
		}
	}
	if len(r.Units) == 0 && model != "" {
		r.Units = []snmpnet.Unit{{Name: "chassis", Vendor: "Eltex", Model: model, Serial: serial}}
	}
	p := &ports{}
	for _, l := range strings.Split(out["show interfaces description"], "\n") {
		if m := eltexPort.FindStringSubmatch(l); m != nil {
			name := m[1]
			if strings.Trim(name, "0123456789") == "" {
				name = "vlan " + name
			}
			i := p.add(name)
			i.AdminUp, i.OperUp, i.Alias = m[2] == "Up", m[3] == "Up", m[4]
		}
	}
	for _, l := range strings.Split(out["show ip interface"], "\n") {
		if m := eltexIP.FindStringSubmatch(l); m != nil {
			i := p.find(m[2])
			if i == nil {
				i = p.add(strings.ToLower(m[2]))
				i.AdminUp, i.OperUp = true, true
			}
			addr(i, m[1])
		}
	}
	for _, l := range strings.Split(out["show arp"], "\n") {
		if m := eltexARP.FindStringSubmatch(l); m != nil {
			n := p.index(m[1]) // адрес живёт на VLAN, порт в этой же строке — только направление
			if n == 0 {
				n = p.index(m[2])
			}
			arp(&r, m[3], m[4], n)
		}
	}
	for _, l := range strings.Split(out["show mac address-table"], "\n") {
		if m := eltexFDB.FindStringSubmatch(l); m != nil {
			fdb(&r, m[2], m[1], p.index(m[3]), strings.EqualFold(m[4], "dynamic"))
		}
	}
	for _, l := range strings.Split(out["show lldp neighbors"], "\n") {
		if m := eltexLLDP.FindStringSubmatch(l); m != nil && mac(m[2]) != "" {
			n := snmpnet.Neighbor{LocalPort: p.index(m[1]), ChassisID: mac(m[2]), PortID: chassis(m[3]), PortDesc: m[3]}
			if f := strings.Fields(m[4]); len(f) > 1 && len(f[0]) > 1 { // имя, возможности, срок; у безымянного — сразу возможности (B, R)
				n.SysName = f[0]
			}
			r.Neighbors = append(r.Neighbors, n)
		}
	}
	r.Neighbors, r.Interfaces = dropPhantoms(r.Neighbors), p.list
	return r
}

var terseKey = regexp.MustCompile(`(?:^|\s)([a-z][a-z0-9.\-]*)=`)
var terseFlags = regexp.MustCompile(`^\s*\d+\s+([A-Z ]*?)\s*[a-z]`)

// terse — строка RouterOS «0 R name=ether1 type=ether …»: флаги и значения (в значениях бывают пробелы).
func terse(l string) (string, map[string]string) {
	at := terseKey.FindAllStringSubmatchIndex(l, -1)
	if at == nil {
		return "", nil
	}
	v := map[string]string{}
	for i, m := range at {
		end := len(l)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		v[l[m[2]:m[3]]] = strings.Trim(strings.TrimSpace(l[m[1]:end]), `"`)
	}
	flags := ""
	if m := terseFlags.FindStringSubmatch(l); m != nil {
		flags = m[1]
	}
	return flags, v
}

func parseMikroTik(out map[string]string, _ string) snmpnet.Result {
	pairs := func(cmd string) map[string]string {
		v := map[string]string{}
		for _, l := range strings.Split(out[cmd], "\n") {
			if k, x, ok := strings.Cut(l, ":"); ok {
				v[strings.TrimSpace(k)] = strings.TrimSpace(x)
			}
		}
		return v
	}
	res, board := pairs("/system resource print"), pairs("/system routerboard print")
	r := snmpnet.Result{System: snmpnet.System{Name: pairs("/system identity print")["name"], Descr: "RouterOS " + res["version"] + " " + res["board-name"]}}
	model := board["model"]
	if model == "" {
		model = res["board-name"]
	}
	r.Units = []snmpnet.Unit{{Name: "router", Vendor: "MikroTik", Model: model, Serial: board["serial-number"]}}
	p := &ports{}
	each := func(cmd string, f func(flags string, v map[string]string)) {
		for _, l := range strings.Split(out[cmd], "\n") {
			if flags, v := terse(l); v != nil {
				f(flags, v)
			}
		}
	}
	each("/interface print terse without-paging", func(flags string, v map[string]string) {
		if v["name"] == "" {
			return
		}
		i := p.add(v["name"])
		i.MAC, i.Alias, i.MTU = mac(v["mac-address"]), v["comment"], int(num(v["actual-mtu"]))
		i.AdminUp, i.OperUp = !strings.Contains(flags, "X"), strings.Contains(flags, "R")
	})
	each("/ip address print terse without-paging", func(flags string, v map[string]string) {
		port := v["actual-interface"]
		if port == "" {
			port = v["interface"]
		}
		if i := p.find(port); i != nil && !strings.ContainsAny(flags, "XI") {
			addr(i, v["address"])
		}
	})
	each("/ip arp print terse without-paging", func(_ string, v map[string]string) { arp(&r, v["address"], v["mac-address"], p.index(v["interface"])) })
	each("/interface bridge host print terse without-paging", func(flags string, v map[string]string) {
		port := v["on-interface"]
		if port == "" {
			port = v["interface"]
		}
		fdb(&r, v["mac-address"], v["vid"], p.index(port), !strings.Contains(flags, "L") && v["local"] != "yes")
	})
	each("/ip neighbor print terse without-paging", func(_ string, v map[string]string) {
		port, _, _ := strings.Cut(v["interface"], ",")
		r.Neighbors = append(r.Neighbors, snmpnet.Neighbor{LocalPort: p.index(port), ChassisID: mac(v["mac-address"]), SysName: v["identity"], PortID: v["interface-name"], PortDesc: v["interface-name"], SysDesc: v["platform"]})
	})
	r.Neighbors, r.Interfaces = dropPhantoms(r.Neighbors), p.list
	return r
}
