package netcli

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/snmpnet"
)

// Вывод составлен по форматам производителей, адреса и номера вымышлены; на живых устройствах не проверялось.

var ciscoSample = map[string]string{
	"show version": `Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E3, RELEASE SOFTWARE (fc3)
SW-CORE-1 uptime is 1 year, 2 weeks
cisco WS-C2960X-24TS-L (APM86XXX) processor (revision B0) with 524288K bytes of memory.
Processor board ID FOC0000X0AA`,
	"show inventory": `NAME: "1", DESCR: "WS-C2960X-24TS-L"
PID: WS-C2960X-24TS-L  , VID: V02  , SN: FOC0000X0AA

NAME: "GigabitEthernet1/0/25", DESCR: "1000BaseSX SFP"
PID: GLC-SX-MM , VID: V01 , SN: AGM0000`,
	"show interfaces": `Vlan10 is up, line protocol is up
  Hardware is EtherSVI, address is 0011.2233.4440 (bia 0011.2233.4440)
  Description: management
  Internet address is 192.0.2.2/24
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
GigabitEthernet1/0/1 is up, line protocol is up (connected)
  Hardware is Gigabit Ethernet, address is 0011.2233.4401 (bia 0011.2233.4401)
  MTU 1500 bytes, BW 1000000 Kbit/sec, DLY 10 usec,
     1000 packets input, 640000 bytes, 0 no buffer
     2000 packets output, 128000 bytes, 0 underruns
GigabitEthernet1/0/2 is administratively down, line protocol is down (disabled)
  Hardware is Gigabit Ethernet, address is 0011.2233.4402 (bia 0011.2233.4402)
Port-channel1 is up, line protocol is up (connected)
  Members in this channel: Gi1/0/1 `,
	"show ip arp": `Protocol  Address          Age (min)  Hardware Addr   Type   Interface
Internet  192.0.2.1              12   00aa.bbcc.dd01  ARPA   Vlan10
Internet  192.0.2.9               0   Incomplete      ARPA`,
	"show mac address-table": `          Mac Address Table
Vlan    Mac Address       Type        Ports
----    -----------       --------    -----
 All    0100.0ccc.cccc    STATIC      CPU
  10    00aa.bbcc.dd01    DYNAMIC     Gi1/0/1`,
	"show lldp neighbors detail": `------------------------------------------------
Local Intf: Gi1/0/1
Chassis id: 00aa.bbcc.dd01
Port id: ge-0/0/1
Port Description: uplink
System Name: edge.example.test

System Description:
Example OS`,
	"show cdp neighbors detail": `-------------------------
Device ID: SW-ACC-7
Entry address(es):
  IP address: 192.0.2.7
Platform: cisco WS-C2960,  Capabilities: Switch IGMP
Interface: GigabitEthernet1/0/2,  Port ID (outgoing port): GigabitEthernet0/1
-------------------------
Device ID: edge.example.test
Interface: GigabitEthernet1/0/1,  Port ID (outgoing port): ge-0/0/1`}

func byName(r snmpnet.Result, name string) snmpnet.Interface {
	for _, i := range r.Interfaces {
		if i.Name == name {
			return i
		}
	}
	return snmpnet.Interface{}
}

func TestParseCisco(t *testing.T) {
	r := parseCisco(ciscoSample, "SW-CORE-1")
	g1, vlan := byName(r, "GigabitEthernet1/0/1"), byName(r, "Vlan10")
	if r.System.Name != "SW-CORE-1" || !strings.Contains(r.System.Descr, "15.2(7)E3") || len(r.Units) != 1 || r.Units[0].Serial != "FOC0000X0AA" {
		t.Fatalf("%+v %+v", r.System, r.Units)
	}
	if !g1.OperUp || g1.MAC != "00:11:22:33:44:01" || g1.SpeedMbps != 1000 || !g1.Counters || g1.InOctets != 640000 || g1.OutOctets != 128000 || g1.LAG != byName(r, "Port-channel1").Index ||
		byName(r, "GigabitEthernet1/0/2").AdminUp || vlan.Alias != "management" || vlan.Addresses[0].String() != "192.0.2.2/24" {
		t.Fatalf("%+v", r.Interfaces)
	}
	if len(r.ARP) != 1 || r.ARP[0].IfIndex != vlan.Index || len(r.FDB) != 1 || r.FDB[0].IfIndex != g1.Index || r.FDB[0].VLAN != 10 {
		t.Fatalf("%+v %+v", r.ARP, r.FDB)
	}
	// CDP дополняет LLDP, а не повторяет его
	if len(r.Neighbors) != 2 || r.Neighbors[0].ChassisID != "00:aa:bb:cc:dd:01" || r.Neighbors[0].SysName != "edge.example.test" || r.Neighbors[1].SysName != "SW-ACC-7" {
		t.Fatalf("%+v", r.Neighbors)
	}
}

func TestParseHuawei(t *testing.T) {
	r := parseHuawei(map[string]string{
		"display version": `Huawei Versatile Routing Platform Software
VRP (R) software, Version 5.170 (S5735 V200R019C10SPC500)
HUAWEI S5735-L24T4X-A Routing Switch uptime is 10 weeks, 1 day`,
		"display device manufacture-info": `Slot  Card  Serial-number          Manu-date
0     -     2102350000000000000A   2020-01-02`,
		"display interface": `GigabitEthernet0/0/1 current state : UP
Line protocol current state : UP
Description:to core
Switch Port, Link-type : trunk(configured),
PVID :    1, TPID : 8100(Hex), The Maximum Frame Length is 9216
IP Sending Frames' Format is PKTFMT_ETHNT_2, Hardware address is 00aa-bbcc-0001
Speed : 1000,  Loopback: NONE
Input:  100 packets, 5000 bytes
Output:  200 packets, 7000 bytes

Vlanif20 current state : UP
Line protocol current state : UP
Description:
Route Port,The Maximum Transmit Unit is 1500
Internet Address is 198.51.100.2/24
IP Sending Frames' Format is PKTFMT_ETHNT_2, Hardware address is 00aa-bbcc-0000

Eth-Trunk1 current state : Administratively DOWN
Line protocol current state : DOWN
-----------------------------------------------------
PortName                      Status      Weight
-----------------------------------------------------
GigabitEthernet0/0/1          UP          1`,
		"display arp all": `IP ADDRESS      MAC ADDRESS     EXPIRE(M) TYPE        INTERFACE   VPN-INSTANCE
198.51.100.2    00aa-bbcc-0000            I -         Vlanif20
198.51.100.1    00aa-bbcc-ff01  18        D-0         Vlanif20`,
		"display mac-address": `MAC Address    VLAN/VSI                          Learned-From        Type
00aa-bbcc-ff01 20/-                              GE0/0/1             dynamic`,
		"display lldp neighbor": `GigabitEthernet0/0/1 has 1 neighbor(s):

Neighbor index :1
Chassis type   :MAC address
Chassis ID     :00aa-bbcc-ff01
Port ID type   :Interface name
Port ID        :GigabitEthernet0/0/24
Port description    :--
System name         :CORE`}, "ACCESS-2")
	g1, vlan := byName(r, "GigabitEthernet0/0/1"), byName(r, "Vlanif20")
	if r.System.Name != "ACCESS-2" || r.Units[0].Serial != "2102350000000000000A" || r.Units[0].Model != "S5735-L24T4X-A Routing Switch" {
		t.Fatalf("%+v %+v", r.System, r.Units)
	}
	if !g1.OperUp || g1.Alias != "to core" || g1.MTU != 9216 || g1.InOctets != 5000 || !g1.Counters || g1.LAG != byName(r, "Eth-Trunk1").Index || byName(r, "Eth-Trunk1").AdminUp || vlan.Addresses[0].String() != "198.51.100.2/24" {
		t.Fatalf("%+v", r.Interfaces)
	}
	if len(r.ARP) != 2 || r.ARP[1].IfIndex != vlan.Index || len(r.FDB) != 1 || r.FDB[0].IfIndex != g1.Index || len(r.Neighbors) != 1 || r.Neighbors[0].SysName != "CORE" || r.Neighbors[0].ChassisID != "00:aa:bb:cc:ff:01" {
		t.Fatalf("%+v %+v %+v", r.ARP, r.FDB, r.Neighbors)
	}
}

func TestParseMikroTik(t *testing.T) {
	r := parseMikroTik(map[string]string{
		"/system identity print":    "  name: gw-1",
		"/system resource print":    "  uptime: 1w2d\n  version: 7.12 (stable)\n  board-name: RB4011iGS+",
		"/system routerboard print": "  routerboard: yes\n  model: RB4011iGS+\n  serial-number: AAAA0BBBB111",
		"/interface print terse without-paging": ` 0 R  comment=uplink to isp name=ether1 default-name=ether1 type=ether mtu=1500 actual-mtu=1500 mac-address=02:00:00:00:00:01
 1 X  name=ether2 type=ether mtu=1500 mac-address=02:00:00:00:00:02
 2 R  name=bridge type=bridge actual-mtu=1500 mac-address=02:00:00:00:00:03`,
		"/ip address print terse without-paging":            " 0   address=203.0.113.1/24 network=203.0.113.0 interface=bridge actual-interface=bridge",
		"/ip arp print terse without-paging":                " 0 DC address=203.0.113.5 mac-address=02:00:00:00:00:55 interface=bridge published=no",
		"/interface bridge host print terse without-paging": " 0 D  mac-address=02:00:00:00:00:55 vid=5 interface=ether1 bridge=bridge on-interface=ether1\n 1 DL mac-address=02:00:00:00:00:03 interface=bridge bridge=bridge on-interface=bridge",
		"/ip neighbor print terse without-paging":           " 0 interface=ether1,bridge address=203.0.113.9 mac-address=02:00:00:00:00:99 identity=sw access 9 platform=MikroTik interface-name=ether24"}, "")
	e1, br := byName(r, "ether1"), byName(r, "bridge")
	if r.System.Name != "gw-1" || r.Units[0].Serial != "AAAA0BBBB111" || e1.Alias != "uplink to isp" || !e1.OperUp || byName(r, "ether2").AdminUp || br.Addresses[0].String() != "203.0.113.1/24" {
		t.Fatalf("%+v", r)
	}
	if len(r.ARP) != 1 || r.ARP[0].IfIndex != br.Index || len(r.FDB) != 1 || r.FDB[0].IfIndex != e1.Index || len(r.Neighbors) != 1 || r.Neighbors[0].SysName != "sw access 9" || r.Neighbors[0].LocalPort != e1.Index {
		t.Fatalf("%+v %+v %+v", r.ARP, r.FDB, r.Neighbors)
	}
}

func TestParseEltex(t *testing.T) {
	r := parseEltex(map[string]string{
		"show system":    "System Description:                       MES2324 AC 28-port 1G/10G Managed Switch\nSystem Name:                              mes-1\nSystem Location:                          lab",
		"show system id": "Unit    MAC address    Hardware version Serial number\n---- ----------------- ---------------- -------------\n 1   02:00:00:00:10:00     01.00.01      ES00000001",
		"show interfaces description": `                  Admin  Link
Port       State  State       Description
-------- ------ ----------- -----------
gi1/0/1  Up     Up          server
gi1/0/2  Up     Down

Vlan     Admin State  Link State  Description
10       Up           Up          mgmt`,
		"show ip interface":      "    IP Address         I/F       Type     Status\n------------------ --------- ----------- -------\n192.0.2.20/24      vlan 10   Static      Valid",
		"show arp":               "  VLAN    Interface     IP address        HW address          status\nvlan 10  gi1/0/1  192.0.2.21   02:00:00:00:20:01  dynamic",
		"show mac address-table": "  Vlan      Mac Address       Port       Type\n 10   02:00:00:00:20:01  gi1/0/1  dynamic\n 10   02:00:00:00:10:00   0   self",
		"show lldp neighbors":    "gi1/0/1   02:00:00:00:20:01   ge1   srv-1   B   105"}, "mes-1")
	g1, vlan := byName(r, "gi1/0/1"), byName(r, "vlan 10")
	if r.System.Name != "mes-1" || r.Units[0].Model != "MES2324" || r.Units[0].Serial != "ES00000001" || !g1.OperUp || g1.Alias != "server" || vlan.Addresses[0].String() != "192.0.2.20/24" {
		t.Fatalf("%+v", r)
	}
	if len(r.ARP) != 1 || r.ARP[0].IfIndex != vlan.Index || len(r.FDB) != 1 || len(r.Neighbors) != 1 || r.Neighbors[0].SysName != "srv-1" {
		t.Fatalf("%+v %+v %+v", r.ARP, r.FDB, r.Neighbors)
	}
}

// device — SSH-сервер с поведением коммутатора: exec закрывает соединение, оболочка печатает приглашение и листает вывод.
func device(t *testing.T, prompt string, answers map[string]string, seen *[]string) Dial {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	signer, _ := ssh.NewSignerFromKey(key)
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	l, e := net.Listen("tcp", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			nc, e := l.Accept()
			if e != nil {
				return
			}
			go func() {
				conn, chans, reqs, e := ssh.NewServerConn(nc, cfg)
				if e != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nch := range chans {
					ch, rs, _ := nch.Accept()
					for r := range rs {
						_ = r.Reply(true, nil)
						if r.Type == "exec" {
							_, _ = ch.Write([]byte("% Invalid input detected\r\n"))
							conn.Close()
							return
						}
						if r.Type == "shell" {
							go func() {
								_, _ = ch.Write([]byte("\r\nWelcome\r\n" + prompt))
								in := bufio.NewReader(ch)
								for {
									cmd, e := in.ReadString('\n')
									if e != nil {
										return
									}
									cmd = strings.TrimSpace(cmd)
									*seen = append(*seen, cmd)
									out, ok := answers[cmd]
									if !ok {
										out = "% Invalid input detected"
									}
									_, _ = ch.Write([]byte(cmd + "\r\n"))
									head, tail, more := strings.Cut(out, "\n")
									_, _ = ch.Write([]byte(head + "\r\n"))
									if more && cmd == "show version" { // листание не отключилось
										_, _ = ch.Write([]byte(" --More-- "))
										if b, _ := in.ReadByte(); b != ' ' {
											return
										}
										_, _ = ch.Write([]byte(strings.Repeat("\b", 10) + strings.Repeat(" ", 10) + strings.Repeat("\b", 10)))
									}
									if more {
										_, _ = ch.Write([]byte(strings.ReplaceAll(tail, "\n", "\r\n") + "\r\n"))
									}
									_, _ = ch.Write([]byte(prompt))
								}
							}()
						}
					}
				}
			}()
		}
	}()
	return func(context.Context) (*ssh.Client, error) {
		return ssh.Dial("tcp", l.Addr().String(), &ssh.ClientConfig{HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	}
}

func TestShellDialogue(t *testing.T) {
	ctx, stop := context.WithTimeout(context.Background(), 30*time.Second)
	defer stop()
	var seen []string
	dial := device(t, "SW-CORE-1#", ciscoSample, &seen)
	name, e := Detect(ctx, dial)
	if e != nil || name != Cisco {
		t.Fatal(name, e)
	}
	seen = nil
	r, e := Collect(ctx, name, dial)
	if e != nil || r.System.Name != "SW-CORE-1" || len(r.Interfaces) != 4 || len(r.Neighbors) != 2 || r.Tables["fdb"] != snmpnet.StatusOK {
		t.Fatalf("%v %+v", e, r)
	}
	for _, c := range seen { // только просмотр: ничего, кроме закрытого списка
		if !strings.HasPrefix(c, "show ") && !strings.HasPrefix(c, "terminal ") {
			t.Fatal("не команда просмотра:", c)
		}
	}
	defer func(d time.Duration) { loginWait = d }(loginWait)
	loginWait = time.Second
	var none []string
	if _, e = Detect(ctx, device(t, "user@box:~$", nil, &none)); !errors.Is(e, ErrUnknown) {
		t.Fatal("обычная оболочка принята за сетевую ОС:", e)
	}
}
