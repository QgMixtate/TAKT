package collector

import (
	"net"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

const procRoute = `Iface	Destination	Gateway 	Flags	RefCnt	Use	Metric	Mask		MTU	Window	IRTT
eth0	00000000	016CAA0A	0003	0	0	100	00000000	0	0	0
eth0	006CAA0A	00000000	0001	0	0	100	00FFFFFF	0	0	0
eth0	000014AC	FE6CAA0A	0003	0	0	0	0000FFFF	0	0	0
docker0	000011AC	00000000	0001	0	0	0	0000FFFF	0	0	0
eth0	000020AC	FE6CAA0A	0002	0	0	0	0000FFFF	0	0	0
eth0	000030AC	FE6CAA0A	0003	0	0	0	00FF00FF	0	0	0
`

const procARP = `IP address       HW type     Flags       HW address            Mask     Device
10.170.108.1     0x1         0x2         52:54:00:aa:bb:cc     *        eth0
10.170.108.9     0x1         0x0         00:00:00:00:00:00     *        eth0
10.170.108.20    0x1         0x2         52:54:00:AA:BB:DD     *        eth0
`

// C58.02: /proc/net/route — шлюз, подключённые сети, маска; выключенные (без RTF_UP) и маски с дырками — пропуск.
func TestParseProcRoutes(t *testing.T) {
	got := parseProcRoutes(procRoute)
	want := []contracts.NetworkRoute{
		{Prefix: "0.0.0.0/0", Gateway: "10.170.108.1", Interface: "eth0", Metric: 100},
		{Prefix: "10.170.108.0/24", Interface: "eth0", Metric: 100},
		{Prefix: "172.20.0.0/16", Gateway: "10.170.108.254", Interface: "eth0"},
		{Prefix: "172.17.0.0/16", Interface: "docker0"},
	}
	if len(got) != len(want) {
		t.Fatalf("routes %+v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("route %d: %+v want %+v", i, got[i], want[i])
		}
	}
}

func TestParseProcNeighbors(t *testing.T) {
	got := parseProcNeighbors(procARP)
	if len(got) != 2 || got[0].IP != "10.170.108.1" || got[1].MAC != "52:54:00:aa:bb:dd" || got[1].Interface != "eth0" {
		t.Fatalf("neighbors %+v", got)
	}
}

// Отчёт по подменённым таблицам ОС проходит проверку контракта; loopback и туннель распознаются по флагам.
func TestNetworksReportFromOS(t *testing.T) {
	oi, or, on := osInterfaces, osRoutes, osNeighbors
	defer func() { osInterfaces, osRoutes, osNeighbors = oi, or, on }()
	osInterfaces = func() ([]net.Interface, error) {
		return []net.Interface{{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback}, {Index: 3, Name: "wg0", Flags: net.FlagUp | net.FlagPointToPoint}}, nil
	}
	osRoutes = func() (string, error) { return procRoute, nil }
	osNeighbors = func() (string, error) { return procARP, nil }
	c := &Collector{}
	c.Claims.Tenant, c.Claims.Source, c.Claims.Generation = identifier.New(), identifier.New(), identifier.New()
	r, e := c.networksReport(time.Now())
	if e != nil {
		t.Fatal(e)
	}
	if len(r.Interfaces) != 2 || r.Interfaces[0].Kind != "loopback" || r.Interfaces[1].Kind != "tunnel" || len(r.Routes) != 4 || len(r.Neighbors) != 2 {
		t.Fatalf("report %+v", r)
	}
}

func TestOSName(t *testing.T) {
	if got := parseOSRelease("NAME=\"Astra Linux\"\nVERSION_ID=1.7_x86-64\nPRETTY_NAME=\"Astra Linux 1.7 x86-64\"\n"); got != "Astra Linux 1.7 x86-64" {
		t.Fatal(got)
	}
	if got := parseOSRelease("NAME=Debian\nVERSION_ID=\"12\"\n"); got != "Debian 12" {
		t.Fatal(got)
	}
	long := clipOSName("Операционная система специального назначения «Астра Линукс» 1.7\tверсия")
	if len(long) > 64 || !utf8.ValidString(long) {
		t.Fatal(long)
	}
}
