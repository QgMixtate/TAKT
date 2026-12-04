package sources

import (
	"strconv"
	"testing"

	"github.com/QgMixtate/surveyscan/v2/contracts"
)

// C58.02: сеть интерфейса ≤ /22 — активный сегмент; docker/мосты/туннели/loopback/link-local/IPv6/«точка-точка» —
// отсечь; шире /22 и за маршрутизатором — предложение; маршрут по умолчанию и маршрут через docker — отсечь.
func TestClassifyNetworks(t *testing.T) {
	r := contracts.NetworksReport{
		Interfaces: []contracts.NetworkInterface{
			{Name: "lo", Kind: "loopback", Up: true, Addresses: []string{"127.0.0.1/8", "::1/128"}},
			{Name: "eth0", Kind: "ethernet", Up: true, Addresses: []string{"10.170.108.15/24", "fe80::1/64", "169.254.3.3/16"}},
			{Name: "eth1", Kind: "ethernet", Up: true, Addresses: []string{"10.20.0.5/16"}},
			{Name: "eth2", Kind: "ethernet", Up: false, Addresses: []string{"192.168.50.2/24"}},
			{Name: "eth3", Kind: "ethernet", Up: true, Addresses: []string{"192.0.2.1/31"}},
			{Name: "docker0", Kind: "ethernet", Up: true, Addresses: []string{"172.17.0.1/16"}},
			{Name: "br-3f2a", Kind: "ethernet", Up: true, Addresses: []string{"172.18.0.1/24"}},
			{Name: "br0", Kind: "ethernet", Up: true, Addresses: []string{"10.30.1.10/23"}},
			{Name: "wg0", Kind: "tunnel", Up: true, Addresses: []string{"10.99.0.2/24"}},
		},
		Routes: []contracts.NetworkRoute{
			{Prefix: "0.0.0.0/0", Gateway: "10.170.108.1", Interface: "eth0"},
			{Prefix: "10.170.108.0/24", Interface: "eth0"},
			{Prefix: "10.40.0.0/24", Gateway: "10.170.108.254", Interface: "eth0"},
			{Prefix: "10.0.0.0/8", Gateway: "10.170.108.254", Interface: "eth0"},
			{Prefix: "172.30.0.0/24", Gateway: "172.17.0.2", Interface: "docker0"},
			{Prefix: "10.40.0.0/24", Gateway: "10.170.108.253", Interface: "eth0"},
		},
	}
	got := map[string]SegmentCandidate{}
	for _, c := range ClassifyNetworks(r) {
		if c.Decision != "ignore" {
			if _, dup := got[c.CIDR]; dup {
				t.Fatalf("duplicate candidate %s", c.CIDR)
			}
		}
		got[c.CIDR+"/"+c.Interface] = c
		got[c.CIDR] = c
	}
	for cidr, want := range map[string]string{
		"10.170.108.0/24": "active/interface", "10.30.0.0/23": "active/interface", "10.20.0.0/16": "propose/too_wide",
		"10.40.0.0/24": "propose/routed", "10.0.0.0/8": "propose/too_wide",
		"127.0.0.0/8": "ignore/loopback", "169.254.0.0/16": "ignore/link_local", "fe80::/64": "ignore/ipv6",
		"192.168.50.0/24": "ignore/down", "192.0.2.0/31": "ignore/point_to_point", "172.17.0.0/16": "ignore/virtual_interface",
		"172.18.0.0/24": "ignore/virtual_interface", "10.99.0.0/24": "ignore/virtual_interface", "0.0.0.0/0": "ignore/default_route",
		"172.30.0.0/24": "ignore/virtual_interface",
	} {
		c, ok := got[cidr]
		if !ok || c.Decision+"/"+c.Reason != want {
			t.Errorf("%s: got %+v want %s", cidr, c, want)
		}
	}
	if got["10.40.0.0/24"].Via != "10.170.108.254" {
		t.Fatalf("first gateway kept: %+v", got["10.40.0.0/24"])
	}
}

// C58.03: «Сканировать сейчас» — адрес, диапазон (полный и по последнему октету), подсеть (без адреса сети и
// широковещательного; /31–/32 целиком); больше 1024 адресов, обратный диапазон, IPv6 и мусор — отказ.
func TestParseScanTarget(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.5": "10.0.0.5-10.0.0.5/1", " 10.0.0.10 - 10.0.0.50 ": "10.0.0.10-10.0.0.50/41", "10.0.0.10-50": "10.0.0.10-10.0.0.50/41",
		"10.0.0.0/24": "10.0.0.1-10.0.0.254/254", "10.0.0.7/24": "10.0.0.1-10.0.0.254/254", "10.0.0.4/31": "10.0.0.4-10.0.0.5/2",
		"10.0.0.0/22": "10.0.0.1-10.0.3.254/1022", "10.0.0.200-10.0.4.199": "10.0.0.200-10.0.4.199/1024",
	} {
		from, to, n, err := ParseScanTarget(in)
		if got := from.String() + "-" + to.String() + "/" + strconv.Itoa(n); err != nil || got != want {
			t.Errorf("%q: got %s %v, want %s", in, got, err, want)
		}
	}
	for _, in := range []string{"10.0.0.0/21", "10.0.0.0-10.0.4.0", "10.0.0.50-10", "fd00::1", "10.0.0.0/24x", "", "10.0.0.1-300", "host"} {
		if _, _, _, err := ParseScanTarget(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}
