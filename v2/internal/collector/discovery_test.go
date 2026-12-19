package collector

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRunDiscoveryLimitsAndMerge(t *testing.T) {
	for _, bad := range []discoveryJob{{CIDR: "10.0.0.0/21", Probes: []string{"tcp"}, Ports: []int{22}, Rate: 50, TimeoutMS: 1000},
		{CIDR: "127.0.0.0/30", Probes: []string{"tcp"}, Ports: []int{22}, Rate: 51, TimeoutMS: 1000},
		{CIDR: "fd00::/120", Probes: []string{"tcp"}, Ports: []int{22}, Rate: 50, TimeoutMS: 1000}} {
		if _, _, _, err := runDiscovery(context.Background(), bad, nil); err == nil {
			t.Fatalf("job outside D-13 accepted: %+v", bad)
		}
	}
	old := arpTable
	defer func() { arpTable = old }()
	arpTable = func() (string, error) {
		return "IP address       HW type     Flags       HW address            Mask     Device\n127.0.0.2        0x1         0x2         AA:BB:CC:DD:EE:02     *        lo\n10.9.9.9         0x1         0x2         aa:bb:cc:dd:ee:09     *        eth0\n", nil
	}
	oldLookup := reverseLookup
	defer func() { reverseLookup = oldLookup }()
	reverseLookup = func(_ context.Context, addr string) ([]string, error) {
		if addr == "127.0.0.2" {
			return []string{"Node2.Lab."}, nil
		}
		return nil, errors.New("no such host")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	prog := &scanProgress{}
	n, hosts, errs, err := runDiscovery(ctx, discoveryJob{CIDR: "127.0.0.0/30", Probes: []string{"tcp", "arp"}, Ports: []int{22, 80}, Rate: 50, TimeoutMS: 300}, prog)
	if err != nil || n != 2 || len(errs) != 0 {
		t.Fatalf("run: n=%d errs=%v err=%v", n, errs, err)
	}
	// макет 63: ход — пройдены оба адреса, оба ответили (ARP шагом не считается)
	if total, done, found := prog.snapshot(); total != 2 || done != 2 || len(found) != 2 {
		t.Fatalf("progress %d/%d %v", done, total, found)
	}
	// loopback отвечает RST на закрытые порты — узлы .1 и .2 живы; 10.9.9.9 из ARP вне подсети отброшен
	if len(hosts) != 2 || hosts[0].IP != "127.0.0.1" || hosts[1].IP != "127.0.0.2" || hosts[1].MAC == nil || *hosts[1].MAC != "aa:bb:cc:dd:ee:02" ||
		hosts[0].PTR != "" || hosts[1].PTR != "node2.lab" {
		t.Fatalf("hosts %+v", hosts)
	}
}

// C58.03: «Сканировать сейчас» по части сегмента — пробы только по адресам диапазона; ARP-соседи вне диапазона
// отбрасываются; диапазон вне CIDR задания — отказ.
func TestRunDiscoveryRange(t *testing.T) {
	old := arpTable
	defer func() { arpTable = old }()
	arpTable = func() (string, error) {
		return "IP address       HW type     Flags       HW address            Mask     Device\n127.0.0.2        0x1         0x2         aa:bb:cc:dd:ee:02     *        lo\n127.0.0.3        0x1         0x2         aa:bb:cc:dd:ee:03     *        lo\n", nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	n, hosts, errs, err := runDiscovery(ctx, discoveryJob{CIDR: "127.0.0.0/29", RangeFrom: "127.0.0.2", RangeTo: "127.0.0.2", Probes: []string{"tcp", "arp"}, Ports: []int{22}, Rate: 50, TimeoutMS: 300}, nil)
	if err != nil || n != 1 || len(errs) != 0 || len(hosts) != 1 || hosts[0].IP != "127.0.0.2" {
		t.Fatalf("range scan: n=%d hosts=%+v errs=%v err=%v", n, hosts, errs, err)
	}
	if _, _, _, err = runDiscovery(ctx, discoveryJob{CIDR: "127.0.0.0/30", RangeFrom: "127.0.0.2", RangeTo: "127.0.0.9", Probes: []string{"tcp"}, Ports: []int{22}, Rate: 50, TimeoutMS: 300}, nil); err == nil {
		t.Fatal("range outside CIDR accepted")
	}
}
