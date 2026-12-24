package redfish

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"strconv"
	"testing"
	"time"
)

// Живая проверка: ipmi_sim (OpenIPMI) или настоящий BMC; без переменных пропускается.
func TestIPMILive(t *testing.T) {
	port, _ := strconv.Atoi(os.Getenv("SURVEYSCAN_IPMI_PORT"))
	if port == 0 {
		t.Skip("SURVEYSCAN_IPMI_PORT не задан")
	}
	defer func(p int) { ipmiPort = p }(ipmiPort)
	ipmiPort = port
	at := Target{Host: os.Getenv("SURVEYSCAN_IPMI_HOST"), User: os.Getenv("SURVEYSCAN_IPMI_USER"), Password: []byte(os.Getenv("SURVEYSCAN_IPMI_PASSWORD")), Timeout: time.Minute}
	inv, e := CollectIPMI(context.Background(), at)
	if e != nil {
		t.Fatal(e)
	}
	s, c := inv.Systems[0], inv.Chassis[0]
	t.Logf("%+v\n%+v\n%+v\n%v", s, c, inv.Managers[0], inv.Errors)
	if s.SerialNumber == "" || s.Model == "" || s.PowerState == "" || c.MaxTempC == 0 {
		t.Fatal("нет паспорта или датчиков")
	}
	id := "00000000-0000-4000-8000-000000000001"
	validateSnapshot(t, Snapshot(inv, at.Host, &id, time.Now()))
	at.Password = []byte("wrong")
	if _, e = CollectIPMI(context.Background(), at); !errors.Is(e, ErrAuth) {
		t.Fatal(e)
	}
	ipmiPort = 1
	at.Timeout = 5 * time.Second
	if _, e = CollectIPMI(context.Background(), at); !errors.Is(e, ErrNotRedfish) {
		t.Fatal(e)
	}
}

func TestSystemUUIDByteOrder(t *testing.T) {
	want := "4c4c4544-0042-3110-8030-b4c04f4e3332"
	for name, raw := range map[string]string{"сетевой": "4c4c4544004231108030b4c04f4e3332", "SMBIOS": "44454c4c420010318030b4c04f4e3332"} {
		var g [16]byte
		_, _ = hex.Decode(g[:], []byte(raw))
		if got := systemUUID(g); got != want {
			t.Errorf("%s: %q", name, got)
		}
	}
	if got := systemUUID([16]byte{}); got != "" {
		t.Error(got)
	}
}
