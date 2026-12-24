package snmpnet

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

type liveKeys struct{}

func (liveKeys) Read(_ context.Context, alias string) ([]byte, error) {
	return []byte("synthetic-" + alias + "-key"), nil
}

// Живой SNMP-агент net-snmp (тот же, что в VyOS и большинстве Linux-устройств): все сочетания SNMPv3 authPriv,
// которые предлагает интерфейс, и отказ при неверном ключе. Без snmpd тест пропускается.
func TestLiveNetSNMP(t *testing.T) {
	bin, err := exec.LookPath("snmpd")
	if err != nil {
		t.Skip("snmpd is not installed")
	}
	l, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.LocalAddr().String()
	l.Close()
	dir := t.TempDir()
	conf := "agentAddress udp:" + addr + "\nsysName vyos-edge-01\nsysDescr VyOS 1.5\nsysLocation lab\n"
	combos := [][2]string{{"SHA", "AES"}, {"SHA256", "AES"}, {"SHA512", "AES"}, {"SHA256", "AES256"}, {"SHA512", "AES256"}, {"SHA", "AES256C"}}
	proto := map[string]string{"SHA": "SHA", "SHA256": "SHA-256", "SHA512": "SHA-512", "AES": "AES", "AES256": "AES-256", "AES256C": "AES-256-C"}
	conf += "rocommunity synthetic-community-key\n"
	for i, c := range combos {
		conf += fmt.Sprintf("createUser u%d %s synthetic-auth-key %s synthetic-priv-key\nrouser u%d priv .1\n", i, proto[c[0]], proto[c[1]], i)
	}
	if err = os.WriteFile(filepath.Join(dir, "snmpd.conf"), []byte(conf), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-f", "-Lf", filepath.Join(dir, "log"), "-C", "-c", filepath.Join(dir, "snmpd.conf"), "-p", filepath.Join(dir, "pid"))
	cmd.Env = append(os.Environ(), "SNMP_PERSISTENT_DIR="+dir)
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	ctx := context.Background()
	p := Profile{User: "u0", AuthProto: "SHA", PrivProto: "AES", AuthAlias: "auth", PrivAlias: "priv", Timeout: time.Second}
	for i := 0; ; i++ { // агент поднимается не сразу
		if _, err = Collect(ctx, liveKeys{}, addr, p); err == nil {
			break
		}
		if i == 10 {
			log, _ := os.ReadFile(filepath.Join(dir, "log"))
			t.Fatalf("snmpd did not answer: %v\n%s", err, log)
		}
		time.Sleep(300 * time.Millisecond)
	}
	for i, c := range combos {
		p.User, p.AuthProto, p.PrivProto = fmt.Sprintf("u%d", i), c[0], c[1]
		r, err := Collect(ctx, liveKeys{}, addr, p)
		if err != nil {
			t.Errorf("%s/%s: %v", c[0], c[1], err)
			continue
		}
		if r.System.Name != "vyos-edge-01" || r.System.Descr != "VyOS 1.5" || len(r.Interfaces) == 0 {
			t.Errorf("%s/%s: %+v", c[0], c[1], r.System)
		}
		if i == 0 {
			if len(r.Volumes) == 0 || r.Volumes[0].Total == 0 {
				t.Errorf("volumes: %+v", r.Volumes)
			}
			t.Logf("tables: %+v, interfaces %d, sections %d", r.Tables, len(r.Interfaces), len(Sections12(r, time.Now())))
		}
	}
	p.User, p.AuthAlias = "u0", "wrong"
	if _, err = Collect(ctx, liveKeys{}, addr, p); err != ErrAuth {
		t.Errorf("wrong key must be an auth failure: %v", err)
	}
	if r, err := Collect(ctx, liveKeys{}, addr, Profile{Community: "community", Timeout: time.Second}); err != nil || r.System.Name != "vyos-edge-01" {
		t.Errorf("SNMPv2c: %v %+v", err, r.System)
	}
	if _, err = Collect(ctx, liveKeys{}, addr, Profile{Community: "wrong", Timeout: 300 * time.Millisecond}); err != ErrAuth {
		t.Errorf("wrong community must be an auth failure: %v", err)
	}
}
