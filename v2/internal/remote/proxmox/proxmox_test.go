package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/tlspin"
)

// Синтетические ответы Proxmox VE 8 (формат {"data": …}); живого PVE в CI нет.
var fixtures = map[string]string{
	"/api2/json/version":        `{"data":{"version":"8.2.4","release":"8.2","repoid":"abc"}}`,
	"/api2/json/cluster/status": `{"data":[{"type":"cluster","name":"pve-prod","nodes":2},{"type":"node","name":"pve1"}]}`,
	"/api2/json/cluster/resources": `{"data":[{"type":"node","node":"pve1","status":"online","maxcpu":32,"maxmem":274877906944},{"type":"node","node":"pve2","status":"offline","maxcpu":16,"maxmem":68719476736},
	 {"type":"qemu","node":"pve1","vmid":101,"name":"web01","status":"running","maxcpu":4,"maxmem":8589934592,"template":0},
	 {"type":"qemu","node":"pve1","vmid":900,"name":"tmpl-astra","status":"stopped","maxcpu":2,"maxmem":2147483648,"template":1},
	 {"type":"lxc","node":"pve2","vmid":201,"name":"ct-dns","status":"running","maxcpu":1,"maxmem":536870912,"template":0},
	 {"type":"storage","node":"pve1","storage":"local-lvm","plugintype":"lvmthin","maxdisk":1099511627776,"disk":549755813888}]}`,
	"/api2/json/nodes/pve1/qemu/101/config": `{"data":{"name":"web01","smbios1":"uuid=6F1D1C7E-1A2B-4C3D-9E8F-0A1B2C3D4E5F","net0":"virtio=BC:24:11:AA:BB:01,bridge=vmbr0","net1":"e1000=BC:24:11:AA:BB:02,bridge=vmbr1","ostype":"l26"}}`,
	"/api2/json/nodes/pve1/qemu/900/config": `{"data":{"name":"tmpl-astra","smbios1":"uuid=11111111-2222-4333-8444-555555555555","template":1}}`,
	"/api2/json/nodes/pve2/lxc/201/config":  `{"data":{"hostname":"ct-dns","net0":"name=eth0,bridge=vmbr0,hwaddr=BC:24:11:CC:DD:01,ip=dhcp","ostype":"debian"}}`,
}

func server(t *testing.T) (*httptest.Server, string, int) {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", 405)
			return
		}
		if r.Header.Get("Authorization") != "PVEAPIToken=ro@pve!takt=secret-57" {
			http.Error(w, `{"data":null}`, 401)
			return
		}
		body, ok := fixtures[r.URL.Path]
		if !ok {
			http.Error(w, `{"data":null}`, 404)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	host, port, _ := strings.Cut(s.Listener.Addr().String(), ":")
	n, _ := strconv.Atoi(port)
	return s, host, n
}

func TestCollectAndSnapshot(t *testing.T) {
	s, host, port := server(t)
	defer s.Close()
	pin := tlspin.SHA256(s.Certificate().Raw)
	ctx := context.Background()
	good := Target{Host: host, Port: port, TokenID: "ro@pve!takt", Secret: []byte("secret-57"), CertSHA256: pin, Timeout: 20 * time.Second}
	inv, err := Collect(ctx, good)
	if err != nil {
		t.Fatal(err)
	}
	id := identifier.New()
	snap := Snapshot(inv, "10.0.0.5:8006", &id, time.Now())
	if !snap.Complete || snap.InstanceName != "pve-prod" || snap.Platform != "proxmox" {
		t.Fatalf("head %+v %v", snap.InstanceName, snap.Errors)
	}
	by := map[string]int{}
	for i, o := range snap.Objects {
		by[o.Ref] = i
	}
	vm := snap.Objects[by["qemu:101"]]
	if vm.BiosUUID == nil || *vm.BiosUUID != "6f1d1c7e-1a2b-4c3d-9e8f-0a1b2c3d4e5f" || len(vm.MACs) != 2 || vm.MACs[0] != "bc:24:11:aa:bb:01" || vm.Attrs["state"] != "running" || vm.Attrs["memory_mb"] != int64(8192) {
		t.Fatalf("vm %+v", vm)
	}
	if tm := snap.Objects[by["qemu:900"]]; tm.Attrs["template"] != true {
		t.Fatalf("template %+v", tm)
	}
	if ct := snap.Objects[by["lxc:201"]]; ct.BiosUUID != nil || len(ct.MACs) != 1 || ct.Attrs["container"] != true {
		t.Fatalf("container %+v", ct)
	}
	rel := map[string]bool{}
	for _, r := range snap.Relations {
		rel[r.From+" "+r.Type+" "+r.To] = true
	}
	for _, want := range []string{"qemu:101 runs_on node:pve1", "lxc:201 runs_on node:pve2", "node:pve1 member_of cluster", "storage:pve1/local-lvm located_in node:pve1"} {
		if !rel[want] {
			t.Fatalf("relation %q missing: %v", want, rel)
		}
	}
	snap.Tenant, snap.Source, snap.Generation, snap.SnapshotID = identifier.New(), identifier.New(), identifier.New(), identifier.New()
	raw, _ := json.Marshal(snap)
	doc, _ := os.ReadFile("../../../contracts/c57-platform.schema.json")
	c := jsonschema.NewCompiler()
	d, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
	_ = c.AddResource("urn:c57", d)
	sch, err := c.Compile("urn:c57#/$defs/PlatformSnapshot")
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	if err = sch.Validate(inst); err != nil {
		t.Fatalf("snapshot violates c57: %v", err)
	}
	bad := good
	bad.Secret = []byte("wrong")
	if _, err = Collect(ctx, bad); !errors.Is(err, ErrAuth) {
		t.Fatal("bad token must be auth_failed", err)
	}
	bad = good
	bad.TokenID = "no-token-sep"
	if _, err = Collect(ctx, bad); !errors.Is(err, ErrAuth) {
		t.Fatal("malformed token id", err)
	}
	other := good
	other.CertSHA256 = strings.Repeat("0", 64)
	if _, err = Collect(ctx, other); !errors.Is(err, ErrCertChanged) {
		t.Fatal("changed certificate", err)
	}
}
