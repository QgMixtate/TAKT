package redfish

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

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/tlspin"
)

// Синтетические ответы Redfish 1.x (по образцу iDRAC 9); живого BMC в CI нет.
var fixtures = map[string]string{
	"/redfish/v1":                                   `{"RedfishVersion":"1.17.0","Vendor":"Dell","Product":"Integrated Dell Remote Access Controller","Systems":{"@odata.id":"/redfish/v1/Systems"},"Chassis":{"@odata.id":"/redfish/v1/Chassis"},"Managers":{"@odata.id":"/redfish/v1/Managers"}}`,
	"/redfish/v1/Systems":                           `{"Members":[{"@odata.id":"/redfish/v1/Systems/System.Embedded.1"}]}`,
	"/redfish/v1/Systems/System.Embedded.1":         `{"@odata.id":"/redfish/v1/Systems/System.Embedded.1","Id":"System.Embedded.1","Name":"System","HostName":"esx01.corp.local","UUID":"4C4C4544-0042-3110-8030-B4C04F4E3332","SerialNumber":"ABC1234","Manufacturer":"Dell Inc.","Model":"PowerEdge R750","PowerState":"On","BiosVersion":"1.10.2","Status":{"State":"Enabled","Health":"Critical"},"ProcessorSummary":{"Count":2,"Model":"Intel(R) Xeon(R) Gold 6338"},"MemorySummary":{"TotalSystemMemoryGiB":768},"Links":{"Chassis":[{"@odata.id":"/redfish/v1/Chassis/System.Embedded.1"}],"ManagedBy":[{"@odata.id":"/redfish/v1/Managers/iDRAC.Embedded.1"}]}}`,
	"/redfish/v1/Chassis":                           `{"Members":[{"@odata.id":"/redfish/v1/Chassis/System.Embedded.1"}]}`,
	"/redfish/v1/Chassis/System.Embedded.1":         `{"@odata.id":"/redfish/v1/Chassis/System.Embedded.1","Id":"System.Embedded.1","Name":"Computer System Chassis","ChassisType":"RackMount","SerialNumber":"ABC1234","Manufacturer":"Dell Inc.","Model":"PowerEdge R750","Status":{"Health":"Critical"},"Power":{"@odata.id":"/redfish/v1/Chassis/System.Embedded.1/Power"},"Thermal":{"@odata.id":"/redfish/v1/Chassis/System.Embedded.1/Thermal"}}`,
	"/redfish/v1/Chassis/System.Embedded.1/Power":   `{"PowerSupplies":[{"Status":{"State":"Enabled","Health":"OK"}},{"Status":{"State":"Enabled","Health":"Critical"}}]}`,
	"/redfish/v1/Chassis/System.Embedded.1/Thermal": `{"Temperatures":[{"ReadingCelsius":24,"Status":{"Health":"OK"}},{"ReadingCelsius":61,"Status":{"Health":"OK"}}],"Fans":[{"Status":{"State":"Enabled","Health":"OK"}},{"Status":{"State":"Absent"}}]}`,
	"/redfish/v1/Managers":                          `{"Members":[{"@odata.id":"/redfish/v1/Managers/iDRAC.Embedded.1"}]}`,
	"/redfish/v1/Managers/iDRAC.Embedded.1":         `{"@odata.id":"/redfish/v1/Managers/iDRAC.Embedded.1","Id":"iDRAC.Embedded.1","Name":"Manager","ManagerType":"BMC","FirmwareVersion":"7.00.00.00","Model":"15G Monolithic","Status":{"Health":"OK"}}`,
}

func bmc(t *testing.T) (*httptest.Server, string, int) {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", 405)
			return
		}
		if r.URL.Path != "/redfish/v1" {
			if u, p, ok := r.BasicAuth(); !ok || u != "ro" || p != "secret-57" {
				http.Error(w, "{}", 401)
				return
			}
		}
		body, ok := fixtures[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	host, port, _ := strings.Cut(s.Listener.Addr().String(), ":")
	n, _ := strconv.Atoi(port)
	return s, host, n
}

func TestCollectAndSnapshot(t *testing.T) {
	s, host, port := bmc(t)
	defer s.Close()
	pin := tlspin.SHA256(s.Certificate().Raw)
	ctx := context.Background()
	good := Target{Host: host, Port: port, User: "ro", Password: []byte("secret-57"), CertSHA256: pin, Timeout: 20 * time.Second}
	inv, err := Collect(ctx, good)
	if err != nil {
		t.Fatal(err)
	}
	id := identifier.New()
	snap := Snapshot(inv, "10.0.0.11", &id, time.Now())
	if !snap.Complete || snap.Platform != "redfish" || len(snap.Objects) != 3 {
		t.Fatalf("snapshot %+v %v", len(snap.Objects), snap.Errors)
	}
	var hostObj, chassis *int
	for i, o := range snap.Objects {
		i := i
		switch o.Kind {
		case "host":
			hostObj = &i
		case "chassis":
			chassis = &i
		}
	}
	h := snap.Objects[*hostObj]
	if h.BiosUUID == nil || *h.BiosUUID != "4c4c4544-0042-3110-8030-b4c04f4e3332" || *h.Serial != "ABC1234" || *h.Hostname != "esx01.corp.local" || h.Attrs["health"] != "Critical" || h.Attrs["memory_mb"] != int64(786432) {
		t.Fatalf("host %+v", h)
	}
	ch := snap.Objects[*chassis]
	if ch.Attrs["psus"] != 2 || ch.Attrs["psus_bad"] != 1 || ch.Attrs["fans"] != 1 || ch.Attrs["max_temp_c"] != 61.0 {
		t.Fatalf("chassis %+v", ch.Attrs)
	}
	rel := map[string]bool{}
	for _, r := range snap.Relations {
		rel[r.Type] = true
	}
	if !rel["located_in"] || !rel["managed_by"] {
		t.Fatalf("relations %+v", snap.Relations)
	}
	validateSnapshot(t, snap)
	bad := good
	bad.Password = []byte("wrong")
	if _, err = Collect(ctx, bad); !errors.Is(err, ErrAuth) {
		t.Fatal("bad password", err)
	}
	other := good
	other.CertSHA256 = strings.Repeat("0", 64)
	if _, err = Collect(ctx, other); !errors.Is(err, ErrCertChanged) {
		t.Fatal("changed certificate", err)
	}
	ns := httptest.NewTLSServer(http.NotFoundHandler())
	defer ns.Close()
	nh, np, _ := strings.Cut(ns.Listener.Addr().String(), ":")
	n, _ := strconv.Atoi(np)
	if _, err = Collect(ctx, Target{Host: nh, Port: n, User: "u", Password: []byte("p"), CertSHA256: tlspin.SHA256(ns.Certificate().Raw)}); !errors.Is(err, ErrNotRedfish) {
		t.Fatal("not redfish", err)
	}
}

// validateSnapshot — снимок проходит контракт C57.
func validateSnapshot(t *testing.T, snap contracts.PlatformSnapshot) {
	t.Helper()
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
}
