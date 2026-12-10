package kubernetes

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

// Синтетические ответы API Kubernetes 1.30; живого кластера в CI нет. Поды отдаются двумя страницами (continue).
var fixtures = map[string]string{
	"/version": `{"major":"1","minor":"30","gitVersion":"v1.30.2"}`,
	"/api/v1/nodes": `{"items":[
	 {"metadata":{"name":"msk1-k8s-w031","labels":{"node-role.kubernetes.io/worker":""}},"status":{"nodeInfo":{"systemUUID":"4C4C4544-0031-3810-8052-B2C04F4E3132","kubeletVersion":"v1.30.2","osImage":"Astra Linux 1.8","kernelVersion":"6.1.90","containerRuntimeVersion":"containerd://1.7.18"},"addresses":[{"type":"InternalIP","address":"10.20.1.31"}],"capacity":{"cpu":"16","memory":"65842424Ki"},"conditions":[{"type":"Ready","status":"True"}]}},
	 {"metadata":{"name":"msk1-k8s-w033","labels":{}},"status":{"nodeInfo":{"systemUUID":"","kubeletVersion":"v1.30.2"},"conditions":[{"type":"Ready","status":"False"}]}}],"metadata":{}}`,
	"/api/v1/namespaces": `{"items":[
	 {"metadata":{"name":"bus","labels":{"takt.ru/system":"Шина данных","environment":"прод","owner":"integration"},"creationTimestamp":"2026-03-01T10:00:00Z"},"status":{"phase":"Active"}},
	 {"metadata":{"name":"dev-sandbox","labels":{"env":"разработка"},"creationTimestamp":"2026-06-01T10:00:00Z"},"status":{"phase":"Active"}}],"metadata":{}}`,
	"/api/v1/pods?limit=500": `{"items":[
	 {"metadata":{"name":"kafka-0","namespace":"bus"},"spec":{"nodeName":"msk1-k8s-w031","containers":[{"image":"registry.local/kafka:3.7"},{"image":"registry.local/log4j-bridge:2.14"}]},"status":{"phase":"Running","containerStatuses":[{"ready":true,"restartCount":0},{"ready":true,"restartCount":2}]}},
	 {"metadata":{"name":"kafka-1","namespace":"bus"},"spec":{"nodeName":"msk1-k8s-w031","containers":[{"image":"registry.local/kafka:3.7"}]},"status":{"phase":"Running","containerStatuses":[{"ready":false,"restartCount":0}]}}],"metadata":{"continue":"p2"}}`,
	"/api/v1/pods?continue=p2&limit=500": `{"items":[
	 {"metadata":{"name":"sandbox-x","namespace":"dev-sandbox"},"spec":{"nodeName":"msk1-k8s-w033","containers":[{"image":"busybox:1.36"}]},"status":{"phase":"Running","containerStatuses":[{"ready":true,"restartCount":0}]}},
	 {"metadata":{"name":"job-done","namespace":"dev-sandbox"},"spec":{"nodeName":"msk1-k8s-w033","containers":[{"image":"busybox:1.36"}]},"status":{"phase":"Succeeded"}}],"metadata":{}}`,
	"/apis/apps/v1/deployments?limit=500":  `{"items":[{"metadata":{"name":"bridge","namespace":"bus"}},{"metadata":{"name":"sbx","namespace":"dev-sandbox"}}],"metadata":{}}`,
	"/apis/apps/v1/statefulsets?limit=500": `{"items":[{"metadata":{"name":"kafka","namespace":"bus"}}],"metadata":{}}`,
}

func server(t *testing.T, forbidDaemonsets bool) (*httptest.Server, string, int) {
	t.Helper()
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "GET only", 405)
			return
		}
		if r.Header.Get("Authorization") != "Bearer ro-token-58" {
			http.Error(w, `{"kind":"Status","code":401}`, 401)
			return
		}
		if r.URL.Path == "/apis/apps/v1/daemonsets" {
			if forbidDaemonsets {
				http.Error(w, `{"kind":"Status","code":403}`, 403)
				return
			}
			_, _ = w.Write([]byte(`{"items":[],"metadata":{}}`))
			return
		}
		key := r.URL.Path
		if r.URL.RawQuery != "" {
			key += "?" + r.URL.RawQuery
		}
		body, ok := fixtures[key]
		if !ok && r.URL.Query().Get("continue") == "" {
			body, ok = fixtures[r.URL.Path]
		}
		if !ok {
			http.Error(w, `{"kind":"Status","code":404}`, 404)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	host, port, _ := strings.Cut(s.Listener.Addr().String(), ":")
	n, _ := strconv.Atoi(port)
	return s, host, n
}

func TestCollectAndSnapshot(t *testing.T) {
	s, host, port := server(t, false)
	defer s.Close()
	pin := tlspin.SHA256(s.Certificate().Raw)
	good := Target{Host: host, Port: port, Cluster: "k8s-prod", Token: []byte("ro-token-58"), CertSHA256: pin, Timeout: 20 * time.Second}
	inv, err := Collect(context.Background(), good)
	if err != nil {
		t.Fatal(err)
	}
	id := identifier.New()
	snap := Snapshot(inv, "10.20.0.10:6443", good.Cluster, &id, time.Now())
	if !snap.Complete || snap.InstanceName != "k8s-prod" || snap.Platform != "kubernetes" || snap.Instance != "kubernetes:10.20.0.10:6443" {
		t.Fatalf("head %+v %v", snap.InstanceName, snap.Errors)
	}
	by := map[string]int{}
	for i, o := range snap.Objects {
		by[o.Ref] = i
	}
	cl := snap.Objects[by["cluster"]]
	if cl.Attrs["version"] != "v1.30.2" || cl.Attrs["nodes"] != 2 || cl.Attrs["pods"] != 3 || cl.Attrs["images"] != 3 {
		t.Fatalf("cluster %+v", cl.Attrs)
	}
	w31 := snap.Objects[by["node:msk1-k8s-w031"]]
	if w31.Kind != "host" || w31.BiosUUID == nil || *w31.BiosUUID != "4c4c4544-0031-3810-8052-b2c04f4e3132" || w31.Attrs["ready"] != true || w31.Attrs["pods"] != 2 || w31.Attrs["roles"] != "worker" || w31.Attrs["ip"] != "10.20.1.31" {
		t.Fatalf("node %+v %+v", w31, w31.Attrs)
	}
	if w33 := snap.Objects[by["node:msk1-k8s-w033"]]; w33.BiosUUID != nil || w33.Attrs["ready"] != false {
		t.Fatalf("node w033 %+v", w33)
	}
	bus := snap.Objects[by["ns:bus"]]
	if bus.Kind != "namespace" || bus.Attrs["system"] != "Шина данных" || bus.Attrs["environment"] != "прод" || bus.Attrs["owner"] != "integration" || bus.Attrs["pods"] != 2 ||
		bus.Attrs["not_ready"] != 1 || bus.Attrs["restarts"] != 2 || bus.Attrs["workloads"] != 2 || bus.Attrs["images"] != "registry.local/kafka:3.7,registry.local/log4j-bridge:2.14" || bus.Attrs["nodes"] != "msk1-k8s-w031=2" {
		t.Fatalf("namespace bus %+v", bus.Attrs)
	}
	if sb := snap.Objects[by["ns:dev-sandbox"]]; sb.Attrs["system"] != "" || sb.Attrs["environment"] != "разработка" || sb.Attrs["owner"] != "" || sb.Attrs["pods"] != 1 || sb.Attrs["workloads"] != 1 {
		t.Fatalf("namespace dev-sandbox %+v", sb.Attrs)
	}
	if img := snap.Objects[by["image:registry.local/kafka:3.7"]]; img.Kind != "image" || img.Attrs["pods"] != 2 || img.Attrs["namespaces"] != "bus" {
		t.Fatalf("image %+v", img)
	}
	rel := map[string]bool{}
	for _, r := range snap.Relations {
		rel[r.From+" "+r.Type+" "+r.To] = true
	}
	for _, want := range []string{"node:msk1-k8s-w031 member_of cluster", "ns:bus member_of cluster", "ns:bus runs_on node:msk1-k8s-w031", "image:busybox:1.36 member_of ns:dev-sandbox"} {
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

	// неверный токен — auth_failed; запрет на отдельный список — снимок неполный с кодом
	bad := good
	bad.Token = []byte("wrong")
	if _, err = Collect(context.Background(), bad); !errors.Is(err, ErrAuth) {
		t.Fatalf("bad token: %v", err)
	}
	s2, host2, port2 := server(t, true)
	defer s2.Close()
	partial := Target{Host: host2, Port: port2, Token: []byte("ro-token-58"), CertSHA256: tlspin.SHA256(s2.Certificate().Raw), Timeout: 20 * time.Second}
	inv, err = Collect(context.Background(), partial)
	if err != nil || len(inv.Errors) != 1 || inv.Errors[0] != "daemonsets:forbidden" {
		t.Fatalf("partial %v %v", inv, err)
	}
	if snap = Snapshot(inv, "10.20.0.11:6443", "", nil, time.Now()); snap.Complete || snap.InstanceName != "10.20.0.11:6443" {
		t.Fatalf("partial snapshot %+v", snap)
	}
	// чужой сертификат — cert_changed
	wrong := good
	wrong.CertSHA256 = strings.Repeat("0", 64)
	if _, err = Collect(context.Background(), wrong); !errors.Is(err, ErrCertChanged) {
		t.Fatalf("pin mismatch: %v", err)
	}
}
