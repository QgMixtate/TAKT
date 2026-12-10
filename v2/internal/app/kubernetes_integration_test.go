//go:build integration

package app_test

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/kubernetes"
)

// C58.13 (макет 37): снимок кластера Kubernetes → система-платформа с именем кластера; сводка — пространства имён
// с системой по метке, средой, состоянием (поды не готовы, перезапуски, нет владельца), узлы, образы и история.
func TestC58Kubernetes(t *testing.T) {
	f := registrySetup(t)
	tx, e := f.pool.Begin(f.ctx)
	if e != nil {
		t.Fatal(e)
	}
	name := "Шина данных"
	bus, e := f.registry.CMDB.CreateService(f.ctx, tx, tenant, "test", cmdb.ServiceInput{Name: &name})
	if e != nil {
		t.Fatal(e)
	}
	if e = tx.Commit(f.ctx); e != nil {
		t.Fatal(e)
	}
	mk := func(spec string) kubernetes.Node {
		var n kubernetes.Node
		if e := json.Unmarshal([]byte(spec), &n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	ns := func(spec string) kubernetes.Namespace {
		var n kubernetes.Namespace
		if e := json.Unmarshal([]byte(spec), &n); e != nil {
			t.Fatal(e)
		}
		return n
	}
	pod := func(spec string) kubernetes.Pod {
		var p kubernetes.Pod
		if e := json.Unmarshal([]byte(spec), &p); e != nil {
			t.Fatal(e)
		}
		return p
	}
	inv := &kubernetes.Inventory{Version: "v1.30.2", Errors: []string{}, Workloads: map[string]int{"bus": 2, "crm": 3, "dev-sandbox": 1},
		Nodes: []kubernetes.Node{mk(`{"metadata":{"name":"msk1-k8s-w031"},"status":{"nodeInfo":{"kubeletVersion":"v1.30.2"},"conditions":[{"type":"Ready","status":"True"}]}}`)},
		Namespaces: []kubernetes.Namespace{
			ns(`{"metadata":{"name":"bus","labels":{"takt.ru/system":"шина данных","environment":"прод"}},"status":{"phase":"Active"}}`),
			ns(`{"metadata":{"name":"crm","labels":{"takt.ru/system":"CRM","owner":"sales-it"}},"status":{"phase":"Active"}}`),
			ns(`{"metadata":{"name":"dev-sandbox","labels":{"env":"разработка"}},"status":{"phase":"Active"}}`)},
		Pods: []kubernetes.Pod{
			pod(`{"metadata":{"namespace":"bus"},"spec":{"nodeName":"msk1-k8s-w031","containers":[{"image":"kafka:3.7"}]},"status":{"phase":"Running","containerStatuses":[{"ready":true,"restartCount":0}]}}`),
			pod(`{"metadata":{"namespace":"crm"},"spec":{"nodeName":"msk1-k8s-w031","containers":[{"image":"crm-web:7.2.0"}]},"status":{"phase":"Running","containerStatuses":[{"ready":true,"restartCount":2}]}}`),
			pod(`{"metadata":{"namespace":"dev-sandbox"},"spec":{"nodeName":"msk1-k8s-w031","containers":[{"image":"busybox:1.36"}]},"status":{"phase":"Running","containerStatuses":[{"ready":true,"restartCount":0}]}}`)}}
	save := func(inv *kubernetes.Inventory) {
		t.Helper()
		snap := kubernetes.Snapshot(inv, "10.20.0.10:6443", "k8s-prod", nil, time.Now())
		snap.Tenant, snap.Source, snap.Generation, snap.SnapshotID = tenant, sourceID, generationID, identifier.New()
		raw, _ := json.Marshal(snap)
		var s cmdb.PlatformSnapshot
		if e := json.Unmarshal(raw, &s); e != nil {
			t.Fatal(e)
		}
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback(f.ctx)
		if _, e = f.registry.CMDB.SavePlatformSnapshot(f.ctx, tx, s); e != nil {
			t.Fatal(e)
		}
		if e = tx.Commit(f.ctx); e != nil {
			t.Fatal(e)
		}
	}
	save(inv)
	var instance, sysName string
	if e = f.pool.QueryRow(f.ctx, "SELECT p.instance_id::text,s.name FROM cmdb.platform_instances p JOIN cmdb.services s ON s.tenant_id=p.tenant_id AND s.service_uid=p.service_uid WHERE p.tenant_id=$1 AND p.platform='kubernetes'", tenant).Scan(&instance, &sysName); e != nil || sysName != "k8s-prod" {
		t.Fatalf("platform system %q %v", sysName, e)
	}
	// второй снимок: новый образ; пространство имён crm пропадает (удалённым станет после нескольких полных снимков)
	time.Sleep(1100 * time.Millisecond)
	inv.Pods = append(inv.Pods, func() kubernetes.Pod {
		return pod(`{"metadata":{"namespace":"bus"},"spec":{"nodeName":"msk1-k8s-w031","containers":[{"image":"log4j-bridge:2.14"}]},"status":{"phase":"Pending"}}`)
	}())
	save(inv)
	read := func() cmdb.K8sView {
		t.Helper()
		tx, e := f.pool.Begin(f.ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer tx.Rollback(f.ctx)
		v, e := f.registry.CMDB.KubernetesView(f.ctx, tx, tenant, instance)
		if e != nil {
			t.Fatal(e)
		}
		return v
	}
	v := read()
	if v.Name != "k8s-prod" || v.Version != "v1.30.2" || v.NodeCount != 1 || v.NamespaceCount != 3 || v.PodCount != 4 || v.ImageCount != 4 || !v.Complete {
		t.Fatalf("head %+v", v)
	}
	by := map[string]cmdb.K8sNamespace{}
	for _, n := range v.Namespaces {
		by[n.Name] = n
	}
	if b := by["bus"]; b.SystemUID == nil || *b.SystemUID != bus.UID || b.SystemName != "Шина данных" || b.Environment != "прод" || b.State != "not_ready" || b.Pods != 2 || b.Workloads != 2 || len(b.Images) != 2 || len(b.Nodes) != 1 || b.Nodes[0].Pods != 2 {
		t.Fatalf("bus %+v", b)
	}
	if c := by["crm"]; c.SystemUID != nil || c.SystemLabel != "CRM" || c.Owner != "sales-it" || c.State != "restarts" || c.Restarts != 2 {
		t.Fatalf("crm %+v", c)
	}
	if d := by["dev-sandbox"]; d.State != "no_owner" || d.Environment != "разработка" {
		t.Fatalf("dev-sandbox %+v", d)
	}
	added := false
	for _, h := range v.History {
		if h.Kind == "image" && h.Name == "log4j-bridge:2.14" && h.Change == "added" {
			added = true
		}
		if h.Name == "kafka:3.7" {
			t.Fatalf("object of the first snapshot listed as added: %+v", v.History)
		}
	}
	if !added {
		t.Fatalf("history %+v", v.History)
	}
	tx, _ = f.pool.Begin(f.ctx)
	if _, e = f.registry.CMDB.KubernetesView(f.ctx, tx, tenant, identifier.New()); e == nil {
		t.Fatal("unknown instance must be not found")
	}
	tx.Rollback(f.ctx)
	body, _ := json.Marshal(v)
	raw, _ := os.ReadFile("../../contracts/c57-platform.schema.json")
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	var id struct {
		ID string `json:"$id"`
	}
	_ = json.Unmarshal(raw, &id)
	if e := compiler.AddResource(id.ID, doc); e != nil {
		t.Fatal(e)
	}
	schema, e := compiler.Compile(id.ID + "#/$defs/KubernetesView")
	if e != nil {
		t.Fatal(e)
	}
	instance2, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(body)))
	if e := schema.Validate(instance2); e != nil {
		t.Fatal("kubernetes view violates its contract:", e)
	}
}
