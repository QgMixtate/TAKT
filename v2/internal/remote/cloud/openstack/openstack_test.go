package openstack

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/cloud"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

// fake — Keystone v3 + Nova + Cinder + Neutron одного проекта. catalog=false — каталог токена пуст (как бывает у
// SberCloud); noVolumes — Cinder отвечает 403.
func fake(t *testing.T, catalog, noVolumes bool) *httptest.Server {
	mux := http.NewServeMux()
	var base string
	j := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.Header.Get("X-Auth-Token") != "gAAAA-fake" {
				w.WriteHeader(401)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/v3/auth/tokens", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			Auth struct {
				Identity struct {
					Password struct {
						User struct {
							Name, Password string
							Domain         map[string]string
						} `json:"user"`
					} `json:"password"`
				} `json:"identity"`
				Scope struct {
					Project struct {
						ID string `json:"id"`
					} `json:"project"`
				} `json:"scope"`
			} `json:"auth"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		u := b.Auth.Identity.Password.User
		if u.Name != "reader" || u.Password != "pw-58" {
			w.WriteHeader(401)
			return
		}
		if b.Auth.Scope.Project.ID != "p-analytics" {
			w.WriteHeader(403)
			return
		}
		cat := []any{}
		if catalog {
			ep := func(typ, url string) map[string]any {
				return map[string]any{"type": typ, "endpoints": []map[string]string{{"interface": "public", "region": "RegionOne", "url": url}, {"interface": "internal", "region": "RegionOne", "url": "http://10.0.0.1"}}}
			}
			cat = []any{ep("compute", base+"/nova/v2.1"), ep("volumev3", base+"/cinder/v3/p-analytics"), ep("network", base+"/neutron/")}
		}
		w.Header().Set("X-Subject-Token", "gAAAA-fake")
		w.WriteHeader(201)
		j(w, map[string]any{"token": map[string]any{"project": map[string]string{"id": "p-analytics", "name": "analytics"}, "user": map[string]any{"domain": map[string]string{"name": "users"}}, "catalog": cat}})
	})
	mux.HandleFunc("/nova/v2.1/servers/detail", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("OpenStack-API-Version") != "compute 2.47" {
			w.WriteHeader(400)
			return
		}
		j(w, map[string]any{"servers": []map[string]any{{"id": "srv1", "name": "an-db-1", "status": "ACTIVE", "OS-EXT-AZ:availability_zone": "MS1", "created": "2026-10-01T08:00:00Z",
			"metadata": map[string]string{"system": "analytics"}, "flavor": map[string]any{"original_name": "STD3-4-8", "vcpus": 4, "ram": 8192},
			"addresses": map[string]any{"analytics-net": []map[string]any{{"addr": "10.0.1.10", "version": 4, "OS-EXT-IPS:type": "fixed", "OS-EXT-IPS-MAC:mac_addr": "fa:16:3e:00:00:01"},
				{"addr": "212.233.1.10", "version": 4, "OS-EXT-IPS:type": "floating", "OS-EXT-IPS-MAC:mac_addr": "fa:16:3e:00:00:01"}}},
			"os-extended-volumes:volumes_attached": []map[string]string{{"id": "vol1"}}, "security_groups": []map[string]string{{"name": "default"}, {"name": "default"}}}}})
	}))
	mux.HandleFunc("/cinder/v3/p-analytics/volumes/detail", auth(func(w http.ResponseWriter, r *http.Request) {
		if noVolumes {
			w.WriteHeader(403)
			return
		}
		j(w, map[string]any{"volumes": []map[string]any{{"id": "vol1", "name": "an-db-1-root", "size": 50, "status": "in-use", "volume_type": "ceph-ssd", "attachments": []map[string]string{{"server_id": "srv1"}}}}})
	}))
	mux.HandleFunc("/neutron/v2.0/networks", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("project_id") != "p-analytics" {
			w.WriteHeader(400)
			return
		}
		j(w, map[string]any{"networks": []map[string]string{{"id": "net1", "name": "analytics-net"}}})
	}))
	mux.HandleFunc("/neutron/v2.0/subnets", auth(func(w http.ResponseWriter, r *http.Request) {
		j(w, map[string]any{"subnets": []map[string]any{{"id": "sub1", "name": "analytics-sub", "network_id": "net1", "cidr": "10.0.1.0/24", "ip_version": 4}}})
	}))
	mux.HandleFunc("/neutron/v2.0/security-groups", auth(func(w http.ResponseWriter, r *http.Request) {
		j(w, map[string]any{"security_groups": []map[string]any{{"id": "sg1", "name": "default", "security_group_rules": []any{map[string]any{}}}}})
	}))
	mux.HandleFunc("/neutron/v2.0/floatingips", auth(func(w http.ResponseWriter, r *http.Request) {
		j(w, map[string]any{"floatingips": []map[string]any{{"id": "fip1", "floating_ip_address": "212.233.1.10", "port_id": "port1", "status": "ACTIVE"},
			{"id": "fip2", "floating_ip_address": "212.233.1.11", "port_id": nil, "status": "DOWN"}}})
	}))
	s := httptest.NewServer(mux)
	base = s.URL
	t.Cleanup(s.Close)
	return s
}

func TestCollectVK(t *testing.T) {
	s := fake(t, true, false)
	dom, user := SplitUser("vk_cloud", "reader")
	cfg := Config{Provider: "vk_cloud", AuthURL: s.URL + "/v3", Domain: dom, User: user, Password: "pw-58", Projects: []string{"p-analytics"}, Timeout: 10 * time.Second}
	scopes, org, err := Check(context.Background(), cfg)
	if err != nil || len(scopes) != 1 || scopes[0].Name != "analytics" || org != "users" {
		t.Fatalf("check %v %q %v", scopes, org, err)
	}
	inv, err := Collect(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if c := inv.Counts(); c != (cloud.Counts{VMs: 1, Disks: 1, Networks: 1, Subnets: 1, SecurityGroups: 1, Addresses: 2}) || len(inv.Errors) != 0 {
		t.Fatalf("counts %+v %v", c, inv.Errors)
	}
	v := inv.VMs[0]
	if v.CPU != 4 || v.MemoryMB != 8192 || v.Flavor != "STD3-4-8" || len(v.MACs) != 1 || v.IPs[0] != "10.0.1.10" || v.PublicIPs[0] != "212.233.1.10" ||
		len(v.SecurityGroups) != 1 || v.Networks[0] != "net1" || inv.Addresses[0].VM != "srv1" || inv.Addresses[1].Used {
		t.Fatalf("vm %+v addrs %+v", v, inv.Addresses)
	}
	target := identifier.New()
	snap := cloud.Snapshot(inv, "vk_cloud", "vk_cloud:reader", "VK Cloud · analytics", &target, time.Now())
	rel := map[string]bool{}
	for _, r := range snap.Relations {
		rel[r.From+" "+r.Type+" "+r.To] = true
	}
	for _, want := range []string{"vm:srv1 connected_to net:net1", "vm:srv1 uses_storage disk:vol1", "vm:srv1 member_of sg:sg1", "addr:fip1 connected_to vm:srv1"} {
		if !rel[want] {
			t.Fatalf("relation %q missing", want)
		}
	}
	b, _ := json.Marshal(snap)
	var m map[string]any
	_ = json.Unmarshal(b, &m)
	m["tenant_id"], m["source_id"], m["generation_id"], m["snapshot_id"] = identifier.New(), identifier.New(), identifier.New(), identifier.New()
	b, _ = json.Marshal(m)
	doc, _ := os.ReadFile("../../../../contracts/c57-platform.schema.json")
	c := jsonschema.NewCompiler()
	d, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
	_ = c.AddResource("urn:c57", d)
	sch, err := c.Compile("urn:c57#/$defs/PlatformSnapshot")
	if err != nil {
		t.Fatal(err)
	}
	inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(b)))
	if err = sch.Validate(inst); err != nil {
		t.Fatalf("snapshot violates c57: %v", err)
	}

	bad := cfg
	bad.Password = "wrong"
	if _, err = Collect(context.Background(), bad); !errors.Is(err, cloud.ErrAuth) {
		t.Fatalf("bad password: %v", err)
	}
	other := cfg
	other.Projects = []string{"p-other"}
	if _, err = Collect(context.Background(), other); !errors.Is(err, cloud.ErrScope) {
		t.Fatalf("foreign project: %v", err)
	}
	// Cinder 403 — снимок неполный, ВМ собраны
	s2 := fake(t, true, true)
	cfg2 := cfg
	cfg2.AuthURL = s2.URL + "/v3"
	inv2, err := Collect(context.Background(), cfg2)
	if err != nil || len(inv2.VMs) != 1 || len(inv2.Errors) != 1 || inv2.Errors[0] != "volumes:forbidden" {
		t.Fatalf("partial %+v %v", inv2, err)
	}
}

func TestSplitUserAndSberFallback(t *testing.T) {
	if d, u := SplitUser("sber_cloud", "company/reader"); d != "company" || u != "reader" {
		t.Fatal(d, u)
	}
	if d, u := SplitUser("sber_cloud", "company"); d != "company" || u != "company" {
		t.Fatal(d, u)
	}
	if d, _ := SplitUser("vk_cloud", "a@b.ru"); d != VKDomain {
		t.Fatal(d)
	}
	if SberAuthURL("") != "https://iam.ru-moscow-1.hc.sbercloud.ru/v3" {
		t.Fatal(SberAuthURL(""))
	}
	// пустой каталог токена у SberCloud — адреса сервисов по региону
	s := fake(t, false, false)
	c := cloud.NewClient(5 * time.Second)
	sess, _, err := login(context.Background(), c, Config{Provider: "sber_cloud", AuthURL: s.URL + "/v3", Domain: "company", User: "reader", Password: "pw-58"}, "p-analytics")
	if err != nil || sess.ep.compute != "https://ecs.ru-moscow-1.hc.sbercloud.ru/v2.1/p-analytics" || sess.ep.network != "https://vpc.ru-moscow-1.hc.sbercloud.ru" {
		t.Fatalf("%+v %v", sess, err)
	}
}
