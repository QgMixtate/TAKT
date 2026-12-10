package yandex

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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

func fakeKey(t *testing.T) ([]byte, *rsa.PrivateKey) {
	pk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKCS8PrivateKey(pk)
	p := "PLEASE DO NOT REMOVE THIS LINE! Yandex.Cloud SA Key ID <ajefake>\n" + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	raw, _ := json.Marshal(map[string]string{"id": "ajefake", "service_account_id": "ajesa", "key_algorithm": "RSA_2048", "private_key": p})
	return raw, pk
}

// fake — поддельные API Yandex Cloud: IAM проверяет подпись JWT, остальное — по токену; addresses запрещены (403)
// при forbidAddr.
func fake(t *testing.T, pub *rsa.PublicKey, forbidAddr bool) *httptest.Server {
	mux := http.NewServeMux()
	j := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Method != "GET" || r.Header.Get("Authorization") != "Bearer t1.fake-iam" {
				w.WriteHeader(401)
				return
			}
			h(w, r)
		}
	}
	mux.HandleFunc("/iam/v1/tokens", func(w http.ResponseWriter, r *http.Request) {
		var b struct {
			JWT string `json:"jwt"`
		}
		_ = json.NewDecoder(r.Body).Decode(&b)
		parts := strings.Split(b.JWT, ".")
		if len(parts) != 3 {
			w.WriteHeader(400)
			return
		}
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
		if rsa.VerifyPSS(pub, crypto.SHA256, sum[:], sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) != nil {
			w.WriteHeader(401)
			return
		}
		h, _ := base64.RawURLEncoding.DecodeString(parts[0])
		c, _ := base64.RawURLEncoding.DecodeString(parts[1])
		if !strings.Contains(string(h), `"kid":"ajefake"`) || !strings.Contains(string(c), `"iss":"ajesa"`) {
			w.WriteHeader(401)
			return
		}
		j(w, map[string]string{"iamToken": "t1.fake-iam", "expiresAt": time.Now().Add(time.Hour).Format(time.RFC3339)})
	})
	mux.HandleFunc("/resource-manager/v1/folders/", auth(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/b1gprod") {
			j(w, map[string]string{"id": "b1gprod", "cloudId": "b1gcloud", "name": "prod"})
			return
		}
		w.WriteHeader(404)
	}))
	mux.HandleFunc("/resource-manager/v1/clouds", auth(func(w http.ResponseWriter, r *http.Request) {
		j(w, map[string]any{"clouds": []map[string]string{{"id": "b1gcloud", "name": "company"}}})
	}))
	mux.HandleFunc("/resource-manager/v1/clouds/", auth(func(w http.ResponseWriter, r *http.Request) {
		j(w, map[string]string{"id": "b1gcloud", "name": "company", "organizationId": "bpforg"})
	}))
	mux.HandleFunc("/organization-manager/v1/organizations/", auth(func(w http.ResponseWriter, r *http.Request) {
		j(w, map[string]string{"id": "bpforg", "name": "company", "title": "Компания"})
	}))
	mux.HandleFunc("/resource-manager/v1/folders", auth(func(w http.ResponseWriter, r *http.Request) {
		j(w, map[string]any{"folders": []map[string]string{{"id": "b1gprod", "cloudId": "b1gcloud", "name": "prod"}, {"id": "b1gshared", "cloudId": "b1gcloud", "name": "shared"}}})
	}))
	vm := func(id, folder, mac, ip, nat string) map[string]any {
		return map[string]any{"id": id, "folderId": folder, "name": "vm-" + id, "zoneId": "ru-central1-a", "status": "RUNNING", "fqdn": "vm-" + id + ".ru-central1.internal",
			"platformId": "standard-v3", "createdAt": "2026-11-01T10:00:00Z", "labels": map[string]string{"takt-system": "billing", "env": "prod"},
			"resources": map[string]string{"memory": "8589934592", "cores": "4"}, "bootDisk": map[string]string{"diskId": "d-" + id},
			"networkInterfaces": []map[string]any{{"macAddress": mac, "subnetId": "e9bsub", "securityGroupIds": []string{"enpsg"},
				"primaryV4Address": map[string]any{"address": ip, "oneToOneNat": map[string]string{"address": nat}}}}}
	}
	mux.HandleFunc("/compute/v1/instances", auth(func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("folderId")
		if f == "b1gprod" && r.URL.Query().Get("pageToken") == "" {
			j(w, map[string]any{"instances": []any{vm("fhm1", f, "D0:0D:1A:2B:3C:01", "10.128.0.11", "51.250.1.1")}, "nextPageToken": "p2"})
			return
		}
		if f == "b1gprod" {
			j(w, map[string]any{"instances": []any{vm("fhm2", f, "d0:0d:1a:2b:3c:02", "10.128.0.12", "")}})
			return
		}
		j(w, map[string]any{"instances": []any{vm("fhm3", f, "d0:0d:1a:2b:3c:03", "10.129.0.5", "")}})
	}))
	mux.HandleFunc("/compute/v1/disks", auth(func(w http.ResponseWriter, r *http.Request) {
		f := r.URL.Query().Get("folderId")
		if f == "b1gprod" {
			j(w, map[string]any{"disks": []map[string]any{{"id": "d-fhm1", "name": "boot1", "typeId": "network-ssd", "size": "21474836480", "status": "READY", "instanceIds": []string{"fhm1"}},
				{"id": "d-fhm2", "size": "10737418240", "status": "READY", "instanceIds": []string{"fhm2"}}}})
			return
		}
		j(w, map[string]any{"disks": []any{}})
	}))
	mux.HandleFunc("/vpc/v1/networks", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("folderId") == "b1gprod" {
			j(w, map[string]any{"networks": []map[string]string{{"id": "enpnet", "name": "default"}}})
			return
		}
		j(w, map[string]any{})
	}))
	mux.HandleFunc("/vpc/v1/subnets", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("folderId") == "b1gprod" {
			j(w, map[string]any{"subnets": []map[string]any{{"id": "e9bsub", "name": "default-a", "networkId": "enpnet", "zoneId": "ru-central1-a", "v4CidrBlocks": []string{"10.128.0.0/24"}}}})
			return
		}
		j(w, map[string]any{})
	}))
	mux.HandleFunc("/vpc/v1/securityGroups", auth(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("folderId") == "b1gprod" {
			j(w, map[string]any{"securityGroups": []map[string]any{{"id": "enpsg", "name": "web", "networkId": "enpnet", "rules": []any{map[string]any{}, map[string]any{}}}}})
			return
		}
		j(w, map[string]any{})
	}))
	mux.HandleFunc("/vpc/v1/addresses", auth(func(w http.ResponseWriter, r *http.Request) {
		if forbidAddr {
			w.WriteHeader(403)
			return
		}
		if r.URL.Query().Get("folderId") == "b1gprod" {
			j(w, map[string]any{"addresses": []map[string]any{{"id": "e9baddr", "name": "web-ip", "used": true, "externalIpv4Address": map[string]string{"address": "51.250.1.1"}}}})
			return
		}
		j(w, map[string]any{})
	}))
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	return s
}

func eps(u string) Endpoints {
	return Endpoints{IAM: u, Compute: u, VPC: u, ResourceManager: u, Organization: u}
}

func TestCollect(t *testing.T) {
	raw, pk := fakeKey(t)
	s := fake(t, &pk.PublicKey, false)
	cfg := Config{Key: raw, Folders: []string{"b1gprod", "shared"}, API: eps(s.URL), Timeout: 10 * time.Second}
	scopes, org, err := Check(context.Background(), cfg)
	if err != nil || len(scopes) != 2 || scopes[1].ID != "b1gshared" || org != "Компания" {
		t.Fatalf("check: %v %v %q", scopes, err, org)
	}
	inv, err := Collect(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	c := inv.Counts()
	if c != (cloud.Counts{VMs: 3, Disks: 2, Networks: 1, Subnets: 1, SecurityGroups: 1, Addresses: 1}) || len(inv.Errors) != 0 {
		t.Fatalf("counts %+v errors %v", c, inv.Errors)
	}
	v := inv.VMs[0]
	if v.CPU != 4 || v.MemoryMB != 8192 || v.PublicIPs[0] != "51.250.1.1" || inv.Addresses[0].VM != "fhm1" || inv.Disks[0].SizeGB != 20 {
		t.Fatalf("vm %+v addr %+v disk %+v", v, inv.Addresses[0], inv.Disks[0])
	}
	target := identifier.New()
	snap := cloud.Snapshot(inv, "yandex_cloud", "yandex_cloud:ajesa", "Yandex Cloud · prod", &target, time.Now())
	kinds := map[string]int{}
	for _, o := range snap.Objects {
		kinds[o.Kind]++
		if o.Ref == "vm:fhm1" && (len(o.MACs) != 1 || o.MACs[0] != "d0:0d:1a:2b:3c:01" || *o.Hostname != "vm-fhm1.ru-central1.internal" || o.Attrs["label_takt_system"] != "billing") {
			t.Fatalf("vm object %+v", o)
		}
	}
	if kinds["vm"] != 3 || kinds["folder"] != 2 || kinds["disk"] != 2 || kinds["subnet"] != 1 || kinds["security_group"] != 1 || kinds["address"] != 1 || kinds["network"] != 1 || !snap.Complete {
		t.Fatalf("kinds %v", kinds)
	}
	rel := map[string]bool{}
	for _, r := range snap.Relations {
		rel[r.From+" "+r.Type+" "+r.To] = true
	}
	for _, want := range []string{"vm:fhm1 member_of folder:b1gprod", "vm:fhm1 uses_storage disk:d-fhm1", "vm:fhm1 connected_to subnet:e9bsub", "vm:fhm1 member_of sg:enpsg",
		"subnet:e9bsub member_of net:enpnet", "addr:e9baddr connected_to vm:fhm1", "vm:fhm3 member_of folder:b1gshared"} {
		if !rel[want] {
			t.Fatalf("relation %q missing", want)
		}
	}
	validate(t, snap)

	// запрет на список адресов — снимок неполный; неверный ключ — auth_failed; неизвестный каталог — scope_denied
	s2 := fake(t, &pk.PublicKey, true)
	inv2, err := Collect(context.Background(), Config{Key: raw, Folders: []string{"prod"}, API: eps(s2.URL)})
	if err != nil || len(inv2.Errors) != 1 || inv2.Errors[0] != "addresses:forbidden" || len(inv2.VMs) != 2 {
		t.Fatalf("partial: %v %v", inv2, err)
	}
	other, _ := fakeKey(t)
	if _, err = Collect(context.Background(), Config{Key: other, Folders: []string{"prod"}, API: eps(s.URL)}); !errors.Is(err, cloud.ErrAuth) {
		t.Fatalf("bad key: %v", err)
	}
	if _, err = Collect(context.Background(), Config{Key: raw, Folders: []string{"nope"}, API: eps(s.URL)}); !errors.Is(err, cloud.ErrScope) {
		t.Fatalf("unknown folder: %v", err)
	}
	if _, _, err = ParseKey([]byte(`{"id":"x"}`)); !errors.Is(err, ErrKey) {
		t.Fatalf("bad key json: %v", err)
	}
}

func validate(t *testing.T, snap any) {
	t.Helper()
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
}
