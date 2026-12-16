//go:build integration

package app_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/internal/app"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/access"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/health"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/cloud/yandex"
)

// fakeVK — Keystone v3 и сервисы одного проекта VK Cloud (OpenStack), только то, что читает коннектор.
func fakeVK(t *testing.T) *httptest.Server {
	mux := http.NewServeMux()
	var base string
	j := func(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
	mux.HandleFunc("/v3/auth/tokens", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		_ = json.NewDecoder(r.Body).Decode(&b)
		raw, _ := json.Marshal(b)
		if !strings.Contains(string(raw), `"password":"vk-ro-58"`) || !strings.Contains(string(raw), `"id":"p-analytics"`) {
			w.WriteHeader(401)
			return
		}
		ep := func(typ, url string) map[string]any {
			return map[string]any{"type": typ, "endpoints": []map[string]string{{"interface": "public", "region": "RegionOne", "url": url}}}
		}
		w.Header().Set("X-Subject-Token", "vk-token")
		w.WriteHeader(201)
		j(w, map[string]any{"token": map[string]any{"project": map[string]string{"id": "p-analytics", "name": "analytics"}, "user": map[string]any{"domain": map[string]string{"name": "users"}},
			"catalog": []any{ep("compute", base+"/nova/v2.1"), ep("volumev3", base+"/cinder/v3/p-analytics"), ep("network", base+"/neutron")}}})
	})
	auth := func(h func(w http.ResponseWriter)) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Auth-Token") != "vk-token" {
				w.WriteHeader(401)
				return
			}
			h(w)
		}
	}
	mux.HandleFunc("/nova/v2.1/servers/detail", auth(func(w http.ResponseWriter) {
		j(w, map[string]any{"servers": []map[string]any{{"id": "srv-an-db-1", "name": "an-db-1", "status": "ACTIVE", "flavor": map[string]any{"original_name": "STD3-4-8", "vcpus": 4, "ram": 8192},
			"addresses":                            map[string]any{"analytics-net": []map[string]any{{"addr": "10.0.1.10", "OS-EXT-IPS:type": "fixed", "OS-EXT-IPS-MAC:mac_addr": "fa:16:3e:58:14:01"}}},
			"os-extended-volumes:volumes_attached": []map[string]string{{"id": "vol-1"}}, "security_groups": []map[string]string{{"name": "default"}}}}})
	}))
	mux.HandleFunc("/cinder/v3/p-analytics/volumes/detail", auth(func(w http.ResponseWriter) {
		j(w, map[string]any{"volumes": []map[string]any{{"id": "vol-1", "name": "root", "size": 50, "status": "in-use", "attachments": []map[string]string{{"server_id": "srv-an-db-1"}}}, {"id": "vol-2", "size": 10, "status": "available"}}})
	}))
	mux.HandleFunc("/neutron/v2.0/networks", auth(func(w http.ResponseWriter) {
		j(w, map[string]any{"networks": []map[string]string{{"id": "net-1", "name": "analytics-net"}}})
	}))
	mux.HandleFunc("/neutron/v2.0/subnets", auth(func(w http.ResponseWriter) {
		j(w, map[string]any{"subnets": []map[string]any{{"id": "sub-1", "name": "a", "network_id": "net-1", "cidr": "10.0.1.0/24"}, {"id": "sub-2", "name": "b", "network_id": "net-1", "cidr": "10.0.2.0/24"}}})
	}))
	mux.HandleFunc("/neutron/v2.0/security-groups", auth(func(w http.ResponseWriter) {
		j(w, map[string]any{"security_groups": []map[string]any{{"id": "sg-1", "name": "default"}}})
	}))
	mux.HandleFunc("/neutron/v2.0/floatingips", auth(func(w http.ResponseWriter) {
		j(w, map[string]any{"floatingips": []any{}})
	}))
	s := httptest.NewServer(mux)
	base = s.URL
	t.Cleanup(s.Close)
	return s
}

// C58.14 (макет 36): учётные записи облаков РФ — права, «Проверить подключение», сбор центром (снимок C57, система
// «VK Cloud · analytics», «Собрано»), отклонённый ключ Yandex Cloud, «Собрать сейчас», отключение и список «Платформы».
func TestC58Clouds(t *testing.T) {
	f := registrySetup(t)
	f.registry.Secrets = app.FileSecrets{Dir: t.TempDir()}
	if err := f.users.Provision(f.ctx, false, tenant, "", "op58c", password, "operator"); err != nil {
		t.Fatal(err)
	}
	vk := fakeVK(t)
	iam := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(401) })) // ключ отозван
	t.Cleanup(iam.Close)
	app.CloudEndpoints.AuthURL = map[string]string{"vk_cloud": vk.URL + "/v3"}
	app.CloudEndpoints.Yandex = yandex.Endpoints{IAM: iam.URL, Compute: iam.URL, VPC: iam.URL, ResourceManager: iam.URL}
	t.Cleanup(func() { app.CloudEndpoints.Yandex, app.CloudEndpoints.AuthURL = yandex.Public, map[string]string{} })

	auth, err := access.NewHTTP(f.users, "https://ui.example", false)
	if err != nil {
		t.Fatal(err)
	}
	handler, err := app.NewHTTP(auth, health.Handler(func(context.Context) error { return nil }), f.registry)
	if err != nil {
		t.Fatal(err)
	}
	human := httptest.NewTLSServer(handler)
	t.Cleanup(human.Close)
	sessions := map[string]c31Client{}
	call := func(user, method, path, body string, want int) []byte {
		t.Helper()
		b, ok := sessions[user]
		if !ok {
			b.b = newBrowser(t, human)
			b.csrf = b.b.login(t, user).CSRFToken
			sessions[user] = b
		}
		csrf, origin := b.csrf, "https://ui.example"
		if method == "GET" {
			csrf, origin = "", ""
		}
		code, raw, _ := b.b.request(t, method, path, body, csrf, origin, nil)
		if code != want {
			t.Fatalf("%s %s %s: want %d, got %d %s", user, method, path, want, code, raw)
		}
		return raw
	}
	compiler := jsonschema.NewCompiler()
	compiler.AssertFormat()
	contract, _ := os.ReadFile("../../contracts/c57-platform.schema.json")
	doc, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(contract)))
	if err = compiler.AddResource("urn:c57", doc); err != nil {
		t.Fatal(err)
	}
	valid := func(def string, raw []byte) {
		t.Helper()
		schema, err := compiler.Compile("urn:c57#/$defs/" + def)
		if err != nil {
			t.Fatal(err)
		}
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if err = schema.Validate(inst); err != nil {
			t.Fatalf("%s violates c57: %v %s", def, err, raw)
		}
	}

	// учётки: VK — пароль; Yandex — авторизованный ключ (JSON), неверный JSON — отказ
	var vkCred, yaCred sources.CollectCredential
	_ = json.Unmarshal(call("admin", "POST", "/api/v1/discovery/credentials", `{"name":"VK reader","kind":"vk_cloud","username":"reader","secret":{"password":"vk-ro-58"}}`, 201), &vkCred)
	pk, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKCS8PrivateKey(pk)
	key, _ := json.Marshal(map[string]string{"id": "ajekey", "service_account_id": "ajesa", "private_key": string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))})
	body, _ := json.Marshal(map[string]any{"name": "takt-reader", "kind": "yandex_cloud", "username": "takt-reader", "secret": map[string]string{"private_key": string(key)}})
	raw := call("admin", "POST", "/api/v1/discovery/credentials", string(body), 201)
	_ = json.Unmarshal(raw, &yaCred)
	if strings.Contains(string(raw), "PRIVATE KEY") {
		t.Fatal("key must not be returned")
	}
	call("admin", "POST", "/api/v1/discovery/credentials", `{"name":"bad","kind":"yandex_cloud","username":"x","secret":{"private_key":"-----BEGIN PRIVATE KEY-----"}}`, 422)

	// «Проверить подключение» до сохранения: верный проект — ok; чужой — отказ входа
	chk := call("admin", "POST", "/api/v1/cloud-accounts/check", fmt.Sprintf(`{"provider":"vk_cloud","name":"x","credential_id":%q,"scopes":["p-analytics"]}`, vkCred.ID), 200)
	valid("CloudCheck", chk)
	if !strings.Contains(string(chk), `"ok":true`) || !strings.Contains(string(chk), `"name":"analytics"`) {
		t.Fatalf("check: %s", chk)
	}
	chk = call("admin", "POST", "/api/v1/cloud-accounts/check", fmt.Sprintf(`{"provider":"vk_cloud","name":"x","credential_id":%q,"scopes":["p-other"]}`, vkCred.ID), 200)
	if !strings.Contains(string(chk), `"ok":false`) || !strings.Contains(string(chk), `"auth_failed"`) {
		t.Fatalf("foreign project check: %s", chk)
	}
	call("op58c", "POST", "/api/v1/cloud-accounts/check", fmt.Sprintf(`{"provider":"vk_cloud","name":"x","credential_id":%q,"scopes":["p-analytics"]}`, vkCred.ID), 403)

	// учётные записи: оператор не создаёт; учётка другого облака — отказ
	acc := func(provider, name, cred, scope string) string {
		return fmt.Sprintf(`{"provider":%q,"name":%q,"credential_id":%q,"scopes":[%q]}`, provider, name, cred, scope)
	}
	call("op58c", "POST", "/api/v1/cloud-accounts", acc("vk_cloud", "analytics", vkCred.ID, "p-analytics"), 403)
	call("admin", "POST", "/api/v1/cloud-accounts", acc("yandex_cloud", "analytics", vkCred.ID, "p-analytics"), 422)
	var vkAcc, yaAcc sources.CloudAccount
	raw = call("admin", "POST", "/api/v1/cloud-accounts", acc("vk_cloud", "analytics", vkCred.ID, "p-analytics"), 201)
	valid("CloudAccount", raw)
	_ = json.Unmarshal(raw, &vkAcc)
	_ = json.Unmarshal(call("admin", "POST", "/api/v1/cloud-accounts", acc("yandex_cloud", "prod", yaCred.ID, "b1gprod"), 201), &yaAcc)
	call("admin", "POST", "/api/v1/cloud-accounts", acc("vk_cloud", "Analytics", vkCred.ID, "p-analytics"), 409)
	if vkAcc.CollectAt == nil || vkAcc.Interval != 3600 {
		t.Fatalf("new account must be collected at once: %+v", vkAcc)
	}

	// сбор центром: VK — снимок и «Собрано»; Yandex — ключ отклонён
	logs := []string{}
	f.registry.CloudTick(f.ctx, func(m string) { logs = append(logs, m) })
	raw = call("op58c", "GET", "/api/v1/cloud-accounts/"+vkAcc.ID, "", 200)
	valid("CloudAccount", raw)
	_ = json.Unmarshal(raw, &vkAcc)
	if vkAcc.LastCollected == nil || vkAcc.LastError != nil || vkAcc.Instance == nil || vkAcc.Counts["vms"] != 1 || vkAcc.Counts["disks"] != 2 || vkAcc.Counts["subnets"] != 2 ||
		vkAcc.ScopeNames["p-analytics"] != "analytics" || vkAcc.Org == nil || *vkAcc.Org != "users" || vkAcc.CollectAt != nil {
		t.Fatalf("vk collected: %s", raw)
	}
	_ = json.Unmarshal(call("op58c", "GET", "/api/v1/cloud-accounts/"+yaAcc.ID, "", 200), &yaAcc)
	if yaAcc.LastError == nil || *yaAcc.LastError != "auth_failed" || yaAcc.LastCollected != nil || len(logs) != 1 {
		t.Fatalf("yandex rejected key: %+v %v", yaAcc, logs)
	}
	var system string
	if err = f.pool.QueryRow(f.ctx, "SELECT s.name FROM cmdb.platform_instances p JOIN cmdb.services s ON s.tenant_id=p.tenant_id AND s.service_uid=p.service_uid WHERE p.tenant_id=$1 AND p.instance_id=$2", tenant, *vkAcc.Instance).Scan(&system); err != nil || system != "VK Cloud · analytics" {
		t.Fatalf("platform system %q %v", system, err)
	}
	objs := call("op58c", "GET", "/api/v1/platforms/"+*vkAcc.Instance+"/objects?kind=vm", "", 200)
	if !strings.Contains(string(objs), `"name":"an-db-1"`) {
		t.Fatalf("vm objects %s", objs)
	}

	// список «Платформы»: облака, ВМ, ошибки
	raw = call("op58c", "GET", "/api/v1/platform-sources", "", 200)
	valid("PlatformSourceList", raw)
	var list struct {
		Items   []app.PlatformSourceRow `json:"items"`
		Summary map[string]int          `json:"summary"`
	}
	_ = json.Unmarshal(raw, &list)
	if list.Summary["clouds"] != 2 || list.Summary["vms"] != 1 || list.Summary["errors"] != 1 || len(list.Items) != 2 ||
		list.Items[0].Name != "Yandex Cloud · prod" || list.Items[0].State != "error" || list.Items[1].Name != "VK Cloud · analytics" || list.Items[1].State != "ok" || list.Items[1].VMs != 1 {
		t.Fatalf("platform sources %s", raw)
	}

	// №178: гипервизор KVM (снимок с хоста по SSH) — строкой «гипервизор» с числом ВМ
	kvm, kvmSrc := identifier.New(), identifier.New()
	if _, err = f.pool.Exec(f.ctx, "INSERT INTO sources.sources(tenant_id,source_id,source_kind,site_id,state,generation_id) VALUES($1,$2,'agent',$3,'active',$4)", tenant, kvmSrc, siteID, identifier.New()); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(f.ctx, "INSERT INTO cmdb.platform_instances(tenant_id,instance_id,platform,instance_key,name,last_snapshot_at,source_id) VALUES($1,$2,'kvm','ssh:10.0.0.2:22:kvm','mvp',now(),$3)", tenant, kvm, kvmSrc); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(f.ctx, "INSERT INTO cmdb.platform_objects(tenant_id,instance_id,ref,kind,name,attrs,first_seen,last_seen) VALUES($1,$2,'vm-1','vm','t31-web','{}',now(),now())", tenant, kvm); err != nil {
		t.Fatal(err)
	}
	raw = call("op58c", "GET", "/api/v1/platform-sources", "", 200)
	valid("PlatformSourceList", raw)
	_ = json.Unmarshal(raw, &list)
	if len(list.Items) != 3 || list.Items[0].Platform != "kvm" || list.Items[0].Kind != "hypervisor" || list.Items[0].VMs != 1 || list.Items[0].State != "ok" || list.Summary["vms"] != 2 {
		t.Fatalf("kvm platform source %s", raw)
	}
	// «Собрать сейчас» — только запрошенная; Yandex ждёт интервала
	call("op58c", "POST", "/api/v1/cloud-accounts/"+vkAcc.ID+"/collect", "{}", 202)
	logs = nil
	f.registry.CloudTick(f.ctx, func(m string) { logs = append(logs, m) })
	var attempts int
	_ = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM sources.cloud_accounts WHERE tenant_id=$1 AND collect_requested_at IS NULL", tenant).Scan(&attempts)
	if len(logs) != 0 || attempts != 2 {
		t.Fatalf("collect now: %v %d", logs, attempts)
	}
	// каталоги меняются; отключённая учётная запись не собирается и не принимает «Собрать сейчас»
	var cur sources.CloudAccount
	_ = json.Unmarshal(call("admin", "PATCH", "/api/v1/cloud-accounts/"+yaAcc.ID, fmt.Sprintf(`{"revision":%q,"scopes":["b1gprod","shared","dmz"],"interval_seconds":21600}`, yaAcc.Revision), 200), &cur)
	if len(cur.Scopes) != 3 || cur.Interval != 21600 {
		t.Fatalf("patch %+v", cur)
	}
	call("admin", "PATCH", "/api/v1/cloud-accounts/"+yaAcc.ID, fmt.Sprintf(`{"revision":%q,"active":false}`, yaAcc.Revision), 409)
	_ = json.Unmarshal(call("admin", "PATCH", "/api/v1/cloud-accounts/"+yaAcc.ID, fmt.Sprintf(`{"revision":%q,"active":false}`, cur.Revision), 200), &cur)
	call("op58c", "POST", "/api/v1/cloud-accounts/"+yaAcc.ID+"/collect", "{}", 404)
	raw = call("op58c", "GET", "/api/v1/cloud-accounts", "", 200)
	valid("CloudAccountList", raw)
	if !strings.Contains(string(raw), `"state":"disabled"`) {
		t.Fatalf("disabled %s", raw)
	}
}
