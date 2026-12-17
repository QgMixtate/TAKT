package app

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	accessport "github.com/QgMixtate/surveyscan/v2/internal/modules/access/port"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/cmdb"
	"github.com/QgMixtate/surveyscan/v2/internal/modules/sources"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/cloud"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/cloud/openstack"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/cloud/yandex"
	"github.com/jackc/pgx/v5"
)

// C58.14 (итоговый макет 36 «Источники → Платформы»): облака РФ. Учётную запись облака собирает центр (роль worker):
// раз в интервал и по «Собрать сейчас» — инвентаризация API облака, снимок C57 и «Собрано» (ВМ, диски, сети и подсети,
// группы безопасности, внешние адреса). «Проверить подключение» — вход и доступ к каталогам/проектам без сохранения.
// Список «Платформы» — все источники платформ: цели коллекторов (vSphere, zVirt, Proxmox, Kubernetes, Redfish),
// облака и Active Directory.

// CloudEndpoints — адреса API облаков (по умолчанию публичные); integration-тест подменяет адреса API облаков поддельным сервером.
var CloudEndpoints = struct {
	Yandex  yandex.Endpoints
	AuthURL map[string]string // провайдер → Keystone (пусто — публичный)
}{Yandex: yandex.Public, AuthURL: map[string]string{}}

var cloudTitles = map[string]string{"yandex_cloud": "Yandex Cloud", "vk_cloud": "VK Cloud", "sber_cloud": "SberCloud"}

func (r *Registry) cloudSecret(ctx context.Context, tenant, credential string) (CollectSecret, error) {
	var s CollectSecret
	if r.Secrets == nil {
		return s, fmt.Errorf("secrets_unavailable")
	}
	raw, ok, e := r.Secrets.Get(ctx, tenant, sources.CredentialSecretKey(credential))
	if e != nil || !ok || json.Unmarshal(raw, &s) != nil {
		return s, fmt.Errorf("secret_missing")
	}
	return s, nil
}

// cloudRun — вход и (collect) инвентаризация одной учётной записи облака.
func cloudRun(ctx context.Context, provider, username, region string, scopes []string, secret CollectSecret, collect bool) (*cloud.Inventory, []cloud.Scope, string, error) {
	switch provider {
	case "yandex_cloud":
		cfg := yandex.Config{Key: []byte(secret.PrivateKey), Folders: scopes, API: CloudEndpoints.Yandex, Timeout: 60 * time.Second}
		if !collect {
			sc, org, e := yandex.Check(ctx, cfg)
			return nil, sc, org, e
		}
		inv, e := yandex.Collect(ctx, cfg)
		if e != nil {
			return nil, nil, "", e
		}
		return inv, inv.Scopes, inv.Org, nil
	case "vk_cloud", "sber_cloud":
		dom, user := openstack.SplitUser(provider, username)
		cfg := openstack.Config{Provider: provider, AuthURL: CloudEndpoints.AuthURL[provider], Region: region, Domain: dom, User: user, Password: secret.Password, Projects: scopes, Timeout: 60 * time.Second}
		if !collect {
			sc, org, e := openstack.Check(ctx, cfg)
			return nil, sc, org, e
		}
		inv, e := openstack.Collect(ctx, cfg)
		if e != nil {
			return nil, nil, "", e
		}
		return inv, inv.Scopes, inv.Org, nil
	}
	return nil, nil, "", domain.Invalid
}

func scopeNames(sc []cloud.Scope) map[string]string {
	out := map[string]string{}
	for _, s := range sc {
		out[s.ID] = s.Name
	}
	return out
}

// CollectCloud — сбор одной учётной записи: снимок C57 и итог в sources.cloud_accounts.
func (r *Registry) CollectCloud(ctx context.Context, j sources.CloudJob) error {
	res := sources.CloudResult{CollectedAt: time.Now().UTC()}
	finish := func() error {
		tx, e := r.Pool.Begin(ctx)
		if e != nil {
			return e
		}
		defer tx.Rollback(ctx)
		if e = src51.FinishCloudAccount(ctx, tx, j.Tenant, j.ID, res); e != nil {
			return e
		}
		return tx.Commit(ctx)
	}
	secret, e := r.cloudSecret(ctx, j.Tenant, j.Credential)
	if e != nil {
		res.Error = e.Error()
		return finish()
	}
	inv, scopes, org, e := cloudRun(ctx, j.Provider, j.Username, j.Region, j.Scopes, secret, true)
	if e != nil {
		res.Error = cloud.Reason(e)
		if ferr := finish(); ferr != nil {
			return ferr
		}
		return e
	}
	target := j.ID
	snap := cloud.Snapshot(inv, j.Provider, j.Provider+":"+j.ID, j.Name, &target, res.CollectedAt)
	raw, _ := json.Marshal(snap)
	var s cmdb.PlatformSnapshot
	if e = json.Unmarshal(raw, &s); e != nil {
		return e
	}
	s.SnapshotID, s.Tenant, s.Source, s.Generation = identifier.New(), j.Tenant, j.Tenant, j.Tenant
	c := inv.Counts()
	res.Org, res.ScopeNames = org, scopeNames(scopes)
	res.Counts = map[string]int{"vms": c.VMs, "disks": c.Disks, "networks": c.Networks, "subnets": c.Subnets, "security_groups": c.SecurityGroups, "addresses": c.Addresses}
	if len(inv.Errors) > 0 {
		res.Error = "partial:" + strings.Join(inv.Errors, ",")
	}
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return e
	}
	defer tx.Rollback(ctx)
	out, e := r.CMDB.SavePlatformSnapshot(ctx, tx, s)
	if e != nil {
		return e
	}
	res.Instance = out.InstanceID
	if res.Error != "" { // неполный снимок: «Собрано» обновляется, причина остаётся видна
		e = src51.FinishCloudAccount(ctx, tx, j.Tenant, j.ID, sources.CloudResult{Org: res.Org, ScopeNames: res.ScopeNames, Counts: res.Counts, Instance: res.Instance, CollectedAt: res.CollectedAt})
		if e == nil {
			e = src51.FinishCloudAccount(ctx, tx, j.Tenant, j.ID, sources.CloudResult{Error: res.Error})
		}
	} else {
		e = src51.FinishCloudAccount(ctx, tx, j.Tenant, j.ID, res)
	}
	if e != nil {
		return e
	}
	return tx.Commit(ctx)
}

// CloudMaintain — фоновая роль worker: раз в минуту забирает учётные записи облаков, которым пора собираться.
func (r *Registry) CloudMaintain(ctx context.Context, log func(string)) {
	timer := time.NewTimer(15 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		r.CloudTick(ctx, log)
		timer.Reset(time.Minute)
	}
}

// CloudTick — один проход: до 4 учётных записей подряд (тест вызывает напрямую).
func (r *Registry) CloudTick(ctx context.Context, log func(string)) {
	tx, e := r.Pool.Begin(ctx)
	if e != nil {
		return
	}
	jobs, e := src51.ClaimCloudAccounts(ctx, tx, 4)
	if e == nil {
		e = tx.Commit(ctx)
	}
	tx.Rollback(ctx)
	if e != nil {
		log("cloud collect: claim failed: " + e.Error())
		return
	}
	for _, j := range jobs {
		task, done := context.WithTimeout(ctx, 15*time.Minute)
		if e := r.CollectCloud(task, j); e != nil {
			log(fmt.Sprintf("cloud collect %s %s %s: %s", j.Tenant, j.Provider, j.ID, cloud.Reason(e)))
		}
		done()
	}
}

// PlatformSourceRow — строка списка «Источники → Платформы».
type PlatformSourceRow struct {
	ID            string     `json:"id"`
	Kind          string     `json:"kind"` // target | cloud | directory | hypervisor
	Platform      string     `json:"platform"`
	Name          string     `json:"name"`
	Site          *string    `json:"site"`
	State         string     `json:"state"` // ok | stale | error | pending | disabled
	Error         *string    `json:"error"`
	LastCollected *time.Time `json:"last_collected_at"`
	VMs           int        `json:"vms"`
	Instance      *string    `json:"instance_id"`
}

func rowState(disabled bool, last *time.Time, errText *string, interval int) string {
	switch {
	case disabled:
		return "disabled"
	case errText != nil && !strings.HasPrefix(*errText, "partial:"):
		return "error"
	case last == nil:
		return "pending"
	case time.Since(*last) > 2*time.Duration(interval)*time.Second+10*time.Minute || errText != nil:
		return "stale"
	}
	return "ok"
}

func (r *Registry) platformSources(ctx context.Context, tx pgx.Tx, tenant string) (map[string]any, error) {
	targets, e := src51.PlatformTargets(ctx, tx, tenant)
	if e != nil {
		return nil, e
	}
	clouds, e := src51.CloudAccounts(ctx, tx, tenant)
	if e != nil {
		return nil, e
	}
	refs, e := r.CMDB.PlatformTargets(ctx, tx, tenant)
	if e != nil {
		return nil, e
	}
	insts, e := r.CMDB.PlatformInstances(ctx, tx, tenant)
	if e != nil {
		return nil, e
	}
	// №197: площадка гипервизора (KVM, Hyper-V) — площадка его хоста в реестре, а не слово «хост»
	hvSites := map[string]string{}
	siteRows, e := tx.Query(ctx, `SELECT DISTINCT ON (o.instance_id) o.instance_id::text,h.site_name FROM cmdb.platform_objects o
JOIN cmdb.host_registry h ON h.tenant_id=o.tenant_id AND h.asset_uid=o.asset_uid
WHERE o.tenant_id=$1 AND o.kind='host' AND o.removed_at IS NULL AND COALESCE(h.site_name,'')<>'' ORDER BY o.instance_id,o.last_seen DESC`, tenant)
	if e != nil {
		return nil, e
	}
	for siteRows.Next() {
		var id, site string
		if e = siteRows.Scan(&id, &site); e != nil {
			siteRows.Close()
			return nil, e
		}
		hvSites[id] = site
	}
	siteRows.Close()
	if e = siteRows.Err(); e != nil {
		return nil, e
	}
	rows := []PlatformSourceRow{}
	for _, t := range targets {
		row := PlatformSourceRow{ID: t.ID, Kind: "target", Platform: t.Kind, Name: t.Address, State: rowState(t.State == "disabled", t.LastCollected, t.LastError, t.Interval), Error: t.LastError, LastCollected: t.LastCollected}
		if t.SiteName != "" {
			site := t.SiteName
			row.Site = &site
		}
		if ref, ok := refs[t.ID]; ok {
			row.Name, row.VMs = ref.Name, ref.VMs
			id := ref.ID
			row.Instance = &id
		}
		rows = append(rows, row)
	}
	cloudN := 0
	for _, a := range clouds {
		cloudN++
		row := PlatformSourceRow{ID: a.ID, Kind: "cloud", Platform: a.Provider, Name: cloudTitles[a.Provider] + " · " + a.Name, State: rowState(a.State == "disabled", a.LastCollected, a.LastError, a.Interval),
			Error: a.LastError, LastCollected: a.LastCollected, VMs: a.Counts["vms"], Instance: a.Instance}
		rows = append(rows, row)
	}
	used := map[string]bool{}
	for _, x := range rows {
		if x.Instance != nil {
			used[*x.Instance] = true
		}
	}
	for _, p := range insts {
		// №178: KVM и Hyper-V снимает сам хост (цель SSH или агент) — строкой «гипервизор», а не целью платформы
		if (p.Platform == "kvm" || p.Platform == "hyperv") && !used[p.ID] {
			id := p.ID
			row := PlatformSourceRow{ID: p.ID, Kind: "hypervisor", Platform: p.Platform, Name: p.Name, State: rowState(false, p.LastSnapshotAt, nil, 6*3600),
				LastCollected: p.LastSnapshotAt, VMs: p.Objects["vm"], Instance: &id}
			if site, ok := hvSites[p.ID]; ok {
				row.Site = &site
			}
			if len(p.Errors) > 0 {
				row.State = "stale"
			}
			rows = append(rows, row)
			continue
		}
		if p.Platform != "ad" {
			continue
		}
		row := PlatformSourceRow{ID: p.ID, Kind: "directory", Platform: "ad", Name: p.Name, State: "ok", LastCollected: p.LastSnapshotAt}
		id := p.ID
		row.Instance = &id
		if len(p.Errors) > 0 {
			row.State = "stale"
		}
		rows = append(rows, row)
	}
	order := map[string]int{"vsphere": 0, "ovirt": 1, "proxmox": 2, "kvm": 2, "hyperv": 2, "yandex_cloud": 3, "vk_cloud": 4, "sber_cloud": 5, "kubernetes": 6, "redfish": 7, "ad": 8}
	sort.SliceStable(rows, func(i, j int) bool {
		if order[rows[i].Platform] != order[rows[j].Platform] {
			return order[rows[i].Platform] < order[rows[j].Platform]
		}
		return strings.ToLower(rows[i].Name) < strings.ToLower(rows[j].Name)
	})
	vms, errs := 0, 0
	for _, x := range rows {
		vms += x.VMs
		if x.State == "error" {
			errs++
		}
	}
	return map[string]any{"items": rows, "summary": map[string]int{"platforms": len(rows), "clouds": cloudN, "vms": vms, "errors": errs}}, nil
}

type cloudCheckResult struct {
	OK     bool         `json:"ok"`
	Error  *string      `json:"error"`
	Org    string       `json:"org"`
	Scopes []cloudScope `json:"scopes"`
}

type cloudScope struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

func (r *Registry) cloudHandlers() map[string]route51 {
	return map[string]route51{
		"GET /api/v1/platform-sources": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				return r.platformSources(ctx, tx, id.TenantID)
			})
		})},
		"GET /api/v1/cloud-accounts": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				items, e := src51.CloudAccounts(ctx, tx, id.TenantID)
				return map[string]any{"items": items}, e
			})
		})},
		"GET /api/v1/cloud-accounts/{account_id}": {"sources:read", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if _, ok := queryOnly(w, req); !ok {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:read", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				return src51.CloudAccount(ctx, tx, id.TenantID, req.PathValue("account_id"))
			})
		})},
		"POST /api/v1/cloud-accounts": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body sources.CloudAccountInput
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusCreated, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				a, e := src51.CreateCloudAccount(ctx, tx, id.TenantID, body)
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "cloud.account_created", "cloud_account", a.ID)
				}
				return a, e
			})
		})},
		"PATCH /api/v1/cloud-accounts/{account_id}": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body sources.CloudAccountPatch
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				a, e := src51.UpdateCloudAccount(ctx, tx, id.TenantID, req.PathValue("account_id"), body)
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "cloud.account_updated", "cloud_account", a.ID)
				}
				return a, e
			})
		})},
		"POST /api/v1/cloud-accounts/{account_id}/collect": {"jobs:write", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body struct{}
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusAccepted, "jobs:write", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				a, e := src51.RequestCloudCollect(ctx, tx, id.TenantID, req.PathValue("account_id"))
				if e == nil {
					e = r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "cloud.collect_requested", "cloud_account", a.ID)
				}
				return a, e
			})
		})},
		// «Проверить подключение»: облако, учётка и каталоги из формы (несохранённые тоже) — только вход и доступ
		"POST /api/v1/cloud-accounts/check": {"sources:admin", http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			var body sources.CloudAccountInput
			if !readOperationBody(w, req, &body) {
				return
			}
			r.discoveryDo(w, req, http.StatusOK, "sources:admin", func(ctx context.Context, tx pgx.Tx, id accessport.Identity) (any, error) {
				if !sources.CloudKind(body.Provider) || len(body.Scopes) == 0 || len(body.Scopes) > 32 {
					return nil, domain.Invalid
				}
				var username string
				var active bool
				if e := tx.QueryRow(ctx, "SELECT username,active FROM sources.collect_credentials WHERE tenant_id=$1 AND credential_id=$2 AND kind=$3", id.TenantID, body.Credential, body.Provider).Scan(&username, &active); e != nil || !active {
					return nil, domain.Invalid
				}
				region := ""
				if body.Region != nil {
					region = *body.Region
				}
				check, done := context.WithTimeout(ctx, 30*time.Second)
				defer done()
				secret, e := r.cloudSecret(ctx, id.TenantID, body.Credential)
				var sc []cloud.Scope
				org := ""
				if e == nil {
					_, sc, org, e = cloudRun(check, body.Provider, username, region, body.Scopes, secret, false)
				}
				out := cloudCheckResult{OK: e == nil, Org: org, Scopes: []cloudScope{}}
				for _, s := range sc {
					out.Scopes = append(out.Scopes, cloudScope{ID: s.ID, Name: s.Name})
				}
				if e != nil {
					reason := cloud.Reason(e)
					if strings.HasPrefix(e.Error(), "secret") {
						reason = e.Error()
					}
					out.Error = &reason
				}
				return out, r.Audit.Record(ctx, tx, id.TenantID, id.UserID, "cloud.connection_checked", "collect_credential", body.Credential)
			})
		})},
	}
}
