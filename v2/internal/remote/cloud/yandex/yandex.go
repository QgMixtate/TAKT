// Package yandex — C58.14 (итоговый макет 36): Yandex Cloud только на чтение. Вход — авторизованный ключ сервисного
// аккаунта (JSON из «yc iam key create»: id, service_account_id, private_key), по нему — JWT PS256 и IAM-токен
// (действует до 1 ч, не сохраняется). Достаточно роли «viewer» (или compute.viewer + vpc.viewer) на каталоги.
// Каталоги задаются ID или именем: имена ищутся среди каталогов облаков, доступных аккаунту.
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
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/cloud"
)

// Endpoints — адреса API (публичные по умолчанию; в тестах — поддельный сервер).
type Endpoints struct {
	IAM, Compute, VPC, ResourceManager, Organization string
}

var Public = Endpoints{
	IAM:             "https://iam.api.cloud.yandex.net",
	Compute:         "https://compute.api.cloud.yandex.net",
	VPC:             "https://vpc.api.cloud.yandex.net",
	ResourceManager: "https://resource-manager.api.cloud.yandex.net",
	Organization:    "https://organization-manager.api.cloud.yandex.net",
}

type Key struct {
	ID               string `json:"id"`
	ServiceAccountID string `json:"service_account_id"`
	PrivateKey       string `json:"private_key"`
}

var ErrKey = errors.New("yandex: authorized key is not a service account key JSON (bad_key)")

// ParseKey — проверка ключа без обращения к облаку (при сохранении учётки).
func ParseKey(raw []byte) (Key, *rsa.PrivateKey, error) {
	var k Key
	if json.Unmarshal(raw, &k) != nil || k.ID == "" || k.ServiceAccountID == "" || k.PrivateKey == "" {
		return k, nil, ErrKey
	}
	text := k.PrivateKey
	if i := strings.Index(text, "-----BEGIN"); i > 0 { // новые ключи: строка-предупреждение перед PEM
		text = text[i:]
	}
	b, _ := pem.Decode([]byte(text))
	if b == nil {
		return k, nil, ErrKey
	}
	var pk *rsa.PrivateKey
	if p, e := x509.ParsePKCS8PrivateKey(b.Bytes); e == nil {
		pk, _ = p.(*rsa.PrivateKey)
	} else if p, e := x509.ParsePKCS1PrivateKey(b.Bytes); e == nil {
		pk = p
	}
	if pk == nil {
		return k, nil, ErrKey
	}
	return k, pk, nil
}

func jwt(k Key, pk *rsa.PrivateKey, aud string, now time.Time) (string, error) {
	enc := base64.RawURLEncoding
	h, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "PS256", "kid": k.ID})
	c, _ := json.Marshal(map[string]any{"iss": k.ServiceAccountID, "aud": aud, "iat": now.Unix(), "exp": now.Add(time.Hour).Unix()})
	in := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	sig, e := rsa.SignPSS(rand.Reader, pk, crypto.SHA256, sum[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
	if e != nil {
		return "", e
	}
	return in + "." + enc.EncodeToString(sig), nil
}

type Config struct {
	Key     []byte   // JSON авторизованного ключа
	Folders []string // ID или имена каталогов
	API     Endpoints
	Timeout time.Duration
}

type session struct {
	c     *cloud.Client
	api   Endpoints
	token string
}

func (s *session) get(ctx context.Context, base, path string, q url.Values, out any, what string) error {
	u := strings.TrimRight(base, "/") + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	_, e := s.c.Do(ctx, "GET", u, map[string]string{"Authorization": "Bearer " + s.token}, nil, out, what)
	return e
}

// list — постраничный список (pageSize/pageToken → nextPageToken), элементы — в поле field.
func list[T any](ctx context.Context, s *session, base, path, folder, field string, limit int) ([]T, error) {
	out := []T{}
	token := ""
	for page := 0; page < 200; page++ {
		q := url.Values{"pageSize": {"1000"}}
		if folder != "" {
			q.Set("folderId", folder)
		}
		if token != "" {
			q.Set("pageToken", token)
		}
		var raw map[string]json.RawMessage
		if e := s.get(ctx, base, path, q, &raw, field); e != nil {
			return out, e
		}
		var items []T
		if b, ok := raw[field]; ok {
			if e := json.Unmarshal(b, &items); e != nil {
				return out, e
			}
		}
		out = append(out, items...)
		if len(out) >= limit {
			return out[:limit], nil
		}
		token = ""
		if b, ok := raw["nextPageToken"]; ok {
			_ = json.Unmarshal(b, &token)
		}
		if token == "" {
			return out, nil
		}
	}
	return out, nil
}

func login(ctx context.Context, cfg Config) (*session, error) {
	if cfg.API.IAM == "" {
		cfg.API = Public
	}
	k, pk, e := ParseKey(cfg.Key)
	if e != nil {
		return nil, e
	}
	aud := strings.TrimRight(cfg.API.IAM, "/") + "/iam/v1/tokens"
	if cfg.API.IAM == Public.IAM {
		aud = "https://iam.api.cloud.yandex.net/iam/v1/tokens"
	}
	j, e := jwt(k, pk, aud, time.Now())
	if e != nil {
		return nil, ErrKey
	}
	s := &session{c: cloud.NewClient(cfg.Timeout), api: cfg.API}
	var tok struct {
		IAMToken string `json:"iamToken"`
	}
	if _, e = s.c.Do(ctx, "POST", strings.TrimRight(cfg.API.IAM, "/")+"/iam/v1/tokens", nil, map[string]string{"jwt": j}, &tok, "iam"); e != nil {
		var h *cloud.HTTPError
		if errors.As(e, &h) && (h.Status == 400 || h.Status == 401 || h.Status == 403) {
			return nil, cloud.ErrAuth
		}
		return nil, e
	}
	if tok.IAMToken == "" {
		return nil, cloud.ErrAuth
	}
	s.token = tok.IAMToken
	return s, nil
}

type folder struct {
	ID      string `json:"id"`
	CloudID string `json:"cloudId"`
	Name    string `json:"name"`
}

// folders — каталоги по ID или имени. Имена — через список облаков аккаунта и их каталогов.
func (s *session) folders(ctx context.Context, want []string) ([]folder, string, error) {
	if len(want) == 0 {
		return nil, "", cloud.ErrNoScope
	}
	var all []folder
	byName := func(n string) *folder {
		if all == nil {
			all = []folder{}
			clouds, _ := list[struct {
				ID string `json:"id"`
			}](ctx, s, s.api.ResourceManager, "/resource-manager/v1/clouds", "", "clouds", 1000)
			for _, c := range clouds {
				var fs []folder
				q := url.Values{"cloudId": {c.ID}, "pageSize": {"1000"}}
				var raw struct {
					Folders []folder `json:"folders"`
				}
				if s.get(ctx, s.api.ResourceManager, "/resource-manager/v1/folders", q, &raw, "folders") == nil {
					fs = raw.Folders
				}
				all = append(all, fs...)
			}
		}
		for i := range all {
			if all[i].Name == n || all[i].ID == n {
				return &all[i]
			}
		}
		return nil
	}
	out := []folder{}
	seen := map[string]bool{}
	for _, w := range want {
		w = strings.TrimSpace(w)
		if w == "" {
			continue
		}
		var f folder
		e := s.get(ctx, s.api.ResourceManager, "/resource-manager/v1/folders/"+url.PathEscape(w), nil, &f, "folder")
		if e != nil || f.ID == "" {
			var h *cloud.HTTPError
			if e != nil && !errors.As(e, &h) {
				return nil, "", e
			}
			p := byName(w)
			if p == nil {
				return nil, "", cloud.ErrScope
			}
			f = *p
		}
		if !seen[f.ID] {
			seen[f.ID] = true
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return nil, "", cloud.ErrNoScope
	}
	// организация — по облаку первого каталога (не обязательно: без прав — пусто)
	org := ""
	var c struct {
		Name           string `json:"name"`
		OrganizationID string `json:"organizationId"`
	}
	if s.get(ctx, s.api.ResourceManager, "/resource-manager/v1/clouds/"+url.PathEscape(out[0].CloudID), nil, &c, "cloud") == nil {
		org = c.Name
		if c.OrganizationID != "" && s.api.Organization != "" {
			var o struct {
				Name  string `json:"name"`
				Title string `json:"title"`
			}
			if s.get(ctx, s.api.Organization, "/organization-manager/v1/organizations/"+url.PathEscape(c.OrganizationID), nil, &o, "organization") == nil {
				if o.Title != "" {
					org = o.Title
				} else if o.Name != "" {
					org = o.Name
				}
			}
		}
	}
	return out, org, nil
}

// Check — «Проверить подключение»: IAM-токен и доступ к каталогам.
func Check(ctx context.Context, cfg Config) ([]cloud.Scope, string, error) {
	s, e := login(ctx, cfg)
	if e != nil {
		return nil, "", e
	}
	fs, org, e := s.folders(ctx, cfg.Folders)
	scopes := []cloud.Scope{}
	for _, f := range fs {
		scopes = append(scopes, cloud.Scope{ID: f.ID, Name: f.Name})
	}
	return scopes, org, e
}

type instance struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	ZoneID    string            `json:"zoneId"`
	Status    string            `json:"status"`
	FQDN      string            `json:"fqdn"`
	Platform  string            `json:"platformId"`
	Labels    map[string]string `json:"labels"`
	CreatedAt time.Time         `json:"createdAt"`
	Resources struct {
		Memory string `json:"memory"`
		Cores  string `json:"cores"`
	} `json:"resources"`
	BootDisk struct {
		DiskID string `json:"diskId"`
	} `json:"bootDisk"`
	SecondaryDisks []struct {
		DiskID string `json:"diskId"`
	} `json:"secondaryDisks"`
	NetworkInterfaces []struct {
		MAC              string   `json:"macAddress"`
		SubnetID         string   `json:"subnetId"`
		SecurityGroupIDs []string `json:"securityGroupIds"`
		PrimaryV4        struct {
			Address     string `json:"address"`
			OneToOneNat struct {
				Address string `json:"address"`
			} `json:"oneToOneNat"`
		} `json:"primaryV4Address"`
	} `json:"networkInterfaces"`
}

func atoi(s string) int {
	n, _ := strconv.ParseInt(s, 10, 64)
	return int(n)
}

// Collect — инвентаризация каталогов. Ошибка входа или каталога — ошибка целиком; нет прав на отдельный список —
// запись в Errors, остальное собирается.
func Collect(ctx context.Context, cfg Config) (*cloud.Inventory, error) {
	s, e := login(ctx, cfg)
	if e != nil {
		return nil, e
	}
	fs, org, e := s.folders(ctx, cfg.Folders)
	if e != nil {
		return nil, e
	}
	inv := &cloud.Inventory{Org: org}
	soft := func(what string, e error) bool {
		if e == nil {
			return false
		}
		inv.Errors = append(inv.Errors, what+":"+cloud.Reason(e))
		return true
	}
	for _, f := range fs {
		inv.Scopes = append(inv.Scopes, cloud.Scope{ID: f.ID, Name: f.Name})
		vms, e := list[instance](ctx, s, s.api.Compute, "/compute/v1/instances", f.ID, "instances", 20000)
		if !soft("instances", e) {
			for _, i := range vms {
				v := cloud.VM{ID: i.ID, Name: i.Name, Scope: f.ID, Zone: i.ZoneID, Status: i.Status, FQDN: i.FQDN, Flavor: i.Platform, CPU: atoi(i.Resources.Cores),
					MemoryMB: atoi(i.Resources.Memory) >> 20, Labels: i.Labels, Created: i.CreatedAt}
				if i.BootDisk.DiskID != "" {
					v.Disks = append(v.Disks, i.BootDisk.DiskID)
				}
				for _, d := range i.SecondaryDisks {
					v.Disks = append(v.Disks, d.DiskID)
				}
				for _, n := range i.NetworkInterfaces {
					v.MACs = append(v.MACs, n.MAC)
					v.Subnets = append(v.Subnets, n.SubnetID)
					v.SecurityGroups = append(v.SecurityGroups, n.SecurityGroupIDs...)
					if n.PrimaryV4.Address != "" {
						v.IPs = append(v.IPs, n.PrimaryV4.Address)
					}
					if n.PrimaryV4.OneToOneNat.Address != "" {
						v.PublicIPs = append(v.PublicIPs, n.PrimaryV4.OneToOneNat.Address)
					}
				}
				inv.VMs = append(inv.VMs, v)
			}
		}
		disks, e := list[struct {
			ID          string   `json:"id"`
			Name        string   `json:"name"`
			TypeID      string   `json:"typeId"`
			ZoneID      string   `json:"zoneId"`
			Size        string   `json:"size"`
			Status      string   `json:"status"`
			InstanceIDs []string `json:"instanceIds"`
		}](ctx, s, s.api.Compute, "/compute/v1/disks", f.ID, "disks", 20000)
		if !soft("disks", e) {
			for _, d := range disks {
				inv.Disks = append(inv.Disks, cloud.Disk{ID: d.ID, Name: d.Name, Scope: f.ID, Type: d.TypeID, Status: strings.ToLower(d.Status), Zone: d.ZoneID,
					SizeGB: int(int64(atoi(d.Size)) >> 30), VMs: d.InstanceIDs})
			}
		}
		nets, e := list[struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}](ctx, s, s.api.VPC, "/vpc/v1/networks", f.ID, "networks", 5000)
		if !soft("networks", e) {
			for _, n := range nets {
				inv.Networks = append(inv.Networks, cloud.Network{ID: n.ID, Name: n.Name, Scope: f.ID})
			}
		}
		subs, e := list[struct {
			ID           string   `json:"id"`
			Name         string   `json:"name"`
			NetworkID    string   `json:"networkId"`
			ZoneID       string   `json:"zoneId"`
			V4CidrBlocks []string `json:"v4CidrBlocks"`
		}](ctx, s, s.api.VPC, "/vpc/v1/subnets", f.ID, "subnets", 5000)
		if !soft("subnets", e) {
			for _, n := range subs {
				inv.Subnets = append(inv.Subnets, cloud.Subnet{ID: n.ID, Name: n.Name, Scope: f.ID, Network: n.NetworkID, Zone: n.ZoneID, CIDRs: n.V4CidrBlocks})
			}
		}
		sgs, e := list[struct {
			ID        string            `json:"id"`
			Name      string            `json:"name"`
			NetworkID string            `json:"networkId"`
			Rules     []json.RawMessage `json:"rules"`
		}](ctx, s, s.api.VPC, "/vpc/v1/securityGroups", f.ID, "securityGroups", 5000)
		if !soft("security_groups", e) {
			for _, g := range sgs {
				inv.SecurityGroups = append(inv.SecurityGroups, cloud.SecurityGroup{ID: g.ID, Name: g.Name, Scope: f.ID, Network: g.NetworkID, Rules: len(g.Rules)})
			}
		}
		addrs, e := list[struct {
			ID       string `json:"id"`
			Name     string `json:"name"`
			Used     bool   `json:"used"`
			External struct {
				Address string `json:"address"`
			} `json:"externalIpv4Address"`
		}](ctx, s, s.api.VPC, "/vpc/v1/addresses", f.ID, "addresses", 5000)
		if !soft("addresses", e) {
			for _, a := range addrs {
				if a.External.Address == "" {
					continue
				}
				ad := cloud.Address{ID: a.ID, Name: a.Name, Scope: f.ID, IP: a.External.Address, Used: a.Used}
				for _, v := range inv.VMs {
					for _, p := range v.PublicIPs {
						if p == ad.IP {
							ad.VM = v.ID
						}
					}
				}
				inv.Addresses = append(inv.Addresses, ad)
			}
		}
	}
	return inv, nil
}
