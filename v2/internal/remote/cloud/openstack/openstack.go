// Package openstack — C58.14 (итоговый макет 36): VK Cloud и SberCloud (Cloud.ru Advanced) через совместимые с
// OpenStack API только на чтение: Keystone v3 (пароль, область — проект), Nova (ВМ), Cinder (диски), Neutron (сети,
// подсети, группы безопасности, внешние адреса). Адреса сервисов — из каталога токена; у SberCloud, если каталог пуст,
// — по региону (ecs/evs/vpc.<регион>.hc.sbercloud.ru). Токен не сохраняется.
package openstack

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/cloud"
)

const (
	VKAuthURL   = "https://infra.mail.ru:35357/v3"
	SberRegion  = "ru-moscow-1"
	VKDomain    = "users"
	maxPageSize = 1000
)

// SberAuthURL — IAM SberCloud региона.
func SberAuthURL(region string) string {
	if region == "" {
		region = SberRegion
	}
	return "https://iam." + region + ".hc.sbercloud.ru/v3"
}

type Config struct {
	Provider string // vk_cloud | sber_cloud
	AuthURL  string // Keystone v3 (пусто — по провайдеру)
	Region   string // регион каталога (пусто — первый найденный; SberCloud — ru-moscow-1)
	Domain   string // домен пользователя (VK — users; SberCloud — имя аккаунта)
	User     string
	Password string
	Projects []string // ID проектов
	Timeout  time.Duration
}

// SplitUser — логин учётки: «домен/пользователь» (SberCloud: аккаунт/IAM-пользователь); без «/» — домен по провайдеру
// (VK — users; SberCloud — сам пользователь, т. е. главный аккаунт).
func SplitUser(provider, login string) (domain, user string) {
	if i := strings.Index(login, "/"); i > 0 {
		return login[:i], login[i+1:]
	}
	if provider == "vk_cloud" {
		return VKDomain, login
	}
	return login, login
}

type endpoints struct{ compute, volume, network string }

type session struct {
	c       *cloud.Client
	token   string
	project string
	ep      endpoints
	domain  string
}

func (cfg *Config) authURL() string {
	if cfg.AuthURL != "" {
		return strings.TrimRight(cfg.AuthURL, "/")
	}
	if cfg.Provider == "sber_cloud" {
		return SberAuthURL(cfg.Region)
	}
	return VKAuthURL
}

func login(ctx context.Context, c *cloud.Client, cfg Config, project string) (*session, string, error) {
	body := map[string]any{"auth": map[string]any{
		"identity": map[string]any{"methods": []string{"password"}, "password": map[string]any{"user": map[string]any{
			"name": cfg.User, "password": cfg.Password, "domain": map[string]string{"name": cfg.Domain}}}},
		"scope": map[string]any{"project": map[string]string{"id": project}}}}
	if cfg.Provider == "vk_cloud" && cfg.Domain == VKDomain {
		body["auth"].(map[string]any)["identity"].(map[string]any)["password"].(map[string]any)["user"].(map[string]any)["domain"] = map[string]string{"id": VKDomain}
	}
	var tok struct {
		Token struct {
			Project struct {
				ID   string `json:"id"`
				Name string `json:"name"`
			} `json:"project"`
			User struct {
				Domain struct {
					Name string `json:"name"`
				} `json:"domain"`
			} `json:"user"`
			Catalog []struct {
				Type      string `json:"type"`
				Endpoints []struct {
					Interface string `json:"interface"`
					Region    string `json:"region"`
					RegionID  string `json:"region_id"`
					URL       string `json:"url"`
				} `json:"endpoints"`
			} `json:"catalog"`
		} `json:"token"`
	}
	h, e := c.Do(ctx, "POST", cfg.authURL()+"/auth/tokens", nil, body, &tok, "keystone")
	if e != nil {
		var he *cloud.HTTPError
		if errors.As(e, &he) && he.Status == 401 {
			return nil, "", cloud.ErrAuth
		}
		if errors.As(e, &he) && (he.Status == 403 || he.Status == 404) {
			return nil, "", cloud.ErrScope
		}
		return nil, "", e
	}
	s := &session{c: c, token: h.Get("X-Subject-Token"), project: project, domain: tok.Token.User.Domain.Name}
	if s.token == "" {
		return nil, "", cloud.ErrAuth
	}
	pick := func(types ...string) string {
		for _, t := range types {
			for _, svc := range tok.Token.Catalog {
				if svc.Type != t {
					continue
				}
				for _, ep := range svc.Endpoints {
					if ep.Interface == "public" && (cfg.Region == "" || ep.Region == cfg.Region || ep.RegionID == cfg.Region) {
						return strings.TrimRight(ep.URL, "/")
					}
				}
			}
		}
		return ""
	}
	s.ep = endpoints{compute: pick("compute"), volume: pick("volumev3", "volumev2", "block-storage", "volume"), network: pick("network")}
	if cfg.Provider == "sber_cloud" {
		r := cfg.Region
		if r == "" {
			r = SberRegion
		}
		if s.ep.compute == "" {
			s.ep.compute = "https://ecs." + r + ".hc.sbercloud.ru/v2.1/" + project
		}
		if s.ep.volume == "" {
			s.ep.volume = "https://evs." + r + ".hc.sbercloud.ru/v2/" + project
		}
		if s.ep.network == "" {
			s.ep.network = "https://vpc." + r + ".hc.sbercloud.ru"
		}
	}
	name := tok.Token.Project.Name
	if name == "" {
		name = project
	}
	return s, name, nil
}

func (s *session) get(ctx context.Context, u string, out any, what string) error {
	if u == "" {
		return &cloud.HTTPError{Status: 404, What: what}
	}
	_, e := s.c.Do(ctx, "GET", u, map[string]string{"X-Auth-Token": s.token, "OpenStack-API-Version": "compute 2.47", "X-OpenStack-Nova-API-Version": "2.47"}, nil, out, what)
	return e
}

// pages — список с маркером (limit/marker): Nova, Cinder, Neutron. id — поле идентификатора элемента.
func pages[T any](ctx context.Context, s *session, base, path, field string, extra url.Values, id func(T) string, limit int) ([]T, error) {
	out := []T{}
	marker := ""
	for page := 0; page < 200; page++ {
		q := url.Values{"limit": {"1000"}}
		for k, v := range extra {
			q[k] = v
		}
		if marker != "" {
			q.Set("marker", marker)
		}
		var raw map[string]json.RawMessage
		if e := s.get(ctx, base+path+"?"+q.Encode(), &raw, field); e != nil {
			return out, e
		}
		var items []T
		if e := json.Unmarshal(raw[field], &items); e != nil && raw[field] != nil {
			return out, e
		}
		out = append(out, items...)
		if len(out) >= limit {
			return out[:limit], nil
		}
		if len(items) < maxPageSize || len(items) == 0 {
			return out, nil
		}
		marker = id(items[len(items)-1])
	}
	return out, nil
}

// Check — «Проверить подключение»: токен на каждый проект.
func Check(ctx context.Context, cfg Config) ([]cloud.Scope, string, error) {
	if len(cfg.Projects) == 0 {
		return nil, "", cloud.ErrNoScope
	}
	c := cloud.NewClient(cfg.Timeout)
	out := []cloud.Scope{}
	org := ""
	for _, p := range cfg.Projects {
		s, name, e := login(ctx, c, cfg, strings.TrimSpace(p))
		if e != nil {
			return out, org, e
		}
		org = s.domain
		out = append(out, cloud.Scope{ID: p, Name: name})
	}
	return out, org, nil
}

type server struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Status    string            `json:"status"`
	Zone      string            `json:"OS-EXT-AZ:availability_zone"`
	Metadata  map[string]string `json:"metadata"`
	Created   time.Time         `json:"created"`
	Flavor    json.RawMessage   `json:"flavor"`
	Addresses map[string][]struct {
		Addr string `json:"addr"`
		Type string `json:"OS-EXT-IPS:type"`
		MAC  string `json:"OS-EXT-IPS-MAC:mac_addr"`
	} `json:"addresses"`
	Volumes []struct {
		ID string `json:"id"`
	} `json:"os-extended-volumes:volumes_attached"`
	SecurityGroups []struct {
		Name string `json:"name"`
	} `json:"security_groups"`
}

// Collect — инвентаризация проектов. Ошибка входа — ошибка целиком; нет сервиса или прав на список — запись в Errors.
func Collect(ctx context.Context, cfg Config) (*cloud.Inventory, error) {
	if len(cfg.Projects) == 0 {
		return nil, cloud.ErrNoScope
	}
	c := cloud.NewClient(cfg.Timeout)
	inv := &cloud.Inventory{}
	soft := func(what string, e error) bool {
		if e == nil {
			return false
		}
		inv.Errors = append(inv.Errors, what+":"+cloud.Reason(e))
		return true
	}
	for _, p := range cfg.Projects {
		p = strings.TrimSpace(p)
		s, name, e := login(ctx, c, cfg, p)
		if e != nil {
			return nil, e
		}
		inv.Org = s.domain
		inv.Scopes = append(inv.Scopes, cloud.Scope{ID: p, Name: name})
		project := url.Values{"project_id": {p}}
		// сети, подсети и группы — до ВМ: группы ВМ в Nova — по имени, подсети — по адресу
		netByName := map[string]string{}
		nets, e := pages(ctx, s, s.ep.network, "/v2.0/networks", "networks", project, func(n struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		}) string {
			return n.ID
		}, 5000)
		if !soft("networks", e) {
			for _, n := range nets {
				inv.Networks = append(inv.Networks, cloud.Network{ID: n.ID, Name: n.Name, Scope: p})
				netByName[n.Name] = n.ID
			}
		}
		type subnet struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			NetworkID string `json:"network_id"`
			CIDR      string `json:"cidr"`
			IPVersion int    `json:"ip_version"`
		}
		subs, e := pages(ctx, s, s.ep.network, "/v2.0/subnets", "subnets", project, func(n subnet) string { return n.ID }, 5000)
		if !soft("subnets", e) {
			for _, n := range subs {
				inv.Subnets = append(inv.Subnets, cloud.Subnet{ID: n.ID, Name: n.Name, Scope: p, Network: n.NetworkID, CIDRs: []string{n.CIDR}})
			}
		}
		sgByName := map[string]string{}
		sgs, e := pages(ctx, s, s.ep.network, "/v2.0/security-groups", "security_groups", project, func(g struct {
			ID    string            `json:"id"`
			Name  string            `json:"name"`
			Rules []json.RawMessage `json:"security_group_rules"`
		}) string {
			return g.ID
		}, 5000)
		if !soft("security_groups", e) {
			for _, g := range sgs {
				inv.SecurityGroups = append(inv.SecurityGroups, cloud.SecurityGroup{ID: g.ID, Name: g.Name, Scope: p, Rules: len(g.Rules)})
				sgByName[g.Name] = g.ID
			}
		}
		srv, e := pages(ctx, s, s.ep.compute, "/servers/detail", "servers", nil, func(v server) string { return v.ID }, 20000)
		vmByIP := map[string]string{}
		if !soft("servers", e) {
			for _, sv := range srv {
				v := cloud.VM{ID: sv.ID, Name: sv.Name, Scope: p, Zone: sv.Zone, Status: sv.Status, Labels: sv.Metadata, Created: sv.Created}
				var fl struct {
					ID           string `json:"id"`
					OriginalName string `json:"original_name"`
					VCPUs        int    `json:"vcpus"`
					RAM          int    `json:"ram"`
				}
				if json.Unmarshal(sv.Flavor, &fl) == nil {
					v.Flavor, v.CPU, v.MemoryMB = fl.OriginalName, fl.VCPUs, fl.RAM
					if v.Flavor == "" {
						v.Flavor = fl.ID
					}
				}
				for net, as := range sv.Addresses {
					if id := netByName[net]; id != "" {
						v.Networks = append(v.Networks, id)
					}
					for _, a := range as {
						if a.Type == "floating" {
							v.PublicIPs = append(v.PublicIPs, a.Addr)
							vmByIP[a.Addr] = sv.ID
							continue
						}
						v.IPs = append(v.IPs, a.Addr)
						if a.MAC != "" && !contains(v.MACs, a.MAC) {
							v.MACs = append(v.MACs, a.MAC)
						}
					}
				}
				for _, d := range sv.Volumes {
					v.Disks = append(v.Disks, d.ID)
				}
				for _, g := range sv.SecurityGroups {
					if id := sgByName[g.Name]; id != "" && !contains(v.SecurityGroups, id) {
						v.SecurityGroups = append(v.SecurityGroups, id)
					}
				}
				inv.VMs = append(inv.VMs, v)
			}
		}
		vols, e := pages(ctx, s, s.ep.volume, "/volumes/detail", "volumes", nil, func(d struct {
			ID          string `json:"id"`
			Name        string `json:"name"`
			Size        int    `json:"size"`
			Status      string `json:"status"`
			Type        string `json:"volume_type"`
			Zone        string `json:"availability_zone"`
			Attachments []struct {
				ServerID string `json:"server_id"`
			} `json:"attachments"`
		}) string {
			return d.ID
		}, 20000)
		if !soft("volumes", e) {
			for _, d := range vols {
				disk := cloud.Disk{ID: d.ID, Name: d.Name, Scope: p, Type: d.Type, Status: d.Status, Zone: d.Zone, SizeGB: d.Size}
				for _, a := range d.Attachments {
					disk.VMs = append(disk.VMs, a.ServerID)
				}
				inv.Disks = append(inv.Disks, disk)
			}
		}
		fips, e := pages(ctx, s, s.ep.network, "/v2.0/floatingips", "floatingips", project, func(a struct {
			ID     string `json:"id"`
			IP     string `json:"floating_ip_address"`
			Port   string `json:"port_id"`
			Status string `json:"status"`
		}) string {
			return a.ID
		}, 5000)
		if !soft("floating_ips", e) {
			for _, a := range fips {
				inv.Addresses = append(inv.Addresses, cloud.Address{ID: a.ID, Name: a.IP, Scope: p, IP: a.IP, Used: a.Port != "", VM: vmByIP[a.IP]})
			}
		}
	}
	return inv, nil
}

func contains(xs []string, v string) bool {
	for _, x := range xs {
		if x == v {
			return true
		}
	}
	return false
}
