// Package cloud — C58.14 (итоговый макет 36): общий вид инвентаризации облаков РФ (Yandex Cloud, VK Cloud, SberCloud) и
// снимок платформы C57 из неё. Провайдеры (cloud/yandex, cloud/openstack) только читают API облака: ВМ, диски, сети и
// подсети, группы безопасности, внешние адреса — по каталогам (Yandex) или проектам (OpenStack). Секреты облака в
// снимок не попадают.
package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
)

var (
	ErrAuth    = errors.New("cloud: credentials rejected (auth_failed)")
	ErrScope   = errors.New("cloud: catalog or project not found or not allowed (scope_denied)")
	ErrNoScope = errors.New("cloud: no catalogs or projects (no_scope)")
)

const (
	MaxScopes  = 32
	maxObjects = 20000
	maxBody    = 64 << 20
)

// Scope — каталог (Yandex Cloud) или проект (VK Cloud, SberCloud).
type Scope struct {
	ID, Name string
}

type VM struct {
	ID, Name, Scope, Zone, Status, FQDN, Flavor string
	CPU, MemoryMB                               int
	MACs, IPs, PublicIPs                        []string
	Disks, Subnets, Networks, SecurityGroups    []string // ID объектов этого же снимка
	Labels                                      map[string]string
	Created                                     time.Time
}

type Disk struct {
	ID, Name, Scope, Type, Status, Zone string
	SizeGB                              int
	VMs                                 []string
}

type Network struct{ ID, Name, Scope string }

type Subnet struct {
	ID, Name, Scope, Network, Zone string
	CIDRs                          []string
}

type SecurityGroup struct {
	ID, Name, Scope, Network string
	Rules                    int
}

type Address struct {
	ID, Name, Scope, IP, VM string
	Used                    bool
}

type Inventory struct {
	Org            string // организация (Yandex) или домен/аккаунт (OpenStack)
	Scopes         []Scope
	VMs            []VM
	Disks          []Disk
	Networks       []Network
	Subnets        []Subnet
	SecurityGroups []SecurityGroup
	Addresses      []Address
	Errors         []string // «<что>:<причина>» — снимок неполный
}

// Counts — «Собрано» панели макета 36.
type Counts struct {
	VMs, Disks, Networks, Subnets, SecurityGroups, Addresses int
}

func (inv *Inventory) Counts() Counts {
	return Counts{len(inv.VMs), len(inv.Disks), len(inv.Networks), len(inv.Subnets), len(inv.SecurityGroups), len(inv.Addresses)}
}

func cut(v string, n int) string {
	if len(v) <= n {
		return v
	}
	v = v[:n]
	for len(v) > 0 && v[len(v)-1]&0xC0 == 0x80 {
		v = v[:len(v)-1]
	}
	return v
}

// Snapshot — снимок C57: каталог/проект (folder), ВМ (сопоставление с хостом реестра по MAC и имени), диски, сети,
// подсети, группы безопасности и внешние адреса со связями. instance — ключ экземпляра (провайдер и учётная запись
// облака), name — имя для «Систем».
func Snapshot(inv *Inventory, platform, instance, name string, target *string, at time.Time) contracts.PlatformSnapshot {
	s := contracts.PlatformSnapshot{Major: 1, Target: target, Platform: platform, Instance: cut(instance, 256), InstanceName: cut(name, 256), CollectedAt: at.UTC(),
		Complete: len(inv.Errors) == 0, Objects: []contracts.PlatformObject{}, Relations: []contracts.PlatformRelation{}, Errors: append([]string{}, inv.Errors...)}
	if len(s.Errors) > 32 {
		s.Errors = s.Errors[:32]
	}
	for i, e := range s.Errors {
		s.Errors[i] = cut(e, 64)
	}
	has := map[string]bool{}
	add := func(o contracts.PlatformObject) {
		if has[o.Ref] || len(s.Objects) >= maxObjects {
			return
		}
		if o.MACs == nil {
			o.MACs = []string{}
		}
		for k, v := range o.Attrs {
			if str, ok := v.(string); ok {
				if str == "" {
					delete(o.Attrs, k)
				} else {
					o.Attrs[k] = cut(str, 1024)
				}
			}
		}
		o.Name = cut(o.Name, 256)
		has[o.Ref] = true
		s.Objects = append(s.Objects, o)
	}
	rel := func(from, typ, to string) {
		if has[from] && has[to] && from != to && len(s.Relations) < 50000 {
			s.Relations = append(s.Relations, contracts.PlatformRelation{From: from, Type: typ, To: to})
		}
	}
	scope := func(id string) string { return "folder:" + id }
	nameOr := func(n, id string) string {
		if strings.TrimSpace(n) != "" {
			return n
		}
		return id
	}
	for _, sc := range inv.Scopes {
		add(contracts.PlatformObject{Ref: scope(sc.ID), Kind: "folder", Name: nameOr(sc.Name, sc.ID), Attrs: map[string]any{"id": sc.ID, "org": inv.Org}})
	}
	for _, n := range inv.Networks {
		add(contracts.PlatformObject{Ref: "net:" + n.ID, Kind: "network", Name: nameOr(n.Name, n.ID), Attrs: map[string]any{"id": n.ID}})
		rel("net:"+n.ID, "member_of", scope(n.Scope))
	}
	for _, n := range inv.Subnets {
		cidrs := append([]string{}, n.CIDRs...)
		sort.Strings(cidrs)
		add(contracts.PlatformObject{Ref: "subnet:" + n.ID, Kind: "subnet", Name: nameOr(n.Name, n.ID), Attrs: map[string]any{"id": n.ID, "cidr": strings.Join(cidrs, ","), "zone": n.Zone}})
		rel("subnet:"+n.ID, "member_of", "net:"+n.Network)
		rel("subnet:"+n.ID, "member_of", scope(n.Scope))
	}
	for _, g := range inv.SecurityGroups {
		add(contracts.PlatformObject{Ref: "sg:" + g.ID, Kind: "security_group", Name: nameOr(g.Name, g.ID), Attrs: map[string]any{"id": g.ID, "rules": float64(g.Rules)}})
		rel("sg:"+g.ID, "member_of", "net:"+g.Network)
		rel("sg:"+g.ID, "member_of", scope(g.Scope))
	}
	for _, d := range inv.Disks {
		add(contracts.PlatformObject{Ref: "disk:" + d.ID, Kind: "disk", Name: nameOr(d.Name, d.ID), Attrs: map[string]any{"id": d.ID, "size_gb": float64(d.SizeGB), "type": d.Type, "status": d.Status, "zone": d.Zone}})
		rel("disk:"+d.ID, "member_of", scope(d.Scope))
	}
	for _, v := range inv.VMs {
		macs := []string{}
		for _, m := range v.MACs {
			if m = strings.ToLower(strings.TrimSpace(m)); m != "" && len(macs) < 32 {
				macs = append(macs, m)
			}
		}
		o := contracts.PlatformObject{Ref: "vm:" + v.ID, Kind: "vm", Name: nameOr(v.Name, v.ID), MACs: macs, Attrs: map[string]any{
			"id": v.ID, "status": strings.ToLower(v.Status), "zone": v.Zone, "flavor": v.Flavor, "ip": strings.Join(v.IPs, ","), "public_ip": strings.Join(v.PublicIPs, ","),
			"fqdn": v.FQDN}}
		if v.CPU > 0 {
			o.Attrs["cpu_cores"] = float64(v.CPU)
		}
		if v.MemoryMB > 0 {
			o.Attrs["memory_mb"] = float64(v.MemoryMB)
		}
		if !v.Created.IsZero() {
			o.Attrs["created"] = v.Created.UTC().Format(time.RFC3339)
		}
		// метки ВМ (система, среда): не больше 16, только простые ключи
		keys := make([]string, 0, len(v.Labels))
		for k := range v.Labels {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		n := 0
		for _, k := range keys {
			a := "label_" + strings.Map(func(r rune) rune {
				if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
					return r
				}
				if r >= 'A' && r <= 'Z' {
					return r + 32
				}
				return '_'
			}, k)
			if n >= 16 || len(a) > 48 {
				continue
			}
			o.Attrs[a] = v.Labels[k]
			n++
		}
		host := v.FQDN
		if host == "" {
			host = v.Name
		}
		if host != "" {
			h := cut(host, 255)
			o.Hostname = &h
		}
		add(o)
		ref := "vm:" + v.ID
		rel(ref, "member_of", scope(v.Scope))
		for _, d := range v.Disks {
			rel(ref, "uses_storage", "disk:"+d)
		}
		for _, n := range v.Subnets {
			rel(ref, "connected_to", "subnet:"+n)
		}
		for _, n := range v.Networks {
			rel(ref, "connected_to", "net:"+n)
		}
		for _, g := range v.SecurityGroups {
			rel(ref, "member_of", "sg:"+g)
		}
	}
	for _, d := range inv.Disks {
		for _, vm := range d.VMs {
			if !containsRel(s.Relations, "vm:"+vm, "disk:"+d.ID) {
				rel("vm:"+vm, "uses_storage", "disk:"+d.ID)
			}
		}
	}
	for _, a := range inv.Addresses {
		ref := "addr:" + a.ID
		add(contracts.PlatformObject{Ref: ref, Kind: "address", Name: nameOr(a.Name, a.IP), Attrs: map[string]any{"id": a.ID, "ip": a.IP, "used": a.Used}})
		rel(ref, "member_of", scope(a.Scope))
		if a.VM != "" {
			rel(ref, "connected_to", "vm:"+a.VM)
		}
	}
	return s
}

func containsRel(rs []contracts.PlatformRelation, from, to string) bool {
	for _, r := range rs {
		if r.From == from && r.To == to {
			return true
		}
	}
	return false
}

// Client — общий HTTP-клиент провайдеров: только GET/POST JSON, тело ответа ограничено.
type Client struct {
	HTTP *http.Client
}

func NewClient(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	tr := http.DefaultTransport.(*http.Transport).Clone() // системные ЦС; HTTPS_PROXY окружения центра учитывается
	return &Client{HTTP: &http.Client{Timeout: timeout, Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

// HTTPError — ответ API не 2xx: код и короткая причина без тела (тело может содержать данные учётки).
type HTTPError struct {
	Status int
	What   string
}

func (e *HTTPError) Error() string { return fmt.Sprintf("cloud: %s: HTTP %d", e.What, e.Status) }

// Reason — короткая причина для errors снимка и Web: auth_failed, forbidden, not_found, http_<код>, unreachable.
func Reason(e error) string {
	var h *HTTPError
	switch {
	case e == nil:
		return ""
	case errors.Is(e, ErrAuth):
		return "auth_failed"
	case errors.Is(e, ErrScope):
		return "scope_denied"
	case errors.Is(e, ErrNoScope):
		return "no_scope"
	case errors.As(e, &h) && h.Status == 401:
		return "auth_failed"
	case errors.As(e, &h) && h.Status == 403:
		return "forbidden"
	case errors.As(e, &h) && h.Status == 404:
		return "not_found"
	case errors.As(e, &h):
		return fmt.Sprintf("http_%d", h.Status)
	case errors.Is(e, context.DeadlineExceeded):
		return "timeout"
	}
	return "unreachable"
}

// Do — запрос с JSON-телом (body == nil — без тела), ответ — в out (nil — не читать). Возвращает заголовки ответа.
func (c *Client) Do(ctx context.Context, method, url string, hdr map[string]string, body any, out any, what string) (http.Header, error) {
	var rd io.Reader
	if body != nil {
		b, e := json.Marshal(body)
		if e != nil {
			return nil, e
		}
		rd = strings.NewReader(string(b))
	}
	req, e := http.NewRequestWithContext(ctx, method, url, rd)
	if e != nil {
		return nil, e
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, e := c.HTTP.Do(req)
	if e != nil {
		return nil, e
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return resp.Header, &HTTPError{Status: resp.StatusCode, What: what}
	}
	if out == nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return resp.Header, nil
	}
	if e = json.NewDecoder(io.LimitReader(resp.Body, maxBody)).Decode(out); e != nil {
		return resp.Header, fmt.Errorf("cloud: %s: bad JSON: %w", what, e)
	}
	return resp.Header, nil
}
