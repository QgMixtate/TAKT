// Package proxmox — C57.04: коннектор Proxmox VE (REST API /api2/json) только на чтение. Вход — API-токен
// (`Authorization: PVEAPIToken=<user@realm!tokenid>=<secret>`), токену достаточно роли PVEAuditor на «/». Читаются
// узлы, ВМ (QEMU) и контейнеры (LXC), хранилища из /cluster/resources, имя кластера и у ВМ — SMBIOS UUID и MAC из
// конфигурации. Итог — снимок платформы C57 «proxmox». Только запросы GET; HTTP-прокси окружения не используется.
package proxmox

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/tlspin"
)

type Target struct {
	Host       string
	Port       int    // 0 — 8006
	TokenID    string // user@realm!tokenid
	Secret     []byte
	CAPEM      []byte
	ServerName string
	CertSHA256 string
	Timeout    time.Duration
}

var (
	ErrPolicy      = tlspin.ErrPolicy
	ErrCertChanged = tlspin.ErrCertChanged
	ErrAuth        = errors.New("proxmox: token rejected (auth_failed)")
	ErrNotProxmox  = errors.New("proxmox: no Proxmox VE API at address (not_proxmox)")
	tokenRe        = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,96}![A-Za-z0-9._-]{1,64}$`)
	uuidRe         = regexp.MustCompile(`(?i)uuid=([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})`)
	macRe          = regexp.MustCompile(`(?i)(?:^|,|=)([0-9a-f]{2}(?::[0-9a-f]{2}){5})(?:,|$)`)
)

const DefaultPort = 8006

func FetchCert(host string, port int, serverName string, timeout time.Duration) (string, error) {
	if port == 0 {
		port = DefaultPort
	}
	return tlspin.Fetch(host, port, serverName, timeout)
}

// Resource — строка /cluster/resources.
type Resource struct {
	Type     string  `json:"type"` // node, qemu, lxc, storage
	Node     string  `json:"node"`
	Name     string  `json:"name"`
	VMID     int     `json:"vmid"`
	Status   string  `json:"status"`
	Template int     `json:"template"`
	MaxCPU   float64 `json:"maxcpu"`
	MaxMem   int64   `json:"maxmem"`
	MaxDisk  int64   `json:"maxdisk"`
	Disk     int64   `json:"disk"`
	Storage  string  `json:"storage"`
	Plugin   string  `json:"plugintype"`
}

type VMConfig struct {
	SMBIOS string
	MACs   []string
	OSType string
}

type Inventory struct {
	Version   string
	Cluster   string
	Resources []Resource
	Configs   map[string]VMConfig // node/vmid → конфигурация
	Errors    []string
}

type client struct {
	http *http.Client
	base string
	auth string
}

func (c *client) get(ctx context.Context, path string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", c.auth)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		if errors.Is(err, tlspin.ErrCertChanged) || strings.Contains(err.Error(), "cert_changed") {
			return ErrCertChanged
		}
		return err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 401 || resp.StatusCode == 403:
		return ErrAuth
	case resp.StatusCode == 404 || resp.StatusCode == 501:
		return ErrNotProxmox
	case resp.StatusCode != 200:
		return fmt.Errorf("proxmox: http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if json.Unmarshal(b, &env) != nil || len(env.Data) == 0 {
		return ErrNotProxmox
	}
	if json.Unmarshal(env.Data, out) != nil {
		return ErrNotProxmox
	}
	return nil
}

// Collect читает Proxmox VE. Ошибка версии API (адрес, токен, сертификат) — ошибка; остальное — коды в Errors.
func Collect(ctx context.Context, t Target) (*Inventory, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 5 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if !tokenRe.MatchString(t.TokenID) || len(t.Secret) == 0 || len(t.Secret) > 128 {
		return nil, ErrAuth
	}
	cfg, err := tlspin.Config(t.CAPEM, t.ServerName, t.Host, t.CertSHA256)
	if err != nil {
		return nil, err
	}
	port := t.Port
	if port == 0 {
		port = DefaultPort
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: cfg, DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: time.Minute, MaxIdleConnsPerHost: 4}
	defer tr.CloseIdleConnections()
	c := &client{http: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		base: (&url.URL{Scheme: "https", Host: net.JoinHostPort(t.Host, strconv.Itoa(port)), Path: "/api2/json"}).String(),
		auth: "PVEAPIToken=" + t.TokenID + "=" + string(t.Secret)}
	inv := &Inventory{Configs: map[string]VMConfig{}, Errors: []string{}}
	var ver struct {
		Version string `json:"version"`
		Release string `json:"release"`
	}
	if err = c.get(ctx, "/version", &ver); err != nil {
		return nil, err
	}
	inv.Version = ver.Version
	var status []struct {
		Type string `json:"type"`
		Name string `json:"name"`
	}
	if c.get(ctx, "/cluster/status", &status) == nil {
		for _, s := range status {
			if s.Type == "cluster" {
				inv.Cluster = s.Name
			}
		}
	}
	if err = c.get(ctx, "/cluster/resources", &inv.Resources); err != nil {
		inv.Errors = append(inv.Errors, "resources:unavailable")
		return inv, nil
	}
	// конфигурация ВМ (SMBIOS UUID, MAC) — до 8 запросов одновременно
	var mu sync.Mutex
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	failed := 0
	for _, r := range inv.Resources {
		if (r.Type != "qemu" && r.Type != "lxc") || r.Node == "" || r.VMID <= 0 {
			continue
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(r Resource) {
			defer wg.Done()
			defer func() { <-sem }()
			var conf map[string]any
			if e := c.get(ctx, "/nodes/"+url.PathEscape(r.Node)+"/"+r.Type+"/"+strconv.Itoa(r.VMID)+"/config", &conf); e != nil {
				mu.Lock()
				failed++
				mu.Unlock()
				return
			}
			vc := VMConfig{MACs: []string{}}
			keys := make([]string, 0, len(conf))
			for k := range conf {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				v, _ := conf[k].(string)
				switch {
				case k == "smbios1":
					if m := uuidRe.FindStringSubmatch(v); m != nil {
						vc.SMBIOS = strings.ToLower(m[1])
					}
				case k == "ostype":
					vc.OSType = v
				case strings.HasPrefix(k, "net"):
					if m := macRe.FindStringSubmatch(v); m != nil && len(vc.MACs) < 32 {
						vc.MACs = append(vc.MACs, strings.ToLower(m[1]))
					}
				}
			}
			mu.Lock()
			inv.Configs[r.Node+"/"+strconv.Itoa(r.VMID)] = vc
			mu.Unlock()
		}(r)
	}
	wg.Wait()
	if failed > 0 {
		inv.Errors = append(inv.Errors, "vm_config:"+strconv.Itoa(failed)+"_unavailable")
	}
	return inv, nil
}

func cut(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func vmState(s string) string {
	switch s {
	case "running":
		return "running"
	case "stopped":
		return "off"
	case "paused":
		return "paused"
	}
	return "other"
}

// Snapshot — снимок платформы C57 «proxmox».
func Snapshot(inv *Inventory, address string, target *string, at time.Time) contracts.PlatformSnapshot {
	name := address
	if inv.Cluster != "" {
		name = inv.Cluster
	}
	s := contracts.PlatformSnapshot{Major: 1, Target: target, Platform: "proxmox", Instance: cut("proxmox:"+address, 256), InstanceName: cut(name, 256), CollectedAt: at.UTC(),
		Complete: len(inv.Errors) == 0, Objects: []contracts.PlatformObject{}, Relations: []contracts.PlatformRelation{}, Errors: append([]string{}, inv.Errors...)}
	seen := map[string]bool{}
	add := func(o contracts.PlatformObject) bool {
		if seen[o.Ref] || len(s.Objects) >= 20000 {
			return seen[o.Ref]
		}
		if o.MACs == nil {
			o.MACs = []string{}
		}
		if o.Attrs == nil {
			o.Attrs = map[string]any{}
		}
		seen[o.Ref] = true
		s.Objects = append(s.Objects, o)
		return true
	}
	rel := func(from, typ, to string) {
		if seen[from] && seen[to] && len(s.Relations) < 50000 {
			s.Relations = append(s.Relations, contracts.PlatformRelation{From: from, Type: typ, To: to})
		}
	}
	if inv.Cluster != "" {
		add(contracts.PlatformObject{Ref: "cluster", Kind: "cluster", Name: cut(inv.Cluster, 256), Attrs: map[string]any{"version": cut(inv.Version, 64)}})
	}
	rs := append([]Resource{}, inv.Resources...)
	sort.SliceStable(rs, func(i, j int) bool { return rs[i].Type < rs[j].Type })
	for _, r := range rs {
		if r.Type != "node" || r.Node == "" {
			continue
		}
		ref := "node:" + r.Node
		add(contracts.PlatformObject{Ref: ref, Kind: "host", Name: cut(r.Node, 256), Attrs: map[string]any{"hypervisor": "proxmox", "status": cut(r.Status, 64), "cpu_threads": int(r.MaxCPU), "memory_mb": r.MaxMem >> 20, "version": cut(inv.Version, 64)}})
		rel(ref, "member_of", "cluster")
	}
	for _, r := range rs {
		switch r.Type {
		case "qemu", "lxc":
			ref := r.Type + ":" + strconv.Itoa(r.VMID)
			conf := inv.Configs[r.Node+"/"+strconv.Itoa(r.VMID)]
			var bios *string
			if conf.SMBIOS != "" && r.Type == "qemu" {
				b := conf.SMBIOS
				bios = &b
			}
			kind := "vm"
			attrs := map[string]any{"state": vmState(r.Status), "vmid": r.VMID, "vcpu": int(r.MaxCPU), "memory_mb": r.MaxMem >> 20, "template": r.Template == 1, "guest_os": cut(conf.OSType, 64)}
			if r.Type == "lxc" {
				attrs["container"] = true
			}
			n := r.Name
			if n == "" {
				n = strconv.Itoa(r.VMID)
			}
			if !add(contracts.PlatformObject{Ref: ref, Kind: kind, Name: cut(n, 256), BiosUUID: bios, MACs: conf.MACs, Attrs: attrs}) {
				continue
			}
			rel(ref, "runs_on", "node:"+r.Node)
		case "storage":
			ref := "storage:" + r.Node + "/" + r.Storage
			if add(contracts.PlatformObject{Ref: cut(ref, 256), Kind: "datastore", Name: cut(r.Storage+" ("+r.Node+")", 256), Attrs: map[string]any{"type": cut(r.Plugin, 64), "capacity_gb": r.MaxDisk >> 30, "free_gb": (r.MaxDisk - r.Disk) >> 30}}) {
				rel(cut(ref, 256), "located_in", "node:"+r.Node)
			}
		}
	}
	return s
}
