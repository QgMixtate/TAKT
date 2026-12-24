// Package redfish — C57.04: коннектор BMC по Redfish (DMTF; iDRAC, iLO, XCC, BMC российских серверов) только на
// чтение. Читаются /redfish/v1, Systems (UUID, серийник, модель, питание, здоровье, CPU/память), Chassis (здоровье,
// блоки питания, вентиляторы, температуры — сводно) и Managers (прошивка BMC). Итог — снимок платформы C57 «redfish»:
// сервер (host — сопоставляется с физическим хостом реестра по BIOS UUID и серийнику), шасси, BMC. Только GET с
// HTTP Basic; HTTP-прокси окружения не используется. Метрики (температура, БП) в истории — C55.
package redfish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/tlspin"
)

type Target struct {
	Host       string
	Port       int
	User       string
	Password   []byte
	CAPEM      []byte
	ServerName string
	CertSHA256 string
	Timeout    time.Duration
}

var (
	ErrPolicy      = tlspin.ErrPolicy
	ErrCertChanged = tlspin.ErrCertChanged
	ErrAuth        = errors.New("redfish: login rejected (auth_failed)")
	ErrNotRedfish  = errors.New("redfish: no Redfish service at address (not_redfish)")
)

func FetchCert(host string, port int, serverName string, timeout time.Duration) (string, error) {
	if port == 0 {
		port = 443
	}
	return tlspin.Fetch(host, port, serverName, timeout)
}

type link struct {
	ID string `json:"@odata.id"`
}

type status struct {
	State  string `json:"State"`
	Health string `json:"Health"`
}

type System struct {
	ID           string `json:"Id"`
	Name         string `json:"Name"`
	HostName     string `json:"HostName"`
	UUID         string `json:"UUID"`
	SerialNumber string `json:"SerialNumber"`
	Manufacturer string `json:"Manufacturer"`
	Model        string `json:"Model"`
	SKU          string `json:"SKU"`
	PowerState   string `json:"PowerState"`
	BiosVersion  string `json:"BiosVersion"`
	Status       status `json:"Status"`
	Processor    struct {
		Count int    `json:"Count"`
		Model string `json:"Model"`
	} `json:"ProcessorSummary"`
	Memory struct {
		TotalGiB float64 `json:"TotalSystemMemoryGiB"`
	} `json:"MemorySummary"`
	Links struct {
		Chassis   []link `json:"Chassis"`
		ManagedBy []link `json:"ManagedBy"`
	} `json:"Links"`
	Self string `json:"@odata.id"`
}

type Chassis struct {
	ID           string `json:"Id"`
	Name         string `json:"Name"`
	ChassisType  string `json:"ChassisType"`
	SerialNumber string `json:"SerialNumber"`
	Manufacturer string `json:"Manufacturer"`
	Model        string `json:"Model"`
	AssetTag     string `json:"AssetTag"`
	Status       status `json:"Status"`
	Power        link   `json:"Power"`
	Thermal      link   `json:"Thermal"`
	Self         string `json:"@odata.id"`
	// сводка Power/Thermal (заполняет Collect)
	PSUs, PSUsBad, Fans, FansBad int
	MaxTempC                     float64
	TempsBad                     int
}

type Manager struct {
	ID              string `json:"Id"`
	Name            string `json:"Name"`
	ManagerType     string `json:"ManagerType"`
	FirmwareVersion string `json:"FirmwareVersion"`
	Model           string `json:"Model"`
	Status          status `json:"Status"`
	Self            string `json:"@odata.id"`
}

type Inventory struct {
	Vendor   string
	Product  string
	Version  string
	Systems  []System
	Chassis  []Chassis
	Managers []Manager
	Errors   []string
}

type client struct {
	http *http.Client
	base string
	user string
	pass string
}

func (c *client) get(ctx context.Context, path string, out any) error {
	if !strings.HasPrefix(path, "/redfish/v1") || strings.Contains(path, "..") || len(path) > 512 {
		return ErrNotRedfish // ссылки — только внутри дерева Redfish этого BMC
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+path, nil)
	if err != nil {
		return err
	}
	req.SetBasicAuth(c.user, c.pass)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("OData-Version", "4.0")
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
	case resp.StatusCode == 404:
		return ErrNotRedfish
	case resp.StatusCode != 200:
		return fmt.Errorf("redfish: http %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return err
	}
	if json.Unmarshal(b, out) != nil {
		return ErrNotRedfish
	}
	return nil
}

func (c *client) members(ctx context.Context, path string) ([]string, error) {
	var col struct {
		Members []link `json:"Members"`
	}
	if err := c.get(ctx, path, &col); err != nil {
		return nil, err
	}
	out := []string{}
	for _, m := range col.Members {
		if m.ID != "" && len(out) < 64 {
			out = append(out, m.ID)
		}
	}
	return out, nil
}

// Collect читает службу Redfish. Корень без входа (адрес не Redfish) и вход (Systems) — ошибки; разделы — коды в Errors.
func Collect(ctx context.Context, t Target) (*Inventory, error) {
	timeout := t.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Minute
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cfg, err := tlspin.Config(t.CAPEM, t.ServerName, t.Host, t.CertSHA256)
	if err != nil {
		return nil, err
	}
	port := t.Port
	if port == 0 {
		port = 443
	}
	tr := &http.Transport{Proxy: nil, TLSClientConfig: cfg, DialContext: (&net.Dialer{Timeout: 15 * time.Second}).DialContext, TLSHandshakeTimeout: 15 * time.Second, ResponseHeaderTimeout: time.Minute, MaxIdleConnsPerHost: 2}
	defer tr.CloseIdleConnections()
	c := &client{http: &http.Client{Transport: tr, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		base: (&url.URL{Scheme: "https", Host: net.JoinHostPort(t.Host, strconv.Itoa(port))}).String(), user: t.User, pass: string(t.Password)}
	var root struct {
		Vendor         string `json:"Vendor"`
		Product        string `json:"Product"`
		RedfishVersion string `json:"RedfishVersion"`
		Systems        link   `json:"Systems"`
		Chassis        link   `json:"Chassis"`
		Managers       link   `json:"Managers"`
	}
	if err = c.get(ctx, "/redfish/v1", &root); err != nil {
		if errors.Is(err, ErrAuth) {
			return nil, err // некоторые BMC закрывают и корень
		}
		return nil, err
	}
	if root.RedfishVersion == "" || root.Systems.ID == "" {
		return nil, ErrNotRedfish
	}
	inv := &Inventory{Vendor: root.Vendor, Product: root.Product, Version: root.RedfishVersion, Errors: []string{}}
	ids, err := c.members(ctx, root.Systems.ID)
	if err != nil {
		return nil, err // вход проверяется здесь: коллекция систем требует учётки
	}
	for _, id := range ids {
		var s System
		if c.get(ctx, id, &s) == nil {
			if s.Self == "" {
				s.Self = id
			}
			inv.Systems = append(inv.Systems, s)
		} else {
			inv.Errors = append(inv.Errors, "system:unavailable")
		}
	}
	if root.Chassis.ID != "" {
		if ids, err = c.members(ctx, root.Chassis.ID); err != nil {
			inv.Errors = append(inv.Errors, "chassis:unavailable")
		}
		for _, id := range ids {
			var ch Chassis
			if c.get(ctx, id, &ch) != nil {
				inv.Errors = append(inv.Errors, "chassis:unavailable")
				continue
			}
			if ch.Self == "" {
				ch.Self = id
			}
			if ch.Power.ID != "" {
				var p struct {
					PSUs []struct {
						Status status `json:"Status"`
					} `json:"PowerSupplies"`
				}
				if c.get(ctx, ch.Power.ID, &p) == nil {
					for _, x := range p.PSUs {
						if x.Status.State == "Absent" {
							continue
						}
						ch.PSUs++
						if x.Status.Health != "" && x.Status.Health != "OK" {
							ch.PSUsBad++
						}
					}
				}
			}
			if ch.Thermal.ID != "" {
				var th struct {
					Temps []struct {
						Reading *float64 `json:"ReadingCelsius"`
						Status  status   `json:"Status"`
					} `json:"Temperatures"`
					Fans []struct {
						Status status `json:"Status"`
					} `json:"Fans"`
				}
				if c.get(ctx, ch.Thermal.ID, &th) == nil {
					for _, x := range th.Temps {
						if x.Reading != nil && *x.Reading > ch.MaxTempC {
							ch.MaxTempC = *x.Reading
						}
						if x.Status.Health != "" && x.Status.Health != "OK" {
							ch.TempsBad++
						}
					}
					for _, x := range th.Fans {
						if x.Status.State == "Absent" {
							continue
						}
						ch.Fans++
						if x.Status.Health != "" && x.Status.Health != "OK" {
							ch.FansBad++
						}
					}
				}
			}
			inv.Chassis = append(inv.Chassis, ch)
		}
	}
	if root.Managers.ID != "" {
		if ids, err = c.members(ctx, root.Managers.ID); err == nil {
			for _, id := range ids {
				var m Manager
				if c.get(ctx, id, &m) == nil {
					if m.Self == "" {
						m.Self = id
					}
					inv.Managers = append(inv.Managers, m)
				}
			}
		} else {
			inv.Errors = append(inv.Errors, "managers:unavailable")
		}
	}
	return inv, nil
}

func cut(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func optional(s string, n int) *string {
	s = cut(s, n)
	switch strings.ToLower(s) {
	case "", "n/a", "na", "none", "not specified", "to be filled by o.e.m.", "system serial number", "0", "00000000-0000-0000-0000-000000000000":
		return nil
	}
	return &s
}

func ref(kind, odata string) string { return cut(kind+":"+odata, 256) }

// Snapshot — снимок платформы C57 «redfish» (BMC — экземпляр).
func Snapshot(inv *Inventory, address string, target *string, at time.Time) contracts.PlatformSnapshot {
	s := contracts.PlatformSnapshot{Major: 1, Target: target, Platform: "redfish", Instance: cut("redfish:"+address, 256), InstanceName: cut(address, 256), CollectedAt: at.UTC(),
		Complete: len(inv.Errors) == 0, Objects: []contracts.PlatformObject{}, Relations: []contracts.PlatformRelation{}, Errors: []string{}}
	for _, e := range inv.Errors {
		if len(s.Errors) < 32 {
			s.Errors = append(s.Errors, e)
		}
	}
	seen := map[string]bool{}
	add := func(o contracts.PlatformObject) {
		if seen[o.Ref] || len(s.Objects) >= 512 {
			return
		}
		if o.MACs == nil {
			o.MACs = []string{}
		}
		seen[o.Ref] = true
		s.Objects = append(s.Objects, o)
	}
	rel := func(from, typ, to string) {
		if seen[from] && seen[to] && from != to {
			s.Relations = append(s.Relations, contracts.PlatformRelation{From: from, Type: typ, To: to})
		}
	}
	for _, m := range inv.Managers {
		add(contracts.PlatformObject{Ref: ref("bmc", m.Self), Kind: "bmc", Name: cut(m.Name+" "+m.ID, 256), Attrs: map[string]any{"vendor": cut(inv.Vendor, 64), "product": cut(inv.Product, 128),
			"firmware": cut(m.FirmwareVersion, 128), "model": cut(m.Model, 128), "health": cut(m.Status.Health, 32), "redfish_version": cut(inv.Version, 32)}})
	}
	for _, ch := range inv.Chassis {
		attrs := map[string]any{"type": cut(ch.ChassisType, 64), "vendor": cut(ch.Manufacturer, 128), "model": cut(ch.Model, 128), "health": cut(ch.Status.Health, 32),
			"psus": ch.PSUs, "psus_bad": ch.PSUsBad, "fans": ch.Fans, "fans_bad": ch.FansBad, "temps_bad": ch.TempsBad}
		if ch.MaxTempC > 0 {
			attrs["max_temp_c"] = ch.MaxTempC
		}
		if ch.AssetTag != "" {
			attrs["asset_tag"] = cut(ch.AssetTag, 128)
		}
		add(contracts.PlatformObject{Ref: ref("chassis", ch.Self), Kind: "chassis", Name: cut(ch.Name, 256), Serial: optional(ch.SerialNumber, 128), Attrs: attrs})
	}
	for _, sy := range inv.Systems {
		var bios *string
		if u := optional(strings.ToLower(sy.UUID), 64); u != nil && len(*u) == 36 {
			bios = u
		}
		attrs := map[string]any{"vendor": cut(sy.Manufacturer, 128), "model": cut(sy.Model, 128), "power": cut(strings.ToLower(sy.PowerState), 32), "health": cut(sy.Status.Health, 32),
			"bios": cut(sy.BiosVersion, 64), "cpu_model": cut(sy.Processor.Model, 128)}
		if sy.Processor.Count > 0 { // IPMI процессоры и память не сообщает: ноль был бы неправдой
			attrs["cpus"], attrs["memory_mb"] = sy.Processor.Count, int64(sy.Memory.TotalGiB*1024)
		}
		name := sy.HostName
		if name == "" {
			name = sy.Name
		}
		var hostname *string
		if sy.HostName != "" {
			hostname = optional(strings.ToLower(sy.HostName), 255)
		}
		r := ref("host", sy.Self)
		add(contracts.PlatformObject{Ref: r, Kind: "host", Name: cut(name, 256), BiosUUID: bios, Serial: optional(sy.SerialNumber, 128), Hostname: hostname, Attrs: attrs})
		for _, l := range sy.Links.Chassis {
			rel(r, "located_in", ref("chassis", l.ID))
		}
		for _, l := range sy.Links.ManagedBy {
			rel(r, "managed_by", ref("bmc", l.ID))
		}
	}
	return s
}
