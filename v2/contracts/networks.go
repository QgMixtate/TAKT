package contracts

import (
	"errors"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// C58.02 — отчёт сетей коллектора (contracts/c58-networks.schema.json; решение пользователя 04.12, вариант (а)):
// collector раз в 15 мин и при старте сообщает свои интерфейсы, маршруты и соседей ARP, подписывая отчёт своим ключом с
// префиксом NetworksSignaturePrefix — отдельный машинный канал, как C51/C55/C57; конверт C03 не меняется.
const NetworksSignaturePrefix = "SURVEYSCAN-NETWORKS-V1\n"

type NetworkInterface struct {
	Name      string   `json:"name"`
	MAC       string   `json:"mac"`
	Addresses []string `json:"addresses"` // CIDR адреса интерфейса: 10.0.0.5/24
	Up        bool     `json:"up"`
	Kind      string   `json:"kind"` // ethernet|wifi|virtual|loopback|tunnel
}

type NetworkRoute struct {
	Prefix    string `json:"prefix"`
	Gateway   string `json:"gateway"` // пусто — сеть подключена напрямую
	Interface string `json:"interface"`
	Metric    int    `json:"metric"`
}

type NetworkNeighbor struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Interface string `json:"interface"`
}

type NetworksReport struct {
	Major       int                `json:"major"`
	ReportID    string             `json:"report_id"`
	Tenant      string             `json:"tenant_id"`
	Source      string             `json:"source_id"`
	Generation  string             `json:"generation_id"`
	CollectedAt time.Time          `json:"collected_at"`
	Platform    string             `json:"platform"`          // linux|windows
	OSName      string             `json:"os_name,omitempty"` // C58.07: «Astra Linux 1.7», «Windows Server 2022» — для списка коллекторов
	Interfaces  []NetworkInterface `json:"interfaces"`
	Routes      []NetworkRoute     `json:"routes"`
	Neighbors   []NetworkNeighbor  `json:"neighbors"`
}

// NetworksResult — ответ центра: сколько сегментов включено, предложено, отсечено.
type NetworksResult struct {
	ReportID string `json:"report_id"`
	Active   int    `json:"active"`
	Proposed int    `json:"proposed"`
	Ignored  int    `json:"ignored"`
}

var networkMAC = regexp.MustCompile(`^([0-9a-f]{2}(:[0-9a-f]{2}){5})?$`)

// NetworkKinds — виды интерфейсов.
var NetworkKinds = map[string]bool{"ethernet": true, "wifi": true, "virtual": true, "loopback": true, "tunnel": true}

func shortName(s string) bool {
	return s != "" && len(s) <= 64 && !strings.ContainsAny(s, "\x00\r\n\t")
}

// Check — ограничения отчёта (как в схеме): до 256 интерфейсов, 1024 маршрутов, 4096 соседей; время — не старше
// 1 ч и не в будущем больше чем на 2 мин; адреса — только IPv4/IPv6 в каноническом виде.
func (r NetworksReport) Check(now time.Time) error {
	bad := errors.New("networks report invalid")
	if r.Major != 1 || !metricsUUID.MatchString(r.ReportID) || !metricsUUID.MatchString(r.Tenant) || !metricsUUID.MatchString(r.Source) || !metricsUUID.MatchString(r.Generation) ||
		r.CollectedAt.Before(now.Add(-time.Hour)) || r.CollectedAt.After(now.Add(2*time.Minute)) || (r.Platform != "linux" && r.Platform != "windows") || (r.OSName != "" && !shortName(r.OSName)) ||
		r.Interfaces == nil || r.Routes == nil || r.Neighbors == nil || len(r.Interfaces) > 256 || len(r.Routes) > 1024 || len(r.Neighbors) > 4096 {
		return bad
	}
	for _, i := range r.Interfaces {
		if !shortName(i.Name) || !networkMAC.MatchString(i.MAC) || !NetworkKinds[i.Kind] || i.Addresses == nil || len(i.Addresses) > 64 {
			return bad
		}
		for _, a := range i.Addresses {
			if p, e := netip.ParsePrefix(a); e != nil || p.String() != a {
				return bad
			}
		}
	}
	for _, x := range r.Routes {
		if p, e := netip.ParsePrefix(x.Prefix); e != nil || p.Masked() != p || !shortName(x.Interface) || x.Metric < 0 {
			return bad
		}
		if x.Gateway != "" {
			if g, e := netip.ParseAddr(x.Gateway); e != nil || g.String() != x.Gateway {
				return bad
			}
		}
	}
	for _, n := range r.Neighbors {
		if a, e := netip.ParseAddr(n.IP); e != nil || a.String() != n.IP || n.MAC == "" || !networkMAC.MatchString(n.MAC) || !shortName(n.Interface) {
			return bad
		}
	}
	return nil
}
