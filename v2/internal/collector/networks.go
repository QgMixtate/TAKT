package collector

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/telemetry"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C58.02 — collector сам сообщает свои сети (решение пользователя 04.12, вариант (а)): интерфейсы и адреса, маршруты
// и соседей ARP — при старте и раз в 15 мин, подписанным отчётом SURVEYSCAN-NETWORKS-V1. К узлам сети ничего не
// отправляется: только чтение собственных таблиц ОС. Что из этого станет сегментом — решает центр.
// Windows: интерфейсы и адреса; маршруты и соседи — позже (GetIpForwardTable2/GetIpNetTable2), пока пустые списки.

const networksInterval = 15 * time.Minute

// Источники таблиц ОС; подменяются в тестах.
var (
	osInterfaces = net.Interfaces
	osRoutes     = func() (string, error) { b, e := os.ReadFile("/proc/net/route"); return string(b), e }
	osNeighbors  = func() (string, error) { b, e := os.ReadFile("/proc/net/arp"); return string(b), e }
	isWireless   = func(name string) bool { _, e := os.Stat("/sys/class/net/" + name + "/wireless"); return e == nil }
)

func interfaceKind(i net.Interface) string {
	switch {
	case i.Flags&net.FlagLoopback != 0:
		return "loopback"
	case i.Flags&net.FlagPointToPoint != 0:
		return "tunnel"
	case runtime.GOOS == "linux" && isWireless(i.Name):
		return "wifi"
	}
	return "ethernet"
}

func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '_'
		}
		return r
	}, s)
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		s = "?"
	}
	return s
}

// readInterfaces — интерфейсы и их адреса (CIDR с адресом узла: 10.0.0.5/24).
func readInterfaces() ([]contracts.NetworkInterface, error) {
	list, e := osInterfaces()
	if e != nil {
		return nil, e
	}
	out := []contracts.NetworkInterface{}
	for _, i := range list {
		if len(out) >= 256 {
			break
		}
		ni := contracts.NetworkInterface{Name: clip(i.Name), Up: i.Flags&net.FlagUp != 0, Kind: interfaceKind(i), Addresses: []string{}}
		if len(i.HardwareAddr) == 6 {
			ni.MAC = strings.ToLower(i.HardwareAddr.String())
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			n, ok := a.(*net.IPNet)
			if !ok || len(ni.Addresses) >= 64 {
				continue
			}
			ip, ok := netip.AddrFromSlice(n.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			bits, total := n.Mask.Size()
			if total == ip.BitLen() {
				ni.Addresses = append(ni.Addresses, netip.PrefixFrom(ip, bits).String())
			}
		}
		out = append(out, ni)
	}
	return out, nil
}

func hexIPv4(s string) (netip.Addr, bool) {
	v, e := strconv.ParseUint(s, 16, 32)
	if e != nil || len(s) != 8 {
		return netip.Addr{}, false
	}
	// /proc/net/route — порядок байт хоста (little-endian на x86/arm)
	return netip.AddrFrom4([4]byte{byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24)}), true
}

// parseProcRoutes — /proc/net/route: Iface Destination Gateway Flags RefCnt Use Metric Mask ... (только поднятые, RTF_UP).
func parseProcRoutes(text string) []contracts.NetworkRoute {
	out := []contracts.NetworkRoute{}
	seen := map[string]bool{}
	for n, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if n == 0 || len(f) < 8 || len(out) >= 1024 {
			continue
		}
		dst, ok1 := hexIPv4(f[1])
		gw, ok2 := hexIPv4(f[2])
		mask, ok3 := hexIPv4(f[7])
		flags, e1 := strconv.ParseUint(f[3], 16, 32)
		metric, e2 := strconv.Atoi(f[6])
		if !ok1 || !ok2 || !ok3 || e1 != nil || e2 != nil || flags&1 == 0 || metric < 0 {
			continue
		}
		m := mask.As4()
		mv := uint32(m[0])<<24 | uint32(m[1])<<16 | uint32(m[2])<<8 | uint32(m[3])
		bits := 0
		for bits < 32 && mv&(1<<(31-bits)) != 0 {
			bits++
		}
		if bits < 32 && mv<<bits != 0 { // маска с «дырками»
			continue
		}
		p, e := dst.Prefix(bits)
		if e != nil {
			continue
		}
		r := contracts.NetworkRoute{Prefix: p.String(), Interface: clip(f[0]), Metric: metric}
		if flags&2 != 0 && !gw.IsUnspecified() { // RTF_GATEWAY
			r.Gateway = gw.String()
		}
		key := r.Prefix + "|" + r.Gateway + "|" + r.Interface
		if !seen[key] {
			seen[key] = true
			out = append(out, r)
		}
	}
	return out
}

// parseProcNeighbors — /proc/net/arp: IP HW-type Flags HW-address Mask Device; только завершённые записи (flags & 0x2).
func parseProcNeighbors(text string) []contracts.NetworkNeighbor {
	out := []contracts.NetworkNeighbor{}
	for n, line := range strings.Split(text, "\n") {
		f := strings.Fields(line)
		if n == 0 || len(f) < 6 || len(out) >= 4096 {
			continue
		}
		ip, e := netip.ParseAddr(f[0])
		flags, e2 := strconv.ParseUint(strings.TrimPrefix(f[2], "0x"), 16, 32)
		mac := strings.ToLower(f[3])
		if e != nil || e2 != nil || flags&2 == 0 || mac == "00:00:00:00:00:00" {
			continue
		}
		if hw, err := net.ParseMAC(mac); err != nil || len(hw) != 6 {
			continue
		}
		out = append(out, contracts.NetworkNeighbor{IP: ip.String(), MAC: mac, Interface: clip(f[5])})
	}
	return out
}

// networksReport — отчёт по таблицам ОС (ошибки чтения маршрутов/ARP — пустые списки, интерфейсы обязательны).
func (c *Collector) networksReport(now time.Time) (contracts.NetworksReport, error) {
	r := contracts.NetworksReport{Major: 1, ReportID: identifier.New(), Tenant: c.Claims.Tenant, Source: c.Claims.Source, Generation: c.Claims.Generation,
		CollectedAt: now.UTC(), Platform: "linux", Routes: []contracts.NetworkRoute{}, Neighbors: []contracts.NetworkNeighbor{}}
	if runtime.GOOS == "windows" {
		r.Platform = "windows"
	}
	r.OSName = osName()
	var e error
	if r.Interfaces, e = readInterfaces(); e != nil {
		return r, e
	}
	if r.Platform == "linux" {
		if text, err := osRoutes(); err == nil {
			r.Routes = parseProcRoutes(text)
		}
		if text, err := osNeighbors(); err == nil {
			r.Neighbors = parseProcNeighbors(text)
		}
	}
	sort.Slice(r.Interfaces, func(i, j int) bool { return r.Interfaces[i].Name < r.Interfaces[j].Name })
	return r, r.Check(now)
}

// sendNetworks — подписать и отправить отчёт; центр без C58 (404) — молча пропускаем.
func (c *Collector) sendNetworks(ctx context.Context) error {
	if c.signing == nil {
		return errors.New("collector signing key unavailable")
	}
	r, e := c.networksReport(time.Now())
	if e != nil {
		return e
	}
	payload, e := json.Marshal(r)
	if e != nil {
		return e
	}
	canonical, e := wire.Canonical(payload)
	if e != nil {
		return e
	}
	sum := sha256.Sum256(canonical)
	body, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": c.Claims.KeyID,
		"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.signing, append([]byte(contracts.NetworksSignaturePrefix), canonical...)))})
	code, _, e := c.post(ctx, "/api/v1/machine/networks", body, "")
	if e != nil {
		return e
	}
	if code == 404 {
		return nil
	}
	if code != 200 {
		return errors.New("networks report not accepted")
	}
	telemetry.Log(os.Stderr, "collector", "networks_report_submitted")
	return nil
}
