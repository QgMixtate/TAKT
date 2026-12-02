package collector

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/discovery"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/telemetry"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C55.02 ч. 3 — доступность хостов площадки: адреса — от центра (фильтр задаёт администратор), проверка — ICMP echo,
// если ответа нет или ICMP запрещён — TCP 22/80/443/445/3389 (соединение или отказ RST — хост жив). Только адреса из
// списка центра (scope — /32 каждого адреса), ничего кроме проб к узлам не отправляется.

// probeFunc — проверка списка адресов; в тестах подменяется.
type probeFunc func(ctx context.Context, addrs []netip.Addr) map[netip.Addr]string

func defaultProbe(ctx context.Context, addrs []netip.Addr) map[netip.Addr]string {
	scope := discovery.Scope{MaxHosts: len(addrs)}
	for _, a := range addrs {
		scope.Include = append(scope.Include, netip.PrefixFrom(a, a.BitLen()))
	}
	out := map[netip.Addr]string{}
	if obs, err := discovery.ProbeICMP(ctx, scope, addrs, 5*time.Millisecond, 2*time.Second); err == nil {
		for _, o := range obs {
			out[o.IP] = "icmp"
		}
	}
	rest := []netip.Addr{}
	for _, a := range addrs {
		if out[a] == "" {
			rest = append(rest, a)
		}
	}
	if len(rest) > 0 {
		obs, _ := discovery.ProbeTCP(ctx, scope, rest, discovery.ProbeOptions{Timeout: 1500 * time.Millisecond, Concurrency: 64})
		for _, o := range obs {
			out[o.IP] = "tcp"
		}
	}
	return out
}

// probeOnce — один проход: адреса у центра, проверка, подписанный пакет результатов.
func (c *Collector) probeOnce(ctx context.Context, probe probeFunc) (int, error) {
	if c.signing == nil {
		return 0, errors.New("collector signing key unavailable")
	}
	code, raw, e := c.post(ctx, "/api/v1/machine/probe-targets", []byte("{}"), "")
	if e != nil {
		return 0, e
	}
	if code == 404 {
		return 0, nil // центр старше C55.02
	}
	var targets contracts.ProbeTargets
	if code != 200 || json.Unmarshal(raw, &targets) != nil || len(targets.Items) > 5000 {
		return 0, errors.New("probe targets unavailable")
	}
	if len(targets.Items) == 0 {
		return 0, nil
	}
	addrs, seen := []netip.Addr{}, map[netip.Addr]bool{}
	for _, t := range targets.Items {
		if a, err := netip.ParseAddr(t.Address); err == nil && !seen[a] {
			seen[a] = true
			addrs = append(addrs, a)
		}
	}
	at := time.Now().UTC()
	alive := probe(ctx, addrs)
	b := contracts.ProbeBatch{Major: 1, BatchID: identifier.New(), Tenant: c.Claims.Tenant, Source: c.Claims.Source, Generation: c.Claims.Generation, ProbedAt: at, Results: []contracts.ProbeResult{}}
	for _, t := range targets.Items {
		a, err := netip.ParseAddr(t.Address)
		if err != nil || !identifier.Valid(t.AssetUID) {
			continue
		}
		m := alive[a]
		if m == "" {
			m = "none"
		}
		b.Results = append(b.Results, contracts.ProbeResult{AssetUID: t.AssetUID, Address: a.String(), Reachable: m != "none", Method: m})
	}
	payload, e := json.Marshal(b)
	if e != nil {
		return 0, e
	}
	canonical, e := wire.Canonical(payload)
	if e != nil {
		return 0, e
	}
	sum := sha256.Sum256(canonical)
	body, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": c.Claims.KeyID,
		"signature": base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.signing, append([]byte(contracts.ProbesSignaturePrefix), canonical...)))})
	if code, _, e = c.post(ctx, "/api/v1/machine/probe-results", body, ""); e != nil {
		return 0, e
	}
	if code != 200 {
		return 0, errors.New("probe results not accepted")
	}
	return len(b.Results), nil
}

// probeLoop — один проход за раз (запускается раз в минуту из Run).
func (c *Collector) probeLoop(ctx context.Context, busy *atomic.Bool) {
	if !busy.CompareAndSwap(false, true) {
		return
	}
	defer busy.Store(false)
	task, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	if _, e := c.probeOnce(task, defaultProbe); e != nil && ctx.Err() == nil {
		telemetry.Log(os.Stderr, "collector", "probes_unavailable")
	}
}
