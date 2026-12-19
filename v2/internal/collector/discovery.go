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
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/discovery"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/telemetry"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C51.02 (контракт contracts/c51-discovery.schema.json, ADR D13): collector сам забирает у центра задания
// обследования своих подсетей, выполняет пробы с ограничениями D-13 и сдаёт подписанный результат. Настройка
// collector вручную не нужна: подсети, пробы и расписание задаются в Web.

const discoverySignaturePrefix = "SURVEYSCAN-DISCOVERY-V1\n"

type discoveryJob struct {
	Run       string   `json:"run_id"`
	Network   string   `json:"network_id"`
	CIDR      string   `json:"cidr"`
	Probes    []string `json:"probes"`
	Ports     []int    `json:"ports"`
	Rate      int      `json:"rate_per_second"`
	TimeoutMS int      `json:"timeout_ms"`
	RangeFrom string   `json:"range_from,omitempty"` // C58.03: «Сканировать сейчас» — только адреса from..to внутри CIDR
	RangeTo   string   `json:"range_to,omitempty"`
}

type foundHost struct {
	IP    string  `json:"ip"`
	MAC   *string `json:"mac,omitempty"`
	Ports []int   `json:"ports"`
	ICMP  bool    `json:"icmp"`
	PTR   string  `json:"ptr,omitempty"` // C57.03: имя по обратному DNS (PTR), пусто — нет записи
	// C58.08: сертификаты открытых TLS-портов (443, 636, 5986, 8443)
	TLS []discovery.TLSCert `json:"tls,omitempty"`
}

type discoveryResult struct {
	Major      int         `json:"major"`
	ResultID   string      `json:"result_id"`
	Tenant     string      `json:"tenant_id"`
	Source     string      `json:"source_id"`
	Generation string      `json:"generation_id"`
	Run        string      `json:"run_id"`
	StartedAt  time.Time   `json:"started_at"`
	FinishedAt time.Time   `json:"finished_at"`
	Addresses  int         `json:"addresses"`
	Hosts      []foundHost `json:"hosts"`
	Errors     []string    `json:"errors"`
}

// arpTable читает таблицу соседей (Linux); подменяется в тестах.
var arpTable = func() (string, error) {
	b, e := os.ReadFile("/proc/net/arp")
	return string(b), e
}

// grabCerts — чтение сертификатов TLS (C58.08); подменяется в тестах.
var grabCerts = discovery.GrabCerts

// reverseLookup — PTR-запрос к системному резолверу collector; подменяется в тестах.
var reverseLookup discovery.LookupAddr = net.DefaultResolver.LookupAddr

// runDiscovery выполняет задание. Ошибки вида «проба:причина» не прерывают другие пробы.
func runDiscovery(ctx context.Context, job discoveryJob, prog *scanProgress) (addresses int, hosts []foundHost, errs []string, e error) {
	prefix, e := netip.ParsePrefix(job.CIDR)
	if e != nil || !prefix.Addr().Is4() || prefix.Bits() < 22 || job.Rate < 1 || job.Rate > 50 || job.TimeoutMS < 100 || job.TimeoutMS > 5000 {
		return 0, nil, nil, errors.New("invalid discovery job") // за пределами D-13 не выполняем даже по просьбе центра
	}
	scope := discovery.Scope{Include: []netip.Prefix{prefix}, MaxHosts: 1024}
	if job.RangeFrom != "" || job.RangeTo != "" {
		from, e1 := netip.ParseAddr(job.RangeFrom)
		to, e2 := netip.ParseAddr(job.RangeTo)
		if e1 != nil || e2 != nil || !prefix.Contains(from) || !prefix.Contains(to) || to.Less(from) {
			return 0, nil, nil, errors.New("invalid discovery job")
		}
		// scope сужается до диапазона: /32 каждого адреса (не больше 1024 — CIDR не шире /22)
		scope.Include = nil
		for a := from; ; a = a.Next() {
			scope.Include = append(scope.Include, netip.PrefixFrom(a, 32))
			if a == to {
				break
			}
		}
	}
	addrs, e := scope.Hosts()
	if e != nil {
		return 0, nil, nil, e
	}
	timeout := time.Duration(job.TimeoutMS) * time.Millisecond
	prog.start(len(addrs), job.Probes)
	var obs []discovery.Observation
	ports := map[netip.Addr][]int{}
	icmpSeen := map[netip.Addr]bool{}
	for _, p := range job.Probes {
		switch p {
		case "icmp":
			got, err := discovery.ProbeICMP(ctx, scope, addrs, time.Second/time.Duration(job.Rate), timeout, func(ip netip.Addr) { prog.host(ip, false) })
			if errors.Is(err, discovery.ErrICMPNotPermitted) {
				errs = append(errs, "icmp:not_permitted")
			} else if err != nil {
				errs = append(errs, "icmp:failed")
			}
			for _, o := range got {
				icmpSeen[o.IP] = true
				prog.seen(o.IP)
			}
			obs = append(obs, got...)
		case "tcp":
			// одна «проба» = одна попытка соединения: интервал между узлами — число портов / предел в секунду
			interval := time.Duration(len(job.Ports)) * time.Second / time.Duration(job.Rate)
			got, err := discovery.ProbeTCP(ctx, scope, addrs, discovery.ProbeOptions{Ports: job.Ports, Timeout: timeout, Concurrency: 16, MinInterval: interval, OnHost: prog.host})
			if err != nil {
				errs = append(errs, "tcp:failed")
			}
			for _, o := range got {
				for _, x := range strings.Split(strings.TrimPrefix(o.Detail, "open="), ",") {
					if n, err := strconv.Atoi(x); err == nil {
						ports[o.IP] = append(ports[o.IP], n)
					}
				}
			}
			obs = append(obs, got...)
		}
	}
	if contains(job.Probes, "arp") { // после остальных проб таблица соседей заполнена ответившими узлами сегмента
		text, err := arpTable()
		if err != nil {
			errs = append(errs, "arp:unavailable")
		} else {
			obs = append(obs, discovery.ParseProcARP(text, time.Now().UTC())...)
		}
	}
	merged, _ := discovery.Merge(scope, obs)
	byIP := map[netip.Addr]*foundHost{}
	for _, h := range merged {
		for _, ip := range h.IPs {
			if !prefix.Contains(ip) || !scope.Allowed(ip) {
				continue
			}
			f := byIP[ip]
			if f == nil {
				f = &foundHost{IP: ip.String(), Ports: []int{}}
				byIP[ip] = f
			}
			if h.MAC != "" {
				m := h.MAC
				f.MAC = &m
			}
		}
	}
	// C57.03: обратный DNS для найденных узлов (только запросы к DNS-серверу collector, к узлам — ничего)
	found := make([]netip.Addr, 0, len(byIP))
	for ip := range byIP {
		found = append(found, ip)
	}
	names := discovery.ReverseNames(ctx, reverseLookup, found, 16, 2*time.Second, time.Minute)
	var tlsTargets []discovery.TLSTarget
	for ip, f := range byIP {
		f.PTR = names[ip]
		f.Ports = append(f.Ports, ports[ip]...)
		sort.Ints(f.Ports)
		f.ICMP = icmpSeen[ip]
		for _, p := range f.Ports {
			if slices.Contains(discovery.TLSPorts, p) {
				tlsTargets = append(tlsTargets, discovery.TLSTarget{IP: ip, Port: p, SNI: f.PTR})
			}
		}
	}
	certs := grabCerts(ctx, tlsTargets, 8, 3*time.Second)
	for ip, f := range byIP {
		for _, t := range tlsTargets {
			if c, ok := certs[t]; ok && t.IP == ip {
				f.TLS = append(f.TLS, c)
			}
		}
		sort.Slice(f.TLS, func(i, j int) bool { return f.TLS[i].Port < f.TLS[j].Port })
		hosts = append(hosts, *f)
	}
	sort.Slice(hosts, func(i, j int) bool {
		a, _ := netip.ParseAddr(hosts[i].IP)
		b, _ := netip.ParseAddr(hosts[j].IP)
		return a.Less(b)
	})
	return len(addrs), hosts, errs, nil
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// discoveryTick — одно обращение к центру: взять задание, выполнить, сдать подписанный результат.
func (c *Collector) discoveryTick(ctx context.Context) error {
	code, raw, e := c.post(ctx, "/api/v1/machine/discovery-jobs", []byte("{}"), "")
	if e != nil {
		return e
	}
	if code == 404 || code == 501 {
		return nil // центр без C51
	}
	if code != 200 {
		return errors.New("discovery job request rejected")
	}
	var got struct {
		Job *discoveryJob `json:"job"`
	}
	if e = json.Unmarshal(raw, &got); e != nil {
		return e
	}
	if got.Job == nil {
		return nil
	}
	started := time.Now().UTC()
	work, cancel := context.WithTimeout(ctx, 30*time.Minute)
	prog := &scanProgress{}
	stopped := make(chan struct{})
	reported := make(chan bool, 1)
	go func() { reported <- c.reportProgress(work, got.Job.Run, prog, cancel, stopped) }()
	addresses, hosts, errs, e := runDiscovery(work, *got.Job, prog)
	close(stopped)
	cancelled := <-reported
	cancel()
	if cancelled { // «Остановить» в центре: запуск уже закрыт, результат не нужен
		telemetry.Log(os.Stderr, "collector", "discovery_run_cancelled")
		return nil
	}
	if e != nil {
		errs = append(errs, "job:invalid")
	}
	if hosts == nil {
		hosts = []foundHost{}
	}
	if errs == nil {
		errs = []string{}
	}
	payload, _ := json.Marshal(discoveryResult{Major: 1, ResultID: identifier.New(), Tenant: c.Claims.Tenant, Source: c.Claims.Source, Generation: c.Claims.Generation,
		Run: got.Job.Run, StartedAt: started, FinishedAt: time.Now().UTC(), Addresses: addresses, Hosts: hosts, Errors: errs})
	canonical, e := wire.Canonical(payload)
	if e != nil {
		return e
	}
	sum := sha256.Sum256(canonical)
	signature := ed25519.Sign(c.signing, append([]byte(discoverySignaturePrefix), canonical...))
	body, _ := json.Marshal(map[string]any{"payload": json.RawMessage(payload), "payload_sha256": hex.EncodeToString(sum[:]), "key_id": c.Claims.KeyID, "signature": base64.RawURLEncoding.EncodeToString(signature)})
	submit, done := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	defer done()
	if code, _, e = c.post(submit, "/api/v1/machine/discovery-results", body, ""); e != nil || code != 200 {
		return errors.New("discovery result not accepted")
	}
	telemetry.Log(os.Stderr, "collector", "discovery_run_submitted")
	return nil
}

// discoveryLoop — раз в 30 с, одно обследование за раз.
func (c *Collector) discoveryLoop(ctx context.Context, busy *atomic.Bool) {
	if !busy.CompareAndSwap(false, true) {
		return
	}
	defer busy.Store(false)
	if _, e := c.takeTick(ctx); e != nil && ctx.Err() == nil { // C58.04: «Взять в учёт» — наблюдения в spool
		telemetry.Log(os.Stderr, "collector", "discovery_take_unavailable")
	}
	if e := c.discoveryTick(ctx); e != nil && ctx.Err() == nil {
		telemetry.Log(os.Stderr, "collector", "discovery_unavailable")
	}
}

// scanProgress — ход прохода для экрана центра (макет 63): пройдено адресов (по всем пробам icmp/tcp) и кто ответил.
type scanProgress struct {
	mu                   sync.Mutex
	total, steps, phases int
	found                map[netip.Addr]bool
}

func (p *scanProgress) start(total int, probes []string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.total, p.phases, p.found = total, 0, map[netip.Addr]bool{}
	for _, x := range probes {
		if x == "icmp" || x == "tcp" {
			p.phases++
		}
	}
	p.phases = max(p.phases, 1)
}

// host — узел проверен пробой (шаг хода); alive — ответил.
func (p *scanProgress) host(ip netip.Addr, alive bool) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.steps++
	if alive {
		p.found[ip] = true
	}
}

// seen — ответ ICMP (приходят после отправки, шагом не считаются).
func (p *scanProgress) seen(ip netip.Addr) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.found[ip] = true
}

func (p *scanProgress) snapshot() (total, done int, found []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	found = []string{}
	for ip := range p.found {
		found = append(found, ip.String())
	}
	sort.Strings(found)
	if p.phases == 0 {
		return p.total, 0, found
	}
	return p.total, min(p.steps/p.phases, p.total), found
}

// reportProgress — раз в 5 с сообщает центру ход прохода; ответ cancel — «Остановить»: проход прекращается (true).
// Центр без приёма хода (404) — молча не сообщаем.
func (c *Collector) reportProgress(ctx context.Context, run string, p *scanProgress, cancel context.CancelFunc, stopped <-chan struct{}) bool {
	t := time.NewTicker(progressEvery)
	defer t.Stop()
	for {
		select {
		case <-stopped:
			return false
		case <-ctx.Done():
			return false
		case <-t.C:
		}
		total, done, found := p.snapshot()
		body, _ := json.Marshal(map[string]any{"run_id": run, "addresses": total, "done": done, "found": found})
		code, raw, e := c.post(ctx, "/api/v1/machine/discovery-progress", body, "")
		if e != nil {
			continue
		}
		if code == 404 || code == 501 {
			return false
		}
		var r struct {
			Cancel bool `json:"cancel"`
		}
		if code == 200 && json.Unmarshal(raw, &r) == nil && r.Cancel {
			cancel()
			return true
		}
	}
}

// progressEvery — период отчёта о ходе; подменяется в тестах.
var progressEvery = 5 * time.Second
