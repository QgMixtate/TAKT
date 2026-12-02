package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

func f64(v float64) *float64 { return &v }
func u64(v uint64) *uint64   { return &v }

func TestMetricsWindowAggregates(t *testing.T) {
	var w metricsWindow
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	for i, cpu := range []float64{10, 50, 30} {
		w.samples = append(w.samples, metricSample{At: t0.Add(time.Duration(i) * time.Minute), CPU: f64(cpu), Memory: f64(40 + float64(i)), MemoryMB: f64(8192),
			NetRx: u64(uint64(1000 + i*7500)), NetTx: u64(uint64(500 + i*750)), Disks: []contracts.DiskUsage{{Mount: "/", UsedPct: 93, TotalGB: 50}}})
	}
	p, ok := w.close(t0.Add(5*time.Minute), 300)
	if !ok || p.CPU.Min != 10 || p.CPU.Max != 50 || p.CPU.Avg != 30 || p.Memory.Avg != 41 || *p.MemoryTotalMB != 8192 || len(p.Disks) != 1 {
		t.Fatalf("point %+v", p)
	}
	// 15000 байт за 120 с = 1000 бит/с
	if p.NetInBps == nil || *p.NetInBps != 1000 || *p.NetOutBps != 100 {
		t.Fatalf("net %v %v", p.NetInBps, p.NetOutBps)
	}
	// следующее окно считает сеть от последнего замера прошлого
	w.samples = []metricSample{{At: t0.Add(3 * time.Minute), NetRx: u64(16000 + 3000), NetTx: u64(2000)}}
	p, _ = w.close(t0.Add(10*time.Minute), 300)
	if p.NetInBps == nil || *p.NetInBps != 400 || p.CPU != nil || p.Uptime != nil {
		t.Fatalf("carry %+v", p)
	}
	for i := 0; i < 30; i++ {
		w.queue(p)
	}
	if len(w.pending) != 24 {
		t.Fatal("pending bound", len(w.pending))
	}
	if _, ok = w.close(t0, 300); ok {
		t.Fatal("empty window must not produce a point")
	}
}

func TestLinuxSamplerOnFakeProc(t *testing.T) {
	root := t.TempDir()
	write := func(p, s string) {
		_ = os.MkdirAll(root+p[:strings.LastIndex(p, "/")], 0o755)
		if e := os.WriteFile(root+p, []byte(s), 0o644); e != nil {
			t.Fatal(e)
		}
	}
	write("/proc/stat", "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 1 1 1\n")
	write("/proc/meminfo", "MemTotal:       16384000 kB\nMemFree:  1 kB\nMemAvailable:    4096000 kB\n")
	write("/proc/uptime", "3600.55 100.0\n")
	write("/proc/net/dev", "Inter-|   Receive\n face |bytes\n    lo: 999 1 0 0 0 0 0 0 999 1 0 0 0 0 0 0\n  eth0: 2000 10 0 0 0 0 0 0 3000 10 0 0 0 0 0 0\n")
	write("/proc/mounts", "")
	s := linuxSampler(root)
	first := s()
	if first.CPU != nil || first.Memory == nil || *first.Memory != 75 || *first.MemoryMB != 16000 || *first.Uptime != 3600 || *first.NetRx != 2000 || *first.NetTx != 3000 {
		t.Fatalf("first %+v", first)
	}
	write("/proc/stat", "cpu  200 0 200 1300 100 0 0 0 0 0\n")
	second := s()
	// busy +200 из +800
	if second.CPU == nil || *second.CPU != 25 {
		t.Fatalf("cpu %v", second.CPU)
	}
}

func TestRunMetricsSendsSchemaValidBatch(t *testing.T) {
	doc, _ := os.ReadFile("../../contracts/c55-metrics.schema.json")
	c := jsonschema.NewCompiler()
	d, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(doc)))
	_ = c.AddResource("urn:c55", d)
	sch, err := c.Compile("urn:c55#/$defs/MetricsBatch")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var batches [][]contracts.MetricsPoint
	var events []string
	reason := "not_configured"
	send := func(_ context.Context, points []contracts.MetricsPoint) (contracts.MetricsResult, error) {
		mu.Lock()
		defer mu.Unlock()
		batches = append(batches, points)
		b := contracts.MetricsBatch{Major: 1, BatchID: identifier.New(), Tenant: identifier.New(), Origin: contracts.MetricsOrigin{SourceID: identifier.New(), SourceKind: "agent", GenerationID: identifier.New()}, SentAt: time.Now().UTC(), Points: points}
		if e := b.Check(time.Now()); e != nil {
			t.Error("check", e)
		}
		raw, _ := json.Marshal(b)
		inst, _ := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
		if e := sch.Validate(inst); e != nil {
			t.Errorf("batch violates c55: %v\n%s", e, raw)
		}
		if len(batches) == 1 {
			return contracts.MetricsResult{Stored: true, Accepted: len(points)}, nil
		}
		return contracts.MetricsResult{Reason: &reason}, nil
	}
	sample := func() metricSample {
		return metricSample{At: time.Now(), CPU: f64(12.5), Memory: f64(60), MemoryMB: f64(2048), Disks: []contracts.DiskUsage{{Mount: "/", UsedPct: 40, TotalGB: 20}}, NetRx: u64(1), NetTx: u64(1)}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	runMetrics(ctx, sample, send, func(s string) { mu.Lock(); events = append(events, s); mu.Unlock() }, 20*time.Millisecond, 100*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(batches) != 2 || events[0] != "metrics_sent" || events[1] != "metrics_not_configured" {
		t.Fatalf("after not_configured the agent must go quiet: %d batches, %v", len(batches), events)
	}
}
