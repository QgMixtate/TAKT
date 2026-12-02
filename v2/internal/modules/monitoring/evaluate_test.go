package monitoring

import (
	"testing"
	"time"
)

// Пороги ЦП по умолчанию: внимание > 80 % 15 мин, авария > 90 % 15 мин; окна по 5 мин.
func TestStepHoldEscalationAndHysteresis(t *testing.T) {
	th := Defaults["cpu_pct"]
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	var b breach
	run := func(i int, v float64) string {
		var lvl string
		b, lvl = step(th, b, Sample{Metric: "cpu_pct", Value: v, At: t0.Add(time.Duration(i) * 5 * time.Minute), Window: 5 * time.Minute})
		return lvl
	}
	// 95 % три окна подряд: 5, 10 мин — ещё нет (держится меньше 15), 15 мин — авария
	for i, want := range []string{hold, hold, "crit"} {
		if got := run(i+1, 95); got != want {
			t.Fatalf("window %d: %q want %q", i+1, got, want)
		}
	}
	// 85 %: авария снята, внимание держится с первого окна — уже 20 мин → warn
	if got := run(4, 85); got != "warn" || b.CritSince != nil {
		t.Fatalf("deescalate: %q %+v", got, b)
	}
	// 77 %: ниже 80, но в полосе гистерезиса (≥ 75) — тревога не закрывается
	if got := run(5, 77); got != hold || b.WarnSince != nil {
		t.Fatalf("hysteresis: %q", got)
	}
	// 70 %: норма
	if got := run(6, 70); got != "" {
		t.Fatalf("normal: %q", got)
	}
	// один всплеск 99 % — не тревога
	if got := run(7, 99); got != hold {
		t.Fatalf("spike: %q", got)
	}
	// служба: остановлена 1 окно (5 мин ≥ 3 мин) — авария сразу; запущена — норма без гистерезиса
	sv := Defaults["service_down"]
	var s breach
	s, lvl := step(sv, s, Sample{Metric: "service_down", Value: 1, At: t0, Window: 5 * time.Minute})
	if lvl != "crit" {
		t.Fatalf("service down: %q", lvl)
	}
	if _, lvl = step(sv, s, Sample{Metric: "service_down", Value: 0, At: t0.Add(5 * time.Minute), Window: 5 * time.Minute}); lvl != "" {
		t.Fatalf("service up: %q", lvl)
	}
	if Rule(th, "crit") != "ЦП > 90 % дольше 15 мин" || Rule(Defaults["disk_used_pct"], "warn") != "Диск > 85 %" || Rule(sv, "crit") != "Служба остановлена дольше 3 мин" {
		t.Fatal(Rule(th, "crit"), Rule(Defaults["disk_used_pct"], "warn"), Rule(sv, "crit"))
	}
}

func TestThresholdValidation(t *testing.T) {
	id := "00000000-0000-4000-8000-000000000001"
	for _, c := range []struct {
		t  Threshold
		ok bool
	}{
		{Threshold{Metric: "cpu_pct", ScopeKind: "default", Warn: f(70), Crit: f(85), CritMinutes: 15}, true},
		{Threshold{Metric: "cpu_pct", ScopeKind: "component", ScopeID: &id, Crit: f(85)}, true},
		{Threshold{Metric: "cpu_pct", ScopeKind: "default", Warn: f(90), Crit: f(85)}, false},
		{Threshold{Metric: "cpu_pct", ScopeKind: "default"}, false},
		{Threshold{Metric: "cpu_pct", ScopeKind: "label"}, false},
		{Threshold{Metric: "cpu_pct", ScopeKind: "default", Crit: f(101)}, false},
		{Threshold{Metric: "service_down", ScopeKind: "default", Crit: f(1), CritMinutes: 10}, true},
		{Threshold{Metric: "service_down", ScopeKind: "default", Crit: f(50)}, false},
		{Threshold{Metric: "load", ScopeKind: "default", Crit: f(1)}, false},
	} {
		if validThreshold(c.t) != c.ok {
			t.Fatalf("%+v: want %v", c.t, c.ok)
		}
	}
}
