package app

import (
	"testing"
	"time"
)

func TestOSSupport(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	for os, want := range map[string]string{"Microsoft Windows 7 Pro": "ended", "Майкрософт Windows 10 Pro": "ended", "Windows Server 2016 Standard": "soon", "Windows Server 2022": "ok",
		"CentOS Linux 7 (Core)": "ended", "CentOS Linux 70": "unknown", "Astra Linux 1.8": "unknown", "": "unknown"} {
		if got := osSupport(os, now); got != want {
			t.Errorf("%q: %s, want %s", os, got, want)
		}
	}
}
