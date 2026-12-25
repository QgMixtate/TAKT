package winrpc

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/remote/winrminv"
)

type fakeWMI struct{}

func (fakeWMI) query(_ context.Context, wql string) ([]row, error) {
	switch {
	case strings.Contains(wql, "Win32_ComputerSystemProduct"):
		return []row{{"UUID": "4C4C4544-0000-1000-8000-B2C04F000000"}}, nil
	case strings.Contains(wql, "Win32_ComputerSystem"):
		return []row{{"Name": "PC-7", "Domain": "lab.local"}}, nil
	case strings.Contains(wql, "Win32_OperatingSystem"):
		return []row{{"Caption": "Microsoft Windows 11 Pro", "Version": "10.0.22631", "BuildNumber": "22631", "OSArchitecture": "64-разрядная", "LastBootUpTime": "20261224093000.500000+180", "TotalVisibleMemorySize": uint64(16777216)}}, nil
	case strings.Contains(wql, "Win32_Processor"):
		return []row{{"Name": "CPU ", "NumberOfLogicalProcessors": uint32(8)}, {"Name": "CPU ", "NumberOfLogicalProcessors": uint32(8)}}, nil
	case strings.Contains(wql, "Win32_NetworkAdapterConfiguration"):
		return []row{{"InterfaceIndex": uint32(5), "Description": "Ethernet", "MACAddress": "02:00:00:00:00:01", "IPAddress": []string{"192.0.2.7"}, "IPSubnet": []string{"255.255.255.0"}, "DHCPEnabled": true, "MTU": nil}}, nil
	case strings.Contains(wql, "Win32_Service"):
		return nil, ErrAccess
	}
	return nil, nil
}

func (fakeWMI) registry(_ context.Context, method, key, value string) (any, error) {
	switch {
	case method == "EnumKey" && !strings.Contains(key, "WOW6432Node"):
		return []string{"App1", "KB1"}, nil
	case method == "EnumKey":
		return nil, ErrFailed
	case strings.HasSuffix(key, `\App1`):
		return map[string]string{"DisplayName": "Приложение", "DisplayVersion": "1.2", "Publisher": "Вендор"}[value], nil
	case value == "MachineGuid":
		return "11111111-2222-3333-4444-555555555555", nil
	}
	return nil, ErrFailed
}

// Данные WMI проходят тот же разбор, что и ответ сценария WinRM; отказ в правах виден в разделе, а не теряется.
func TestWMIPayloadMatchesWinRM(t *testing.T) {
	p, e := payload(context.Background(), fakeWMI{})
	if e != nil {
		t.Fatal(e)
	}
	raw, _ := json.Marshal(p)
	sections, cands, e := winrminv.Parse(raw, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	by := map[string]contracts.Section{}
	for _, s := range sections {
		by[s.Name] = s
	}
	if os := by["os"].Records[0]; os["architecture"] != "amd64" || os["boot_time"] != "2026-12-24T06:30:00Z" {
		t.Fatal(os)
	}
	if n := by["network"].Records[0]; n["interface_index"] != 5 || n["addresses"].([]map[string]any)[0]["prefix"] != 24 {
		t.Fatal(n)
	}
	if s := by["software"]; s.Count != 1 || s.Records[0]["name"] != "Приложение" || s.Records[0]["version"] != "1.2" {
		t.Fatal(s)
	}
	if s := by["services"]; s.Status != "unavailable" || s.Reason != "ACCESS_DENIED" {
		t.Fatal(s)
	}
	if len(cands) != 3 || by["hardware"].Records[1]["logical_processors"] != 16 {
		t.Fatal(cands, by["hardware"].Records)
	}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	if _, e = payload(ctx, fakeWMI{}); e == nil {
		t.Fatal("прерванный сбор выдан за полный")
	}
}

// №311: отказ сохраняет этап и код, но не текст узла; отказ в правах остаётся отказом в правах.
func TestWMIFailureCode(t *testing.T) {
	e := stage("activation", errors.New("PC-7: remote call failed (0x80010110)"))
	if !errors.Is(e, ErrFailed) || e.Error() != "activation:0x80010110" {
		t.Fatalf("код отказа: %v", e)
	}
	if e = stage("login", errors.New("status 0x80070005")); e != ErrAccess {
		t.Fatalf("отказ в правах: %v", e)
	}
	if e = stage("query", context.DeadlineExceeded); e != ErrNet {
		t.Fatalf("сеть: %v", e)
	}
}
