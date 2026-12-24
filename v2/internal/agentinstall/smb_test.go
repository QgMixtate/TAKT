package agentinstall

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/remote/winrpc"
)

type fakeWindows struct {
	files    map[string][]byte
	services map[string]bool
	code     string
	started  string
	script   string
}

func (f *fakeWindows) Put(n string, b []byte) error { f.files[n] = b; return nil }
func (f *fakeWindows) Get(n string) ([]byte, error) {
	if b, ok := f.files[n]; ok {
		return b, nil
	}
	return nil, errors.New("no file")
}
func (f *fakeWindows) Remove(n string) error         { delete(f.files, n); return nil }
func (f *fakeWindows) Exists(n string) (bool, error) { _, ok := f.files[n]; return ok, nil }
func (f *fakeWindows) Service(_ context.Context, n string) (bool, bool, error) {
	run, ok := f.services[n]
	return ok, run, nil
}
func (f *fakeWindows) Start(_ context.Context, name, cmd string) error {
	f.started, f.script = cmd, string(f.files[`Temp\`+name+".cmd"])
	f.files[`Temp\`+name+".code"] = []byte(f.code + "\r\n")
	if f.code == "0" {
		f.services["SurveyscanAgent"] = true
	}
	return nil
}
func (f *fakeWindows) Close() {}

func TestSMBInstall(t *testing.T) {
	msi := []byte("msi")
	sum := sha256.Sum256(msi)
	pkg := Package{Name: "a.msi", OS: "windows", Format: "msi", Bytes: 3, SHA256: hex.EncodeToString(sum[:])}
	run := func(f *fakeWindows, dialErr error, edit func(*Direct)) Report {
		m := &Manager{Wait: time.Second, Poll: time.Millisecond,
			Get:     func(context.Context, string, int64) (int, []byte, string, error) { return 200, msi, pkg.SHA256, nil },
			DialSMB: func(context.Context, string, int, string, Secret) (WindowsFiles, error) { return f, dialErr }}
		d := Direct{Job: Job{ID: "id-1", IP: "192.0.2.5", Kind: "smb", Port: 445, Username: "admin", Code: "ONE-TIME"}, Component: "agent",
			RegisterURL: "https://192.0.2.1:8443", Fingerprint: "ab", Packages: []Package{pkg}}
		if edit != nil {
			edit(&d)
		}
		return m.RunDirect(context.Background(), d)
	}
	win := func(code string) *fakeWindows {
		return &fakeWindows{files: map[string][]byte{"SysWOW64": nil}, services: map[string]bool{}, code: code}
	}
	f := win("0")
	if r := run(f, nil, nil); !r.OK || r.Step != "verified" {
		t.Fatalf("%+v", r)
	}
	if !strings.Contains(f.script, `"REG_CODE=ONE-TIME"`) || !strings.Contains(f.script, `"COLLECTOR_URL=https://192.0.2.1:8443"`) {
		t.Fatal(f.script)
	}
	if strings.Contains(f.started, "ONE-TIME") {
		t.Fatal("код регистрации попал в команду службы")
	}
	if len(f.files) != 1 {
		t.Fatal("файлы установки не удалены", len(f.files))
	}
	if r := run(win("1603"), nil, nil); r.OK || r.Problem != "msi_1603" {
		t.Fatalf("%+v", r)
	}
	dc := win("0")
	dc.services["NTDS"] = true
	if r := run(dc, nil, nil); r.Problem != "domain_controller" || dc.started != "" {
		t.Fatalf("%+v", r)
	}
	if r := run(dc, nil, func(d *Direct) { d.CheckOnly = true }); !r.OK || !r.DomainController || dc.started != "" {
		t.Fatalf("%+v", r)
	}
	if r := run(win("0"), nil, func(d *Direct) { d.RegisterURL = "https://%COMSPEC%" }); r.Problem != "invalid_job" {
		t.Fatalf("%+v", r)
	}
	if r := run(nil, winrpc.ErrAccess, nil); r.Problem != "not_admin" {
		t.Fatalf("%+v", r)
	}
}
