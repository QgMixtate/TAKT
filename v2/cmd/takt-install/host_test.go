package main

import (
	"os"
	"strings"
	"testing"
)

func TestHostParsers(t *testing.T) {
	o := parseOSRelease("PRETTY_NAME=\"Astra Linux 1.7 x86-64\"\nID=astra\nID_LIKE=debian\nVERSION_ID=1.7_x86-64\n")
	if o.ID != "astra" || o.Like != "debian" || o.Name != "Astra Linux 1.7 x86-64" {
		t.Fatalf("os-release: %+v", o)
	}
	for out, want := range map[string]int{"systemd 252 (252.22-1~deb12u1)\n+PAM": 252, "systemd 241 (241-1+astra)": 241, "systemd 239": 239, "": 0} {
		if got := systemdVersion(out); got != want {
			t.Fatalf("systemd %q: %d", out, got)
		}
	}
	alt := "x.rpm:\n    Header V4 RSA/SHA256 Signature, key ID 1: OK\n    Header SHA256 digest: BAD PARAMETERS (273)\n    V4 RSA/SHA256 Signature, key ID 1: OK\n"
	if !altSigned(alt) || altSigned(strings.Replace(alt, "1: OK", "1: NOT OK", 1)) || altSigned("x.rpm:\n    MD5 digest: OK\n") {
		t.Fatal("rpm -Kv Alt")
	}
	if pgMajor("/usr/lib/postgresql/17/bin/psql") != 17 || pgMajor("/usr/pgsql-16/bin/psql") != 16 {
		t.Fatal("pgMajor")
	}
	if versionOf(`{"component":"server","version":"0.1.0-c56","revision":"x"}`) != "0.1.0-c56" {
		t.Fatal("versionOf")
	}
	for addr, ok := range map[string]bool{"10.0.0.5": true, "takt.corp.local": true, "": false, "a b": false, "-x": false, "x/y": false} {
		if hostName.MatchString(addr) != ok {
			t.Fatalf("address %q", addr)
		}
	}
}

func TestRenderBaoHCLFromPackageSample(t *testing.T) {
	sample, e := os.ReadFile("../../packaging/linux/takt/bao.hcl")
	if e != nil {
		t.Fatal(e)
	}
	hcl, e := renderBaoHCL(string(sample))
	if e != nil || !strings.Contains(hcl, `tls_cert_file = "/etc/takt-bao/server.pem"`) || !strings.Contains(hcl, `api_addr = "https://127.0.0.1:8200"`) {
		t.Fatalf("bao.hcl: %v\n%s", e, hcl)
	}
	if _, e = renderBaoHCL("listener {}"); e == nil {
		t.Fatal("неизвестный образец принят")
	}
}
