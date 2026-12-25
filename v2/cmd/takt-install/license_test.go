package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/license"
)

// Первая установка берёт ID из лицензии; повторная — сверяет с установленным; чужая подпись и мусор — отказ.
func TestCheckLicense(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	_, evil, _ := ed25519.GenerateKey(rand.Reader)
	license.TrustKeysForTest(pub)
	defer license.TrustKeysForTest()
	now := time.Now().UTC().Truncate(time.Second)
	l := license.License{Format: license.Format, ID: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee", Customer: "ООО Пример", TenantID: "11111111-2222-4333-8444-555555555555",
		Kind: "commercial", IssuedAt: now, NotBefore: now, ExpiresAt: now.Add(24 * time.Hour), Modules: []string{}, Versions: license.Versions{ToMajor: 1}}
	dir := t.TempDir()
	write := func(name string, k ed25519.PrivateKey) string {
		raw, e := license.Sign(l, k)
		if e != nil {
			t.Fatal(e)
		}
		p := filepath.Join(dir, name)
		os.WriteFile(p, raw, 0o600)
		return p
	}
	good, bad, junk := write("good", key), write("bad", evil), filepath.Join(dir, "junk")
	os.WriteFile(junk, []byte("{}"), 0o600)
	if got, e := checkLicense(good, ""); e != nil || got.TenantID != l.TenantID {
		t.Fatal("первая установка", e)
	}
	if _, e := checkLicense(good, l.TenantID); e != nil {
		t.Fatal("та же установка", e)
	}
	for path, want := range map[string]string{good: "другой установки", bad: "подпись", junk: "не файл лицензии"} {
		tenant := ""
		if path == good {
			tenant = "99999999-2222-4333-8444-555555555555"
		}
		if _, e := checkLicense(path, tenant); e == nil || !strings.Contains(e.Error(), want) {
			t.Fatalf("%s: %v", path, e)
		}
	}
}
