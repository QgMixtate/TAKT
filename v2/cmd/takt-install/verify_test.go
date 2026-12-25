package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// gpgKey — одноразовый ключ RSA; возвращает команду gpg с его GNUPGHOME и отпечаток.
func gpgKey(t *testing.T, name string) (func(...string), string) {
	t.Helper()
	if _, e := exec.LookPath("gpg"); e != nil {
		t.Skip("нет gpg")
	}
	home := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch", "--yes", "--quiet", "--pinentry-mode", "loopback", "--passphrase", ""}, args...)...)
		if out, e := cmd.CombinedOutput(); e != nil {
			t.Fatalf("gpg %v: %v %s", args, e, out)
		}
	}
	run("--quick-gen-key", name+" <t@takt.invalid>", "rsa2048", "sign", "never")
	out, e := exec.Command("gpg", "--homedir", home, "--with-colons", "--list-secret-keys").Output()
	if e != nil {
		t.Fatal(e)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "fpr:") {
			return run, strings.Split(l, ":")[9]
		}
	}
	t.Fatal("нет отпечатка")
	return nil, ""
}

func makeBundle(t *testing.T, run func(...string)) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{"repo/deb/Packages": "p", "takt-install": "bin"}
	os.MkdirAll(filepath.Join(dir, "repo"), 0o755)
	run("--armor", "--output", filepath.Join(dir, keyName), "--export")
	run("--output", filepath.Join(dir, "repo/takt.gpg"), "--export")
	var sums strings.Builder
	for name, body := range files {
		path := filepath.Join(dir, name)
		os.MkdirAll(filepath.Dir(path), 0o755)
		if name != keyName {
			os.WriteFile(path, []byte(body), 0o644)
		}
	}
	for _, name := range []string{keyName, "repo/deb/Packages", "repo/takt.gpg", "takt-install"} {
		raw, _ := os.ReadFile(filepath.Join(dir, name))
		h := sha256.Sum256(raw)
		sums.WriteString(hex.EncodeToString(h[:]) + "  " + name + "\n")
	}
	os.WriteFile(filepath.Join(dir, sumsName), []byte(sums.String()), 0o644)
	run("--armor", "--detach-sign", "--output", filepath.Join(dir, sigName), filepath.Join(dir, sumsName))
	return dir
}

func TestVerifyBundle(t *testing.T) {
	run, fpr := gpgKey(t, "release")
	dir := makeBundle(t, run)
	if n, e := verifyBundle(dir, fpr); e != nil || n != 4 {
		t.Fatalf("верный комплект: %d %v", n, e)
	}
	if _, e := verifyBundle(dir, ""); e == nil {
		t.Fatal("без отпечатка принят")
	}
	_, other := gpgKey(t, "other")
	if _, e := verifyBundle(dir, other); e == nil {
		t.Fatal("принят ключ с другим отпечатком")
	}

	tampered := makeBundle(t, run)
	os.WriteFile(filepath.Join(tampered, "takt-install"), []byte("evil"), 0o755)
	if _, e := verifyBundle(tampered, fpr); e == nil || !strings.Contains(e.Error(), "takt-install") {
		t.Fatalf("подменённый файл: %v", e)
	}

	extra := makeBundle(t, run)
	os.WriteFile(filepath.Join(extra, "repo/deb/evil.deb"), []byte("x"), 0o644)
	if _, e := verifyBundle(extra, fpr); e == nil || !strings.Contains(e.Error(), "evil.deb") {
		t.Fatalf("лишний файл: %v", e)
	}

	resigned := makeBundle(t, run) // SHA256SUMS переписан и подписан чужим ключом с его же takt.asc в комплекте
	evil, _ := gpgKey(t, "evil")
	evil("--armor", "--output", filepath.Join(resigned, keyName), "--export")
	evil("--output", filepath.Join(resigned, "repo/takt.gpg"), "--export")
	os.Remove(filepath.Join(resigned, sigName))
	evil("--armor", "--detach-sign", "--output", filepath.Join(resigned, sigName), filepath.Join(resigned, sumsName))
	if _, e := verifyBundle(resigned, fpr); e == nil {
		t.Fatal("принята подпись чужим ключом")
	}

	link := makeBundle(t, run)
	os.Remove(filepath.Join(link, "takt-install"))
	os.Symlink("/bin/sh", filepath.Join(link, "takt-install"))
	if _, e := verifyBundle(link, fpr); e == nil {
		t.Fatal("принята ссылка вместо файла")
	}
}
