package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Файлы комплекта (C56.02, решение 25.12 — 4а): SHA256SUMS со всеми файлами, его подпись GPG тем же ключом, что и
// репозиторий, и открытый ключ. Ключу из комплекта самому по себе не верим: подпись должна быть сделана ключом с
// отпечатком, вшитым в takt-install при сборке выпуска (или переданным --fingerprint).
const (
	sumsName = "SHA256SUMS"
	sigName  = "SHA256SUMS.asc"
	keyName  = "takt.asc"
)

var (
	sumLine     = regexp.MustCompile(`^([0-9a-f]{64})  ([A-Za-z0-9._+~/-]{1,255})$`)
	fingerprint = regexp.MustCompile(`^[0-9A-F]{40}$`)
)

// verifyBundle проверяет подпись SHA256SUMS и каждый файл комплекта; лишний или отсутствующий файл — ошибка.
func verifyBundle(dir, trusted string) (int, error) {
	trusted = strings.ToUpper(strings.ReplaceAll(trusted, " ", ""))
	if !fingerprint.MatchString(trusted) {
		return 0, errors.New("нет доверенного отпечатка ключа выпуска: сборка без него — укажите --fingerprint")
	}
	if e := verifySignature(dir, trusted); e != nil {
		return 0, e
	}
	listed, e := readSums(filepath.Join(dir, sumsName))
	if e != nil {
		return 0, e
	}
	for name, want := range listed {
		got, e := fileSHA256(filepath.Join(dir, filepath.FromSlash(name)))
		if e != nil {
			return 0, fmt.Errorf("%s: %w", name, e)
		}
		if got != want {
			return 0, fmt.Errorf("%s: SHA-256 не совпадает", name)
		}
	}
	e = filepath.WalkDir(dir, func(path string, d fs.DirEntry, e error) error {
		if e != nil || d.IsDir() {
			return e
		}
		rel, _ := filepath.Rel(dir, path)
		rel = filepath.ToSlash(rel)
		if rel == sumsName || rel == sigName {
			return nil
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("%s: не обычный файл", rel)
		}
		if _, ok := listed[rel]; !ok {
			return fmt.Errorf("%s: файла нет в SHA256SUMS", rel)
		}
		return nil
	})
	return len(listed), e
}

func readSums(path string) (map[string]string, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	out := map[string]string{}
	s := bufio.NewScanner(io.LimitReader(f, 4<<20))
	for s.Scan() {
		m := sumLine.FindStringSubmatch(s.Text())
		if m == nil || strings.HasPrefix(m[2], "/") || strings.Contains("/"+m[2]+"/", "/../") || strings.Contains("/"+m[2]+"/", "/./") {
			return nil, fmt.Errorf("SHA256SUMS: неверная строка %q", s.Text())
		}
		if _, dup := out[m[2]]; dup || m[2] == sumsName || m[2] == sigName {
			return nil, fmt.Errorf("SHA256SUMS: повтор или служебный файл %s", m[2])
		}
		out[m[2]] = m[1]
	}
	if s.Err() != nil || len(out) == 0 {
		return nil, errors.New("SHA256SUMS пуст или не читается")
	}
	if _, ok := out[keyName]; !ok {
		return nil, errors.New("SHA256SUMS: нет " + keyName)
	}
	return out, nil
}

func fileSHA256(path string) (string, error) {
	info, e := os.Lstat(path)
	if e != nil {
		return "", e
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("не обычный файл")
	}
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// verifySignature — gpgv (из пакета apt/rpm, есть и в минимальных ОС; в Alt — gnupg 1.4) или gpg с ключом из комплекта
// во временном каталоге; верной считается только VALIDSIG ключа с доверенным отпечатком (основного или подключа).
func verifySignature(dir, trusted string) error {
	home, e := os.MkdirTemp("", "takt-install-gpg-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(home)
	sig, sums := filepath.Join(dir, sigName), filepath.Join(dir, sumsName)
	var cmd *exec.Cmd
	if gpgv, e := exec.LookPath("gpgv"); e == nil {
		cmd = exec.Command(gpgv, "--homedir", home, "--keyring", filepath.Join(dir, "repo", "takt.gpg"), "--status-fd", "1", sig, sums)
	} else if gpg, e := exec.LookPath("gpg"); e == nil {
		base := []string{"--homedir", home, "--batch", "--no-tty", "--quiet"}
		if out, e := exec.Command(gpg, append(base, "--import", filepath.Join(dir, keyName))...).CombinedOutput(); e != nil {
			return fmt.Errorf("импорт %s: %s", keyName, strings.TrimSpace(string(out)))
		}
		cmd = exec.Command(gpg, append(base, "--status-fd", "1", "--verify", sig, sums)...)
	} else {
		return errors.New("нужен gpgv или gpg (пакет gnupg) для проверки подписи комплекта")
	}
	out, _ := cmd.Output() // код выхода не нужен: решает строка VALIDSIG
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "[GNUPG:]" && f[1] == "VALIDSIG" && (f[2] == trusted || f[len(f)-1] == trusted) {
			return nil
		}
	}
	return errors.New("подпись SHA256SUMS неверна или сделана не ключом выпуска " + trusted)
}
