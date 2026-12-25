package main

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	etcServer = "/etc/takt-server"
	etcBao    = "/etc/takt-bao"
	stateDir  = "/var/lib/takt-install"
	repoDir   = stateDir + "/repo"
	selfPath  = "/usr/local/sbin/takt-install"
)

var centerPackages = []string{"takt-server", "takt-openbao", "takt-victoriametrics", "takt-cli"}

// run — команда без оболочки; в ошибку — хвост вывода (секреты в аргументы и вывод команд не передаются).
func run(stdin string, env []string, name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), append([]string{"DEBIAN_FRONTEND=noninteractive", "LC_ALL=C"}, env...)...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, e := cmd.CombinedOutput()
	if e != nil {
		tail := strings.TrimSpace(string(out))
		if len(tail) > 1500 {
			tail = tail[len(tail)-1500:]
		}
		return string(out), fmt.Errorf("%s %s: %v\n%s", filepath.Base(name), strings.Join(args[:min(len(args), 3)], " "), e, tail)
	}
	return string(out), nil
}

func sh(name string, args ...string) error { _, e := run("", nil, name, args...); return e }

func randomSecret(n int) string {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		panic(e)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// writePrivate — атомарно, 0600 (privatefile центра отвергает файлы, доступные группе или всем).
func writePrivate(path, value string) error { return writeFile(path, value, 0o600) }

func writeFile(path, value string, mode os.FileMode) error {
	tmp := path + ".new"
	f, e := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if e != nil {
		return e
	}
	_, e = f.WriteString(value)
	if e == nil {
		e = f.Chmod(mode)
	}
	if e == nil {
		e = f.Sync()
	}
	if e2 := f.Close(); e == nil {
		e = e2
	}
	if e != nil {
		os.Remove(tmp)
		return e
	}
	return os.Rename(tmp, path)
}

func exists(path string) bool { _, e := os.Lstat(path); return e == nil }

type osInfo struct {
	ID, Like, Version, Name string
	Family                  string // deb, rpm (dnf), alt (apt-get + rpm)
}

func parseOSRelease(raw string) osInfo {
	v := map[string]string{}
	for _, line := range strings.Split(raw, "\n") {
		if k, val, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			v[k] = strings.Trim(val, `"'`)
		}
	}
	return osInfo{ID: v["ID"], Like: v["ID_LIKE"], Version: v["VERSION_ID"], Name: v["PRETTY_NAME"]}
}

func detectOS() (osInfo, error) {
	raw, e := os.ReadFile("/etc/os-release")
	if e != nil {
		return osInfo{}, errors.New("нет /etc/os-release")
	}
	o := parseOSRelease(string(raw))
	_, dpkg := exec.LookPath("dpkg")
	_, dnf := exec.LookPath("dnf")
	switch {
	case o.ID == "altlinux":
		o.Family = "alt"
	case dpkg == nil:
		o.Family = "deb"
	case dnf == nil:
		o.Family = "rpm"
	default:
		return o, fmt.Errorf("%s: нет apt/dpkg или dnf", o.Name)
	}
	return o, nil
}

var digits = regexp.MustCompile(`\d+`)

// systemdVersion — первая строка `systemctl --version`: «systemd 252 (252.22-1~deb12u1)».
func systemdVersion(out string) int {
	first, _, _ := strings.Cut(out, "\n")
	f := strings.Fields(first)
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(digits.FindString(f[1]))
	return n
}

func preflight() (osInfo, error) {
	if os.Geteuid() != 0 {
		return osInfo{}, errors.New("запустите от root (sudo)")
	}
	o, e := detectOS()
	if e != nil {
		return o, e
	}
	out, e := run("", nil, "systemctl", "--version")
	if e != nil || !exists("/run/systemd/system") {
		return o, errors.New("центру нужен работающий systemd")
	}
	// 241–246 (Astra 1.7) — службы без LoadCredential из пакета (решение 24.12); ниже — нельзя
	if v := systemdVersion(out); v < 241 {
		return o, fmt.Errorf("%s: systemd %d, центру нужен ≥ 241 (на этой ОС — только коллектор и агент)", o.Name, v)
	}
	if mem := memTotal(); mem > 0 && mem < 1900<<20 {
		return o, fmt.Errorf("памяти %d МиБ, нужно не меньше 2 ГиБ", mem>>20)
	}
	var st syscall.Statfs_t
	if syscall.Statfs("/var/lib", &st) == nil && st.Bavail*uint64(st.Bsize) < 4<<30 {
		return o, fmt.Errorf("свободно на /var/lib %d МиБ, нужно не меньше 4 ГиБ", st.Bavail*uint64(st.Bsize)>>20)
	}
	return o, nil
}

func memTotal() uint64 {
	f, e := os.Open("/proc/meminfo")
	if e != nil {
		return 0
	}
	defer f.Close()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if f := strings.Fields(s.Text()); len(f) >= 2 && f[0] == "MemTotal:" {
			kb, _ := strconv.ParseUint(f[1], 10, 64)
			return kb << 10
		}
	}
	return 0
}

// setupRepo — копия подписанного репозитория комплекта на узле и подключение его к менеджеру пакетов ОС.
func setupRepo(o osInfo, bundle string) error {
	if e := os.MkdirAll(stateDir, 0o755); e != nil {
		return e
	}
	os.RemoveAll(repoDir + ".new")
	if e := sh("cp", "-a", filepath.Join(bundle, "repo"), repoDir+".new"); e != nil {
		return e
	}
	if e := sh("chmod", "-R", "a+rX,go-w", repoDir+".new"); e != nil {
		return e
	}
	os.RemoveAll(repoDir)
	if e := os.Rename(repoDir+".new", repoDir); e != nil {
		return e
	}
	switch o.Family {
	case "deb":
		if e := os.MkdirAll("/etc/apt/keyrings", 0o755); e != nil {
			return e
		}
		key, e := os.ReadFile(repoDir + "/takt.gpg")
		if e != nil {
			return e
		}
		if e = writeFile("/etc/apt/keyrings/takt.gpg", string(key), 0o644); e != nil {
			return e
		}
		if e = writeFile("/etc/apt/sources.list.d/takt.list", "deb [signed-by=/etc/apt/keyrings/takt.gpg] file:"+repoDir+"/deb ./\n", 0o644); e != nil {
			return e
		}
		// обновляется только список ТАКТ: остальные источники в закрытом контуре могут быть недоступны
		return sh("apt-get", "-q", "-o", "Dir::Etc::sourcelist=/etc/apt/sources.list.d/takt.list", "-o", "Dir::Etc::sourceparts=-",
			"-o", "APT::Get::List-Cleanup=0", "update")
	case "rpm":
		return writeFile("/etc/yum.repos.d/takt.repo", "[takt]\nname=TAKT\nbaseurl=file://"+repoDir+"/rpm\ngpgcheck=1\nrepo_gpgcheck=1\n"+
			"gpgkey=file://"+repoDir+"/takt.asc\nskip_if_unavailable=0\n", 0o644)
	default: // Alt: подписанные rpm проверяются rpm -K и ставятся apt-get install ./файл (репозиторий apt-rpm — не нужен)
		return sh("rpm", "--import", repoDir+"/takt.asc")
	}
}

// altSigned — rpm 4.13 Alt: тег SHA256 (273) даёт «BAD PARAMETERS», решают строки Signature (C56.01 шаг 3).
func altSigned(out string) bool {
	good := 0
	for _, line := range strings.Split(out, "\n") {
		if strings.Contains(line, "Signature") {
			if !strings.Contains(line, ": OK") {
				return false
			}
			good++
		}
	}
	return good > 0
}

// installPackages — пакеты центра из репозитория комплекта и пакеты ОС (nginx, при необходимости PostgreSQL).
func installPackages(o osInfo, upgrade bool, extra ...string) error {
	switch o.Family {
	case "deb":
		return sh("apt-get", append([]string{"install", "-y", "-q", "--no-install-recommends"}, append(append([]string{}, centerPackages...), extra...)...)...)
	case "rpm":
		verb := "install"
		if upgrade {
			verb = "upgrade"
		}
		return sh("dnf", append([]string{verb, "-y", "-q"}, append(append([]string{}, centerPackages...), extra...)...)...)
	}
	files := []string{}
	for _, p := range centerPackages {
		m, _ := filepath.Glob(filepath.Join(repoDir, "rpm", p+"-[0-9]*.rpm"))
		if len(m) != 1 { // shortcut: в комплекте одна версия каждого пакета; несколько — понадобится выбор по версии
			return fmt.Errorf("%s: в комплекте %d rpm, нужен один", p, len(m))
		}
		out, _ := run("", nil, "rpm", "-Kv", m[0])
		if !altSigned(out) {
			return fmt.Errorf("%s: подпись rpm не прошла проверку ключом комплекта", filepath.Base(m[0]))
		}
		files = append(files, m[0])
	}
	return sh("apt-get", append([]string{"install", "-y", "-q"}, append(files, extra...)...)...)
}

func readEnvFile(path string) []string {
	raw, _ := os.ReadFile(path)
	var env []string
	for _, line := range strings.Split(string(bytes.TrimSpace(raw)), "\n") {
		if strings.Contains(line, "=") && !strings.HasPrefix(strings.TrimSpace(line), "#") {
			env = append(env, strings.TrimSpace(line))
		}
	}
	return env
}
