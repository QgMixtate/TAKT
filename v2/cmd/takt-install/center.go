package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
)

const (
	installJSON  = etcServer + "/install.json"
	serverCA     = etcServer + "/ca.pem"
	serverCert   = etcServer + "/server.pem"
	serverKey    = etcServer + "/server.key"
	webDir       = etcServer + "/tls"
	machinePort  = "8443"
	humanListen  = "127.0.0.1:8082" // nginx-takt.conf из пакета проксирует сюда
	leafValidity = "168h"           // максимум bootstrap-issuer; takt-install maintain перевыпускает за 3 суток до срока
)

var hostName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)

// installState — не секретные параметры установки, нужны maintain и upgrade.
type installState struct {
	Address  string `json:"address"`
	WebTLS   string `json:"web_tls"` // internal — сертификат от УЦ центра (перевыпускается), custom — свой
	TenantID string `json:"tenant_id"`
	Admin    string `json:"admin,omitempty"`
}

func loadState() (installState, error) {
	var s installState
	raw, e := os.ReadFile(installJSON)
	if e != nil {
		return s, errors.New("центр не установлен takt-install (нет " + installJSON + ")")
	}
	return s, json.Unmarshal(raw, &s)
}

func saveState(s installState) error {
	raw, _ := json.MarshalIndent(s, "", "  ")
	return writeFile(installJSON, string(raw)+"\n", 0o644)
}

// defaultAddress — первый глобальный IPv4 узла; без него — нужно --address.
func defaultAddress() string {
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.To4() != nil && n.IP.IsGlobalUnicast() {
			return n.IP.String()
		}
	}
	return ""
}

// issueServer — сертификат сервера центра (машинный listener и, если не свой, Web) тем же ключом CA в OpenBao.
// ca.pem пишется только в первый раз: агенты и коллекторы закрепили его отпечаток, новый лист ему доверяет.
func issueServer(address string) error {
	tmp, e := os.MkdirTemp(stateDir, "issuer-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(tmp)
	cfg, e := issuerConfig(tmp)
	if e != nil {
		return e
	}
	if e = sh("/opt/takt/bin/takt-server", "bootstrap-issuer", "--config", cfg, "--output-directory", tmp+"/out",
		"--server-validity", leafValidity, "--server-host", address); e != nil {
		return e
	}
	if !exists(serverCA) {
		if e = sh("install", "-m", "644", tmp+"/out/ca.pem", serverCA); e != nil {
			return e
		}
	}
	if e = sh("install", "-m", "644", tmp+"/out/server.pem", serverCert); e != nil {
		return e
	}
	return sh("install", "-m", "600", tmp+"/out/server.key", serverKey)
}

func certExpiry(path string) (time.Time, error) {
	raw, e := os.ReadFile(path)
	if e != nil {
		return time.Time{}, e
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return time.Time{}, errors.New(path + ": не PEM")
	}
	c, e := x509.ParseCertificate(b.Bytes)
	if e != nil {
		return time.Time{}, e
	}
	return c.NotAfter, nil
}

// caFingerprint — то, что коллектор и агент закрепляют при регистрации (pki.Fingerprint: SHA-256 DER CA центра).
func caFingerprint() (string, error) {
	raw, e := os.ReadFile(serverCA)
	if e != nil {
		return "", e
	}
	b, _ := pem.Decode(raw)
	if b == nil {
		return "", errors.New(serverCA + ": не PEM")
	}
	h := sha256.Sum256(b.Bytes)
	return hex.EncodeToString(h[:]), nil
}

// configureServer — файлы /etc/takt-server; server.env последним: это READY пакета, после него служба стартует.
func configureServer(st installState, databaseURL string) error {
	caRaw, e := os.ReadFile(baoCA)
	if e != nil {
		return e
	}
	if e = writeFile(etcServer+"/bao-ca.pem", string(caRaw), 0o644); e != nil { // /etc/takt-bao закрыт для takt-server
		return e
	}
	if !exists(serverCert) {
		if e = issueServer(st.Address); e != nil {
			return e
		}
	}
	if !exists(etcServer + "/machine.json") {
		cred := "/run/credentials/takt-server.service/"
		raw, _ := json.Marshal(map[string]any{"listen": "0.0.0.0:" + machinePort, "ca_certificate_file": serverCA,
			"server_certificate_file": serverCert, "server_private_key_file": cred + "server_key",
			"openbao_config_file": cred + "bao_config", "center_signing_key_id": identifier.New(), "inventory12_enabled": true})
		if e = writePrivate(etcServer+"/machine.json", string(raw)); e != nil {
			return e
		}
	}
	env := "SURVEYSCAN_V2_DATABASE_URL=" + databaseURL + "\nSURVEYSCAN_V2_LISTEN=" + humanListen + "\n" +
		"SURVEYSCAN_V2_PUBLIC_ORIGIN=https://" + st.Address + "\nSURVEYSCAN_V2_BAO_ADDR=" + baoAddr + "\n"
	return writePrivate(etcServer+"/server.env", env)
}

func waitReady(seconds int) error {
	raw, e := os.ReadFile(serverCA)
	if e != nil {
		return e
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(raw)
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	code := 0
	for i := 0; i < seconds; i++ {
		if r, e := c.Get("https://127.0.0.1:" + machinePort + "/health/ready"); e == nil {
			r.Body.Close()
			if code = r.StatusCode; code == 200 {
				return nil
			}
		}
		time.Sleep(time.Second)
	}
	return fmt.Errorf("центр не готов (последний ответ %d): journalctl -u takt-migrate -u takt-server", code)
}

// setupWeb — nginx из ОС с конфигурацией из пакета takt-server и сертификатом Web (свой или от УЦ центра).
func setupWeb(st installState, cert, key string) error {
	if e := os.MkdirAll(webDir, 0o700); e != nil {
		return e
	}
	if cert != "" {
		if _, e := tls.LoadX509KeyPair(cert, key); e != nil {
			return fmt.Errorf("--tls-cert/--tls-key: %v", e)
		}
	} else if st.WebTLS == "internal" {
		cert, key = serverCert, serverKey
	}
	if cert != "" {
		if e := sh("install", "-m", "644", cert, webDir+"/web.crt"); e != nil {
			return e
		}
		if e := sh("install", "-m", "600", key, webDir+"/web.key"); e != nil {
			return e
		}
	}
	conf, e := os.ReadFile("/usr/share/takt/nginx/takt.conf")
	if e != nil {
		return e
	}
	dir := "/etc/nginx/conf.d"
	if exists("/etc/nginx/sites-enabled.d") { // Alt
		dir = "/etc/nginx/sites-enabled.d"
	}
	if e = writeFile(filepath.Join(dir, "takt.conf"), string(conf), 0o644); e != nil {
		return e
	}
	if out, _ := run("", nil, "getenforce"); strings.TrimSpace(out) == "Enforcing" { // Rocky: прокси nginx → 127.0.0.1:8082
		if e = sh("setsebool", "-P", "httpd_can_network_connect", "1"); e != nil {
			return e
		}
	}
	if e = sh("nginx", "-t"); e != nil {
		return e
	}
	if e = sh("systemctl", "enable", "nginx.service"); e != nil {
		return e
	}
	if e = sh("systemctl", "reload-or-restart", "nginx.service"); e != nil {
		return e
	}
	if out, _ := run("", nil, "systemctl", "is-active", "firewalld"); strings.TrimSpace(out) == "active" {
		for _, p := range []string{"443/tcp", machinePort + "/tcp"} {
			if e = sh("firewall-cmd", "--permanent", "--add-port="+p); e != nil {
				return e
			}
		}
		return sh("firewall-cmd", "--reload")
	}
	return nil
}

// bootstrapAdmin — первый администратор (один раз); пароль — оператору, в файл только на время команды.
func bootstrapAdmin(st *installState, username string) (string, error) {
	if st.Admin != "" {
		return "", nil
	}
	password := randomSecret(18)
	tmp, e := os.MkdirTemp(stateDir, "admin-")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(tmp)
	if e = writePrivate(tmp+"/password", password+"\n"); e != nil {
		return "", e
	}
	env := append(readEnvFile(etcServer+"/server.env"), "SURVEYSCAN_V2_DATABASE_PASSWORD_FILE="+pgPasswordFile)
	if _, e = run("", env, "/opt/takt/bin/takt-server", "bootstrap-admin", "--tenant", st.TenantID, "--tenant-name", "ТАКТ",
		"--username", username, "--password-file", tmp+"/password"); e != nil {
		return "", fmt.Errorf("первый администратор не создан (уже есть пользователи?): %v", e)
	}
	st.Admin = username
	return password, saveState(*st)
}

const maintainUnits = `[Unit]
Description=TAKT: renew center OpenBao token and server certificate (takt-install maintain)
After=takt-bao.service takt-server.service

[Service]
Type=oneshot
ExecStart=` + selfPath + ` maintain
`

const maintainTimer = `[Unit]
Description=TAKT: daily takt-install maintain

[Timer]
OnBootSec=15min
OnUnitActiveSec=12h
Persistent=true

[Install]
WantedBy=timers.target
`

// installSelf — takt-install на узле (unseal, maintain, upgrade) и таймер обслуживания.
func installSelf() error {
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	if exe != selfPath {
		if e = sh("install", "-m", "755", exe, selfPath); e != nil {
			return e
		}
	}
	if e = writeFile("/etc/systemd/system/takt-install-maintain.service", maintainUnits, 0o644); e != nil {
		return e
	}
	if e = writeFile("/etc/systemd/system/takt-install-maintain.timer", maintainTimer, 0o644); e != nil {
		return e
	}
	if e = sh("systemctl", "daemon-reload"); e != nil {
		return e
	}
	return sh("systemctl", "enable", "--now", "takt-install-maintain.timer")
}

// maintain — продление токена центра в OpenBao и перевыпуск сертификата сервера за 3 суток до срока.
func maintain() error {
	st, e := loadState()
	if e != nil {
		return e
	}
	b, e := newBao()
	if e != nil {
		return e
	}
	s, e := b.wait(30)
	if e != nil {
		return e
	}
	if s.Sealed {
		return errors.New("OpenBao запечатан: takt-install unseal")
	}
	raw, e := os.ReadFile(baoToken)
	if e != nil {
		return e
	}
	if _, e = b.do("POST", "auth/token/renew-self", strings.TrimSpace(string(raw)), map[string]string{}, nil); e != nil {
		return errors.New("токен центра в OpenBao не продлён")
	}
	until, e := certExpiry(serverCert)
	if e != nil {
		return e
	}
	if time.Until(until) > 72*time.Hour {
		fmt.Printf("takt-install maintain: токен продлён; сертификат сервера действует до %s\n", until.UTC().Format(time.RFC3339))
		return nil
	}
	if e = issueServer(st.Address); e != nil {
		return e
	}
	if e = sh("systemctl", "try-restart", "takt-server.service"); e != nil {
		return e
	}
	if st.WebTLS == "internal" {
		if e = setupWeb(st, "", ""); e != nil {
			return e
		}
	}
	fmt.Println("takt-install maintain: токен продлён, сертификат сервера перевыпущен")
	return nil
}
