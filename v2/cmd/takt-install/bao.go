package main

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/term"
)

const (
	baoAddr     = "https://127.0.0.1:8200"
	baoCA       = etcBao + "/ca.pem"
	baoPolicy   = "takt-server"
	baoToken    = etcServer + "/bao_token"
	baoConfig   = etcServer + "/bao.json"
	baoShares   = 5 // решение 25.12 (1а): Шамир 5/3, ключи — оператору один раз, на диск не пишутся
	baoQuorum   = 3
	tokenPeriod = "768h" // продлевает центр и ежедневный takt-install maintain; хватает на простой центра до 32 дней
)

type baoClient struct{ http *http.Client }

func newBao() (*baoClient, error) {
	raw, e := os.ReadFile(baoCA)
	if e != nil {
		return nil, e
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(raw) {
		return nil, errors.New(baoCA + ": нет сертификата")
	}
	t := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &baoClient{&http.Client{Transport: t, Timeout: 30 * time.Second}}, nil
}

func (b *baoClient) do(method, path, token string, in, out any) (int, error) {
	var body io.Reader
	if in != nil {
		raw, _ := json.Marshal(in)
		body = bytes.NewReader(raw)
	}
	req, _ := http.NewRequest(method, baoAddr+"/v1/"+path, body)
	if token != "" {
		req.Header.Set("X-Vault-Token", token)
	}
	r, e := b.http.Do(req)
	if e != nil {
		return 0, e
	}
	defer r.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if out != nil && len(raw) > 0 {
		json.Unmarshal(raw, out)
	}
	if r.StatusCode >= 300 && !(path == "sys/health" || path == "sys/seal-status") {
		return r.StatusCode, fmt.Errorf("OpenBao %s %s: HTTP %d", method, path, r.StatusCode)
	}
	return r.StatusCode, nil
}

func (b *baoClient) must(method, path, token string, in, out any) {
	if _, e := b.do(method, path, token, in, out); e != nil {
		panic(e)
	}
}

type sealStatus struct {
	Initialized bool `json:"initialized"`
	Sealed      bool `json:"sealed"`
	T           int  `json:"t"`
	Progress    int  `json:"progress"`
}

func (b *baoClient) status() (sealStatus, error) {
	var s sealStatus
	_, e := b.do("GET", "sys/seal-status", "", nil, &s)
	return s, e
}

func (b *baoClient) wait(seconds int) (sealStatus, error) {
	var last error
	for i := 0; i < seconds; i++ {
		s, e := b.status()
		if e == nil {
			return s, nil
		}
		last = e
		time.Sleep(time.Second)
	}
	return sealStatus{}, fmt.Errorf("OpenBao не отвечает на %s: %v (journalctl -u takt-bao)", baoAddr, last)
}

func (b *baoClient) unsealWith(keys []string) error {
	for _, k := range keys {
		var s sealStatus
		if _, e := b.do("POST", "sys/unseal", "", map[string]string{"key": strings.TrimSpace(k)}, &s); e != nil {
			return errors.New("ключ распечатывания отвергнут")
		}
		if !s.Sealed {
			return nil
		}
	}
	return errors.New("OpenBao всё ещё запечатан: ключей недостаточно")
}

// unsealInteractive — ключи с терминала без эха (или строками из stdin); в журнал и на диск не попадают.
func (b *baoClient) unsealInteractive() error {
	s, e := b.wait(120)
	if e != nil || !s.Sealed {
		return e
	}
	fmt.Fprintf(os.Stderr, "OpenBao запечатан: введите %d ключа распечатывания из выданных при установке.\n", s.T)
	in := bufio.NewReader(os.Stdin)
	tty := term.IsTerminal(int(os.Stdin.Fd()))
	for s.Sealed {
		fmt.Fprintf(os.Stderr, "Ключ %d из %d: ", s.Progress+1, s.T)
		var line string
		if tty {
			raw, e := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
			if e != nil {
				return e
			}
			line = string(raw)
		} else if line, e = in.ReadString('\n'); e != nil && line == "" {
			return errors.New("ключи распечатывания не введены")
		}
		if _, e = b.do("POST", "sys/unseal", "", map[string]string{"key": strings.TrimSpace(line)}, &s); e != nil {
			fmt.Fprintln(os.Stderr, "ключ отвергнут")
			if s, e = b.status(); e != nil {
				return e
			}
		}
	}
	fmt.Fprintln(os.Stderr, "OpenBao распечатан.")
	return nil
}

// baoTLS — сертификат listener OpenBao на 127.0.0.1 от одноразового УЦ: ключ УЦ не сохраняется, центр доверяет ca.pem.
func baoTLS() error {
	caPub, caKey, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	serial := func() *big.Int { n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127)); return n }
	ca := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "TAKT OpenBao local CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, MaxPathLenZero: true}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, caPub, caKey)
	if e != nil {
		return e
	}
	ca, _ = x509.ParseCertificate(caDER)
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	leaf := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "takt-bao"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.AddDate(10, 0, 0), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, DNSNames: []string{"localhost"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, e := x509.CreateCertificate(rand.Reader, leaf, ca, pub, caKey)
	if e != nil {
		return e
	}
	pkcs8, _ := x509.MarshalPKCS8PrivateKey(key)
	if e = writeFile(baoCA, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})), 0o644); e != nil {
		return e
	}
	if e = writeFile(etcBao+"/server.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})), 0o644); e != nil {
		return e
	}
	if e = writePrivate(etcBao+"/server.key", string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}))); e != nil {
		return e
	}
	return sh("chown", "takt-bao:takt-bao", etcBao+"/server.key")
}

// renderBaoHCL — образец из пакета takt-openbao: listener с TLS вместо loopback-http.
func renderBaoHCL(sample string) (string, error) {
	hcl := strings.Replace(sample, `api_addr = "http://`, `api_addr = "https://`, 1)
	hcl = strings.Replace(hcl, "tls_disable = true", "tls_cert_file = \""+etcBao+"/server.pem\"\n  tls_key_file = \""+etcBao+"/server.key\"", 1)
	if strings.Contains(hcl, "tls_disable") || !strings.Contains(hcl, "tls_cert_file") || !strings.Contains(hcl, `api_addr = "https://`) {
		return "", errors.New("образец bao.hcl из takt-openbao изменился: takt-install его не узнаёт")
	}
	return hcl, nil
}

type baoKey struct {
	Name    string `json:"name"`
	Version int    `json:"version"`
	Public  string `json:"public_key"`
}

// setupBao — первый запуск: TLS, init 5/3 (ключи сразу оператору), unseal, transit/kv, узкая политика и токен центра,
// отзыв root-токена. Повтор: только распечатывание, если запечатан.
func setupBao(printKeys func([]string)) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("%v", r)
		}
	}()
	if !exists(etcBao + "/bao.hcl") {
		sample, e := os.ReadFile("/usr/share/takt/openbao/bao.hcl")
		if e != nil {
			return e
		}
		hcl, e := renderBaoHCL(string(sample))
		if e != nil {
			return e
		}
		if e = baoTLS(); e != nil {
			return e
		}
		if e = writeFile(etcBao+"/bao.hcl", hcl, 0o640); e != nil {
			return e
		}
		if e = sh("chgrp", "takt-bao", etcBao+"/bao.hcl"); e != nil {
			return e
		}
	}
	if e := sh("systemctl", "enable", "--now", "takt-bao.service"); e != nil {
		return e
	}
	b, e := newBao()
	if e != nil {
		return e
	}
	s, e := b.wait(120)
	if e != nil {
		return e
	}
	if s.Initialized {
		if !exists(baoToken) || !exists(baoConfig) {
			return errors.New("OpenBao уже инициализирован, а настройка центра не завершена (прошлый запуск прерван). " +
				"Данных ещё нет: systemctl stop takt-bao; rm -rf /var/lib/takt-bao/*; запустите takt-install install снова")
		}
		return b.unsealInteractive()
	}
	var init struct {
		Keys []string `json:"keys_base64"`
		Root string   `json:"root_token"`
	}
	b.must("POST", "sys/init", "", map[string]int{"secret_shares": baoShares, "secret_threshold": baoQuorum}, &init)
	printKeys(init.Keys) // до любой следующей операции: сбой дальше не должен потерять ключи
	if e = b.unsealWith(init.Keys[:baoQuorum]); e != nil {
		return e
	}
	root := init.Root
	for i := 0; i < 60; i++ { // после unseal узел Raft становится active не сразу
		if code, _ := b.do("GET", "sys/health", "", nil, nil); code == 200 {
			break
		}
		time.Sleep(time.Second)
	}
	b.must("POST", "sys/mounts/transit", root, map[string]string{"type": "transit"}, nil)
	b.must("POST", "sys/mounts/kv", root, map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
	keys := map[string]baoKey{}
	paths := map[string]string{"auth/token/lookup-self": "read", "auth/token/renew-self": "update",
		"kv/data/server/integrations/*": `"create", "update", "read"`}
	for _, name := range []string{"ca", "center"} {
		b.must("POST", "transit/keys/"+name, root, map[string]any{"type": "ed25519", "exportable": false}, nil)
		var k struct {
			Data struct {
				Keys map[string]struct {
					Public string `json:"public_key"`
				} `json:"keys"`
			} `json:"data"`
		}
		b.must("GET", "transit/keys/"+name, root, nil, &k)
		raw, e := base64.StdEncoding.DecodeString(k.Data.Keys["1"].Public)
		if e != nil || len(raw) != 32 {
			return errors.New("transit: открытый ключ не прочитан")
		}
		keys[name] = baoKey{name, 1, base64.RawURLEncoding.EncodeToString(raw)}
		paths["transit/keys/"+name], paths["transit/sign/"+name] = "read", "update"
	}
	var policy strings.Builder
	for p, c := range paths {
		if !strings.HasPrefix(c, `"`) {
			c = `"` + c + `"`
		}
		fmt.Fprintf(&policy, "path %q { capabilities = [%s] }\n", p, c)
	}
	b.must("PUT", "sys/policies/acl/"+baoPolicy, root, map[string]string{"policy": policy.String()}, nil)
	var tok struct {
		Auth struct {
			Token string `json:"client_token"`
		} `json:"auth"`
	}
	b.must("POST", "auth/token/create", root, map[string]any{"policies": []string{baoPolicy}, "no_default_policy": true, "no_parent": true,
		"period": tokenPeriod, "renewable": true, "display_name": "takt-server"}, &tok)
	if e = writePrivate(baoToken, tok.Auth.Token+"\n"); e != nil {
		return e
	}
	cfg := map[string]any{"address": baoAddr, "tls_ca_file": etcServer + "/bao-ca.pem", "token_file": "/run/credentials/takt-server.service/bao_token",
		"policy": baoPolicy, "transit_mount": "transit", "kv_mount": "kv", "keys": keys, "secrets": map[string]any{}, "integrations_path": "server/integrations"}
	raw, _ := json.Marshal(cfg)
	if e = writePrivate(baoConfig, string(raw)); e != nil {
		return e
	}
	b.must("POST", "auth/token/revoke-self", root, nil, nil) // C39: root-токен не хранится и не живёт после настройки
	return nil
}

// issuerConfig — копия bao.json для bootstrap-issuer, запущенного root вне службы (файлы токена и CA — в /etc/takt-server).
func issuerConfig(dir string) (string, error) {
	raw, e := os.ReadFile(baoConfig)
	if e != nil {
		return "", e
	}
	var cfg map[string]any
	if e = json.Unmarshal(raw, &cfg); e != nil {
		return "", e
	}
	cfg["token_file"] = baoToken
	raw, _ = json.Marshal(cfg)
	path := dir + "/issuer.json"
	return path, writePrivate(path, string(raw))
}
