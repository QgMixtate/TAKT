package agentinstall

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"strings"
	"time"
)

// №188: до копирования пакета collector — адрес центра (register_url) отвечает с целевого хоста и отдаёт УЦ с
// отпечатком центра; центр сам проверяет, что сервер по этому адресу выпущен его УЦ (не прокси Web со своим
// сертификатом). Иначе — понятный код на шаге check, а не service_not_started через 2 мин.

const (
	problemCenterURL         = "center_url_invalid"
	problemCenterUnreachable = "center_unreachable"
	problemCenterMismatch    = "center_fingerprint_mismatch"
)

// centerTarget — хост и порт из https://хост[:порт] (без пути, учётки, запроса).
func centerTarget(raw string) (host, port string, ok bool) {
	u, e := url.Parse(raw)
	if e != nil || u.Scheme != "https" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || !clean(raw) || strings.ContainsAny(raw, " \t") {
		return "", "", false
	}
	host, port = u.Hostname(), u.Port()
	if port == "" {
		port = "443"
	}
	return host, port, host != ""
}

// checkCenter — проверка адреса центра для компонента collector; run выполняет команду на узле.
// centerCheckTimeout — №205: проверка адреса центра (с центра и с узла) укладывается в 8 с, чтобы «Проверить доступ»
// успевал ответить раньше тайм-аутов HTTP центра и прокси Web.
const centerCheckTimeout = 8 * time.Second

func (m *Manager) checkCenter(ctx context.Context, sp spec, centerURL, fingerprint string, windows bool, run func(string) (string, error)) error {
	if sp != collectorSpec {
		return nil
	}
	centerURL = strings.TrimRight(centerURL, "/")
	host, port, ok := centerTarget(centerURL)
	if !ok {
		return fail{"check", problemCenterURL}
	}
	if m.ProbeCenter != nil {
		pctx, stop := context.WithTimeout(ctx, centerCheckTimeout)
		p := m.ProbeCenter(pctx, centerURL, fingerprint)
		stop()
		if p != "" {
			return fail{"check", p}
		}
	}
	if run == nil { // SMB: на узле нечем спросить центр, проверен только ответ центра самому себе
		return nil
	}
	caURL := centerURL + "/api/v1/registration/ca"
	var cmd string
	if windows {
		cmd = "try{[Net.ServicePointManager]::SecurityProtocol=[Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12;" +
			"[Net.ServicePointManager]::ServerCertificateValidationCallback={$true};$q=[Net.WebRequest]::Create(" + psQuote(caURL) + ");$q.Timeout=8000;$q.ReadWriteTimeout=8000;" +
			"$p=$q.GetResponse();try{(New-Object IO.StreamReader($p.GetResponseStream())).ReadToEnd()}finally{$p.Close()}}" +
			"catch{$x=$_.Exception;while($x.InnerException){$x=$x.InnerException};if($x -is [Net.WebException] -and $x.Response){'HTTPERR'}else{'NOCONN'}}" +
			"finally{[Net.ServicePointManager]::ServerCertificateValidationCallback=$null}"
	} else {
		tcp := "exec 3<>/dev/tcp/" + host + "/" + port
		cmd = "u=" + shellQuote(caURL) + "; if command -v curl >/dev/null 2>&1; then curl -sk --connect-timeout 5 --max-time 8 --max-filesize 65536 \"$u\" || echo NOCONN; " +
			"elif command -v wget >/dev/null 2>&1; then wget -q -T 8 -t 1 --no-check-certificate -O - \"$u\" || echo NOCONN; " +
			"elif timeout 8 bash -c " + shellQuote(tcp) + " 2>/dev/null; then echo TCPOK; else echo NOCONN; fi"
	}
	out, e := run(cmd)
	if e != nil {
		return fail{"check", problemCenterUnreachable}
	}
	if p := centerAnswer(out, fingerprint); p != "" {
		return fail{"check", p}
	}
	return nil
}

// centerAnswer — код проблемы по ответу /api/v1/registration/ca с узла ("" — центр с этим отпечатком; TCPOK —
// на узле нет curl/wget, проверено только соединение).
func centerAnswer(out, fingerprint string) string {
	out = strings.TrimSpace(out)
	if out == "TCPOK" {
		return ""
	}
	var body struct {
		PEM string `json:"ca_pem"`
	}
	if json.Unmarshal([]byte(out), &body) != nil || body.PEM == "" {
		if out == "" || strings.HasSuffix(out, "NOCONN") {
			return problemCenterUnreachable
		}
		return problemCenterMismatch // ответил не центр (страница прокси, ошибка HTTP)
	}
	block, _ := pem.Decode([]byte(body.PEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return problemCenterMismatch
	}
	ca, e := x509.ParseCertificate(block.Bytes)
	if e != nil {
		return problemCenterMismatch
	}
	sum := sha256.Sum256(ca.Raw)
	if hex.EncodeToString(sum[:]) != strings.ToLower(fingerprint) {
		return problemCenterMismatch
	}
	return ""
}

// ProbeCenterFrom — проверка с центра: problem только при подмене (сервер по адресу не выпущен УЦ центра или УЦ
// другой); недоступность с самого центра не мешает (решает проверка с узла). fetch — enrollpin.FetchPinnedCA.
func ProbeCenterFrom(fetch func(ctx context.Context, base, fp string) error, unreachable func(error) bool) func(context.Context, string, string) string {
	return func(ctx context.Context, base, fp string) string {
		e := fetch(ctx, base, fp)
		if e == nil || unreachable(e) {
			return ""
		}
		return problemCenterMismatch
	}
}
