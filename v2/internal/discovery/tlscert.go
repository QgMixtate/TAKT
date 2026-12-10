package discovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// C58.08 (итоговый макет 32 «Обнаружение → Сертификаты»): при обнаружении collector читает сертификат сервера на
// открытых TLS-портах найденного узла. Только рукопожатие TLS без проверки цепочки (нужен сам сертификат, в том
// числе просроченный и самоподписанный); ничего, кроме ClientHello, узлу не отправляется, данные не читаются.

// TLSPorts — порты, на которых читается сертификат (из открытых при обследовании).
var TLSPorts = []int{443, 636, 5986, 8443}

type TLSCert struct {
	Port       int       `json:"port"`
	SHA256     string    `json:"sha256"`  // отпечаток DER, 64 hex строчными
	Subject    string    `json:"subject"` // CN, иначе первое имя из SAN
	Names      []string  `json:"names"`   // DNS- и IP-имена SAN (до 32)
	Issuer     string    `json:"issuer"`  // CN или O издателя
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	Key        string    `json:"key"`      // RSA 2048 | ECDSA P-256 | Ed25519
	SigHash    string    `json:"sig_hash"` // SHA-256 | SHA-1 | …
	SelfSigned bool      `json:"self_signed"`
}

type TLSTarget struct {
	IP   netip.Addr
	Port int
	SNI  string // имя по обратному DNS — для серверов, отдающих сертификат по имени
}

// tlsDial — подменяется в тестах.
var tlsDial = func(ctx context.Context, addr string, cfg *tls.Config) (*tls.Conn, error) {
	d := tls.Dialer{Config: cfg}
	c, e := d.DialContext(ctx, "tcp", addr)
	if e != nil {
		return nil, e
	}
	return c.(*tls.Conn), nil
}

// GrabCerts читает сертификаты целей (до concurrency параллельно, timeout на каждую); недоступные — пропускаются.
func GrabCerts(ctx context.Context, targets []TLSTarget, concurrency int, timeout time.Duration) map[TLSTarget]TLSCert {
	out := map[TLSTarget]TLSCert{}
	var mu sync.Mutex
	sem := make(chan struct{}, max(1, concurrency))
	var wg sync.WaitGroup
	for _, t := range targets {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(t TLSTarget) {
			defer wg.Done()
			defer func() { <-sem }()
			c, ok := grab(ctx, t, timeout)
			if ok {
				mu.Lock()
				out[t] = c
				mu.Unlock()
			}
		}(t)
	}
	wg.Wait()
	return out
}

func grab(ctx context.Context, t TLSTarget, timeout time.Duration) (TLSCert, bool) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10} // #nosec G402 — читаем сертификат, а не доверяем ему
	if t.SNI != "" {
		cfg.ServerName = t.SNI
	}
	conn, e := tlsDial(ctx, net.JoinHostPort(t.IP.String(), strconv.Itoa(t.Port)), cfg)
	if e != nil {
		return TLSCert{}, false
	}
	defer conn.Close()
	certs := conn.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return TLSCert{}, false
	}
	return Describe(certs[0], t.Port), true
}

// Describe — сведения о сертификате для отчёта collector (ограничения — как в контракте c51-discovery).
func Describe(c *x509.Certificate, port int) TLSCert {
	sum := sha256.Sum256(c.Raw)
	out := TLSCert{Port: port, SHA256: hex.EncodeToString(sum[:]), Issuer: clip(firstNonEmpty(c.Issuer.CommonName, strings.Join(c.Issuer.Organization, ", ")), 256),
		NotBefore: c.NotBefore.UTC().Truncate(time.Second), NotAfter: c.NotAfter.UTC().Truncate(time.Second), Key: keyName(c), SigHash: sigHash(c.SignatureAlgorithm), Names: []string{}}
	for _, n := range c.DNSNames {
		if len(out.Names) < 32 && n != "" {
			out.Names = append(out.Names, clip(n, 253))
		}
	}
	for _, ip := range c.IPAddresses {
		if len(out.Names) < 32 {
			out.Names = append(out.Names, ip.String())
		}
	}
	out.Subject = clip(c.Subject.CommonName, 256)
	if out.Subject == "" && len(out.Names) > 0 {
		out.Subject = out.Names[0]
	}
	out.SelfSigned = c.Subject.String() == c.Issuer.String() && c.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil // своей подписью; CheckSignatureFrom требует признак УЦ
	return out
}

func keyName(c *x509.Certificate) string {
	switch k := c.PublicKey.(type) {
	case *rsa.PublicKey:
		return "RSA " + strconv.Itoa(k.N.BitLen())
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case ed25519.PublicKey:
		return "Ed25519"
	}
	return c.PublicKeyAlgorithm.String()
}

func sigHash(a x509.SignatureAlgorithm) string {
	switch a {
	case x509.SHA256WithRSA, x509.ECDSAWithSHA256, x509.SHA256WithRSAPSS:
		return "SHA-256"
	case x509.SHA384WithRSA, x509.ECDSAWithSHA384, x509.SHA384WithRSAPSS:
		return "SHA-384"
	case x509.SHA512WithRSA, x509.ECDSAWithSHA512, x509.SHA512WithRSAPSS:
		return "SHA-512"
	case x509.SHA1WithRSA, x509.ECDSAWithSHA1:
		return "SHA-1"
	case x509.MD5WithRSA:
		return "MD5"
	case x509.PureEd25519:
		return "Ed25519"
	}
	return a.String()
}

func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	for len(s) > n {
		s = s[:len(s)-1]
	}
	return strings.ToValidUTF8(s, "")
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
