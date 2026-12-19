package collector

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net/http"
	"testing"
	"time"
)

// №257: истёкший до 30 дней сертификат агента проходит TLS, но пускается только к продлению.
func TestAgentCertificateGrace(t *testing.T) {
	now := time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca"}, NotBefore: now.AddDate(-1, 0, 0), NotAfter: now.AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, _ := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	ca, _ := x509.ParseCertificate(caDER)
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	leaf := func(notAfter time.Time, signer *ecdsa.PrivateKey, parent *x509.Certificate) []byte {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(notAfter.Unix()), Subject: pkix.Name{CommonName: "agent"}, NotBefore: notAfter.Add(-24 * time.Hour), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, _ := x509.CreateCertificate(rand.Reader, tpl, parent, &k.PublicKey, signer)
		return der
	}
	c := &Collector{roots: roots, clock: func() time.Time { return now }}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for _, x := range []struct {
		name string
		der  []byte
		ok   bool
	}{
		{"valid", leaf(now.Add(time.Hour), caKey, ca), true},
		{"expired 2 days", leaf(now.AddDate(0, 0, -2), caKey, ca), true},
		{"expired 29 days", leaf(now.AddDate(0, 0, -29), caKey, ca), true},
		{"expired 31 days", leaf(now.AddDate(0, 0, -31), caKey, ca), false},
		{"foreign CA", leaf(now.Add(time.Hour), other, ca), false},
	} {
		if e := c.verifyAgent([][]byte{x.der}, nil); (e == nil) != x.ok {
			t.Fatalf("%s: verifyAgent=%v", x.name, e)
		}
	}
	if c.verifyAgent(nil, nil) != nil {
		t.Fatal("request without certificate must reach enrollment endpoints")
	}
	expired, _ := x509.ParseCertificate(leaf(now.AddDate(0, 0, -2), caKey, ca))
	r := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{expired}}}
	if _, e := c.peer(r); e == nil || e.Error() != "agent certificate expired" {
		t.Fatal("expired agent reached a regular endpoint", e)
	}
	if _, e := c.agentPeer(r, true); e != nil && e.Error() == "agent certificate expired" {
		t.Fatal("expired agent refused renewal", e)
	}
}
