package app

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"
)

// №188: машинный адрес центра — public_url или адрес из сертификата сервера и порт listen.
func TestCenterPublicURL(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("10.170.108.20")}, DNSNames: []string{"localhost", "center.awm.local"}}
	der, e := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if e != nil {
		t.Fatal(e)
	}
	dnsOnly := *tpl
	dnsOnly.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	der2, _ := x509.CreateCertificate(rand.Reader, &dnsOnly, &dnsOnly, &k.PublicKey, k)
	for _, tc := range []struct {
		public, listen string
		der            []byte
		want           string
		bad            bool
	}{
		{"", "0.0.0.0:39345", der, "https://10.170.108.20:39345", false},
		{"", ":39345", der2, "https://center.awm.local:39345", false},
		{"https://center.example:8443/", "0.0.0.0:39345", der, "https://center.example:8443", false},
		{"", "bad", der, "", false},
		{"http://center.example", ":1", der, "", true},
		{"https://center.example/api", ":1", der, "", true},
	} {
		got, e := CenterPublicURL(tc.public, tc.listen, tc.der)
		if (e != nil) != tc.bad || got != tc.want {
			t.Fatalf("%+v: %q %v", tc, got, e)
		}
	}
}
