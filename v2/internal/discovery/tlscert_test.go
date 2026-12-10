package discovery

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"
)

func TestGrabCertsSelfSigned(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "crm.corp.local"}, DNSNames: []string{"crm.corp.local", "crm"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(12 * 24 * time.Hour)}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	l, e := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			go func() { _ = c.(*tls.Conn).Handshake(); c.Close() }()
		}
	}()
	port, _ := strconv.Atoi(l.Addr().(*net.TCPAddr).AddrPort().String()[len("127.0.0.1:"):])
	ok := TLSTarget{IP: netip.MustParseAddr("127.0.0.1"), Port: port}
	closed := TLSTarget{IP: netip.MustParseAddr("127.0.0.1"), Port: 1}
	got := GrabCerts(context.Background(), []TLSTarget{ok, closed}, 4, 2*time.Second)
	c, found := got[ok]
	if !found || len(got) != 1 {
		t.Fatalf("grab %+v", got)
	}
	if c.Subject != "crm.corp.local" || len(c.Names) != 3 || c.Names[2] != "127.0.0.1" || !c.SelfSigned || c.Key != "ECDSA P-256" || c.SigHash != "SHA-256" || len(c.SHA256) != 64 || c.Port != port {
		t.Fatalf("describe %+v", c)
	}
	if clip("a\nb\x00c", 2) != "ab" {
		t.Fatal("clip")
	}
}
