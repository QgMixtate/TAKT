package collector

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C58.04: наблюдение «Взять в учёт» — по контракту C03 (origin collector, запись discovered:…), identity по PTR,
// без PTR — раздел недоступен; кривой элемент от центра — отказ.
func TestTakeObservationMatchesC03(t *testing.T) {
	v, e := wire.New()
	if e != nil {
		t.Fatal(e)
	}
	_, priv, _ := ed25519.GenerateKey(nil)
	c := &Collector{signing: priv, wire: v}
	c.Claims.Tenant, c.Claims.Source, c.Claims.Generation, c.Claims.KeyID = identifier.New(), identifier.New(), identifier.New(), identifier.New()
	network, site, scope := identifier.New(), identifier.New(), identifier.New()
	ptr, mac := "printer-3.lab", "aa:bb:cc:dd:ee:03"
	for _, item := range []takeItem{
		{Network: network, IP: "10.0.0.7", Prefix: 24, MAC: &mac, PTR: &ptr, Site: site, Scope: scope, LocalID: "discovered:" + network + ":10.0.0.7"},
		{Network: network, IP: "10.0.0.8", Prefix: 24, Site: site, Scope: scope, LocalID: "discovered:" + network + ":10.0.0.8"},
	} {
		o, e := c.takeObservation(item, time.Now(), uint64(time.Now().UnixNano()))
		if e != nil {
			t.Fatal(e)
		}
		payload, _ := json.Marshal(o)
		canonical, _ := wire.Canonical(payload)
		sum := sha256.Sum256(canonical)
		signed, _ := json.Marshal(contracts.SignedObservation{Payload: payload, Digest: hex.EncodeToString(sum[:]), KeyID: c.Claims.KeyID,
			Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, append([]byte("SURVEYSCAN-OBSERVATION-V1\n"), canonical...)))})
		if _, _, _, e = v.Observation(signed); e != nil {
			t.Fatalf("observation %s violates C03: %v\n%s", item.IP, e, payload)
		}
		if o.Origin.SourceKind != "collector" || (item.PTR == nil) != (o.Sections[0].Status == "unavailable") {
			t.Fatalf("observation %+v", o)
		}
	}
	if _, e := c.takeObservation(takeItem{Network: network, IP: "10.0.0.9", Prefix: 24, Site: site, Scope: scope, LocalID: "discovered:other:10.0.0.9"}, time.Now(), 1); e == nil {
		t.Fatal("local id not matching the item accepted")
	}
}
