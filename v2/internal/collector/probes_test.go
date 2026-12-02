package collector

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// C55.02 ч. 3: проход проб — адреса центра, проверяются только они, пакет подписан ключом collector со своим префиксом.
func TestProbeOnceSignsResultsForCenterTargets(t *testing.T) {
	pub, key, _ := ed25519.GenerateKey(nil)
	asset1, asset2 := identifier.New(), identifier.New()
	var got contracts.ProbeBatch
	var sig []byte
	var canonical []byte
	center := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/machine/probe-targets":
			_, _ = w.Write([]byte(`{"interval_seconds":60,"items":[{"asset_uid":"` + asset1 + `","address":"192.0.2.10"},{"asset_uid":"` + asset2 + `","address":"192.0.2.11"},{"asset_uid":"x","address":"not-an-ip"}]}`))
		case "/api/v1/machine/probe-results":
			raw, _ := io.ReadAll(r.Body)
			var env struct {
				Payload   json.RawMessage `json:"payload"`
				Signature string          `json:"signature"`
			}
			_ = json.Unmarshal(raw, &env)
			_ = json.Unmarshal(env.Payload, &got)
			canonical, _ = wire.Canonical(env.Payload)
			sig, _ = base64.RawURLEncoding.DecodeString(env.Signature)
			_, _ = w.Write([]byte(`{"batch_id":"` + got.BatchID + `","accepted":2}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer center.Close()
	c := &Collector{signing: key, client: center.Client(), Config: Config{CenterURL: center.URL}, Claims: pki.Claims{Tenant: identifier.New(), Source: identifier.New(), Generation: identifier.New(), KeyID: "k1"}}
	var probed []netip.Addr
	n, err := c.probeOnce(context.Background(), func(_ context.Context, addrs []netip.Addr) map[netip.Addr]string {
		probed = addrs
		return map[netip.Addr]string{netip.MustParseAddr("192.0.2.10"): "tcp"}
	})
	if err != nil || n != 2 || len(probed) != 2 {
		t.Fatalf("probe once: n=%d probed=%v err=%v", n, probed, err)
	}
	if got.Check(time.Now()) != nil || got.Results[0].Method != "tcp" || !got.Results[0].Reachable || got.Results[1].Reachable || got.Results[1].Method != "none" {
		t.Fatalf("batch %+v", got)
	}
	if !ed25519.Verify(pub, append([]byte(contracts.ProbesSignaturePrefix), canonical...), sig) {
		t.Fatal("results must be signed with the probes domain prefix")
	}
}
