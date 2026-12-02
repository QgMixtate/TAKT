package collector

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// metricsRelay — C55.01: POST /api/v1/machine/metrics от агента площадки. Как heartbeat: collector проверяет, что пакет
// подписан ключом сертификата агента и относится к его источнику, и пересылает центру без изменений (центр проверяет
// подпись повторно). Ничего не хранит: при недоступности центра пакет копит агент.
func (c *Collector) metricsRelay(w http.ResponseWriter, r *http.Request) {
	claims, e := c.peer(r)
	if e != nil {
		failure(w, 401, "AUTHENTICATION_REQUIRED")
		return
	}
	raw, e := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
	var signed contracts.SignedMetricsBatch
	var b contracts.MetricsBatch
	if e != nil || json.Unmarshal(raw, &signed) != nil || json.Unmarshal(signed.Payload, &b) != nil || b.Check(time.Now()) != nil {
		failure(w, 422, "SCHEMA_INVALID")
		return
	}
	if b.Tenant != claims.Tenant || b.Origin.SourceID != claims.Source || b.Origin.GenerationID != claims.Generation || signed.KeyID != claims.KeyID {
		failure(w, 403, "FORBIDDEN")
		return
	}
	canonical, e := wire.Canonical(signed.Payload)
	sum := sha256.Sum256(canonical)
	sig, decode := base64.RawURLEncoding.Strict().DecodeString(signed.Signature)
	if e != nil || decode != nil || hex.EncodeToString(sum[:]) != signed.Digest || !ed25519.Verify(claims.SigningPublic, append([]byte(contracts.MetricsSignaturePrefix), canonical...), sig) {
		failure(w, 422, "SIGNATURE_INVALID")
		return
	}
	status, body, e := c.post(r.Context(), "/api/v1/machine/metrics", raw, "")
	if e != nil {
		failure(w, 503, "CENTER_UNAVAILABLE")
		return
	}
	if status == 200 {
		var res contracts.MetricsResult
		if json.Unmarshal(body, &res) != nil || res.BatchID != b.BatchID {
			failure(w, 503, "INVALID_CENTER_RESPONSE")
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}
