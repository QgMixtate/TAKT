package sources

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
	"github.com/jackc/pgx/v5"
)

// VerifyMetricsBatch — C55.01: пакет метрик агента (contracts/c55-metrics.schema.json). Агент шлёт напрямую или через
// collector своей площадки; право источника — как у heartbeat (heartbeatOrigin), подпись — его активным ключом
// ingest_bindings с префиксом contracts.MetricsSignaturePrefix. Метрики не идут в C03 и не меняют реестр.
func (s *MachineService) VerifyMetricsBatch(ctx context.Context, tx pgx.Tx, fp string, raw []byte, now time.Time) (contracts.MetricsBatch, error) {
	var signed contracts.SignedMetricsBatch
	var b contracts.MetricsBatch
	if e := strict(raw, &signed); e != nil || len(signed.Payload) == 0 {
		return b, domain.Invalid
	}
	if e := strict(signed.Payload, &b); e != nil {
		return b, e
	}
	if b.Check(now) != nil {
		return b, domain.Invalid
	}
	canonical, e := wire.Canonical(signed.Payload)
	if e != nil {
		return b, domain.Invalid
	}
	sum := sha256.Sum256(canonical)
	if signed.Digest != hex.EncodeToString(sum[:]) {
		return b, domain.Invalid
	}
	o, e := s.heartbeatOrigin(ctx, tx, fp, b.Tenant, b.Origin.SourceID)
	if e != nil {
		return b, e
	}
	if o.Origin.SourceKind != "agent" || o.Origin.GenerationID != b.Origin.GenerationID {
		return b, domain.Unauthorized
	}
	var public []byte
	e = tx.QueryRow(ctx, `SELECT public_key FROM sources.ingest_bindings WHERE tenant_id=$1 AND source_id=$2 AND generation_id=$3 AND key_id=$4 AND active LIMIT 1 FOR SHARE`, b.Tenant, b.Origin.SourceID, b.Origin.GenerationID, signed.KeyID).Scan(&public)
	if errors.Is(e, pgx.ErrNoRows) {
		return b, domain.Unauthorized
	}
	if e != nil {
		return b, e
	}
	signature, e := base64.RawURLEncoding.Strict().DecodeString(signed.Signature)
	if e != nil || len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, append([]byte(contracts.MetricsSignaturePrefix), canonical...), signature) {
		return b, domain.Invalid
	}
	return b, nil
}
