package sources

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/machinecred"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
	"github.com/jackc/pgx/v5"
)

// ReissueMachine — перевыпуск сертификата коллектора или агента (№168) из локальной консоли центра (без mTLS): подпись запроса
// долговременным ключом подписи источника (зарегистрированным в центре), источник активен, generation текущая,
// запрос свежий (≤ 24 ч). Новый сертификат — с теми же source_id, generation и collector_id: цели сбора, агенты и
// сегменты остаются на коллекторе. Повтор того же запроса возвращает тот же результат. Аудит —
// source.certificate_reissued от имени консоли.
func (s *MachineService) ReissueMachine(ctx context.Context, raw []byte, actor string) (contracts.EnrollmentResult, error) {
	var out contracts.EnrollmentResult
	p, req, canonical, e := machinecred.ParseReissue(raw)
	if e != nil {
		return out, domain.Invalid
	}
	now := time.Now()
	if p.Created.After(now.Add(10*time.Minute)) || now.Sub(p.Created) > machinecred.ReissueMaxAge {
		return out, domain.Conflict // запрос устарел — подготовить заново на хосте коллектора
	}
	csr, _, e := pki.ParseCSR(p.CSR)
	if e != nil {
		return out, domain.Invalid
	}
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	var state, generation, kind string
	e = tx.QueryRow(ctx, "SELECT state,generation_id::text,source_kind FROM sources.sources WHERE tenant_id=$1 AND source_id=$2 FOR UPDATE", p.Tenant, p.Origin.SourceID).Scan(&state, &generation, &kind)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, domain.NotFound
	}
	if e != nil {
		return out, e
	}
	if state != "active" || kind != p.Origin.SourceKind || generation != p.Origin.GenerationID {
		return out, domain.Unauthorized
	}
	var public []byte
	e = tx.QueryRow(ctx, `SELECT public_key FROM sources.ingest_bindings WHERE tenant_id=$1 AND source_id=$2 AND generation_id=$3 AND key_id=$4 AND active LIMIT 1 FOR SHARE`,
		p.Tenant, p.Origin.SourceID, p.Origin.GenerationID, req.KeyID).Scan(&public)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, domain.Unauthorized
	}
	if e != nil {
		return out, e
	}
	sig, e := base64.RawURLEncoding.Strict().DecodeString(req.Signature)
	if e != nil || len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, append([]byte(machinecred.ReissuePrefix), canonical...), sig) {
		return out, domain.Unauthorized
	}
	// повтор: тот же запрос — тот же результат (таблица квитанций продления; идентификатор запроса уникален)
	var priorDigest string
	var result []byte
	e = tx.QueryRow(ctx, `SELECT digest,result FROM sources.renewal_receipts WHERE tenant_id=$1 AND renewal_id=$2`, p.Tenant, p.ID).Scan(&priorDigest, &result)
	if e == nil {
		if priorDigest != req.Digest {
			return out, domain.Conflict
		}
		return out, json.Unmarshal(result, &out)
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return out, e
	}
	claims := pki.Claims{Tenant: p.Tenant, Source: p.Origin.SourceID, Generation: p.Origin.GenerationID, Kind: kind, KeyID: req.KeyID, SigningPublic: public, CenterKeyID: s.CenterKeyID}
	if claims.CenterPublic, e = base64.RawURLEncoding.Strict().DecodeString(s.CenterPublicKey); e != nil {
		return out, domain.Invalid
	}
	if kind == "agent" {
		// №168: агент остаётся привязан к своему коллектору
		e = tx.QueryRow(ctx, "SELECT collector_id::text FROM sources.agents WHERE tenant_id=$1 AND source_id=$2", claims.Tenant, claims.Source).Scan(&claims.Collector)
	} else {
		e = tx.QueryRow(ctx, "SELECT collector_id::text FROM sources.collectors WHERE tenant_id=$1 AND source_id=$2", claims.Tenant, claims.Source).Scan(&claims.Collector)
	}
	if e != nil {
		return out, e
	}
	issued, e := s.Issuer.Issue(ctx, csr, claims)
	if e != nil {
		return out, e
	}
	out = contracts.EnrollmentResult{SourceID: claims.Source, GenerationID: claims.Generation, Chain: issued.PEM, Expires: issued.Leaf.NotAfter.UTC(), KeyID: req.KeyID, CenterKeyID: s.CenterKeyID, CenterPublicKey: s.CenterPublicKey}
	if result, e = json.Marshal(out); e != nil {
		return out, e
	}
	if e = s.Wire.Validate("EnrollmentResult", result); e != nil {
		return out, e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO sources.machine_identities(fingerprint,tenant_id,source_id,generation_id,expires_at) VALUES($1,$2,$3,$4,$5)`,
		pki.Fingerprint(issued.Leaf), claims.Tenant, claims.Source, claims.Generation, out.Expires); e != nil {
		return out, e
	}
	if _, e = tx.Exec(ctx, `INSERT INTO sources.renewal_receipts(tenant_id,renewal_id,source_id,generation_id,digest,key_id,result) VALUES($1,$2,$3,$4,$5,$6,$7)`,
		claims.Tenant, p.ID, claims.Source, claims.Generation, req.Digest, req.KeyID, result); e != nil {
		return out, e
	}
	if e = s.Audit.Record(ctx, tx, claims.Tenant, actor, "source.certificate_reissued", "source", claims.Source); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}
