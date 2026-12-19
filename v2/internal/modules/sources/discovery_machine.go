package sources

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
	"github.com/jackc/pgx/v5"
)

// Машинный канал C51 (контракт contracts/c51-discovery.schema.json; C03 не меняется): collector по mTLS забирает
// задание и сдаёт результат, подписанный своим ключом подписи (как пульс C10), с префиксом домена подписи.
const DiscoverySignaturePrefix = "SURVEYSCAN-DISCOVERY-V1\n"

type DiscoveryResult struct {
	Major      int         `json:"major"`
	ResultID   string      `json:"result_id"`
	Tenant     string      `json:"tenant_id"`
	Source     string      `json:"source_id"`
	Generation string      `json:"generation_id"`
	Run        string      `json:"run_id"`
	StartedAt  time.Time   `json:"started_at"`
	FinishedAt time.Time   `json:"finished_at"`
	Addresses  int         `json:"addresses"`
	Hosts      []FoundHost `json:"hosts"`
	Errors     []string    `json:"errors"`
}

type SignedDiscoveryResult struct {
	Payload   json.RawMessage `json:"payload"`
	Digest    string          `json:"payload_sha256"`
	KeyID     string          `json:"key_id"`
	Signature string          `json:"signature"`
}

// Strict — строгий разбор JSON машинного канала C51 (неизвестные поля — отказ).
func Strict(raw []byte, into any) error { return strict(raw, into) }

func strict(raw []byte, into any) error {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(into); e != nil {
		return domain.Invalid
	}
	if d.More() {
		return domain.Invalid
	}
	return nil
}

func (s *MachineService) collectorActor(ctx context.Context, tx pgx.Tx, fp string) (MachineActor, error) {
	actor, e := s.PeerFingerprint(ctx, tx, fp)
	if e != nil {
		return actor, e
	}
	if actor.Kind != "collector" {
		return actor, domain.Unauthorized
	}
	return actor, nil
}

// DiscoveryJob выдаёт collector следующее обследование его подсетей (nil — заданий нет).
func (s *MachineService) DiscoveryJob(ctx context.Context, fp string) (*DiscoveryJob, error) {
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return nil, e
	}
	job, e := Store{}.ClaimDiscovery(ctx, tx, actor.Tenant, actor.Source)
	if e != nil {
		return nil, e
	}
	return job, tx.Commit(ctx)
}

// DiscoveryProgressReport — ход прохода (макет 63): не подписывается (только сведения для экрана, mTLS collector).
type DiscoveryProgressReport struct {
	Run       string   `json:"run_id"`
	Addresses int      `json:"addresses"`
	Done      int      `json:"done"`
	Found     []string `json:"found"`
}

// DiscoveryProgress принимает ход прохода; ответ cancel=true — запуск уже не идёт, collector прекращает проход.
func (s *MachineService) DiscoveryProgress(ctx context.Context, fp string, raw []byte) (map[string]bool, error) {
	var p DiscoveryProgressReport
	if e := strict(raw, &p); e != nil || !identifier.Valid(p.Run) || p.Addresses < 0 || p.Addresses > 1024 || p.Done < 0 || p.Done > p.Addresses || p.Found == nil || len(p.Found) > p.Addresses {
		return nil, domain.Invalid
	}
	for _, ip := range p.Found {
		if a, e := netip.ParseAddr(ip); e != nil || !a.Is4() {
			return nil, domain.Invalid
		}
	}
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return nil, e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return nil, e
	}
	state, e := Store{}.DiscoveryProgress(ctx, tx, actor.Tenant, actor.Source, p.Run, p.Addresses, p.Done, p.Found)
	if e != nil {
		return nil, e
	}
	return map[string]bool{"cancel": state != "running"}, tx.Commit(ctx)
}

// SubmitDiscovery проверяет подпись результата ключом collector и принимает его.
func (s *MachineService) SubmitDiscovery(ctx context.Context, fp string, raw []byte) (DiscoveryOutcome, error) {
	var out DiscoveryOutcome
	var signed SignedDiscoveryResult
	if e := strict(raw, &signed); e != nil {
		return out, e
	}
	var r DiscoveryResult
	if e := strict(signed.Payload, &r); e != nil || r.Major != 1 || !identifier.Valid(r.ResultID) || !identifier.Valid(r.Run) || r.FinishedAt.Before(r.StartedAt) {
		return out, domain.Invalid
	}
	canonical, e := wire.Canonical(signed.Payload)
	if e != nil {
		return out, domain.Invalid
	}
	sum := sha256.Sum256(canonical)
	if signed.Digest != hex.EncodeToString(sum[:]) {
		return out, domain.Invalid
	}
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return out, e
	}
	if actor.Tenant != r.Tenant || actor.Source != r.Source || actor.Generation != r.Generation {
		return out, domain.Unauthorized
	}
	var public []byte
	e = tx.QueryRow(ctx, `SELECT public_key FROM sources.ingest_bindings WHERE tenant_id=$1 AND source_id=$2 AND generation_id=$3 AND key_id=$4 AND active LIMIT 1 FOR SHARE`, r.Tenant, r.Source, r.Generation, signed.KeyID).Scan(&public)
	if errors.Is(e, pgx.ErrNoRows) {
		return out, domain.Unauthorized
	}
	if e != nil {
		return out, e
	}
	signature, e := base64.RawURLEncoding.Strict().DecodeString(signed.Signature)
	if e != nil || len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, append([]byte(DiscoverySignaturePrefix), canonical...), signature) {
		return out, domain.Invalid
	}
	if out, e = (Store{}).CompleteDiscovery(ctx, tx, r.Tenant, r.Source, r.Run, r.Addresses, r.Hosts, r.Errors); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}

// PlatformSignaturePrefix — домен подписи снимка платформы C57 (contracts/c57-platform.schema.json; C03 не меняется).
const PlatformSignaturePrefix = contracts.PlatformSignaturePrefix

// VerifyPlatformSnapshot проверяет снимок платформы, подписанный ключом collector, в транзакции вызывающего: сумму,
// подпись и что collector отправляет от своего имени. Возвращает полезную нагрузку для разбора модулем cmdb.
func (s *MachineService) VerifyPlatformSnapshot(ctx context.Context, tx pgx.Tx, fp string, raw []byte) (json.RawMessage, MachineActor, error) {
	return s.verifyCollectorSigned(ctx, tx, fp, raw, PlatformSignaturePrefix)
}

// VerifyProbeBatch — C55.02 ч. 3: пакет проверок доступности, подписанный ключом collector (свой префикс домена).
func (s *MachineService) VerifyProbeBatch(ctx context.Context, tx pgx.Tx, fp string, raw []byte) (json.RawMessage, MachineActor, error) {
	return s.verifyCollectorSigned(ctx, tx, fp, raw, contracts.ProbesSignaturePrefix)
}

// CollectorActor — личность collector по отпечатку mTLS (организация, площадка, источник).
func (s *MachineService) CollectorActor(ctx context.Context, tx pgx.Tx, fp string) (MachineActor, error) {
	return s.collectorActor(ctx, tx, fp)
}

// verifyCollectorSigned — подписанный пакет collector: дайджест канонического JSON, личность — отправитель mTLS, ключ —
// активный ingest_binding collector, подпись Ed25519 над prefix + canonical.
func (s *MachineService) verifyCollectorSigned(ctx context.Context, tx pgx.Tx, fp string, raw []byte, prefix string) (json.RawMessage, MachineActor, error) {
	var signed SignedDiscoveryResult
	if e := strict(raw, &signed); e != nil {
		return nil, MachineActor{}, e
	}
	var head struct {
		Tenant     string `json:"tenant_id"`
		Source     string `json:"source_id"`
		Generation string `json:"generation_id"`
	}
	if e := json.Unmarshal(signed.Payload, &head); e != nil || !identifier.Valid(head.Tenant) || !identifier.Valid(head.Source) || !identifier.Valid(head.Generation) {
		return nil, MachineActor{}, domain.Invalid
	}
	canonical, e := wire.Canonical(signed.Payload)
	if e != nil {
		return nil, MachineActor{}, domain.Invalid
	}
	sum := sha256.Sum256(canonical)
	if signed.Digest != hex.EncodeToString(sum[:]) {
		return nil, MachineActor{}, domain.Invalid
	}
	actor, e := s.collectorActor(ctx, tx, fp)
	if e != nil {
		return nil, actor, e
	}
	if actor.Tenant != head.Tenant || actor.Source != head.Source || actor.Generation != head.Generation {
		return nil, actor, domain.Unauthorized
	}
	var public []byte
	e = tx.QueryRow(ctx, `SELECT public_key FROM sources.ingest_bindings WHERE tenant_id=$1 AND source_id=$2 AND generation_id=$3 AND key_id=$4 AND active LIMIT 1 FOR SHARE`, head.Tenant, head.Source, head.Generation, signed.KeyID).Scan(&public)
	if errors.Is(e, pgx.ErrNoRows) {
		return nil, actor, domain.Unauthorized
	}
	if e != nil {
		return nil, actor, e
	}
	signature, e := base64.RawURLEncoding.Strict().DecodeString(signed.Signature)
	if e != nil || len(public) != ed25519.PublicKeySize || !ed25519.Verify(public, append([]byte(prefix), canonical...), signature) {
		return nil, actor, domain.Invalid
	}
	return signed.Payload, actor, nil
}

// SubmitNetworks — C58.02: отчёт сетей collector (домен подписи SURVEYSCAN-NETWORKS-V1, c58-networks): подпись ключом
// collector, отправитель — он сам по mTLS; сети раскладываются на сегменты его площадки и предложения.
func (s *MachineService) SubmitNetworks(ctx context.Context, fp string, raw []byte, now time.Time) (contracts.NetworksResult, error) {
	var out contracts.NetworksResult
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return out, e
	}
	defer tx.Rollback(ctx)
	payload, actor, e := s.verifyCollectorSigned(ctx, tx, fp, raw, contracts.NetworksSignaturePrefix)
	if e != nil {
		return out, e
	}
	var r contracts.NetworksReport
	if e = strict(payload, &r); e != nil || r.Check(now) != nil {
		return out, domain.Invalid
	}
	if out, e = (Store{}).ApplyNetworksReport(ctx, tx, actor.Tenant, actor.Source, actor.Site, r, now); e != nil {
		return out, e
	}
	return out, tx.Commit(ctx)
}
