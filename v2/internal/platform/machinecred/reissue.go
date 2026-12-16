package machinecred

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"path/filepath"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// Перевыпуск сертификата коллектора без сети (ISSUES стенда 10.12: коллектор, простоявший дольше срока сертификата
// 24 ч, не восстанавливался — продление возможно только по mTLS с действующим сертификатом). Коллектор на своём хосте
// готовит запрос: новый ключ TLS и CSR, подписанные долговременным ключом подписи источника (тем же, что подписывает
// данные; его открытая часть зарегистрирована в центре). Администратор переносит файл на хост центра, консоль центра
// проверяет подпись по ключу этого source_id и выпускает сертификат с теми же source_id, generation и collector_id
// (цели сбора и агенты остаются привязаны). Результат переносится обратно и устанавливается коллектором. В файлах
// нет секретов: закрытый ключ TLS остаётся в каталоге учётных данных коллектора.

// ReissuePrefix — домен подписи запроса перевыпуска (не совпадает с продлением и данными). №168: тот же формат и домен
// у агента (agent-rs `reissue-request`), вид источника — в origin.source_kind подписанного запроса.
const ReissuePrefix = "SURVEYSCAN-COLLECTOR-REISSUE-V1\n"

// ReissueMaxAge — запрос действует сутки с момента подготовки.
const ReissueMaxAge = 24 * time.Hour

type ReissuePayload struct {
	Version contracts.Version `json:"schema_version"`
	ID      string            `json:"reissue_id"`
	Tenant  string            `json:"tenant_id"`
	Origin  contracts.Origin  `json:"origin"`
	CSR     string            `json:"csr_pem"`
	Created time.Time         `json:"created_at"`
	Expired time.Time         `json:"certificate_expires_at"` // срок прежнего сертификата (для журнала и аудита)
}

type ReissueRequest struct {
	Payload   json.RawMessage `json:"payload"`
	Digest    string          `json:"payload_sha256"`
	KeyID     string          `json:"key_id"`
	Signature string          `json:"signature"`
}

type reissuePending struct {
	Request ReissueRequest `json:"request"`
	Private string         `json:"private_key_pem"`
}

const reissueFile = "reissue.pending.json"

// ReissueRequest — запрос перевыпуска (повторный вызов возвращает тот же запрос, пока он не применён и не устарел).
// expired — срок действующего сертификата коллектора.
func (c *Engine) ReissueRequest(expired time.Time) ([]byte, error) {
	if len(c.Signing) != ed25519.PrivateKeySize || c.Claims.Source == "" {
		return nil, errors.New("reissue identity configuration unavailable")
	}
	path := filepath.Join(c.Directory, reissueFile)
	var pending reissuePending
	exists, e := ReadOptional(path, &pending)
	if e != nil {
		return nil, e
	}
	if exists {
		var p ReissuePayload
		if json.Unmarshal(pending.Request.Payload, &p) == nil && time.Since(p.Created) < ReissueMaxAge-time.Hour {
			return json.Marshal(pending.Request)
		}
	}
	_, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		return nil, e
	}
	csr, e := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: c.Claims.Source}}, key)
	if e != nil {
		return nil, e
	}
	private, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return nil, e
	}
	payload := ReissuePayload{Version: contracts.Version{Major: 1}, ID: identifier.New(), Tenant: c.Claims.Tenant,
		Origin:  contracts.Origin{SourceID: c.Claims.Source, SourceKind: c.Claims.Kind, GenerationID: c.Claims.Generation},
		CSR:     string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})),
		Created: time.Now().UTC().Truncate(time.Second), Expired: expired.UTC()}
	raw, _ := json.Marshal(payload)
	canonical, e := wire.Canonical(raw)
	if e != nil {
		return nil, e
	}
	digest := sha256.Sum256(canonical)
	pending = reissuePending{Request: ReissueRequest{Payload: raw, Digest: hex.EncodeToString(digest[:]), KeyID: c.Claims.KeyID,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(c.Signing, append([]byte(ReissuePrefix), canonical...)))},
		Private: string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}))}
	if e = writeJSON(path, pending); e != nil {
		return nil, e
	}
	return json.Marshal(pending.Request)
}

// ReissueApply — проверка результата центра (цепочка до CA, те же source/generation/collector/ключ подписи, ключ TLS —
// из подготовленного запроса) и замена удостоверения одной атомарной записью.
func (c *Engine) ReissueApply(raw []byte) (contracts.EnrollmentResult, error) {
	var result contracts.EnrollmentResult
	if c.Wire == nil || c.Wire.Validate("EnrollmentResult", raw) != nil || json.Unmarshal(raw, &result) != nil {
		return result, errors.New("invalid reissue result")
	}
	path := filepath.Join(c.Directory, reissueFile)
	var pending reissuePending
	exists, e := ReadOptional(path, &pending)
	if e != nil {
		return result, e
	}
	if !exists {
		return result, errors.New("no prepared reissue request")
	}
	claims, e := pki.VerifyEnrollmentResult(result, c.Roots, c.Claims.Source, c.Signing.Public().(ed25519.PublicKey))
	if e != nil || claims.Generation != c.Claims.Generation || claims.Tenant != c.Claims.Tenant || claims.Kind != c.Claims.Kind || claims.Collector != c.Claims.Collector ||
		claims.KeyID != c.Claims.KeyID || claims.CenterKeyID != c.Claims.CenterKeyID || !ed25519.PublicKey(claims.CenterPublic).Equal(ed25519.PublicKey(c.Claims.CenterPublic)) {
		return result, errors.New("reissue identity binding invalid")
	}
	if _, e = tls.X509KeyPair([]byte(result.Chain), []byte(pending.Private)); e != nil {
		return result, errors.New("reissue TLS key mismatch")
	}
	if e = writeJSON(filepath.Join(c.Directory, "tls-identity.json"), Identity{Result: result, Private: pending.Private}); e != nil {
		return result, e
	}
	// прежнее незавершённое продление по сети больше не нужно: новый ключ уже установлен
	if e = clearRenewal(filepath.Join(c.Directory, "renewal.pending.json")); e != nil {
		return result, e
	}
	return result, clearRenewal(path)
}

// ParseReissue — разбор и проверка целостности запроса (центр); подпись проверяет вызывающий по ключу источника.
func ParseReissue(raw []byte) (ReissuePayload, ReissueRequest, []byte, error) {
	var req ReissueRequest
	var p ReissuePayload
	if len(raw) > 65536 || json.Unmarshal(raw, &req) != nil || len(req.Payload) == 0 || json.Unmarshal(req.Payload, &p) != nil {
		return p, req, nil, errors.New("invalid reissue request")
	}
	canonical, e := wire.Canonical(req.Payload)
	if e != nil {
		return p, req, nil, errors.New("invalid reissue request")
	}
	digest := sha256.Sum256(canonical)
	if hex.EncodeToString(digest[:]) != req.Digest || p.Version.Major != 1 || !identifier.Valid(p.ID) || !identifier.Valid(p.Tenant) || !identifier.Valid(p.Origin.SourceID) ||
		!identifier.Valid(p.Origin.GenerationID) || !identifier.Valid(req.KeyID) || (p.Origin.SourceKind != "collector" && p.Origin.SourceKind != "agent") {
		return p, req, nil, errors.New("invalid reissue request")
	}
	return p, req, canonical, nil
}
