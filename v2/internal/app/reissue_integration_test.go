//go:build integration

package app_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/QgMixtate/surveyscan/v2/contracts"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/domain"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/identifier"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/machinecred"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/pki"
	"github.com/QgMixtate/surveyscan/v2/internal/platform/wire"
)

// Стенд 10.12: коллектор, простоявший дольше срока сертификата (24 ч), не восстанавливался — продление только по
// mTLS с действующим сертификатом. Перевыпуск из консоли центра: запрос подписан ключом коллектора, сертификат — с
// тем же source_id, generation и collector_id; чужой ключ, устаревший запрос, отключённый источник — отказ; повтор
// того же запроса — тот же результат; аудит source.certificate_reissued.
func TestCollectorReissueKeepsSource(t *testing.T) {
	f := registrySetup(t)
	machine, authority := machineService(t, f)
	_, tlsKey, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "collector"}}, tlsKey)
	sum := sha256.Sum256(der)
	signPub, signKey, _ := ed25519.GenerateKey(rand.Reader)
	source := identifier.New()
	grant, e := machine.Grant(f.ctx, f.identity, contracts.EnrollmentGrantRequest{TenantID: tenant, SourceID: source, Kind: "collector", SiteID: siteID, TTL: 900,
		CSRHash: hex.EncodeToString(sum[:]), PublicKey: base64.RawURLEncoding.EncodeToString(signPub)})
	if e != nil {
		t.Fatal(e)
	}
	enrolled, e := machine.Enroll(f.ctx, grant.Token, contracts.EnrollmentRequest{GrantID: grant.ID, SourceID: source,
		CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})), PublicKey: base64.RawURLEncoding.EncodeToString(signPub)})
	if e != nil {
		t.Fatal(e)
	}
	roots := x509.NewCertPool()
	roots.AddCert(authority.Certificate)
	claims, e := pki.VerifyEnrollmentResult(enrolled, roots, source, signPub)
	if e != nil {
		t.Fatal(e)
	}
	dir := t.TempDir()
	engine := machinecred.Engine{Directory: dir, Claims: claims, Signing: signKey, Roots: roots, Wire: f.registry.Wire}
	raw, e := engine.ReissueRequest(enrolled.Expires)
	if e != nil {
		t.Fatal(e)
	}
	if again, _ := engine.ReissueRequest(enrolled.Expires); string(again) != string(raw) {
		t.Fatal("prepared request must be reused until applied")
	}
	pending, _ := os.ReadFile(filepath.Join(dir, "reissue.pending.json"))
	if len(pending) == 0 || string(raw) == string(pending) {
		t.Fatal("private TLS key stays in the credential directory, not in the request")
	}

	// чужой ключ подписи — отказ
	_, otherKey, _ := ed25519.GenerateKey(rand.Reader)
	forged := machinecred.Engine{Directory: t.TempDir(), Claims: claims, Signing: otherKey, Roots: roots, Wire: f.registry.Wire}
	bad, _ := forged.ReissueRequest(enrolled.Expires)
	if _, e = machine.ReissueMachine(f.ctx, bad, "console:test"); !errors.Is(e, domain.Unauthorized) {
		t.Fatalf("forged signature: %v", e)
	}

	result, e := machine.ReissueMachine(f.ctx, raw, "console:test")
	if e != nil {
		t.Fatal(e)
	}
	if result.SourceID != source || result.GenerationID != enrolled.GenerationID || result.KeyID != enrolled.KeyID {
		t.Fatalf("reissued identity %+v", result)
	}
	replay, e := machine.ReissueMachine(f.ctx, raw, "console:test")
	if e != nil || replay.Chain != result.Chain {
		t.Fatal("replay must return the same result", e)
	}
	body, _ := json.Marshal(result)
	if _, e = engine.ReissueApply(body); e != nil {
		t.Fatal(e)
	}
	var identity machinecred.Identity
	if ok, e := machinecred.ReadOptional(filepath.Join(dir, "tls-identity.json"), &identity); !ok || e != nil || identity.Result.Chain != result.Chain {
		t.Fatal("identity installed", ok, e)
	}
	if _, e = os.Stat(filepath.Join(dir, "reissue.pending.json")); !os.IsNotExist(e) {
		t.Fatal("pending request removed after apply")
	}
	newClaims, e := pki.VerifyEnrollmentResult(result, roots, source, signPub)
	if e != nil || newClaims.Collector != claims.Collector || newClaims.Generation != claims.Generation {
		t.Fatalf("same collector id and generation %v %+v", e, newClaims)
	}
	var fps, audited int
	_ = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM sources.machine_identities WHERE tenant_id=$1 AND source_id=$2", tenant, source).Scan(&fps)
	_ = f.pool.QueryRow(f.ctx, "SELECT count(*) FROM audit.audit_events WHERE tenant_id=$1 AND action='source.certificate_reissued' AND actor_ref='console:test'", tenant).Scan(&audited)
	if fps != 2 || audited != 1 {
		t.Fatalf("machine identities %d, audit %d", fps, audited)
	}

	// №168: агент этого коллектора — тот же путь: сертификат вида agent с тем же source_id и collector_id
	_, agentTLS, _ := ed25519.GenerateKey(rand.Reader)
	agentDER, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "agent"}}, agentTLS)
	agentSum := sha256.Sum256(agentDER)
	agentPub, agentSign, _ := ed25519.GenerateKey(rand.Reader)
	agentSource := identifier.New()
	agentGrant, e := machine.Grant(f.ctx, f.identity, contracts.EnrollmentGrantRequest{TenantID: tenant, SourceID: agentSource, Kind: "agent", SiteID: siteID, CollectorID: &claims.Collector, TTL: 900,
		CSRHash: hex.EncodeToString(agentSum[:]), PublicKey: base64.RawURLEncoding.EncodeToString(agentPub)})
	if e != nil {
		t.Fatal(e)
	}
	agentEnrolled, e := machine.Enroll(f.ctx, agentGrant.Token, contracts.EnrollmentRequest{GrantID: agentGrant.ID, SourceID: agentSource,
		CSR: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: agentDER})), PublicKey: base64.RawURLEncoding.EncodeToString(agentPub)})
	if e != nil {
		t.Fatal(e)
	}
	agentClaims, e := pki.VerifyEnrollmentResult(agentEnrolled, roots, agentSource, agentPub)
	if e != nil {
		t.Fatal(e)
	}
	agentEngine := machinecred.Engine{Directory: t.TempDir(), Claims: agentClaims, Signing: agentSign, Roots: roots, Wire: f.registry.Wire}
	agentRaw, e := agentEngine.ReissueRequest(agentEnrolled.Expires)
	if e != nil {
		t.Fatal(e)
	}
	agentResult, e := machine.ReissueMachine(f.ctx, agentRaw, "console:test")
	if e != nil {
		t.Fatal(e)
	}
	if c, e := pki.VerifyEnrollmentResult(agentResult, roots, agentSource, agentPub); e != nil || c.Kind != "agent" || c.Collector != claims.Collector || c.Generation != agentClaims.Generation {
		t.Fatalf("agent reissue %v %+v", e, c)
	}
	// подпись чужим ключом от имени агента — отказ
	agentForged := machinecred.Engine{Directory: t.TempDir(), Claims: agentClaims, Signing: otherKey, Roots: roots, Wire: f.registry.Wire}
	if badAgent, _ := agentForged.ReissueRequest(agentEnrolled.Expires); badAgent != nil {
		if _, e = machine.ReissueMachine(f.ctx, badAgent, "console:test"); !errors.Is(e, domain.Unauthorized) {
			t.Fatalf("forged agent signature: %v", e)
		}
	}

	// устаревший запрос (подготовлен больше суток назад) — отказ
	var p machinecred.ReissuePayload
	var req machinecred.ReissueRequest
	_ = json.Unmarshal(raw, &req)
	_ = json.Unmarshal(req.Payload, &p)
	p.ID, p.Created = identifier.New(), time.Now().Add(-25*time.Hour).UTC()
	stale := signReissue(t, p, req.KeyID, signKey)
	if _, e = machine.ReissueMachine(f.ctx, stale, "console:test"); !errors.Is(e, domain.Conflict) {
		t.Fatalf("stale request: %v", e)
	}
	// отключённый источник — отказ
	p.Created = time.Now().UTC()
	fresh := signReissue(t, p, req.KeyID, signKey)
	if _, e = f.pool.Exec(f.ctx, "UPDATE sources.sources SET state='revoked' WHERE tenant_id=$1 AND source_id=$2", tenant, source); e != nil {
		t.Fatal(e)
	}
	if _, e = machine.ReissueMachine(f.ctx, fresh, "console:test"); !errors.Is(e, domain.Unauthorized) {
		t.Fatalf("revoked source: %v", e)
	}
}

func signReissue(t *testing.T, p machinecred.ReissuePayload, key string, signing ed25519.PrivateKey) []byte {
	t.Helper()
	payload, _ := json.Marshal(p)
	canonical, e := wire.Canonical(payload)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256(canonical)
	out, _ := json.Marshal(machinecred.ReissueRequest{Payload: payload, Digest: hex.EncodeToString(sum[:]), KeyID: key,
		Signature: base64.RawURLEncoding.EncodeToString(ed25519.Sign(signing, append([]byte(machinecred.ReissuePrefix), canonical...)))})
	return out
}
