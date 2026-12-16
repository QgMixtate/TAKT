//! Перевыпуск сертификата агента без сети (ISSUES №168) — тот же формат, что у коллектора (machinecred.ReissueRequest,
//! OPERATIONS §35): агент, простоявший дольше срока сертификата (24 ч), не может продлиться по mTLS. На хосте агента
//! `reissue-request` готовит новый ключ TLS и CSR, подписанные долговременным ключом подписи агента (его открытая часть
//! зарегистрирована в центре); консоль центра `surveyscan-server agent-reissue` выпускает сертификат с теми же
//! source_id, generation и collector_id; `reissue-apply` проверяет результат и ставит его. В файлах запроса и
//! результата секретов нет: закрытый ключ TLS остаётся в каталоге состояния агента (reissue.pending.json).

use crate::{canonical, claims, client::{verify_binding, RotatedIdentity}, der, enroll, sign, state};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use time::{format_description::well_known::Rfc3339, Duration, OffsetDateTime};

/// Домен подписи — общий с коллектором (вид источника — в origin.source_kind).
pub const REISSUE_DOMAIN: &[u8] = b"SURVEYSCAN-COLLECTOR-REISSUE-V1\n";
const PENDING: &str = "reissue.pending.json";
const MAX_AGE_HOURS: i64 = 24;

struct Current {
    state: PathBuf,
    key: SigningKey,
    claims: claims::Claims,
    expires: OffsetDateTime,
}

/// Текущая личность агента без проверки срока (сертификат может быть истёкшим): утверждения сертификата
/// совпадают с источником и ключом подписи агента, каталог привязан к этой машине.
fn current(cfg: &enroll::Config) -> Result<Current, String> {
    let st = PathBuf::from(&cfg.state_directory);
    let prep: state::Preparation = state::load_json(&st.join("preparation.json"))?;
    let key = state::read_key(&st.join("signing.key"))?;
    verify_binding(&st, &prep.source_id, &key)?;
    let rotated = st.join("tls-identity.json");
    let result: enroll::EnrollmentResult = if rotated.exists() {
        state::load_json::<RotatedIdentity>(&rotated)?.result
    } else {
        state::load_json(&st.join("identity.json"))?
    };
    let chain = enroll::chain_der(&result.certificate_chain_pem)?;
    let c = claims::from_der(&chain[0])?;
    if c.source != prep.source_id || result.source_id != prep.source_id || c.kind != "agent" || c.tenant != cfg.tenant_id || c.signing_public != key.verifying_key().to_bytes() {
        return Err("agent identity not trusted".into());
    }
    let expires = OffsetDateTime::parse(&result.expires_at, &Rfc3339).map_err(|_| "agent identity not trusted")?;
    Ok(Current { state: st, key, claims: c, expires })
}

/// Запрос перевыпуска (повтор возвращает тот же запрос, пока он не применён и не устарел); без force — только при
/// истёкшем или истекающем в течение часа сертификате.
pub fn request(cfg: &enroll::Config, force: bool) -> Result<Value, String> {
    let c = current(cfg)?;
    if !force && c.expires - OffsetDateTime::now_utc() > Duration::hours(1) {
        return Err("certificate still valid: use renew (or --force)".into());
    }
    let path = c.state.join(PENDING);
    if path.exists() {
        let p: Value = state::load_json(&path).map_err(|_| "invalid private credential state")?;
        let fresh = p["request"]["payload"]["created_at"].as_str().and_then(|s| OffsetDateTime::parse(s, &Rfc3339).ok())
            .is_some_and(|t| OffsetDateTime::now_utc() - t < Duration::hours(MAX_AGE_HOURS - 1));
        if fresh {
            return Ok(p["request"].clone());
        }
    }
    let tls = SigningKey::generate(&mut rand_core::OsRng);
    let csr = der::csr_ed25519(&c.claims.source, &tls.verifying_key().to_bytes(), |m| ed25519_dalek::Signer::sign(&tls, m).to_bytes());
    let csr_pem = pem::encode_config(&pem::Pem::new("CERTIFICATE REQUEST", csr), pem::EncodeConfig::new().set_line_ending(pem::LineEnding::LF));
    let now = OffsetDateTime::now_utc().replace_nanosecond(0).map_err(|e| e.to_string())?;
    let payload = json!({"schema_version": {"major": 1, "minor": 0}, "reissue_id": state::new_id(), "tenant_id": c.claims.tenant,
        "origin": {"source_id": c.claims.source, "source_kind": "agent", "generation_id": c.claims.generation},
        "csr_pem": csr_pem, "created_at": now.format(&Rfc3339).map_err(|e| e.to_string())?,
        "certificate_expires_at": c.expires.format(&Rfc3339).map_err(|e| e.to_string())?});
    let canon = canonical::canonical_value(&payload)?;
    let p = json!({"request": {"payload": payload, "payload_sha256": sign::digest_hex(&canon), "key_id": c.claims.key_id, "signature": sign::sign(&c.key, REISSUE_DOMAIN, &canon)},
        "private_key_pem": state::key_pem(&tls)});
    state::save_json(&path, &p)?;
    Ok(p["request"].clone())
}

/// Установка результата консоли центра: цепочка до УЦ, те же tenant/source/generation/collector/ключи, ключ TLS — из
/// подготовленного запроса; затем tls-identity.json, незавершённые продление и перевыпуск удаляются.
pub fn apply(cfg: &enroll::Config, raw: &[u8]) -> Result<String, String> {
    let c = current(cfg)?;
    let result: enroll::EnrollmentResult = serde_json::from_slice(raw).map_err(|_| "invalid reissue result")?;
    let path = c.state.join(PENDING);
    if !path.exists() {
        return Err("no prepared reissue request".into());
    }
    let pending: Value = state::load_json(&path).map_err(|_| "invalid private credential state")?;
    let ca = enroll::read_ca(cfg)?;
    let n = enroll::verify_result(&result, &ca, &c.claims.source, &c.key.verifying_key().to_bytes()).map_err(|_| "reissue identity binding invalid")?;
    let m = &c.claims;
    if n.generation != m.generation || n.tenant != m.tenant || n.kind != m.kind || n.collector != m.collector || n.key_id != m.key_id || n.center_key_id != m.center_key_id || n.center_public != m.center_public {
        return Err("reissue identity binding invalid".into());
    }
    let private = pending["private_key_pem"].as_str().ok_or("invalid private credential state")?.to_string();
    let tls = {
        use ed25519_dalek::pkcs8::DecodePrivateKey;
        SigningKey::from_pkcs8_pem(private.trim()).map_err(|_| "invalid reissue key")?
    };
    let leaf = enroll::chain_der(&result.certificate_chain_pem)?;
    let (_, cert) = x509_parser::parse_x509_certificate(&leaf[0]).map_err(|_| "invalid chain")?;
    if cert.public_key().subject_public_key.data.as_ref() != tls.verifying_key().to_bytes() {
        return Err("reissue TLS key mismatch".into());
    }
    let until = result.expires_at.clone();
    state::save_json(&c.state.join("tls-identity.json"), &RotatedIdentity { result, private_key_pem: private })?;
    remove(&c.state.join("renewal.pending.json"))?;
    remove(&path)?;
    Ok(until)
}

fn remove(p: &Path) -> Result<(), String> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}
