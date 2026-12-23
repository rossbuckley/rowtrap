//! Offline, zero-phone-home Ed25519 licensing for Rowtrap commercial add-ons.
//!
//! The open-source core (`rowtrap proxy`, `rowtrap audit`, `rowtrap rewrite`) never consults this
//! crate and is never restricted. `rowtrap ci-gate` and report exports run in `community`
//! (evaluation) mode without a key; when a key *is* supplied (or `--require-license` is set),
//! it must verify against the embedded vendor public key, or it is rejected.
//!
//! Token format: `stride1.<base64url(payload_json)>.<base64url(ed25519_signature)>`, where the
//! signature covers `b"STRIDE-LICENSE-V1\n" || payload_json_bytes` (domain separated).

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

/// Token prefix (format version).
/// Rowtrap was called STRIDE until v1.4.0. Keys keep the old prefix and signing context, so that every
/// key ever sold stays valid.
pub const TOKEN_PREFIX: &str = "stride1";
/// Domain-separation prefix signed together with the payload bytes.
pub const SIGNING_CONTEXT: &[u8] = b"STRIDE-LICENSE-V1\n";
/// Env var carrying the license token.
pub const ENV_LICENSE_KEY: &str = "ROWTRAP_LICENSE_KEY";
/// The name from before v1.4.0, read if the new one is not set.
pub const OLD_ENV_LICENSE_KEY: &str = "STRIDE_LICENSE_KEY";

/// Embedded vendor Ed25519 verifying key (base64url, 32 bytes). Its signing half is never
/// distributed with the source tree. This is the only key a shipped binary trusts: there is
/// deliberately no runtime (env var or flag) override, so a self-minted key cannot unlock the gate.
pub const EMBEDDED_PUBLIC_KEY_B64: &str = "3-XR-rfKFnpwCMqx_PJ1QXktuIkoWUMzBqXGWkqNbMc";

/// Known feature flags carried in license payloads.
pub const FEATURE_CI_GATE: &str = "ci_gate";
pub const FEATURE_HTML_REPORT: &str = "html_report";
pub const FEATURE_ENTERPRISE_HA: &str = "enterprise_ha";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tier {
    Pro,
    Enterprise,
}

impl Tier {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pro => "pro",
            Self::Enterprise => "enterprise",
        }
    }
}

impl std::str::FromStr for Tier {
    type Err = LicenseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "pro" => Ok(Self::Pro),
            "enterprise" => Ok(Self::Enterprise),
            other => Err(LicenseError::Malformed(format!(
                "unknown tier '{other}' (expected pro or enterprise)"
            ))),
        }
    }
}

/// Signed license payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicensePayload {
    pub tier: Tier,
    pub org: String,
    /// Expiry as a Unix timestamp (seconds).
    pub exp: u64,
    #[serde(default)]
    pub features: Vec<String>,
}

/// A verified license.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct License {
    pub tier: Tier,
    pub org: String,
    pub exp: u64,
    pub features: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LicenseError {
    #[error("malformed license key: {0}")]
    Malformed(String),
    #[error("license signature verification failed (forged or tampered key)")]
    BadSignature,
    #[error("license expired at unix {exp} (now {now})")]
    Expired { exp: u64, now: u64 },
    #[error("invalid license public key: {0}")]
    InvalidPublicKey(String),
    #[error("a license key is required (--require-license) but none was supplied via --license-key or ROWTRAP_LICENSE_KEY")]
    Missing,
}

/// Effective license state for a run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LicenseStatus {
    /// No key supplied: open-source / evaluation mode (everything works, no nags).
    Community,
    Licensed(License),
}

impl LicenseStatus {
    pub fn tier_label(&self) -> &'static str {
        match self {
            Self::Community => "community",
            Self::Licensed(l) => l.tier.as_str(),
        }
    }

    pub fn has_feature(&self, feature: &str) -> bool {
        match self {
            Self::Community => false,
            Self::Licensed(l) => l.features.iter().any(|f| f == feature),
        }
    }

    /// One-line human summary, e.g. `pro (org: Acme Corp, expires 2027-12-20)`.
    pub fn summary(&self) -> String {
        match self {
            Self::Community => "community (open-source evaluation mode; no license key supplied)".to_owned(),
            Self::Licensed(l) => format!(
                "{} (org: {}, expires {} UTC, features: {})",
                l.tier.as_str(),
                l.org,
                format_unix_date(l.exp),
                if l.features.is_empty() {
                    "-".to_owned()
                } else {
                    l.features.join(",")
                }
            ),
        }
    }
}

impl fmt::Display for LicenseStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.summary())
    }
}

pub fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Decodes a base64url (padding optional) 32-byte Ed25519 verifying key.
pub fn decode_public_key_b64(b64: &str) -> Result<VerifyingKey, LicenseError> {
    let raw = decode_b64(b64.trim())
        .map_err(|e| LicenseError::InvalidPublicKey(format!("base64: {e}")))?;
    let arr: [u8; 32] = raw
        .as_slice()
        .try_into()
        .map_err(|_| LicenseError::InvalidPublicKey(format!("expected 32 bytes, got {}", raw.len())))?;
    VerifyingKey::from_bytes(&arr).map_err(|e| LicenseError::InvalidPublicKey(e.to_string()))
}

/// Decodes a base64url 32-byte Ed25519 signing key seed.
pub fn decode_signing_key_b64(b64: &str) -> Result<SigningKey, LicenseError> {
    let raw = decode_b64(b64.trim())
        .map_err(|e| LicenseError::Malformed(format!("signing key base64: {e}")))?;
    let arr: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
        LicenseError::Malformed(format!("signing key must be 32 bytes, got {}", raw.len()))
    })?;
    Ok(SigningKey::from_bytes(&arr))
}

pub fn encode_b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn decode_b64(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('='))
}

/// The embedded vendor public key. Nothing in the environment can replace it.
pub fn vendor_public_key() -> Result<VerifyingKey, LicenseError> {
    decode_public_key_b64(EMBEDDED_PUBLIC_KEY_B64)
}

fn signing_message(payload_bytes: &[u8]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(SIGNING_CONTEXT.len() + payload_bytes.len());
    msg.extend_from_slice(SIGNING_CONTEXT);
    msg.extend_from_slice(payload_bytes);
    msg
}

/// Mints a signed license token (vendor side; used by `rowtrap-keygen`).
pub fn mint_token(signing_key: &SigningKey, payload: &LicensePayload) -> Result<String, LicenseError> {
    let payload_bytes = serde_json::to_vec(payload)
        .map_err(|e| LicenseError::Malformed(format!("payload serialization: {e}")))?;
    let sig = signing_key.sign(&signing_message(&payload_bytes));
    Ok(format!(
        "{TOKEN_PREFIX}.{}.{}",
        encode_b64(&payload_bytes),
        encode_b64(&sig.to_bytes())
    ))
}

/// Verifies a token completely offline against `public_key` at time `now`.
pub fn verify_token(
    token: &str,
    public_key: &VerifyingKey,
    now: u64,
) -> Result<License, LicenseError> {
    let token = token.trim();
    let mut parts = token.split('.');
    let (Some(prefix), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(LicenseError::Malformed(
            "expected 3 dot-separated segments: stride1.<payload>.<signature>".to_owned(),
        ));
    };
    if prefix != TOKEN_PREFIX {
        return Err(LicenseError::Malformed(format!(
            "unsupported token prefix '{prefix}' (expected '{TOKEN_PREFIX}')"
        )));
    }
    let payload_bytes = decode_b64(payload_b64)
        .map_err(|e| LicenseError::Malformed(format!("payload base64: {e}")))?;
    let sig_bytes =
        decode_b64(sig_b64).map_err(|e| LicenseError::Malformed(format!("signature base64: {e}")))?;
    let sig = Signature::from_slice(&sig_bytes)
        .map_err(|_| LicenseError::Malformed(format!("signature must be 64 bytes, got {}", sig_bytes.len())))?;

    // Verify BEFORE trusting any payload content.
    public_key
        .verify_strict(&signing_message(&payload_bytes), &sig)
        .map_err(|_| LicenseError::BadSignature)?;

    let payload: LicensePayload = serde_json::from_slice(&payload_bytes)
        .map_err(|e| LicenseError::Malformed(format!("payload json: {e}")))?;
    if payload.org.trim().is_empty() {
        return Err(LicenseError::Malformed("payload org is empty".to_owned()));
    }
    if payload.exp <= now {
        return Err(LicenseError::Expired {
            exp: payload.exp,
            now,
        });
    }
    Ok(License {
        tier: payload.tier,
        org: payload.org,
        exp: payload.exp,
        features: payload.features,
    })
}

/// Resolves the effective license for a run.
///
/// The key comes from `cli_key`, else `ROWTRAP_LICENSE_KEY`. No key yields `Community` unless
/// `require` is set. A supplied key that fails verification is always an error (never a silent
/// downgrade), so forged, tampered or expired keys are rejected loudly.
pub fn resolve_license(cli_key: Option<&str>, require: bool) -> Result<LicenseStatus, LicenseError> {
    let env_key = env_license_key(|name| std::env::var(name).ok());
    resolve_license_with_key(cli_key, env_key.as_deref(), require, &vendor_public_key()?, now_unix())
}

/// An action input that is not set arrives as an empty variable, which counts as not set.
fn env_license_key(var: impl Fn(&str) -> Option<String>) -> Option<String> {
    [ENV_LICENSE_KEY, OLD_ENV_LICENSE_KEY]
        .iter()
        .find_map(|name| var(name).filter(|key| !key.trim().is_empty()))
}

/// [`resolve_license`] with the key sources, verifying key and clock passed in explicitly, so
/// tests can exercise the resolution rules with their own keypairs without any env override.
pub fn resolve_license_with_key(
    cli_key: Option<&str>,
    env_key: Option<&str>,
    require: bool,
    public_key: &VerifyingKey,
    now: u64,
) -> Result<LicenseStatus, LicenseError> {
    let key = cli_key.or(env_key).filter(|k| !k.trim().is_empty());
    match key {
        None if require => Err(LicenseError::Missing),
        None => Ok(LicenseStatus::Community),
        Some(k) => verify_token(k, public_key, now).map(LicenseStatus::Licensed),
    }
}

/// Generates a fresh Ed25519 keypair from the OS CSPRNG.
pub fn generate_signing_key() -> Result<SigningKey, LicenseError> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| LicenseError::Malformed(format!("OS randomness unavailable: {e}")))?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Formats a Unix timestamp as `YYYY-MM-DD` (UTC, proleptic Gregorian).
pub fn format_unix_date(ts: u64) -> String {
    let days = (ts / 86_400) as i64;
    let (y, m, d) = civil_from_days(days);
    format!("{y:04}-{m:02}-{d:02}")
}

/// Howard Hinnant's days-from-civil inverse.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair(seed: u8) -> (SigningKey, VerifyingKey) {
        let sk = SigningKey::from_bytes(&[seed; 32]);
        let vk = sk.verifying_key();
        (sk, vk)
    }

    fn payload(exp: u64) -> LicensePayload {
        LicensePayload {
            tier: Tier::Pro,
            org: "Acme Corp".to_owned(),
            exp,
            features: vec![FEATURE_CI_GATE.to_owned(), FEATURE_HTML_REPORT.to_owned()],
        }
    }

    const NOW: u64 = 1_800_000_000;

    #[test]
    fn self_minted_key_is_rejected_by_the_vendor_key() {
        // Regression for v1.0.0: a key signed by anyone but the vendor must never verify,
        // and there is no runtime public-key override that could make it verify.
        let (sk, _) = keypair(42);
        let token = mint_token(&sk, &payload(u64::MAX / 2)).unwrap();
        let vendor = vendor_public_key().unwrap();
        let err = resolve_license_with_key(Some(&token), None, true, &vendor, 1_000).unwrap_err();
        assert!(matches!(err, LicenseError::BadSignature), "{err:?}");
        let err = resolve_license_with_key(None, Some(&token), false, &vendor, 1_000).unwrap_err();
        assert!(matches!(err, LicenseError::BadSignature), "{err:?}");
    }

    #[test]
    fn resolve_rules_with_injected_key() {
        let (sk, vk) = keypair(7);
        let good = mint_token(&sk, &payload(2_000)).unwrap();
        // No key: community, unless required.
        assert!(matches!(
            resolve_license_with_key(None, Some("  "), false, &vk, 1_000),
            Ok(LicenseStatus::Community)
        ));
        assert!(matches!(
            resolve_license_with_key(None, None, true, &vk, 1_000),
            Err(LicenseError::Missing)
        ));
        // CLI key wins over the env key.
        let st = resolve_license_with_key(Some(&good), Some("stride1.bogus"), true, &vk, 1_000).unwrap();
        assert!(st.has_feature(FEATURE_CI_GATE));
        // Env key is used when no CLI key is given; expiry is enforced.
        assert!(resolve_license_with_key(None, Some(&good), true, &vk, 1_000).is_ok());
        assert!(matches!(
            resolve_license_with_key(None, Some(&good), true, &vk, 3_000),
            Err(LicenseError::Expired { .. })
        ));
    }

    #[test]
    fn valid_key_verifies_offline() {
        let (sk, vk) = keypair(7);
        let token = mint_token(&sk, &payload(NOW + 86_400)).unwrap();
        assert!(token.starts_with("stride1."));
        let lic = verify_token(&token, &vk, NOW).unwrap();
        assert_eq!(lic.tier, Tier::Pro);
        assert_eq!(lic.org, "Acme Corp");
        let status = LicenseStatus::Licensed(lic);
        assert_eq!(status.tier_label(), "pro");
        assert!(status.has_feature(FEATURE_CI_GATE));
        assert!(!status.has_feature(FEATURE_ENTERPRISE_HA));
    }

    #[test]
    fn expired_key_is_rejected() {
        let (sk, vk) = keypair(7);
        let token = mint_token(&sk, &payload(NOW - 1)).unwrap();
        assert_eq!(
            verify_token(&token, &vk, NOW),
            Err(LicenseError::Expired {
                exp: NOW - 1,
                now: NOW
            })
        );
    }

    #[test]
    fn tampered_payload_is_rejected() {
        let (sk, vk) = keypair(7);
        let token = mint_token(&sk, &payload(NOW + 86_400)).unwrap();
        let parts: Vec<&str> = token.split('.').collect();
        // Upgrade the tier to enterprise without re-signing.
        let mut forged_payload = payload(NOW + 86_400);
        forged_payload.tier = Tier::Enterprise;
        let forged = format!(
            "{}.{}.{}",
            parts[0],
            encode_b64(&serde_json::to_vec(&forged_payload).unwrap()),
            parts[2]
        );
        assert_eq!(verify_token(&forged, &vk, NOW), Err(LicenseError::BadSignature));

        // Single flipped byte in the payload also fails.
        let mut raw = decode_b64(parts[1]).unwrap();
        raw[3] ^= 0x01;
        let flipped = format!("{}.{}.{}", parts[0], encode_b64(&raw), parts[2]);
        assert!(matches!(
            verify_token(&flipped, &vk, NOW),
            Err(LicenseError::BadSignature)
        ));
    }

    #[test]
    fn wrong_signature_key_is_rejected() {
        let (attacker_sk, _) = keypair(9);
        let (_, vendor_vk) = keypair(7);
        let token = mint_token(&attacker_sk, &payload(NOW + 86_400)).unwrap();
        assert_eq!(
            verify_token(&token, &vendor_vk, NOW),
            Err(LicenseError::BadSignature)
        );
    }

    #[test]
    fn malformed_tokens_are_rejected() {
        let (sk, vk) = keypair(7);
        let good = mint_token(&sk, &payload(NOW + 86_400)).unwrap();
        let parts: Vec<&str> = good.split('.').collect();
        let cases = [
            String::new(),
            "garbage".to_owned(),
            format!("stride2.{}.{}", parts[1], parts[2]),
            format!("{}.{}", parts[0], parts[1]),
            format!("{good}.extra"),
            format!("{}.!!!notbase64!!!.{}", parts[0], parts[2]),
            format!("{}.{}.{}", parts[0], parts[1], encode_b64(&[0u8; 10])),
        ];
        for c in &cases {
            assert!(
                matches!(verify_token(c, &vk, NOW), Err(LicenseError::Malformed(_))),
                "case {c:?} should be Malformed"
            );
        }
        // Validly signed but non-JSON payload.
        let bogus_payload = b"not json";
        let sig = sk.sign(&signing_message(bogus_payload));
        let tok = format!(
            "stride1.{}.{}",
            encode_b64(bogus_payload),
            encode_b64(&sig.to_bytes())
        );
        assert!(matches!(
            verify_token(&tok, &vk, NOW),
            Err(LicenseError::Malformed(_))
        ));
    }

    #[test]
    fn public_key_codec_roundtrip_and_validation() {
        let (_, vk) = keypair(3);
        let b64 = encode_b64(vk.as_bytes());
        assert_eq!(decode_public_key_b64(&b64).unwrap(), vk);
        assert!(matches!(
            decode_public_key_b64("AAAA"),
            Err(LicenseError::InvalidPublicKey(_))
        ));
    }

    #[test]
    fn embedded_vendor_key_is_valid() {
        assert!(decode_public_key_b64(EMBEDDED_PUBLIC_KEY_B64).is_ok());
    }

    #[test]
    fn date_formatting() {
        assert_eq!(format_unix_date(0), "1970-01-01");
        assert_eq!(format_unix_date(1_800_000_000), "2027-01-15");
        assert_eq!(format_unix_date(951_782_400), "2000-02-29");
    }

    #[test]
    fn community_status_summary() {
        let s = LicenseStatus::Community;
        assert_eq!(s.tier_label(), "community");
        assert!(!s.has_feature(FEATURE_CI_GATE));
        assert!(s.summary().contains("community"));
    }

    /// Minted by the v1.3.0 `stride-keygen` with a throwaway signing key. Customers have keys like
    /// this one, so it must verify for as long as the format is `stride1`.
    #[test]
    fn a_key_from_before_the_rename_still_verifies() {
        let vk = decode_public_key_b64("XAneqkeq1XOw63pPqp6mE2n4kQr3cl6Pcwzk47uSQjA").unwrap();
        let token = "stride1.eyJ0aWVyIjoicHJvIiwib3JnIjoiVGVzdCIsImV4cCI6NDEwMjQ0NDgwMCwiZmVhdHVyZXMiOlsiY2lfZ2F0ZSIsImh0bWxfcmVwb3J0Il19.mXM-QtGwg62ooRbrIVoIlCTHfWupCR4Jj4KkwirOa2FbACNzfL3r-aWUaXTSD8-oyOB1s8J7uo4QxDBkT8Q_Bw";
        let status = resolve_license_with_key(Some(token), None, true, &vk, 1_800_000_000).unwrap();
        assert_eq!(status.tier_label(), "pro");
        assert!(status.has_feature(FEATURE_CI_GATE));
    }

    #[test]
    fn the_old_variable_still_works() {
        let env = |new: Option<&str>, old: Option<&str>| {
            env_license_key(|name| match name {
                "ROWTRAP_LICENSE_KEY" => new.map(str::to_owned),
                "STRIDE_LICENSE_KEY" => old.map(str::to_owned),
                other => panic!("{other}"),
            })
        };
        assert_eq!(env(None, Some("old")).as_deref(), Some("old"));
        assert_eq!(env(Some(""), Some("old")).as_deref(), Some("old"));
        assert_eq!(env(Some("new"), Some("old")).as_deref(), Some("new"));
        assert_eq!(env(None, None), None);
    }
}
