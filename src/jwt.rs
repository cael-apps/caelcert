use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use ed25519_dalek::pkcs8::DecodePublicKey as EdDecodePublicKey;
use ed25519_dalek::{Signature as EdSignature, Verifier as _, VerifyingKey as EdVerifyingKey};
use hmac::{Hmac, KeyInit, Mac};
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use rsa::sha2::{Sha256, Sha384, Sha512};
use rsa::{BoxedUint, PublicKey as RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use subtle::ConstantTimeEq;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use x509_parser::prelude::{parse_x509_pem, FromDer, X509Certificate};
use zeroize::Zeroizing;

pub const MAX_JWT_BYTES: usize = 256 * 1024;
pub const MAX_CLOCK_SKEW_SECS: i64 = 300;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Deserialize, Serialize)]
pub enum JwtAlg {
    HS256,
    HS384,
    HS512,
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    EdDSA,
}

impl JwtAlg {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "HS256" => Some(Self::HS256),
            "HS384" => Some(Self::HS384),
            "HS512" => Some(Self::HS512),
            "RS256" => Some(Self::RS256),
            "RS384" => Some(Self::RS384),
            "RS512" => Some(Self::RS512),
            "PS256" => Some(Self::PS256),
            "PS384" => Some(Self::PS384),
            "PS512" => Some(Self::PS512),
            "ES256" => Some(Self::ES256),
            "ES384" => Some(Self::ES384),
            "EdDSA" => Some(Self::EdDSA),
            _ => None,
        }
    }

    pub fn is_symmetric(self) -> bool {
        matches!(self, Self::HS256 | Self::HS384 | Self::HS512)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::HS256 => "HS256",
            Self::HS384 => "HS384",
            Self::HS512 => "HS512",
            Self::RS256 => "RS256",
            Self::RS384 => "RS384",
            Self::RS512 => "RS512",
            Self::PS256 => "PS256",
            Self::PS384 => "PS384",
            Self::PS512 => "PS512",
            Self::ES256 => "ES256",
            Self::ES384 => "ES384",
            Self::EdDSA => "EdDSA",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct ClaimTimeInfo {
    pub claim: String,
    pub epoch: i64,
    pub rfc3339: String,
    pub delta_secs: i64,
    pub status: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct JwtReport {
    pub header_json: String,
    pub payload_json: String,
    pub alg: String,
    pub kid: Option<String>,
    pub time_claims: Vec<ClaimTimeInfo>,
    pub signature_checked: bool,
    pub signature_valid: bool,
    pub key_type_detected: Option<String>,
    pub error: Option<String>,
    pub warnings: Vec<String>,
}

fn decode_b64url(input: &str) -> Result<Vec<u8>, String> {
    URL_SAFE_NO_PAD
        .decode(input)
        .or_else(|_| URL_SAFE.decode(input))
        .map_err(|_| "Malformed Base64URL segment in JWT.".to_string())
}

fn fmt_epoch(ts: i64) -> String {
    OffsetDateTime::from_unix_timestamp(ts)
        .ok()
        .and_then(|d| d.format(&Rfc3339).ok())
        .unwrap_or_else(|| ts.to_string())
}

fn split_jwt(token: &str) -> Result<(&str, &str, &str, String), String> {
    let trimmed = token.trim();
    if trimmed.is_empty() {
        return Err("JWT input is empty.".to_string());
    }
    if trimmed.len() > MAX_JWT_BYTES {
        return Err(format!("JWT exceeds maximum size ({MAX_JWT_BYTES} bytes)."));
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 {
        return Err(format!(
            "JWT must have exactly 3 dot-separated parts (got {}).",
            parts.len()
        ));
    }
    let signing_input = format!("{}.{}", parts[0], parts[1]);
    Ok((parts[0], parts[1], parts[2], signing_input))
}

fn inspect_claims(
    header: &Value,
    payload: &Value,
    now_epoch: i64,
) -> (Vec<ClaimTimeInfo>, Vec<String>) {
    let mut warnings = Vec::new();
    let mut time_claims = Vec::new();

    if header.get("jku").is_some() {
        warnings.push(
            "Header contains 'jku' remote URL; CaelCert never fetches remote key URLs.".to_string(),
        );
    }
    if header.get("x5u").is_some() {
        warnings.push(
            "Header contains 'x5u' remote URL; CaelCert never fetches remote cert URLs."
                .to_string(),
        );
    }
    if header.get("jwk").is_some() {
        warnings.push("Header embeds an inline 'jwk'; verify only against a trusted key you supply, never the embedded header key.".to_string());
    }

    for (claim, label_past, label_future) in [
        ("exp", "expired", "valid"),
        ("nbf", "active", "not_yet_valid"),
        ("iat", "issued", "future_iat"),
    ] {
        if let Some(ts) = payload.get(claim).and_then(Value::as_i64) {
            let delta = ts - now_epoch;
            let status = match claim {
                "exp" => {
                    if delta < -MAX_CLOCK_SKEW_SECS {
                        warnings.push("Token 'exp' claim is expired.".to_string());
                        label_past
                    } else if delta < 0 {
                        warnings.push(
                            "Token 'exp' claim expired within 5-minute clock skew window."
                                .to_string(),
                        );
                        "skew_grace"
                    } else {
                        label_future
                    }
                }
                "nbf" => {
                    if delta > MAX_CLOCK_SKEW_SECS {
                        warnings.push(
                            "Token 'nbf' claim is in the future (not yet valid).".to_string(),
                        );
                        label_future
                    } else {
                        label_past
                    }
                }
                _ => {
                    if delta > MAX_CLOCK_SKEW_SECS {
                        warnings.push(
                            "Token 'iat' claim is more than 5 minutes in the future.".to_string(),
                        );
                        label_future
                    } else {
                        label_past
                    }
                }
            };
            time_claims.push(ClaimTimeInfo {
                claim: claim.to_string(),
                epoch: ts,
                rfc3339: fmt_epoch(ts),
                delta_secs: delta,
                status: status.to_string(),
            });
        }
    }

    (time_claims, warnings)
}

pub fn decode_jwt(token: &str, now_epoch: i64) -> Result<JwtReport, String> {
    let (h_b64, p_b64, s_b64, _) = split_jwt(token)?;
    let header_bytes = decode_b64url(h_b64)?;
    let payload_bytes = decode_b64url(p_b64)?;
    let header: Value = serde_json::from_slice(&header_bytes)
        .map_err(|e| format!("Malformed JWT header JSON: {e}"))?;
    let payload: Value = serde_json::from_slice(&payload_bytes)
        .map_err(|e| format!("Malformed JWT payload JSON: {e}"))?;

    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let kid = header.get("kid").and_then(Value::as_str).map(String::from);
    let (time_claims, mut warnings) = inspect_claims(&header, &payload, now_epoch);

    if alg.eq_ignore_ascii_case("none") {
        warnings.push(
            "CRITICAL: JWT uses 'alg: none' (unsigned token). Verification will always reject it."
                .to_string(),
        );
    } else if alg.is_empty() {
        warnings.push("JWT header is missing 'alg'.".to_string());
    } else if JwtAlg::parse(&alg).is_none() {
        warnings.push(format!(
            "Unsupported or unrecognized JWT algorithm '{alg}'."
        ));
    }
    if s_b64.is_empty() {
        warnings.push("JWT signature segment is empty.".to_string());
    }

    Ok(JwtReport {
        header_json: serde_json::to_string_pretty(&header).unwrap_or_default(),
        payload_json: serde_json::to_string_pretty(&payload).unwrap_or_default(),
        alg,
        kid,
        time_claims,
        signature_checked: false,
        signature_valid: false,
        key_type_detected: None,
        error: None,
        warnings,
    })
}

enum ParsedKey {
    Symmetric(Zeroizing<Vec<u8>>),
    Rsa(RsaPublicKey),
    P256(P256VerifyingKey),
    P384(P384VerifyingKey),
    Ed25519(EdVerifyingKey),
}

impl ParsedKey {
    fn kind_label(&self) -> &'static str {
        match self {
            Self::Symmetric(_) => "oct (HMAC secret)",
            Self::Rsa(_) => "RSA",
            Self::P256(_) => "EC (P-256)",
            Self::P384(_) => "EC (P-384)",
            Self::Ed25519(_) => "OKP (Ed25519)",
        }
    }
}

fn parse_jwk_object(jwk: &Value) -> Result<ParsedKey, String> {
    let kty = jwk
        .get("kty")
        .and_then(Value::as_str)
        .ok_or_else(|| "JWK is missing 'kty'.".to_string())?;
    match kty {
        "oct" => {
            let k = jwk
                .get("k")
                .and_then(Value::as_str)
                .ok_or_else(|| "Symmetric JWK is missing 'k'.".to_string())?;
            let bytes = decode_b64url(k)?;
            Ok(ParsedKey::Symmetric(Zeroizing::new(bytes)))
        }
        "RSA" => {
            let n_bytes = decode_b64url(
                jwk.get("n")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "RSA JWK is missing 'n'.".to_string())?,
            )?;
            let e_bytes = decode_b64url(
                jwk.get("e")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "RSA JWK is missing 'e'.".to_string())?,
            )?;
            if n_bytes.is_empty() || n_bytes.len() > 1024 || e_bytes.is_empty() || e_bytes.len() > 8
            {
                return Err(
                    "RSA JWK modulus/exponent size is out of supported bounds (max 8192 bits)."
                        .to_string(),
                );
            }
            let n = BoxedUint::from_be_slice_vartime(&n_bytes);
            let e = BoxedUint::from_be_slice_vartime(&e_bytes);
            let pk = RsaPublicKey::new(n, e)
                .map_err(|err| format!("Invalid RSA JWK parameters: {err}"))?;
            Ok(ParsedKey::Rsa(pk))
        }
        "EC" => {
            let crv = jwk
                .get("crv")
                .and_then(Value::as_str)
                .ok_or_else(|| "EC JWK is missing 'crv'.".to_string())?;
            let x = decode_b64url(
                jwk.get("x")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "EC JWK is missing 'x'.".to_string())?,
            )?;
            let y = decode_b64url(
                jwk.get("y")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "EC JWK is missing 'y'.".to_string())?,
            )?;
            match crv {
                "P-256" => {
                    if x.len() != 32 || y.len() != 32 {
                        return Err("P-256 JWK coordinates must be 32 bytes each.".to_string());
                    }
                    let mut sec1 = Vec::with_capacity(65);
                    sec1.push(0x04);
                    sec1.extend_from_slice(&x);
                    sec1.extend_from_slice(&y);
                    let vk = P256VerifyingKey::from_sec1_bytes(&sec1)
                        .map_err(|_| "Invalid P-256 JWK point.".to_string())?;
                    Ok(ParsedKey::P256(vk))
                }
                "P-384" => {
                    if x.len() != 48 || y.len() != 48 {
                        return Err("P-384 JWK coordinates must be 48 bytes each.".to_string());
                    }
                    let mut sec1 = Vec::with_capacity(97);
                    sec1.push(0x04);
                    sec1.extend_from_slice(&x);
                    sec1.extend_from_slice(&y);
                    let vk = P384VerifyingKey::from_sec1_bytes(&sec1)
                        .map_err(|_| "Invalid P-384 JWK point.".to_string())?;
                    Ok(ParsedKey::P384(vk))
                }
                other => Err(format!("Unsupported EC JWK curve '{other}'.")),
            }
        }
        "OKP" => {
            let crv = jwk
                .get("crv")
                .and_then(Value::as_str)
                .ok_or_else(|| "OKP JWK is missing 'crv'.".to_string())?;
            if crv != "Ed25519" {
                return Err(format!("Unsupported OKP JWK curve '{crv}'."));
            }
            let x = decode_b64url(
                jwk.get("x")
                    .and_then(Value::as_str)
                    .ok_or_else(|| "Ed25519 JWK is missing 'x'.".to_string())?,
            )?;
            let arr: [u8; 32] = x
                .try_into()
                .map_err(|_| "Ed25519 JWK 'x' must be 32 bytes.".to_string())?;
            let vk = EdVerifyingKey::from_bytes(&arr)
                .map_err(|_| "Invalid Ed25519 JWK public key.".to_string())?;
            Ok(ParsedKey::Ed25519(vk))
        }
        other => Err(format!("Unsupported JWK key type '{other}'.")),
    }
}

fn parse_spki_der(spki_der: &[u8]) -> Result<ParsedKey, String> {
    if let Ok(k) = RsaPublicKey::from_public_key_der(spki_der) {
        return Ok(ParsedKey::Rsa(k));
    }
    if let Ok(k) = P256VerifyingKey::from_public_key_der(spki_der) {
        return Ok(ParsedKey::P256(k));
    }
    if let Ok(k) = P384VerifyingKey::from_public_key_der(spki_der) {
        return Ok(ParsedKey::P384(k));
    }
    if let Ok(k) = <EdVerifyingKey as EdDecodePublicKey>::from_public_key_der(spki_der) {
        return Ok(ParsedKey::Ed25519(k));
    }
    Err("Unsupported or malformed asymmetric public key SPKI DER.".to_string())
}

fn parse_verification_key(key_input: &str, kid: Option<&str>) -> Result<ParsedKey, String> {
    let trimmed = key_input.trim();
    if trimmed.is_empty() {
        return Err("Verification key / secret is empty.".to_string());
    }
    if trimmed.starts_with("-----BEGIN ") {
        let (_, pem) = parse_x509_pem(trimmed.as_bytes())
            .map_err(|e| format!("Malformed PEM verification key: {e}"))?;
        let label = pem.label.to_ascii_uppercase();
        if label.contains("PRIVATE KEY") {
            return Err("Refusing to use a private key for JWT verification; provide a public key or certificate.".to_string());
        }
        if label.contains("CERTIFICATE") {
            let (_, cert) = X509Certificate::from_der(&pem.contents)
                .map_err(|e| format!("Malformed X.509 certificate in PEM: {e}"))?;
            return parse_spki_der(cert.public_key().raw);
        }
        if label == "PUBLIC KEY" {
            return parse_spki_der(&pem.contents);
        }
        return Err(format!("Unsupported PEM label '{}'.", pem.label));
    }
    if trimmed.starts_with('{') {
        let val: Value =
            serde_json::from_str(trimmed).map_err(|e| format!("Invalid JWK/JWKS JSON: {e}"))?;
        if let Some(keys) = val.get("keys").and_then(Value::as_array) {
            if keys.is_empty() {
                return Err("JWKS 'keys' array is empty.".to_string());
            }
            if keys.len() > 64 {
                return Err("JWKS exceeds maximum supported key count (64).".to_string());
            }
            if let Some(target_kid) = kid {
                if let Some(matched) = keys
                    .iter()
                    .find(|k| k.get("kid").and_then(Value::as_str) == Some(target_kid))
                {
                    return parse_jwk_object(matched);
                }
                return Err(format!("No key with kid='{target_kid}' found in JWKS."));
            }
            return parse_jwk_object(&keys[0]);
        }
        return parse_jwk_object(&val);
    }
    if let Some(hex_body) = trimmed.strip_prefix("hex:") {
        let bytes = hex::decode(hex_body.trim())
            .map_err(|_| "Invalid hex: secret encoding.".to_string())?;
        return Ok(ParsedKey::Symmetric(Zeroizing::new(bytes)));
    }
    if let Some(b64_body) = trimmed.strip_prefix("b64:") {
        let bytes = STANDARD
            .decode(b64_body.trim())
            .or_else(|_| URL_SAFE_NO_PAD.decode(b64_body.trim()))
            .map_err(|_| "Invalid b64: secret encoding.".to_string())?;
        return Ok(ParsedKey::Symmetric(Zeroizing::new(bytes)));
    }
    Ok(ParsedKey::Symmetric(Zeroizing::new(
        trimmed.as_bytes().to_vec(),
    )))
}

pub fn verify_jwt(
    token: &str,
    key_input: &str,
    allowed_algs: &[JwtAlg],
    now_epoch: i64,
) -> JwtReport {
    let mut report = match decode_jwt(token, now_epoch) {
        Ok(r) => r,
        Err(e) => {
            return JwtReport {
                header_json: String::new(),
                payload_json: String::new(),
                alg: String::new(),
                kid: None,
                time_claims: Vec::new(),
                signature_checked: true,
                signature_valid: false,
                key_type_detected: None,
                error: Some(e),
                warnings: Vec::new(),
            };
        }
    };
    report.signature_checked = true;

    let allow_set: HashSet<JwtAlg> = allowed_algs.iter().copied().collect();
    if allow_set.is_empty() {
        report.error = Some(
            "Algorithm allowlist is empty; select at least one allowed algorithm.".to_string(),
        );
        return report;
    }

    if report.alg.eq_ignore_ascii_case("none") {
        report.error = Some("Rejected 'alg: none' — unsigned JWTs are never accepted.".to_string());
        return report;
    }

    let Some(alg) = JwtAlg::parse(&report.alg) else {
        report.error = Some(format!("Rejected unsupported algorithm '{}'.", report.alg));
        return report;
    };

    if !allow_set.contains(&alg) {
        report.error = Some(format!(
            "Algorithm '{}' is not in the explicit allowlist.",
            alg.as_str()
        ));
        return report;
    }

    let Ok((_, _, sig_b64, signing_input)) = split_jwt(token) else {
        report.error = Some("Malformed JWT structure.".to_string());
        return report;
    };
    if sig_b64.is_empty() {
        report.error = Some("JWT signature segment is empty.".to_string());
        return report;
    }
    let sig_bytes = match decode_b64url(sig_b64) {
        Ok(b) => b,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };

    let key = match parse_verification_key(key_input, report.kid.as_deref()) {
        Ok(k) => k,
        Err(e) => {
            report.error = Some(e);
            return report;
        }
    };
    report.key_type_detected = Some(key.kind_label().to_string());

    // Strict key-type vs algorithm matching (prevents HS/RS & cross-family confusion!).
    let ok = match (alg, &key) {
        (JwtAlg::HS256, ParsedKey::Symmetric(secret)) => {
            let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(secret) else {
                report.error = Some("Invalid HMAC key.".to_string());
                return report;
            };
            mac.update(signing_input.as_bytes());
            bool::from(mac.finalize().into_bytes().as_slice().ct_eq(&sig_bytes))
        }
        (JwtAlg::HS384, ParsedKey::Symmetric(secret)) => {
            let Ok(mut mac) = Hmac::<Sha384>::new_from_slice(secret) else {
                report.error = Some("Invalid HMAC key.".to_string());
                return report;
            };
            mac.update(signing_input.as_bytes());
            bool::from(mac.finalize().into_bytes().as_slice().ct_eq(&sig_bytes))
        }
        (JwtAlg::HS512, ParsedKey::Symmetric(secret)) => {
            let Ok(mut mac) = Hmac::<Sha512>::new_from_slice(secret) else {
                report.error = Some("Invalid HMAC key.".to_string());
                return report;
            };
            mac.update(signing_input.as_bytes());
            bool::from(mac.finalize().into_bytes().as_slice().ct_eq(&sig_bytes))
        }
        (JwtAlg::RS256, ParsedKey::Rsa(pk)) => pk
            .pkcs1v15_verify::<Sha256>(signing_input.as_bytes(), &sig_bytes)
            .is_ok(),
        (JwtAlg::RS384, ParsedKey::Rsa(pk)) => pk
            .pkcs1v15_verify::<Sha384>(signing_input.as_bytes(), &sig_bytes)
            .is_ok(),
        (JwtAlg::RS512, ParsedKey::Rsa(pk)) => pk
            .pkcs1v15_verify::<Sha512>(signing_input.as_bytes(), &sig_bytes)
            .is_ok(),
        (JwtAlg::PS256, ParsedKey::Rsa(pk)) => pk
            .pss_verify::<Sha256>(signing_input.as_bytes(), &sig_bytes)
            .is_ok(),
        (JwtAlg::PS384, ParsedKey::Rsa(pk)) => pk
            .pss_verify::<Sha384>(signing_input.as_bytes(), &sig_bytes)
            .is_ok(),
        (JwtAlg::PS512, ParsedKey::Rsa(pk)) => pk
            .pss_verify::<Sha512>(signing_input.as_bytes(), &sig_bytes)
            .is_ok(),
        (JwtAlg::ES256, ParsedKey::P256(vk)) => match P256Signature::from_slice(&sig_bytes) {
            Ok(sig) => vk.verify(signing_input.as_bytes(), &sig).is_ok(),
            Err(_) => false,
        },
        (JwtAlg::ES384, ParsedKey::P384(vk)) => match P384Signature::from_slice(&sig_bytes) {
            Ok(sig) => vk.verify(signing_input.as_bytes(), &sig).is_ok(),
            Err(_) => false,
        },
        (JwtAlg::EdDSA, ParsedKey::Ed25519(vk)) => match EdSignature::from_slice(&sig_bytes) {
            Ok(sig) => vk.verify(signing_input.as_bytes(), &sig).is_ok(),
            Err(_) => false,
        },
        (a, k) => {
            report.error = Some(format!(
                "Algorithm-key confusion blocked: algorithm '{}' cannot be verified with key type '{}'.",
                a.as_str(),
                k.kind_label()
            ));
            return report;
        }
    };

    if alg.is_symmetric() && matches!(key, ParsedKey::Symmetric(ref s) if s.len() < 32) {
        report
            .warnings
            .push("HMAC secret is shorter than 32 bytes (256 bits).".to_string());
    }

    report.signature_valid = ok;
    if !ok {
        report.error = Some("Signature verification FAILED.".to_string());
    }
    report
}
