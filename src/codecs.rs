use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE, URL_SAFE_NO_PAD};
use base64::Engine;
use percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use serde::Serialize;
use sha2::{Digest, Sha256, Sha512};

pub const MAX_CODEC_INPUT_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Clone, Serialize)]
pub struct CodecResult {
    pub operation: String,
    pub output: String,
    pub output_bytes: usize,
    pub lossy_utf8: bool,
    pub hex_preview: String,
    pub sha256: String,
    pub sha512: String,
    pub blake3: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct HashBundle {
    pub input_bytes: usize,
    pub sha256: String,
    pub sha512: String,
    pub blake3: String,
}

fn hashes_for(bytes: &[u8]) -> (String, String, String) {
    let sha256 = hex::encode(Sha256::digest(bytes));
    let sha512 = hex::encode(Sha512::digest(bytes));
    let blake3 = blake3::hash(bytes).to_hex().to_string();
    (sha256, sha512, blake3)
}

pub fn hash_bytes(bytes: &[u8]) -> Result<HashBundle, String> {
    if bytes.len() > MAX_CODEC_INPUT_BYTES {
        return Err(format!(
            "Input exceeds maximum codec size ({MAX_CODEC_INPUT_BYTES} bytes)."
        ));
    }
    let (sha256, sha512, blake3) = hashes_for(bytes);
    Ok(HashBundle {
        input_bytes: bytes.len(),
        sha256,
        sha512,
        blake3,
    })
}

fn decode_output_bundle(op: &str, bytes: Vec<u8>) -> CodecResult {
    let (sha256, sha512, blake3) = hashes_for(&bytes);
    let preview_slice = &bytes[..bytes.len().min(256)];
    let hex_preview = hex::encode(preview_slice);
    let output_bytes = bytes.len();
    match String::from_utf8(bytes) {
        Ok(s) => CodecResult {
            operation: op.to_string(),
            output: s,
            output_bytes,
            lossy_utf8: false,
            hex_preview,
            sha256,
            sha512,
            blake3,
        },
        Err(e) => {
            let lossy = String::from_utf8_lossy(e.as_bytes()).into_owned();
            CodecResult {
                operation: op.to_string(),
                output: lossy,
                output_bytes,
                lossy_utf8: true,
                hex_preview,
                sha256,
                sha512,
                blake3,
            }
        }
    }
}

fn text_output_bundle(op: &str, text: String, hash_source: &[u8]) -> CodecResult {
    let (sha256, sha512, blake3) = hashes_for(hash_source);
    let hex_preview = hex::encode(&hash_source[..hash_source.len().min(256)]);
    let output_bytes = text.len();
    CodecResult {
        operation: op.to_string(),
        output: text,
        output_bytes,
        lossy_utf8: false,
        hex_preview,
        sha256,
        sha512,
        blake3,
    }
}

pub fn run_codec(operation: &str, input: &str) -> Result<CodecResult, String> {
    if input.len() > MAX_CODEC_INPUT_BYTES {
        return Err(format!(
            "Input exceeds maximum codec size ({MAX_CODEC_INPUT_BYTES} bytes)."
        ));
    }
    match operation {
        "b64_encode" => {
            let out = STANDARD.encode(input.as_bytes());
            Ok(text_output_bundle(operation, out, input.as_bytes()))
        }
        "b64_decode" => {
            let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let decoded = STANDARD
                .decode(&compact)
                .or_else(|_| STANDARD_NO_PAD.decode(&compact))
                .map_err(|e| format!("Invalid Base64 input: {e}"))?;
            Ok(decode_output_bundle(operation, decoded))
        }
        "b64url_encode" => {
            let out = URL_SAFE_NO_PAD.encode(input.as_bytes());
            Ok(text_output_bundle(operation, out, input.as_bytes()))
        }
        "b64url_decode" => {
            let compact: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let decoded = URL_SAFE_NO_PAD
                .decode(&compact)
                .or_else(|_| URL_SAFE.decode(&compact))
                .map_err(|e| format!("Invalid Base64URL input: {e}"))?;
            Ok(decode_output_bundle(operation, decoded))
        }
        "hex_encode" => {
            let out = hex::encode(input.as_bytes());
            Ok(text_output_bundle(operation, out, input.as_bytes()))
        }
        "hex_decode" => {
            let compact: String = input
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != ':')
                .collect();
            let decoded = hex::decode(&compact).map_err(|e| format!("Invalid hex input: {e}"))?;
            Ok(decode_output_bundle(operation, decoded))
        }
        "url_encode" => {
            let out = utf8_percent_encode(input, NON_ALPHANUMERIC).to_string();
            Ok(text_output_bundle(operation, out, input.as_bytes()))
        }
        "url_decode" => {
            let decoded = percent_decode_str(input).collect::<Vec<u8>>();
            Ok(decode_output_bundle(operation, decoded))
        }
        "hash" => {
            let (sha256, sha512, blake3) = hashes_for(input.as_bytes());
            Ok(CodecResult {
                operation: operation.to_string(),
                output: format!("SHA-256: {sha256}\nSHA-512: {sha512}\nBLAKE3:  {blake3}"),
                output_bytes: input.len(),
                lossy_utf8: false,
                hex_preview: hex::encode(&input.as_bytes()[..input.len().min(256)]),
                sha256,
                sha512,
                blake3,
            })
        }
        _ => Err("Unsupported codec operation.".to_string()),
    }
}
