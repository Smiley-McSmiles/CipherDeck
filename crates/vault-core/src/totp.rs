use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha1::Sha1;
use sha2::{Sha256, Sha512};

use crate::error::{Result, VaultError};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TotpConfig {
    pub secret: String,
    #[serde(default)]
    pub issuer: String,
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub algorithm: TotpAlgorithm,
    #[serde(default = "default_digits")]
    pub digits: u8,
    #[serde(default = "default_period")]
    pub period: u32,
}

fn default_digits() -> u8 {
    6
}

fn default_period() -> u32 {
    30
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotpCode {
    pub code: String,
    pub remaining_secs: u32,
    pub period: u32,
}

/// Decode an RFC 4648 Base32 secret (ignoring spaces, hyphens, and `=` padding).
pub fn decode_base32(input: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buffer: u32 = 0;
    let mut bits_left: u8 = 0;

    for ch in input.chars() {
        if ch.is_whitespace() || ch == '-' || ch == '=' {
            continue;
        }
        let val: u32 = match ch.to_ascii_uppercase() {
            'A'..='Z' => (ch.to_ascii_uppercase() as u32) - ('A' as u32),
            '2'..='7' => (ch as u32) - ('2' as u32) + 26,
            _ => {
                return Err(VaultError::Validation(format!(
                    "invalid Base32 character '{ch}' in TOTP secret"
                )))
            }
        };
        buffer = (buffer << 5) | val;
        bits_left += 5;
        if bits_left >= 8 {
            bits_left -= 8;
            out.push(((buffer >> bits_left) & 0xFF) as u8);
        }
    }
    if out.is_empty() {
        return Err(VaultError::Validation("TOTP secret cannot be empty".into()));
    }
    Ok(out)
}

/// Parse an `otpauth://totp/...` URI into a `TotpConfig`.
pub fn parse_otpauth_uri(uri: &str) -> Result<TotpConfig> {
    let trimmed = uri.trim();
    let rest = trimmed
        .strip_prefix("otpauth://totp/")
        .ok_or_else(|| VaultError::Validation("expected otpauth://totp/ URI".into()))?;

    let (raw_label, query) = rest
        .split_once('?')
        .ok_or_else(|| VaultError::Validation("missing query parameters in otpauth URI".into()))?;

    let label = percent_decode(raw_label);
    let (label_issuer, account) = match label.split_once(':') {
        Some((iss, acc)) => (iss.trim().to_string(), acc.trim().to_string()),
        None => (String::new(), label.trim().to_string()),
    };

    let mut secret = String::new();
    let mut issuer = label_issuer;
    let mut algorithm = TotpAlgorithm::Sha1;
    let mut digits: u8 = 6;
    let mut period: u32 = 30;

    for pair in query.split('&') {
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        let val = percent_decode(v);
        match k.to_ascii_lowercase().as_str() {
            "secret" => secret = val.trim().to_ascii_uppercase(),
            "issuer" => {
                if !val.trim().is_empty() {
                    issuer = val.trim().to_string();
                }
            }
            "algorithm" => {
                algorithm = match val.trim().to_ascii_uppercase().as_str() {
                    "SHA1" => TotpAlgorithm::Sha1,
                    "SHA256" => TotpAlgorithm::Sha256,
                    "SHA512" => TotpAlgorithm::Sha512,
                    other => {
                        return Err(VaultError::Validation(format!(
                            "unsupported TOTP algorithm '{other}'"
                        )))
                    }
                };
            }
            "digits" => {
                digits = val
                    .trim()
                    .parse::<u8>()
                    .map_err(|_| VaultError::Validation("invalid TOTP digits".into()))?;
                if digits != 6 && digits != 8 {
                    return Err(VaultError::Validation("TOTP digits must be 6 or 8".into()));
                }
            }
            "period" => {
                period = val
                    .trim()
                    .parse::<u32>()
                    .map_err(|_| VaultError::Validation("invalid TOTP period".into()))?;
                if period == 0 || period > 300 {
                    return Err(VaultError::Validation("TOTP period out of range".into()));
                }
            }
            _ => {}
        }
    }

    // Validate secret decodes cleanly
    let _ = decode_base32(&secret)?;

    Ok(TotpConfig {
        secret,
        issuer,
        account,
        algorithm,
        digits,
        period,
    })
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Generate an RFC 6238 TOTP code at the given Unix timestamp (seconds).
pub fn generate_totp(cfg: &TotpConfig, unix_secs: u64) -> Result<TotpCode> {
    let period = if cfg.period == 0 { 30 } else { cfg.period };
    let digits = if cfg.digits == 8 { 8 } else { 6 };
    let key = decode_base32(&cfg.secret)?;
    let counter = (unix_secs / period as u64).to_be_bytes();

    let digest: Vec<u8> = match cfg.algorithm {
        TotpAlgorithm::Sha1 => {
            let mut mac = <Hmac<Sha1>>::new_from_slice(&key)
                .map_err(|e| VaultError::Crypto(e.to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha256 => {
            let mut mac = <Hmac<Sha256>>::new_from_slice(&key)
                .map_err(|e| VaultError::Crypto(e.to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
        TotpAlgorithm::Sha512 => {
            let mut mac = <Hmac<Sha512>>::new_from_slice(&key)
                .map_err(|e| VaultError::Crypto(e.to_string()))?;
            mac.update(&counter);
            mac.finalize().into_bytes().to_vec()
        }
    };

    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin_code = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let modulus = 10u32.pow(digits as u32);
    let otp = bin_code % modulus;
    let code = format!("{:0width$}", otp, width = digits as usize);
    let remaining_secs = period - (unix_secs % period as u64) as u32;

    Ok(TotpCode {
        code,
        remaining_secs,
        period,
    })
}
