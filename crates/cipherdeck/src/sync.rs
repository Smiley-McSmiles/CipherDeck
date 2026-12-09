use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use gtk::glib;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use vault_core::crypto::{FILE_MAGIC, FILE_MAGIC_V2, HEADER_LEN, HEADER_LEN_V2, LEGACY_FILE_MAGIC};
use vault_core::{
    decrypt_vault, encrypt_vault, merge_vaults, verify_vault_signature, Credentials, KdfParams,
    MergeOptions, SignatureVerification, SourceVaultInput, Vault,
};

const MAX_VAULT_DOWNLOAD_BYTES: usize = 128 * 1024 * 1024;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONFLICT_RETRIES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum SyncMode {
    #[default]
    Manual,
    Daily,
    OnChange,
}

impl SyncMode {
    pub fn from_index(idx: u32) -> Self {
        match idx {
            1 => Self::Daily,
            2 => Self::OnChange,
            _ => Self::Manual,
        }
    }

    pub fn to_index(self) -> u32 {
        match self {
            Self::Manual => 0,
            Self::Daily => 1,
            Self::OnChange => 2,
        }
    }
}

pub const AUTO_LOCK_OPTIONS: &[u32] = &[0, 1, 5, 15, 30, 60];

pub fn default_auto_lock_minutes() -> u32 {
    15
}

pub fn auto_lock_minutes_to_index(minutes: u32) -> u32 {
    AUTO_LOCK_OPTIONS
        .iter()
        .position(|&m| m == minutes)
        .unwrap_or(3) as u32
}

pub fn auto_lock_index_to_minutes(idx: u32) -> u32 {
    AUTO_LOCK_OPTIONS.get(idx as usize).copied().unwrap_or(15)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct SyncConfig {
    pub server_url: String,
    pub username: String,
    pub auth_token: String,
    pub vault_id: String,
    pub mode: SyncMode,
    pub last_sync_at: Option<String>,
    #[serde(alias = "last_synced_sha256")]
    pub last_sync_sha256: Option<String>,
    pub last_sync_revision: Option<u64>,
    pub last_error: Option<String>,
    #[serde(default = "default_auto_lock_minutes")]
    pub auto_lock_minutes: u32,
}

impl Default for SyncConfig {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            username: String::new(),
            auth_token: String::new(),
            vault_id: String::new(),
            mode: SyncMode::default(),
            last_sync_at: None,
            last_sync_sha256: None,
            last_sync_revision: None,
            last_error: None,
            auto_lock_minutes: default_auto_lock_minutes(),
        }
    }
}

impl SyncConfig {
    pub fn is_configured(&self) -> bool {
        !self.server_url.trim().is_empty() && !self.auth_token.trim().is_empty()
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct VaultMeta {
    pub vault_id: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub revision: u64,
    pub updated_at: String,
}

#[derive(Debug, Serialize)]
struct LoginRequest<'a> {
    username: &'a str,
    password: &'a str,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct LoginResponse {
    pub token: String,
    pub username: String,
    pub expires_at: String,
}

#[derive(Debug, Deserialize)]
struct VaultListResponse {
    vaults: Vec<VaultMeta>,
}

#[derive(Debug, Deserialize)]
struct HealthResponse {
    status: String,
    #[serde(default)]
    version: String,
}

#[derive(Debug, Deserialize)]
struct ApiErrorBody {
    error: String,
    message: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DownloadOutcome {
    NotModified,
    Downloaded {
        bytes: Vec<u8>,
        sha256: String,
        revision: Option<u64>,
    },
}

pub fn sync_config_path() -> PathBuf {
    glib::user_config_dir()
        .join("cipherdeck")
        .join("sync.json")
}

pub fn load_sync_config() -> SyncConfig {
    load_sync_config_from(&sync_config_path()).unwrap_or_default()
}

pub fn load_sync_config_from(path: &Path) -> Result<SyncConfig> {
    let raw = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    let cfg: SyncConfig =
        serde_json::from_str(&raw).with_context(|| format!("parsing {}", path.display()))?;
    Ok(cfg)
}

pub fn save_sync_config(cfg: &SyncConfig) -> Result<()> {
    save_sync_config_to(&sync_config_path(), cfg)
}

pub fn save_sync_config_to(path: &Path, cfg: &SyncConfig) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
        }
    }
    let json = serde_json::to_string_pretty(cfg)?;
    let tmp = path.with_extension("json.tmp");
    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(json.as_bytes())?;
        f.sync_all()?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn normalize_base_url(url: &str) -> Result<String> {
    let trimmed = url.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        bail!("Server URL is empty");
    }
    if !trimmed.starts_with("http://") && !trimmed.starts_with("https://") {
        bail!("Server URL must start with http:// or https://");
    }
    Ok(trimmed.to_string())
}

pub fn resolve_vault_id(configured: &str, vault_path: Option<&Path>) -> String {
    let candidate = if !configured.trim().is_empty() {
        configured.trim().to_string()
    } else if let Some(p) = vault_path {
        p.file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("default")
            .to_string()
    } else {
        "default".to_string()
    };

    let stripped = candidate.strip_suffix(".cdeck").unwrap_or(&candidate);
    let mut sanitized: String = stripped
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();

    while sanitized.starts_with('.') || sanitized.starts_with('-') || sanitized.starts_with('_') {
        sanitized.remove(0);
    }
    if sanitized.len() > 64 {
        sanitized.truncate(64);
    }
    if sanitized.is_empty() {
        "default".to_string()
    } else {
        sanitized
    }
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn validate_cdeck_bytes(bytes: &[u8]) -> Result<()> {
    if bytes.len() < HEADER_LEN {
        bail!(
            "Invalid .cdeck vault: file too small ({} bytes, expected >= {HEADER_LEN})",
            bytes.len()
        );
    }
    let magic = &bytes[..8];
    if magic == FILE_MAGIC_V2 {
        if bytes.len() < HEADER_LEN_V2 {
            bail!(
                "Invalid .cdeck v2 vault: file too small ({} bytes, expected >= {HEADER_LEN_V2})",
                bytes.len()
            );
        }
        return Ok(());
    }
    if magic != FILE_MAGIC && magic != LEGACY_FILE_MAGIC {
        bail!("Invalid .cdeck vault: unrecognized file header");
    }
    Ok(())
}

pub fn write_vault_atomic(path: &Path, bytes: &[u8]) -> Result<()> {
    validate_cdeck_bytes(bytes)?;
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("vault.cdeck");
    let tmp = path.with_file_name(format!(".{file_name}.sync.tmp"));
    {
        let mut opts = OpenOptions::new();
        opts.create(true).write(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

pub fn is_daily_backup_due(cfg: &SyncConfig, now: DateTime<Utc>) -> bool {
    if cfg.mode != SyncMode::Daily || !cfg.is_configured() {
        return false;
    }
    let Some(last_str) = cfg.last_sync_at.as_deref() else {
        return true;
    };
    let Ok(last_dt) = DateTime::parse_from_rfc3339(last_str) else {
        return true;
    };
    now.signed_duration_since(last_dt.with_timezone(&Utc)) >= chrono::Duration::hours(24)
}

fn http_agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(Duration::from_secs(10))
        .timeout_read(HTTP_TIMEOUT)
        .timeout_write(HTTP_TIMEOUT)
        .build()
}

#[derive(Debug, Clone)]
pub struct HttpStatusError {
    pub status: u16,
    pub message: String,
}

impl std::fmt::Display for HttpStatusError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.message)
    }
}

impl std::error::Error for HttpStatusError {}

pub fn is_http_status(err: &anyhow::Error, status: u16) -> bool {
    err.downcast_ref::<HttpStatusError>()
        .is_some_and(|e| e.status == status)
}

fn map_ureq_error(err: ureq::Error) -> anyhow::Error {
    match err {
        ureq::Error::Status(code, resp) => {
            let message = if let Ok(body) = resp.into_json::<ApiErrorBody>() {
                format!("HTTP {code} ({}): {}", body.error, body.message)
            } else {
                format!("HTTP {code}")
            };
            anyhow::Error::new(HttpStatusError {
                status: code,
                message,
            })
        }
        ureq::Error::Transport(t) => anyhow!("Network error: {t}"),
    }
}

pub fn health_check(base_url: &str) -> Result<String> {
    let base = normalize_base_url(base_url)?;
    let url = format!("{base}/health");
    let resp = http_agent()
        .get(&url)
        .call()
        .map_err(map_ureq_error)?;
    let body: HealthResponse = resp.into_json().context("parsing /health response")?;
    Ok(if body.version.is_empty() {
        body.status
    } else {
        format!("{} (v{})", body.status, body.version)
    })
}

pub fn login(base_url: &str, username: &str, password: &str) -> Result<LoginResponse> {
    let base = normalize_base_url(base_url)?;
    let user = username.trim();
    if user.is_empty() {
        bail!("Username is empty");
    }
    if password.is_empty() {
        bail!("Sync password is empty");
    }
    let url = format!("{base}/api/v1/login");
    let resp = http_agent()
        .post(&url)
        .set("Content-Type", "application/json")
        .send_json(LoginRequest {
            username: user,
            password,
        })
        .map_err(map_ureq_error)?;
    let body: LoginResponse = resp.into_json().context("parsing /api/v1/login response")?;
    Ok(body)
}

pub fn list_vaults(base_url: &str, token: &str) -> Result<Vec<VaultMeta>> {
    let base = normalize_base_url(base_url)?;
    let token = token.trim();
    if token.is_empty() {
        bail!("Auth token is empty");
    }
    let url = format!("{base}/api/v1/vaults");
    let resp = http_agent()
        .get(&url)
        .set("Authorization", &format!("Bearer {token}"))
        .call()
        .map_err(map_ureq_error)?;
    let body: VaultListResponse = resp.into_json().context("parsing /api/v1/vaults response")?;
    Ok(body.vaults)
}

pub fn get_vault_meta(base_url: &str, token: &str, vault_id: &str) -> Result<VaultMeta> {
    let base = normalize_base_url(base_url)?;
    let token = token.trim();
    if token.is_empty() {
        bail!("Auth token is empty");
    }
    let url = format!("{base}/api/v1/vaults/{vault_id}/meta");
    let resp = http_agent()
        .get(&url)
        .set("Authorization", &format!("Bearer {token}"))
        .call()
        .map_err(map_ureq_error)?;
    let meta: VaultMeta = resp.into_json().context("parsing vault metadata")?;
    Ok(meta)
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
pub enum UploadPrecondition<'a> {
    None,
    IfMatch(&'a str),
    IfNoneMatchStar,
}

pub fn upload_vault_bytes_precond(
    base_url: &str,
    token: &str,
    vault_id: &str,
    bytes: &[u8],
    precond: UploadPrecondition<'_>,
) -> Result<VaultMeta> {
    validate_cdeck_bytes(bytes)?;
    let base = normalize_base_url(base_url)?;
    let token = token.trim();
    if token.is_empty() {
        bail!("Auth token is empty");
    }
    let url = format!("{base}/api/v1/vaults/{vault_id}");
    let mut req = http_agent()
        .put(&url)
        .set("Authorization", &format!("Bearer {token}"))
        .set("Content-Type", "application/octet-stream");
    match precond {
        UploadPrecondition::None => {}
        UploadPrecondition::IfMatch(etag) => {
            req = req.set("If-Match", &format!("\"{etag}\""));
        }
        UploadPrecondition::IfNoneMatchStar => {
            req = req.set("If-None-Match", "*");
        }
    }
    let resp = req.send_bytes(bytes).map_err(map_ureq_error)?;
    let meta: VaultMeta = resp.into_json().context("parsing upload response")?;
    Ok(meta)
}

#[allow(dead_code)]
pub fn upload_vault_bytes(
    base_url: &str,
    token: &str,
    vault_id: &str,
    bytes: &[u8],
    if_match: Option<&str>,
) -> Result<VaultMeta> {
    let precond = match if_match {
        Some(etag) => UploadPrecondition::IfMatch(etag),
        None => UploadPrecondition::None,
    };
    upload_vault_bytes_precond(base_url, token, vault_id, bytes, precond)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyncAction {
    UploadedInitial,
    UploadedLocal,
    MergedAndUploaded { changes_count: usize },
    AlreadyUpToDate,
}

#[derive(Debug, Clone)]
pub struct SyncOutcome {
    pub meta: VaultMeta,
    pub action: SyncAction,
    pub merged_vault: Option<(Vault, SignatureVerification)>,
}

/// Sync a local `.cdeck` vault with the remote server, performing CRDT merge if the remote changed.
pub fn sync_vault_with_merge(
    cfg: &SyncConfig,
    vault_path: &Path,
    local_vault: Option<Vault>,
    creds: Option<&Credentials>,
    kdf: KdfParams,
) -> Result<SyncOutcome> {
    let vault_id = resolve_vault_id(&cfg.vault_id, Some(vault_path));
    let mut current_local_vault = local_vault;
    let mut local_bytes =
        fs::read(vault_path).with_context(|| format!("reading {}", vault_path.display()))?;
    validate_cdeck_bytes(&local_bytes)?;

    for attempt in 0..=MAX_CONFLICT_RETRIES {
        let remote_meta = match get_vault_meta(&cfg.server_url, &cfg.auth_token, &vault_id) {
            Ok(meta) => Some(meta),
            Err(e) if is_http_status(&e, 404) => None,
            Err(e) => return Err(e),
        };

        let Some(remote_meta) = remote_meta else {
            match upload_vault_bytes_precond(
                &cfg.server_url,
                &cfg.auth_token,
                &vault_id,
                &local_bytes,
                UploadPrecondition::IfNoneMatchStar,
            ) {
                Ok(meta) => {
                    return Ok(SyncOutcome {
                        meta,
                        action: SyncAction::UploadedInitial,
                        merged_vault: None,
                    });
                }
                Err(e) if is_http_status(&e, 409) && attempt < MAX_CONFLICT_RETRIES => {
                    continue;
                }
                Err(e) if is_http_status(&e, 409) => {
                    bail!("Sync conflict: remote vault was created concurrently");
                }
                Err(e) => return Err(e),
            }
        };

        let local_sha256 = sha256_hex(&local_bytes);
        if local_sha256 == remote_meta.sha256 {
            return Ok(SyncOutcome {
                meta: remote_meta,
                action: SyncAction::AlreadyUpToDate,
                merged_vault: None,
            });
        }

        let no_remote_changes = cfg
            .last_sync_sha256
            .as_deref()
            .is_some_and(|s| s == remote_meta.sha256);

        if no_remote_changes {
            match upload_vault_bytes_precond(
                &cfg.server_url,
                &cfg.auth_token,
                &vault_id,
                &local_bytes,
                UploadPrecondition::IfMatch(&remote_meta.sha256),
            ) {
                Ok(meta) => {
                    return Ok(SyncOutcome {
                        meta,
                        action: SyncAction::UploadedLocal,
                        merged_vault: None,
                    });
                }
                Err(e) if is_http_status(&e, 409) && attempt < MAX_CONFLICT_RETRIES => {
                    continue;
                }
                Err(e) if is_http_status(&e, 409) => {
                    bail!("Sync conflict: remote vault changed concurrently");
                }
                Err(e) => return Err(e),
            }
        }

        let (Some(ref local_v), Some(creds)) = (&current_local_vault, creds) else {
            bail!("Unlock vault to merge remote changes");
        };

        let dl = download_vault_bytes(&cfg.server_url, &cfg.auth_token, &vault_id, None)?;
        let (remote_bytes, remote_sha256) = match dl {
            DownloadOutcome::Downloaded { bytes, sha256, .. } => (bytes, sha256),
            DownloadOutcome::NotModified => {
                return Ok(SyncOutcome {
                    meta: remote_meta,
                    action: SyncAction::AlreadyUpToDate,
                    merged_vault: None,
                });
            }
        };

        let remote_dec = decrypt_vault(&remote_bytes, creds).map_err(|e| {
            anyhow!("Failed to decrypt remote vault (password mismatch or incompatible keyfile): {e}")
        })?;

        let inputs = [
            SourceVaultInput {
                label: "Local".to_string(),
                vault: local_v.clone(),
            },
            SourceVaultInput {
                label: "Remote".to_string(),
                vault: remote_dec.vault,
            },
        ];
        let mut outcome = merge_vaults(
            &inputs,
            None,
            &local_v.device_name,
            &MergeOptions::default(),
        );
        let temp_dev_id = outcome.merged.device_id;
        if temp_dev_id != local_v.device_id {
            outcome.merged.trusted_devices.remove(&temp_dev_id);
            outcome.merged.device_id = local_v.device_id;
            outcome.merged.signing_seed = local_v.signing_seed;
        }
        outcome.merged.sync_config = local_v
            .sync_config
            .clone()
            .or_else(|| inputs[1].vault.sync_config.clone());

        let merged_bytes = encrypt_vault(&mut outcome.merged, creds, kdf)?;
        let sig = verify_vault_signature(&outcome.merged);
        write_vault_atomic(vault_path, &merged_bytes)?;

        local_bytes = merged_bytes.clone();
        let changes_count = outcome.changes.len();
        current_local_vault = Some(outcome.merged.clone());

        match upload_vault_bytes_precond(
            &cfg.server_url,
            &cfg.auth_token,
            &vault_id,
            &merged_bytes,
            UploadPrecondition::IfMatch(&remote_sha256),
        ) {
            Ok(meta) => {
                return Ok(SyncOutcome {
                    meta,
                    action: SyncAction::MergedAndUploaded { changes_count },
                    merged_vault: Some((outcome.merged, sig)),
                });
            }
            Err(e) if is_http_status(&e, 409) && attempt < MAX_CONFLICT_RETRIES => {
                continue;
            }
            Err(e) if is_http_status(&e, 409) => {
                bail!("Sync conflict: remote vault changed concurrently after merge");
            }
            Err(e) => return Err(e),
        }
    }

    bail!("Sync conflict: exceeded maximum retries")
}

#[allow(dead_code)]
pub fn upload_vault_file(
    cfg: &SyncConfig,
    vault_path: &Path,
) -> Result<VaultMeta> {
    let bytes = fs::read(vault_path).with_context(|| format!("reading {}", vault_path.display()))?;
    let vault_id = resolve_vault_id(&cfg.vault_id, Some(vault_path));
    upload_vault_bytes(&cfg.server_url, &cfg.auth_token, &vault_id, &bytes, None)
}

pub fn download_vault_bytes(
    base_url: &str,
    token: &str,
    vault_id: &str,
    if_none_match: Option<&str>,
) -> Result<DownloadOutcome> {
    let base = normalize_base_url(base_url)?;
    let token = token.trim();
    if token.is_empty() {
        bail!("Auth token is empty");
    }
    let url = format!("{base}/api/v1/vaults/{vault_id}");
    let mut req = http_agent()
        .get(&url)
        .set("Authorization", &format!("Bearer {token}"));
    if let Some(etag) = if_none_match {
        req = req.set("If-None-Match", &format!("\"{etag}\""));
    }
    let resp = req.call().map_err(map_ureq_error)?;
    if resp.status() == 304 {
        return Ok(DownloadOutcome::NotModified);
    }

    let hdr_rev = resp
        .header("X-Vault-Revision")
        .and_then(|s| s.trim_matches('"').parse::<u64>().ok());
    let hdr_sha = resp
        .header("X-Vault-Sha256")
        .map(|s| s.trim_matches('"').to_string());

    let mut bytes = Vec::new();
    resp.into_reader()
        .take((MAX_VAULT_DOWNLOAD_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_VAULT_DOWNLOAD_BYTES {
        bail!("Downloaded vault exceeds maximum allowed size");
    }
    validate_cdeck_bytes(&bytes)?;
    let actual_sha = sha256_hex(&bytes);
    if let Some(ref expected) = hdr_sha {
        if !expected.eq_ignore_ascii_case(&actual_sha) {
            bail!("Downloaded vault SHA-256 mismatch (header {expected}, actual {actual_sha})");
        }
    }

    Ok(DownloadOutcome::Downloaded {
        bytes,
        sha256: actual_sha,
        revision: hdr_rev,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::net::TcpListener;
    use std::thread;

    fn sample_cdeck_bytes() -> Vec<u8> {
        let mut v = vec![0u8; 128];
        v[..8].copy_from_slice(&FILE_MAGIC);
        v[8..16].copy_from_slice(b"testbody");
        v
    }

    #[test]
    fn config_roundtrip_and_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sync.json");
        let cfg = SyncConfig {
            server_url: "https://vault.example.com".into(),
            username: "alice".into(),
            auth_token: "super-secret-token".into(),
            vault_id: "personal".into(),
            mode: SyncMode::OnChange,
            last_sync_at: Some("2026-11-28T09:30:00Z".into()),
            last_sync_sha256: Some("abc123".into()),
            last_sync_revision: Some(4),
            last_error: None,
            auto_lock_minutes: 5,
        };
        save_sync_config_to(&path, &cfg).unwrap();
        let loaded = load_sync_config_from(&path).unwrap();
        assert_eq!(loaded, cfg);
        assert_eq!(auto_lock_minutes_to_index(0), 0);
        assert_eq!(auto_lock_minutes_to_index(5), 2);
        assert_eq!(auto_lock_index_to_minutes(5), 60);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn resolve_vault_id_variants() {
        assert_eq!(
            resolve_vault_id("", Some(Path::new("/tmp/personal.cdeck"))),
            "personal"
        );
        assert_eq!(
            resolve_vault_id("my vault!.cdeck", Some(Path::new("/tmp/other.cdeck"))),
            "my-vault-"
        );
        assert_eq!(resolve_vault_id("..hidden", None), "hidden");
        assert_eq!(resolve_vault_id("", None), "default");
    }

    #[test]
    fn daily_backup_due_logic() {
        let now = DateTime::parse_from_rfc3339("2026-11-28T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut cfg = SyncConfig {
            server_url: "https://vault.example.com".into(),
            auth_token: "tok".into(),
            mode: SyncMode::Daily,
            ..Default::default()
        };
        assert!(is_daily_backup_due(&cfg, now));

        cfg.last_sync_at = Some("2026-11-28T00:00:00Z".into());
        assert!(!is_daily_backup_due(&cfg, now));

        cfg.last_sync_at = Some("2026-11-27T11:59:59Z".into());
        assert!(is_daily_backup_due(&cfg, now));

        cfg.mode = SyncMode::Manual;
        assert!(!is_daily_backup_due(&cfg, now));
    }

    #[test]
    fn validate_cdeck_rejects_invalid() {
        assert!(validate_cdeck_bytes(b"short").is_err());
        assert!(validate_cdeck_bytes(&[0u8; 100]).is_err());
        assert!(validate_cdeck_bytes(&sample_cdeck_bytes()).is_ok());
    }

    #[test]
    fn mock_http_upload_and_download() {
        let payload = sample_cdeck_bytes();
        let expected_sha = sha256_hex(&payload);
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let payload_c = payload.clone();
        let sha_c = expected_sha.clone();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut content_len = 0usize;
                let mut auth_ok = false;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("content-length:") {
                        content_len = lower["content-length:".len()..].trim().parse().unwrap();
                    }
                    if line.trim() == "Authorization: Bearer secret-tok" {
                        auth_ok = true;
                    }
                }
                assert!(auth_ok, "missing expected bearer token");
                if req_line.starts_with("PUT /api/v1/vaults/personal ") {
                    let mut body = vec![0u8; content_len];
                    reader.read_exact(&mut body).unwrap();
                    assert_eq!(body, payload_c);
                    let resp_json = format!(
                        r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":1,"updated_at":"2026-11-28T09:30:00Z"}}"#,
                        body.len(),
                        sha_c
                    );
                    let resp = format!(
                        "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_json.len(),
                        resp_json
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if req_line.starts_with("GET /api/v1/vaults/personal ") {
                    let headers = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Vault-Revision: 1\r\nX-Vault-Sha256: {}\r\nContent-Length: {}\r\n\r\n",
                        sha_c,
                        payload_c.len()
                    );
                    stream.write_all(headers.as_bytes()).unwrap();
                    stream.write_all(&payload_c).unwrap();
                } else {
                    panic!("unexpected request: {req_line}");
                }
            }
        });

        let base_url = format!("http://{addr}");
        let meta = upload_vault_bytes(&base_url, "secret-tok", "personal", &payload, None).unwrap();
        assert_eq!(meta.vault_id, "personal");
        assert_eq!(meta.sha256, expected_sha);
        assert_eq!(meta.revision, 1);

        let dl = download_vault_bytes(&base_url, "secret-tok", "personal", None).unwrap();
        assert_eq!(
            dl,
            DownloadOutcome::Downloaded {
                bytes: payload,
                sha256: expected_sha,
                revision: Some(1),
            }
        );

        handle.join().unwrap();
    }

    #[test]
    fn mock_http_login_and_list_vaults() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut req_line = String::new();
                reader.read_line(&mut req_line).unwrap();
                let mut content_len = 0usize;
                let mut auth_hdr = String::new();
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("content-length:") {
                        content_len = lower["content-length:".len()..].trim().parse().unwrap();
                    }
                    if lower.starts_with("authorization:") {
                        auth_hdr = line.trim().to_string();
                    }
                }

                if req_line.starts_with("POST /api/v1/login ") {
                    let mut body = vec![0u8; content_len];
                    reader.read_exact(&mut body).unwrap();
                    let req_json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(req_json["username"], "alice");
                    assert_eq!(req_json["password"], "sync-pass-123");
                    let resp_json = r#"{"token":"cds_abc123","username":"alice","expires_at":"2026-12-28T09:56:00Z"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_json.len(),
                        resp_json
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else if req_line.starts_with("GET /api/v1/vaults ") {
                    assert_eq!(auth_hdr, "Authorization: Bearer cds_abc123");
                    let resp_json = r#"{"vaults":[{"vault_id":"personal","size_bytes":4096,"sha256":"deadbeef","revision":2,"updated_at":"2026-11-28T09:56:00Z"}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp_json.len(),
                        resp_json
                    );
                    stream.write_all(resp.as_bytes()).unwrap();
                } else {
                    panic!("unexpected request: {req_line}");
                }
            }
        });

        let base_url = format!("http://{addr}");
        let login_resp = login(&base_url, "alice", "sync-pass-123").unwrap();
        assert_eq!(login_resp.token, "cds_abc123");
        assert_eq!(login_resp.username, "alice");

        let vaults = list_vaults(&base_url, &login_resp.token).unwrap();
        assert_eq!(vaults.len(), 1);
        assert_eq!(vaults[0].vault_id, "personal");
        assert_eq!(vaults[0].revision, 2);

        handle.join().unwrap();
    }

    struct MockReq {
        method_path: String,
        headers: std::collections::HashMap<String, String>,
        body: Vec<u8>,
    }

    fn read_http_req(stream: &mut std::net::TcpStream) -> MockReq {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut req_line = String::new();
        reader.read_line(&mut req_line).unwrap();
        let mut content_len = 0usize;
        let mut headers = std::collections::HashMap::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let kl = k.trim().to_ascii_lowercase();
                let vt = v.trim().to_string();
                if kl == "content-length" {
                    content_len = vt.parse().unwrap();
                }
                headers.insert(kl, vt);
            }
        }
        let mut body = vec![0u8; content_len];
        if content_len > 0 {
            reader.read_exact(&mut body).unwrap();
        }
        MockReq {
            method_path: req_line.trim().to_string(),
            headers,
            body,
        }
    }

    fn write_json_resp(stream: &mut std::net::TcpStream, status: &str, json: &str) {
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
            json.len(),
            json
        );
        stream.write_all(resp.as_bytes()).unwrap();
    }

    #[test]
    fn merge_on_sync_initial_404_uses_if_none_match_star() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("personal.cdeck");
        let creds = Credentials::from_password("master-pass");
        let mut local_vault = Vault::new("Personal", "linux-pc");
        let card = vault_core::Card::new_login(local_vault.device_id, "linux-pc", "Local Only");
        local_vault.add_card(card);
        let local_bytes = encrypt_vault(&mut local_vault, &creds, KdfParams::test_fast()).unwrap();
        write_vault_atomic(&vault_path, &local_bytes).unwrap();
        let expected_sha = sha256_hex(&local_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let sha_c = expected_sha.clone();
        let handle = thread::spawn(move || {
            // 1. GET /meta -> 404
            let (mut s1, _) = listener.accept().unwrap();
            let r1 = read_http_req(&mut s1);
            assert!(r1.method_path.starts_with("GET /api/v1/vaults/personal/meta "));
            write_json_resp(
                &mut s1,
                "404 Not Found",
                r#"{"error":"not_found","message":"vault not found"}"#,
            );

            // 2. PUT /vaults/personal with If-None-Match: *
            let (mut s2, _) = listener.accept().unwrap();
            let r2 = read_http_req(&mut s2);
            assert!(r2.method_path.starts_with("PUT /api/v1/vaults/personal "));
            assert_eq!(r2.headers.get("if-none-match").map(String::as_str), Some("*"));
            assert_eq!(sha256_hex(&r2.body), sha_c);
            let meta_json = format!(
                r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":1,"updated_at":"2026-11-28T10:00:00Z"}}"#,
                r2.body.len(),
                sha_c
            );
            write_json_resp(&mut s2, "201 Created", &meta_json);
        });

        let cfg = SyncConfig {
            server_url: format!("http://{addr}"),
            auth_token: "tok".into(),
            vault_id: "personal".into(),
            ..Default::default()
        };
        let outcome = sync_vault_with_merge(
            &cfg,
            &vault_path,
            Some(local_vault),
            Some(&creds),
            KdfParams::test_fast(),
        )
        .unwrap();
        assert_eq!(outcome.action, SyncAction::UploadedInitial);
        assert_eq!(outcome.meta.sha256, expected_sha);
        assert_eq!(outcome.meta.revision, 1);
        handle.join().unwrap();
    }

    #[test]
    fn merge_on_sync_no_remote_changes_uploads_with_if_match() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("personal.cdeck");
        let creds = Credentials::from_password("master-pass");
        let mut local_vault = Vault::new("Personal", "linux-pc");
        local_vault.add_card(vault_core::Card::new_login(
            local_vault.device_id,
            "linux-pc",
            "Updated Entry",
        ));
        let local_bytes = encrypt_vault(&mut local_vault, &creds, KdfParams::test_fast()).unwrap();
        write_vault_atomic(&vault_path, &local_bytes).unwrap();
        let local_sha = sha256_hex(&local_bytes);
        let base_remote_sha = "a".repeat(64);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_sha_c = base_remote_sha.clone();
        let local_sha_c = local_sha.clone();
        let handle = thread::spawn(move || {
            let (mut s1, _) = listener.accept().unwrap();
            let r1 = read_http_req(&mut s1);
            assert!(r1.method_path.starts_with("GET /api/v1/vaults/personal/meta "));
            let meta1 = format!(
                r#"{{"vault_id":"personal","size_bytes":128,"sha256":"{}","revision":3,"updated_at":"2026-11-28T10:00:00Z"}}"#,
                base_sha_c
            );
            write_json_resp(&mut s1, "200 OK", &meta1);

            let (mut s2, _) = listener.accept().unwrap();
            let r2 = read_http_req(&mut s2);
            assert!(r2.method_path.starts_with("PUT /api/v1/vaults/personal "));
            assert_eq!(
                r2.headers.get("if-match").map(String::as_str),
                Some(format!("\"{base_sha_c}\"").as_str())
            );
            assert_eq!(sha256_hex(&r2.body), local_sha_c);
            let meta2 = format!(
                r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":4,"updated_at":"2026-11-28T10:01:00Z"}}"#,
                r2.body.len(),
                local_sha_c
            );
            write_json_resp(&mut s2, "200 OK", &meta2);
        });

        let cfg = SyncConfig {
            server_url: format!("http://{addr}"),
            auth_token: "tok".into(),
            vault_id: "personal".into(),
            last_sync_sha256: Some(base_remote_sha),
            ..Default::default()
        };
        let outcome = sync_vault_with_merge(
            &cfg,
            &vault_path,
            Some(local_vault),
            Some(&creds),
            KdfParams::test_fast(),
        )
        .unwrap();
        assert_eq!(outcome.action, SyncAction::UploadedLocal);
        assert_eq!(outcome.meta.revision, 4);
        handle.join().unwrap();
    }

    #[test]
    fn merge_on_sync_merges_local_and_remote_edits_and_preserves_sync_config() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("personal.cdeck");
        let creds = Credentials::from_password("master-pass");

        let mut local_vault = Vault::new("Personal", "linux-pc");
        local_vault.sync_config = Some(vault_core::EmbeddedSyncConfig {
            server_url: "https://sync.example.com".into(),
            vault_id: "personal".into(),
            username: "alice".into(),
            auth_token: "tok".into(),
        });
        local_vault.add_card(vault_core::Card::new_login(
            local_vault.device_id,
            "linux-pc",
            "Local Entry",
        ));
        let local_bytes = encrypt_vault(&mut local_vault, &creds, KdfParams::test_fast()).unwrap();
        write_vault_atomic(&vault_path, &local_bytes).unwrap();

        let mut remote_vault = Vault::new("Personal", "android-phone");
        remote_vault.add_card(vault_core::Card::new_login(
            remote_vault.device_id,
            "android-phone",
            "Remote Entry",
        ));
        let mut deleted_card = vault_core::Card::new_login(
            remote_vault.device_id,
            "android-phone",
            "Deleted Remote",
        );
        deleted_card.deleted = Some(vault_core::Hlc::now(remote_vault.device_id));
        let deleted_id = deleted_card.id;
        remote_vault.add_card(deleted_card);
        let remote_bytes = encrypt_vault(&mut remote_vault, &creds, KdfParams::test_fast()).unwrap();
        let remote_sha = sha256_hex(&remote_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let remote_sha_c = remote_sha.clone();
        let remote_bytes_c = remote_bytes.clone();
        let creds_c = creds.clone();
        let handle = thread::spawn(move || {
            // 1. GET /meta -> remote_sha
            let (mut s1, _) = listener.accept().unwrap();
            let r1 = read_http_req(&mut s1);
            assert!(r1.method_path.starts_with("GET /api/v1/vaults/personal/meta "));
            let meta1 = format!(
                r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":5,"updated_at":"2026-11-28T10:00:00Z"}}"#,
                remote_bytes_c.len(),
                remote_sha_c
            );
            write_json_resp(&mut s1, "200 OK", &meta1);

            // 2. GET /vaults/personal -> remote_bytes
            let (mut s2, _) = listener.accept().unwrap();
            let r2 = read_http_req(&mut s2);
            assert!(r2.method_path.starts_with("GET /api/v1/vaults/personal "));
            let hdrs = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Vault-Revision: 5\r\nX-Vault-Sha256: {}\r\nContent-Length: {}\r\n\r\n",
                remote_sha_c,
                remote_bytes_c.len()
            );
            s2.write_all(hdrs.as_bytes()).unwrap();
            s2.write_all(&remote_bytes_c).unwrap();

            // 3. PUT /vaults/personal with If-Match: "<remote_sha>"
            let (mut s3, _) = listener.accept().unwrap();
            let r3 = read_http_req(&mut s3);
            assert!(r3.method_path.starts_with("PUT /api/v1/vaults/personal "));
            assert_eq!(
                r3.headers.get("if-match").map(String::as_str),
                Some(format!("\"{remote_sha_c}\"").as_str())
            );
            let uploaded_dec = decrypt_vault(&r3.body, &creds_c).unwrap();
            let titles: Vec<&str> = uploaded_dec
                .vault
                .active_cards()
                .map(|c| c.title.value.as_str())
                .collect();
            assert!(titles.contains(&"Local Entry"));
            assert!(titles.contains(&"Remote Entry"));
            assert!(uploaded_dec.vault.cards.get(&deleted_id).is_some_and(|c| c.is_deleted()));
            assert!(uploaded_dec.vault.sync_config.is_some());

            let uploaded_sha = sha256_hex(&r3.body);
            let meta2 = format!(
                r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":6,"updated_at":"2026-11-28T10:02:00Z"}}"#,
                r3.body.len(),
                uploaded_sha
            );
            write_json_resp(&mut s3, "200 OK", &meta2);
        });

        let cfg = SyncConfig {
            server_url: format!("http://{addr}"),
            auth_token: "tok".into(),
            vault_id: "personal".into(),
            last_sync_sha256: Some("0".repeat(64)),
            ..Default::default()
        };
        let outcome = sync_vault_with_merge(
            &cfg,
            &vault_path,
            Some(local_vault),
            Some(&creds),
            KdfParams::test_fast(),
        )
        .unwrap();
        assert!(matches!(
            outcome.action,
            SyncAction::MergedAndUploaded { changes_count } if changes_count >= 1
        ));
        assert_eq!(outcome.meta.revision, 6);
        let (merged_vault, _) = outcome.merged_vault.unwrap();
        let active_titles: Vec<&str> = merged_vault
            .active_cards()
            .map(|c| c.title.value.as_str())
            .collect();
        assert!(active_titles.contains(&"Local Entry"));
        assert!(active_titles.contains(&"Remote Entry"));
        assert!(merged_vault.sync_config.is_some());

        // Disk file should also be updated atomically
        let disk_dec = vault_core::load_vault_file(&vault_path, &creds).unwrap();
        assert_eq!(disk_dec.vault.active_cards().count(), 2);

        handle.join().unwrap();
    }

    #[test]
    fn merge_on_sync_retries_on_409_conflict() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("personal.cdeck");
        let creds = Credentials::from_password("master-pass");

        let mut local_vault = Vault::new("Personal", "linux-pc");
        local_vault.add_card(vault_core::Card::new_login(
            local_vault.device_id,
            "linux-pc",
            "Local Entry",
        ));
        let local_bytes = encrypt_vault(&mut local_vault, &creds, KdfParams::test_fast()).unwrap();
        write_vault_atomic(&vault_path, &local_bytes).unwrap();

        let mut remote1 = Vault::new("Personal", "phone");
        remote1.add_card(vault_core::Card::new_login(
            remote1.device_id,
            "phone",
            "Remote 1",
        ));
        let remote1_bytes = encrypt_vault(&mut remote1, &creds, KdfParams::test_fast()).unwrap();
        let remote1_sha = sha256_hex(&remote1_bytes);

        let mut remote2 = Vault::new("Personal", "tablet");
        remote2.add_card(vault_core::Card::new_login(
            remote2.device_id,
            "tablet",
            "Remote 2",
        ));
        let remote2_bytes = encrypt_vault(&mut remote2, &creds, KdfParams::test_fast()).unwrap();
        let remote2_sha = sha256_hex(&remote2_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let r1_sha = remote1_sha.clone();
        let r2_sha = remote2_sha.clone();
        let handle = thread::spawn(move || {
            // Attempt 1: GET /meta -> remote1, GET -> remote1, PUT -> 409 Conflict
            let (mut s1, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s1);
            write_json_resp(
                &mut s1,
                "200 OK",
                &format!(
                    r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":1,"updated_at":"2026-11-28T10:00:00Z"}}"#,
                    remote1_bytes.len(),
                    r1_sha
                ),
            );
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s2);
            let hdrs1 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Vault-Revision: 1\r\nX-Vault-Sha256: {}\r\nContent-Length: {}\r\n\r\n",
                r1_sha,
                remote1_bytes.len()
            );
            s2.write_all(hdrs1.as_bytes()).unwrap();
            s2.write_all(&remote1_bytes).unwrap();

            let (mut s3, _) = listener.accept().unwrap();
            let req3 = read_http_req(&mut s3);
            assert_eq!(
                req3.headers.get("if-match").map(String::as_str),
                Some(format!("\"{r1_sha}\"").as_str())
            );
            write_json_resp(
                &mut s3,
                "409 Conflict",
                r#"{"error":"conflict","message":"If-Match mismatch"}"#,
            );

            // Attempt 2: GET /meta -> remote2, GET -> remote2, PUT -> 200 OK
            let (mut s4, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s4);
            write_json_resp(
                &mut s4,
                "200 OK",
                &format!(
                    r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":2,"updated_at":"2026-11-28T10:01:00Z"}}"#,
                    remote2_bytes.len(),
                    r2_sha
                ),
            );
            let (mut s5, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s5);
            let hdrs2 = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Vault-Revision: 2\r\nX-Vault-Sha256: {}\r\nContent-Length: {}\r\n\r\n",
                r2_sha,
                remote2_bytes.len()
            );
            s5.write_all(hdrs2.as_bytes()).unwrap();
            s5.write_all(&remote2_bytes).unwrap();

            let (mut s6, _) = listener.accept().unwrap();
            let req6 = read_http_req(&mut s6);
            assert_eq!(
                req6.headers.get("if-match").map(String::as_str),
                Some(format!("\"{r2_sha}\"").as_str())
            );
            let final_sha = sha256_hex(&req6.body);
            write_json_resp(
                &mut s6,
                "200 OK",
                &format!(
                    r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":3,"updated_at":"2026-11-28T10:02:00Z"}}"#,
                    req6.body.len(),
                    final_sha
                ),
            );
        });

        let cfg = SyncConfig {
            server_url: format!("http://{addr}"),
            auth_token: "tok".into(),
            vault_id: "personal".into(),
            last_sync_sha256: Some("0".repeat(64)),
            ..Default::default()
        };
        let outcome = sync_vault_with_merge(
            &cfg,
            &vault_path,
            Some(local_vault),
            Some(&creds),
            KdfParams::test_fast(),
        )
        .unwrap();
        assert_eq!(outcome.meta.revision, 3);
        let (merged, _) = outcome.merged_vault.unwrap();
        let titles: Vec<&str> = merged.active_cards().map(|c| c.title.value.as_str()).collect();
        assert!(titles.contains(&"Local Entry"));
        assert!(titles.contains(&"Remote 1"));
        assert!(titles.contains(&"Remote 2"));

        handle.join().unwrap();
    }

    #[test]
    fn merge_on_sync_locked_or_wrong_password_does_not_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("personal.cdeck");
        let creds = Credentials::from_password("master-pass");
        let wrong_creds = Credentials::from_password("wrong-pass");

        let mut local_vault = Vault::new("Personal", "linux-pc");
        local_vault.add_card(vault_core::Card::new_login(
            local_vault.device_id,
            "linux-pc",
            "Local Entry",
        ));
        let local_bytes = encrypt_vault(&mut local_vault, &creds, KdfParams::test_fast()).unwrap();
        write_vault_atomic(&vault_path, &local_bytes).unwrap();

        let mut remote_vault = Vault::new("Personal", "phone");
        let remote_bytes = encrypt_vault(&mut remote_vault, &creds, KdfParams::test_fast()).unwrap();
        let remote_sha = sha256_hex(&remote_bytes);

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let r_sha = remote_sha.clone();
        let r_bytes = remote_bytes.clone();
        let handle = thread::spawn(move || {
            // Case 1: locked vault -> only GET /meta
            let (mut s1, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s1);
            write_json_resp(
                &mut s1,
                "200 OK",
                &format!(
                    r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":2,"updated_at":"2026-11-28T10:00:00Z"}}"#,
                    r_bytes.len(),
                    r_sha
                ),
            );

            // Case 2: wrong password -> GET /meta + GET vault (no PUT!)
            let (mut s2, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s2);
            write_json_resp(
                &mut s2,
                "200 OK",
                &format!(
                    r#"{{"vault_id":"personal","size_bytes":{},"sha256":"{}","revision":2,"updated_at":"2026-11-28T10:00:00Z"}}"#,
                    r_bytes.len(),
                    r_sha
                ),
            );
            let (mut s3, _) = listener.accept().unwrap();
            let _ = read_http_req(&mut s3);
            let hdrs = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nX-Vault-Revision: 2\r\nX-Vault-Sha256: {}\r\nContent-Length: {}\r\n\r\n",
                r_sha,
                r_bytes.len()
            );
            s3.write_all(hdrs.as_bytes()).unwrap();
            s3.write_all(&r_bytes).unwrap();
        });

        let cfg = SyncConfig {
            server_url: format!("http://{addr}"),
            auth_token: "tok".into(),
            vault_id: "personal".into(),
            last_sync_sha256: Some("0".repeat(64)),
            ..Default::default()
        };

        // Case 1: locked
        let err_locked = sync_vault_with_merge(&cfg, &vault_path, None, None, KdfParams::test_fast())
            .unwrap_err()
            .to_string();
        assert!(err_locked.contains("Unlock vault"), "unexpected: {err_locked}");
        assert_eq!(fs::read(&vault_path).unwrap(), local_bytes);

        // Case 2: wrong password
        let err_pw = sync_vault_with_merge(
            &cfg,
            &vault_path,
            Some(local_vault),
            Some(&wrong_creds),
            KdfParams::test_fast(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            err_pw.contains("decrypt") || err_pw.contains("password"),
            "unexpected: {err_pw}"
        );
        assert_eq!(fs::read(&vault_path).unwrap(), local_bytes);

        handle.join().unwrap();
    }
}
