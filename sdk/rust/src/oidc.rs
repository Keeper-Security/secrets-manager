// -*- coding: utf-8 -*-
//  _  __
// | |/ /___ ___ _ __  ___ _ _ (R)
// | ' </ -_) -_) '_ \/ -_) '_|
// |_|\_\___\___| .__/\___|_|
//              |_|
//
// Keeper Secrets Manager
// Copyright 2026 Keeper Security Inc.
// Contact: sm@keepersecurity.com
//

//! Federated (OIDC) client authentication.
//!
//! A configuration whose `authType` is `"oauth"` belongs to a federated client. It has a
//! `clientId` and an `appKey`, but no private key. Instead of signing each request, the SDK sends
//! an OIDC token issued by the identity provider that the Keeper administrator bound to the
//! client (GitHub Actions or a Kubernetes ServiceAccount, for example). The token is encrypted
//! with the request's transmission key and sent as `Authorization: EncryptedBearer <base64>`.
//! It is never sent in the clear.
//!
//! # Token source
//!
//! The SDK resolves the token again before every request attempt, including retries after a
//! throttle reply or a server key rotation, so a token that the platform rotates is never reused.
//! The sources, in order:
//!
//! 1. A function set with [`ClientOptions::set_oidc_token_function`]. The SDK calls it once for
//!    each attempt.
//! 2. A fixed token set with [`ClientOptions::set_oidc_token`]. Setting both 1 and 2 is an error.
//! 3. The file named by the `KSM_OIDC_TOKEN_FILE` environment variable, read before every
//!    request. If the variable is set but the file cannot be used, the request fails. The SDK does
//!    not fall back to `KSM_OIDC_TOKEN`.
//! 4. The `KSM_OIDC_TOKEN` environment variable.
//!
//! The token must be a compact JWT: three base64url parts joined by dots, at most
//! [`OIDC_TOKEN_MAX_LENGTH`] characters. Whitespace around it is removed.
//!
//! # Example
//!
//! ```no_run
//! use keeper_secrets_manager_core::{
//!     ClientOptionsBuilder, InMemoryKeyValueStorage, KSMRError, KvStoreType, SecretsManager,
//! };
//!
//! fn main() -> Result<(), KSMRError> {
//!     // A configuration with "authType": "oauth", a clientId and an appKey.
//!     let config_b64 = std::env::var("KSM_CONFIG").expect("KSM_CONFIG required");
//!     let storage = InMemoryKeyValueStorage::new(Some(config_b64))?;
//!     let options = ClientOptionsBuilder::new(KvStoreType::InMemory(storage))
//!         .oidc_token_function(|| std::fs::read_to_string("/var/run/secrets/oidc/token"))
//!         .build();
//!     let mut sm = SecretsManager::new(options)?;
//!     let secrets = sm.get_secrets(Vec::new())?;
//!     println!("Found {} secrets", secrets.len());
//!     Ok(())
//! }
//! ```
//!
//! [`ClientOptions::set_oidc_token_function`]: crate::core::core::ClientOptions::set_oidc_token_function
//! [`ClientOptions::set_oidc_token`]: crate::core::core::ClientOptions::set_oidc_token

use std::fmt;
use std::fs::File;
use std::io::{self, Read};
use std::sync::{Arc, Mutex, MutexGuard};

use log::{debug, warn};

use crate::config_keys::ConfigKeys;
use crate::constants::get_keeper_public_keys;
use crate::core::core::{SecretsManager, DEFAULT_KEY_ID};
use crate::custom_error::KSMRError;
use crate::storage::KeyValueStorage;

/// The `authType` value that marks a federated (OIDC) configuration.
pub const AUTH_TYPE_OIDC: &str = "oauth";

/// Names a file that holds the OIDC token. The SDK reads it before every request, so a token
/// that the platform rotates in place (a Kubernetes projected ServiceAccount token, for example)
/// is picked up on the next request.
pub const ENV_OIDC_TOKEN_FILE: &str = "KSM_OIDC_TOKEN_FILE";

/// Holds the OIDC token itself. The SDK reads it only when [`ENV_OIDC_TOKEN_FILE`] is not set.
pub const ENV_OIDC_TOKEN: &str = "KSM_OIDC_TOKEN";

/// The longest token the SDK sends, in characters. The Keeper backend rejects longer tokens.
/// A token file can be this many bytes at most, including its line end.
pub const OIDC_TOKEN_MAX_LENGTH: usize = 16384;

/// The error type that an OIDC token function returns.
pub type OidcTokenError = Box<dyn std::error::Error + Send + Sync>;

/// A function that returns the OIDC token. The SDK calls it once for every request attempt.
pub type OidcTokenFunction = Arc<dyn Fn() -> Result<String, OidcTokenError> + Send + Sync>;

const TOKEN_RULE: &str = "three base64url parts, at most 16384 characters";

const SOURCE_FUNCTION: &str = "the oidc_token_function option";
const SOURCE_OPTION: &str = "the oidc_token option";

/// Server messages for which the SDK adds a hint to the error.
fn hint_for(text: &str) -> Option<&'static str> {
    match text {
        "Token is invalid" => Some(
            "Check the token's issuer, subject, audience (https://<Keeper host>) and expiry against the federated client",
        ),
        "Unable to verify token" => Some(
            "Keeper could not fetch the issuer's signing keys (OIDC discovery or JWKS URI) over public HTTPS",
        ),
        "Federated authentication is not available" => {
            Some("Federated authentication is not enabled on this Keeper server")
        }
        "Federated authentication is only allowed for general clients"
        | "Secrets Manager access is not allowed for this client"
        | "Vault session is not available for this client" => {
            Some("Check the federated client settings with your Keeper administrator")
        }
        _ => None,
    }
}

/// A token that never prints.
#[derive(Clone)]
pub(crate) struct OidcSecret(String);

impl OidcSecret {
    pub(crate) fn new(value: String) -> Self {
        OidcSecret(value)
    }

    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for OidcSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OidcSecret([REDACTED])")
    }
}

/// Where the token options of a client are kept.
#[derive(Clone, Default)]
pub(crate) struct OidcOptions {
    pub(crate) token: Option<OidcSecret>,
    pub(crate) function: Option<OidcTokenFunction>,
}

impl fmt::Debug for OidcOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OidcOptions")
            .field("token", &self.token.as_ref().map(|_| "[REDACTED]"))
            .field("function", &self.function.as_ref().map(|_| "<fn>"))
            .finish()
    }
}

impl OidcOptions {
    /// True when a fixed token is set (an empty or blank value counts as not set).
    fn has_token(&self) -> bool {
        self.token
            .as_ref()
            .is_some_and(|token| !token.expose().trim().is_empty())
    }

    /// True when the caller set any token option.
    pub(crate) fn any(&self) -> bool {
        self.function.is_some() || self.has_token()
    }

    /// Fails when both a function and a fixed token are set.
    pub(crate) fn check_exclusive(&self) -> Result<(), KSMRError> {
        if self.function.is_some() && self.has_token() {
            return Err(KSMRError::ConfigurationError(
                "set the oidc_token option or the oidc_token_function option, not both".to_string(),
            ));
        }
        Ok(())
    }

    /// Returns the token for one request attempt, and the name of its source. See the module
    /// docs for the order. The error never holds the token, the path of the token file, or the
    /// content of the file.
    pub(crate) fn resolve(&self) -> Result<(String, &'static str), KSMRError> {
        let (raw, source) = if let Some(function) = &self.function {
            let raw = function().map_err(|e| {
                KSMRError::AuthenticationError(format!(
                    "the OIDC token function failed to return a token: {}",
                    e
                ))
            })?;
            (raw, SOURCE_FUNCTION)
        } else if self.has_token() {
            let raw = self
                .token
                .as_ref()
                .map(|token| token.expose().to_string())
                .unwrap_or_default();
            (raw, SOURCE_OPTION)
        } else if let Some(path) = env_value(ENV_OIDC_TOKEN_FILE) {
            (read_token_file(&path)?, ENV_OIDC_TOKEN_FILE)
        } else if let Some(token) = env_value(ENV_OIDC_TOKEN) {
            (token, ENV_OIDC_TOKEN)
        } else {
            return Err(KSMRError::ConfigurationError(format!(
                "no OIDC token source is configured: set the oidc_token or oidc_token_function option, or set {} or {}",
                ENV_OIDC_TOKEN_FILE, ENV_OIDC_TOKEN
            )));
        };
        Ok((check_token(&raw, source)?, source))
    }
}

/// An environment variable's value, or `None` when it is unset or blank. A value that is not
/// valid Unicode counts as unset.
fn env_value(name: &str) -> Option<String> {
    let value = std::env::var(name).ok()?;
    let value = value.trim();
    if value.is_empty() {
        None
    } else {
        Some(value.to_string())
    }
}

/// Trims the token and checks that it is a compact JWT.
fn check_token(token: &str, source: &str) -> Result<String, KSMRError> {
    let token = token.trim();
    if token.is_empty() {
        return Err(KSMRError::AuthenticationError(format!(
            "the OIDC token from {} is empty",
            source
        )));
    }
    if !is_token_shape(token) {
        return Err(KSMRError::AuthenticationError(format!(
            "the OIDC token from {} is not a signed JWT ({})",
            source, TOKEN_RULE
        )));
    }
    Ok(token.to_string())
}

/// Three non-empty base64url parts joined by dots, at most `OIDC_TOKEN_MAX_LENGTH` characters.
fn is_token_shape(token: &str) -> bool {
    if token.len() > OIDC_TOKEN_MAX_LENGTH {
        return false;
    }
    let mut parts = 0;
    for part in token.split('.') {
        parts += 1;
        if part.is_empty()
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return false;
        }
    }
    parts == 3
}

fn file_error(what: &str) -> KSMRError {
    KSMRError::AuthenticationError(format!(
        "the file named by {} {}",
        ENV_OIDC_TOKEN_FILE, what
    ))
}

/// Says what went wrong without using the text of the error, which can name the path.
fn describe(error: &io::Error) -> &'static str {
    match error.kind() {
        io::ErrorKind::NotFound => "does not exist",
        io::ErrorKind::PermissionDenied => "cannot be read: permission denied",
        _ => "cannot be read",
    }
}

/// Opens a file for reading. On Unix the open does not block, so a FIFO that replaced the path
/// after the first check cannot hang the SDK.
fn open_without_blocking(path: &str) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    options.open(path)
}

/// Reads the token file named by `KSM_OIDC_TOKEN_FILE`.
///
/// The file must be a regular file of at most [`OIDC_TOKEN_MAX_LENGTH`] bytes, including the line
/// end. Symbolic links are followed (a Kubernetes projected token is a link into the volume's
/// current data directory). A FIFO, a directory, or a device is rejected without blocking.
/// Errors never contain the path or the content.
fn read_token_file(path: &str) -> Result<String, KSMRError> {
    // Look at the path before opening it: opening a FIFO for reading would block.
    let metadata = std::fs::metadata(path).map_err(|e| file_error(describe(&e)))?;
    if !metadata.is_file() {
        return Err(file_error("is not a regular file"));
    }
    if metadata.len() > OIDC_TOKEN_MAX_LENGTH as u64 {
        return Err(too_large());
    }
    let file = open_without_blocking(path).map_err(|e| file_error(describe(&e)))?;
    read_open_token_file(file)
}

fn too_large() -> KSMRError {
    file_error(&format!("is larger than {} bytes", OIDC_TOKEN_MAX_LENGTH))
}

/// Checks the open handle again, because the path can change between the check and the open.
fn read_open_token_file(file: File) -> Result<String, KSMRError> {
    let is_regular = file.metadata().map(|m| m.is_file()).unwrap_or(false);
    if !is_regular {
        return Err(file_error("is not a regular file"));
    }
    let mut data = Vec::new();
    file.take(OIDC_TOKEN_MAX_LENGTH as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| file_error("cannot be read"))?;
    if data.len() > OIDC_TOKEN_MAX_LENGTH {
        return Err(too_large());
    }
    String::from_utf8(data).map_err(|_| file_error("does not hold text"))
}

/// Reports whether the configuration belongs to a federated (OIDC) client. Only the exact value
/// `"oauth"` counts. A case or whitespace variant is an error, so the SDK never signs a request
/// for a mistyped federated configuration. Any other value (or none) is a normal configuration.
pub(crate) fn is_federated_config<S: KeyValueStorage>(config: &S) -> Result<bool, KSMRError> {
    let auth_type = match config.get(ConfigKeys::KeyAuthType)? {
        Some(value) => value,
        None => return Ok(false),
    };
    if auth_type == AUTH_TYPE_OIDC {
        return Ok(true);
    }
    if auth_type.trim().eq_ignore_ascii_case(AUTH_TYPE_OIDC) {
        return Err(KSMRError::ConfigurationError(
            "the authType in the configuration must be 'oauth' in lowercase, with no spaces"
                .to_string(),
        ));
    }
    Ok(false)
}

/// Checks that a federated configuration has what it needs to send a request.
pub(crate) fn validate_federated_config<S: KeyValueStorage>(config: &S) -> Result<(), KSMRError> {
    for (key, name) in [
        (ConfigKeys::KeyClientId, "clientId"),
        (ConfigKeys::KeyAppKey, "appKey"),
    ] {
        let present = config
            .get(key)?
            .is_some_and(|value| !value.trim().is_empty());
        if !present {
            return Err(KSMRError::ConfigurationError(format!(
                "the OIDC configuration is missing {}",
                name
            )));
        }
    }
    Ok(())
}

/// Returns the error for a server reply that rejected a federated request. It keeps the HTTP
/// status, the server's `error` code and `message`, names the token source, and adds a hint for
/// the replies that have a known cause. It never holds the token.
pub(crate) fn rejection_error(status: u16, body: Option<&str>, source: &str) -> KSMRError {
    let parsed = body.and_then(|b| serde_json::from_str::<serde_json::Value>(b).ok());
    let field = |name: &str| -> Option<String> {
        parsed
            .as_ref()
            .and_then(|v| v.get(name))
            .and_then(|v| v.as_str())
            .map(|s| clean(s, 300))
            .filter(|s| !s.is_empty())
    };
    let code = field("result_code").or_else(|| field("error"));
    let message = field("message");

    let mut text = format!(
        "the server rejected the OIDC request (HTTP {}, {})",
        status,
        code.as_deref().unwrap_or("no error code")
    );
    if let Some(message) = &message {
        text.push_str(": ");
        text.push_str(message);
    }
    text.push_str(&format!(". The SDK sent the token from {}", source));

    let hint = message
        .as_deref()
        .and_then(hint_for)
        .or_else(|| code.as_deref().and_then(hint_for))
        .or_else(|| {
            if status == 400 && code.is_none() {
                Some("A 400 reply without a Keeper error code can mean that the request headers are too large; check the size of the OIDC token")
            } else {
                None
            }
        });
    if let Some(hint) = hint {
        text.push_str(". ");
        text.push_str(hint);
    }
    KSMRError::HTTPError(text)
}

/// Shortens server text to `max` characters and replaces control characters.
fn clean(text: &str, max: usize) -> String {
    text.trim()
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(max)
        .collect::<String>()
        .trim_end()
        .trim_end_matches('.')
        .to_string()
}

/// A server key id that a rotation could not save to the configuration. It applies only while the
/// stored id is still the one that the failed save left behind.
#[derive(Debug, Clone)]
struct UnsavedKeyId {
    stored: String,
    rotated: String,
}

/// Mutable state of a federated client. The client shares it between its clones.
#[derive(Debug, Default)]
pub(crate) struct OidcState {
    unsaved_key_id: Option<UnsavedKeyId>,
    unsaved_key_id_warned: bool,
}

pub(crate) type SharedOidcState = Arc<Mutex<OidcState>>;

fn lock(state: &SharedOidcState) -> MutexGuard<'_, OidcState> {
    // The data is plain values, so a panic in another thread cannot leave it inconsistent.
    state
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn trimmed(value: Option<String>) -> String {
    value.map(|v| v.trim().to_string()).unwrap_or_default()
}

impl SecretsManager {
    /// Returns true if the configuration belongs to a federated (OIDC) client: its `authType`
    /// is `"oauth"`.
    ///
    /// A federated client has no private key. See the [`oidc`](crate::oidc) module.
    pub fn is_federated(&self) -> bool {
        matches!(is_federated_config(&self.config), Ok(true))
    }

    /// Like [`SecretsManager::is_federated`], but an invalid `authType` is an error.
    pub(crate) fn federated(&self) -> Result<bool, KSMRError> {
        is_federated_config(&self.config)
    }

    /// Returns the server public key id for the next request of a federated client.
    ///
    /// A federated configuration may be read-only (a mounted Kubernetes Secret, for example), so
    /// the SDK does not write the default id to it. With no stored id, or an id that this SDK
    /// does not know, the default is used in memory. A rotated id that could not be saved is
    /// used while the stored id is still the one the failed save left.
    pub(crate) fn federated_server_key_id(&self) -> Result<String, KSMRError> {
        let stored = trimmed(self.config.get(ConfigKeys::KeyServerPublicKeyId)?);
        let has_custom_key = self
            .config
            .get(ConfigKeys::KeyServerPublicKey)
            .ok()
            .flatten()
            .is_some();
        if has_custom_key {
            // A custom key pairs only with its own stored id.
            if stored.is_empty() {
                return Err(KSMRError::StorageError(
                    "Error finding public key id in storage".to_string(),
                ));
            }
            return Ok(stored);
        }
        if let Some(unsaved) = &lock(&self.oidc_state).unsaved_key_id {
            if unsaved.stored == stored {
                return Ok(unsaved.rotated.clone());
            }
        }
        if stored.is_empty() || !get_keeper_public_keys().contains_key(stored.as_str()) {
            // The server answers with the id it wants.
            return Ok(DEFAULT_KEY_ID.to_string());
        }
        Ok(stored)
    }

    /// Keeps the `server_public_key_id` option of a federated client in memory, because its
    /// configuration may be read-only. Like a rotated id that could not be saved, it applies only
    /// while the stored id stays what it is now. An id this SDK does not know is ignored.
    pub(crate) fn keep_key_id_in_memory(&self, config: &crate::enums::KvStoreType, key_id: &str) {
        let key_id = key_id.trim();
        if !get_keeper_public_keys().contains_key(key_id) {
            debug!(
                "Ignoring the unknown server public key id option: {}",
                key_id
            );
            return;
        }
        let stored = trimmed(config.get(ConfigKeys::KeyServerPublicKeyId).ok().flatten());
        lock(&self.oidc_state).unsaved_key_id = Some(UnsavedKeyId {
            stored,
            rotated: key_id.to_string(),
        });
    }

    /// Stores the key id that the server asked for, for a federated client. When the
    /// configuration cannot take it, the SDK keeps the id in memory and warns once.
    pub(crate) fn remember_rotated_key_id(&mut self, key_id: &str) {
        let before = trimmed(
            self.config
                .get(ConfigKeys::KeyServerPublicKeyId)
                .ok()
                .flatten(),
        );
        let saved = self
            .config
            .set(ConfigKeys::KeyServerPublicKeyId, key_id.to_string());
        let after = self
            .config
            .get(ConfigKeys::KeyServerPublicKeyId)
            .ok()
            .flatten()
            .map(|v| v.trim().to_string());
        if saved.is_ok() && after.as_deref() == Some(key_id) {
            lock(&self.oidc_state).unsaved_key_id = None;
            return;
        }
        let mut state = lock(&self.oidc_state);
        state.unsaved_key_id = Some(UnsavedKeyId {
            stored: after.unwrap_or(before),
            rotated: key_id.to_string(),
        });
        if !state.unsaved_key_id_warned {
            state.unsaved_key_id_warned = true;
            // The error text is left out: it can name the configuration file.
            warn!("WARNING: Could not save the serverPublicKeyId to the configuration. The SDK keeps the id in memory only.");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::core::ClientOptions;
    use crate::dto::EncryptedPayload;
    use crate::enums::KvStoreType;
    use crate::storage::{FileKeyValueStorage, InMemoryKeyValueStorage};

    fn memory(json: &str) -> KvStoreType {
        KvStoreType::InMemory(InMemoryKeyValueStorage::new(Some(json.to_string())).unwrap())
    }

    fn jwt() -> String {
        "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ4In0.c2ln-_".to_string()
    }

    // ------------------------------------------------------------ token shape

    #[test]
    fn token_shape_accepts_three_base64url_parts() {
        assert!(is_token_shape("a.b.c"));
        assert!(is_token_shape(&jwt()));
        assert!(is_token_shape("A-_9.z.0"));
    }

    #[test]
    fn token_shape_rejects_everything_else() {
        for bad in [
            "",
            "abc",
            "a.b",
            "a.b.c.d",
            "a..c",
            ".b.c",
            "a.b.",
            "a b.c.d",
            "a+b.c.d",
            "a/b.c.d",
            "a=.b.c",
            "a.b.c\n",
            "\u{e9}.b.c",
            "Bearer a.b.c",
        ] {
            assert!(!is_token_shape(bad), "{bad:?} should be refused");
        }
    }

    #[test]
    fn token_shape_limit_is_16384_characters() {
        let exact = format!("{}.b.c", "a".repeat(OIDC_TOKEN_MAX_LENGTH - 4));
        assert_eq!(exact.len(), OIDC_TOKEN_MAX_LENGTH);
        assert!(is_token_shape(&exact));
        assert!(!is_token_shape(&format!("a{exact}")));
    }

    #[test]
    fn check_token_trims_and_names_the_source() {
        assert_eq!(
            check_token(&format!(" \t{}\r\n", jwt()), "x").unwrap(),
            jwt()
        );
        let empty = check_token("  ", "the source").unwrap_err().to_string();
        assert!(empty.contains("from the source is empty"), "{empty}");
        let bad = check_token("secret-value", "the source")
            .unwrap_err()
            .to_string();
        assert!(bad.contains("from the source is not a signed JWT"), "{bad}");
        assert!(!bad.contains("secret-value"), "{bad}");
    }

    // ------------------------------------------------------------ token file

    fn write(dir: &tempfile::TempDir, name: &str, content: &[u8]) -> String {
        let path = dir.path().join(name);
        std::fs::write(&path, content).unwrap();
        path.to_string_lossy().to_string()
    }

    #[test]
    fn token_file_is_read_as_text() {
        let dir = tempfile::tempdir().unwrap();
        let path = write(&dir, "token", format!("{}\n", jwt()).as_bytes());
        assert_eq!(read_token_file(&path).unwrap(), format!("{}\n", jwt()));
    }

    #[test]
    fn token_file_limit_counts_the_line_end() {
        let dir = tempfile::tempdir().unwrap();
        let limit = "a".repeat(OIDC_TOKEN_MAX_LENGTH);
        assert!(read_token_file(&write(&dir, "exact", limit.as_bytes())).is_ok());
        let error = read_token_file(&write(&dir, "over", format!("{limit}\n").as_bytes()))
            .unwrap_err()
            .to_string();
        assert!(error.contains("larger than 16384 bytes"), "{error}");
    }

    #[test]
    fn token_file_errors_say_what_is_wrong_and_hide_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("a-very-secret-name");
        let missing_text = read_token_file(&missing.to_string_lossy())
            .unwrap_err()
            .to_string();
        assert!(
            missing_text.contains("KSM_OIDC_TOKEN_FILE does not exist"),
            "{missing_text}"
        );
        let dir_text = read_token_file(&dir.path().to_string_lossy())
            .unwrap_err()
            .to_string();
        assert!(dir_text.contains("is not a regular file"), "{dir_text}");
        let binary = write(&dir, "binary", &[0xff, 0xfe]);
        let binary_text = read_token_file(&binary).unwrap_err().to_string();
        assert!(binary_text.contains("does not hold text"), "{binary_text}");
        for text in [&missing_text, &dir_text, &binary_text] {
            assert!(!text.contains("a-very-secret-name"), "{text}");
            assert!(!text.contains(&*dir.path().to_string_lossy()), "{text}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn token_file_follows_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        let real = write(&dir, "real", jwt().as_bytes());
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(read_token_file(&link.to_string_lossy()).unwrap(), jwt());
    }

    #[cfg(unix)]
    fn make_fifo(path: &std::path::Path) {
        use std::os::unix::ffi::OsStrExt;
        let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path for the duration of the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
    }

    /// Runs `f` on a thread and fails if it takes longer than `seconds`.
    #[cfg(unix)]
    fn within<T: Send + 'static>(seconds: u64, f: impl FnOnce() -> T + Send + 'static) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(std::time::Duration::from_secs(seconds))
            .expect("blocked")
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo);
        let path = fifo.to_string_lossy().to_string();
        let error = within(10, move || read_token_file(&path))
            .unwrap_err()
            .to_string();
        assert!(error.contains("is not a regular file"), "{error}");
    }

    /// The path can turn into a FIFO between the check and the open. The open must not block,
    /// and the check on the open handle must refuse it.
    #[cfg(unix)]
    #[test]
    fn a_fifo_that_replaces_the_path_after_the_check_is_refused_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo);
        let path = fifo.to_string_lossy().to_string();
        let error = within(10, move || {
            let file = open_without_blocking(&path).expect("O_NONBLOCK open of a FIFO");
            read_open_token_file(file)
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("is not a regular file"), "{error}");
    }

    // ------------------------------------------------------------ configuration

    #[test]
    fn only_the_exact_value_oauth_is_federated() {
        let federated = |auth: &str| {
            is_federated_config(&memory(
                &serde_json::json!({ "authType": auth }).to_string(),
            ))
        };
        assert!(federated("oauth").unwrap());
        assert!(!federated("").unwrap());
        assert!(!federated("signature").unwrap());
        assert!(!federated("oauth2").unwrap());
        assert!(!is_federated_config(&memory("{}")).unwrap());
        for variant in ["OAuth", "OAUTH", " oauth", "oauth ", "\toauth\n"] {
            let error = federated(variant).unwrap_err();
            assert!(
                matches!(error, KSMRError::ConfigurationError(_)),
                "{variant:?}: {error:?}"
            );
            assert!(
                error.to_string().contains("'oauth' in lowercase"),
                "{error}"
            );
        }
    }

    #[test]
    fn a_federated_config_needs_client_id_and_app_key() {
        let ok = memory(r#"{"authType":"oauth","clientId":"c","appKey":"a"}"#);
        validate_federated_config(&ok).unwrap();
        for (json, missing) in [
            (r#"{"authType":"oauth","appKey":"a"}"#, "clientId"),
            (
                r#"{"authType":"oauth","clientId":" ","appKey":"a"}"#,
                "clientId",
            ),
            (r#"{"authType":"oauth","clientId":"c"}"#, "appKey"),
            (
                r#"{"authType":"oauth","clientId":"c","appKey":""}"#,
                "appKey",
            ),
        ] {
            let error = validate_federated_config(&memory(json))
                .unwrap_err()
                .to_string();
            assert!(error.contains(&format!("missing {missing}")), "{error}");
        }
    }

    #[test]
    fn auth_type_is_a_known_key_in_both_storages() {
        // In memory.
        let mut storage = InMemoryKeyValueStorage::new(Some(
            r#"{"authType":"oauth","clientId":"c"}"#.to_string(),
        ))
        .unwrap();
        assert_eq!(
            storage.get(ConfigKeys::KeyAuthType).unwrap().as_deref(),
            Some("oauth")
        );
        storage
            .set(ConfigKeys::KeyHostname, "h.example".to_string())
            .unwrap();
        assert!(storage
            .read_storage()
            .unwrap()
            .contains_key(&ConfigKeys::KeyAuthType));

        // In a file: a rewrite keeps authType.
        let dir = tempfile::tempdir().unwrap();
        let path = write(&dir, "cfg.json", br#"{"authType":"oauth","clientId":"c"}"#);
        let mut file = FileKeyValueStorage::new(Some(path.clone())).unwrap();
        file.set(ConfigKeys::KeyServerPublicKeyId, "9".to_string())
            .unwrap();
        let saved: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["authType"], "oauth");
        assert_eq!(saved["serverPublicKeyId"], "9");

        // An unknown key is still refused.
        assert!(InMemoryKeyValueStorage::new(Some(r#"{"bogus":"x"}"#.to_string())).is_err());
        assert_eq!(ConfigKeys::KeyAuthType.value(), "authType");
        assert_eq!(
            ConfigKeys::key_from_str("authType"),
            Some(ConfigKeys::KeyAuthType)
        );
        assert_eq!(
            ConfigKeys::get_enum("authType"),
            Some(ConfigKeys::KeyAuthType)
        );
    }

    // ------------------------------------------------------------ token options

    #[test]
    fn options_refuse_both_a_function_and_a_token() {
        let mut options = OidcOptions::default();
        options.check_exclusive().unwrap();
        options.token = Some(OidcSecret::new(jwt()));
        options.check_exclusive().unwrap();
        options.function = Some(Arc::new(|| Ok(jwt())));
        assert!(options
            .check_exclusive()
            .unwrap_err()
            .to_string()
            .contains("not both"));
        // A blank token counts as not set.
        options.token = Some(OidcSecret::new("  ".to_string()));
        options.check_exclusive().unwrap();
    }

    #[test]
    fn resolve_prefers_the_function_then_the_token() {
        let mut options = OidcOptions {
            token: Some(OidcSecret::new(format!(" {} ", jwt()))),
            function: None,
        };
        assert_eq!(options.resolve().unwrap(), (jwt(), SOURCE_OPTION));
        options.function = Some(Arc::new(|| Ok("a.b.c".to_string())));
        assert_eq!(
            options.resolve().unwrap(),
            ("a.b.c".to_string(), SOURCE_FUNCTION)
        );
    }

    #[test]
    fn resolve_wraps_a_function_error_without_the_token() {
        let options = OidcOptions {
            token: None,
            function: Some(Arc::new(|| Err("idp down".into()))),
        };
        let error = options.resolve().unwrap_err();
        assert!(
            matches!(error, KSMRError::AuthenticationError(_)),
            "{error:?}"
        );
        assert!(error.to_string().contains("idp down"), "{error}");
    }

    #[test]
    fn options_debug_hides_the_token() {
        let options = OidcOptions {
            token: Some(OidcSecret::new("aaa.bbb.ccc".to_string())),
            function: Some(Arc::new(|| Ok(String::new()))),
        };
        let shown = format!("{options:?} {:?}", options.token);
        assert!(!shown.contains("aaa") && !shown.contains("bbb"), "{shown}");
        assert!(shown.contains("REDACTED"), "{shown}");
    }

    // ------------------------------------------------------------ server replies

    #[test]
    fn rejection_keeps_status_code_message_and_source() {
        let error = rejection_error(
            403,
            Some(r#"{"error":"access_denied","message":"Token is invalid"}"#),
            "KSM_OIDC_TOKEN",
        );
        assert!(matches!(error, KSMRError::HTTPError(_)));
        let text = error.to_string();
        assert!(text.contains("HTTP 403, access_denied"), "{text}");
        assert!(text.contains(": Token is invalid"), "{text}");
        assert!(
            text.contains("The SDK sent the token from KSM_OIDC_TOKEN"),
            "{text}"
        );
        assert!(text.contains("issuer, subject, audience"), "{text}");
    }

    #[test]
    fn rejection_prefers_result_code_and_cleans_server_text() {
        let text = rejection_error(
            500,
            Some(&format!(
                r#"{{"result_code":"boom","error":"other","message":"line1\nline2 {}"}}"#,
                "x".repeat(1000)
            )),
            "the oidc_token option",
        )
        .to_string();
        assert!(text.contains("HTTP 500, boom"), "{text}");
        assert!(!text.contains('\n'), "{text}");
        assert!(
            text.len() < 700,
            "the server text must be shortened: {}",
            text.len()
        );
    }

    #[test]
    fn rejection_without_a_json_body() {
        let html =
            rejection_error(400, Some("<html>too large</html>"), "KSM_OIDC_TOKEN").to_string();
        assert!(html.contains("HTTP 400, no error code"), "{html}");
        assert!(html.contains("headers are too large"), "{html}");
        assert!(!html.contains("<html>"), "{html}");
        let none = rejection_error(502, None, "KSM_OIDC_TOKEN").to_string();
        assert!(none.contains("HTTP 502, no error code"), "{none}");
        assert!(!none.contains("headers are too large"), "{none}");
    }

    #[test]
    fn every_known_message_has_a_hint() {
        for message in [
            "Token is invalid",
            "Unable to verify token",
            "Federated authentication is not available",
            "Federated authentication is only allowed for general clients",
            "Secrets Manager access is not allowed for this client",
            "Vault session is not available for this client",
        ] {
            assert!(hint_for(message).is_some(), "{message}");
        }
        assert!(hint_for("Something else").is_none());
    }

    // ------------------------------------------------------------ requests

    #[test]
    fn a_federated_payload_has_no_signature_and_hides_its_authorization() {
        let payload =
            EncryptedPayload::new_federated(vec![1, 2, 3], "EncryptedBearer QUJD".to_string());
        assert_eq!(payload.authorization_header(), "EncryptedBearer QUJD");
        assert_eq!(
            payload.authorization.as_deref(),
            Some("EncryptedBearer QUJD")
        );
        let shown = format!("{payload:?}");
        assert!(!shown.contains("QUJD"), "{shown}");
        assert!(shown.contains("REDACTED"), "{shown}");
    }

    #[test]
    fn the_authorization_header_value_is_sensitive() {
        let payload = EncryptedPayload::new_federated(vec![], "EncryptedBearer QUJD".to_string());
        let value = SecretsManager::authorization_header_value(&payload).unwrap();
        assert_eq!(value.to_str().unwrap(), "EncryptedBearer QUJD");
        assert!(value.is_sensitive());
        assert!(format!("{value:?}").contains("Sensitive"));

        let private_key = crate::crypto::CryptoUtils::generate_private_key_ecc().unwrap();
        let signature = crate::crypto::CryptoUtils::sign_data(b"data", private_key.into()).unwrap();
        let signed = EncryptedPayload::new(vec![], signature);
        let value = SecretsManager::authorization_header_value(&signed).unwrap();
        assert!(value.to_str().unwrap().starts_with("Signature "));
        assert!(signed.authorization.is_none());
    }

    #[test]
    fn a_federated_client_refuses_a_one_time_token_and_new_does_not_write() {
        let mut options = ClientOptions::new_client_options_with_token(
            "US:abcdefghijklmnop".to_string(),
            memory(r#"{"authType":"oauth","clientId":"c","appKey":"a"}"#),
        );
        options.set_oidc_token(jwt());
        let error = SecretsManager::new(options)
            .err()
            .expect("refused")
            .to_string();
        assert!(error.contains("one-time access token"), "{error}");
    }

    #[test]
    fn rotated_key_id_is_saved_when_the_storage_can_take_it() {
        let options = ClientOptions::new_client_options(memory(
            r#"{"authType":"oauth","clientId":"c","appKey":"a"}"#,
        ));
        let mut sm = SecretsManager::new(options).unwrap();
        // No stored id: the default, in memory, and nothing written.
        assert_eq!(sm.federated_server_key_id().unwrap(), "10");
        assert!(sm
            .config
            .get(ConfigKeys::KeyServerPublicKeyId)
            .unwrap()
            .is_none());
        sm.remember_rotated_key_id("12");
        assert_eq!(
            sm.config
                .get(ConfigKeys::KeyServerPublicKeyId)
                .unwrap()
                .as_deref(),
            Some("12")
        );
        assert_eq!(sm.federated_server_key_id().unwrap(), "12");
        assert!(lock(&sm.oidc_state).unsaved_key_id.is_none());
    }
}
