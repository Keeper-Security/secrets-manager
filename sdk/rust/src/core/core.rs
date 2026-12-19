// -*- coding: utf-8 -*-
//  _  __
// | |/ /___ ___ _ __  ___ _ _ (R)
// | ' </ -_) -_) '_ \/ -_) '_|
// |_|\_\___\___| .__/\___|_|
//              |_|
//
// Keeper Secrets Manager
// Copyright 2024 Keeper Security Inc.
// Contact: sm@keepersecurity.com
//

use std::env;
use std::str::FromStr;
use std::time::Duration;

use crate::cache::{self, KSMCache};
use crate::dto::dtos::{KeeperFileUpload, KeeperFolder, RecordCreate};
use crate::dto::folder_data::FolderData;
use crate::dto::payload::{CreateNsfRecordPayload, FileUploadFunctionResult};
use crate::enums::{KvStoreType, StandardFieldTypeEnum};
use crate::storage::InMemoryKeyValueStorage;
use crate::storage::KeyValueStorage;

use crate::config_keys::ConfigKeys;
use crate::constants::{get_keeper_public_keys, get_keeper_servers};
use crate::crypto::{unpad_aes_cbc, CryptoUtils};
use crate::utils::{
    self, bytes_to_string, dict_to_json, generate_random_bytes, generate_uid, generate_uid_bytes,
    url_safe_str_to_bytes,
};
use hmac::{Hmac, Mac};
use log::Level;
use reqwest::blocking::multipart;
use reqwest::header::HeaderName;
use sha2::Sha512;

use std::collections::{HashMap, HashSet};

use crate::custom_error::KSMRError;
use crate::dto::{
    validate_payload, AppData, CompleteTransactionPayload, CreateFolderPayload, CreateOptions,
    CreatePayload, DeleteFolderPayload, DeletePayload, EncryptedPayload, FileUploadPayload, Folder,
    FolderListing, FolderOptions, GetPayload, KsmHttpResponse, NsfFolder, Payload, QueryOptions,
    Record, SecretsManagerResponse, TransmissionKey, UpdateFolderPayload, UpdatePayload,
    UpdateTransactionType,
};
use crate::helpers::get_servers;
use crate::keeper_globals::{
    BASE_THROTTLE_DELAY_SEC, KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID, MAX_KEY_ROTATION_RETRIES,
    MAX_THROTTLE_RETRIES,
};
use crate::oidc::{self, OidcOptions, OidcSecret, OidcState, OidcTokenError, SharedOidcState};
use crate::utils::{base64_to_bytes, bytes_to_base64, json_to_dict, string_to_bytes};
use log::{debug, error, info, warn};
use regex::Regex;
use reqwest::header;
use serde_json::Value;

struct FetchedFolder {
    folder: KeeperFolder,
    data: Option<FolderData>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CachePolicy {
    AllowFallback,
    RequireLive,
}

/// A request ready to send: the transmission key, the encrypted payload, and, for a federated
/// (OIDC) request, the name of the token source (used in error messages).
type PreparedRequest = (TransmissionKey, EncryptedPayload, Option<&'static str>);

/// Custom post function type for HTTP request injection (used for testing and mocking).
///
/// Changed in v17.2.0 from `fn(...)` to `Arc<dyn Fn(...) + Send + Sync>` to allow
/// closures that capture state (e.g. a shared `reqwest::blocking::Client`). Existing call
/// sites using `options.set_custom_post_function(my_fn)` continue to compile unchanged
/// because bare `fn` pointers implement `Fn + Send + Sync + 'static`.
pub type CustomPostFunction = std::sync::Arc<
    dyn Fn(String, TransmissionKey, EncryptedPayload) -> Result<KsmHttpResponse, KSMRError>
        + Send
        + Sync,
>;

/// Optional sleep override used between throttle retries (primarily for testing/mocking).
/// When unset, `std::thread::sleep` is used. Mirrors [`CustomPostFunction`].
pub type CustomSleepFunction = std::sync::Arc<dyn Fn(Duration) + Send + Sync>;

/// Returns a jitter multiplier in `[-0.25, 0.25)`. Kept separate so concurrent clients
/// desynchronize their retries; unit tests exercise [`throttle_delay`] with a pinned jitter.
fn throttle_jitter() -> f64 {
    use rand::Rng;
    rand::thread_rng().gen_range(-0.25..0.25)
}

/// Reports whether `body` is a backend throttle error (`result_code`/`error` == "throttled")
/// and, if so, returns its optional `retry_after` (seconds, `>= 0`). Returns `None` for any
/// non-throttle response (including non-JSON or empty bodies) so the caller falls through to
/// normal error handling.
fn parse_throttle(body: Option<&str>) -> Option<f64> {
    let dict = json_to_dict(body?)?;
    let rc = dict
        .get("result_code")
        .or_else(|| dict.get("error"))
        .and_then(|v| v.as_str())?;
    if rc != "throttled" {
        return None;
    }
    let retry_after = match dict.get("retry_after") {
        Some(Value::Number(n)) => n.as_f64().unwrap_or(0.0),
        Some(Value::String(s)) => s.parse::<f64>().unwrap_or(0.0),
        _ => 0.0,
    };
    Some(retry_after.max(0.0))
}

/// Computes the backoff delay for a 0-based `attempt`: `retry_after` when provided (`> 0`),
/// otherwise exponential backoff (`BASE_THROTTLE_DELAY_SEC * 2**attempt` -> 11, 22, 44, 88,
/// 176s). The `jitter` fraction (typically in `[-0.25, 0.25)`) is then applied.
fn throttle_delay(attempt: u32, retry_after: f64, jitter: f64) -> Duration {
    let base = if retry_after > 0.0 {
        retry_after
    } else {
        (BASE_THROTTLE_DELAY_SEC as f64) * 2f64.powi(attempt as i32)
    };
    let secs = (base + base * jitter).max(0.0);
    Duration::from_secs_f64(secs)
}

pub struct ClientOptions {
    pub token: String,
    pub insecure_skip_verify: Option<bool>,
    pub config: KvStoreType,
    pub log_level: Level,
    pub hostname: Option<String>,
    pub proxy_url: Option<String>,
    pub server_public_key: Option<String>,
    pub server_public_key_id: Option<String>,
    cache: KSMCache,
    custom_post_function: Option<CustomPostFunction>,
    oidc: OidcOptions,
}

// The one-time token, the OIDC token, and a proxy URL (which can hold a password) stay out of
// the output.
impl std::fmt::Debug for ClientOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let redacted = |present: bool| if present { "[REDACTED]" } else { "" };
        f.debug_struct("ClientOptions")
            .field("token", &redacted(!self.token.is_empty()))
            .field("insecure_skip_verify", &self.insecure_skip_verify)
            .field(
                "config",
                &match &self.config {
                    KvStoreType::File(_) => "File",
                    KvStoreType::InMemory(_) => "InMemory",
                    KvStoreType::None => "None",
                },
            )
            .field("log_level", &self.log_level)
            .field("hostname", &self.hostname)
            .field("proxy_url", &self.proxy_url.as_ref().map(|_| "[REDACTED]"))
            .field("server_public_key", &self.server_public_key.is_some())
            .field("server_public_key_id", &self.server_public_key_id)
            .field("custom_post_function", &self.custom_post_function.is_some())
            .field("oidc", &self.oidc)
            .finish_non_exhaustive()
    }
}

impl ClientOptions {
    /// Creates a new `ClientOptions` with full control over all settings.
    ///
    /// For simpler initialization, consider using `new_client_options_with_token()` or `new_client_options()`.
    ///
    /// # Arguments
    ///
    /// * `token` - One-time token or empty string if using existing config
    /// * `config` - Storage backend (File, InMemory, or None)
    /// * `log_level` - Logging level (Info, Debug, Warn, Error)
    /// * `hostname` - Optional Keeper server hostname override
    /// * `insecure_skip_verify` - Skip SSL certificate verification (not recommended)
    /// * `proxy_url` - Optional HTTP/HTTPS proxy URL (supports authentication: `http://user:pass@host:port`)
    /// * `cache` - Cache configuration for performance optimization
    ///
    /// # Returns
    ///
    /// * `ClientOptions` - Configured options ready for `SecretsManager::new()`
    pub fn new(
        token: impl Into<String>,
        config: KvStoreType,
        log_level: Level,
        hostname: Option<String>,
        insecure_skip_verify: Option<bool>,
        proxy_url: Option<String>,
        cache: KSMCache,
    ) -> Self {
        Self {
            token: token.into(),
            config,
            log_level,
            hostname,
            insecure_skip_verify,
            proxy_url,
            server_public_key: None,
            server_public_key_id: None,
            cache,
            custom_post_function: None,
            oidc: OidcOptions::default(),
        }
    }
    /// This function is used to create client options when token is involved - for FileKeyValueStorage
    pub fn new_client_options_with_token(token: String, config: KvStoreType) -> Self {
        Self::new(
            token,
            config,
            Level::Error,
            None,
            None,
            None, // proxy_url
            cache::KSMCache::None,
        )
    }

    /// this function is used to create client options when token is not involved - for InMemoryKeyValueStorage
    pub fn new_client_options(config: KvStoreType) -> Self {
        Self::new(
            "".to_string(),
            config,
            Level::Error,
            None,
            None,
            None, // proxy_url
            cache::KSMCache::None,
        )
    }

    /// Sets the cache configuration for performance optimization.
    ///
    /// # Arguments
    ///
    /// * `cache` - Cache type (File, Memory, or None)
    pub fn set_cache(&mut self, cache: KSMCache) {
        self.cache = cache;
    }

    /// Set a custom post function for HTTP requests (primarily for testing and mocking).
    ///
    /// Accepts any closure or bare function pointer that matches the
    /// `(String, TransmissionKey, EncryptedPayload) -> Result<KsmHttpResponse, KSMRError>`
    /// signature and is `Send + Sync + 'static`. The value is wrapped in an `Arc`
    /// internally, so it is cheap to clone inside `SecretsManager`.
    ///
    /// # Example
    /// ```no_run
    /// use keeper_secrets_manager_core::core::ClientOptions;
    /// use keeper_secrets_manager_core::dto::{TransmissionKey, EncryptedPayload, KsmHttpResponse};
    /// use keeper_secrets_manager_core::custom_error::KSMRError;
    ///
    /// fn my_mock_post(url: String, _tk: TransmissionKey, _payload: EncryptedPayload) -> Result<KsmHttpResponse, KSMRError> {
    ///     Ok(KsmHttpResponse { status_code: 200, data: vec![], http_response: None })
    /// }
    ///
    /// # fn main() {
    /// let mut options = ClientOptions::new_client_options(keeper_secrets_manager_core::enums::KvStoreType::None);
    /// options.set_custom_post_function(my_mock_post);
    /// # }
    /// ```
    pub fn set_custom_post_function<F>(&mut self, f: F)
    where
        F: Fn(String, TransmissionKey, EncryptedPayload) -> Result<KsmHttpResponse, KSMRError>
            + Send
            + Sync
            + 'static,
    {
        self.custom_post_function = Some(std::sync::Arc::new(f));
    }

    /// Sets a fixed OIDC token for a federated configuration (`authType` `"oauth"`).
    ///
    /// Use it for a token that outlives the client. For a short-lived or rotated token, use
    /// [`ClientOptions::set_oidc_token_function`] or the `KSM_OIDC_TOKEN_FILE` environment
    /// variable instead. The SDK ignores the token for any other configuration. Set this option
    /// or the function option, not both. When neither is set, the SDK reads the file named by
    /// `KSM_OIDC_TOKEN_FILE` before every request, then `KSM_OIDC_TOKEN`.
    ///
    /// The token must be a compact JWT. `Debug` output hides it.
    pub fn set_oidc_token(&mut self, token: impl Into<String>) {
        self.oidc.token = Some(OidcSecret::new(token.into()));
    }

    /// Sets a function that returns the OIDC token for a federated configuration (`authType`
    /// `"oauth"`).
    ///
    /// The SDK calls it once for every request attempt, including the retries after a throttle
    /// reply or a server key rotation, so it can return a fresh token each time. It must not
    /// block for long. The SDK ignores it for any other configuration. Set this option or
    /// [`ClientOptions::set_oidc_token`], not both.
    ///
    /// # Example
    /// ```no_run
    /// use keeper_secrets_manager_core::core::ClientOptions;
    /// use keeper_secrets_manager_core::enums::KvStoreType;
    ///
    /// let mut options = ClientOptions::new_client_options(KvStoreType::None);
    /// options.set_oidc_token_function(|| std::fs::read_to_string("/var/run/secrets/oidc/token"));
    /// ```
    pub fn set_oidc_token_function<F, E>(&mut self, f: F)
    where
        F: Fn() -> Result<String, E> + Send + Sync + 'static,
        E: Into<OidcTokenError>,
    {
        self.oidc.function = Some(std::sync::Arc::new(move || f().map_err(Into::into)));
    }

    /// Sets the logging level for SDK operations.
    ///
    /// # Arguments
    ///
    /// * `log_level` - Logging level (Info, Debug, Warn, Error, Trace)
    pub fn set_log_level(&mut self, log_level: Level) {
        self.log_level = log_level;
    }

    /// Inject a custom EC public key (base64url) for isolated deployments (e.g. IL5).
    /// Takes precedence over keys derived from the OTT or stored config.
    pub fn set_server_public_key(&mut self, key_b64: &str) {
        self.server_public_key = Some(key_b64.to_string());
    }

    /// Set the server public key ID to use alongside a custom public key.
    pub fn set_server_public_key_id(&mut self, key_id: &str) {
        self.server_public_key_id = Some(key_id.to_string());
    }
}

/// Builder for [`ClientOptions`].
///
/// Use this instead of the verbose `ClientOptions::new()` constructor when you
/// only need to set a subset of options.
///
/// # Example
///
/// ```no_run
/// use keeper_secrets_manager_core::core::core::{ClientOptionsBuilder};
/// use keeper_secrets_manager_core::enums::KvStoreType;
/// use keeper_secrets_manager_core::storage::InMemoryKeyValueStorage;
/// use keeper_secrets_manager_core::custom_error::KSMRError;
///
/// fn example() -> Result<(), KSMRError> {
///     let storage = InMemoryKeyValueStorage::new(Some(std::env::var("KSM_CONFIG").unwrap()))?;
///     let options = ClientOptionsBuilder::new(KvStoreType::InMemory(storage))
///         .token("US:YOUR_ONE_TIME_TOKEN")
///         .build();
///     Ok(())
/// }
/// ```
pub struct ClientOptionsBuilder {
    token: String,
    config: KvStoreType,
    cache: cache::KSMCache,
    proxy_url: Option<String>,
    hostname: Option<String>,
    log_level: Level,
    insecure_skip_verify: Option<bool>,
    oidc: OidcOptions,
}

impl ClientOptionsBuilder {
    /// Create a builder with the required storage backend.
    pub fn new(config: KvStoreType) -> Self {
        Self {
            token: String::new(),
            config,
            cache: cache::KSMCache::None,
            proxy_url: None,
            hostname: None,
            log_level: Level::Error,
            insecure_skip_verify: None,
            oidc: OidcOptions::default(),
        }
    }

    /// Set the one-time token (required when initialising for the first time).
    pub fn token(mut self, token: &str) -> Self {
        self.token = token.to_string();
        self
    }

    /// Set a cache backend for performance optimisation.
    pub fn cache(mut self, cache: cache::KSMCache) -> Self {
        self.cache = cache;
        self
    }

    /// Set an HTTP/HTTPS proxy URL (supports `http://user:pass@host:port`).
    pub fn proxy_url(mut self, url: &str) -> Self {
        self.proxy_url = Some(url.to_string());
        self
    }

    /// Override the Keeper server hostname.
    pub fn hostname(mut self, hostname: &str) -> Self {
        self.hostname = Some(hostname.to_string());
        self
    }

    /// Set the logging level.
    pub fn log_level(mut self, level: Level) -> Self {
        self.log_level = level;
        self
    }

    /// Skip SSL certificate verification (not recommended for production).
    pub fn insecure_skip_verify(mut self, skip: bool) -> Self {
        self.insecure_skip_verify = Some(skip);
        self
    }

    /// Set a fixed OIDC token for a federated configuration. See
    /// [`ClientOptions::set_oidc_token`].
    pub fn oidc_token(mut self, token: &str) -> Self {
        self.oidc.token = Some(OidcSecret::new(token.to_string()));
        self
    }

    /// Set a function that returns the OIDC token for a federated configuration. The SDK calls
    /// it once for every request attempt. See [`ClientOptions::set_oidc_token_function`].
    pub fn oidc_token_function<F, E>(mut self, f: F) -> Self
    where
        F: Fn() -> Result<String, E> + Send + Sync + 'static,
        E: Into<OidcTokenError>,
    {
        self.oidc.function = Some(std::sync::Arc::new(move || f().map_err(Into::into)));
        self
    }

    /// Consume the builder and produce a [`ClientOptions`].
    pub fn build(self) -> ClientOptions {
        let mut options = ClientOptions::new(
            self.token,
            self.config,
            self.log_level,
            self.hostname,
            self.insecure_skip_verify,
            self.proxy_url,
            self.cache,
        );
        options.oidc = self.oidc;
        options
    }
}

pub(crate) const DEFAULT_KEY_ID: &str = "10";
const OIDC_OWNER_KEY_MISSING: &str = "The OIDC configuration has no appOwnerPublicKey. The SDK needs it to create a record in a classic shared folder or to upload a file.";
const NOTATION_PREFIX: &str = "keeper";

pub struct SecretsManager {
    pub token: String,
    pub hostname: String,
    pub verify_ssl_certs: bool,
    pub config: KvStoreType,
    pub log_level: Level,
    pub cache: KSMCache,
    pub proxy_url: Option<String>,
    custom_post_function: Option<CustomPostFunction>,
    #[cfg(test)]
    default_post_for_test: Option<CustomPostFunction>,
    /// Optional sleep override for throttle backoff (defaults to `std::thread::sleep`); tests
    /// inject a no-op/recording sleeper via [`SecretsManager::set_custom_sleep_function`].
    custom_sleep_function: Option<CustomSleepFunction>,
    /// Pre-built HTTP client shared across all operations (API calls + file downloads).
    /// Built once during init to avoid constructing reqwest::blocking::Client inside
    /// tokio::spawn_blocking, which fails due to nested runtime conflicts.
    /// See: https://github.com/seanmonstar/reqwest/issues/1017
    http_client: Option<reqwest::blocking::Client>,
    /// OIDC token options. Used only when the configuration is federated.
    pub(crate) oidc_options: OidcOptions,
    /// State of a federated client, shared by its clones.
    pub(crate) oidc_state: SharedOidcState,
}

impl Clone for SecretsManager {
    fn clone(&self) -> Self {
        SecretsManager {
            token: self.token.clone(),
            hostname: self.hostname.clone(),
            verify_ssl_certs: self.verify_ssl_certs,
            config: self.config.clone(),
            log_level: self.log_level,
            cache: self.cache.clone(),
            proxy_url: self.proxy_url.clone(),
            custom_post_function: self.custom_post_function.clone(),
            #[cfg(test)]
            default_post_for_test: self.default_post_for_test.clone(),
            custom_sleep_function: self.custom_sleep_function.clone(),
            http_client: self.http_client.clone(),
            oidc_options: self.oidc_options.clone(),
            oidc_state: self.oidc_state.clone(),
        }
    }
}

impl SecretsManager {
    /// Creates a new `SecretsManager` instance and initialises it with the provided configuration.
    ///
    /// # ⚠️ Deferred bind — this constructor makes NO network calls
    ///
    /// `new()` only sets up local state: it generates the key-pair, stores the token and
    /// hostname in the configured storage backend, and builds the HTTP client. The
    /// one-time token is **not** redeemed here.
    ///
    /// The token is redeemed on the **first method call that contacts Keeper Cloud**
    /// (typically `get_secrets`). Until that call completes successfully the configured
    /// storage is **unbound**: it contains `clientId`, `privateKey`, `hostname`, and
    /// `serverPublicKeyId`, but is **missing `appKey` and `appOwnerPublicKey`**. An
    /// unbound config cannot be loaded into a new `SecretsManager` on a future run.
    ///
    /// **If you intend to persist the config to an external store** (OS keychain,
    /// AWS Secrets Manager, HashiCorp Vault, …), call `get_secrets(vec![])` immediately
    /// after `new()` to force the bind, then export from the storage backend:
    ///
    /// ```no_run
    /// use keeper_secrets_manager_core::{
    ///     core::{ClientOptions, SecretsManager},
    ///     enums::KvStoreType,
    ///     storage::FileKeyValueStorage,
    ///     custom_error::KSMRError,
    /// };
    ///
    /// fn example() -> Result<(), KSMRError> {
    ///     let storage = FileKeyValueStorage::new(Some("config.json".to_string()))?;
    ///     let config = KvStoreType::File(storage);
    ///     let token = "US:YOUR_TOKEN".to_string();
    ///     let options = ClientOptions::new_client_options_with_token(token, config);
    ///     let mut secrets_manager = SecretsManager::new(options)?;
    ///
    ///     // IMPORTANT: the one-time token is redeemed on the FIRST network call.
    ///     // After this line the storage is fully bound (appKey + appOwnerPublicKey
    ///     // are written) and safe to persist to an external store.
    ///     secrets_manager.get_secrets(vec![])?;
    ///
    ///     Ok(())
    /// }
    /// ```
    ///
    /// # Arguments
    ///
    /// * `client_options` - Configuration options including token, storage backend, hostname, and cache settings
    ///
    /// # Returns
    ///
    /// * `Result<Self, KSMRError>` - Initialised `SecretsManager` instance or an error
    ///
    /// # Errors
    ///
    /// * `SecretManagerCreationError` - If initialisation fails (invalid token, storage error, missing config)
    pub fn new(mut client_options: ClientOptions) -> Result<Self, KSMRError> {
        let mut secrets_manager = SecretsManager {
            token: String::new(),
            hostname: String::new(),
            verify_ssl_certs: false,
            config: KvStoreType::None,
            log_level: Level::Info,
            cache: KSMCache::None,
            proxy_url: client_options.proxy_url.clone(),
            custom_post_function: client_options.custom_post_function,
            #[cfg(test)]
            default_post_for_test: None,
            custom_sleep_function: None,
            http_client: None, // built after SSL/proxy config is resolved
            oidc_options: std::mem::take(&mut client_options.oidc),
            oidc_state: SharedOidcState::new(std::sync::Mutex::new(OidcState::default())),
        };

        let mut config = client_options.config;
        // A federated client cannot redeem a one-time token. Refuse it before anything is
        // written into the configuration.
        let has_token_option = !client_options.token.trim().is_empty();
        if has_token_option && !matches!(config, KvStoreType::None) {
            Self::refuse_token_for_federated(&config)?;
        }
        if matches!(config, KvStoreType::None) {
            if env::var("KSM_CONFIG").is_ok() {
                // Create a new InMemoryKeyValueStorage instance
                let config_str = env::var("KSM_CONFIG").unwrap();
                let in_memory_storage =
                    InMemoryKeyValueStorage::new(Some(config_str)).map_err(|e| {
                        KSMRError::SecretManagerCreationError(
                            format!("Error creating InMemoryKeyValueStorage: {}", e).to_owned(),
                        )
                    })?;
                config = KvStoreType::InMemory(in_memory_storage);
                secrets_manager.config = config.clone();
            }
        } else if !client_options.token.is_empty() {
            let token_parts: Vec<&str> = client_options.token.trim().split(":").collect();
            if token_parts.len() == 1 {
                if client_options.hostname.is_none()
                    || client_options
                        .hostname
                        .as_ref()
                        .is_none_or(String::is_empty)
                {
                    return Err(KSMRError::SecretManagerCreationError(
                        "The hostname must be present in the token or provided as a parameter"
                            .to_owned(),
                    ));
                }
                secrets_manager.token = client_options.token.clone();
                secrets_manager.hostname = client_options
                    .hostname
                    .ok_or_else(|| {
                        KSMRError::SecretManagerCreationError("Hostname is required".to_owned())
                    })?
                    .clone();
            } else if token_parts[0].to_uppercase() == "IL5" && token_parts.len() == 4 {
                // Layer 2: 4-segment IL5 OTT — IL5:clientKey:keyId:serverPublicKeyBase64
                let il5_client_key = token_parts[1];
                let il5_key_id = token_parts[2];
                let il5_public_key = token_parts[3];
                if il5_client_key.is_empty() || il5_key_id.is_empty() || il5_public_key.is_empty() {
                    return Err(KSMRError::SecretManagerCreationError(
                        "IL5 token segments must not be empty".to_owned(),
                    ));
                }
                url_safe_str_to_bytes(il5_public_key).map_err(|_| {
                    KSMRError::SecretManagerCreationError(
                        "IL5 token serverPublicKey segment is not valid base64".to_owned(),
                    )
                })?;
                let keeper_servers = get_keeper_servers();
                secrets_manager.hostname = keeper_servers
                    .get("IL5")
                    .map(|h| h.to_string())
                    .unwrap_or_else(|| "il5.keepersecurity.us".to_string());
                secrets_manager.token = il5_client_key.to_string();
                client_options.server_public_key = Some(il5_public_key.to_string());
                client_options.server_public_key_id = Some(il5_key_id.to_string());
            } else {
                let token_host_key = token_parts[0].to_uppercase();
                let keeper_servers = get_keeper_servers();
                let token_host = keeper_servers.get(token_host_key.as_str());
                secrets_manager.hostname = if let Some(host) = token_host {
                    host.to_string()
                } else {
                    token_parts[0].to_string().to_owned()
                };
                secrets_manager.token = token_parts[1].to_string();
            }
            if secrets_manager.token.is_empty() {
                secrets_manager.token = client_options.token.clone();
            }
        }

        if !client_options.cache.is_none() {
            secrets_manager.cache = client_options.cache;
        }

        secrets_manager.verify_ssl_certs = !client_options.insecure_skip_verify.unwrap_or(false);
        if env::var("KSM_SKIP_VERIFY").is_ok() {
            let env_skip_verify = env::var("KSM_SKIP_VERIFY").unwrap().parse::<bool>();
            match env_skip_verify {
                Ok(skip_verify) => secrets_manager.verify_ssl_certs = !skip_verify,
                Err(e) => {
                    return Err(KSMRError::SecretManagerCreationError(format!(
                        "Error parsing KSM_SKIP_VERIFY to a boolean value: {}",
                        e
                    )));
                }
            }
        }

        if matches!(config, KvStoreType::None) {
            config = KvStoreType::File(crate::storage::FileKeyValueStorage::new(None)?);
        }

        // The same check for a configuration that was resolved above (KSM_CONFIG or the
        // default file). Nothing has been written yet.
        let federated = Self::detect_federated(&config)?;
        if federated {
            if has_token_option {
                Self::refuse_token_for_federated(&config)?;
            }
            // A blank token counts as no token (the check above trims it). Drop what the token
            // parse above took from the options, so nothing is written to this configuration.
            secrets_manager.token.clear();
            secrets_manager.hostname.clear();
            secrets_manager.oidc_options.check_exclusive()?;
            oidc::validate_federated_config(&config)?;
            if config
                .get(ConfigKeys::KeyOwnerPublicKey)?
                .is_none_or(|key| key.trim().is_empty())
            {
                warn!("WARNING: The OIDC configuration has no appOwnerPublicKey. Reads work, but creating records in classic shared folders and uploading files will fail.");
            }
        } else if secrets_manager.oidc_options.any() {
            warn!("An OIDC token option is set, but the configuration is not a federated (authType 'oauth') configuration. The SDK ignores the token and signs requests.");
        }

        if !secrets_manager.token.is_empty() {
            config
                .set(ConfigKeys::KeyClientKey, secrets_manager.token.clone())
                .map_err(|e| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error setting client key in config: {}",
                        e
                    ))
                })?;
        }
        if !secrets_manager.hostname.is_empty() {
            config
                .set(ConfigKeys::KeyHostname, secrets_manager.hostname.clone())
                .map_err(|e| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error setting hostname in config: {}",
                        e
                    ))
                })?;
        }

        // Layer 3: programmatic key injection (takes precedence over token-derived values)
        if let Some(ref spk) = client_options.server_public_key {
            config
                .set(ConfigKeys::KeyServerPublicKey, spk.clone())
                .map_err(|e| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error setting server public key in config: {}",
                        e
                    ))
                })?;
        }
        if let (true, None, Some(spk_id)) = (
            federated,
            &client_options.server_public_key,
            &client_options.server_public_key_id,
        ) {
            // The configuration may be read-only: keep the id in memory.
            secrets_manager.keep_key_id_in_memory(&config, spk_id);
        } else if let Some(ref spk_id) = client_options.server_public_key_id {
            config
                .set(ConfigKeys::KeyServerPublicKeyId, spk_id.clone())
                .map_err(|e| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error setting server public key id in config: {}",
                        e
                    ))
                })?;
        }

        info!("Initializing SecretsManager and values are set");

        let server_public_key_id: Option<String> =
            config.get(ConfigKeys::KeyServerPublicKeyId).map_err(|e| {
                KSMRError::SecretManagerCreationError(format!(
                    "Failed to retrieve the server public key id from config: {}",
                    e
                ))
            })?;
        let keeper_public_keys = get_keeper_public_keys();
        let has_custom_public_key = config
            .get(ConfigKeys::KeyServerPublicKey)
            .ok()
            .flatten()
            .is_some();
        if federated {
            // The configuration may be read-only (a mounted Secret). Nothing is written to it
            // here: a missing or unknown key id is replaced by the default in memory, for each
            // request.
            if server_public_key_id.is_none() {
                debug!(
                    "Federated configuration has no server public key id; using the default in memory: {}",
                    DEFAULT_KEY_ID
                );
            }
        } else if server_public_key_id.is_none() {
            debug!("Setting public key id to the default: {}", DEFAULT_KEY_ID);
            config
                .set(ConfigKeys::KeyServerPublicKeyId, DEFAULT_KEY_ID.to_string())
                .map_err(|e| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error setting server public key id in config: {}",
                        e
                    ))
                })?;
        } else if let Some(key_id) = &server_public_key_id {
            if !keeper_public_keys.contains_key(key_id.as_str()) && !has_custom_public_key {
                debug!(
                    "Public key id {} does not exists, set to default : {}",
                    key_id, DEFAULT_KEY_ID
                );
                config
                    .set(ConfigKeys::KeyServerPublicKeyId, DEFAULT_KEY_ID.to_string())
                    .map_err(|e| {
                        KSMRError::SecretManagerCreationError(format!(
                            "Error setting server public key id in config: {}",
                            e
                        ))
                    })?;
            }
        }
        secrets_manager.config = config.clone();

        // A federated client is never bound and has no key pair to generate, so it skips the
        // one-time token path of `_init`.
        let mut sm = if federated {
            secrets_manager
        } else {
            secrets_manager._init()?
        };

        // Build a shared HTTP client once, outside any async runtime.
        // Reused for API calls and file downloads. Avoids constructing
        // reqwest::blocking::Client inside tokio::spawn_blocking which fails
        // due to nested runtime conflicts (reqwest#1017).
        let mut client_builder =
            reqwest::blocking::Client::builder().danger_accept_invalid_certs(sm.skip_ssl_verify());
        if let Some(proxy_url) = &sm.proxy_url {
            let proxy = SecretsManager::build_proxy(proxy_url)?;
            client_builder = client_builder.proxy(proxy);
        }
        sm.http_client = Some(client_builder.build().map_err(|e| {
            KSMRError::SecretManagerCreationError(format!("Failed to build HTTP client: {}", e))
        })?);

        Ok(sm)
    }

    /// Reports whether the configuration is federated. A malformed `authType` is an error. A
    /// storage that cannot be read counts as not federated here: the steps that follow read the
    /// storage again and report that error as they did before.
    fn detect_federated(config: &KvStoreType) -> Result<bool, KSMRError> {
        match oidc::is_federated_config(config) {
            Err(error @ KSMRError::ConfigurationError(_)) => Err(error),
            other => Ok(other.unwrap_or(false)),
        }
    }

    /// Fails when a federated configuration meets a one-time token.
    fn refuse_token_for_federated(config: &KvStoreType) -> Result<(), KSMRError> {
        if Self::detect_federated(config)? {
            return Err(KSMRError::ConfigurationError(
                "a one-time access token cannot be used with a federated (authType 'oauth') configuration"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// Returns true if TLS certificate verification should be skipped.
    /// Single source of truth for converting `verify_ssl_certs` to the
    /// reqwest `danger_accept_invalid_certs` polarity.
    pub(crate) fn skip_ssl_verify(&self) -> bool {
        !self.verify_ssl_certs
    }

    fn _init(&mut self) -> Result<Self, KSMRError> {
        if !self.verify_ssl_certs {
            debug!("WARNING: Running without SSL cert verification. Execute 'SecretsManager(..., verify_ssl_certs=True)' or 'KSM_SKIP_VERIFY=FALSE' to enable verification.");
        }

        let client_id = self.config.get(ConfigKeys::KeyClientId).map_err(|e| {
            KSMRError::SecretManagerCreationError(format!(
                "Error getting client key from config: {}",
                e
            ))
        })?;

        let client_id_copy = client_id.clone();
        let client_id_empty_state = match client_id_copy {
            Some(client_id) => client_id.is_empty(),
            None => true,
        };
        let mut unbound_token = false;
        if !self.token.is_empty() {
            unbound_token = true;
            if !client_id_empty_state {
                let client_key = self.token.clone();
                let client_key_bytes = url_safe_str_to_bytes(&client_key).map_err(|e| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error parsing client key to bytes: {}",
                        e
                    ))
                })?;

                let client_key_hash = Hmac::<Sha512>::new_from_slice(client_key_bytes.as_slice())
                    .map_err(|e| {
                        KSMRError::SecretManagerCreationError(format!("Error creating HMAC: {}", e))
                    })?
                    .chain_update(b"KEEPER_SECRETS_MANAGER_CLIENT_ID")
                    .finalize()
                    .into_bytes()
                    .to_vec();

                let token_client_id: String = bytes_to_base64(&client_key_hash);
                match client_id {
                    Some(client_id) => {
                        if token_client_id == client_id {
                            let app_key = self.config.get(ConfigKeys::KeyAppKey).map_err(|e| {
                                KSMRError::SecretManagerCreationError(format!(
                                    "Error getting app key from config: {}",
                                    e
                                ))
                            })?;
                            if app_key.is_some() {
                                unbound_token = false;
                                warn!("the storage is already initiated with the same token",);
                            } else {
                                warn!("the storage is already initiated but not bound");
                            }
                        } else {
                            return Err(KSMRError::SecretManagerCreationError(format!("The provided token does not match the client id and is initiated with a different token - client ID: {}", client_id)));
                        }
                    }
                    None => {
                        warn!("the storage is already initiated but not bound");
                    }
                }
            }
        }

        if !(client_id_empty_state || unbound_token) {
            debug!("Already bound to the token");

            let client_key = self.config.get(ConfigKeys::KeyClientKey).map_err(|e| {
                KSMRError::SecretManagerCreationError(format!(
                    "Error getting client key from config: {}",
                    e
                ))
            })?;
            if client_key.is_none() {
                let _ = self.config.delete(ConfigKeys::KeyClientKey).map_err(|er| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error deleting client key: {}",
                        er
                    ))
                });
            }
            return Ok(self.clone());
        } else {
            let existing_secret_key = self
                .load_secret_key()
                .map_err(|err| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error loading secret key: {}",
                        err
                    ))
                })?
                .clone();

            if existing_secret_key.is_empty() {
                return Err(KSMRError::SecretManagerCreationError(
                    "Failed to load existing secret key and cannot locate One time password"
                        .to_string(),
                ));
            }

            let existing_secret_key_bytes = url_safe_str_to_bytes(&existing_secret_key)
                .map_err(|err| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error parsing existing secret key to bytes: {}",
                        err
                    ))
                })?
                .clone();

            let existing_secret_key_hash_bytes =
                Hmac::<Sha512>::new_from_slice(existing_secret_key_bytes.as_slice())
                    .map_err(|e| {
                        KSMRError::SecretManagerCreationError(format!("Error creating HMAC: {}", e))
                    })?
                    .chain_update(b"KEEPER_SECRETS_MANAGER_CLIENT_ID")
                    .finalize()
                    .into_bytes()
                    .to_vec();

            let existing_secret_key_hash = bytes_to_base64(&existing_secret_key_hash_bytes);

            let _ = self.config.delete(ConfigKeys::KeyClientId).map_err(|err| {
                KSMRError::SecretManagerCreationError(format!("Error deleting client id: {}", err))
            })?;
            let _ = self
                .config
                .delete(ConfigKeys::KeyPrivateKey)
                .map_err(|err| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error deleting private key: {}",
                        err
                    ))
                })?;

            let client_id_check = self.config.get(ConfigKeys::KeyClientId).map_err(|e| {
                KSMRError::SecretManagerCreationError(format!(
                    "Error getting client id from config: {}",
                    e
                ))
            })?;
            if client_id_check.is_none() {
                self.config.delete(ConfigKeys::KeyAppKey).map_err(|err| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error deleting app key: {}",
                        err
                    ))
                })?;
            };

            self.config
                .set(ConfigKeys::KeyClientId, existing_secret_key_hash.clone())
                .map_err(|e| {
                    KSMRError::SecretManagerCreationError(format!(
                        "Error setting client id in config: {}",
                        e
                    ))
                })?;

            let private_key = self.config.get(ConfigKeys::KeyPrivateKey).map_err(|err| {
                KSMRError::SecretManagerCreationError(format!(
                    "Error getting private key from config: {}",
                    err
                ))
            })?;

            let private_key_value = match private_key {
                Some(value) => value.clone(),
                None => "".to_string(),
            };

            if private_key_value.is_empty() {
                let private_key_der = CryptoUtils::generate_private_key_der()?;
                let _y = private_key_der.to_vec();
                let private_key_set_result = self
                    .config
                    .set(ConfigKeys::KeyPrivateKey, bytes_to_base64(&private_key_der));
                let _ = match private_key_set_result {
                    Ok(_) => Ok(self.clone()),
                    Err(err) => Err(KSMRError::SecretManagerCreationError(format!(
                        "Error setting private key: {}",
                        err
                    ))),
                };
            }
        }

        Ok(self.clone())
    }

    pub fn load_secret_key(&self) -> Result<String, KSMRError> {
        let mut current_secret_key = "".to_string();

        // implementation of load_secret_key method
        // First check if we already have a parsed token in self.token (without region prefix)
        if !self.token.is_empty() {
            current_secret_key = self.token.clone();
            info!("Secret key found in SecretsManager token");
        }

        // Then check environment variable (parse it if it has region prefix)
        if current_secret_key.is_empty() {
            let env_secret_key = env::var("KSM_TOKEN")
                .ok()
                .filter(|val| !val.is_empty())
                .unwrap_or("".to_string());

            if !env_secret_key.is_empty() {
                // Parse token to remove region prefix if present
                let token_parts: Vec<&str> = env_secret_key.trim().split(':').collect();
                current_secret_key = if token_parts.len() > 1 {
                    token_parts[1].to_string()
                } else {
                    env_secret_key
                };
                info!("Secret key found in environment variable");
            }
        }

        if current_secret_key.is_empty() {
            let config_secret_key = self.config.get(ConfigKeys::KeyClientKey)?;
            if let Some(key) = config_secret_key {
                current_secret_key = key.clone();
                info!("Secret key found in configuration file");
            }
        }

        Ok(current_secret_key)
    }

    pub fn generate_transmission_key(
        key_id: &str,
        custom_public_key_b64: Option<&str>,
    ) -> Result<TransmissionKey, KSMRError> {
        let transmission_key = generate_random_bytes(32);
        let server_public_key_b64 = if let Some(custom_key) = custom_public_key_b64 {
            custom_key.to_string()
        } else {
            let keeper_public_keys = get_keeper_public_keys();
            if !keeper_public_keys.contains_key(key_id) {
                return Err(KSMRError::SecretManagerCreationError(format!(
                    "Public key not found for key id: {}",
                    key_id
                )));
            }
            keeper_public_keys.get(key_id).unwrap().clone()
        };
        let server_public_key_raw_key_bytes = url_safe_str_to_bytes(&server_public_key_b64)
            .map_err(|e| {
                KSMRError::CryptoError(format!("Failed to decode server public key: {}", e))
            })?;
        let encrypted_key =
            CryptoUtils::public_encrypt(&transmission_key, &server_public_key_raw_key_bytes, None)?;

        Ok(TransmissionKey::new(
            key_id.to_owned(),
            transmission_key,
            encrypted_key,
        ))
    }

    fn prepare_get_payload(
        self,
        storage: KvStoreType,
        query_options: Option<QueryOptions>,
    ) -> Result<GetPayload, KSMRError> {
        let client_version = KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string();
        // A federated client has no private key, and it is never bound: the request carries no
        // public key. Check the configuration first, so a missing appKey is reported as such.
        if oidc::is_federated_config(&storage)? {
            oidc::validate_federated_config(&storage)?;
        }
        let client_id = storage
            .get(crate::config_keys::ConfigKeys::KeyClientId)
            .map_err(|_| KSMRError::StorageError("Client ID not found".to_string()))?
            .ok_or_else(|| KSMRError::StorageError("Client ID not found".to_string()))?;

        let app_key_str_option = storage.get(ConfigKeys::KeyAppKey)?;
        let app_key_str = match app_key_str_option {
            Some(key_str) => key_str.to_owned(),
            None => "".to_string(),
        };
        let mut public_key_bytes = Vec::new();
        if app_key_str.is_empty() {
            let private_key: String = match storage.get(ConfigKeys::KeyPrivateKey)? {
                Some(private_key) => private_key,
                None => "".to_string(),
            };
            if private_key.is_empty() {
                return Err(KSMRError::StorageError(
                    "Could not find private key when retrieving error".to_string(),
                ));
            }
            public_key_bytes = CryptoUtils::extract_public_key_bytes(&private_key)?;
        };

        let base_64_public_key = match public_key_bytes.len() {
            0 => None,
            _ => Some(bytes_to_base64(&public_key_bytes)),
        };

        let mut get_payload =
            GetPayload::new(client_version, client_id, base_64_public_key, None, None);
        if let Some(query_options_data) = query_options {
            get_payload
                .set_optional_field("records_filter", query_options_data.get_records_filter());
            get_payload
                .set_optional_field("folders_filter", query_options_data.get_folders_filter());
            get_payload.request_links = query_options_data.request_links;
        }
        Ok(get_payload)
    }

    /// Build a reqwest::Proxy from a proxy URL string.
    /// Supports authentication via URL format: http://user:pass@host:port
    fn build_proxy(proxy_url: &str) -> Result<reqwest::Proxy, KSMRError> {
        use reqwest::Proxy;

        // Parse URL to extract credentials if present
        // Keep proxy_url out of the message. It can hold the proxy password.
        let url = reqwest::Url::parse(proxy_url).map_err(|e| {
            KSMRError::ConfigurationError(format!(
                "Invalid proxy_url: {}. Use an HTTP or HTTPS proxy URL. \
                 Credentials are optional. Example: http://user:pass@host:port",
                e
            ))
        })?;

        // Create proxy for all protocols (HTTP and HTTPS)
        let mut proxy = Proxy::all(proxy_url).map_err(|e| {
            KSMRError::ConfigurationError(format!("Failed to configure proxy: {}", e))
        })?;

        // Extract and apply credentials if present in URL
        if !url.username().is_empty() {
            let username = url.username();
            let password = url.password().unwrap_or("");
            proxy = proxy.basic_auth(username, password);
        }

        Ok(proxy)
    }

    #[cfg(test)]
    pub(crate) fn set_default_post_for_test(&mut self, post: CustomPostFunction) {
        self.default_post_for_test = Some(post);
    }

    /// Builds the `Authorization` header value: `Signature ...` for a signed request, or
    /// `EncryptedBearer ...` for a federated one. It is marked sensitive, so HTTP client logs
    /// show no value.
    pub(crate) fn authorization_header_value(
        payload: &EncryptedPayload,
    ) -> Result<header::HeaderValue, KSMRError> {
        let mut value =
            header::HeaderValue::from_str(&payload.authorization_header()).map_err(|_| {
                KSMRError::HTTPError("The Authorization header is not valid".to_string())
            })?;
        value.set_sensitive(true);
        Ok(value)
    }

    /// `_verify_ssl_certificates` is accepted for API compatibility but ignored;
    /// TLS verification is controlled by `verify_ssl_certs` set in `SecretsManager::new()`.
    pub fn post_function(
        self,
        url: String,
        transmission_key: TransmissionKey,
        encrypted_payload_and_signature: EncryptedPayload,
        _verify_ssl_certificates: bool,
    ) -> Result<KsmHttpResponse, KSMRError> {
        #[cfg(test)]
        if let Some(post) = &self.default_post_for_test {
            return post(url, transmission_key, encrypted_payload_and_signature);
        }

        let auth_value = Self::authorization_header_value(&encrypted_payload_and_signature)?;
        let gzip_deflate = "gzip, deflate".to_string();
        let transmission_key_for_header = bytes_to_base64(&transmission_key.encrypted_key);
        let transmission_key_header_name =
            HeaderName::from_str("TransmissionKey").map_err(|err| {
                KSMRError::SecretManagerCreationError(format!(
                    "error creating header name: {}",
                    err
                ))
            })?;
        let public_key_header_name = HeaderName::from_str("PublicKeyId").map_err(|err| {
            KSMRError::SecretManagerCreationError(format!("error creating header name: {}", err))
        })?;
        let gzip_header_name = HeaderName::from_str("Accept-Encoding").map_err(|err| {
            KSMRError::SecretManagerCreationError(format!("error creating header name: {}", err))
        })?;
        let public_key_for_header = transmission_key.public_key_id.to_string();

        let client = self
            .http_client
            .as_ref()
            .ok_or_else(|| {
                KSMRError::SecretManagerCreationError("HTTP client not initialized".to_string())
            })?
            .clone();

        let request_builder = client
            .post(url)
            .header(header::CONTENT_TYPE, "application/octet-stream")
            .header(
                header::CONTENT_LENGTH,
                encrypted_payload_and_signature.encrypted_payload.len(),
            )
            .header(header::AUTHORIZATION, auth_value)
            .header(transmission_key_header_name, transmission_key_for_header)
            .header(public_key_header_name, public_key_for_header)
            .header(gzip_header_name, gzip_deflate)
            .body(encrypted_payload_and_signature.encrypted_payload);

        let response = request_builder
            .send()
            .map_err(|err| KSMRError::HTTPError(err.to_string()))?;

        let response_status = response.status().as_u16();
        let response_bytes = response
            .bytes()
            .map_err(|err| KSMRError::HTTPError(err.to_string()))?;

        let ksm = KsmHttpResponse::new(
            response_status,
            response_bytes.to_vec(),
            String::from_utf8_lossy(&response_bytes).to_string(),
        );

        Ok(ksm)
    }

    /// Encrypts the request body with the transmission key.
    fn encrypt_payload_body(
        transmission_key: &TransmissionKey,
        payload: &dyn Payload,
    ) -> Result<Vec<u8>, KSMRError> {
        validate_payload(payload)?;

        let payload_json_str = payload
            .to_json()
            .map_err(|err| KSMRError::SerializationError(err.to_string()))?;

        // Debug logging to verify payload content
        debug!("Payload JSON before encryption: {}", payload_json_str);

        let payload_bytes = string_to_bytes(&payload_json_str);

        CryptoUtils::encrypt_aes_gcm(&payload_bytes, &transmission_key.key, None)
            .map_err(|err| KSMRError::CryptoError(err.to_string()))
    }

    /// Builds a federated (OIDC) request. A federated client has no private key, so nothing is
    /// signed. The token is encrypted with this request's transmission key, with the same
    /// AES-GCM routine as the body, and is never sent in the clear.
    fn encrypt_federated_payload(
        transmission_key: &TransmissionKey,
        payload: &dyn Payload,
        token: &str,
    ) -> Result<EncryptedPayload, KSMRError> {
        let encrypted_payload = Self::encrypt_payload_body(transmission_key, payload)?;
        let encrypted_token =
            CryptoUtils::encrypt_aes_gcm(token.as_bytes(), &transmission_key.key, None).map_err(
                |_| KSMRError::CryptoError("error encrypting the OIDC token".to_string()),
            )?;
        Ok(EncryptedPayload::new_federated(
            encrypted_payload,
            format!("EncryptedBearer {}", bytes_to_base64(&encrypted_token)),
        ))
    }

    fn encrypt_and_sign_payload(
        storage: KvStoreType,
        transmission_key: TransmissionKey,
        payload: &dyn Payload,
    ) -> Result<EncryptedPayload, KSMRError> {
        let encrypted_payload = Self::encrypt_payload_body(&transmission_key, payload)?;

        let encrypted_key = transmission_key.encrypted_key.clone();
        let encrypted_payload_clone = encrypted_payload.clone();
        let signature_base = encrypted_key
            .clone()
            .into_iter()
            .chain(encrypted_payload_clone.iter().cloned())
            .collect::<Vec<u8>>();

        let der_private_key = storage
            .get(ConfigKeys::KeyPrivateKey)
            .map_err(|_| KSMRError::StorageError("Private key not found".to_string()))?
            .ok_or_else(|| KSMRError::StorageError("Private key not found".to_string()))?;

        let private_key = CryptoUtils::der_base64_private_key_to_private_key(&der_private_key)
            .map_err(|err| KSMRError::CryptoError(err.to_string()))?;

        let signature = CryptoUtils::sign_data(&signature_base, private_key)
            .map_err(|err| KSMRError::CryptoError(err.to_string()))?;

        let private_key_for_verification =
            CryptoUtils::der_base64_private_key_to_private_key(&der_private_key)
                .map_err(|err| KSMRError::CryptoError(err.to_string()))?;

        //validate sign here
        let signature_validity = CryptoUtils::validate_signature(
            &signature_base,
            signature.as_bytes(),
            &private_key_for_verification.public_key().to_sec1_bytes(),
        )?;

        if signature_validity {
            info!("signature has been verified");
        }

        Ok(EncryptedPayload::new(encrypted_payload, signature))
    }

    /// True if the reply body is the server's "use a different public key" reply.
    fn is_key_rotation_reply(body: Option<&str>) -> bool {
        body.and_then(|b| serde_json::from_str::<Value>(b).ok())
            .is_some_and(|v| {
                v.get("result_code")
                    .or_else(|| v.get("error"))
                    .and_then(|c| c.as_str())
                    == Some("key")
            })
    }

    fn handle_http_error(
        &mut self,
        status_code: u16,
        response: Option<String>,
    ) -> Result<bool, KSMRError> {
        // Attempt to read the response body
        let body = match response {
            Some(response) => response,
            None => "".to_string(),
        };
        let mut _retry = false;
        let log_message = format!(
            "Error: {}  (http error code: {}, raw: {})",
            "status", status_code, body
        );

        // Check for key rotation
        let key_rotation_regex = Regex::new(r#""key_id"\s*:\s*\d+\s*(?:,|\})"#).unwrap();
        let key_invalid_regex =
            Regex::new(r#""error"\s*:\s*"key"|"message"\s*:\s*"invalid key id""#).unwrap();
        let key_rotation = key_rotation_regex.is_match(&body) && key_invalid_regex.is_match(&body);

        if key_rotation {
            warn!("{}", log_message);
        } else {
            error!("{}", log_message);
        }

        let val: Value = match serde_json::from_str(&body) {
            Ok(json) => json,
            Err(_) => {
                return Err(KSMRError::DeserializationError(format!(
                    "Invalid JSON response: {}",
                    body
                )));
            }
        };
        let response_dict = match val.as_object() {
            Some(obj_data) => obj_data
                .into_iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect::<HashMap<String, Value>>(),
            None => HashMap::new(),
        };

        // Process `result_code` or `error`
        let rc = response_dict
            .get("result_code")
            .or_else(|| response_dict.get("error"))
            .and_then(|v| v.as_str())
            .unwrap_or("");

        let mut msg = String::new();
        if rc == "invalid_client_version" {
            let client_id = self
                .config
                .get(ConfigKeys::KeyClientId)
                .unwrap_or(Some(String::from("unknown")))
                .unwrap();
            error!(
                "Client version {} was not registered in the backend",
                client_id
            );
            if let Some(additional_info) = response_dict.get("additional_info") {
                if let Some(info) = additional_info.as_str() {
                    msg = info.to_string();
                }
            }
        } else if rc == "key" {
            // Server returns key_id as a number, not a string, so we need to handle both cases
            let key_id_value = response_dict.get("key_id");
            let key_id_str = if let Some(key_id_val) = key_id_value {
                // Try to get as number first (which is what server actually sends)
                if let Some(key_id_num) = key_id_val.as_u64() {
                    Some(key_id_num.to_string())
                } else {
                    key_id_val.as_str().map(|key_id_str| key_id_str.to_string())
                }
            } else {
                None
            };

            if let Some(key_id) = key_id_str {
                info!("Server has requested we use public key {}", key_id);
                let keeper_public_keys = get_keeper_public_keys();
                let has_custom_key = self
                    .config
                    .get(ConfigKeys::KeyServerPublicKey)
                    .ok()
                    .flatten()
                    .is_some();
                if key_id.is_empty() {
                    msg = "The public key is blank from the server".to_string();
                } else if has_custom_key {
                    // Custom key mode (IL5/isolated): ignore server-pushed key rotation to prevent
                    // the server overwriting our injected key with a standard one. Retry as-is.
                    info!(
                        "Custom key mode: suppressing server key rotation hint (key_id={})",
                        key_id
                    );
                    _retry = true;
                    return Ok(_retry);
                } else if keeper_public_keys.contains_key(&key_id) {
                    if self.is_federated() {
                        // The configuration can be read-only (a mounted Secret). When the new id
                        // cannot be saved, the SDK keeps it in memory.
                        self.remember_rotated_key_id(&key_id);
                    } else {
                        let _ = self
                            .config
                            .set(ConfigKeys::KeyServerPublicKeyId, key_id.clone())
                            .map_err(|err| KSMRError::StorageError(err.to_string()))?;
                    }
                    info!("Updated to use public key {}", key_id);
                    _retry = true;
                    return Ok(_retry);
                } else {
                    msg = format!("The public key at {} does not exist in the SDK", key_id);
                }
            } else {
                msg = "Server returned key error but no key_id was provided".to_string();
            }
        } else {
            let response_msg = response_dict
                .get("message")
                .and_then(|v| v.as_str())
                .unwrap_or("N/A");
            msg = format!("Error: {}, message={}", rc, response_msg);
        }

        if !msg.is_empty() {
            Err(KSMRError::HTTPError(msg))
        } else if !body.is_empty() {
            Err(KSMRError::HTTPError(body))
        } else {
            Err(KSMRError::HTTPError(format!(
                "Unhandled error with status code: {}",
                status_code
            )))
        }
    }

    fn process_post_request(
        &mut self,
        url: String,
        transmission_key: &mut TransmissionKey,
        encrypted_payload: EncryptedPayload,
        verify: bool,
        cache_policy: CachePolicy,
    ) -> Result<KsmHttpResponse, KSMRError> {
        let keeper_response = self
            .clone()
            .post_function(
                url.clone(),
                transmission_key.clone(),
                encrypted_payload,
                verify,
            )
            .map_err(|e| KSMRError::SecretManagerCreationError(e.to_string()));
        if cache_policy == CachePolicy::RequireLive || !url.contains("get_secret") {
            return keeper_response;
        }
        if self.cache.is_none() {
            return keeper_response;
        }
        let ksp = match keeper_response {
            Ok(resp) => {
                let response = resp.clone();
                let response_data = response.data;
                let actual_data: Vec<u8> = transmission_key
                    .key
                    .iter()
                    .cloned()
                    .chain(response_data.iter().cloned())
                    .collect();
                self.cache
                    .save_cached_value(&actual_data)
                    .map_err(|e| KSMRError::SecretManagerCreationError(e.to_string()))?;
                resp
            }
            Err(e) => {
                if e.to_string().contains("Error sending or receiving data from keeper servers. Exact message includes : error sending request for url ("){
                    // add error handling which is pulling data from cache and giving as ksm response
                    let cached_data = self.cache.get_cached_value().map_err(|e| KSMRError::SecretManagerCreationError(e.to_string()))?;
                    let cached_data_data_part = cached_data[32..].to_vec();
                    let cached_data_transmission_key = cached_data[0..32].to_vec();

                    // Reconstruct transmission key from cached bytes only
                    // (ignore current request's transmission key - it's for a different encryption context)
                    // Decryption only uses transmission_key.key (the 32-byte symmetric key)
                    transmission_key.public_key_id = String::new();         // Not used for decryption
                    transmission_key.key = cached_data_transmission_key.into();     // The actual 32-byte key from cache
                    transmission_key.encrypted_key = Vec::new();            // Not used for decryption

                    let ksp = KsmHttpResponse{
                        data: cached_data_data_part,
                        status_code: 200,
                        http_response: None
                    };
                    return Ok(ksp);
                }else{
                    return Err(e);
                }
            }
        };
        Ok(ksp)
    }

    /// Override the sleep used between throttle retries (primarily for tests/mocking). When
    /// unset, `std::thread::sleep` is used. Accepts any `Fn(Duration) + Send + Sync + 'static`.
    pub fn set_custom_sleep_function<F>(&mut self, f: F)
    where
        F: Fn(Duration) + Send + Sync + 'static,
    {
        self.custom_sleep_function = Some(std::sync::Arc::new(f));
    }

    fn post_query(&mut self, path: String, payload: &dyn Payload) -> Result<Vec<u8>, KSMRError> {
        self.post_query_with_cache_policy(&path, payload, CachePolicy::AllowFallback)
    }

    fn post_query_with_cache_policy(
        &mut self,
        path: &str,
        payload: &dyn Payload,
        cache_policy: CachePolicy,
    ) -> Result<Vec<u8>, KSMRError> {
        self.post_query_with_request_builder(path, cache_policy, |client| {
            client.prepare_signed_request(payload)
        })
    }

    fn prepare_signed_request(&self, payload: &dyn Payload) -> Result<PreparedRequest, KSMRError> {
        // Runs for every attempt of a request. A federated client resolves its token here too,
        // so a retry never reuses a token that was rotated meanwhile.
        let federated = self.federated()?;
        if federated {
            oidc::validate_federated_config(&self.config)?;
        }
        let transmission_key_id = if federated {
            self.federated_server_key_id()?
        } else {
            self.config
                .get(ConfigKeys::KeyServerPublicKeyId)
                .map_err(|e| KSMRError::StorageError(e.to_string()))?
                .ok_or(KSMRError::StorageError(
                    "Error finding public key id in storage".to_string(),
                ))?
        };
        let custom_key = self
            .config
            .get(ConfigKeys::KeyServerPublicKey)
            .ok()
            .flatten();
        let transmission_key =
            Self::generate_transmission_key(transmission_key_id.as_str(), custom_key.as_deref())
                .map_err(|e| KSMRError::SecretManagerCreationError(e.to_string()))?;
        if federated {
            let (token, source) = self.oidc_options.resolve()?;
            debug!("Using the OIDC token from {}", source);
            let request = Self::encrypt_federated_payload(&transmission_key, payload, &token)?;
            return Ok((transmission_key, request, Some(source)));
        }
        let request =
            Self::encrypt_and_sign_payload(self.config.clone(), transmission_key.clone(), payload)
                .map_err(|e| KSMRError::SecretManagerCreationError(e.to_string()))?;
        Ok((transmission_key, request, None))
    }

    fn post_query_with_request_builder(
        &mut self,
        path: &str,
        cache_policy: CachePolicy,
        mut build_request: impl FnMut(&mut Self) -> Result<PreparedRequest, KSMRError>,
    ) -> Result<Vec<u8>, KSMRError> {
        let keeper_server = get_servers(self.hostname.clone(), self.config.clone())
            .map_err(|e| KSMRError::StorageError(e.to_string()))?;

        let url = format!("https://{}/api/rest/sm/v1/{}", keeper_server, path);
        let mut retry = true;
        // Cloned once so the throttle sleeper can be invoked without borrowing `self` across
        // the later `&mut self` call to `handle_http_error`.
        let throttle_sleeper = self.custom_sleep_function.clone();
        let mut throttle_attempt: u32 = 0;
        let mut key_rotations: u32 = 0;
        while retry {
            // `oidc_source` is set only for a federated request.
            let (mut transmission_key, request, oidc_source) = build_request(self)?;

            // Use custom post function if provided (for testing/mocking), otherwise use default HTTP client
            let keeper_response = if let Some(custom_post_fn) = &self.custom_post_function {
                custom_post_fn(url.clone(), transmission_key.clone(), request)?
            } else {
                self.process_post_request(
                    url.clone(),
                    &mut transmission_key,
                    request,
                    true,
                    cache_policy,
                )?
            };

            if keeper_response.status_code == 200 {
                if cache_policy == CachePolicy::RequireLive
                    && keeper_response.http_response.as_deref()
                        == Some(KsmHttpResponse::CACHED_RESPONSE_MARKER)
                {
                    return Err(KSMRError::HTTPError(format!(
                        "A live response is required for {path}"
                    )));
                }
                info!("Successfully Made API call to {}", path);
                // let keeper_result;
                let keeper_result = if keeper_response.data.is_empty() {
                    keeper_response.data
                } else {
                    CryptoUtils::decrypt_aes(&keeper_response.data, &transmission_key.key)?
                };
                return Ok(keeper_result);
            }

            // Throttle retry with exponential backoff + jitter. Detected
            // before handle_http_error so the existing key-rotation retry path is untouched.
            // Gated on the 403 status so a non-403 response carrying a {"error":"throttled"}
            // body is not mistaken for a throttle and retried.
            if keeper_response.status_code == 403 {
                if let Some(retry_after) = parse_throttle(keeper_response.http_response.as_deref())
                {
                    if throttle_attempt >= MAX_THROTTLE_RETRIES {
                        error!(
                            "Request throttled; exhausted {} retries",
                            MAX_THROTTLE_RETRIES
                        );
                        return Err(KSMRError::Throttled(format!(
                            "Request throttled by Keeper backend; exhausted {} retries",
                            MAX_THROTTLE_RETRIES
                        )));
                    }
                    let delay = throttle_delay(throttle_attempt, retry_after, throttle_jitter());
                    warn!(
                        "Request throttled (attempt {}/{}); retrying in {:.1}s",
                        throttle_attempt + 1,
                        MAX_THROTTLE_RETRIES,
                        delay.as_secs_f64()
                    );
                    match &throttle_sleeper {
                        Some(sleeper) => sleeper(delay),
                        None => std::thread::sleep(delay),
                    }
                    throttle_attempt += 1;
                    continue;
                }
            }

            // A federated request that the server rejects (other than by asking for another
            // public key) gets an error with the status, the server's reason, and the token
            // source.
            if let Some(source) = oidc_source {
                if !Self::is_key_rotation_reply(keeper_response.http_response.as_deref()) {
                    return Err(oidc::rejection_error(
                        keeper_response.status_code,
                        keeper_response.http_response.as_deref(),
                        source,
                    ));
                }
            }

            // Handle the error. Handling will throw an exception if it doesn't want us to retry.
            // Must borrow &mut self (not self.clone()) so a server-requested key
            // rotation (`result_code: "key"`) persists KeyServerPublicKeyId on the
            // real config; cloning here discarded the update and looped forever
            // against any data center whose active key != DEFAULT_KEY_ID.
            let handle_error_result: bool =
                self.handle_http_error(keeper_response.status_code, keeper_response.http_response)?;
            retry = handle_error_result;
            // The only retry that `handle_http_error` asks for is a server key rotation. Stop if
            // the server keeps asking, so a configuration that cannot keep the new key id does
            // not loop forever.
            if retry {
                key_rotations += 1;
                if key_rotations > MAX_KEY_ROTATION_RETRIES {
                    error!(
                        "The server asked for a different public key {} times; giving up",
                        key_rotations
                    );
                    return Err(KSMRError::HTTPError(format!(
                        "the server public key rotation did not complete after {} attempts",
                        MAX_KEY_ROTATION_RETRIES
                    )));
                }
            }
        }
        Err(KSMRError::SecretManagerCreationError(
            "Error in post_query".to_string(),
        ))
    }

    fn fetch_and_decrypt_secrets(
        &mut self,
        query_options: QueryOptions,
        cache_policy: CachePolicy,
    ) -> Result<SecretsManagerResponse, KSMRError> {
        let payload = self
            .clone()
            .prepare_get_payload(self.config.clone(), Some(query_options))?;
        let decrypted_response_bytes =
            self.post_query_with_cache_policy("get_secret", &payload, cache_policy)?;
        let decrypted_response_string = bytes_to_string(&decrypted_response_bytes)?;

        let decrypted_response_dict =
            json_to_dict(decrypted_response_string.as_str()).unwrap_or_default();
        let mut records: Vec<Record> = Vec::new();
        let mut shared_folders: Vec<Folder> = Vec::new();

        let mut just_bound = false;
        let mut _secret_key = Vec::new();
        // A federated client is never bound: it already holds its appKey.
        if !self.is_federated()
            && decrypted_response_dict.contains_key("encryptedAppKey")
            && decrypted_response_dict
                .get("encryptedAppKey")
                .unwrap()
                .as_str()
                .is_some()
        {
            just_bound = true;

            _secret_key = self.set_app_key_if_absent(decrypted_response_dict.clone())?;
        } else {
            let app_key_base64 = self
                .config
                .get(ConfigKeys::KeyAppKey)
                .map_err(|e| e.to_string())
                .unwrap()
                .unwrap_or("".to_string());
            _secret_key = base64_to_bytes(app_key_base64.as_str())?;
        }

        let empty_vec_for_record = Vec::new();
        let empty_vec_for_folder = Vec::new();
        let records_resp = decrypted_response_dict
            .get("records")
            .unwrap()
            .as_array()
            .unwrap_or(&empty_vec_for_record);
        let folders_resp = decrypted_response_dict
            .get("folders")
            .unwrap()
            .as_array()
            .unwrap_or(&empty_vec_for_folder);

        match decrypted_response_dict.contains_key("warnings") {
            true => {
                let warnings_option = decrypted_response_dict.get("warnings");
                match warnings_option {
                    Some(Value::Array(warnings_array)) => {
                        for warning in warnings_array {
                            warn!(
                                "Warning shown while fetching secrets: `{}`",
                                warning.as_str().unwrap()
                            );
                        }
                    }
                    Some(_) => {
                        info!("No warnings found when pulling secrets");
                    }
                    None => {
                        info!("No warnings found when pulling secrets");
                    }
                }
            }
            false => {
                info!("No warnings found when pulling secrets");
            }
        }
        // let warnings = decrypted_response_dict.get("warnings").

        let mut secrets_manager_response = SecretsManagerResponse::new();
        let mut records_count = 0;
        let mut shared_folders_count = 0;
        if !records_resp.is_empty() {
            let records_array = records_resp;
            for record in records_array {
                let new_map = serde_json::Map::new();
                let record_hashmap = record.as_object().unwrap_or(&new_map);
                let record_hashmap_parsed = record_hashmap
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<HashMap<String, Value>>();
                let record_result =
                    Record::new_from_json(record_hashmap_parsed, &_secret_key, None);
                if let Ok(mut unwrapped_record) = record_result {
                    for file in &mut unwrapped_record.files {
                        if let Some(proxy) = &self.proxy_url {
                            file.proxy_url = Some(proxy.clone());
                        }
                        file.skip_ssl_verify = self.skip_ssl_verify();
                        file.http_client = self.http_client.clone();
                    }
                    records_count += 1;
                    records.push(unwrapped_record);
                }
            }
        }

        if !folders_resp.is_empty() {
            let folders_array = folders_resp;
            for folder in folders_array {
                let new_map = serde_json::Map::new();
                let folder_hashmap = folder.as_object().unwrap_or(&new_map);
                let folder_hashmap_parsed = folder_hashmap
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<HashMap<String, Value>>();
                let folder_result: Option<Folder> =
                    Folder::new_from_json(folder_hashmap_parsed, &_secret_key);
                if let Some(unwrapped_folder) = folder_result {
                    shared_folders_count += 1;
                    let mut folder_records = unwrapped_folder.records()?;
                    for record in &mut folder_records {
                        for file in &mut record.files {
                            if let Some(proxy) = &self.proxy_url {
                                file.proxy_url = Some(proxy.clone());
                            }
                            file.skip_ssl_verify = self.skip_ssl_verify();
                            file.http_client = self.http_client.clone();
                        }
                    }
                    records_count += folder_records.len();
                    records.extend(folder_records);
                    shared_folders.push(unwrapped_folder);
                }
            }
        }

        debug!("Individual records: {}", records_count);
        debug!("Shared folders: {}", shared_folders_count);
        debug!("total count: {}", records_count + shared_folders_count);

        if decrypted_response_dict.contains_key("appData") {
            let app_data_str = CryptoUtils::url_safe_str_to_bytes(
                decrypted_response_dict
                    .get("appData")
                    .unwrap()
                    .as_str()
                    .unwrap(),
            )
            .unwrap();
            let app_data_key_string = self
                .config
                .get(ConfigKeys::KeyAppKey)
                .map_err(|e| e.to_string())
                .unwrap()
                .unwrap_or("".to_string());

            let app_data_key_bytes = base64_to_bytes(app_data_key_string.as_str())?;

            let app_data_json = CryptoUtils::decrypt_aes(&app_data_str, &app_data_key_bytes)?;

            let app_data_dict = serde_json::from_slice::<AppData>(&app_data_json)
                .map_err(|e| KSMRError::DeserializationError(e.to_string()));
            match app_data_dict {
                Ok(app_data) => {
                    secrets_manager_response.app_data = app_data;
                }
                Err(err) => error!("Error parsing app data: {}", err),
            }
        }

        if decrypted_response_dict.contains_key("expiresOn") {
            secrets_manager_response.expires_on = decrypted_response_dict
                .get("expiresOn")
                .unwrap()
                .as_i64()
                .unwrap();
        }

        if decrypted_response_dict.contains_key("warnings") {
            let warnings_array = decrypted_response_dict.get("warnings").unwrap().as_str();
            match warnings_array {
                Some(warnings) => {
                    secrets_manager_response.warnings = Some(warnings.to_string());
                }
                None => info!("No warnings"),
            };
        }

        secrets_manager_response.records = records;
        secrets_manager_response.folders = shared_folders;
        secrets_manager_response.just_bound = just_bound;
        Ok(secrets_manager_response)
    }

    fn fetch_and_decrypt_folders(
        &mut self,
        data_for: Option<&str>,
        cache_policy: CachePolicy,
    ) -> Result<Vec<FetchedFolder>, KSMRError> {
        let payload = self
            .clone()
            .prepare_get_payload(self.config.clone(), None)?;
        let decrypted_response_bytes =
            self.post_query_with_cache_policy("get_folders", &payload, cache_policy)?;
        let decrypted_response_string = bytes_to_string(&decrypted_response_bytes)?;

        let decrypted_response_dict =
            json_to_dict(decrypted_response_string.as_str()).unwrap_or_default();

        let app_key_base64 = match self.config.get(ConfigKeys::KeyAppKey)? {
            Some(app_key) => app_key,
            None => {
                let _ = self.set_app_key_if_absent(decrypted_response_dict.clone())?;

                match self.config.get(ConfigKeys::KeyAppKey)? {
                    Some(app_key) => app_key,
                    None => "".to_string(),
                }
            }
        };
        let app_key = base64_to_bytes(app_key_base64.as_str())?;

        let folders_resp = decrypted_response_dict
            .get("folders")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();

        if folders_resp.is_empty() {
            return Ok(Vec::new());
        }

        let mut folders = Vec::new();
        for folder in &folders_resp {
            let folder_uid = folder
                .get("folderUid")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown")
                .to_string();
            let result: Result<FetchedFolder, KSMRError> = (|| {
                let folder_obj = folder
                    .as_object()
                    .ok_or_else(|| {
                        KSMRError::RecordDataError("Folder is not an object".to_string())
                    })?
                    .iter()
                    .map(|(k, v)| (k.to_string(), v.clone()))
                    .collect::<HashMap<String, Value>>();
                let folder_key_string = folder_obj
                    .get("folderKey")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let folder_parent = folder_obj
                    .get("parent")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let mut _folder_key = Vec::new();
                let mut use_gcm = false;
                if folder_parent.is_empty() {
                    let folder_key_bytes = utils::base64_to_bytes(&folder_key_string)?;
                    _folder_key = CryptoUtils::decrypt_aes(&folder_key_bytes, &app_key)?;
                } else {
                    let shared_folder_key =
                        Self::get_shared_folder_key(&folders, &folders_resp, &folder_parent)
                            .ok_or_else(|| {
                                KSMRError::RecordDataError(
                                    "Folder data inconsistent - unable to locate shared folder"
                                        .to_string(),
                                )
                            })?;
                    let folder_key_bytes = utils::base64_to_bytes(&folder_key_string)?;
                    // GCM-wrapped subfolder keys are 60 bytes (12-byte nonce + 32-byte key + 16-byte
                    // tag); legacy CBC-wrapped keys are 64 bytes (16-byte IV + 48-byte padded
                    // ciphertext) - always unambiguous, mirrors the dispatch already landed in the
                    // other KSM SDKs (KSM-1043/1058/1061/1062).
                    if folder_key_bytes.len() == 60 {
                        use_gcm = true;
                        _folder_key =
                            CryptoUtils::decrypt_aes(&folder_key_bytes, shared_folder_key)?;
                    } else {
                        _folder_key =
                            CryptoUtils::decrypt_aes_cbc(&folder_key_bytes, shared_folder_key)?;
                    }
                }
                _folder_key = match _folder_key.len() {
                    32 => _folder_key,
                    _ => unpad_aes_cbc(&_folder_key)?,
                };
                let (folder, data) = KeeperFolder::new_with_data(&folder_obj, _folder_key, use_gcm);
                let data = if data_for == Some(folder.folder_uid.as_str()) {
                    data
                } else {
                    None
                };
                Ok(FetchedFolder { folder, data })
            })();
            match result {
                Ok(f) => folders.push(f),
                Err(e) => warn!("Folder {} skipped due to error: {}", folder_uid, e),
            }
        }
        Ok(folders)
    }

    fn get_shared_folder_key<'a>(
        folders: &'a [FetchedFolder],
        response_folders: &[Value],
        parent: &str,
    ) -> Option<&'a [u8]> {
        let mut parent_uid = parent;
        let mut visited = HashSet::new();
        loop {
            let parent_folder =
                response_folders
                    .iter()
                    .filter_map(Value::as_object)
                    .find(|folder| {
                        folder.get("folderUid").and_then(Value::as_str) == Some(parent_uid)
                    })?;
            match parent_folder.get("parent").and_then(Value::as_str) {
                Some(ancestor) if !ancestor.is_empty() => {
                    if !visited.insert(parent_uid) {
                        return None;
                    }
                    parent_uid = ancestor;
                }
                _ => {
                    return folders
                        .iter()
                        .map(|entry| &entry.folder)
                        .find(|folder| folder.folder_uid == parent_uid)
                        .map(|folder| folder.folder_key.as_slice());
                }
            }
        }
    }

    /// Retrieves all folders from the Keeper vault.
    ///
    /// # Returns
    ///
    /// * `Result<Vec<KeeperFolder>, KSMRError>` - Vector of folders or an error
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If the API request fails
    /// * `CryptoError` - If folder decryption fails
    pub fn get_folders(&mut self) -> Result<Vec<KeeperFolder>, KSMRError> {
        let folders = self.fetch_and_decrypt_folders(None, CachePolicy::AllowFallback)?;
        Ok(folders.into_iter().map(|entry| entry.folder).collect())
    }

    /// Lists classic folders and, if requested, NSF (Keeper Drive) folders.
    ///
    /// Use `classic_folders` with the classic folder write methods.
    /// `nsf_folders` is empty unless `include_nsf` is set. NSF folders are read-only.
    ///
    /// With `include_nsf`, the SDK also sends one `get_secret` request with no filter and
    /// lists each NSF folder that is shared directly to the application and holds at least
    /// one record. The request downloads all records that the application can access.
    /// It fails if the number of records exceeds the server limit. If a UID is in both
    /// responses, the result keeps only the NSF entry.
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If an API request fails
    /// * `CryptoError` - If folder decryption fails
    pub fn get_folders_with_options(
        &mut self,
        options: FolderOptions,
    ) -> Result<FolderListing, KSMRError> {
        let mut listing = FolderListing {
            classic_folders: self.get_folders()?,
            ..FolderListing::default()
        };
        if !options.include_nsf {
            return Ok(listing);
        }

        let response = self.get_secrets_full_response(Vec::new())?;
        for folder in response.folders.iter().filter(|f| f.is_drive()) {
            let nsf_folder = NsfFolder {
                folder_key: folder.get_folder_key(),
                folder_uid: folder.uid.clone(),
                name: folder.name().to_string(),
            };
            // Keep the last entry for each UID at its original position.
            match listing
                .nsf_folders
                .iter()
                .position(|f| f.folder_uid == nsf_folder.folder_uid)
            {
                Some(index) => listing.nsf_folders[index] = nsf_folder,
                None => listing.nsf_folders.push(nsf_folder),
            }
        }

        let nsf_uids: HashSet<&str> = listing
            .nsf_folders
            .iter()
            .map(|folder| folder.folder_uid.as_str())
            .collect();
        listing
            .classic_folders
            .retain(|folder| !nsf_uids.contains(folder.folder_uid.as_str()));
        Ok(listing)
    }

    fn get_secrets_full_response_with_options(
        &mut self,
        query_options: QueryOptions,
        cache_policy: CachePolicy,
    ) -> Result<SecretsManagerResponse, KSMRError> {
        let mut secrets_manager_response =
            self.fetch_and_decrypt_secrets(query_options.clone(), cache_policy)?;

        if secrets_manager_response.just_bound {
            secrets_manager_response =
                self.fetch_and_decrypt_secrets(query_options, cache_policy)?;
        }

        if let Some(warnings) = &secrets_manager_response.warnings {
            warn!("{}", warnings);
        }

        Ok(secrets_manager_response)
    }

    /// Retrieves secrets from the vault with advanced query options.
    ///
    /// Supports filtering by record UIDs, folder UIDs, and requesting GraphSync linked records.
    ///
    /// # Arguments
    ///
    /// * `query_options` - Query configuration including filters and `request_links` for GraphSync
    ///
    /// # Returns
    ///
    /// * `Result<Vec<Record>, KSMRError>` - Vector of decrypted records or an error
    ///
    /// # Example
    ///
    /// ```no_run
    /// use keeper_secrets_manager_core::{core::SecretsManager, dto::payload::QueryOptions, custom_error::KSMRError};
    ///
    /// fn example(secrets_manager: &mut SecretsManager) -> Result<(), KSMRError> {
    ///     // Request all secrets with linked records
    ///     let query = QueryOptions::with_links(Vec::new(), Vec::new(), true);
    ///     let secrets = secrets_manager.get_secrets_with_options(query)?;
    ///     Ok(())
    /// }
    /// ```
    pub fn get_secrets_with_options(
        &mut self,
        query_options: QueryOptions,
    ) -> Result<Vec<Record>, KSMRError> {
        let secrets_manager_response =
            self.get_secrets_full_response_with_options(query_options, CachePolicy::AllowFallback)?;

        let mut records = secrets_manager_response.records;

        // Consolidate fileRef fields in all records (fixes legacy bug where multiple separate fields were created)
        for record in &mut records {
            record.consolidate_file_refs();
        }

        Ok(records)
    }

    /// Retrieves secrets with full response metadata including warnings and binding status.
    ///
    /// Similar to `get_secrets()` but returns the complete API response wrapper.
    ///
    /// # Arguments
    ///
    /// * `uid_array` - Vector of record UIDs to retrieve (empty vec = all secrets)
    ///
    /// # Returns
    ///
    /// * `Result<SecretsManagerResponse, KSMRError>` - Full response with records, warnings, and metadata
    pub fn get_secrets_full_response(
        &mut self,
        uid_array: Vec<String>,
    ) -> Result<SecretsManagerResponse, KSMRError> {
        let query_options = QueryOptions::new(uid_array, Vec::new());
        self.get_secrets_full_response_with_options(query_options, CachePolicy::AllowFallback)
    }

    /// Retrieves secrets from the Keeper vault.
    ///
    /// Fetches and decrypts the specified records, or all records if the UID array is empty.
    ///
    /// # Arguments
    ///
    /// * `uid_array` - Vector of record UIDs to retrieve (empty vec = all secrets)
    ///
    /// # Returns
    ///
    /// * `Result<Vec<Record>, KSMRError>` - Vector of decrypted records or an error
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If the API request fails
    /// * `CryptoError` - If record decryption fails
    /// * `AuthenticationError` - If token/credentials are invalid
    ///
    /// # Example
    ///
    /// ```no_run
    /// use keeper_secrets_manager_core::{core::SecretsManager, custom_error::KSMRError};
    ///
    /// fn example(secrets_manager: &mut SecretsManager) -> Result<(), KSMRError> {
    ///     // Get all secrets
    ///     let secrets = secrets_manager.get_secrets(Vec::new())?;
    ///
    ///     // Get specific secrets
    ///     let uids = vec!["UID1".to_string(), "UID2".to_string()];
    ///     let secrets = secrets_manager.get_secrets(uids)?;
    ///     Ok(())
    /// }
    /// ```
    pub fn get_secrets(&mut self, uid_array: Vec<String>) -> Result<Vec<Record>, KSMRError> {
        let secrets_manager_response = self.get_secrets_full_response(uid_array)?;
        let mut records = secrets_manager_response.records;

        // Consolidate fileRef fields in all records (fixes legacy bug where multiple separate fields were created)
        for record in &mut records {
            record.consolidate_file_refs();
        }

        Ok(records)
    }

    /// Retrieves all secrets matching a specific title.
    ///
    /// # Arguments
    /// * `title` - The exact title to search for (case-sensitive)
    ///
    /// # Returns
    /// * `Result<Vec<Record>, KSMRError>` - All records with matching title
    ///
    /// # Example
    /// ```no_run,no_run
    /// use keeper_secrets_manager_core::{core::{ClientOptions, SecretsManager}, storage::FileKeyValueStorage};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
    /// let client_options = ClientOptions::new_client_options(config);
    /// let mut secrets_manager = SecretsManager::new(client_options)?;
    ///
    /// // Get all secrets with title "Production DB"
    /// let matching_records = secrets_manager.get_secrets_by_title("Production DB")?;
    /// println!("Found {} matching records", matching_records.len());
    /// # Ok(())
    /// # }
    /// ```
    pub fn get_secrets_by_title(&mut self, title: &str) -> Result<Vec<Record>, KSMRError> {
        let all_secrets = self.get_secrets(Vec::new())?;
        let matching = all_secrets
            .into_iter()
            .filter(|record| record.title == title)
            .collect();
        Ok(matching)
    }

    /// Retrieves the first secret matching a specific title.
    ///
    /// # Arguments
    /// * `title` - The exact title to search for (case-sensitive)
    ///
    /// # Returns
    /// * `Result<Option<Record>, KSMRError>` - First matching record, or None if not found
    ///
    /// # Example
    /// ```no_run,no_run
    /// use keeper_secrets_manager_core::{core::{ClientOptions, SecretsManager}, storage::FileKeyValueStorage};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
    /// let client_options = ClientOptions::new_client_options(config);
    /// let mut secrets_manager = SecretsManager::new(client_options)?;
    ///
    /// // Get first secret with title "Production DB"
    /// if let Some(record) = secrets_manager.get_secret_by_title("Production DB")? {
    ///     println!("Found record: {}", record.uid);
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn get_secret_by_title(&mut self, title: &str) -> Result<Option<Record>, KSMRError> {
        let matching = self.get_secrets_by_title(title)?;
        Ok(matching.into_iter().next())
    }

    /// Downloads a file by searching for a record by title and then finding the file by name.
    ///
    /// This is a convenience method that combines `get_secret_by_title()` and file download.
    ///
    /// # Arguments
    ///
    /// * `record_title` - The exact title of the record containing the file
    /// * `file_name` - The name of the file to download
    ///
    /// # Returns
    ///
    /// * `Ok(Some(Vec<u8>))` - File data if both record and file are found
    /// * `Ok(None)` - If record or file is not found
    /// * `Err(KSMRError)` - If an error occurs during retrieval or download
    ///
    /// # Example
    ///
    /// ```no_run,no_run
    /// # use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
    /// # use keeper_secrets_manager_core::storage::FileKeyValueStorage;
    /// # use keeper_secrets_manager_core::custom_error::KSMRError;
    /// # fn main() -> Result<(), KSMRError> {
    /// # let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
    /// # let client_options = ClientOptions::new_client_options(config);
    /// # let mut secrets_manager = SecretsManager::new(client_options)?;
    /// if let Some(file_data) = secrets_manager.download_file_by_title("Production DB", "credentials.json")? {
    ///     std::fs::write("credentials.json", file_data).expect("Failed to write file");
    ///     println!("File downloaded successfully");
    /// } else {
    ///     println!("Record or file not found");
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub fn download_file_by_title(
        &mut self,
        record_title: &str,
        file_name: &str,
    ) -> Result<Option<Vec<u8>>, KSMRError> {
        // Find record by title
        let record = match self.get_secret_by_title(record_title)? {
            Some(r) => r,
            None => return Ok(None),
        };

        // Get fresh copy with files
        let secrets = self.get_secrets(vec![record.uid])?;
        let mut record = match secrets.into_iter().next() {
            Some(r) => r,
            None => return Ok(None),
        };

        // Find file by name
        let file = match record.files.iter_mut().find(|f| f.name == file_name) {
            Some(f) => f,
            None => return Ok(None),
        };

        // Download file data
        file.get_file_data()
    }

    /// Deletes one or more secrets from the Keeper vault.
    ///
    /// # Arguments
    ///
    /// * `record_uid` - Vector of record UIDs to delete
    ///
    /// # Returns
    ///
    /// * `Result<Vec<HashMap<String, Value>>, KSMRError>` - Server response for each record deletion
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If the API request fails
    /// * `AuthenticationError` - If credentials are invalid
    pub fn delete_secret(
        &mut self,
        record_uid: Vec<String>,
    ) -> Result<Vec<HashMap<String, Value>>, KSMRError> {
        let config_clone = self.config.clone();
        let sent_uids = record_uid.clone();
        let delete_payload = Self::delete_payload(config_clone, record_uid)?;
        let response = self.post_query("delete_secret".to_string(), &delete_payload)?;
        let response_str = utils::bytes_to_string(&response)?;

        let response_dict = json_to_dict(&response_str).ok_or_else(|| {
            KSMRError::DeserializationError("Failed to parse response".to_string())
        })?;

        let records = response_dict
            .get("records")
            .ok_or_else(|| {
                KSMRError::DeserializationError("Missing 'records' in response".to_string())
            })
            .and_then(|records| {
                serde_json::from_value::<Vec<HashMap<String, Value>>>(records.clone()).map_err(
                    |e| KSMRError::DeserializationError(format!("Failed to parse response: {}", e)),
                )
            })?;
        Self::check_result_count(&sent_uids, records.len())?;

        for record in &records {
            let response_code = record
                .get("responseCode")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if response_code != "ok" {
                let record_uid = record
                    .get("recordUid")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?");
                let error_msg = record
                    .get("errorMessage")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                error!(
                    "Failed to delete secret {}: {} {}",
                    record_uid, response_code, error_msg
                );
            }
        }

        Ok(records)
    }
    /// A delete response with fewer results than distinct UIDs sent leaves some UIDs
    /// unreported, so the caller cannot tell whether those items were deleted.
    fn check_result_count(sent_uids: &[String], received: usize) -> Result<(), KSMRError> {
        let expected = sent_uids.iter().collect::<HashSet<_>>().len();
        if received < expected {
            return Err(KSMRError::DeserializationError(format!(
                "Delete response holds {} results for {} UIDs",
                received, expected
            )));
        }
        Ok(())
    }

    fn prepare_delete_folder_payload(
        storage: KvStoreType,
        folder_uids: Vec<String>,
        force_deletion: bool,
    ) -> Result<DeleteFolderPayload, KSMRError> {
        let client_version = KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string();
        let client_id = match storage.get(ConfigKeys::KeyClientId)? {
            Some(client_id) => client_id,
            None => "".to_string(),
        };
        let payload =
            DeleteFolderPayload::new(client_version, client_id, folder_uids, force_deletion);
        Ok(payload)
    }

    /// Deletes one or more folders from the Keeper vault.
    ///
    /// The SDK deletes only a subfolder of a shared folder. It sends a `get_folders` request
    /// first and sends only the UIDs that the response lists with a parent. It does not delete
    /// a shared folder or an NSF (Keeper Drive) folder. For each other UID the SDK sends
    /// nothing and returns a
    /// local item: `access_denied` for a shared folder, `doesnt_exist` for a UID that
    /// `get_folders` does not list. If the `get_folders` request fails, the error returns and
    /// nothing is deleted. An empty list goes straight to the server. The extra request is
    /// sent once per call, so pass all UIDs in one call.
    ///
    /// # Arguments
    ///
    /// * `folder_uids` - Vector of folder UIDs to delete
    /// * `force_delete` - If `true`, deletes folder even if it contains records; if `false`, only deletes empty folders
    ///
    /// # Returns
    ///
    /// * `Result<Vec<HashMap<String, Value>>, KSMRError>` - One item per folder with `folderUid`,
    ///   `responseCode`, and `errorMessage`. A refusal is an item, not an error, so check each
    ///   `responseCode`.
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If an API request fails
    /// * Server error if `force_delete=false` and folder is not empty
    pub fn delete_folder(
        &mut self,
        folder_uids: Vec<String>,
        force_delete: bool,
    ) -> Result<Vec<HashMap<String, Value>>, KSMRError> {
        if folder_uids.is_empty() {
            return self.post_delete_folder(folder_uids, force_delete);
        }

        let parents = self.get_folder_parents()?;
        let has_parent = |uid: &String| parents.get(uid).is_some_and(|parent| !parent.is_empty());
        let allowed: Vec<String> = folder_uids
            .iter()
            .filter(|uid| has_parent(uid))
            .cloned()
            .collect();
        if allowed.len() == folder_uids.len() {
            let results = self.post_delete_folder(folder_uids, force_delete)?;
            Self::log_refused_folder_deletes(&results);
            return Ok(results);
        }

        let mut local_items: Vec<HashMap<String, Value>> = Vec::new();
        for uid in folder_uids.iter().filter(|uid| !has_parent(uid)) {
            if local_items
                .iter()
                .any(|item| item["folderUid"] == uid.as_str())
            {
                continue;
            }
            let (code, message) = if parents.contains_key(uid) {
                (
                    "access_denied",
                    format!("Folder [{}] is a shared folder and cannot be deleted", uid),
                )
            } else {
                (
                    "doesnt_exist",
                    format!(
                        "Folder [{}] is either not associated with this device, has already been deleted, or doesn't exist",
                        uid
                    ),
                )
            };
            debug!("Folder {} not sent: get_folders does not list it as a subfolder of a shared folder", uid);
            local_items.push(HashMap::from([
                ("folderUid".to_string(), Value::String(uid.clone())),
                ("errorMessage".to_string(), Value::String(message)),
                ("responseCode".to_string(), Value::String(code.to_string())),
            ]));
        }

        let server_items = if allowed.is_empty() {
            Vec::new()
        } else {
            self.post_delete_folder(allowed, force_delete)?
        };
        let results = Self::merge_folder_results(&folder_uids, server_items, local_items);
        Self::log_refused_folder_deletes(&results);
        Ok(results)
    }

    /// Returns one item per UID in the order of `folder_uids`.
    ///
    /// A UID with a local item gets it. Any other UID gets the first server item for it. A
    /// server item that gets no position, such as a second item for one UID, stays at the end.
    fn merge_folder_results(
        folder_uids: &[String],
        server_items: Vec<HashMap<String, Value>>,
        local_items: Vec<HashMap<String, Value>>,
    ) -> Vec<HashMap<String, Value>> {
        let uid_of = |item: &HashMap<String, Value>| {
            item.get("folderUid")
                .and_then(Value::as_str)
                .map(str::to_string)
        };
        let mut server: Vec<Option<HashMap<String, Value>>> =
            server_items.into_iter().map(Some).collect();
        let mut seen = std::collections::HashSet::new();
        let mut results = Vec::new();
        for uid in folder_uids {
            if !seen.insert(uid.as_str()) {
                continue;
            }
            if let Some(item) = local_items
                .iter()
                .find(|item| uid_of(item).as_deref() == Some(uid.as_str()))
            {
                results.push(item.clone());
            } else if let Some(slot) = server.iter_mut().find(|slot| {
                slot.as_ref()
                    .and_then(uid_of)
                    .is_some_and(|server_uid| server_uid == *uid)
            }) {
                results.extend(slot.take());
            }
        }
        results.extend(server.into_iter().flatten());
        results
    }

    fn post_delete_folder(
        &mut self,
        folder_uids: Vec<String>,
        force_delete: bool,
    ) -> Result<Vec<HashMap<String, Value>>, KSMRError> {
        let sent_uids = folder_uids.clone();
        let payload = SecretsManager::prepare_delete_folder_payload(
            self.config.clone(),
            folder_uids,
            force_delete,
        )?;
        let response = self.post_query("delete_folder".to_string(), &payload)?;
        let response_str = utils::bytes_to_string(&response)?;

        let response_dict = json_to_dict(&response_str).ok_or_else(|| {
            KSMRError::DeserializationError("Failed to parse response".to_string())
        })?;

        let folders = response_dict
            .get("folders")
            .ok_or_else(|| {
                KSMRError::DeserializationError("Missing 'folders' in response".to_string())
            })
            .and_then(|records| {
                serde_json::from_value::<Vec<HashMap<String, Value>>>(records.clone()).map_err(
                    |e| KSMRError::DeserializationError(format!("Failed to parse response: {}", e)),
                )
            })?;
        Self::check_result_count(&sent_uids, folders.len())?;
        Ok(folders)
    }

    fn log_refused_folder_deletes(folders: &[HashMap<String, Value>]) {
        for folder in folders {
            let response_code = folder
                .get("responseCode")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if response_code != "ok" {
                let folder_uid = folder
                    .get("folderUid")
                    .and_then(|v| v.as_str())
                    .unwrap_or("?");
                let error_msg = folder
                    .get("errorMessage")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                warn!(
                    "Failed to delete folder {}: {} {}",
                    folder_uid, response_code, error_msg
                );
            }
        }
    }

    /// Returns `{folderUid: parent}` for each folder entry of a `get_folders` response.
    ///
    /// The map also holds a folder that `get_folders()` skips because it cannot decrypt it.
    /// The server sends a parent only for a subfolder of a shared folder. A shared folder and
    /// an NSF folder have none. If two entries for one UID have different parents, the
    /// parent is empty.
    fn get_folder_parents(&mut self) -> Result<HashMap<String, String>, KSMRError> {
        let payload = self
            .clone()
            .prepare_get_payload(self.config.clone(), None)?;
        let response = self.post_query("get_folders".to_string(), &payload)?;
        let response_dict =
            json_to_dict(utils::bytes_to_string(&response)?.as_str()).unwrap_or_default();

        let mut parents: HashMap<String, String> = HashMap::new();
        for entry in response_dict
            .get("folders")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let Some(uid) = entry.get("folderUid").and_then(Value::as_str) else {
                continue;
            };
            let parent = entry.get("parent").and_then(Value::as_str).unwrap_or("");
            let differs = parents.get(uid).is_some_and(|known| known != parent);
            parents.insert(
                uid.to_string(),
                if differs {
                    String::new()
                } else {
                    parent.to_string()
                },
            );
        }
        Ok(parents)
    }

    fn set_app_key_if_absent(
        &mut self,
        decrypted_response_dict: HashMap<String, Value>,
    ) -> Result<Vec<u8>, KSMRError> {
        let encrypted_key_value = decrypted_response_dict.get("encryptedAppKey");
        let encrypted_master_key_value = match encrypted_key_value {
            Some(value) => match value.as_str() {
                Some(val) => val.to_string(),
                None => "".to_string(),
            },
            None => "".to_string(),
        };
        let encrypted_master_key =
            CryptoUtils::url_safe_str_to_bytes(encrypted_master_key_value.as_str()).unwrap();
        let client_key = CryptoUtils::url_safe_str_to_bytes(
            self.config
                .get(ConfigKeys::KeyClientKey)
                .unwrap()
                .unwrap()
                .as_str(),
        )
        .unwrap();

        let secret_key = CryptoUtils::decrypt_aes(&encrypted_master_key, &client_key)?;
        let secret_key_bytes = bytes_to_base64(&secret_key);
        self.config.set(ConfigKeys::KeyAppKey, secret_key_bytes)?;
        let _ = self.config.delete(ConfigKeys::KeyClientKey)?;

        if decrypted_response_dict.contains_key("appOwnerPublicKey") {
            let app_public_key = decrypted_response_dict
                .get("appOwnerPublicKey")
                .unwrap()
                .as_str()
                .unwrap();
            let app_owner_public_key_bytes =
                match CryptoUtils::url_safe_str_to_bytes(app_public_key) {
                    Ok(val) => val,
                    Err(e) => {
                        if e.to_string().contains("Invalid padding") {
                            CryptoUtils::url_safe_str_to_bytes_trim_padding(app_public_key)?
                        } else {
                            return Err(KSMRError::CryptoError(e.to_string()));
                        }
                    }
                };
            let app_owner_public_key_string = bytes_to_base64(&app_owner_public_key_bytes);
            self.config
                .set(ConfigKeys::KeyOwnerPublicKey, app_owner_public_key_string)?;
        }
        Ok(secret_key)
    }

    fn prepare_update_payload(
        &mut self,
        folder_uid: String,
        folder_name: &str,
        folder_key: &[u8],
        use_gcm: bool,
        folder_data: FolderData,
    ) -> Result<UpdateFolderPayload, KSMRError> {
        let client_version = KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string();
        let client_id = match self.config.get(ConfigKeys::KeyClientId)? {
            Some(client_id) => client_id,
            None => Err(KSMRError::StorageError("Client ID not found".to_string()))?,
        };

        let folder_data_json = folder_data.into_renamed_json(folder_name)?;

        // Use the folder's current cipher.
        let encrypted_folder_data = if use_gcm {
            CryptoUtils::encrypt_aes_gcm(folder_data_json.as_bytes(), folder_key, None)?
        } else {
            CryptoUtils::encrypt_aes_cbc(folder_data_json.as_bytes(), folder_key, None)?
        };
        let payload_data = CryptoUtils::bytes_to_url_safe_str(&encrypted_folder_data);

        let update_payload =
            UpdateFolderPayload::new(client_version, client_id, folder_uid, payload_data);
        Ok(update_payload)
    }

    /// Updates a folder's name in the Keeper vault.
    ///
    /// This method supports only classic folders.
    /// Reads current folder data before each update attempt. Changes only the name in that data.
    /// The read and the update require live responses.
    ///
    /// # Arguments
    ///
    /// * `folder_uid` - UID of the folder to update
    /// * `folder_name` - New name for the folder
    /// * `folders` - A classic folder list from `get_folders()`, or an empty vector
    ///
    /// # Returns
    ///
    /// * `Result<String, KSMRError>` - Server response or an error
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If the API request fails or returns a cached response
    /// * `CryptoError` - If encryption fails
    /// * `RecordDataError` - If the folder key or data is not available
    pub fn update_folder(
        &mut self,
        folder_uid: impl AsRef<str>,
        folder_name: String,
        folders: Vec<KeeperFolder>,
    ) -> Result<String, KSMRError> {
        let folder_uid = folder_uid.as_ref();
        let key_not_found = || {
            KSMRError::RecordDataError(format!(
                "unable to update folder-  folder key for {} not found",
                folder_uid
            ))
        };
        if !folders.is_empty() {
            folders
                .into_iter()
                .find(|folder| folder.folder_uid == folder_uid)
                .filter(|folder| !folder.folder_key.is_empty())
                .ok_or_else(key_not_found)?;
        }

        let build_request = |client: &mut Self| {
            let FetchedFolder { folder, data } = client
                .fetch_and_decrypt_folders(Some(folder_uid), CachePolicy::RequireLive)?
                .into_iter()
                .find(|entry| entry.folder.folder_uid == folder_uid)
                .filter(|entry| !entry.folder.folder_key.is_empty())
                .ok_or_else(key_not_found)?;
            let folder_data = data.ok_or_else(|| {
                KSMRError::RecordDataError(format!(
                    "unable to update folder-  folder data for {} could not be read",
                    folder_uid
                ))
            })?;
            let update_payload = client.prepare_update_payload(
                folder_uid.to_string(),
                &folder_name,
                &folder.folder_key,
                folder.use_gcm,
                folder_data,
            )?;
            client.prepare_signed_request(&update_payload)
        };
        self.post_query_with_request_builder(
            "update_folder",
            CachePolicy::RequireLive,
            build_request,
        )?;
        Ok("updated folder".to_string())
    }

    fn prepare_create_folder_payload(
        &mut self,
        create_options: CreateOptions,
        folder_name: String,
        shared_folder_key: Vec<u8>,
    ) -> Result<CreateFolderPayload, KSMRError> {
        let client_version = KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string();
        let client_id = match self.config.get(ConfigKeys::KeyClientId)? {
            Some(client_id) => client_id,
            None => Err(KSMRError::StorageError("Client ID not found".to_string()))?,
        };
        let shared_folder_uid = create_options.folder_uid.clone();
        let parent_uid = create_options.sub_folder_uid.clone();
        let folder_uid = generate_uid();

        let folder_key = CryptoUtils::generate_random_bytes(32);

        // A subfolder of a classic shared folder keeps AES-CBC for its key and name.
        // Readers that predate the GCM subfolder format unwrap with CBC only and fail on a
        // 60-byte GCM key. Do not move this to GCM without a signal that the parent is an
        // NSF folder: use_gcm only reflects the cipher of an existing key, not the folder kind.
        let encrypted_folder_key_bytes =
            CryptoUtils::encrypt_aes_cbc(&folder_key, &shared_folder_key, None)?;
        let encrypted_folder_key = CryptoUtils::bytes_to_url_safe_str(&encrypted_folder_key_bytes);

        let mut keeper_folder_name_map = HashMap::new();
        keeper_folder_name_map.insert("name".to_string(), Value::String(folder_name.clone()));
        let folder_name_json = dict_to_json(&keeper_folder_name_map)?;
        let folder_name_bytes = utils::string_to_bytes(&folder_name_json);
        let encrypted_folder_name_bytes =
            CryptoUtils::encrypt_aes_cbc(&folder_name_bytes, &folder_key, None)?;
        let encrypted_folder_name_string =
            CryptoUtils::bytes_to_url_safe_str(&encrypted_folder_name_bytes);

        let created_payload = CreateFolderPayload::new(
            client_version,
            client_id,
            folder_uid,
            shared_folder_uid,
            encrypted_folder_key,
            encrypted_folder_name_string,
            parent_uid,
        );
        Ok(created_payload)
    }

    /// Creates a new folder in the Keeper vault.
    ///
    /// The parent must be a classic folder.
    ///
    /// # Arguments
    ///
    /// * `create_options` - Options specifying parent folder and optional subfolder
    /// * `folder_name` - Name for the new folder
    /// * `folders` - A classic folder list from `get_folders()`, or an empty vector. The call
    ///   always reads `get_folders` and refuses a parent that the server does not list there.
    ///
    /// # Returns
    ///
    /// * `Result<String, KSMRError>` - UID of the created folder or an error
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If the API request fails
    /// * `CryptoError` - If encryption fails
    /// * `RecordDataError` - If the parent is not a classic folder in the live listing
    pub fn create_folder(
        &mut self,
        create_options: CreateOptions,
        folder_name: String,
        folders: Vec<KeeperFolder>,
    ) -> Result<String, KSMRError> {
        // A caller-supplied list does not prove the parent is a classic folder, because an NSF
        // folder can be copied into a `KeeperFolder` by hand. Check the parent against the live
        // classic list, as `delete_folder` does. Do not skip this read when `folders` is not empty.
        let live_folders = self.get_folders()?;
        let parent_uid = create_options.folder_uid.as_str();
        let shared_folder_data = if folders.is_empty() {
            live_folders
                .into_iter()
                .find(|folder| folder.folder_uid == parent_uid)
        } else {
            folders
                .into_iter()
                .find(|folder| folder.folder_uid == parent_uid)
                .filter(|folder| {
                    live_folders
                        .iter()
                        .any(|live| live.folder_uid == folder.folder_uid)
                })
        };

        let shared_folder = match shared_folder_data {
            Some(shared) => shared,
            None => {
                return Err(KSMRError::RecordDataError(format!(
                    "unable to create folder-  folder key for {} not found",
                    create_options.folder_uid
                )));
            }
        };

        if shared_folder.folder_key.is_empty() || shared_folder.folder_uid.is_empty() {
            return Err(KSMRError::RecordDataError(format!(
                "unable to create folder-  folder key for {} not found",
                create_options.folder_uid
            )));
        };
        let payload = self.prepare_create_folder_payload(
            create_options,
            folder_name,
            shared_folder.folder_key.to_vec(),
        )?;
        let _resp = self.post_query("create_folder".to_string(), &payload)?;
        Ok(payload.folder_uid)
    }

    fn delete_payload(
        storage: KvStoreType,
        record_uid: Vec<String>,
    ) -> Result<DeletePayload, KSMRError> {
        let client_version = KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string();
        let client_id = match storage.get(ConfigKeys::KeyClientId)? {
            Some(client_id) => client_id,
            None => "".to_string(),
        };

        let payload = DeletePayload::new(client_version, client_id, record_uid);
        Ok(payload)
    }

    fn prepare_update_secret_payload(
        storage: KvStoreType,
        record: Record,
        transaction_type: Option<UpdateTransactionType>,
    ) -> Result<UpdatePayload, KSMRError> {
        use crate::dto::UpdateOptions;
        let update_options = transaction_type.map(UpdateOptions::with_transaction_type);

        Self::prepare_update_secret_payload_with_options(storage, record, update_options)
    }

    fn prepare_update_secret_payload_with_options(
        storage: KvStoreType,
        record: Record,
        update_options: Option<crate::dto::UpdateOptions>,
    ) -> Result<UpdatePayload, KSMRError> {
        let record_uid = record.uid.clone();
        let revision = record.revision.unwrap_or_default();
        let client_id = match storage.get(ConfigKeys::KeyClientId)? {
            Some(client_id) => client_id,
            None => {
                return Err(KSMRError::CustomError(
                    "client id not found in config".to_string(),
                ))
            }
        };

        // Parse record dict for potential modification
        let mut record_dict = record.record_dict.clone();

        // Apply UpdateOptions if provided
        let mut links_to_remove = vec![];
        let mut transaction_type_option = UpdateTransactionType::None;

        // CONSOLIDATE multiple fileRef fields into one BEFORE any operations
        // This fixes the bug where upload_file() created separate fileRef fields
        if let Some(Value::Array(fields)) = record_dict.get_mut("fields") {
            let mut all_file_uids: Vec<Value> = Vec::new();
            let mut first_fileref_index: Option<usize> = None;

            // Collect all file UIDs from all fileRef fields
            for (idx, field) in fields.iter().enumerate() {
                if let Some(field_obj) = field.as_object() {
                    if field_obj.get("type").and_then(|v| v.as_str()) == Some("fileRef") {
                        if first_fileref_index.is_none() {
                            first_fileref_index = Some(idx);
                        }
                        if let Some(Value::Array(values)) = field_obj.get("value") {
                            all_file_uids.extend(values.clone());
                        }
                    }
                }
            }

            // Remove all fileRef fields
            fields.retain(|field| field.get("type").and_then(|v| v.as_str()) != Some("fileRef"));

            // Add back a single consolidated fileRef field (if there were any file UIDs)
            if !all_file_uids.is_empty() {
                let mut consolidated_field = serde_json::Map::new();
                consolidated_field.insert("type".to_string(), Value::String("fileRef".to_string()));
                consolidated_field.insert("value".to_string(), Value::Array(all_file_uids));

                // Insert at the original position of the first fileRef field
                if let Some(idx) = first_fileref_index {
                    fields.insert(idx, Value::Object(consolidated_field));
                } else {
                    fields.push(Value::Object(consolidated_field));
                }
                debug!("Consolidated multiple fileRef fields into one");
            }
        }

        if let Some(options) = &update_options {
            transaction_type_option = options.transaction_type.clone();
            links_to_remove = options.links_to_remove.clone();

            // Filter fileRef field values - remove specified link UIDs from record data
            // This matches JavaScript SDK behavior (see keeper.ts:304-312)
            if !links_to_remove.is_empty() {
                if let Some(Value::Array(fields)) = record_dict.get_mut("fields") {
                    // Find and filter fileRef field values (should be only one field now after consolidation)
                    for field in fields.iter_mut() {
                        if let Some(field_obj) = field.as_object_mut() {
                            if field_obj.get("type").and_then(|v| v.as_str()) == Some("fileRef") {
                                // Filter the value array to remove link UIDs
                                if let Some(Value::Array(values)) = field_obj.get_mut("value") {
                                    values.retain(|v| {
                                        !v.as_str()
                                            .map(|uid| links_to_remove.contains(&uid.to_string()))
                                            .unwrap_or(false)
                                    });
                                }
                            }
                        }
                    }

                    // Remove entire fileRef field if value array is now empty (matches JS SDK)
                    fields.retain(|field| {
                        if let Some(field_obj) = field.as_object() {
                            if field_obj.get("type").and_then(|v| v.as_str()) == Some("fileRef") {
                                if let Some(Value::Array(values)) = field_obj.get("value") {
                                    return !values.is_empty();
                                }
                            }
                        }
                        true
                    });
                }
            }
        }

        // Serialize the potentially modified record dict
        let record_json = serde_json::to_string(&record_dict)
            .map_err(|e| KSMRError::SerializationError(e.to_string()))?;

        let raw_json_bytes = utils::string_to_bytes(&record_json);
        let encrypted_raw_json_bytes =
            CryptoUtils::encrypt_aes_gcm(&raw_json_bytes, &record.record_key_bytes, None)?;
        let stringified_encrypted_data =
            CryptoUtils::bytes_to_url_safe_str(&encrypted_raw_json_bytes);

        let mut payload = UpdatePayload::new(
            KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string(),
            client_id,
            record_uid,
            revision,
            stringified_encrypted_data,
        );

        // Auto-override: If links_to_remove is not empty and transaction_type is General,
        // force it to None to work around backend quirk where General ignores links2Remove.
        let mut final_transaction_type = transaction_type_option;
        if !links_to_remove.is_empty() && final_transaction_type == UpdateTransactionType::General {
            final_transaction_type = UpdateTransactionType::None;
        }

        // Set transaction type and links to remove in payload
        if final_transaction_type != UpdateTransactionType::None {
            payload.set_transaction_type(final_transaction_type);
        }

        if !links_to_remove.is_empty() {
            payload.set_links_to_remove(links_to_remove);
        }

        Ok(payload)
    }

    /// Updates a secret record in the Keeper vault with optional transaction type.
    ///
    /// **Deprecated**: Use `update_secret()` or `update_secret_with_transaction()` instead.
    ///
    /// # Arguments
    ///
    /// * `record` - Modified record to save
    /// * `transaction_type` - Optional transaction type for rotation workflows
    ///
    /// # Returns
    ///
    /// * `Result<(), KSMRError>` - Success or an error
    pub fn save(
        &mut self,
        record: Record,
        transaction_type: Option<UpdateTransactionType>,
    ) -> Result<(), KSMRError> {
        info!("updating record: {}", record.title);
        let payload = Self::prepare_update_secret_payload(
            self.config.clone(),
            record,
            transaction_type.clone(),
        )?;

        let _result = self.post_query("update_secret".to_string(), &payload)?;
        Ok(())
    }

    /// Updates an existing secret record.
    ///
    /// # Arguments
    /// * `record` - The Record object to update (with modified fields)
    ///
    /// # Returns
    /// * `Result<(), KSMRError>` - Ok if successful, error otherwise
    ///
    /// # Example
    /// ```no_run,no_run
    /// use keeper_secrets_manager_core::{core::{ClientOptions, SecretsManager}, storage::FileKeyValueStorage, enums::StandardFieldTypeEnum};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
    /// let client_options = ClientOptions::new_client_options(config);
    /// let mut secrets_manager = SecretsManager::new(client_options)?;
    ///
    /// // Get a record
    /// let mut secrets = secrets_manager.get_secrets(vec!["RECORD_UID".to_string()])?;
    /// let mut record = secrets.into_iter().next().unwrap();
    ///
    /// // Modify the record
    /// record.set_standard_field_value_mut(StandardFieldTypeEnum::PASSWORD.get_type(), "NewPassword123!".into())?;
    ///
    /// // Update the record
    /// secrets_manager.update_secret(record)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn update_secret(&mut self, record: Record) -> Result<(), KSMRError> {
        self.save(record, None)
    }

    /// Updates an existing secret record with a transaction type.
    ///
    /// Transaction types allow for special update workflows:
    /// - `UpdateTransactionType::General` - Standard update
    /// - `UpdateTransactionType::Rotation` - Password rotation workflow (requires completing via `complete_transaction`)
    ///
    /// # Arguments
    /// * `record` - The Record object to update (with modified fields)
    /// * `transaction_type` - The type of transaction (General or Rotation)
    ///
    /// # Returns
    /// * `Result<(), KSMRError>` - Ok if successful, error otherwise
    ///
    /// # Example
    /// ```no_run,no_run
    /// use keeper_secrets_manager_core::{core::{ClientOptions, SecretsManager}, storage::FileKeyValueStorage,
    ///     enums::StandardFieldTypeEnum, dto::payload::UpdateTransactionType};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
    /// let client_options = ClientOptions::new_client_options(config);
    /// let mut secrets_manager = SecretsManager::new(client_options)?;
    ///
    /// // Get a record
    /// let mut secrets = secrets_manager.get_secrets(vec!["RECORD_UID".to_string()])?;
    /// let mut record = secrets.into_iter().next().unwrap();
    /// let record_uid = record.uid.clone();
    ///
    /// // Modify password for rotation
    /// record.set_standard_field_value_mut(StandardFieldTypeEnum::PASSWORD.get_type(), "NewRotatedPassword123!".into())?;
    ///
    /// // Start rotation transaction
    /// secrets_manager.update_secret_with_transaction(record, UpdateTransactionType::Rotation)?;
    ///
    /// // Complete the transaction (commit)
    /// secrets_manager.complete_transaction(record_uid, false)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn update_secret_with_transaction(
        &mut self,
        record: Record,
        transaction_type: UpdateTransactionType,
    ) -> Result<(), KSMRError> {
        self.save(record, Some(transaction_type))
    }

    /// Updates an existing secret record with advanced options.
    ///
    /// This method allows updating records with additional features:
    /// - Transaction types (General or Rotation)
    /// - Link removal (remove file links or record links)
    ///
    /// # Arguments
    /// * `record` - The Record object to update (with modified fields)
    /// * `update_options` - UpdateOptions with transaction_type and links_to_remove
    ///
    /// # Returns
    /// * `Result<(), KSMRError>` - Ok if successful, error otherwise
    ///
    /// # Example
    /// ```no_run,no_run
    /// use keeper_secrets_manager_core::{core::{ClientOptions, SecretsManager}, storage::FileKeyValueStorage,
    ///     enums::StandardFieldTypeEnum, dto::payload::{UpdateTransactionType, UpdateOptions}};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
    /// let client_options = ClientOptions::new_client_options(config);
    /// let mut secrets_manager = SecretsManager::new(client_options)?;
    ///
    /// // Get a record
    /// let mut secrets = secrets_manager.get_secrets(vec!["RECORD_UID".to_string()])?;
    /// let mut record = secrets.into_iter().next().unwrap();
    ///
    /// // Modify the record
    /// record.set_standard_field_value_mut(StandardFieldTypeEnum::PASSWORD.get_type(), "NewPassword!".into())?;
    ///
    /// // Update with options (e.g., remove file links)
    /// let update_options = UpdateOptions::new(
    ///     UpdateTransactionType::General,
    ///     vec!["file-uid-to-remove".to_string()]
    /// );
    /// secrets_manager.update_secret_with_options(record, update_options)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn update_secret_with_options(
        &mut self,
        record: Record,
        update_options: crate::dto::UpdateOptions,
    ) -> Result<(), KSMRError> {
        info!("updating record with options: {}", record.title);
        let payload = Self::prepare_update_secret_payload_with_options(
            self.config.clone(),
            record,
            Some(update_options),
        )?;

        let result = self.post_query("update_secret".to_string(), &payload)?;

        // Log the response to see if there's any error message
        if !result.is_empty() {
            let response_str = String::from_utf8_lossy(&result);
            debug!("API Response: {}", response_str);
        } else {
            debug!("API Response is empty (success)");
        }

        Ok(())
    }

    /// Completes a transaction started by `update_secret_with_transaction`.
    ///
    /// This method finalizes or rolls back a transaction (typically used for password rotation workflows).
    ///
    /// # Arguments
    /// * `record_uid` - The UID of the record with an active transaction
    /// * `rollback` - If `true`, rolls back the transaction; if `false`, commits it
    ///
    /// # Returns
    /// * `Result<(), KSMRError>` - Ok if successful, error otherwise
    ///
    /// # Example
    /// ```no_run,no_run
    /// use keeper_secrets_manager_core::{core::{ClientOptions, SecretsManager}, storage::FileKeyValueStorage,
    ///     enums::StandardFieldTypeEnum, dto::payload::UpdateTransactionType};
    ///
    /// # fn main() -> Result<(), Box<dyn std::error::Error>> {
    /// let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
    /// let client_options = ClientOptions::new_client_options(config);
    /// let mut secrets_manager = SecretsManager::new(client_options)?;
    ///
    /// let record_uid = "RECORD_UID".to_string();
    ///
    /// // After starting a rotation transaction with update_secret_with_transaction...
    ///
    /// // Commit the transaction
    /// secrets_manager.complete_transaction(record_uid.clone(), false)?;
    ///
    /// // OR rollback the transaction
    /// // secrets_manager.complete_transaction(record_uid, true)?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn complete_transaction(
        &mut self,
        record_uid: impl Into<String>,
        rollback: bool,
    ) -> Result<(), KSMRError> {
        let endpoint = if rollback {
            "rollback_secret_update"
        } else {
            "finalize_secret_update"
        };

        let payload =
            Self::prepare_complete_transaction_payload(self.config.clone(), record_uid.into())?;

        let _result = self.post_query(endpoint.to_string(), &payload)?;
        Ok(())
    }

    fn prepare_complete_transaction_payload(
        storage: KvStoreType,
        record_uid: String,
    ) -> Result<CompleteTransactionPayload, KSMRError> {
        let client_id = match storage.get(ConfigKeys::KeyClientId)? {
            Some(client_id) => client_id,
            None => {
                return Err(KSMRError::CustomError(
                    "client id not found in config".to_string(),
                ))
            }
        };

        let payload = CompleteTransactionPayload::new(
            KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string(),
            client_id,
            record_uid,
        );

        Ok(payload)
    }

    /// Uploads a file and attaches it to an existing secret record.
    ///
    /// # Arguments
    ///
    /// * `owner_record` - The record to attach the file to
    /// * `file` - File upload data created with `KeeperFileUpload::get_file_for_upload()`
    ///
    /// # Returns
    ///
    /// * `Result<String, KSMRError>` - Server response or an error
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If the upload fails
    /// * `CryptoError` - If file encryption fails
    /// * `FileError` - If the file cannot be read
    pub fn upload_file(
        &mut self,
        owner_record: Record,
        file: KeeperFileUpload,
    ) -> Result<String, KSMRError> {
        info!(
            "uploading file: {} to record with UID: {}",
            file.name, owner_record.uid
        );
        debug!(
            "preparing upload payload. owner_record.uid=[{}], fine name: {}, file_size: {}",
            owner_record.uid,
            file.name,
            file.data.len()
        );

        let upload_payload =
            Self::prepare_file_upload_payload(self.config.clone(), owner_record, file)?;
        let payload = upload_payload.get_payload();
        let encrypted_file_data = upload_payload.get_encrypted_data();

        debug!("posting prepare data");

        let response_data = self.post_query("add_file".to_string(), &payload)?;

        let response_json_str = bytes_to_string(&response_data)?;
        let response_dict = json_to_dict(&response_json_str).ok_or_else(|| {
            KSMRError::DeserializationError("Failed to parse response".to_string())
        })?;
        let upload_url = match response_dict.get("url") {
            Some(url) => match url.as_str() {
                Some(url_val) => url_val.to_string(),
                None => {
                    return Err(KSMRError::CustomError(
                        "upload url not found in response".to_string(),
                    ))
                }
            },
            None => {
                return Err(KSMRError::CustomError(
                    "upload url not found in response".to_string(),
                ))
            }
        };

        let parameters_json_str = match response_dict.get("parameters") {
            Some(parameters) => match parameters.as_str() {
                Some(parameters_val) => parameters_val.to_string(),
                None => {
                    return Err(KSMRError::CustomError(
                        "parameters not found in response".to_string(),
                    ))
                }
            },
            None => {
                return Err(KSMRError::CustomError(
                    "parameters not found in response".to_string(),
                ))
            }
        };

        let parameters_dict = json_to_dict(&parameters_json_str).ok_or_else(|| {
            KSMRError::DeserializationError("Failed to parse response".to_string())
        })?;
        debug!("uploading file to url: {}", upload_url);
        let update_functionality_response =
            self.upload_file_function(&upload_url, parameters_dict, encrypted_file_data)?;
        let status = update_functionality_response
            .get("isOk")
            .ok_or_else(|| {
                KSMRError::DeserializationError(
                    "Failed to parse response from upload file functionality".to_string(),
                )
            })?
            .as_bool()
            .ok_or_else(|| {
                KSMRError::DeserializationError(
                    "Failed to parse response from upload file functionality".to_string(),
                )
            })?;

        if status {
            Ok(payload.file_record_uid.clone())
        } else {
            Err(KSMRError::CustomError("Failed to upload file".to_string()))
        }
    }

    fn upload_file_function(
        &mut self,
        url: &str,
        upload_parameters: HashMap<String, Value>,
        encrypted_file_data: Vec<u8>,
    ) -> Result<HashMap<String, Value>, KSMRError> {
        // Build the multipart form with the encrypted file
        let mut form = multipart::Form::new();

        // Add upload parameters to the form
        for (key, value) in upload_parameters.clone() {
            form = form.text(key, value.as_str().unwrap().to_string());
        }

        // Add the file field
        form = form.part("file", multipart::Part::bytes(encrypted_file_data));

        // Send the POST request with the multipart form
        let client = self
            .http_client
            .as_ref()
            .ok_or_else(|| {
                KSMRError::SecretManagerCreationError("HTTP client not initialized".to_string())
            })?
            .clone();
        let response = client
            .post(url)
            .multipart(form)
            .send()
            .map_err(|err| KSMRError::HTTPError(err.to_string()))?;

        // Extract response data
        let status_code = response.status().as_u16();
        let is_ok = response.status().is_success();
        let text = response.text().map_err(|err| {
            KSMRError::CustomError(format!(
                "Error extracting text from upload file response : {}",
                err
            ))
        })?;

        // Build the result
        let mut result = HashMap::new();
        result.insert("isOk".to_string(), Value::Bool(is_ok));
        result.insert("statusCode".to_string(), Value::Number(status_code.into()));
        result.insert("data".to_string(), Value::String(text));

        Ok(result)
    }

    fn prepare_file_upload_payload(
        storage: KvStoreType,
        mut owner_record: Record,
        file: KeeperFileUpload,
    ) -> Result<FileUploadFunctionResult, KSMRError> {
        let owner_public_key = match storage.get(ConfigKeys::KeyOwnerPublicKey)?{
            Some(public_key) => public_key,
            None if oidc::is_federated_config(&storage)? => return Err(KSMRError::CustomError(OIDC_OWNER_KEY_MISSING.to_string())),
            None => return Err(KSMRError::CustomError("Unable to upload file - owner key is missing. Looks like application was created using out date client (Web Vault or Commander)".to_string())),
        };

        let owner_public_key_bytes =
            match CryptoUtils::url_safe_str_to_bytes(owner_public_key.as_str()) {
                Ok(val) => val,
                Err(e) => {
                    if e.to_string().contains("Invalid padding") {
                        CryptoUtils::url_safe_str_to_bytes_trim_padding(owner_public_key.as_str())?
                    } else {
                        return Err(KSMRError::CryptoError(e.to_string()));
                    }
                }
            };

        let mut file_record_dict = HashMap::new();
        file_record_dict.insert("name".to_string(), Value::String(file.name.clone()));
        file_record_dict.insert("size".to_string(), Value::Number(file.data.len().into()));
        file_record_dict.insert(
            "type".to_string(),
            Value::String(file.mime_type.to_string()),
        );
        file_record_dict.insert("title".to_string(), Value::String(file.title));
        let _last_modified = chrono::Utc::now().timestamp_millis();

        let file_record_json_str = dict_to_json(&file_record_dict)?;

        let file_record_json_bytes = utils::string_to_bytes(&file_record_json_str);

        let file_record_key = generate_random_bytes(32);
        let file_record_uid = generate_random_bytes(16);
        let file_record_uid_string = CryptoUtils::bytes_to_url_safe_str(&file_record_uid);

        let encrypted_file_record_bytes =
            CryptoUtils::encrypt_aes_gcm(&file_record_json_bytes, &file_record_key, None)?;
        let encrypted_file_record_key =
            CryptoUtils::public_encrypt(&file_record_key, &owner_public_key_bytes, None)?;
        let encrypted_link_key_bytes =
            CryptoUtils::encrypt_aes_gcm(&file_record_key, &owner_record.record_key_bytes, None)?;

        let encrypted_file_data = CryptoUtils::encrypt_aes_gcm(&file.data, &file_record_key, None)?;

        //fileRef related code
        let _rec_dict = &owner_record.record_dict;

        let file_ref_field_existence =
            owner_record.field_exists("fields", StandardFieldTypeEnum::FILEREF.get_type());
        if !file_ref_field_existence {
            let mut file_ref_obj = HashMap::new();
            file_ref_obj.insert(
                "type".to_string(),
                Value::String(StandardFieldTypeEnum::FILEREF.get_type().to_string()),
            );
            let record_uid_value_str = Value::String(file_record_uid_string.clone());
            let record_uid_value_str_arr = vec![record_uid_value_str];
            file_ref_obj.insert("value".to_string(), Value::Array(record_uid_value_str_arr));
            owner_record.insert_field("fields", file_ref_obj)?;
        } else {
            // FileRef field exists - append to the FIRST fileRef field's value array
            // This matches Python/JavaScript SDK behavior
            debug!("FileRef field exists - appending to first fileRef field");

            // Get mutable reference to the FIRST fileRef field
            let field =
                owner_record.get_standard_field_mut(StandardFieldTypeEnum::FILEREF.get_type())?;

            // Get the value array (may be empty)
            let field_obj = field.as_object_mut().ok_or_else(|| {
                KSMRError::RecordDataError("FileRef field is not an object".to_string())
            })?;

            let value_array = field_obj.get_mut("value").ok_or_else(|| {
                KSMRError::RecordDataError("FileRef field has no value key".to_string())
            })?;

            let arr = value_array.as_array_mut().ok_or_else(|| {
                KSMRError::RecordDataError("FileRef value is not an array".to_string())
            })?;

            debug!("FileRef field before append: {} UIDs", arr.len());
            arr.push(Value::String(file_record_uid_string.clone()));
            debug!("FileRef field after append: {} UIDs", arr.len());
        }

        let owner_record_raw_json = utils::dict_to_json(&owner_record.record_dict.clone())?;
        let owner_record_raw_json_bytes = string_to_bytes(&owner_record_raw_json);

        let encrypted_owner_record_bytes = CryptoUtils::encrypt_aes_gcm(
            &owner_record_raw_json_bytes,
            &owner_record.record_key_bytes,
            None,
        )?;
        let encrypted_owner_record_str =
            CryptoUtils::bytes_to_url_safe_str(&encrypted_owner_record_bytes);

        // Now we have all data required.
        let client_version = KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string();
        let client_id = match storage.get(ConfigKeys::KeyClientId)? {
            Some(client_id) => client_id,
            None => return Err(KSMRError::CustomError("Unable to upload file - client id is missing. Looks like application was created using out date client (Web Vault or Commander)".to_string())),
        };
        let file_record_data = CryptoUtils::bytes_to_url_safe_str(&encrypted_file_record_bytes);
        let file_record_key = bytes_to_base64(&encrypted_file_record_key);
        let link_key = bytes_to_base64(&encrypted_link_key_bytes);

        let payload = FileUploadPayload::new(
            client_version,
            client_id,
            file_record_uid_string,
            file_record_key,
            file_record_data,
            owner_record.uid,
            encrypted_owner_record_str,
            link_key,
            encrypted_file_data.len().try_into().unwrap(),
        );

        let result = FileUploadFunctionResult::new(payload, encrypted_file_data);

        Ok(result)
    }

    /// Returns the `get_secret` options for a lookup of the folders `folder_uids` before a write.
    ///
    /// A custom post function such as the caching one stores each `get_secret` response, so a
    /// filtered response would replace the full one in its offline fallback. With a custom post
    /// function the lookup stays unfiltered. The server cannot take an empty UID in the filter.
    pub(crate) fn write_lookup_options(&self, folder_uids: &[String]) -> QueryOptions {
        let mut folders_filter: Vec<String> = Vec::new();
        if self.custom_post_function.is_none() {
            for uid in folder_uids {
                if !uid.is_empty() && !folders_filter.contains(uid) {
                    folders_filter.push(uid.clone());
                }
            }
        }
        QueryOptions::new(Vec::new(), folders_filter)
    }

    /// Creates a record in an NSF (Keeper Drive) folder, which `get_folders` does not list.
    ///
    /// The folder key comes from a `get_secret` response that lists the folder with data.
    fn create_secret_in_drive_folder(
        &mut self,
        folder_uid: &str,
        record_data_json_str: String,
    ) -> Result<String, KSMRError> {
        let options = self.write_lookup_options(&[folder_uid.to_string()]);
        // Keep this lookup out of the offline cache and require the current folder key.
        let response =
            self.get_secrets_full_response_with_options(options, CachePolicy::RequireLive)?;
        let folder_key = response
            .folders
            .iter()
            .find(|folder| folder.is_drive() && folder.uid == folder_uid)
            .map(|folder| folder.get_folder_key())
            .filter(|key| !key.is_empty())
            .ok_or_else(|| {
                KSMRError::SecretManagerCreationError(format!(
                    "Could not find a shared folder in the ancestry of folder uid '{}'. An NSF (Keeper Drive) folder must be shared directly to the application and hold at least one record.",
                    folder_uid
                ))
            })?;

        let client_id = self.config.get(ConfigKeys::KeyClientId)?.ok_or_else(|| {
            KSMRError::CustomError("Unable to create secret - client id is missing.".to_string())
        })?;
        // The server keeps the record key wrapped with the folder key, and it rejects record
        // data under 412 encrypted bytes. No owner public key and no folderKey field.
        let record_key = utils::generate_random_bytes(32);
        let record_data = utils::pad_aes_gcm(&utils::string_to_bytes(&record_data_json_str));
        let payload = CreateNsfRecordPayload {
            client_version: KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string(),
            client_id,
            record_uid: CryptoUtils::bytes_to_url_safe_str(&generate_uid_bytes()),
            record_key: bytes_to_base64(&CryptoUtils::encrypt_aes_gcm(
                &record_key,
                &folder_key,
                None,
            )?),
            folder_uid: folder_uid.to_string(),
            data: bytes_to_base64(&CryptoUtils::encrypt_aes_gcm(
                &record_data,
                &record_key,
                None,
            )?),
        };
        self.post_query("create_secret".to_string(), &payload)?;
        Ok(payload.record_uid)
    }

    /// Creates a new secret record in the Keeper vault.
    ///
    /// # Arguments
    ///
    /// * `parent_folder_uid` - UID of the shared folder to create the record in
    /// * `record_create_object` - Record data created with `RecordCreate::new()` and populated with fields
    ///
    /// # Returns
    ///
    /// * `Result<String, KSMRError>` - UID of the created record or an error
    ///
    /// # Errors
    ///
    /// * `HTTPError` - If the API request fails
    /// * `CryptoError` - If encryption fails
    /// * `SerializationError` - If record data is invalid
    pub fn create_secret(
        &mut self,
        parent_folder_uid: impl AsRef<str>,
        record_create_object: RecordCreate,
    ) -> Result<String, KSMRError> {
        let record_json_str = record_create_object.to_json()?;

        let folders = self.get_folders()?;

        let mut parent_uid = parent_folder_uid.as_ref().to_string();
        let mut sub_folder_uid: Option<String> = None;
        let mut shared_folder: Option<&KeeperFolder> = None;

        loop {
            let current_folder = folders.iter().find(|f| f.folder_uid == parent_uid);
            match current_folder {
                Some(folder) => {
                    if folder.parent_uid.is_empty() {
                        shared_folder = Some(folder);
                        break;
                    } else {
                        sub_folder_uid = Some(parent_uid.clone());
                        parent_uid = folder.parent_uid.clone();
                    }
                }
                None => break,
            }
        }

        let shared_folder = match shared_folder {
            Some(folder) => folder,
            None => {
                return self
                    .create_secret_in_drive_folder(parent_folder_uid.as_ref(), record_json_str)
            }
        };

        if shared_folder.folder_key.is_empty() {
            return Err(KSMRError::SecretManagerCreationError(format!(
                "Shared folder key for '{}' is empty.",
                shared_folder.folder_uid
            )));
        }

        let create_options = CreateOptions::new(shared_folder.folder_uid.clone(), sub_folder_uid);

        let payload = self.prepare_create_secret_payload(
            self.config.clone(),
            create_options,
            record_json_str,
            shared_folder.folder_key.to_vec(),
        )?;

        self.post_query("create_secret".to_string(), &payload)?;
        Ok(payload.record_uid.clone())
    }

    fn prepare_create_secret_payload(
        &mut self,
        storage: KvStoreType,
        create_options: CreateOptions,
        record_data_json_str: String,
        folder_key: Vec<u8>,
    ) -> Result<CreatePayload, KSMRError> {
        let owner_public_key = match storage.get(ConfigKeys::KeyOwnerPublicKey)? {
            Some(public_key) => public_key,
            None if oidc::is_federated_config(&storage)? => {
                return Err(KSMRError::StorageError(OIDC_OWNER_KEY_MISSING.to_string()))
            }
            None => {
                return Err(KSMRError::StorageError(
                    "Unable to create secret - owner public key is missing.".to_string(),
                ))
            }
        };
        let owner_public_key_bytes =
            match CryptoUtils::url_safe_str_to_bytes(owner_public_key.as_str()) {
                Ok(val) => val,
                Err(e) => {
                    if e.to_string().contains("Invalid padding") {
                        CryptoUtils::url_safe_str_to_bytes_trim_padding(owner_public_key.as_str())?
                    } else {
                        return Err(KSMRError::CryptoError(e.to_string()));
                    }
                }
            };

        if folder_key.is_empty() {
            return Err(KSMRError::StorageError(
                "Unable to create secret - folder key is missing.".to_string(),
            ));
        }

        let record_key = utils::generate_random_bytes(32);
        let record_uid = generate_uid_bytes();

        let record_data_bytes = utils::string_to_bytes(&record_data_json_str);
        let record_data_encrypted =
            CryptoUtils::encrypt_aes_gcm(&record_data_bytes, &record_key, None)?;
        let record_key_encrypted =
            CryptoUtils::public_encrypt(&record_key, &owner_public_key_bytes, None)?;
        let folder_key_encrypted = CryptoUtils::encrypt_aes_gcm(&record_key, &folder_key, None)?;

        let client_version = KEEPER_SECRETS_MANAGER_SDK_CLIENT_ID.to_string();
        let client_id = match storage.get(ConfigKeys::KeyClientId)? {
            Some(client_id) => client_id,
            None => return Err(KSMRError::CustomError("Unable to create secret - client id is missing. Looks like application was created using out date client (Web Vault or Commander)".to_string())),
        };
        let record_uid_str = CryptoUtils::bytes_to_url_safe_str(&record_uid);
        let record_key_encrypted_str = utils::bytes_to_base64(&record_key_encrypted);
        let folder_key_encoded = bytes_to_base64(&folder_key_encrypted);
        let encoded_data = bytes_to_base64(&record_data_encrypted);
        let sub_folder_uid = create_options.sub_folder_uid.clone();

        let create_payload = CreatePayload::new(
            client_version,
            client_id,
            record_uid_str,
            record_key_encrypted_str,
            create_options.folder_uid,
            folder_key_encoded,
            encoded_data,
            sub_folder_uid,
        );

        Ok(create_payload)
    }

    pub fn try_get_notation_results(&mut self, notation: &str) -> Result<Vec<String>, KSMRError> {
        let tried_results = self.get_notation_result(notation);
        let results = match tried_results {
            Ok(results) => results,
            Err(err) => {
                error!("{}", err);
                Vec::new()
            }
        };
        Ok(results)
    }

    /// Retrieves a specific field value using Keeper notation syntax.
    ///
    /// Notation allows accessing fields without retrieving entire records.
    ///
    /// # Arguments
    ///
    /// * `url` - Keeper notation URI (e.g., `keeper://RECORD_UID/field/password`)
    ///
    /// # Returns
    ///
    /// * `Result<serde_json::Value, KSMRError>` - Field value as JSON or an error
    ///
    /// # Errors
    ///
    /// * `NotationError` - If the notation syntax is invalid
    /// * `RecordNotFoundError` - If the record UID doesn't exist
    /// * `FieldNotFoundError` - If the field doesn't exist
    ///
    /// # Example
    ///
    /// ```no_run
    /// use keeper_secrets_manager_core::{core::SecretsManager, custom_error::KSMRError};
    ///
    /// fn example(secrets_manager: &mut SecretsManager) -> Result<(), KSMRError> {
    ///     let password = secrets_manager.get_notation("keeper://UID/field/password".to_string())?;
    ///     let hostname = secrets_manager.get_notation("keeper://UID/field/host[hostName]".to_string())?;
    ///     Ok(())
    /// }
    /// ```
    pub fn get_notation(&mut self, url: impl AsRef<str>) -> Result<serde_json::Value, KSMRError> {
        let result = self._get_notation(url.as_ref())?;
        match &result {
            serde_json::Value::String(s) => {
                // Try to parse as JSON, otherwise return as string
                match serde_json::from_str::<serde_json::Value>(s) {
                    Ok(val) => Ok(val),
                    Err(_) => Ok(result),
                }
            }
            serde_json::Value::Array(arr) => {
                // Try to parse each string as JSON, otherwise keep as string
                let mut new_arr = Vec::new();
                for v in arr {
                    if let serde_json::Value::String(s) = v {
                        if let Ok(parsed) = serde_json::from_str::<serde_json::Value>(s) {
                            new_arr.push(parsed);
                        } else {
                            new_arr.push(serde_json::Value::String(s.clone()));
                        }
                    } else {
                        new_arr.push(v.clone());
                    }
                }
                Ok(serde_json::Value::Array(new_arr))
            }
            _ => Ok(result),
        }
    }

    fn _get_notation(&mut self, url: &str) -> Result<serde_json::Value, KSMRError> {
        let values = self.get_notation_result(url)?;
        if values.len() == 1 {
            Ok(serde_json::Value::String(values[0].clone()))
        } else {
            Ok(serde_json::Value::Array(
                values.into_iter().map(serde_json::Value::String).collect(),
            ))
        }
    }

    pub fn parse_subsection(
        text: &str,
        mut pos: usize,
        delimiters: &str,
        escaped: bool,
    ) -> Result<Option<(String, String)>, KSMRError> {
        let escape_char = '\\';
        let escape_chars = "/[]\\"; // Characters that can be escaped
        let mut token = String::new();
        let mut raw = String::new();

        // Validate input
        if text.is_empty() || pos >= text.len() {
            return Ok(None);
        }
        if delimiters.is_empty() || delimiters.len() > 2 {
            return Err(KSMRError::NotationError(format!(
                "Notation parser: Internal error - Incorrect delimiters count. Delimiters: '{}'",
                delimiters
            )));
        }

        let delimiters: Vec<char> = delimiters.chars().collect(); // Convert delimiters to Vec<char>
        let chars: Vec<char> = text.chars().collect(); // Convert text to Vec<char>

        while pos < chars.len() {
            let current_char = chars[pos];
            if escaped && current_char == escape_char {
                // Handle escape sequences
                if pos + 1 >= chars.len() || !escape_chars.contains(chars[pos + 1]) {
                    return Err(KSMRError::NotationError(format!(
                        "Notation parser: Incorrect escape sequence at position {}",
                        pos
                    )));
                }

                // Add escaped character to token and raw
                token.push(chars[pos + 1]);
                raw.push(current_char);
                raw.push(chars[pos + 1]);
                pos += 2;
            } else {
                // Add current character to raw text
                raw.push(current_char);

                if delimiters.len() == 1 {
                    // Single delimiter case
                    if current_char == delimiters[0] {
                        break; // End of section
                    } else {
                        token.push(current_char);
                    }
                } else {
                    // Two delimiters case
                    let start_delim = delimiters[0];
                    let end_delim = delimiters[1];

                    // Ensure section starts correctly with the opening delimiter
                    if raw.len() == 1 && current_char != start_delim {
                        return Err(KSMRError::NotationError(
                            "Notation parser error: Index sections must start with '['".to_string(),
                        ));
                    }
                    // Disallow extra opening delimiters inside the section
                    if raw.len() > 1 && current_char == start_delim {
                        return Err(KSMRError::NotationError(
                            "Notation parser error: Index sections do not allow extra '[' inside."
                                .to_string(),
                        ));
                    }
                    // End section if the closing delimiter is found
                    if current_char == end_delim {
                        break;
                    }
                    // Add valid characters to token
                    if current_char != start_delim {
                        token.push(current_char);
                    }
                }
                pos += 1;
            }
        }

        // Validate enclosing delimiters for two-delimiter case
        if delimiters.len() == 2 {
            let start_delim = delimiters[0];
            let end_delim = delimiters[1];

            if raw.len() < 2
                || !raw.starts_with(start_delim)
                || !raw.ends_with(end_delim)
                || (escaped && raw.chars().nth_back(1) == Some(escape_char))
            {
                return Err(KSMRError::NotationError(
                    "Notation parser error: Index sections must be enclosed in '[' and ']'"
                        .to_string(),
                ));
            }
        }

        Ok(Some((token, raw)))
    }

    pub fn parse_section(
        notation: &str,
        section: &str,
        pos: isize,
    ) -> Result<NotationSection, KSMRError> {
        if notation.is_empty() {
            return Err(KSMRError::NotationError(
                "Keeper notation parsing error - missing notation URI".to_string(),
            ));
        }

        let section_name = section.to_lowercase();
        let sections = ["prefix", "record", "selector", "footer"];
        if !sections.contains(&section_name.as_str()) {
            return Err(KSMRError::NotationError(
                format!(
                    "Keeper notation parsing error - unknown section: {}",
                    section_name
                )
                .to_string(),
            ));
        }

        let mut result = NotationSection::new(section);
        result.start_pos = pos;
        result.index1 = None;
        result.index2 = None;

        match section_name.as_str() {
            "prefix" => {
                let uri_prefix = format!("{}://", NOTATION_PREFIX);
                if notation
                    .to_lowercase()
                    .starts_with(&uri_prefix.to_lowercase())
                {
                    result.is_present = true;
                    result.start_pos = 0;
                    result.end_pos = (uri_prefix.len() - 1).try_into().unwrap();
                    result.text = Some((
                        notation[..uri_prefix.len()].to_string(),
                        notation[..uri_prefix.len()].to_string(),
                    ));
                }
            }
            "footer" => {
                result.is_present = pos < notation.len().try_into().unwrap();
                if result.is_present {
                    result.start_pos = pos;
                    result.end_pos = (notation.len() - 1).try_into().unwrap();
                    result.text = Some((
                        notation[pos.try_into().unwrap()..].to_string(),
                        notation[pos.try_into().unwrap()..].to_string(),
                    ));
                }
            }
            "record" => {
                result.is_present = pos < notation.len().try_into().unwrap();
                if result.is_present {
                    if let Some(parsed) =
                        Self::parse_subsection(notation, pos.try_into().unwrap(), "/", true)?
                    {
                        result.start_pos = pos;
                        result.end_pos = pos + parsed.1.len() as isize - 1;
                        result.text = Some(parsed.clone());
                    }
                }
            }
            "selector" => {
                result.is_present = pos < notation.len().try_into().unwrap();
                if result.is_present {
                    if let Some(parsed) =
                        Self::parse_subsection(notation, pos.try_into().unwrap(), "/", false)?
                    {
                        result.start_pos = pos;
                        result.end_pos = pos + parsed.1.len() as isize - 1;
                        result.text = Some(parsed.clone());

                        // Handle selector-specific logic
                        let long_selectors = ["field", "custom_field", "file"];
                        if long_selectors.contains(&parsed.0.to_lowercase().as_str()) {
                            if let Some(param) = Self::parse_subsection(
                                notation,
                                result.end_pos as usize + 1,
                                "[",
                                true,
                            )? {
                                result.parameter = Some(param.clone());

                                // Adjust end_pos for parameter length
                                let plen_adjustment =
                                    if param.1.ends_with('[') && !param.1.ends_with("\\[") {
                                        1
                                    } else {
                                        0
                                    };
                                result.end_pos += param.1.len() as isize - plen_adjustment;
                                // Parse index1
                                if let Some(index1) = Self::parse_subsection(
                                    notation,
                                    result.end_pos as usize + 1,
                                    "[]",
                                    true,
                                )? {
                                    result.index1 = Some(index1.clone());
                                    result.end_pos += index1.1.len() as isize;

                                    // Parse index2
                                    if let Some(index2) = Self::parse_subsection(
                                        notation,
                                        result.end_pos as usize + 1,
                                        "[]",
                                        true,
                                    )? {
                                        result.index2 = Some(index2.clone());
                                        result.end_pos += index2.1.len() as isize;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                return Err(KSMRError::NotationError(format!(
                    "Keeper notation parsing error - unknown section '{}'",
                    section_name
                )));
            }
        }
        Ok(result)
    }

    pub fn parse_notation(
        notation: &str,
        legacy_mode: bool,
    ) -> Result<Vec<NotationSection>, KSMRError> {
        if notation.is_empty() {
            return Err(KSMRError::NotationError(
                "Keeper notation is missing or invalid.".to_string(),
            ));
        }

        // Check for URL-safe base64 encoding
        let mut notation = notation.to_string();
        if !notation.contains('/') {
            let decoded = utils::base64_to_bytes(&notation).map_err(|_| {
                KSMRError::NotationError(
                    "Invalid format of Keeper notation - plaintext URI or URL-safe base64 string expected."
                        .to_string(),
                )
            })?;
            notation = utils::bytes_to_string(&decoded).map_err(|_| {
                KSMRError::NotationError(
                    "Invalid Keeper notation - decoded base64 is not valid UTF-8.".to_string(),
                )
            })?;
        }

        // Parse sections
        let prefix = SecretsManager::parse_section(&notation, "prefix", 0)?;
        let pos = if prefix.is_present {
            prefix.end_pos + 1
        } else {
            0
        };

        let record = SecretsManager::parse_section(&notation, "record", pos)?;
        let pos = if record.is_present {
            record.end_pos + 1
        } else {
            notation.len() as isize
        };

        let mut selector = SecretsManager::parse_section(&notation, "selector", pos)?;
        let pos = if selector.is_present {
            selector.end_pos + 1
        } else {
            notation.len() as isize
        };
        let footer = SecretsManager::parse_section(&notation, "footer", pos)?;

        // Verify parsed query
        let short_selectors = ["type", "title", "notes"];
        let full_selectors = ["field", "custom_field", "file"];
        let selectors = [&short_selectors[..], &full_selectors[..]].concat();

        if !record.is_present || !selector.is_present {
            return Err(KSMRError::NotationError(
                "Keeper notation URI missing information about the UID, file, field type, or field key."
                    .to_string(),
            ));
        }

        if footer.is_present {
            return Err(KSMRError::NotationError(
                "Keeper notation is invalid - extra characters after the last section.".to_string(),
            ));
        }

        if let Some(ref sel_text) = selector.text {
            if !selectors.contains(&sel_text.0.to_lowercase().as_str()) {
                return Err(KSMRError::NotationError(
                    "Keeper notation is invalid - bad selector, must be one of (type, title, notes, field, custom_field, file)."
                        .to_string(),
                ));
            }

            if short_selectors.contains(&sel_text.0.to_lowercase().as_str())
                && selector.parameter.is_some()
            {
                return Err(KSMRError::NotationError(
                    "Keeper notation is invalid - selectors (type, title, notes) do not have parameters."
                        .to_string(),
                ));
            }

            if full_selectors.contains(&sel_text.0.to_lowercase().as_str()) {
                if selector.parameter.is_none() {
                    return Err(KSMRError::NotationError(
                        "Keeper notation is invalid - selectors (field, custom_field, file) require parameters."
                            .to_string(),
                    ));
                }

                if sel_text.0.to_lowercase() == "file"
                    && !(selector.index1.is_none() && selector.index2.is_none())
                {
                    return Err(KSMRError::NotationError(
                        "Keeper notation is invalid - file selectors don't accept indexes."
                            .to_string(),
                    ));
                }

                if sel_text.0.to_lowercase() != "file"
                    && selector.index1.is_none()
                    && selector.index2.is_some()
                {
                    return Err(KSMRError::NotationError(
                        "Keeper notation is invalid - two indexes required.".to_string(),
                    ));
                }

                if selector.index1.is_some() {
                    let sector_match_status = regex::Regex::new(r"^\[\d*\]$")
                        .unwrap()
                        .is_match(&selector.index1.clone().unwrap().1);
                    if !sector_match_status {
                        if !legacy_mode {
                            return Err(KSMRError::NotationError(
                                "Keeper notation is invalid - first index must be numeric: [n] or [].".to_string(),
                            ));
                        }

                        if selector.index2.is_none() {
                            let index_clone = Some((
                                selector.index1.clone().unwrap().0.clone(),
                                selector.index1.clone().unwrap().1.clone(),
                            ));
                            selector.index2 = index_clone;
                            selector.index1 = Some(("".to_string(), "[]".to_string()));
                        }
                    }
                }
            }
        }

        Ok(vec![prefix, record, selector, footer])
    }

    pub fn get_notation_result(
        &mut self,
        notation: impl AsRef<str>,
    ) -> Result<Vec<String>, KSMRError> {
        let notation = notation.as_ref();
        let mut result = Vec::new();
        let parsed = SecretsManager::parse_notation(notation, false)
            .map_err(|e| KSMRError::NotationError(e.to_string()))?;

        if parsed.len() < 3 {
            return Err(KSMRError::NotationError(format!(
                "Invalid Notation -{}",
                notation
            )));
        }

        let selector = parsed[2]
            .text
            .clone()
            .ok_or_else(|| {
                KSMRError::NotationError(format!("Keeper notation is invalid : {}", notation))
            })?
            .0;
        let record_token = parsed[1]
            .text
            .clone()
            .ok_or_else(|| {
                KSMRError::NotationError(format!(
                    "Keeper notation is invalid - missing UID/title {}.",
                    notation
                ))
            })?
            .0;

        // Find the record by UID or title
        let mut records = Vec::new();
        let re = Regex::new(r"^[A-Za-z0-9_-]{22}$").unwrap();
        if re.is_match(&record_token) {
            let re_array = vec![record_token.clone()];
            records = self.get_secrets(re_array)?;
            // Remove duplicate UIDs - shortcuts/linked records both shared to same KSM App
            if records.len() > 1 {
                let mut seen_uids = std::collections::HashSet::new();
                records.retain(|record| {
                    if seen_uids.contains(&record.uid) {
                        false
                    } else {
                        seen_uids.insert(record.uid.clone());
                        true
                    }
                });
            }
        }
        if records.is_empty() {
            let secrets = self.get_secrets(vec![])?;
            if !secrets.is_empty() {
                records = secrets
                    .iter()
                    .filter(|secret| secret.title == record_token)
                    .cloned()
                    .collect();
            }
        }
        if records.len() > 1 {
            return Err(KSMRError::NotationError(format!(
                "Notation error -  multiple records matched {}",
                record_token
            )));
        }
        if records.is_empty() {
            return Err(KSMRError::NotationError(format!(
                "Notation error -  No records matched {}",
                record_token
            )));
        }
        let mut record = records[0].clone();

        let parameter: Option<String> = parsed[2].parameter.clone().map(|par| par.0);
        let index1: Option<String> = parsed[2].index1.clone().map(|ind| ind.0);
        let index2: Option<String> = parsed[2].index2.clone().map(|ind| ind.0);

        match selector.to_lowercase().as_str() {
            "type" => {
                if !record.record_type.is_empty() {
                    result.push(record.record_type);
                }
            }
            "title" => {
                if !record.title.is_empty() {
                    result.push(record.title);
                }
            }
            "notes" => {
                if let Some(note) = record.record_dict.get("notes") {
                    if let Some(s) = note.as_str() {
                        result.push(s.to_string());
                    }
                }
            }
            "file" => {
                if parameter.is_none() {
                    return Err(KSMRError::NotationError(format!(
                    "Notation error - Missing required parameter: filename or file UID for files in record '{record_token}'"
                )));
                }
                if record.files.is_empty() {
                    return Err(KSMRError::NotationError(format!(
                        "Notation error - Record {record_token} has no file attachments."
                    )));
                }
                let param = parameter.clone().unwrap_or_default();
                let mut files: Vec<_> = record
                    .files
                    .iter_mut()
                    .filter(|file| file.name == param || file.title == param || file.uid == param)
                    .collect();
                if files.len() > 1 {
                    return Err(KSMRError::NotationError(format!(
                    "Notation error - Record {record_token} has multiple files matching the search criteria '{param}'"
                )));
                }
                if files.is_empty() {
                    return Err(KSMRError::NotationError(format!(
                    "Notation error - Record {record_token} has no files matching the search criteria '{param}'"
                )));
                }
                let contents = files[0]
                    .get_file_data()
                    .map_err(|_| {
                        KSMRError::NotationError(format!(
                            "Notation error - Record {record_token} has corrupted KeeperFile data."
                        ))
                    })?
                    .ok_or_else(|| {
                        KSMRError::NotationError(format!(
                            "Notation error - Record {record_token} has corrupted KeeperFile data."
                        ))
                    })?;
                let text = CryptoUtils::bytes_to_url_safe_str(&contents);
                result.push(text);
            }
            "field" | "custom_field" => {
                let parameter_value = parameter.clone().ok_or_else(|| {
                KSMRError::NotationError("Notation error - Missing required parameter for the field (type or label): ex. /field/type or /custom_field/MyLabel.".to_string())
            })?;

                // Determine which array to search based on selector
                // Standard fields are in "fields", custom fields are in "custom"
                let field_source = if selector.to_lowercase() == "custom_field" {
                    "custom"
                } else {
                    "fields"
                };

                // Find the field in the record
                let fields_option = record.record_dict.get(field_source);
                let fields = match fields_option {
                    Some(val) if val.is_array() => val.as_array().unwrap(),
                    _ => &Vec::new(),
                };

                let fields_filtered: Vec<serde_json::Value> = fields
                    .iter()
                    .filter(|field| {
                        if let Some(field_obj) = field.as_object() {
                            let type_value = field_obj
                                .get("type")
                                .and_then(|v| v.as_str())
                                .unwrap_or("some_non_existing_type");
                            let label_value = field_obj
                                .get("label")
                                .and_then(|v| v.as_str())
                                .unwrap_or("some_non_existing_label");
                            parameter_value == type_value || parameter_value == label_value
                        } else {
                            false
                        }
                    })
                    .cloned()
                    .collect();

                if fields_filtered.len() > 1 {
                    return Err(KSMRError::NotationError(format!(
                    "Notation error - Record {record_token} has multiple fields matching the search criteria '{parameter_value}'"
                )));
                }
                if fields_filtered.is_empty() {
                    return Err(KSMRError::NotationError(format!(
                    "Notation error - Record {record_token} has no fields matching the search criteria '{parameter_value}'"
                )));
                }

                let field = fields_filtered[0].clone();
                let values: Vec<Value> = field
                    .get("value")
                    .and_then(|v| v.as_array().cloned())
                    .unwrap_or_default();

                // Handle index1 (array index)
                let idx = index1
                    .as_ref()
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(usize::MAX);

                // If index1 is specified and valid, get that value, else get all
                let selected_values: Vec<&Value> = if idx != usize::MAX {
                    if idx < values.len() {
                        vec![&values[idx]]
                    } else {
                        return Err(KSMRError::NotationError(format!(
                            "idx out of range: {} for field {}",
                            idx, parameter_value
                        )));
                    }
                } else {
                    values.iter().collect()
                };

                // Handle index2 (object property)
                let property = index2.clone().unwrap_or_default();

                for val in selected_values {
                    if !property.is_empty() {
                        if let Some(obj) = val.as_object() {
                            if let Some(prop_val) = obj.get(&property) {
                                if let Some(s) = prop_val.as_str() {
                                    result.push(s.to_string());
                                } else {
                                    result.push(prop_val.to_string());
                                }
                            } else {
                                return Err(KSMRError::NotationError(format!(
                                    "Property '{}' not found in field value object",
                                    property
                                )));
                            }
                        } else {
                            return Err(KSMRError::NotationError(format!(
                                "Field value is not an object, cannot extract property '{}'",
                                property
                            )));
                        }
                    } else if let Some(s) = val.as_str() {
                        result.push(s.to_string());
                    } else {
                        // If not a string, serialize to string
                        result.push(val.to_string());
                    }
                }
            }
            _ => {
                return Err(KSMRError::NotationError(format!(
                    "Notation error - Invalid notation: {}",
                    notation
                )));
            }
        }
        Ok(result)
    }

    pub fn inflate_field_value(
        &mut self,
        uids: Vec<String>,
        replace_fields: Vec<String>,
    ) -> Result<Vec<HashMap<String, String>>, KSMRError> {
        let mut value: Vec<HashMap<String, String>> = Vec::new();
        // Retrieve and organize records by UID
        let records = self.get_secrets(uids.clone())?;
        let _record_type = match records.is_empty(){
            true => return Err(KSMRError::RecordDataError(format!("No records found with the details for field given with uids : {uids:?} in given folder/application scope."))),
            false => records[0].record_type.clone(),
        };
        let lookup: HashMap<String, Record> =
            records.into_iter().map(|r| (r.uid.clone(), r)).collect();
        if lookup.is_empty() {
            return Err(KSMRError::RecordDataError(format!("No records found with the details for field given with uids : {uids:?} in given folder/application scope.")));
        }
        for uid in &uids {
            if let Some(record) = lookup.get(uid) {
                // let new_value: Option<HashMap<String, String>> = None;
                let mut final_data_object = HashMap::new();
                for replacement_key in &replace_fields {
                    let real_field = match record.get_standard_field(replacement_key) {
                        Ok(field) => field,
                        Err(err) => {
                            error!("Failed to get standard field {}: {}", replacement_key, err);
                            continue;
                        }
                    };
                    let real_field_value =
                        &record.standard_fields_searched_map(replacement_key)?[0];
                    let real_field_value_type = real_field_value
                        .get("type")
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .to_string();
                    let real_field_value_label = match real_field_value.get("label") {
                        Some(val) => val.as_str().unwrap().to_string(),
                        None => "".to_string(),
                    };

                    let real_value;
                    match real_field.is_empty() {
                        // we should not have empty field array
                        true => continue,
                        false => {
                            // we select the first field that matches our filter
                            let real_field_first = real_field[0].clone();
                            match real_field_first.is_array() {
                                // value is always array, so checking for corruption of data
                                false => continue,
                                true => {
                                    let real_first_value_array =
                                        real_field_first.as_array().unwrap();
                                    // returning the first value of data which is object
                                    real_value = match real_first_value_array.is_empty() {
                                        true => continue,
                                        false => real_first_value_array[0].clone(),
                                    };
                                }
                            }
                        }
                    };

                    let _real_value_hashmap: HashMap<String, String> = match real_value.is_object(){
                        true => {
                            let hashmap: HashMap<String, String> = real_value.as_object().unwrap().clone().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())).collect();
                            hashmap.iter().for_each(|(k, v)| {
                                final_data_object.insert(k.clone(), v.clone());
                            });
                            hashmap
                        },
                        false => match real_value.is_string(){
                            true => {
                                let hashmap = HashMap::new();
                                let val = real_value.as_str().unwrap().to_string();
                                if replacement_key=="addressRef"{
                                    let return_value = self.inflate_field_value(vec![val], vec!["address".to_string()])?;
                                    final_data_object.extend(return_value[0].clone());
                                    hashmap
                                }else{
                                    if !real_field_value_label.is_empty(){
                                        final_data_object.insert(real_field_value_label, val);
                                    }else{
                                        final_data_object.insert(real_field_value_type, val);
                                    }
                                    hashmap
                                }
                            },
                            false => return Err(KSMRError::NotationError(format!("Notation error - Cannot extract property '{replacement_key}' from null value."))),
                        },
                    };
                }
                value = vec![final_data_object];
            }
        }

        Ok(value)
    }
}

#[derive(Debug, Default)]
pub struct NotationSection {
    pub section: String,                     // section name - ex. prefix
    pub is_present: bool,                    // presence flag
    pub start_pos: isize,                    // section start pos in URI
    pub end_pos: isize,                      // section end pos in URI
    pub text: Option<(String, String)>,      // [unescaped, raw] text
    pub parameter: Option<(String, String)>, // <field type>|<field label>|<file name>
    pub index1: Option<(String, String)>,    // numeric index [N] or []
    pub index2: Option<(String, String)>,    // property index - ex. field/name[0][middle]
}

impl NotationSection {
    pub fn new(section: &str) -> Self {
        NotationSection {
            section: section.to_string(),
            is_present: false,
            start_pos: -1,
            end_pos: -1,
            text: None,
            parameter: None,
            index1: None,
            index2: None,
        }
    }
}

#[cfg(test)]
mod key_rotation_regression {
    use super::*;
    use crate::config_keys::ConfigKeys;
    use crate::enums::KvStoreType;
    use crate::storage::{InMemoryKeyValueStorage, KeyValueStorage};

    /// Build a minimally "already bound" SecretsManager without any network
    /// or live keypair: a non-empty `clientId` plus an empty token makes
    /// `_init` take the already-bound early-return path. Enough to exercise
    /// `handle_http_error`, which needs only the config.
    fn bound_sm(server_key_id: &str) -> SecretsManager {
        let json =
            format!(r#"{{"clientId":"dGVzdENsaWVudElk","serverPublicKeyId":"{server_key_id}"}}"#);
        let storage = InMemoryKeyValueStorage::new(Some(json)).unwrap();
        let opts = ClientOptions::new_client_options(KvStoreType::InMemory(storage));
        SecretsManager::new(opts).unwrap()
    }

    /// Regression: a server key-rotation response (`error: "key"`) must
    /// persist the server-requested `serverPublicKeyId` on the live config.
    ///
    /// Previously `post_query` invoked `self.clone().handle_http_error(...)`,
    /// so the rotation was written to a discarded clone. `post_query`'s
    /// `while retry` loop then re-read the original (default) key id every
    /// iteration and looped forever against any data center whose active
    /// transmission key id != DEFAULT_KEY_ID (e.g. a token whose region
    /// expects key 9 while the default is 10).
    #[test]
    fn key_rotation_persists_on_live_config() {
        let mut sm = bound_sm("10");
        assert_eq!(
            sm.config
                .get(ConfigKeys::KeyServerPublicKeyId)
                .unwrap()
                .as_deref(),
            Some("10"),
            "precondition: starts on the default key id"
        );

        let body = r#"{"key_id":9,"error":"key","message":"invalid key id"}"#.to_string();
        let retry = sm
            .handle_http_error(401, Some(body))
            .expect("a key-rotation response should request a retry");

        assert!(retry, "server key error must request a retry");
        assert_eq!(
            sm.config
                .get(ConfigKeys::KeyServerPublicKeyId)
                .unwrap()
                .as_deref(),
            Some("9"),
            "rotated key id must persist on the live config (not a clone)"
        );
    }

    /// A non-rotation error must NOT request a retry (guards against turning
    /// every error into a retry loop).
    #[test]
    fn non_key_error_does_not_retry() {
        let mut sm = bound_sm("10");
        let body = r#"{"error":"access_denied","message":"nope"}"#.to_string();
        let result = sm.handle_http_error(403, Some(body));
        assert!(
            result.is_err(),
            "a non-key error should surface as an error, not a retry"
        );
    }
}

#[cfg(test)]
mod throttle_unit {
    use super::{parse_throttle, throttle_delay};

    // throttle_delay with zero jitter yields the exact exponential sequence.
    #[test]
    fn delay_exponential_sequence_no_jitter() {
        let expected = [11.0, 22.0, 44.0, 88.0, 176.0];
        for (attempt, want) in expected.iter().enumerate() {
            let got = throttle_delay(attempt as u32, 0.0, 0.0).as_secs_f64();
            assert!(
                (got - want).abs() < 1e-9,
                "attempt {attempt}: got {got}, want {want}"
            );
        }
    }

    // retry_after (> 0) takes precedence over the exponential backoff.
    #[test]
    fn delay_retry_after_precedence() {
        assert!((throttle_delay(3, 7.0, 0.0).as_secs_f64() - 7.0).abs() < 1e-9);
    }

    // A non-positive retry_after is ignored in favor of exponential backoff.
    #[test]
    fn delay_non_positive_retry_after_ignored() {
        assert!((throttle_delay(0, 0.0, 0.0).as_secs_f64() - 11.0).abs() < 1e-9);
        assert!((throttle_delay(1, -5.0, 0.0).as_secs_f64() - 22.0).abs() < 1e-9);
    }

    // +/-25% jitter keeps the first delay within [8.25, 13.75] (still > the 10s TTL at +0%).
    #[test]
    fn delay_jitter_bounds() {
        assert!((throttle_delay(0, 0.0, -0.25).as_secs_f64() - 8.25).abs() < 1e-9);
        assert!((throttle_delay(0, 0.0, 0.25).as_secs_f64() - 13.75).abs() < 1e-9);
    }

    #[test]
    fn parse_throttle_table() {
        // throttled via "error"
        assert_eq!(parse_throttle(Some(r#"{"error":"throttled"}"#)), Some(0.0));
        // throttled via "result_code" with numeric retry_after
        assert_eq!(
            parse_throttle(Some(r#"{"result_code":"throttled","retry_after":5}"#)),
            Some(5.0)
        );
        // string retry_after is parsed
        assert_eq!(
            parse_throttle(Some(r#"{"error":"throttled","retry_after":"3"}"#)),
            Some(3.0)
        );
        // negative retry_after is clamped to 0
        assert_eq!(
            parse_throttle(Some(r#"{"error":"throttled","retry_after":-2}"#)),
            Some(0.0)
        );
        // other error -> not throttled
        assert_eq!(parse_throttle(Some(r#"{"error":"key"}"#)), None);
        // non-JSON -> not throttled
        assert_eq!(parse_throttle(Some("not json")), None);
        // empty / none -> not throttled
        assert_eq!(parse_throttle(Some("")), None);
        assert_eq!(parse_throttle(None), None);
    }
}

#[cfg(test)]
mod proxy_error_tests {
    use super::SecretsManager;

    // Each URL fails Url::parse and carries the password marker Zq9xK.
    const UNPARSEABLE_PROXY_URLS: [&str; 4] = [
        "http://usr:Zq9xK#w@127.0.0.1:9",
        "http://usr:Zq9xK/w@127.0.0.1:9",
        "http://usr:Zq9xK@[::1:80",
        "http://usr:Zq9xK@127.0.0.1:99999",
    ];

    #[test]
    fn build_proxy_error_names_proxy_url_and_omits_the_url() {
        for url in UNPARSEABLE_PROXY_URLS {
            let msg = match SecretsManager::build_proxy(url) {
                Ok(_) => panic!("expected a parse error for {url}"),
                Err(err) => err.to_string(),
            };
            assert!(msg.contains("proxy_url"), "message: {msg}");
            assert!(
                msg.contains("Example: http://user:pass@host:port"),
                "message: {msg}"
            );
            assert!(!msg.contains("Zq9xK"), "message leaks the password: {msg}");
            assert!(!msg.contains("usr"), "message leaks the user name: {msg}");
        }
    }
}
