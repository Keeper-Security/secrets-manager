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

//! Caching post function for disaster recovery
//!
//! This module caches successful `get_secret` responses for offline access.
//! Other requests do not read or write the cache.
//!
//! # Usage
//!
//! ```rust,no_run
//! use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
//! use keeper_secrets_manager_core::storage::FileKeyValueStorage;
//! use keeper_secrets_manager_core::caching;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! // Build the client once outside any async context (safe for spawn_blocking)
//! let client = reqwest::blocking::Client::builder().build()?;
//! let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
//! let mut client_options = ClientOptions::new_client_options(config);
//! client_options.set_custom_post_function(caching::make_caching_post_function(client));
//!
//! let mut secrets_manager = SecretsManager::new(client_options)?;
//!
//! // First call saves to cache; if network fails, falls back to cached data
//! let secrets = secrets_manager.get_secrets(Vec::new())?;
//! # Ok(())
//! # }
//! ```

use crate::crypto::CryptoUtils;
use crate::custom_error::KSMRError;
use crate::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
use log::{debug, warn};
use reqwest::blocking::Client;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::env;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Default cache file name
const DEFAULT_CACHE_FILE: &str = "ksm_cache.bin";

/// Get the cache file path from environment or default
pub fn get_cache_file_path() -> PathBuf {
    let cache_dir = env::var("KSM_CACHE_DIR").unwrap_or_else(|_| ".".to_string());
    Path::new(&cache_dir).join(DEFAULT_CACHE_FILE)
}

/// Save cache data to disk
///
/// # Arguments
/// * `data` - The data to cache (transmission key + encrypted response)
///
/// # Errors
/// Silently fails on write errors (doesn't break the application)
pub fn save_cache(data: &[u8]) -> Result<(), KSMRError> {
    let cache_path = get_cache_file_path();

    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&cache_path)
        .map_err(|e| KSMRError::CacheSaveError(format!("Failed to open cache file: {}", e)))?;

    file.write_all(data)
        .map_err(|e| KSMRError::CacheSaveError(format!("Failed to write cache: {}", e)))?;

    // Explicitly sync to disk to ensure file is visible immediately (important for tests)
    file.sync_all()
        .map_err(|e| KSMRError::CacheSaveError(format!("Failed to sync cache: {}", e)))?;

    debug!("Cache saved to {:?}", cache_path);
    Ok(())
}

/// Load cache data from disk
///
/// # Returns
/// * `Option<Vec<u8>>` - Cached data if available, None otherwise
pub fn get_cached_data() -> Option<Vec<u8>> {
    let cache_path = get_cache_file_path();

    if !cache_path.exists() {
        return None;
    }

    let mut file = File::open(&cache_path).ok()?;
    let mut data = Vec::new();
    file.read_to_end(&mut data).ok()?;

    debug!("Cache loaded from {:?}", cache_path);
    Some(data)
}

/// Clear the cache file
pub fn clear_cache() -> Result<(), KSMRError> {
    let cache_path = get_cache_file_path();

    if cache_path.exists() {
        std::fs::remove_file(&cache_path)
            .map_err(|e| KSMRError::CacheRetrieveError(format!("Failed to delete cache: {}", e)))?;
    }

    Ok(())
}

/// Check if cache file exists
pub fn cache_exists() -> bool {
    get_cache_file_path().exists()
}

/// Build a caching post function that captures a pre-built HTTP client.
///
/// The cache applies only to `get_secret` requests.
///
/// Returns a closure suitable for use with `ClientOptions::set_custom_post_function`.
/// The returned closure reuses the provided `reqwest::blocking::Client` on every call,
/// so it is safe to invoke from inside `tokio::task::spawn_blocking`. Construct the
/// client and the closure outside any async context, then pass it to
/// `ClientOptions::set_custom_post_function` before calling `SecretsManager::new()`.
///
/// # Example
/// ```rust,no_run
/// use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
/// use keeper_secrets_manager_core::storage::FileKeyValueStorage;
/// use keeper_secrets_manager_core::caching;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let client = reqwest::blocking::Client::builder().build()?;
/// let config = FileKeyValueStorage::new_config_storage("config.json".to_string())?;
/// let mut client_options = ClientOptions::new_client_options(config);
/// client_options.set_custom_post_function(caching::make_caching_post_function(client));
/// let mut secrets_manager = SecretsManager::new(client_options)?;
/// # Ok(())
/// # }
/// ```
pub fn make_caching_post_function(
    client: reqwest::blocking::Client,
) -> impl Fn(String, TransmissionKey, EncryptedPayload) -> Result<KsmHttpResponse, KSMRError>
       + Send
       + Sync
       + 'static {
    move |url, transmission_key, encrypted_payload| {
        run_caching_logic(url, transmission_key, encrypted_payload, &client)
    }
}

/// Caching post function for `get_secret` requests.
///
/// **Warning**: This bare function builds a new `reqwest::blocking::Client` on every
/// call. Calling it from inside `tokio::task::spawn_blocking` will panic with
/// *"Cannot drop a runtime in a context where blocking is not allowed"*.
/// Use [`make_caching_post_function`] instead, which captures a pre-built client.
///
/// # Arguments
/// * `url` - The API endpoint URL
/// * `transmission_key` - The transmission key for encryption
/// * `encrypted_payload` - The encrypted payload with signature
///
/// # Returns
/// * `Result<KsmHttpResponse, KSMRError>` - Response object (from network or cache)
pub fn caching_post_function(
    url: String,
    transmission_key: TransmissionKey,
    encrypted_payload: EncryptedPayload,
) -> Result<KsmHttpResponse, KSMRError> {
    let proxy_url = std::env::var("KSM_PROXY_URL").ok();
    let mut client_builder = Client::builder();
    if let Some(ref proxy) = proxy_url {
        if let Ok(p) = reqwest::Proxy::all(proxy) {
            client_builder = client_builder.proxy(p);
        }
    }
    let client = client_builder
        .build()
        .map_err(|e| KSMRError::HTTPError(format!("Failed to build client: {}", e)))?;
    run_caching_logic(url, transmission_key, encrypted_payload, &client)
}

fn run_caching_logic(
    url: String,
    transmission_key: TransmissionKey,
    encrypted_payload: EncryptedPayload,
    client: &Client,
) -> Result<KsmHttpResponse, KSMRError> {
    let response = make_http_request(client, &url, &transmission_key, encrypted_payload);
    apply_secrets_cache(&url, &transmission_key, response)
}

fn apply_secrets_cache(
    url: &str,
    transmission_key: &TransmissionKey,
    response: Result<KsmHttpResponse, KSMRError>,
) -> Result<KsmHttpResponse, KSMRError> {
    if !reqwest::Url::parse(url).is_ok_and(|url| url.path() == "/api/rest/sm/v1/get_secret") {
        return response;
    }

    match response {
        Ok(response) if response.status_code == 200 => {
            // On success, save to cache (transmission key + encrypted response body)
            let mut cache_data = transmission_key.key.to_vec();
            cache_data.extend_from_slice(&response.data);

            // Silently fail on cache write errors
            if let Err(e) = save_cache(&cache_data) {
                warn!("Failed to save cache: {}", e);
            }

            Ok(response)
        }
        Ok(response) => {
            // Non-200 response - don't cache, return error response
            Ok(response)
        }
        Err(network_error) => {
            // Network failed - try to load from cache
            warn!(
                "Network request failed: {}, attempting to use cached data",
                network_error
            );

            if let Some(cached_data) = get_cached_data() {
                if cached_data.len() > 32 {
                    // Extract cached transmission key and response data
                    // First 32 bytes are the transmission key, rest is encrypted response
                    let cached_transmission_key = cached_data[0..32].to_vec();
                    let cached_response_data = cached_data[32..].to_vec();

                    debug!("Using cached data ({} bytes)", cached_response_data.len());

                    // Decrypt cached response with cached transmission key
                    let decrypted_data =
                        CryptoUtils::decrypt_aes(&cached_response_data, &cached_transmission_key)
                            .map_err(|e| {
                            warn!("Failed to decrypt cached data: {}", e);
                            KSMRError::CryptoError(format!("Cache decryption failed: {}", e))
                        })?;

                    // Re-encrypt with current transmission key so caller can decrypt it
                    let re_encrypted_data =
                        CryptoUtils::encrypt_aes_gcm(&decrypted_data, &transmission_key.key, None)?;

                    debug!(
                        "Successfully decrypted cached data and re-encrypted with current transmission key"
                    );

                    // Return re-encrypted cached response
                    return Ok(KsmHttpResponse {
                        status_code: 200,
                        data: re_encrypted_data,
                        http_response: Some(KsmHttpResponse::CACHED_RESPONSE_MARKER.to_string()),
                    });
                }
            }

            // No cache available - re-raise the original error
            Err(network_error)
        }
    }
}

fn make_http_request(
    client: &Client,
    url: &str,
    transmission_key: &TransmissionKey,
    encrypted_payload: EncryptedPayload,
) -> Result<KsmHttpResponse, KSMRError> {
    // Build headers
    let mut headers = HeaderMap::new();
    headers.insert(
        HeaderName::from_str("Content-Type").unwrap(),
        HeaderValue::from_str("application/octet-stream").unwrap(),
    );
    headers.insert(
        HeaderName::from_str("PublicKeyId").unwrap(),
        HeaderValue::from_str(&transmission_key.public_key_id).unwrap(),
    );
    headers.insert(
        HeaderName::from_str("TransmissionKey").unwrap(),
        HeaderValue::from_str(&crate::utils::bytes_to_base64(
            &transmission_key.encrypted_key,
        ))
        .unwrap(),
    );
    headers.insert(HeaderName::from_str("Authorization").unwrap(), {
        // A federated (OIDC) request carries `EncryptedBearer ...` here, not a signature.
        let mut value =
            HeaderValue::from_str(&encrypted_payload.authorization_header()).map_err(|_| {
                KSMRError::HTTPError("The Authorization header value is not valid".to_string())
            })?;
        value.set_sensitive(true);
        value
    });

    // Make POST request
    let response = client
        .post(url)
        .headers(headers)
        .body(encrypted_payload.encrypted_payload.clone())
        .send()
        .map_err(|e| KSMRError::HTTPError(format!("HTTP request failed: {}", e)))?;

    let status_code = response.status().as_u16();
    let response_body = response
        .bytes()
        .map_err(|e| KSMRError::HTTPError(format!("Failed to read response: {}", e)))?
        .to_vec();

    Ok(KsmHttpResponse {
        status_code,
        data: response_body,
        http_response: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config_keys::ConfigKeys;
    use crate::core::{ClientOptions, SecretsManager};
    use crate::storage::{InMemoryKeyValueStorage, KeyValueStorage};
    use crate::utils::bytes_to_base64;
    use serde_json::json;
    use serial_test::serial;
    use std::collections::VecDeque;
    use std::ffi::OsString;
    use std::sync::Mutex;

    struct TestCacheDir {
        _dir: tempfile::TempDir,
        previous: Option<OsString>,
    }

    impl TestCacheDir {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let previous = env::var_os("KSM_CACHE_DIR");
            env::set_var("KSM_CACHE_DIR", dir.path());
            Self {
                _dir: dir,
                previous,
            }
        }
    }

    impl Drop for TestCacheDir {
        fn drop(&mut self) {
            match &self.previous {
                Some(previous) => env::set_var("KSM_CACHE_DIR", previous),
                None => env::remove_var("KSM_CACHE_DIR"),
            }
        }
    }

    #[test]
    fn test_cache_file_path() {
        let path = get_cache_file_path();
        assert!(path.to_str().unwrap().contains("ksm_cache.bin"));
    }

    #[test]
    #[serial]
    fn test_cache_operations() {
        let _cache_dir = TestCacheDir::new();

        // Initially no cache
        assert!(!cache_exists());
        assert!(get_cached_data().is_none());

        // Save some test data
        let test_data = b"test cache data";
        save_cache(test_data).ok();

        // Cache should now exist
        assert!(cache_exists());

        // Load cache
        let loaded = get_cached_data();
        assert!(loaded.is_some());
        assert_eq!(loaded.unwrap(), test_data);

        // Clear cache
        clear_cache().ok();
        assert!(!cache_exists());
    }

    #[test]
    #[serial]
    fn test_folder_rename_keeps_offline_records() {
        const FOLDER_UID: &str = "test-folder";
        const RECORD_UID: &str = "test-record";
        const OFFLINE: &str = "Mock network unavailable";

        let _cache_dir = TestCacheDir::new();
        let app_key = [17; 32];
        let folder_key = [19; 32];
        let mut storage = InMemoryKeyValueStorage::new_config_storage(None).unwrap();
        for (key, value) in [
            (ConfigKeys::KeyHostname, "vault.invalid".to_string()),
            (ConfigKeys::KeyClientId, "test-client".to_string()),
            (ConfigKeys::KeyAppKey, bytes_to_base64(&app_key)),
            (
                ConfigKeys::KeyPrivateKey,
                bytes_to_base64(&CryptoUtils::generate_private_key_der().unwrap()),
            ),
        ] {
            storage.set(key, value).unwrap();
        }

        let folders = json!({"folders": [{
            "folderUid": FOLDER_UID,
            "folderKey": bytes_to_base64(
                &CryptoUtils::encrypt_aes_gcm(&folder_key, &app_key, None).unwrap(),
            ),
            "data": CryptoUtils::bytes_to_url_safe_str(
                &CryptoUtils::encrypt_aes_cbc(br#"{"name":"Old"}"#, &folder_key, None).unwrap(),
            ),
        }]});
        let records = json!({"folders": [], "records": [{
            "recordUid": RECORD_UID,
            "data": bytes_to_base64(&CryptoUtils::encrypt_aes_gcm(
                br#"{"title":"Test","type":"login","fields":[]}"#,
                &app_key,
                None,
            ).unwrap()),
        }]});
        let offline = || Err(KSMRError::HTTPError(OFFLINE.to_string()));
        let replies = Mutex::new(VecDeque::from([
            ("get_folders", Ok(Some(folders.clone()))),
            ("get_secret", Ok(Some(records))),
            ("get_folders", Ok(Some(folders.clone()))),
            ("update_folder", offline()),
            ("get_folders", Ok(Some(folders))),
            ("update_folder", Ok(None)),
            ("get_folders", offline()),
            ("get_secret", offline()),
        ]));

        let mut options = ClientOptions::new_client_options(storage);
        options.set_custom_post_function(move |url, key, _| {
            let (endpoint, reply) = replies.lock().unwrap().pop_front().unwrap();
            assert_eq!(url.rsplit('/').next(), Some(endpoint));
            let response = reply.and_then(|body| {
                let data = match body {
                    Some(body) => {
                        CryptoUtils::encrypt_aes_gcm(body.to_string().as_bytes(), &key.key, None)?
                    }
                    None => Vec::new(),
                };
                Ok(KsmHttpResponse {
                    status_code: 200,
                    data,
                    http_response: None,
                })
            });
            apply_secrets_cache(&url, &key, response)
        });
        let mut client = SecretsManager::new(options).unwrap();

        let folders = client.get_folders().unwrap();
        assert_eq!(folders[0].name, "Old");
        assert_eq!(client.get_secrets(vec![]).unwrap()[0].uid, RECORD_UID);
        let initial_cache = get_cached_data().unwrap();

        let failed_write = client.update_folder(FOLDER_UID, "New".to_string(), folders.clone());
        assert_eq!(get_cached_data().unwrap(), initial_cache);
        assert!(matches!(failed_write, Err(KSMRError::HTTPError(msg)) if msg == OFFLINE));

        client
            .update_folder(FOLDER_UID, "New".to_string(), folders.clone())
            .unwrap();
        assert_eq!(get_cached_data().unwrap(), initial_cache);

        let failed_read = client.update_folder(FOLDER_UID, "New".to_string(), folders);
        assert!(matches!(failed_read, Err(KSMRError::HTTPError(msg)) if msg == OFFLINE));
        assert_eq!(client.get_secrets(vec![]).unwrap()[0].uid, RECORD_UID);
    }
}
