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

//! Federated (OIDC) client tests: a configuration with `authType` `"oauth"` sends an encrypted
//! OIDC token with every request instead of a signature.
//!
//! The tests drive the real SDK with a mocked transport (`set_custom_post_function`). The mock
//! decrypts each request with the transmission key of that attempt, so the tests can check
//! the bearer token that the server would see. Every test runs one at a time (`#[serial]`)
//! because they set environment variables (`KSM_OIDC_TOKEN`, `KSM_OIDC_TOKEN_FILE`,
//! `KSM_CONFIG`) and read the captured log.

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use keeper_secrets_manager_core::config_keys::ConfigKeys;
use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
use keeper_secrets_manager_core::crypto::CryptoUtils;
use keeper_secrets_manager_core::custom_error::KSMRError;
use keeper_secrets_manager_core::dto::dtos::RecordCreate;
use keeper_secrets_manager_core::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
use keeper_secrets_manager_core::enums::KvStoreType;
use keeper_secrets_manager_core::oidc::{
    ENV_OIDC_TOKEN, ENV_OIDC_TOKEN_FILE, OIDC_TOKEN_MAX_LENGTH,
};
use keeper_secrets_manager_core::storage::{
    FileKeyValueStorage, InMemoryKeyValueStorage, KeyValueStorage,
};
use keeper_secrets_manager_core::utils::bytes_to_base64;
use keeper_secrets_manager_core::ClientOptionsBuilder;
use serde_json::{json, Value};
use serial_test::serial;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

// ---------------------------------------------------------------- log capture

struct CaptureLogger;

static LOGS: Mutex<Vec<String>> = Mutex::new(Vec::new());

impl log::Log for CaptureLogger {
    fn enabled(&self, _metadata: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        if let Ok(mut logs) = LOGS.lock() {
            logs.push(format!("{} {}", record.level(), record.args()));
        }
    }

    fn flush(&self) {}
}

static LOGGER: CaptureLogger = CaptureLogger;
static LOGGER_INIT: Once = Once::new();

/// Installs the capturing logger (once per process, at the most verbose level) and clears it.
fn capture_logs() {
    LOGGER_INIT.call_once(|| {
        log::set_logger(&LOGGER).expect("no other logger in this test binary");
        log::set_max_level(log::LevelFilter::Trace);
    });
    LOGS.lock().unwrap().clear();
}

fn captured_logs() -> String {
    LOGS.lock().unwrap().join("\n")
}

// ---------------------------------------------------------------- environment

const ENV_NAMES: [&str; 3] = [ENV_OIDC_TOKEN, ENV_OIDC_TOKEN_FILE, "KSM_CONFIG"];

/// Clears the variables that the SDK reads when a test starts and when it ends.
struct Env;

impl Env {
    fn clear() -> Self {
        for name in ENV_NAMES {
            std::env::remove_var(name);
        }
        capture_logs();
        Env
    }

    fn set(&self, name: &str, value: impl AsRef<std::ffi::OsStr>) {
        std::env::set_var(name, value);
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        for name in ENV_NAMES {
            std::env::remove_var(name);
        }
    }
}

// ---------------------------------------------------------------- fake server

/// A compact JWT shape. The backend checks the signature. The SDK only checks the shape.
fn fake_jwt(tag: &str) -> String {
    let enc = |s: &str| URL_SAFE_NO_PAD.encode(s.as_bytes());
    format!(
        "{}.{}.{}",
        enc(r#"{"alg":"RS256","typ":"JWT"}"#),
        enc(&format!(r#"{{"sub":"{tag}"}}"#)),
        enc(&format!("signature-{tag}"))
    )
}

/// Parts of a token that must not show in an error or a log.
fn token_parts(token: &str) -> Vec<String> {
    let mut parts: Vec<String> = token.split('.').map(str::to_string).collect();
    parts.push(token.to_string());
    parts
}

fn assert_no_token(token: &str, text: &str, what: &str) {
    for part in token_parts(token) {
        assert!(
            !text.contains(&part),
            "token part {part:?} leaked into {what}: {text}"
        );
    }
}

/// A bound client's `get_secret` body carries `"publicKey": null`. A request binds a client only
/// when this field holds a key.
fn no_public_key(body: &Value) -> bool {
    body.get("publicKey").is_none_or(Value::is_null)
}

/// What the server saw for one request.
#[derive(Debug, Clone)]
struct Seen {
    url: String,
    public_key_id: String,
    transmission_key: Vec<u8>,
    authorization: String,
    /// The bearer token, decrypted with this attempt's transmission key. `None` for a signed request.
    token: Option<String>,
    body: Value,
}

type Reply = Box<dyn Fn(&TransmissionKey) -> KsmHttpResponse + Send + Sync>;

struct Server {
    app_key: Vec<u8>,
    replies: Mutex<VecDeque<Reply>>,
    seen: Mutex<Vec<Seen>>,
}

fn encrypted(tk: &TransmissionKey, body: &Value) -> KsmHttpResponse {
    KsmHttpResponse {
        status_code: 200,
        data: CryptoUtils::encrypt_aes_gcm(body.to_string().as_bytes(), &tk.key, None).unwrap(),
        http_response: None,
    }
}

impl Server {
    fn new(app_key: Vec<u8>) -> Arc<Self> {
        Arc::new(Server {
            app_key,
            replies: Mutex::new(VecDeque::new()),
            seen: Mutex::new(Vec::new()),
        })
    }

    fn reply(&self, f: impl Fn(&TransmissionKey) -> KsmHttpResponse + Send + Sync + 'static) {
        self.replies.lock().unwrap().push_back(Box::new(f));
    }

    /// An HTTP error reply with a plain body.
    fn plain(&self, status: u16, body: &str) {
        let body = body.to_string();
        self.reply(move |_| KsmHttpResponse {
            status_code: status,
            data: vec![],
            http_response: Some(body.clone()),
        });
    }

    fn throttled(&self) {
        self.plain(403, r#"{"error":"throttled","message":"throttled"}"#);
    }

    fn key_rotation(&self, key_id: u32) {
        self.plain(
            401,
            &format!(r#"{{"error":"key","key_id":{key_id},"message":"invalid key id"}}"#),
        );
    }

    /// A 200 reply with one record that decrypts with the app key.
    fn records(&self) {
        let app_key = self.app_key.clone();
        self.reply(move |tk| {
            let record_key = vec![7u8; 32];
            let data = json!({"title": "OIDC record", "type": "login", "fields": [], "custom": []});
            let body = json!({
                "records": [{
                    "recordUid": "oidc-record-uid",
                    "recordKey": bytes_to_base64(
                        &CryptoUtils::encrypt_aes_gcm(&record_key, &app_key, None).unwrap()),
                    "data": bytes_to_base64(
                        &CryptoUtils::encrypt_aes_gcm(data.to_string().as_bytes(), &record_key, None)
                            .unwrap()),
                    "revision": 1,
                    "isEditable": true,
                }],
                "folders": [],
            });
            encrypted(tk, &body)
        });
    }

    fn success(&self) {
        self.reply(|tk| encrypted(tk, &json!({"status": "success"})));
    }

    fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    fn request(&self, index: usize) -> Seen {
        self.seen.lock().unwrap()[index].clone()
    }
}

/// Records the request, then answers with the next queued reply.
fn transport(
    server: &Arc<Server>,
) -> impl Fn(String, TransmissionKey, EncryptedPayload) -> Result<KsmHttpResponse, KSMRError>
       + Send
       + Sync
       + 'static {
    let server = server.clone();
    move |url, tk, payload| {
        let plain = CryptoUtils::decrypt_aes(&payload.encrypted_payload, &tk.key)?;
        let authorization = payload.authorization_header();
        let token = authorization.strip_prefix("EncryptedBearer ").map(|b64| {
            let bytes = STANDARD.decode(b64).expect("standard base64");
            let token = CryptoUtils::decrypt_aes(&bytes, &tk.key).expect("decrypt the bearer");
            String::from_utf8(token).expect("UTF-8 token")
        });
        server.seen.lock().unwrap().push(Seen {
            url,
            public_key_id: tk.public_key_id.clone(),
            transmission_key: tk.key.to_vec(),
            authorization,
            token,
            body: serde_json::from_slice(&plain).unwrap_or(Value::Null),
        });
        let reply = server
            .replies
            .lock()
            .unwrap()
            .pop_front()
            .expect("the test queued no reply for this request");
        Ok(reply(&tk))
    }
}

// ---------------------------------------------------------------- configurations

fn oidc_config(with_owner_key: bool) -> (serde_json::Map<String, Value>, Vec<u8>) {
    let app_key = vec![42u8; 32];
    let mut cfg = serde_json::Map::new();
    cfg.insert("authType".into(), json!("oauth"));
    cfg.insert("clientId".into(), json!("oidc-client-id"));
    cfg.insert("appKey".into(), json!(bytes_to_base64(&app_key)));
    cfg.insert("hostname".into(), json!("keepersecurity.com"));
    if with_owner_key {
        let private_key = CryptoUtils::generate_private_key_ecc().unwrap();
        cfg.insert(
            "appOwnerPublicKey".into(),
            json!(bytes_to_base64(&CryptoUtils::public_key_ecc(&private_key))),
        );
    }
    (cfg, app_key)
}

fn json_of(cfg: &serde_json::Map<String, Value>) -> String {
    Value::Object(cfg.clone()).to_string()
}

fn memory(cfg: &serde_json::Map<String, Value>) -> KvStoreType {
    KvStoreType::InMemory(InMemoryKeyValueStorage::new(Some(json_of(cfg))).unwrap())
}

/// A federated client over `config`, wired to `server`. No real sleep on a throttle.
fn client(
    server: &Arc<Server>,
    config: KvStoreType,
    setup: impl FnOnce(&mut ClientOptions),
) -> SecretsManager {
    let mut options = ClientOptions::new_client_options(config);
    options.set_custom_post_function(transport(server));
    setup(&mut options);
    let mut sm = SecretsManager::new(options).expect("SecretsManager::new");
    sm.set_custom_sleep_function(|_| {});
    sm
}

fn oidc_client(
    server: &Arc<Server>,
    cfg: &serde_json::Map<String, Value>,
    setup: impl FnOnce(&mut ClientOptions),
) -> SecretsManager {
    client(server, memory(cfg), setup)
}

/// A key-pair (signature) configuration.
fn signature_config(app_key: &[u8]) -> KvStoreType {
    let mut kv = KvStoreType::InMemory(InMemoryKeyValueStorage::new(None).unwrap());
    let der = CryptoUtils::generate_private_key_der().unwrap();
    kv.set(ConfigKeys::KeyClientId, "sig-client-id".to_string())
        .unwrap();
    kv.set(ConfigKeys::KeyAppKey, bytes_to_base64(app_key))
        .unwrap();
    kv.set(ConfigKeys::KeyPrivateKey, bytes_to_base64(&der))
        .unwrap();
    kv.set(ConfigKeys::KeyServerPublicKeyId, "10".to_string())
        .unwrap();
    kv.set(ConfigKeys::KeyHostname, "keepersecurity.com".to_string())
        .unwrap();
    kv
}

fn new_error(config: KvStoreType, setup: impl FnOnce(&mut ClientOptions)) -> KSMRError {
    let mut options = ClientOptions::new_client_options(config);
    setup(&mut options);
    SecretsManager::new(options)
        .err()
        .expect("SecretsManager::new should refuse this configuration")
}

fn is_root_or_writable(path: &Path) -> bool {
    std::fs::OpenOptions::new().write(true).open(path).is_ok()
}

/// A config file that cannot be written, like a mounted Secret. Returns `None` when the process
/// can write it anyway (root).
fn read_only_config(
    dir: &Path,
    cfg: &serde_json::Map<String, Value>,
) -> Option<(PathBuf, ReadOnlyGuard)> {
    let path = dir.join("ksm-config.json");
    std::fs::write(&path, json_of(cfg)).unwrap();
    let mut permissions = std::fs::metadata(&path).unwrap().permissions();
    permissions.set_readonly(true);
    std::fs::set_permissions(&path, permissions).unwrap();
    let guard = ReadOnlyGuard(path.clone());
    if is_root_or_writable(&path) {
        return None;
    }
    Some((path, guard))
}

/// Makes the file writable again so that the temporary directory can be removed.
struct ReadOnlyGuard(PathBuf);

impl ReadOnlyGuard {
    fn make_writable(&self) {
        if let Ok(meta) = std::fs::metadata(&self.0) {
            let mut permissions = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            let _ = std::fs::set_permissions(&self.0, permissions);
        }
    }
}

impl Drop for ReadOnlyGuard {
    fn drop(&mut self) {
        self.make_writable();
    }
}

// ---------------------------------------------------------------- request shape

#[test]
#[serial]
fn get_secrets_sends_encrypted_bearer() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let token = fake_jwt("static");
    let mut sm = oidc_client(&server, &cfg, |o| o.set_oidc_token(token.clone()));
    server.records();

    let records = sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].title, "OIDC record");

    let seen = server.request(0);
    assert!(
        seen.url.ends_with("/api/rest/sm/v1/get_secret"),
        "{}",
        seen.url
    );
    assert!(
        seen.authorization.starts_with("EncryptedBearer "),
        "Authorization = {}",
        seen.authorization
    );
    assert_eq!(seen.token.as_deref(), Some(token.as_str()));
    assert!(
        !seen.authorization.contains(&token),
        "token sent in the clear"
    );
    assert!(
        !seen.authorization.starts_with("Signature"),
        "a federated request has no signature"
    );
    assert!(no_public_key(&seen.body), "must not bind: {}", seen.body);
    assert_eq!(seen.body["clientId"], "oidc-client-id");
    assert_eq!(seen.public_key_id, "10");
    assert!(sm.is_federated());
}

#[test]
#[serial]
fn write_paths_send_encrypted_bearer() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let token = fake_jwt("writes");
    let mut sm = oidc_client(&server, &cfg, |o| o.set_oidc_token(token.clone()));
    server.records();
    server.success();

    let mut records = sm.get_secrets(Vec::new()).unwrap();
    sm.update_secret(records.remove(0)).unwrap();

    assert_eq!(server.count(), 2);
    assert!(server.request(1).url.ends_with("/update_secret"));
    for i in 0..2 {
        let seen = server.request(i);
        assert_eq!(seen.token.as_deref(), Some(token.as_str()), "request {i}");
        assert!(no_public_key(&seen.body), "request {i}: {}", seen.body);
    }
}

#[test]
#[serial]
fn signature_config_still_signs_and_ignores_the_token_option() {
    let _env = Env::clear();
    let app_key = vec![5u8; 32];
    let server = Server::new(app_key.clone());
    let mut sm = client(&server, signature_config(&app_key), |o| {
        o.set_oidc_token(fake_jwt("ignored"))
    });
    server.records();

    sm.get_secrets(Vec::new()).unwrap();

    let seen = server.request(0);
    assert!(
        seen.authorization.starts_with("Signature "),
        "{}",
        seen.authorization
    );
    assert!(seen.token.is_none());
    assert!(!sm.is_federated());
    assert!(
        captured_logs().contains("not a federated"),
        "an OIDC token option on a key-pair configuration should log a warning"
    );
}

// ---------------------------------------------------------------- token sources and retries

#[test]
#[serial]
fn token_function_runs_once_per_attempt() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let calls = Arc::new(AtomicUsize::new(0));
    let issued = Arc::new(Mutex::new(Vec::<String>::new()));
    let (c, i) = (calls.clone(), issued.clone());
    let mut sm = oidc_client(&server, &cfg, move |o| {
        o.set_oidc_token_function(move || -> Result<String, std::io::Error> {
            let n = c.fetch_add(1, Ordering::SeqCst) + 1;
            let token = fake_jwt(&format!("attempt-{n}"));
            i.lock().unwrap().push(token.clone());
            // Whitespace around the token is removed.
            Ok(format!("  {token}\n"))
        });
    });
    server.throttled();
    server.key_rotation(12);
    server.records();

    sm.get_secrets(Vec::new()).unwrap();

    assert_eq!(calls.load(Ordering::SeqCst), 3);
    assert_eq!(server.count(), 3);
    let issued = issued.lock().unwrap().clone();
    let mut keys = std::collections::HashSet::new();
    for (n, expected) in issued.iter().enumerate() {
        let seen = server.request(n);
        assert_eq!(
            seen.token.as_deref(),
            Some(expected.as_str()),
            "attempt {} must carry the token issued for it",
            n + 1
        );
        assert!(
            keys.insert(seen.transmission_key.clone()),
            "attempt {} reused a transmission key",
            n + 1
        );
    }
    assert_eq!(server.request(2).public_key_id, "12");
}

#[test]
#[serial]
fn builder_function_option_works() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let token = fake_jwt("builder");
    let t = token.clone();
    let mut options = ClientOptionsBuilder::new(memory(&cfg))
        .oidc_token_function(move || Ok::<_, KSMRError>(t.clone()))
        .build();
    options.set_custom_post_function(transport(&server));
    let mut sm = SecretsManager::new(options).unwrap();
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(0).token.as_deref(), Some(token.as_str()));

    let mut options = ClientOptionsBuilder::new(memory(&cfg))
        .oidc_token(&token)
        .build();
    options.set_custom_post_function(transport(&server));
    let mut sm = SecretsManager::new(options).unwrap();
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(1).token.as_deref(), Some(token.as_str()));
}

#[cfg(unix)]
#[test]
#[serial]
fn token_file_is_read_for_every_request() {
    let env = Env::clear();
    let dir = tempfile::tempdir().unwrap();
    // A Kubernetes projected token: <mount>/token -> ..data/token -> ..<timestamp>/token.
    let data1 = dir.path().join("..2026_12_18_01");
    let data2 = dir.path().join("..2026_12_18_02");
    std::fs::create_dir(&data1).unwrap();
    std::fs::create_dir(&data2).unwrap();
    let (tok1, tok2) = (fake_jwt("file-1"), fake_jwt("file-2"));
    std::fs::write(data1.join("token"), format!("{tok1}\n")).unwrap();
    std::fs::write(data2.join("token"), &tok2).unwrap();
    std::os::unix::fs::symlink("..2026_12_18_01", dir.path().join("..data")).unwrap();
    std::os::unix::fs::symlink("..data/token", dir.path().join("token")).unwrap();
    env.set(ENV_OIDC_TOKEN_FILE, dir.path().join("token"));
    env.set(ENV_OIDC_TOKEN, fake_jwt("env-loses"));

    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let mut sm = oidc_client(&server, &cfg, |_| {});
    server.records();
    server.records();

    sm.get_secrets(Vec::new()).unwrap();
    // Rotate the way the kubelet does: swap the ..data link atomically.
    std::os::unix::fs::symlink("..2026_12_18_02", dir.path().join("..data_tmp")).unwrap();
    std::fs::rename(dir.path().join("..data_tmp"), dir.path().join("..data")).unwrap();
    sm.get_secrets(Vec::new()).unwrap();

    assert_eq!(server.request(0).token.as_deref(), Some(tok1.as_str()));
    assert_eq!(server.request(1).token.as_deref(), Some(tok2.as_str()));
}

#[test]
#[serial]
fn token_file_content_change_is_picked_up_on_any_platform() {
    let env = Env::clear();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    let (tok1, tok2) = (fake_jwt("plain-1"), fake_jwt("plain-2"));
    std::fs::write(&path, &tok1).unwrap();
    env.set(ENV_OIDC_TOKEN_FILE, &path);

    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let mut sm = oidc_client(&server, &cfg, |_| {});
    server.records();
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    std::fs::write(&path, &tok2).unwrap();
    sm.get_secrets(Vec::new()).unwrap();

    assert_eq!(server.request(0).token.as_deref(), Some(tok1.as_str()));
    assert_eq!(server.request(1).token.as_deref(), Some(tok2.as_str()));
}

#[test]
#[serial]
fn env_token_is_the_fallback() {
    let env = Env::clear();
    let token = fake_jwt("env");
    env.set(ENV_OIDC_TOKEN, format!("\t{token}\n"));
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let mut sm = oidc_client(&server, &cfg, |_| {});
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(0).token.as_deref(), Some(token.as_str()));
}

#[test]
#[serial]
fn options_win_over_the_environment() {
    let env = Env::clear();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("token");
    std::fs::write(&file, fake_jwt("file")).unwrap();
    env.set(ENV_OIDC_TOKEN_FILE, &file);
    env.set(ENV_OIDC_TOKEN, fake_jwt("env"));
    let (cfg, app_key) = oidc_config(true);

    // The fixed token option wins.
    let server = Server::new(app_key.clone());
    let option_token = fake_jwt("option");
    let mut sm = oidc_client(&server, &cfg, |o| o.set_oidc_token(option_token.clone()));
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(
        server.request(0).token.as_deref(),
        Some(option_token.as_str())
    );

    // So does the function.
    let server = Server::new(app_key);
    let function_token = fake_jwt("function");
    let t = function_token.clone();
    let mut sm = oidc_client(&server, &cfg, move |o| {
        o.set_oidc_token_function(move || Ok::<_, KSMRError>(t.clone()))
    });
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(
        server.request(0).token.as_deref(),
        Some(function_token.as_str())
    );
}

// ---------------------------------------------------------------- guards

#[test]
#[serial]
fn config_guards() {
    let _env = Env::clear();
    let (base, _) = oidc_config(true);
    let with = |key: &str, value: Option<&str>| {
        let mut cfg = base.clone();
        match value {
            Some(v) => cfg.insert(key.to_string(), json!(v)),
            None => cfg.remove(key),
        };
        cfg
    };
    type Setup = Box<dyn Fn(&mut ClientOptions)>;
    let cases: Vec<(&str, serde_json::Map<String, Value>, Setup, &str)> = vec![
        (
            "uppercase authType",
            with("authType", Some("OAuth")),
            Box::new(|_| {}),
            "must be 'oauth' in lowercase",
        ),
        (
            "padded authType",
            with("authType", Some(" oauth ")),
            Box::new(|_| {}),
            "must be 'oauth' in lowercase",
        ),
        (
            "missing clientId",
            with("clientId", None),
            Box::new(|_| {}),
            "missing clientId",
        ),
        (
            "blank appKey",
            with("appKey", Some("  ")),
            Box::new(|_| {}),
            "missing appKey",
        ),
        (
            "missing appKey",
            with("appKey", None),
            Box::new(|_| {}),
            "missing appKey",
        ),
        (
            "one-time token",
            base.clone(),
            Box::new(|o| o.token = "US:abcdefghijklmnop".to_string()),
            "one-time access token cannot be used",
        ),
        (
            "both token options",
            base.clone(),
            Box::new(|o| {
                o.set_oidc_token(fake_jwt("a"));
                o.set_oidc_token_function(|| Ok::<_, KSMRError>(fake_jwt("b")));
            }),
            "not both",
        ),
    ];
    for (name, cfg, setup, want) in cases {
        let error = new_error(memory(&cfg), |o| setup(o));
        assert!(
            error.to_string().contains(want),
            "{name}: error {error} should contain {want:?}"
        );
    }
}

#[test]
#[serial]
fn a_one_time_token_is_refused_before_anything_is_written() {
    let _env = Env::clear();
    let (cfg, _) = oidc_config(true);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ksm-config.json");
    std::fs::write(&path, json_of(&cfg)).unwrap();
    let before = std::fs::read(&path).unwrap();

    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut options = ClientOptions::new_client_options_with_token(
        "US:abcdefghijklmnopqrstuvwxyz012345".to_string(),
        KvStoreType::File(storage),
    );
    options.hostname = Some("x.example".to_string());
    let error = SecretsManager::new(options).err().expect("must be refused");
    assert!(
        error.to_string().contains("one-time access token"),
        "{error}"
    );
    assert_eq!(std::fs::read(&path).unwrap(), before, "the config changed");
}

#[test]
#[serial]
fn a_blank_one_time_token_writes_nothing_to_a_federated_config() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ksm-config.json");
    std::fs::write(&path, json_of(&cfg)).unwrap();
    let before = std::fs::read(&path).unwrap();
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut options =
        ClientOptions::new_client_options_with_token("  ".to_string(), KvStoreType::File(storage));
    options.hostname = Some("x.example".to_string());
    options.set_oidc_token(fake_jwt("blank"));
    options.set_custom_post_function(transport(&server));
    let mut sm = SecretsManager::new(options).expect("a blank token counts as no token");
    assert_eq!(std::fs::read(&path).unwrap(), before, "the config changed");
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), before, "the config changed");
}

#[test]
#[serial]
fn the_key_id_option_stays_in_memory_for_a_read_only_federated_config() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let dir = tempfile::tempdir().unwrap();
    let Some((path, guard)) = read_only_config(dir.path(), &cfg) else {
        eprintln!("skipped: the process can write a read-only file (root)");
        return;
    };
    let before = std::fs::read(&path).unwrap();
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut sm = client(&server, KvStoreType::File(storage), |o| {
        o.set_oidc_token(fake_jwt("id-option"));
        o.set_server_public_key_id("13");
    });
    server.records();
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(0).public_key_id, "13");
    assert_eq!(server.request(1).public_key_id, "13");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the read-only file changed"
    );

    // A stored id that changes later wins, as for a rotated id that could not be saved.
    guard.make_writable();
    let mut changed = cfg.clone();
    changed.insert("serverPublicKeyId".into(), json!("11"));
    std::fs::write(&path, json_of(&changed)).unwrap();
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(2).public_key_id, "11");
}

#[test]
#[serial]
fn a_one_time_token_is_refused_with_ksm_config_too() {
    let env = Env::clear();
    let (cfg, _) = oidc_config(true);
    env.set("KSM_CONFIG", STANDARD.encode(json_of(&cfg)));
    let options = ClientOptions::new_client_options_with_token(
        "US:abcdefghijklmnopqrstuvwxyz012345".to_string(),
        KvStoreType::None,
    );
    let error = SecretsManager::new(options).err().expect("must be refused");
    assert!(
        error.to_string().contains("one-time access token"),
        "{error}"
    );
}

#[test]
#[serial]
fn token_guards_fail_before_any_request() {
    let long_token = format!("{}.b.c", "a".repeat(OIDC_TOKEN_MAX_LENGTH));
    type Setup = Box<dyn Fn(&mut ClientOptions)>;
    type Case<'a> = (&'a str, Setup, Option<(&'a str, String)>, &'a str);
    let cases: Vec<Case> = vec![
        (
            "no source",
            Box::new(|_| {}),
            None,
            "no OIDC token source is configured",
        ),
        (
            "function error",
            Box::new(|o| {
                o.set_oidc_token_function(|| Err::<String, _>(std::io::Error::other("idp down")))
            }),
            None,
            "the OIDC token function failed to return a token: idp down",
        ),
        (
            "function returns blank",
            Box::new(|o| o.set_oidc_token_function(|| Ok::<_, KSMRError>("  ".to_string()))),
            None,
            "from the oidc_token_function option is empty",
        ),
        (
            "not a JWT",
            Box::new(|o| o.set_oidc_token("not-a-jwt")),
            None,
            "from the oidc_token option is not a signed JWT",
        ),
        (
            "two parts",
            Box::new(|o| o.set_oidc_token("aaa.bbb")),
            None,
            "is not a signed JWT",
        ),
        (
            "four parts",
            Box::new(|o| o.set_oidc_token("aaa.bbb.ccc.ddd")),
            None,
            "is not a signed JWT",
        ),
        (
            "empty part",
            Box::new(|o| o.set_oidc_token("aaa..ccc")),
            None,
            "is not a signed JWT",
        ),
        (
            "bad characters",
            Box::new(|o| o.set_oidc_token("aa+a.bbb.c/c")),
            None,
            "is not a signed JWT",
        ),
        (
            "padding characters",
            Box::new(|o| o.set_oidc_token("aaa=.bbb.ccc")),
            None,
            "is not a signed JWT",
        ),
        (
            "too long",
            Box::new(move |o| o.set_oidc_token(long_token.clone())),
            None,
            "at most 16384 characters",
        ),
        (
            "env not a JWT",
            Box::new(|_| {}),
            Some((ENV_OIDC_TOKEN, "plain-secret".to_string())),
            "from KSM_OIDC_TOKEN is not a signed JWT",
        ),
    ];
    for (name, setup, env_var, want) in cases {
        let env = Env::clear();
        if let Some((key, value)) = &env_var {
            env.set(key, value);
        }
        let (cfg, app_key) = oidc_config(true);
        let server = Server::new(app_key);
        let mut sm = oidc_client(&server, &cfg, |o| setup(o));
        let error = sm
            .get_secrets(Vec::new())
            .err()
            .unwrap_or_else(|| panic!("{name}: should fail"));
        let text = format!("{error} / {error:?}");
        assert!(
            text.contains(want),
            "{name}: {text} should contain {want:?}"
        );
        assert_eq!(
            server.count(),
            0,
            "{name}: a token guard must fail before any request"
        );
        for secret in ["not-a-jwt", "plain-secret", "aa+a.bbb.c/c", "aaa=.bbb.ccc"] {
            assert!(
                !text.contains(secret),
                "{name}: the error contains the token"
            );
        }
    }
}

#[test]
#[serial]
fn token_file_guards() {
    let env = Env::clear();
    let dir = tempfile::tempdir().unwrap();
    let secret_name = dir.path().join("very-secret-path-name");
    let big = dir.path().join("big");
    std::fs::write(&big, format!("{}\n", "a".repeat(OIDC_TOKEN_MAX_LENGTH))).unwrap();
    let blank = dir.path().join("blank");
    std::fs::write(&blank, " \n").unwrap();
    let not_text = dir.path().join("binary");
    std::fs::write(&not_text, [0xff, 0xfe, 0x00]).unwrap();

    #[allow(unused_mut)]
    let mut cases: Vec<(&str, PathBuf, &str)> = vec![
        (
            "missing file",
            secret_name,
            "KSM_OIDC_TOKEN_FILE does not exist",
        ),
        (
            "directory",
            dir.path().to_path_buf(),
            "KSM_OIDC_TOKEN_FILE is not a regular file",
        ),
        (
            "too large including the line end",
            big,
            "larger than 16384 bytes",
        ),
        ("blank", blank, "from KSM_OIDC_TOKEN_FILE is empty"),
        ("not text", not_text, "does not hold text"),
    ];
    #[cfg(unix)]
    {
        let fifo = dir.path().join("fifo");
        make_fifo(&fifo);
        cases.push(("fifo", fifo, "is not a regular file"));
        use std::os::unix::fs::PermissionsExt;
        let unreadable = dir.path().join("unreadable");
        std::fs::write(&unreadable, fake_jwt("x")).unwrap();
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&unreadable).is_err() {
            cases.push(("unreadable", unreadable, "permission denied"));
        }
    }

    for (name, path, want) in cases {
        env.set(ENV_OIDC_TOKEN_FILE, &path);
        env.set(ENV_OIDC_TOKEN, fake_jwt("must-not-fall-back"));
        let (cfg, app_key) = oidc_config(true);
        let server = Server::new(app_key);
        let mut sm = oidc_client(&server, &cfg, |_| {});

        // A FIFO must not block the SDK: run the call on a thread and wait for it.
        let (tx, rx) = std::sync::mpsc::channel();
        let server_for_thread = server.clone();
        std::thread::spawn(move || {
            let result = sm.get_secrets(Vec::new());
            let _ = tx.send(result.err().map(|e| format!("{e} / {e:?}")));
            drop(server_for_thread);
        });
        let error = rx
            .recv_timeout(Duration::from_secs(10))
            .unwrap_or_else(|_| panic!("{name}: get_secrets blocked on the token file"))
            .unwrap_or_else(|| panic!("{name}: should fail"));
        assert!(
            error.contains(want),
            "{name}: {error} should contain {want:?}"
        );
        assert!(
            !error.contains("very-secret-path-name")
                && !error.contains(&*dir.path().to_string_lossy()),
            "{name}: the error contains the path: {error}"
        );
        assert_eq!(
            server.count(),
            0,
            "{name}: a bad token file must not fall back to KSM_OIDC_TOKEN"
        );
    }
}

#[cfg(unix)]
fn make_fifo(path: &Path) {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `c_path` is a valid NUL-terminated path for the duration of the call.
    let rc = unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
}

#[test]
#[serial]
fn token_file_of_exactly_the_limit_is_accepted() {
    let env = Env::clear();
    let dir = tempfile::tempdir().unwrap();
    // 16384 bytes, with no line end.
    let token = format!("{}.b.c", "a".repeat(OIDC_TOKEN_MAX_LENGTH - 4));
    assert_eq!(token.len(), OIDC_TOKEN_MAX_LENGTH);
    let path = dir.path().join("exact");
    std::fs::write(&path, &token).unwrap();
    env.set(ENV_OIDC_TOKEN_FILE, &path);
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let mut sm = oidc_client(&server, &cfg, |_| {});
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(0).token.as_deref(), Some(token.as_str()));
}

// ---------------------------------------------------------------- server errors

#[test]
#[serial]
fn server_rejections_are_reported() {
    let cases: [(u16, &str, &str); 8] = [
        (
            403,
            r#"{"error":"access_denied","message":"Token is invalid"}"#,
            "issuer, subject, audience",
        ),
        (
            500,
            r#"{"error":"unknown","message":"Unable to verify token"}"#,
            "signing keys",
        ),
        (
            403,
            r#"{"error":"access_denied","message":"Federated authentication is not available"}"#,
            "not enabled on this Keeper server",
        ),
        (
            403,
            r#"{"error":"access_denied","message":"Federated authentication is only allowed for general clients"}"#,
            "Keeper administrator",
        ),
        (
            403,
            r#"{"error":"access_denied","message":"Secrets Manager access is not allowed for this client"}"#,
            "Keeper administrator",
        ),
        (
            403,
            r#"{"error":"access_denied","message":"Vault session is not available for this client"}"#,
            "Keeper administrator",
        ),
        (
            403,
            r#"{"result_code":"denied","message":"Unable to validate Keeper application access."}"#,
            "",
        ),
        (401, r#"{"error":"signature_invalid"}"#, ""),
    ];
    for (status, body, hint) in cases {
        let _env = Env::clear();
        let (cfg, app_key) = oidc_config(true);
        let server = Server::new(app_key);
        let token = fake_jwt("rejected");
        let mut sm = oidc_client(&server, &cfg, |o| o.set_oidc_token(token.clone()));
        server.plain(status, body);

        let error = sm.get_secrets(Vec::new()).expect_err("must fail");
        let text = error.to_string();
        let parsed: Value = serde_json::from_str(body).unwrap();
        let code = parsed
            .get("result_code")
            .or_else(|| parsed.get("error"))
            .and_then(Value::as_str)
            .unwrap();
        assert!(text.contains(&format!("HTTP {status}")), "{text}");
        assert!(text.contains(code), "{text} should contain the error code");
        if let Some(message) = parsed.get("message").and_then(Value::as_str) {
            assert!(
                text.contains(message.trim_end_matches('.')),
                "{text} lacks the message"
            );
        }
        assert!(
            text.contains("the oidc_token option"),
            "names the token source: {text}"
        );
        if !hint.is_empty() {
            assert!(text.contains(hint), "{text} lacks the hint {hint:?}");
        }
        assert_no_token(&token, &text, "the error");
        assert_no_token(&token, &format!("{error:?}"), "the error Debug");
        assert_no_token(&token, &captured_logs(), "the log");
        assert_eq!(server.count(), 1, "a rejection must not be retried");
    }
}

#[test]
#[serial]
fn server_rejection_names_each_token_source() {
    let env = Env::clear();
    let (cfg, app_key) = oidc_config(true);

    let server = Server::new(app_key.clone());
    let t = fake_jwt("f");
    let mut sm = oidc_client(&server, &cfg, move |o| {
        o.set_oidc_token_function(move || Ok::<_, KSMRError>(t.clone()))
    });
    server.plain(
        403,
        r#"{"error":"access_denied","message":"Token is invalid"}"#,
    );
    let text = sm.get_secrets(Vec::new()).unwrap_err().to_string();
    assert!(text.contains("the oidc_token_function option"), "{text}");

    let server = Server::new(app_key.clone());
    env.set(ENV_OIDC_TOKEN, fake_jwt("env"));
    let mut sm = oidc_client(&server, &cfg, |_| {});
    server.plain(
        403,
        r#"{"error":"access_denied","message":"Token is invalid"}"#,
    );
    let text = sm.get_secrets(Vec::new()).unwrap_err().to_string();
    assert!(text.contains("KSM_OIDC_TOKEN"), "{text}");

    let server = Server::new(app_key);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    std::fs::write(&path, fake_jwt("file")).unwrap();
    env.set(ENV_OIDC_TOKEN_FILE, &path);
    let mut sm = oidc_client(&server, &cfg, |_| {});
    server.plain(
        403,
        r#"{"error":"access_denied","message":"Token is invalid"}"#,
    );
    let text = sm.get_secrets(Vec::new()).unwrap_err().to_string();
    assert!(text.contains("KSM_OIDC_TOKEN_FILE"), "{text}");
    assert!(!text.contains(&*dir.path().to_string_lossy()), "{text}");
}

#[test]
#[serial]
fn oversized_header_hint() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let mut sm = oidc_client(&server, &cfg, |o| o.set_oidc_token(fake_jwt("big")));
    server.plain(
        400,
        "<html><body>400 Request Header Or Cookie Too Large</body></html>",
    );
    let text = sm.get_secrets(Vec::new()).unwrap_err().to_string();
    assert!(text.contains("HTTP 400"), "{text}");
    assert!(text.contains("headers are too large"), "{text}");
    assert!(
        !text.contains("<html>"),
        "the HTML body must not be copied: {text}"
    );
}

#[test]
#[serial]
fn throttle_exhaustion_does_not_leak_the_token() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let token = fake_jwt("throttle");
    let calls = Arc::new(AtomicUsize::new(0));
    let (t, c) = (token.clone(), calls.clone());
    let mut sm = oidc_client(&server, &cfg, move |o| {
        o.set_oidc_token_function(move || {
            c.fetch_add(1, Ordering::SeqCst);
            Ok::<_, KSMRError>(t.clone())
        })
    });
    for _ in 0..6 {
        server.throttled();
    }

    let error = sm.get_secrets(Vec::new()).unwrap_err();
    assert!(matches!(error, KSMRError::Throttled(_)), "{error:?}");
    assert_eq!(server.count(), 6);
    assert_eq!(
        calls.load(Ordering::SeqCst),
        6,
        "the function runs for every retry"
    );
    for n in 0..6 {
        assert_eq!(
            server.request(n).token.as_deref(),
            Some(token.as_str()),
            "retry {n}"
        );
    }
    assert_no_token(&token, &error.to_string(), "the error");
    assert_no_token(&token, &captured_logs(), "the log");
}

#[test]
#[serial]
fn the_token_never_reaches_the_log_on_success() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let token = fake_jwt("quiet");
    let mut sm = oidc_client(&server, &cfg, |o| {
        o.set_oidc_token(token.clone());
        o.set_log_level(log::Level::Trace);
    });
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    let logs = captured_logs();
    assert!(!logs.is_empty(), "the capture logger saw nothing");
    assert_no_token(&token, &logs, "the log");
}

// ---------------------------------------------------------------- server key id

#[test]
#[serial]
fn key_rotation_on_a_read_only_config_stays_in_memory() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let dir = tempfile::tempdir().unwrap();
    let Some((path, _guard)) = read_only_config(dir.path(), &cfg) else {
        eprintln!("skipped: the process can write a read-only file (root)");
        return;
    };
    let before = std::fs::read(&path).unwrap();
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut sm = client(&server, KvStoreType::File(storage), |o| {
        o.set_oidc_token(fake_jwt("ro"))
    });
    server.key_rotation(15);
    server.records();
    server.records();

    sm.get_secrets(Vec::new()).unwrap();
    sm.get_secrets(Vec::new()).unwrap();

    assert_eq!(
        server.count(),
        3,
        "one rotation retry, then the id is reused"
    );
    assert_eq!(server.request(0).public_key_id, "10");
    assert_eq!(server.request(1).public_key_id, "15");
    assert_eq!(server.request(2).public_key_id, "15");
    let warnings = captured_logs()
        .matches("The SDK keeps the id in memory only")
        .count();
    assert_eq!(warnings, 1, "one warning expected");
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the read-only file changed"
    );
}

#[test]
#[serial]
fn a_clone_shares_the_unsaved_key_id() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let dir = tempfile::tempdir().unwrap();
    let Some((path, _guard)) = read_only_config(dir.path(), &cfg) else {
        return;
    };
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut sm = client(&server, KvStoreType::File(storage), |o| {
        o.set_oidc_token(fake_jwt("clone"))
    });
    server.key_rotation(14);
    server.records();
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    let mut other = sm.clone();
    other.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(2).public_key_id, "14");
}

#[test]
#[serial]
fn an_unknown_stored_key_id_falls_back_to_the_default_in_memory() {
    let _env = Env::clear();
    let (mut cfg, app_key) = oidc_config(true);
    cfg.insert("serverPublicKeyId".into(), json!("99"));
    let dir = tempfile::tempdir().unwrap();
    let Some((path, _guard)) = read_only_config(dir.path(), &cfg) else {
        return;
    };
    let before = std::fs::read(&path).unwrap();
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut sm = client(&server, KvStoreType::File(storage), |o| {
        o.set_oidc_token(fake_jwt("unknown-id"))
    });
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(0).public_key_id, "10");
    assert_eq!(std::fs::read(&path).unwrap(), before);
}

#[test]
#[serial]
fn the_stored_id_wins_after_an_unsaved_rotation() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let dir = tempfile::tempdir().unwrap();
    let Some((path, guard)) = read_only_config(dir.path(), &cfg) else {
        return;
    };
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut sm = client(&server, KvStoreType::File(storage), |o| {
        o.set_oidc_token(fake_jwt("stored-wins"))
    });
    server.key_rotation(15);
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(1).public_key_id, "15");

    // The Secret changes (an operator updates it): the id stored now wins over the id in memory.
    guard.make_writable();
    let mut changed = cfg.clone();
    changed.insert("serverPublicKeyId".into(), json!("13"));
    std::fs::write(&path, json_of(&changed)).unwrap();
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(2).public_key_id, "13");
}

#[test]
#[serial]
fn a_writable_file_config_keeps_auth_type_and_gains_no_keys() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ksm-config.json");
    std::fs::write(&path, json_of(&cfg)).unwrap();
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut sm = client(&server, KvStoreType::File(storage), |o| {
        o.set_oidc_token(fake_jwt("rw"))
    });
    server.key_rotation(9);
    server.records();

    sm.get_secrets(Vec::new()).unwrap();

    let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(saved["authType"], "oauth");
    assert_eq!(
        saved["serverPublicKeyId"], "9",
        "a writable config keeps the rotated id"
    );
    for key in ["privateKey", "clientKey", "publicKey", "bat", "bindingKey"] {
        assert!(
            saved.get(key).is_none(),
            "the federated config gained {key}: {saved}"
        );
    }
    assert_eq!(server.request(1).public_key_id, "9");
}

#[test]
#[serial]
fn no_default_key_id_is_written_to_a_federated_config() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ksm-config.json");
    std::fs::write(&path, json_of(&cfg)).unwrap();
    let before = std::fs::read(&path).unwrap();
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut sm = client(&server, KvStoreType::File(storage), |o| {
        o.set_oidc_token(fake_jwt("no-write"))
    });
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(
        std::fs::read(&path).unwrap(),
        before,
        "the SDK wrote to the config"
    );
}

#[test]
#[serial]
fn key_rotation_is_capped_for_federated_and_signature_configs() {
    let _env = Env::clear();
    // A federated config.
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key.clone());
    let mut sm = oidc_client(&server, &cfg, |o| o.set_oidc_token(fake_jwt("loop")));
    for n in 0..10 {
        server.key_rotation(11 + n % 2);
    }
    let error = sm.get_secrets(Vec::new()).unwrap_err();
    assert!(
        error.to_string().contains("rotation did not complete"),
        "{error}"
    );
    assert_eq!(server.count(), 4, "1 request and 3 rotation retries");

    // A signature config.
    let server = Server::new(app_key.clone());
    let mut sm = client(&server, signature_config(&app_key), |_| {});
    for n in 0..10 {
        server.key_rotation(11 + n % 2);
    }
    let error = sm.get_secrets(Vec::new()).unwrap_err();
    assert!(
        error.to_string().contains("rotation did not complete"),
        "{error}"
    );
    assert_eq!(server.count(), 4);
    for n in 0..4 {
        assert!(server.request(n).authorization.starts_with("Signature "));
    }
}

#[test]
#[serial]
fn key_rotation_is_capped_with_a_custom_server_public_key() {
    let _env = Env::clear();
    let app_key = vec![5u8; 32];
    let mut config = signature_config(&app_key);
    // Custom key mode (IL5) keeps its key and retries the request as it is, when the server
    // asks for another id.
    let custom_key = keeper_secrets_manager_core::constants::get_keeper_public_keys()["10"].clone();
    config
        .set(ConfigKeys::KeyServerPublicKey, custom_key)
        .unwrap();
    let server = Server::new(app_key);
    let mut sm = client(&server, config, |_| {});
    for _ in 0..10 {
        server.key_rotation(11);
    }
    let error = sm.get_secrets(Vec::new()).unwrap_err();
    assert!(
        error.to_string().contains("rotation did not complete"),
        "{error}"
    );
    assert_eq!(server.count(), 4);
}

#[test]
#[serial]
fn a_signature_config_still_fails_when_the_rotated_id_cannot_be_saved() {
    let _env = Env::clear();
    let app_key = vec![5u8; 32];
    let mut cfg = serde_json::Map::new();
    cfg.insert("clientId".into(), json!("sig-client-id"));
    cfg.insert("appKey".into(), json!(bytes_to_base64(&app_key)));
    cfg.insert(
        "privateKey".into(),
        json!(bytes_to_base64(
            &CryptoUtils::generate_private_key_der().unwrap()
        )),
    );
    cfg.insert("serverPublicKeyId".into(), json!("10"));
    cfg.insert("hostname".into(), json!("keepersecurity.com"));
    let dir = tempfile::tempdir().unwrap();
    let Some((path, _guard)) = read_only_config(dir.path(), &cfg) else {
        return;
    };
    let server = Server::new(app_key);
    let storage = FileKeyValueStorage::new(Some(path.to_string_lossy().to_string())).unwrap();
    let mut sm = client(&server, KvStoreType::File(storage), |_| {});
    server.key_rotation(15);
    let error = sm.get_secrets(Vec::new()).unwrap_err();
    assert!(
        error.to_string().contains("Storage Error") || error.to_string().contains("save"),
        "{error}"
    );
    assert_eq!(
        server.count(),
        1,
        "the old behavior: the save error ends the call"
    );
}

// ---------------------------------------------------------------- config sources and owner key

#[test]
#[serial]
fn config_from_ksm_config_environment() {
    let env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    env.set("KSM_CONFIG", STANDARD.encode(json_of(&cfg)));
    let server = Server::new(app_key);
    let token = fake_jwt("ksm-config");
    let mut options = ClientOptions::new_client_options(KvStoreType::None);
    options.set_oidc_token(token.clone());
    options.set_custom_post_function(transport(&server));
    let mut sm = SecretsManager::new(options).unwrap();
    assert!(
        sm.is_federated(),
        "a base64 KSM_CONFIG with authType oauth is federated"
    );
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(server.request(0).token.as_deref(), Some(token.as_str()));
}

#[test]
#[serial]
fn missing_owner_key_warns_once_and_reads_work() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(false);
    let server = Server::new(app_key.clone());
    let mut sm = oidc_client(&server, &cfg, |o| o.set_oidc_token(fake_jwt("no-owner")));
    assert_eq!(
        captured_logs().matches("has no appOwnerPublicKey").count(),
        1
    );

    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    assert_eq!(
        captured_logs().matches("has no appOwnerPublicKey").count(),
        1,
        "the warning is logged once for a client"
    );

    // Creating a record in a classic shared folder needs the owner key.
    let root_key = vec![9u8; 32];
    let wrapped = CryptoUtils::encrypt_aes_gcm(&root_key, &app_key, None).unwrap();
    let name = CryptoUtils::encrypt_aes_cbc(br#"{"name":"Root"}"#, &root_key, None).unwrap();
    server.reply(move |tk| {
        encrypted(
            tk,
            &json!({"folders": [{
                "folderUid": "root-uid",
                "folderKey": bytes_to_base64(&wrapped),
                "data": CryptoUtils::bytes_to_url_safe_str(&name),
            }]}),
        )
    });
    let error = sm
        .create_secret(
            "root-uid",
            RecordCreate::new("login".to_string(), "x".to_string(), None),
        )
        .unwrap_err();
    assert!(error.to_string().contains("appOwnerPublicKey"), "{error}");
}

#[test]
#[serial]
fn the_client_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SecretsManager>();
    assert_send_sync::<ClientOptions>();
}

#[test]
#[serial]
fn a_shared_client_can_make_requests_from_several_threads() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let token = fake_jwt("threads");
    let sm = oidc_client(&server, &cfg, |o| o.set_oidc_token(token.clone()));
    for _ in 0..8 {
        server.records();
    }
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let mut local = sm.clone();
            std::thread::spawn(move || local.get_secrets(Vec::new()).map(|r| r.len()))
        })
        .collect();
    for handle in handles {
        assert_eq!(handle.join().unwrap().unwrap(), 1);
    }
    assert_eq!(server.count(), 8);
    for n in 0..8 {
        assert_eq!(server.request(n).token.as_deref(), Some(token.as_str()));
    }
}

// ---------------------------------------------------------------- redaction

#[test]
#[serial]
fn debug_output_hides_the_token() {
    let _env = Env::clear();
    let token = fake_jwt("debug");
    let (cfg, _) = oidc_config(true);
    let mut options = ClientOptions::new_client_options_with_token(
        "US:one-time-token-value".to_string(),
        memory(&cfg),
    );
    options.set_oidc_token(token.clone());
    options.proxy_url = Some("http://user:proxy-password@proxy.example:3128".to_string());
    let shown = format!("{options:?} {options:#?}");
    assert_no_token(&token, &shown, "ClientOptions Debug");
    assert!(!shown.contains("one-time-token-value"), "{shown}");
    assert!(!shown.contains("proxy-password"), "{shown}");
    assert!(shown.contains("REDACTED"), "{shown}");

    let function_options = ClientOptionsBuilder::new(memory(&cfg))
        .oidc_token(&token)
        .build();
    assert_no_token(
        &token,
        &format!("{function_options:?}"),
        "builder options Debug",
    );
}

#[test]
#[serial]
fn a_custom_post_function_receives_the_header_value() {
    let _env = Env::clear();
    let (cfg, app_key) = oidc_config(true);
    let server = Server::new(app_key);
    let token = fake_jwt("hook");
    let seen_header = Arc::new(Mutex::new(String::new()));
    let seen_debug = Arc::new(Mutex::new(String::new()));
    let (h, d, srv) = (seen_header.clone(), seen_debug.clone(), server.clone());
    let mut options = ClientOptions::new_client_options(memory(&cfg));
    options.set_oidc_token(token.clone());
    options.set_custom_post_function(move |url, tk, payload| {
        *h.lock().unwrap() = payload.authorization_header();
        *d.lock().unwrap() = format!("{payload:?}");
        transport(&srv)(url, tk, payload)
    });
    let mut sm = SecretsManager::new(options).unwrap();
    server.records();
    sm.get_secrets(Vec::new()).unwrap();
    let header = seen_header.lock().unwrap().clone();
    assert!(header.starts_with("EncryptedBearer "), "{header}");
    let shown = seen_debug.lock().unwrap().clone();
    assert!(
        !shown.contains(header.trim_start_matches("EncryptedBearer ")),
        "{shown}"
    );
}

#[test]
fn encrypted_payload_can_be_built_with_a_struct_literal_outside_the_crate() {
    let federated = EncryptedPayload::new_federated(vec![1], "EncryptedBearer QUJD".to_string());
    let literal = EncryptedPayload {
        encrypted_payload: vec![1],
        signature: federated.signature,
        authorization: None,
    };
    assert!(literal.authorization_header().starts_with("Signature "));
}
