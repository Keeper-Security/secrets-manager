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

//! Tests that `update_folder` changes the folder name and keeps the other fields.

use keeper_secrets_manager_core::config_keys::ConfigKeys;
use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
use keeper_secrets_manager_core::crypto::{unpad_data, CryptoUtils};
use keeper_secrets_manager_core::custom_error::KSMRError;
use keeper_secrets_manager_core::dto::dtos::KeeperFolder;
use keeper_secrets_manager_core::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
use keeper_secrets_manager_core::enums::KvStoreType;
use keeper_secrets_manager_core::keeper_globals::MAX_THROTTLE_RETRIES;
use keeper_secrets_manager_core::storage::{InMemoryKeyValueStorage, KeyValueStorage};
use keeper_secrets_manager_core::utils::bytes_to_base64;
use serde::Deserialize;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const ROOT_UID: &str = "root-uid";
const PARENT_UID: &str = "parent-uid";
const SUB_UID: &str = "sub-uid";
const PADDED_ROOT_DATA_LEN: usize = 255;

fn test_storage(app_key: &[u8]) -> KvStoreType {
    let mut kv_store = KvStoreType::InMemory(InMemoryKeyValueStorage::new(None).unwrap());
    let private_key = CryptoUtils::generate_private_key_ecc().unwrap();
    let private_key_der = CryptoUtils::generate_private_key_der().unwrap();
    let public_key = CryptoUtils::public_key_ecc(&private_key);

    kv_store
        .set(ConfigKeys::KeyClientId, "TEST_CLIENT_ID".to_string())
        .unwrap();
    kv_store
        .set(ConfigKeys::KeyAppKey, bytes_to_base64(app_key))
        .unwrap();
    kv_store
        .set(ConfigKeys::KeyServerPublicKeyId, "10".to_string())
        .unwrap();
    kv_store
        .set(
            ConfigKeys::KeyHostname,
            "fake.keepersecurity.com".to_string(),
        )
        .unwrap();
    kv_store
        .set(ConfigKeys::KeyPrivateKey, bytes_to_base64(&private_key_der))
        .unwrap();
    kv_store
        .set(ConfigKeys::KeyOwnerPublicKey, bytes_to_base64(&public_key))
        .unwrap();
    kv_store
}

struct MockVault {
    sm: SecretsManager,
    update_requests: Arc<Mutex<Vec<Value>>>,
    get_folders_calls: Arc<AtomicUsize>,
}

fn mock_vault(
    app_key: &[u8],
    folders: Vec<Value>,
    cached_endpoint: Option<&'static str>,
) -> MockVault {
    mock_vault_with_response(app_key, move |endpoint, key, _| {
        let cached = cached_endpoint == Some(endpoint);
        let body = if endpoint == "get_folders" || cached {
            json!({"folders": folders})
        } else {
            json!({"status": "success"})
        };
        let mut response = encrypted_response(key, &body)?;
        response.http_response = cached.then(|| "Cached response (re-encrypted)".to_string());
        Ok(response)
    })
}

fn encrypted_response(key: &TransmissionKey, body: &Value) -> Result<KsmHttpResponse, KSMRError> {
    Ok(KsmHttpResponse {
        status_code: 200,
        data: CryptoUtils::encrypt_aes_gcm(body.to_string().as_bytes(), &key.key, None)?,
        http_response: None,
    })
}

/// Records each update and passes the attempt index for each endpoint to `respond`.
fn mock_vault_with_response(
    app_key: &[u8],
    respond: impl Fn(&str, &TransmissionKey, usize) -> Result<KsmHttpResponse, KSMRError>
        + Send
        + Sync
        + 'static,
) -> MockVault {
    let update_requests = Arc::new(Mutex::new(Vec::new()));
    let get_folders_calls = Arc::new(AtomicUsize::new(0));
    let sink = update_requests.clone();
    let calls = get_folders_calls.clone();

    let mut client_options = ClientOptions::new_client_options(test_storage(app_key));
    client_options.set_custom_post_function(
        move |url: String, transmission_key: TransmissionKey, payload: EncryptedPayload| {
            let endpoint = url.rsplit('/').next().unwrap();
            let attempt = match endpoint {
                "get_folders" => calls.fetch_add(1, Ordering::SeqCst),
                "update_folder" => {
                    let plain = CryptoUtils::decrypt_aes(
                        &payload.encrypted_payload,
                        &transmission_key.key,
                    )?;
                    let mut requests = sink.lock().unwrap();
                    let attempt = requests.len();
                    requests.push(serde_json::from_slice(&plain).unwrap());
                    attempt
                }
                _ => panic!("Unexpected endpoint: {endpoint}"),
            };
            respond(endpoint, &transmission_key, attempt)
        },
    );
    MockVault {
        sm: SecretsManager::new(client_options).expect("Failed to create SecretsManager"),
        update_requests,
        get_folders_calls,
    }
}

fn url_safe(bytes: &[u8]) -> String {
    CryptoUtils::bytes_to_url_safe_str(bytes)
}

fn cbc_data(plain: &[u8], key: &[u8]) -> String {
    url_safe(&CryptoUtils::encrypt_aes_cbc(plain, key, None).unwrap())
}

fn root_entry(app_key: &[u8], root_key: &[u8]) -> Value {
    root_entry_with_data(app_key, root_key, br#"{"name":"Shared"}"#)
}

fn root_entry_with_data(app_key: &[u8], root_key: &[u8], data: &[u8]) -> Value {
    let wrapped = CryptoUtils::encrypt_aes_gcm(root_key, app_key, None).unwrap();
    json!({
        "folderUid": ROOT_UID,
        "folderKey": bytes_to_base64(&wrapped),
        "data": cbc_data(data, root_key),
    })
}

fn sub_entry(
    folder_uid: &str,
    parent_uid: &str,
    root_key: &[u8],
    sub_key: &[u8],
    gcm: bool,
    data_plain: &[u8],
) -> Value {
    let (wrapped, data) = if gcm {
        (
            CryptoUtils::encrypt_aes_gcm(sub_key, root_key, None).unwrap(),
            url_safe(&CryptoUtils::encrypt_aes_gcm(data_plain, sub_key, None).unwrap()),
        )
    } else {
        (
            CryptoUtils::encrypt_aes_cbc(sub_key, root_key, None).unwrap(),
            cbc_data(data_plain, sub_key),
        )
    };
    json!({
        "folderUid": folder_uid,
        "parent": parent_uid,
        "folderKey": bytes_to_base64(&wrapped),
        "data": data,
    })
}

fn subfolder_vault(data: &[u8], gcm: bool) -> (MockVault, Vec<u8>) {
    subfolder_vault_with_cache(data, gcm, None)
}

fn subfolder_vault_with_cache(
    data: &[u8],
    gcm: bool,
    cached_endpoint: Option<&'static str>,
) -> (MockVault, Vec<u8>) {
    let [app_key, root_key, sub_key] =
        std::array::from_fn(|_| CryptoUtils::generate_encryption_key_bytes());
    let vault = mock_vault(
        &app_key,
        vec![
            root_entry(&app_key, &root_key),
            sub_entry(SUB_UID, ROOT_UID, &root_key, &sub_key, gcm, data),
        ],
        cached_endpoint,
    );
    (vault, sub_key)
}

fn only_update_request(vault: &MockVault, folder_uid: &str) -> Value {
    let requests = vault.update_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0]["folderUid"], folder_uid);
    requests[0].clone()
}

fn decrypt_update_bytes(request: &Value, folder_key: &[u8], gcm: bool) -> Vec<u8> {
    let encrypted = CryptoUtils::url_safe_str_to_bytes(request["data"].as_str().expect("data"))
        .expect("data is not url-safe base64");
    if gcm {
        CryptoUtils::decrypt_aes(&encrypted, folder_key)
            .expect("update data must decrypt with AES-GCM")
    } else {
        assert!(
            CryptoUtils::decrypt_aes(&encrypted, folder_key).is_err(),
            "update data for a CBC folder must not decrypt with AES-GCM"
        );
        unpad_data(
            &CryptoUtils::decrypt_aes_cbc(&encrypted, folder_key)
                .expect("update data must decrypt with AES-CBC"),
        )
        .expect("update data padding")
    }
}

fn rename_gcm_folder(data: &[u8], name: &str) -> Vec<u8> {
    let (mut vault, sub_key) = subfolder_vault(data, true);
    vault
        .sm
        .update_folder(SUB_UID, name.to_string(), Vec::new())
        .expect("update_folder");
    let request = only_update_request(&vault, SUB_UID);
    decrypt_update_bytes(&request, &sub_key, true)
}

/// Folder data with the shapes a rename must not lose: a color, an unknown nested
/// object, null, false, zero, and non-ASCII text.
fn folder_data(name: &str) -> Value {
    json!({
        "name": name,
        "color": "red",
        "unknownNested": {"list": [1, null, false, 0], "deep": {"k": "v"}},
        "nothing": null,
        "flag": false,
        "zero": 0,
        "unicode": "héllo 日本語"
    })
}

fn assert_renamed(vault: &MockVault, folder_uid: &str, folder_key: &[u8], gcm: bool) {
    let request = only_update_request(vault, folder_uid);
    let sent: Value = serde_json::from_slice(&decrypt_update_bytes(&request, folder_key, gcm))
        .expect("update data is not JSON");
    assert_eq!(sent, folder_data("New Name"));
}

fn assert_rename_keeps_every_other_field(gcm: bool) {
    let original = folder_data("Old Name").to_string();
    let (mut vault, sub_key) = subfolder_vault(original.as_bytes(), gcm);

    let folders = vault.sm.get_folders().expect("get_folders");
    let folder = folders.iter().find(|f| f.folder_uid == SUB_UID).unwrap();
    assert_eq!(
        serde_json::to_value(folder).unwrap(),
        json!({
            "folder_key": sub_key,
            "folder_uid": SUB_UID,
            "parent_uid": ROOT_UID,
            "name": "Old Name",
            "use_gcm": gcm,
            "is_drive": false
        })
    );
    vault
        .sm
        .update_folder(SUB_UID, "New Name".to_string(), folders)
        .expect("update_folder");

    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), 2);
    assert_renamed(&vault, SUB_UID, &sub_key, gcm);
}

#[test]
fn test_rename_keeps_other_fields_cbc_folder() {
    assert_rename_keeps_every_other_field(false);
}

#[test]
fn test_rename_keeps_other_fields_gcm_folder() {
    assert_rename_keeps_every_other_field(true);
}

#[test]
fn test_update_folder_uses_refreshed_key_and_cipher() {
    let original = folder_data("Old Name").to_string();
    let (mut vault, sub_key) = subfolder_vault(original.as_bytes(), true);
    let stale_folder = KeeperFolder {
        folder_key: vec![0xab; 32].into(),
        folder_uid: SUB_UID.to_string(),
        parent_uid: ROOT_UID.to_string(),
        name: "Stale Name".to_string(),
        use_gcm: false,
        is_drive: false,
    };

    vault
        .sm
        .update_folder(SUB_UID, "New Name".to_string(), vec![stale_folder])
        .expect("update_folder");

    assert_eq!(
        vault.get_folders_calls.load(Ordering::SeqCst),
        1,
        "update_folder must read the current folder once"
    );
    assert_renamed(&vault, SUB_UID, &sub_key, true);
}

fn assert_live_response_required(result: Result<String, KSMRError>, endpoint: &str) {
    let expected = format!("A live response is required for {endpoint}");
    assert!(
        matches!(&result, Err(KSMRError::HTTPError(message)) if message == &expected),
        "expected a live response error for {endpoint}, got {result:?}"
    );
}

#[test]
fn test_update_folder_rejects_cached_read() {
    let original = folder_data("Old Name").to_string();
    let (mut vault, _) = subfolder_vault_with_cache(original.as_bytes(), true, Some("get_folders"));

    let folders = vault
        .sm
        .get_folders()
        .expect("get_folders can use the cache");
    assert!(folders
        .iter()
        .any(|folder| folder.folder_uid == SUB_UID && folder.name == "Old Name"));

    let result = vault
        .sm
        .update_folder(SUB_UID, "New Name".to_string(), folders);

    assert_live_response_required(result, "get_folders");
    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), 2);
    assert!(vault.update_requests.lock().unwrap().is_empty());
}

#[test]
fn test_update_folder_rejects_cached_write_response() {
    let original = folder_data("Old Name").to_string();
    let (mut vault, sub_key) =
        subfolder_vault_with_cache(original.as_bytes(), true, Some("update_folder"));

    let result = vault
        .sm
        .update_folder(SUB_UID, "New Name".to_string(), Vec::new());

    assert_live_response_required(result, "update_folder");
    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), 1);
    assert_renamed(&vault, SUB_UID, &sub_key, true);
}

fn throttled_response() -> KsmHttpResponse {
    KsmHttpResponse::new(403, Vec::new(), r#"{"error":"throttled"}"#.to_string())
}

fn key_rotation_response(key_id: u8) -> KsmHttpResponse {
    KsmHttpResponse::new(
        401,
        Vec::new(),
        json!({"error": "key", "key_id": key_id}).to_string(),
    )
}

#[test]
fn test_update_folder_refreshes_data_for_retries() {
    let [app_key, root_key] = std::array::from_fn(|_| CryptoUtils::generate_encryption_key_bytes());
    let colors = ["red", "blue", "green"];
    let snapshots = colors.map(|color| {
        let data = json!({"name": "Old Name", "color": color});
        let folder = root_entry_with_data(&app_key, &root_key, data.to_string().as_bytes());
        json!({"folders": [folder]})
    });
    let sleeps = Arc::new(AtomicUsize::new(0));
    let recorded_sleeps = sleeps.clone();
    let mut vault = mock_vault_with_response(&app_key, move |endpoint, key, attempt| {
        match (endpoint, attempt) {
            ("get_folders", 0) => encrypted_response(key, &snapshots[0]),
            ("get_folders", 1) => {
                assert_eq!(recorded_sleeps.load(Ordering::SeqCst), 1);
                encrypted_response(key, &snapshots[1])
            }
            ("get_folders", 2) => {
                assert_eq!(key.public_key_id, "9");
                Ok(key_rotation_response(8))
            }
            ("get_folders", 3) => {
                assert_eq!(key.public_key_id, "8");
                encrypted_response(key, &snapshots[2])
            }
            ("update_folder", 0) => Ok(throttled_response()),
            ("update_folder", 1) => Ok(key_rotation_response(9)),
            ("update_folder", 2) => {
                assert_eq!(key.public_key_id, "8");
                encrypted_response(key, &json!({"status": "success"}))
            }
            _ => panic!("Unexpected attempt {attempt} for {endpoint}"),
        }
    });
    vault.sm.set_custom_sleep_function(move |_| {
        sleeps.fetch_add(1, Ordering::SeqCst);
    });
    vault
        .sm
        .update_folder(ROOT_UID, "New Name".to_string(), Vec::new())
        .expect("update_folder");

    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), 4);
    let requests = vault.update_requests.lock().unwrap();
    assert_eq!(requests.len(), colors.len());
    for (request, color) in requests.iter().zip(colors) {
        assert_eq!(request["folderUid"], ROOT_UID);
        let data: Value =
            serde_json::from_slice(&decrypt_update_bytes(request, &root_key, false)).unwrap();
        assert_eq!(data, json!({"name": "New Name", "color": color}));
    }
}

#[test]
fn test_update_folder_does_not_retry_when_refresh_fails() {
    let [app_key, root_key] = std::array::from_fn(|_| CryptoUtils::generate_encryption_key_bytes());
    let body = json!({"folders": [root_entry(&app_key, &root_key)]});
    let mut vault = mock_vault_with_response(&app_key, move |endpoint, key, attempt| {
        match (endpoint, attempt) {
            ("get_folders", 0) => encrypted_response(key, &body),
            ("get_folders", _) => Err(KSMRError::HTTPError("Read failed".to_string())),
            ("update_folder", _) => Ok(throttled_response()),
            _ => panic!("Unexpected endpoint: {endpoint}"),
        }
    });
    vault.sm.set_custom_sleep_function(|_| {});

    let result = vault
        .sm
        .update_folder(ROOT_UID, "New Name".to_string(), Vec::new());

    assert!(
        matches!(&result, Err(KSMRError::HTTPError(message)) if message == "Read failed"),
        "expected the read error, got {result:?}"
    );
    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), 2);
    assert_eq!(vault.update_requests.lock().unwrap().len(), 1);
}

#[test]
fn test_update_folder_does_not_read_after_throttle_limit() {
    let [app_key, root_key] = std::array::from_fn(|_| CryptoUtils::generate_encryption_key_bytes());
    let body = json!({"folders": [root_entry(&app_key, &root_key)]});
    let mut vault = mock_vault_with_response(&app_key, move |endpoint, key, _| {
        if endpoint == "get_folders" {
            encrypted_response(key, &body)
        } else {
            Ok(throttled_response())
        }
    });
    vault.sm.set_custom_sleep_function(|_| {});

    let result = vault
        .sm
        .update_folder(ROOT_UID, "New Name".to_string(), Vec::new());

    assert!(matches!(result, Err(KSMRError::Throttled(_))));
    let attempts = MAX_THROTTLE_RETRIES as usize + 1;
    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), attempts);
    assert_eq!(vault.update_requests.lock().unwrap().len(), attempts);
}

#[test]
fn test_update_folder_fetches_nested_cbc_folder_when_no_list_is_supplied() {
    let [app_key, root_key, parent_key, sub_key] =
        std::array::from_fn(|_| CryptoUtils::generate_encryption_key_bytes());
    let mut vault = mock_vault(
        &app_key,
        vec![
            root_entry(&app_key, &root_key),
            sub_entry(
                PARENT_UID,
                ROOT_UID,
                &root_key,
                &parent_key,
                false,
                br#"{"name":"Parent"}"#,
            ),
            sub_entry(
                SUB_UID,
                PARENT_UID,
                &root_key,
                &sub_key,
                false,
                folder_data("Old Name").to_string().as_bytes(),
            ),
        ],
        None,
    );

    vault
        .sm
        .update_folder(SUB_UID, "New Name".to_string(), Vec::new())
        .expect("update_folder");

    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), 1);
    assert_renamed(&vault, SUB_UID, &sub_key, false);
}

#[test]
fn test_rename_keeps_other_fields_in_padded_gcm_root_folder() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let mut root = root_entry(&app_key, &root_key);
    let original = folder_data("Old Name").to_string();
    let mut encrypted = CryptoUtils::encrypt_aes_gcm(original.as_bytes(), &root_key, None).unwrap();
    assert!(encrypted.len() < PADDED_ROOT_DATA_LEN);
    encrypted.resize(PADDED_ROOT_DATA_LEN, 0);
    root["data"] = json!(url_safe(&encrypted));
    let mut vault = mock_vault(&app_key, vec![root], None);

    vault
        .sm
        .update_folder(ROOT_UID, "New Name".to_string(), Vec::new())
        .expect("update_folder");

    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), 1);
    assert_renamed(&vault, ROOT_UID, &root_key, true);
}

#[test]
fn test_rename_keeps_unknown_json_bytes() {
    const UNKNOWN: &str = concat!(
        r#"{ "object": { "$serde_json::private::Number": "123456789012345678901234567890" },"#,
        r#" "number": 1.2300E+004, "text": "\u0061\/\uD83D\uDE00" }"#,
    );
    let data = |name| format!(r#" {{"unknownNested":{UNKNOWN}, "name": "{name}"}} "#);
    let sent = rename_gcm_folder(data("Old Name").as_bytes(), "New Name");

    assert_eq!(sent, data("New Name").as_bytes());
}

#[test]
fn test_rename_replaces_escaped_name_key() {
    #[derive(Deserialize)]
    struct RenamedFolder {
        name: String,
        color: String,
    }

    let original = br#"{"color":"red","n\u0061me":"Old Name"}"#;
    let name = r#"New "Name" \ notes"#;
    let sent = rename_gcm_folder(original, name);

    let renamed: RenamedFolder =
        serde_json::from_slice(&sent).expect("update data must have one name field");
    assert_eq!(renamed.name, name);
    assert_eq!(renamed.color, "red");
}

#[test]
fn test_rename_replaces_each_name_value() {
    let original = br#"{"name":"First","name":"Last","nested":{"name":"Keep"}}"#;
    let sent = rename_gcm_folder(original, "New Name");

    assert_eq!(
        sent.as_slice(),
        br#"{"name":"New Name","name":"New Name","nested":{"name":"Keep"}}"#
    );
}

#[test]
fn test_rename_adds_name_when_missing() {
    for (original, expected) in [
        (
            r#" {"unknownNested":{"name":"Keep"},"flag":false } "#,
            json!({"name":"New Name","unknownNested":{"name":"Keep"},"flag":false}),
        ),
        (" { \t\r\n } ", json!({"name":"New Name"})),
    ] {
        let sent = rename_gcm_folder(original.as_bytes(), "New Name");
        let sent: Value = serde_json::from_slice(&sent).expect("update data is not JSON");
        assert_eq!(sent, expected);
    }
}

fn assert_update_rejected(vault: &MockVault, result: Result<String, KSMRError>) {
    assert!(
        matches!(&result, Err(KSMRError::RecordDataError(message)) if message.contains(SUB_UID)),
        "expected a folder data error for {SUB_UID}, got {result:?}"
    );
    assert_eq!(vault.get_folders_calls.load(Ordering::SeqCst), 1);
    assert!(vault.update_requests.lock().unwrap().is_empty());
}

#[test]
fn test_update_folder_rejects_non_object_data_after_refresh() {
    let (mut vault, sub_key) = subfolder_vault(b"[1,2,3]", false);
    let hand_built = KeeperFolder {
        folder_key: sub_key.into(),
        folder_uid: SUB_UID.to_string(),
        parent_uid: ROOT_UID.to_string(),
        name: String::new(),
        use_gcm: false,
        is_drive: false,
    };

    let result = vault
        .sm
        .update_folder(SUB_UID, "New Name".to_string(), vec![hand_built]);
    assert_update_rejected(&vault, result);
}

#[test]
fn test_update_folder_does_not_retry_after_reading_invalid_json() {
    for invalid in ["not JSON", r#"{"name":"Old Name",}"#, "{} extra"] {
        let (mut vault, _) = subfolder_vault(invalid.as_bytes(), true);
        let result = vault
            .sm
            .update_folder(SUB_UID, "New Name".to_string(), Vec::new());
        assert_update_rejected(&vault, result);
    }
}
