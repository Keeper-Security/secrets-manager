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

//! `update_folder` must replace the folder name and keep every other field of the
//! decrypted folder data. The server stores the encrypted data as one blob, so a payload
//! that carries only `name` erases the color and any field the SDK does not know about.

use keeper_secrets_manager_core::config_keys::ConfigKeys;
use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
use keeper_secrets_manager_core::crypto::{unpad_data, CryptoUtils};
use keeper_secrets_manager_core::custom_error::KSMRError;
use keeper_secrets_manager_core::dto::dtos::KeeperFolder;
use keeper_secrets_manager_core::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
use keeper_secrets_manager_core::enums::KvStoreType;
use keeper_secrets_manager_core::storage::{InMemoryKeyValueStorage, KeyValueStorage};
use keeper_secrets_manager_core::utils::bytes_to_base64;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const ROOT_UID: &str = "root-uid";
const SUB_UID: &str = "sub-uid";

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

/// Serves `folders` for `get_folders` and records the decrypted body of every
/// `update_folder` request.
fn mock_vault(app_key: &[u8], folders: Vec<Value>) -> MockVault {
    let update_requests = Arc::new(Mutex::new(Vec::new()));
    let get_folders_calls = Arc::new(AtomicUsize::new(0));
    let sink = update_requests.clone();
    let calls = get_folders_calls.clone();

    let mut client_options = ClientOptions::new_client_options(test_storage(app_key));
    client_options.set_custom_post_function(
        move |url: String, transmission_key: TransmissionKey, payload: EncryptedPayload| {
            let body = if url.ends_with("/get_folders") {
                calls.fetch_add(1, Ordering::SeqCst);
                json!({"folders": folders, "records": [], "expiresOn": 0, "warnings": []})
            } else {
                if url.ends_with("/update_folder") {
                    let plain = CryptoUtils::decrypt_aes(
                        &payload.encrypted_payload,
                        &transmission_key.key,
                    )?;
                    sink.lock()
                        .unwrap()
                        .push(serde_json::from_slice(&plain).unwrap());
                }
                json!({"status": "success"})
            };
            Ok(KsmHttpResponse {
                status_code: 200,
                data: CryptoUtils::encrypt_aes_gcm(
                    &body.to_string().into_bytes(),
                    &transmission_key.key,
                    None,
                )?,
                http_response: None,
            })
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
    let wrapped = CryptoUtils::encrypt_aes_gcm(root_key, app_key, None).unwrap();
    json!({
        "folderUid": ROOT_UID,
        "folderKey": bytes_to_base64(&wrapped),
        "data": cbc_data(json!({"name": "Shared"}).to_string().as_bytes(), root_key),
    })
}

/// A subfolder whose key is 60 bytes (AES-GCM) or 64 bytes (AES-CBC), the length the
/// reader uses to pick the cipher.
fn sub_entry(root_key: &[u8], sub_key: &[u8], gcm: bool, data_plain: &[u8]) -> Value {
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
        "folderUid": SUB_UID,
        "parent": ROOT_UID,
        "folderKey": bytes_to_base64(&wrapped),
        "data": data,
    })
}

/// Decrypts the `data` of a recorded `update_folder` request with the folder's own
/// cipher. The wrong cipher must fail, so a payload in the other format is caught.
fn decrypt_update_data(request: &Value, folder_key: &[u8], gcm: bool) -> Value {
    let encrypted = CryptoUtils::url_safe_str_to_bytes(request["data"].as_str().expect("data"))
        .expect("data is not url-safe base64");
    let plain = if gcm {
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
    };
    serde_json::from_slice(&plain).expect("update data is not JSON")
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

fn assert_rename_keeps_every_other_field(gcm: bool) {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let sub_key = CryptoUtils::generate_encryption_key_bytes();
    let original = folder_data("Old Name");
    let mut vault = mock_vault(
        &app_key,
        vec![
            root_entry(&app_key, &root_key),
            sub_entry(&root_key, &sub_key, gcm, original.to_string().as_bytes()),
        ],
    );

    let folders = vault.sm.get_folders().expect("get_folders");
    vault
        .sm
        .update_folder(SUB_UID, "New Name".to_string(), folders)
        .expect("update_folder");

    let requests = vault.update_requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "exactly one update_folder request");
    let sent = decrypt_update_data(&requests[0], &sub_key, gcm);
    assert_eq!(
        sent,
        folder_data("New Name"),
        "rename must change only the name; a payload with just the name erases the other fields"
    );
}

/// Rename of an AES-CBC subfolder. A failure means the payload lost a field
/// (a payload with only `name` erases the other fields) or was written in the wrong cipher.
#[test]
fn test_rename_keeps_other_fields_cbc_folder() {
    assert_rename_keeps_every_other_field(false);
}

/// Same check for an AES-GCM subfolder.
#[test]
fn test_rename_keeps_other_fields_gcm_folder() {
    assert_rename_keeps_every_other_field(true);
}

/// A `KeeperFolder` built by hand has no data. `update_folder` must read the
/// folders again once and send the full data from that read. A failure on the call
/// count means no refresh happened. A failure on the payload means a name-only send.
#[test]
fn test_update_folder_refreshes_when_data_is_missing() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let sub_key = CryptoUtils::generate_encryption_key_bytes();
    let mut vault = mock_vault(
        &app_key,
        vec![
            root_entry(&app_key, &root_key),
            sub_entry(
                &root_key,
                &sub_key,
                true,
                folder_data("Old Name").to_string().as_bytes(),
            ),
        ],
    );
    let hand_built = KeeperFolder {
        folder_key: sub_key.clone().into(),
        folder_uid: SUB_UID.to_string(),
        parent_uid: ROOT_UID.to_string(),
        name: "Old Name".to_string(),
        use_gcm: true,
        data: None,
    };

    vault
        .sm
        .update_folder(SUB_UID, "New Name".to_string(), vec![hand_built])
        .expect("update_folder");

    assert_eq!(
        vault.get_folders_calls.load(Ordering::SeqCst),
        1,
        "a folder without data must trigger exactly one refresh"
    );
    let requests = vault.update_requests.lock().unwrap();
    assert_eq!(requests.len(), 1);
    assert_eq!(
        decrypt_update_data(&requests[0], &sub_key, true),
        folder_data("New Name")
    );
}

/// If the refreshed folder still has no readable data, `update_folder` must
/// return an error and send nothing. Sending a name-only payload would erase the
/// fields it could not read. The refreshed folder here decrypts to a JSON array, which
/// is not a folder data object.
#[test]
fn test_update_folder_errors_and_sends_nothing_when_data_stays_missing() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let sub_key = CryptoUtils::generate_encryption_key_bytes();
    let mut vault = mock_vault(
        &app_key,
        vec![
            root_entry(&app_key, &root_key),
            sub_entry(&root_key, &sub_key, false, b"[1,2,3]"),
        ],
    );
    let hand_built = KeeperFolder {
        folder_key: sub_key.into(),
        folder_uid: SUB_UID.to_string(),
        parent_uid: ROOT_UID.to_string(),
        name: String::new(),
        use_gcm: false,
        data: None,
    };

    let result: Result<String, KSMRError> =
        vault
            .sm
            .update_folder(SUB_UID, "New Name".to_string(), vec![hand_built]);

    assert!(
        result.is_err(),
        "update_folder must fail when the folder data cannot be read"
    );
    assert!(
        vault.update_requests.lock().unwrap().is_empty(),
        "no update_folder request may be sent when the folder data is unknown"
    );
}
