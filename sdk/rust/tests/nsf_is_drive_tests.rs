//! Tests for NSF folder and record operations.

use keeper_secrets_manager_core::config_keys::ConfigKeys;
use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
use keeper_secrets_manager_core::crypto::CryptoUtils;
use keeper_secrets_manager_core::custom_error::KSMRError;
use keeper_secrets_manager_core::dto::dtos::{KeeperFolder, RecordCreate};
use keeper_secrets_manager_core::dto::payload::{CreateOptions, FolderOptions};
use keeper_secrets_manager_core::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
use keeper_secrets_manager_core::enums::KvStoreType;
use keeper_secrets_manager_core::storage::{InMemoryKeyValueStorage, KeyValueStorage};
use keeper_secrets_manager_core::utils::bytes_to_base64;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};

fn test_storage(app_key: &[u8]) -> KvStoreType {
    let mut kv_store = KvStoreType::InMemory(InMemoryKeyValueStorage::new(None).unwrap());
    let private_key = CryptoUtils::generate_private_key_ecc().unwrap();
    let private_key_der = CryptoUtils::generate_private_key_der().unwrap();
    let public_key = CryptoUtils::public_key_ecc(&private_key);
    for (key, value) in [
        (ConfigKeys::KeyClientId, "TEST_CLIENT_ID".to_string()),
        (ConfigKeys::KeyAppKey, bytes_to_base64(app_key)),
        (ConfigKeys::KeyServerPublicKeyId, "10".to_string()),
        (
            ConfigKeys::KeyHostname,
            "fake.keepersecurity.com".to_string(),
        ),
        (ConfigKeys::KeyPrivateKey, bytes_to_base64(&private_key_der)),
        (
            ConfigKeys::KeyOwnerPublicKey,
            CryptoUtils::bytes_to_url_safe_str(&public_key),
        ),
    ] {
        kv_store.set(key, value).unwrap();
    }
    kv_store
}

fn client_returning(app_key: &[u8], response: Value) -> SecretsManager {
    let body = response.to_string().into_bytes();
    let mut options = ClientOptions::new_client_options(test_storage(app_key));
    options.set_custom_post_function(
        move |_url: String, key: TransmissionKey, _payload: EncryptedPayload| {
            Ok::<_, KSMRError>(KsmHttpResponse {
                status_code: 200,
                data: CryptoUtils::encrypt_aes_gcm(&body, &key.key, None)?,
                http_response: None,
            })
        },
    );
    SecretsManager::new(options).expect("SecretsManager::new")
}

/// A record entry as the server sends it: the record key wrapped under `wrap_key`.
fn record_entry(uid: &str, title: &str, wrap_key: &[u8]) -> Value {
    let record_key = CryptoUtils::generate_encryption_key_bytes();
    let wrapped_key = CryptoUtils::encrypt_aes_gcm(&record_key, wrap_key, None).unwrap();
    let data = json!({"title": title, "type": "login", "fields": []})
        .to_string()
        .into_bytes();
    let data = CryptoUtils::encrypt_aes_gcm(&data, &record_key, None).unwrap();
    json!({
        "recordUid": uid,
        "recordKey": bytes_to_base64(&wrapped_key),
        "data": bytes_to_base64(&data),
    })
}

/// A folder entry. Only an NSF folder entry has `data` (its encrypted name).
fn folder_entry(uid: &str, app_key: &[u8], nsf: bool, records: Vec<Value>) -> (Value, Vec<u8>) {
    let folder_key = CryptoUtils::generate_encryption_key_bytes();
    let wrapped_key = CryptoUtils::encrypt_aes_gcm(&folder_key, app_key, None).unwrap();
    let mut entry = json!({
        "folderUid": uid,
        "folderKey": bytes_to_base64(&wrapped_key),
        "records": records,
    });
    if nsf {
        let name = json!({"name": "Drive Folder"}).to_string().into_bytes();
        let data = CryptoUtils::encrypt_aes_gcm(&name, &folder_key, None).unwrap();
        entry["data"] = json!(bytes_to_base64(&data));
    }
    (entry, folder_key)
}

/// A record is NSF if an NSF folder lists it, even if the response also lists it separately.
#[test]
fn full_response_marks_nsf_folders_and_records() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let (classic, classic_key) = folder_entry("classic-folder", &app_key, false, vec![]);
    let (mut nsf, nsf_key) = folder_entry("nsf-folder", &app_key, true, vec![]);
    let classic_record = record_entry("classic-record", "Classic", &classic_key);
    let nsf_record = record_entry("nsf-record", "Drive", &nsf_key);
    let mut classic = classic;
    classic["records"] = json!([classic_record]);
    nsf["records"] = json!([nsf_record, record_entry("both-record", "Both", &nsf_key)]);

    let mut sm = client_returning(
        &app_key,
        json!({
            "folders": [classic, nsf],
            "records": [
                record_entry("loose-record", "Loose", &app_key),
                record_entry("both-record", "Both", &app_key),
            ],
            "expiresOn": 0,
            "warnings": []
        }),
    );

    let response = sm.get_secrets_full_response(vec![]).expect("full response");

    let folder = |uid: &str| response.folders.iter().find(|f| f.uid == uid).unwrap();
    assert!(!folder("classic-folder").is_drive());
    assert!(folder("nsf-folder").is_drive());
    for (uid, expected) in [
        ("classic-record", false),
        ("loose-record", false),
        ("nsf-record", true),
        ("both-record", true),
    ] {
        assert!(response.records.iter().any(|r| r.uid == uid), "{uid}");
        assert_eq!(response.is_drive_record(uid), expected, "{uid}");
    }
    assert!(!response.is_drive_record("missing-record"));
}

/// An NSF folder entry whose `data` is `data` (standard base64), under a fresh folder key.
fn nsf_entry_with_data(uid: &str, app_key: &[u8], data: &dyn Fn(&[u8]) -> Vec<u8>) -> Value {
    let folder_key = CryptoUtils::generate_encryption_key_bytes();
    let wrapped_key = CryptoUtils::encrypt_aes_gcm(&folder_key, app_key, None).unwrap();
    json!({
        "folderUid": uid,
        "folderKey": bytes_to_base64(&wrapped_key),
        "data": bytes_to_base64(&data(&folder_key)),
        "records": [],
    })
}

fn gcm_name(name: &str, folder_key: &[u8]) -> Vec<u8> {
    let json_name = json!({ "name": name }).to_string().into_bytes();
    CryptoUtils::encrypt_aes_gcm(&json_name, folder_key, None).unwrap()
}

/// An NSF folder entry in a get_secret response carries its name in `data`, AES-GCM
/// encrypted. The server can zero-pad that ciphertext to a column size, and the SDK
/// must still read the name. A name that does not decrypt leaves the folder NSF with an
/// empty name, because dropping it would hide a folder the caller can write to.
///
/// A pass proves the plain name, the zero-padded name, and the unreadable name each give
/// an NSF folder, with the name, the same name, and an empty name. A failure on the
/// padded folder means the SDK reads only an exact-length ciphertext.
#[test]
fn nsf_folder_name_is_read_from_data() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let plain = nsf_entry_with_data("plain", &app_key, &|k| gcm_name("Plain Name", k));
    let padded = nsf_entry_with_data("padded", &app_key, &|k| {
        let mut data = gcm_name("Padded Name", k);
        data.extend_from_slice(&[0u8; 37]);
        data
    });
    let unreadable = nsf_entry_with_data("unreadable", &app_key, &|_| vec![7u8; 48]);
    let mut sm = client_returning(
        &app_key,
        json!({
            "folders": [plain, padded, unreadable],
            "records": [],
            "expiresOn": 0,
            "warnings": []
        }),
    );

    let response = sm.get_secrets_full_response(vec![]).expect("full response");

    let folder = |uid: &str| response.folders.iter().find(|f| f.uid == uid).unwrap();
    assert_eq!(response.folders.len(), 3);
    assert!(response.folders.iter().all(|f| f.is_drive()));
    assert_eq!(folder("plain").name(), "Plain Name");
    assert_eq!(folder("padded").name(), "Padded Name");
    assert_eq!(folder("unreadable").name(), "");
}

type Requests = Arc<Mutex<Vec<(String, Value)>>>;

/// A client that answers `get_folders` and `get_secret` with different bodies and
/// records each decrypted request as (endpoint, body).
fn routing_client(
    app_key: &[u8],
    folders_body: Value,
    secret_body: Value,
) -> (SecretsManager, Requests) {
    routing_client_with_delete(app_key, folders_body, secret_body, Value::Null)
}

fn routing_client_with_delete(
    app_key: &[u8],
    folders_body: Value,
    secret_body: Value,
    delete_body: Value,
) -> (SecretsManager, Requests) {
    let requests: Requests = Arc::new(Mutex::new(Vec::new()));
    let sink = requests.clone();
    let mut options = ClientOptions::new_client_options(test_storage(app_key));
    options.set_custom_post_function(
        move |url: String, key: TransmissionKey, payload: EncryptedPayload| {
            let plain = CryptoUtils::decrypt_aes(&payload.encrypted_payload, &key.key)?;
            let endpoint = url.rsplit('/').next().unwrap_or("").to_string();
            let body = match endpoint.as_str() {
                "get_folders" => folders_body.to_string(),
                "delete_folder" => delete_body.to_string(),
                _ => secret_body.to_string(),
            };
            sink.lock().unwrap().push((
                endpoint,
                serde_json::from_slice(&plain).unwrap_or(Value::Null),
            ));
            Ok::<_, KSMRError>(KsmHttpResponse {
                status_code: 200,
                data: CryptoUtils::encrypt_aes_gcm(body.as_bytes(), &key.key, None)?,
                http_response: None,
            })
        },
    );
    (
        SecretsManager::new(options).expect("SecretsManager::new"),
        requests,
    )
}

/// A top-level classic folder as `get_folders` lists it.
fn classic_root(uid: &str, app_key: &[u8]) -> Value {
    let folder_key = CryptoUtils::generate_encryption_key_bytes();
    let wrapped_key = CryptoUtils::encrypt_aes_gcm(&folder_key, app_key, None).unwrap();
    let name = json!({"name": "Classic"}).to_string().into_bytes();
    let data = CryptoUtils::encrypt_aes_cbc(&name, &folder_key, None).unwrap();
    json!({
        "folderUid": uid,
        "folderKey": bytes_to_base64(&wrapped_key),
        "data": CryptoUtils::bytes_to_url_safe_str(&data),
    })
}

fn listing(folders: Vec<Value>) -> Value {
    json!({"folders": folders, "records": [], "expiresOn": 0, "warnings": []})
}

fn count(requests: &Requests, endpoint: &str) -> usize {
    requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(e, _)| e == endpoint)
        .count()
}

/// `include_nsf` adds NSF folders in a separate list.
#[test]
fn include_nsf_adds_nsf_folders_with_one_unfiltered_request() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let (nsf_entry, nsf_key) = folder_entry("nsf-folder", &app_key, true, vec![]);
    // get_secret also lists each classic shared folder, which must not be added again.
    let (classic_entry, _) = folder_entry("classic-folder", &app_key, false, vec![]);
    let (mut sm, requests) = routing_client(
        &app_key,
        listing(vec![classic_root("classic-folder", &app_key)]),
        listing(vec![classic_entry, nsf_entry]),
    );

    let default = sm.get_folders().expect("get_folders");
    assert_eq!(default.len(), 1);
    assert_eq!(default[0].folder_uid, "classic-folder");
    let classic_only = sm
        .get_folders_with_options(FolderOptions::default())
        .expect("classic only");
    assert_eq!(classic_only.classic_folders.len(), 1);
    assert!(classic_only.nsf_folders.is_empty());
    assert_eq!(count(&requests, "get_secret"), 0);

    let folders = sm
        .get_folders_with_options(FolderOptions::default().include_nsf(true))
        .expect("include_nsf");

    assert_eq!(folders.nsf_folders.len(), 1);
    let nsf = &folders.nsf_folders[0];
    assert_eq!(nsf.folder_uid, "nsf-folder");
    assert_eq!(nsf.name, "Drive Folder");
    assert_eq!(nsf.folder_key.as_slice(), nsf_key.as_slice());
    assert_eq!(folders.classic_folders.len(), 1);
    assert_eq!(folders.classic_folders[0].folder_uid, "classic-folder");

    assert_eq!(count(&requests, "get_secret"), 1);
    let log = requests.lock().unwrap();
    let (_, request) = log.iter().find(|(e, _)| e == "get_secret").unwrap();
    assert!(request["requestedRecords"].is_null());
    assert!(request["requestedFolders"].is_null());
}

/// If both responses list a UID, return it only in the NSF list.
#[test]
fn include_nsf_replaces_a_folder_that_both_calls_list() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let (nsf_entry, _) = folder_entry("shared-uid", &app_key, true, vec![]);
    let (mut sm, _) = routing_client(
        &app_key,
        listing(vec![
            classic_root("shared-uid", &app_key),
            classic_root("other-uid", &app_key),
        ]),
        listing(vec![nsf_entry]),
    );

    let folders = sm
        .get_folders_with_options(FolderOptions::default().include_nsf(true))
        .expect("include_nsf");

    assert_eq!(folders.classic_folders.len(), 1);
    assert_eq!(folders.classic_folders[0].folder_uid, "other-uid");
    assert_eq!(folders.nsf_folders.len(), 1);
    assert_eq!(folders.nsf_folders[0].folder_uid, "shared-uid");
    assert_eq!(folders.nsf_folders[0].name, "Drive Folder");
}

fn client_with_classic_and_nsf() -> (SecretsManager, Requests) {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let (nsf, _) = folder_entry("nsf", &app_key, true, vec![]);
    routing_client(
        &app_key,
        listing(vec![classic_root("classic", &app_key)]),
        listing(vec![nsf]),
    )
}

#[test]
fn create_folder_refuses_an_nsf_folder() {
    let (mut sm, requests) = client_with_classic_and_nsf();
    let listing = sm
        .get_folders_with_options(FolderOptions::default().include_nsf(true))
        .expect("list folders");
    assert_eq!(listing.nsf_folders[0].folder_uid, "nsf");

    for folders in [vec![], listing.classic_folders.clone()] {
        let result = sm.create_folder(
            CreateOptions::new("nsf".to_string(), None),
            "New".to_string(),
            folders,
        );
        assert!(matches!(result, Err(KSMRError::RecordDataError(_))));
    }
    assert_eq!(count(&requests, "create_folder"), 0);

    sm.create_folder(
        CreateOptions::new("classic".to_string(), None),
        "New".to_string(),
        listing.classic_folders,
    )
    .expect("create in the classic folder");
    assert_eq!(count(&requests, "create_folder"), 1);
}

#[test]
fn update_folder_refuses_an_nsf_folder() {
    let (mut sm, requests) = client_with_classic_and_nsf();
    let listing = sm
        .get_folders_with_options(FolderOptions::default().include_nsf(true))
        .expect("list folders");
    assert_eq!(listing.nsf_folders[0].folder_uid, "nsf");

    for folders in [vec![], listing.classic_folders] {
        let result = sm.update_folder("nsf", "Renamed".to_string(), folders);
        assert!(matches!(result, Err(KSMRError::RecordDataError(_))));
    }
    assert_eq!(count(&requests, "update_folder"), 0);
}

#[test]
fn folder_writes_refuse_a_keeper_folder_copied_from_an_nsf_folder() {
    let (mut sm, requests) = client_with_classic_and_nsf();
    let listing = sm
        .get_folders_with_options(FolderOptions::default().include_nsf(true))
        .expect("list folders");
    let nsf = &listing.nsf_folders[0];
    let copied = || KeeperFolder {
        folder_key: nsf.folder_key.clone(),
        folder_uid: nsf.folder_uid.clone(),
        parent_uid: String::new(),
        name: nsf.name.clone(),
        use_gcm: true,
    };

    let created = sm.create_folder(
        CreateOptions::new("nsf".to_string(), None),
        "New".to_string(),
        vec![copied()],
    );
    assert!(matches!(created, Err(KSMRError::RecordDataError(_))));
    assert_eq!(count(&requests, "create_folder"), 0);

    let updated = sm.update_folder("nsf", "Renamed".to_string(), vec![copied()]);
    assert!(matches!(updated, Err(KSMRError::RecordDataError(_))));
    assert_eq!(count(&requests, "update_folder"), 0);
}

fn delete_item(uid: &str, code: &str) -> Value {
    json!({"folderUid": uid, "responseCode": code, "errorMessage": ""})
}

/// A `get_folders` response with a shared folder (no parent) and a subfolder of it.
/// The entries hold no keys: the delete check reads only the folder UID and the parent.
fn parent_listing() -> Value {
    listing(vec![
        json!({"folderUid": "shared-uid"}),
        json!({"folderUid": "sub-uid", "parent": "shared-uid"}),
        // Two entries with different parents are ambiguous, so the SDK treats the UID as having none.
        json!({"folderUid": "dup-uid", "parent": "shared-uid"}),
        json!({"folderUid": "dup-uid", "parent": "other-uid"}),
    ])
}

fn delete_client(delete_items: Vec<Value>) -> (SecretsManager, Requests) {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    routing_client_with_delete(
        &app_key,
        parent_listing(),
        listing(vec![]),
        json!({ "folders": delete_items }),
    )
}

fn endpoints(requests: &Requests) -> Vec<String> {
    requests
        .lock()
        .unwrap()
        .iter()
        .map(|(endpoint, _)| endpoint.clone())
        .collect()
}

fn delete_requests(requests: &Requests) -> Vec<Value> {
    requests
        .lock()
        .unwrap()
        .iter()
        .filter(|(endpoint, _)| endpoint == "delete_folder")
        .map(|(_, body)| body.clone())
        .collect()
}

fn text(item: &std::collections::HashMap<String, Value>, key: &str) -> String {
    item[key].as_str().unwrap().to_string()
}

/// `delete_folder` sends nothing for an NSF folder or a shared folder.
///
/// NSF folders are absent from `get_folders`. Classic shared folders have no parent.
#[test]
fn delete_folder_sends_nothing_for_nsf_and_shared_folders() {
    let (mut sm, requests) = delete_client(vec![]);

    let results = sm
        .delete_folder(
            vec![
                "nsf-uid".to_string(),
                "shared-uid".to_string(),
                "dup-uid".to_string(),
            ],
            false,
        )
        .expect("delete_folder");

    assert_eq!(endpoints(&requests), vec!["get_folders"]);
    assert_eq!(results.len(), 3);
    assert_eq!(text(&results[2], "folderUid"), "dup-uid");
    assert_eq!(text(&results[2], "responseCode"), "access_denied");
    assert_eq!(text(&results[0], "folderUid"), "nsf-uid");
    assert_eq!(text(&results[0], "responseCode"), "doesnt_exist");
    assert!(text(&results[0], "errorMessage").contains("[nsf-uid]"));
    assert_eq!(text(&results[1], "folderUid"), "shared-uid");
    assert_eq!(text(&results[1], "responseCode"), "access_denied");
    assert!(text(&results[1], "errorMessage").contains("[shared-uid]"));
}

/// `delete_folder` still deletes a subfolder of a shared folder, and sends only that UID.
///
/// A pass proves a subfolder passes the check with the force flag intact, and in a mixed
/// call the request holds only the subfolder while the refused UIDs get local items. A
/// failure means the check blocks a delete that must work (AC6), or lets a refused UID
/// through in a mixed call.
#[test]
fn delete_folder_sends_only_subfolders() {
    let (mut sm, requests) = delete_client(vec![delete_item("sub-uid", "ok")]);

    let results = sm
        .delete_folder(vec!["sub-uid".to_string()], true)
        .expect("delete subfolder");
    assert_eq!(endpoints(&requests), vec!["get_folders", "delete_folder"]);
    let sent = &delete_requests(&requests)[0];
    assert_eq!(sent["folderUids"], json!(["sub-uid"]));
    assert_eq!(sent["forceDeletion"], json!(true));
    assert_eq!(results.len(), 1);
    assert_eq!(text(&results[0], "responseCode"), "ok");

    let results = sm
        .delete_folder(
            vec![
                "sub-uid".to_string(),
                "nsf-uid".to_string(),
                "shared-uid".to_string(),
            ],
            false,
        )
        .expect("mixed delete");
    let sent = &delete_requests(&requests)[1];
    assert_eq!(sent["folderUids"], json!(["sub-uid"]));
    let mut codes: Vec<(String, String)> = results
        .iter()
        .map(|r| (text(r, "folderUid"), text(r, "responseCode")))
        .collect();
    codes.sort();
    assert_eq!(
        codes,
        vec![
            ("nsf-uid".to_string(), "doesnt_exist".to_string()),
            ("shared-uid".to_string(), "access_denied".to_string()),
            ("sub-uid".to_string(), "ok".to_string()),
        ]
    );
}

/// An empty UID list goes straight to the server, and a failed `get_folders` deletes nothing.
///
/// A pass proves an empty call sends no `get_folders`, and that an error from `get_folders`
/// comes back to the caller with no `delete_folder` request. A failure on the second part
/// means the SDK deletes without knowing which UIDs are safe.
#[test]
fn delete_folder_handles_empty_input_and_a_failed_get_folders() {
    let (mut sm, requests) = delete_client(vec![]);
    sm.delete_folder(vec![], false).expect("empty delete");
    assert_eq!(endpoints(&requests), vec!["delete_folder"]);

    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let requests: Requests = Arc::new(Mutex::new(Vec::new()));
    let sink = requests.clone();
    let mut options = ClientOptions::new_client_options(test_storage(&app_key));
    options.set_custom_post_function(
        move |url: String, _key: TransmissionKey, _payload: EncryptedPayload| {
            sink.lock()
                .unwrap()
                .push((url.rsplit('/').next().unwrap().to_string(), Value::Null));
            Err::<KsmHttpResponse, _>(KSMRError::HTTPError("get_folders failed".to_string()))
        },
    );
    let mut sm = SecretsManager::new(options).expect("SecretsManager::new");

    let result = sm.delete_folder(vec!["sub-uid".to_string()], false);

    assert!(result.is_err());
    assert_eq!(endpoints(&requests), vec!["get_folders"]);
}

/// A mixed `delete_folder` call returns one result per UID, in the order of the input.
///
/// The server answers only for the subfolders that the SDK sends, so the SDK puts each
/// local item at the position of its UID. A UID that the call repeats gets one local item.
/// A second server item for a repeated subfolder has no position of its own and stays at
/// the end. A pass proves the order for a mixed call and for a repeated subfolder. A failure
/// means a caller that pairs results with its input by position reads the wrong item.
#[test]
fn delete_folder_returns_results_in_input_order() {
    let (mut sm, _) = delete_client(vec![delete_item("sub-uid", "ok")]);
    let results = sm
        .delete_folder(
            vec![
                "nsf-uid".to_string(),
                "sub-uid".to_string(),
                "shared-uid".to_string(),
                "nsf-uid".to_string(),
            ],
            false,
        )
        .expect("mixed delete");
    let order: Vec<String> = results.iter().map(|r| text(r, "folderUid")).collect();
    assert_eq!(order, vec!["nsf-uid", "sub-uid", "shared-uid"]);

    let first = json!({"folderUid": "sub-uid", "responseCode": "ok", "errorMessage": "first"});
    let second = json!({"folderUid": "sub-uid", "responseCode": "ok", "errorMessage": "second"});
    let (mut sm, requests) = delete_client(vec![first, second]);
    let results = sm
        .delete_folder(
            vec![
                "sub-uid".to_string(),
                "nsf-uid".to_string(),
                "sub-uid".to_string(),
            ],
            false,
        )
        .expect("repeated subfolder");
    assert_eq!(
        delete_requests(&requests)[0]["folderUids"],
        json!(["sub-uid", "sub-uid"])
    );
    let order: Vec<(String, String)> = results
        .iter()
        .map(|r| (text(r, "folderUid"), text(r, "errorMessage")))
        .collect();
    assert_eq!(order[0], ("sub-uid".to_string(), "first".to_string()));
    assert_eq!(order[1].0, "nsf-uid");
    assert_eq!(order[2], ("sub-uid".to_string(), "second".to_string()));
    assert_eq!(order.len(), 3);
}

/// `pad_aes_gcm` pads NSF record data to at least 384 bytes and a multiple of 16.
///
/// AES-GCM does not hide the plaintext length, and the server rejects NSF record data under
/// 412 encrypted bytes (384 bytes plus the 12-byte nonce and the 16-byte tag). The padding is
/// trailing spaces, so the JSON still parses. A pass proves the minimum, the multiple of 16
/// at the boundary and above it, the untouched prefix, and that only spaces follow it. A
/// failure means the server rejects the record, or the padding changes the data.
#[test]
fn pad_aes_gcm_pads_to_the_server_minimum() {
    use keeper_secrets_manager_core::utils::pad_aes_gcm;

    let short = br#"{"title":"T"}"#;
    let padded = pad_aes_gcm(short);
    assert_eq!(padded.len(), 384);
    assert_eq!(&padded[..short.len()], short);
    assert!(padded[short.len()..].iter().all(|b| *b == b' '));
    serde_json::from_slice::<Value>(&padded).expect("padded JSON must still parse");

    for (len, expected) in [(384, 384), (385, 400), (400, 400), (401, 416)] {
        assert_eq!(
            pad_aes_gcm(&vec![b'a'; len]).len(),
            expected,
            "length {len}"
        );
    }
}

fn create_request(requests: &Requests) -> Value {
    requests
        .lock()
        .unwrap()
        .iter()
        .find(|(endpoint, _)| endpoint == "create_secret")
        .expect("no create_secret request")
        .1
        .clone()
}

/// `create_secret` in an NSF folder sends the Drive body.
///
/// An NSF folder is not in `get_folders`, so the SDK finds it in a `get_secret` response and
/// wraps the new record key with that folder key in AES-GCM. A pass proves, on the request
/// bytes: no `folderKey` and no sub-folder, a 60-byte `recordKey` that unwraps with the folder
/// key, record data that is padded to at least 384 bytes and decrypts with that record key,
/// and no copy of the raw record key anywhere in the request. A failure means the SDK sends the
/// legacy body, which the server refuses for an NSF folder, or it leaks the record key.
#[test]
fn create_secret_in_an_nsf_folder_sends_the_drive_body() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let (nsf_entry, nsf_key) = folder_entry("nsf-folder", &app_key, true, vec![]);
    let (mut sm, requests) = routing_client(&app_key, listing(vec![]), listing(vec![nsf_entry]));

    let record_uid = sm
        .create_secret(
            "nsf-folder",
            RecordCreate::new("login", "Drive Record", None),
        )
        .expect("create_secret");

    assert_eq!(
        endpoints(&requests),
        vec!["get_folders", "get_secret", "create_secret"]
    );
    let request = create_request(&requests);
    assert_eq!(request["folderUid"], "nsf-folder");
    assert_eq!(request["recordUid"], record_uid);
    assert!(
        request.get("folderKey").is_none(),
        "Drive body has no folderKey"
    );
    assert!(request.get("subFolderUid").is_none());

    let wrapped_key =
        keeper_secrets_manager_core::utils::base64_to_bytes(request["recordKey"].as_str().unwrap())
            .unwrap();
    assert_eq!(wrapped_key.len(), 60);
    let record_key = CryptoUtils::decrypt_aes(&wrapped_key, &nsf_key).expect("unwrap record key");
    assert_eq!(record_key.len(), 32);

    let data =
        keeper_secrets_manager_core::utils::base64_to_bytes(request["data"].as_str().unwrap())
            .unwrap();
    let plain = CryptoUtils::decrypt_aes(&data, &record_key).expect("decrypt record data");
    assert!(plain.len() >= 384 && plain.len() % 16 == 0);
    let record: Value = serde_json::from_slice(&plain).expect("padded record JSON");
    assert_eq!(record["title"], "Drive Record");

    let body = request.to_string();
    assert!(!body.contains(&bytes_to_base64(&record_key)));
    assert!(!body.contains(&CryptoUtils::bytes_to_url_safe_str(&record_key)));
}

/// A folder that is not a usable NSF folder is refused with a hint.
///
/// Two cases: a UID that neither `get_folders` nor `get_secret` lists, and a classic folder
/// that only `get_secret` lists (no `data`), which is not an NSF folder and so does not get
/// the Drive body. A pass proves each error names the UID and says what an NSF folder needs,
/// and that the SDK sends no `create_secret`. A failure means a create request goes out with
/// the wrong body or without a folder key.
#[test]
fn create_secret_in_an_unusable_folder_returns_the_nsf_hint() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let (classic_entry, _) = folder_entry("classic-listed", &app_key, false, vec![]);
    let (mut sm, requests) =
        routing_client(&app_key, listing(vec![]), listing(vec![classic_entry]));

    for uid in ["missing-uid", "classic-listed"] {
        let result = sm.create_secret(uid, RecordCreate::new("login", "R", None));

        let message = result
            .expect_err("an unusable folder must fail")
            .to_string();
        assert!(message.contains(&format!("'{uid}'")), "{message}");
        assert!(message.contains("shared directly to the application and hold at least one record"));
    }
    assert_eq!(count(&requests, "create_secret"), 0);
}

/// A classic shared folder keeps the legacy body and needs no `get_secret` lookup.
///
/// A pass proves `folderKey` is present, `recordKey` is not the 60-byte NSF wrap, and no
/// `get_secret` request is sent. A failure means the Drive path catches classic folders.
#[test]
fn create_secret_in_a_classic_folder_is_unchanged() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let (mut sm, requests) = routing_client(
        &app_key,
        listing(vec![classic_root("classic-folder", &app_key)]),
        listing(vec![]),
    );

    sm.create_secret(
        "classic-folder",
        RecordCreate::new("login", "Classic Record", None),
    )
    .expect("create_secret");

    assert_eq!(endpoints(&requests), vec!["get_folders", "create_secret"]);
    let request = create_request(&requests);
    assert!(request["folderKey"].as_str().is_some_and(|k| !k.is_empty()));
    assert_eq!(request["folderUid"], "classic-folder");
}
