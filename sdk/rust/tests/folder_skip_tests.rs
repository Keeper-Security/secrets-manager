//! get_folders skips a folder it cannot read and returns the rest. The tests drive the
//! real SDK code with a mocked HTTP transport.

use keeper_secrets_manager_core::config_keys::ConfigKeys;
use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
use keeper_secrets_manager_core::crypto::CryptoUtils;
use keeper_secrets_manager_core::custom_error::KSMRError;
use keeper_secrets_manager_core::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
use keeper_secrets_manager_core::enums::KvStoreType;
use keeper_secrets_manager_core::storage::{InMemoryKeyValueStorage, KeyValueStorage};
use keeper_secrets_manager_core::utils::bytes_to_base64;
use serde_json::{json, Value};
use std::sync::{mpsc, Mutex, Once};
use std::thread;
use std::time::Duration;

const ROOT_UID: &str = "root-uid";
const CHILD_UID: &str = "child-uid";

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

fn client_listing(app_key: &[u8], folders: Vec<Value>) -> SecretsManager {
    let response = json!({
        "folders": folders,
        "records": [],
        "expiresOn": 0,
        "warnings": []
    })
    .to_string();
    let mut options = ClientOptions::new_client_options(test_storage(app_key));
    options.set_custom_post_function(
        move |_url: String, key: TransmissionKey, _payload: EncryptedPayload| {
            Ok::<_, KSMRError>(KsmHttpResponse {
                status_code: 200,
                data: CryptoUtils::encrypt_aes_gcm(response.as_bytes(), &key.key, None)?,
                http_response: None,
            })
        },
    );
    SecretsManager::new(options).expect("SecretsManager::new")
}

fn name_json(name: &str) -> Vec<u8> {
    json!({ "name": name }).to_string().into_bytes()
}

fn root_folder(app_key: &[u8], root_key: &[u8]) -> Value {
    let wrapped = CryptoUtils::encrypt_aes_gcm(root_key, app_key, None).unwrap();
    let data = CryptoUtils::encrypt_aes_cbc(&name_json("Root"), root_key, None).unwrap();
    json!({
        "folderUid": ROOT_UID,
        "folderKey": bytes_to_base64(&wrapped),
        "data": CryptoUtils::bytes_to_url_safe_str(&data),
    })
}

fn child_folder(root_key: &[u8], child_key: &[u8]) -> Value {
    let wrapped = CryptoUtils::encrypt_aes_cbc(child_key, root_key, None).unwrap();
    let data = CryptoUtils::encrypt_aes_cbc(&name_json("Child"), child_key, None).unwrap();
    json!({
        "folderUid": CHILD_UID,
        "parent": ROOT_UID,
        "folderKey": bytes_to_base64(&wrapped),
        "data": CryptoUtils::bytes_to_url_safe_str(&data),
    })
}

fn uids(sm: &mut SecretsManager) -> Vec<String> {
    sm.get_folders()
        .expect("get_folders() must not fail on a malformed entry")
        .iter()
        .map(|f| f.folder_uid.clone())
        .collect()
}

/// A folder entry without a string `folderUid` must not stop the listing.
///
/// `get_shared_folder_key` reads the UID of every entry while it walks up from a child
/// folder, so one malformed entry used to panic as soon as the listing held a child.
///
/// A pass proves both malformed entries are ignored and the root and the child come
/// back. A failure with a panic at `get_shared_folder_key` means an entry without a
/// usable `folderUid` still reaches an unwrap.
#[test]
fn entries_without_a_string_folder_uid_do_not_panic_when_a_child_exists() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let child_key = CryptoUtils::generate_encryption_key_bytes();

    let mut sm = client_listing(
        &app_key,
        vec![
            json!({ "folderKey": "AAAA" }),
            json!({ "folderUid": 5, "folderKey": "AAAA" }),
            root_folder(&app_key, &root_key),
            child_folder(&root_key, &child_key),
        ],
    );

    assert_eq!(uids(&mut sm), vec![ROOT_UID, CHILD_UID]);
}

/// A wrong-type entry, a missing key, an invalid key, and the child of a skipped root
/// are each skipped. The folders that can be read come back.
///
/// A pass proves the skip logic keeps the root and its child and drops the five bad
/// entries. A failure means a bad entry either aborts the listing or is returned.
#[test]
fn wrong_type_and_bad_key_entries_are_skipped_and_the_rest_are_returned() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let child_key = CryptoUtils::generate_encryption_key_bytes();

    let mut sm = client_listing(
        &app_key,
        vec![
            json!("not an object"),
            json!(42),
            json!({ "folderUid": "no-key-uid" }),
            json!({ "folderUid": "bad-base64-uid", "folderKey": "!!! not base64 !!!" }),
            json!({ "folderUid": "orphan-uid", "parent": "no-key-uid", "folderKey": "AAAA" }),
            root_folder(&app_key, &root_key),
            child_folder(&root_key, &child_key),
        ],
    );

    assert_eq!(uids(&mut sm), vec![ROOT_UID, CHILD_UID]);
}

#[test]
fn folder_rename_skips_unrelated_parent_cycle() {
    let [app_key, root_key, child_key, parent_key] =
        std::array::from_fn(|_| CryptoUtils::generate_encryption_key_bytes());
    let root = root_folder(&app_key, &root_key);
    let folders = client_listing(&app_key, vec![root.clone()])
        .get_folders()
        .expect("Read the initial folder list");
    assert_eq!(folders.len(), 1);

    let mut child = child_folder(&root_key, &child_key);
    child["parent"] = json!("cycle-parent");
    let mut parent = child_folder(&root_key, &parent_key);
    parent["folderUid"] = json!("cycle-parent");
    parent["parent"] = json!(CHILD_UID);

    let (sender, receiver) = mpsc::channel();
    let worker = thread::spawn(move || {
        let mut sm = client_listing(&app_key, vec![child, parent, root]);
        let result = sm.update_folder(ROOT_UID, "Renamed".to_string(), folders);
        sender.send(result).unwrap();
    });

    let result = receiver
        .recv_timeout(Duration::from_secs(5))
        .expect("The folder rename did not complete");
    worker.join().unwrap();
    assert_eq!(result.expect("Rename the folder"), "updated folder");
}

static CAPTURED: Mutex<Vec<String>> = Mutex::new(Vec::new());
static INSTALL_LOGGER: Once = Once::new();

struct Capture;

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }
    fn log(&self, record: &log::Record) {
        CAPTURED.lock().unwrap().push(record.args().to_string());
    }
    fn flush(&self) {}
}

/// The log line for a skipped folder names its UID and holds none of its key or data.
///
/// The bad entry carries a marker in the key bytes and another in the data field. A pass
/// proves a warning names `marker-uid` and neither marker, nor the key string, reaches
/// any captured log line. A failure means the skip log echoes entry content.
#[test]
fn skipped_folder_log_names_the_uid_and_holds_no_key_or_data() {
    INSTALL_LOGGER.call_once(|| {
        log::set_boxed_logger(Box::new(Capture)).unwrap();
        log::set_max_level(log::LevelFilter::Trace);
    });

    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let bad_key = bytes_to_base64(b"KEYMARKER-KEYMARKER-KEYMARKER-32");
    let bad_data = bytes_to_base64(b"DATAMARKER-DATAMARKER");

    let mut sm = client_listing(
        &app_key,
        vec![
            json!({ "folderUid": "marker-uid", "folderKey": bad_key, "data": bad_data }),
            root_folder(&app_key, &root_key),
        ],
    );

    assert_eq!(uids(&mut sm), vec![ROOT_UID]);

    let lines = CAPTURED.lock().unwrap().clone();
    assert!(
        lines.iter().any(|l| l.contains("marker-uid")),
        "no log line names the skipped folder: {:?}",
        lines
    );
    for line in &lines {
        assert!(!line.contains("KEYMARKER"), "log holds key bytes: {}", line);
        assert!(!line.contains("DATAMARKER"), "log holds data: {}", line);
        assert!(
            !line.contains(&bad_key),
            "log holds the key string: {}",
            line
        );
        assert!(
            !line.contains(&bad_data),
            "log holds the data string: {}",
            line
        );
    }
}

/// A root whose key unwraps but whose name data is unreadable (too short for an IV).
fn root_with_unreadable_name(uid: &str, app_key: &[u8], root_key: &[u8]) -> Value {
    let wrapped = CryptoUtils::encrypt_aes_gcm(root_key, app_key, None).unwrap();
    json!({
        "folderUid": uid,
        "folderKey": bytes_to_base64(&wrapped),
        "data": CryptoUtils::bytes_to_url_safe_str(&[1u8; 8]),
    })
}

/// A root with an unreadable name comes back with an empty name, and its readable
/// subfolders come back too.
///
/// The child and grandchild keys unwrap with the root key, so `get_folders` can only
/// return them when the root stays in the list of accepted folders. A pass proves the
/// root keeps its UID and key and the descendants keep their names and parents. A
/// failure means a name error removes the root, and the subtree goes with it.
#[test]
fn unreadable_root_name_keeps_the_root_and_its_subfolders() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let child_key = CryptoUtils::generate_encryption_key_bytes();
    let grandchild_key = CryptoUtils::generate_encryption_key_bytes();

    let wrapped = CryptoUtils::encrypt_aes_cbc(&grandchild_key, &root_key, None).unwrap();
    let data =
        CryptoUtils::encrypt_aes_cbc(&name_json("Grandchild"), &grandchild_key, None).unwrap();
    let grandchild = json!({
        "folderUid": "grandchild-uid",
        "parent": CHILD_UID,
        "folderKey": bytes_to_base64(&wrapped),
        "data": CryptoUtils::bytes_to_url_safe_str(&data),
    });

    let mut sm = client_listing(
        &app_key,
        vec![
            root_with_unreadable_name(ROOT_UID, &app_key, &root_key),
            child_folder(&root_key, &child_key),
            grandchild,
        ],
    );

    let folders = sm.get_folders().expect("get_folders() must not fail");
    let summary: Vec<(&str, &str, &str)> = folders
        .iter()
        .map(|f| {
            (
                f.folder_uid.as_str(),
                f.parent_uid.as_str(),
                f.name.as_str(),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            (ROOT_UID, "", ""),
            (CHILD_UID, ROOT_UID, "Child"),
            ("grandchild-uid", CHILD_UID, "Grandchild"),
        ]
    );
}

/// Log the UID once for an unreadable name. Do not log the name data.
/// A valid empty name does not get a warning.
#[test]
fn unreadable_name_is_logged_once_with_its_uid() {
    INSTALL_LOGGER.call_once(|| {
        log::set_boxed_logger(Box::new(Capture)).unwrap();
        log::set_max_level(log::LevelFilter::Trace);
    });

    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let root_key = CryptoUtils::generate_encryption_key_bytes();
    let wrapped = CryptoUtils::encrypt_aes_gcm(&root_key, &app_key, None).unwrap();
    let bad_data = bytes_to_base64(b"NAMEMARKER");
    let encrypt_name = |data: &[u8]| {
        let encrypted = CryptoUtils::encrypt_aes_cbc(data, &root_key, None).unwrap();
        CryptoUtils::bytes_to_url_safe_str(&encrypted)
    };
    let cases = [
        ("log-once-uid", bad_data.clone(), 1),
        ("missing-name-uid", encrypt_name(b"{}"), 1),
        ("non-string-name-uid", encrypt_name(br#"{"name":5}"#), 1),
        ("empty-name-uid", encrypt_name(br#"{"name":""}"#), 0),
    ];

    let mut sm = client_listing(
        &app_key,
        cases
            .iter()
            .map(|(uid, data, _)| {
                json!({
                    "folderUid": uid,
                    "folderKey": bytes_to_base64(&wrapped),
                    "data": data,
                })
            })
            .collect(),
    );

    let folders = sm.get_folders().unwrap();
    assert_eq!(folders.len(), cases.len());

    let lines = CAPTURED.lock().unwrap().clone();
    for (folder, (uid, _, count)) in folders.iter().zip(cases) {
        assert_eq!(folder.folder_uid, uid);
        assert!(folder.name.is_empty(), "expected an empty name for {uid}");
        assert_eq!(
            lines.iter().filter(|line| line.contains(uid)).count(),
            count,
            "incorrect log count for {uid}"
        );
    }
    for line in &lines {
        assert!(!line.contains("NAMEMARKER"), "log holds data: {}", line);
        assert!(
            !line.contains(&bad_data),
            "log holds the data string: {}",
            line
        );
    }
}
