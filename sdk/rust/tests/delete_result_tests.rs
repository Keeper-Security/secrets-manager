//! delete_secret and delete_folder report one result per UID and log each failed item.
//! The tests drive the real SDK code with a mocked HTTP transport.

use keeper_secrets_manager_core::config_keys::ConfigKeys;
use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
use keeper_secrets_manager_core::crypto::CryptoUtils;
use keeper_secrets_manager_core::custom_error::KSMRError;
use keeper_secrets_manager_core::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
use keeper_secrets_manager_core::enums::KvStoreType;
use keeper_secrets_manager_core::storage::{InMemoryKeyValueStorage, KeyValueStorage};
use keeper_secrets_manager_core::utils::bytes_to_base64;
use serde_json::{json, Value};
use std::sync::{Mutex, Once};

fn test_storage() -> KvStoreType {
    let mut kv_store = KvStoreType::InMemory(InMemoryKeyValueStorage::new(None).unwrap());
    let private_key = CryptoUtils::generate_private_key_ecc().unwrap();
    let private_key_der = CryptoUtils::generate_private_key_der().unwrap();
    let public_key = CryptoUtils::public_key_ecc(&private_key);
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    kv_store
        .set(ConfigKeys::KeyClientId, "TEST_CLIENT_ID".to_string())
        .unwrap();
    kv_store
        .set(ConfigKeys::KeyAppKey, bytes_to_base64(&app_key))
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

fn client_answering(response: Value) -> SecretsManager {
    let body = response.to_string();
    let mut options = ClientOptions::new_client_options(test_storage());
    options.set_custom_post_function(
        move |_url: String, key: TransmissionKey, _payload: EncryptedPayload| {
            Ok::<_, KSMRError>(KsmHttpResponse {
                status_code: 200,
                data: CryptoUtils::encrypt_aes_gcm(body.as_bytes(), &key.key, None)?,
                http_response: None,
            })
        },
    );
    SecretsManager::new(options).expect("SecretsManager::new")
}

/// delete_folder first sends get_folders and sends only the UIDs listed there with a
/// parent, so this mock lists each UID as a subfolder and answers the delete with `response`.
fn folder_client_answering(subfolders: &[&str], response: Value) -> SecretsManager {
    let listing = json!({
        "folders": subfolders
            .iter()
            .map(|uid| json!({ "folderUid": uid, "parent": "test-shared-folder" }))
            .collect::<Vec<_>>()
    })
    .to_string();
    let body = response.to_string();
    let mut options = ClientOptions::new_client_options(test_storage());
    options.set_custom_post_function(
        move |url: String, key: TransmissionKey, _payload: EncryptedPayload| {
            let reply = if url.contains("get_folders") {
                &listing
            } else {
                &body
            };
            Ok::<_, KSMRError>(KsmHttpResponse {
                status_code: 200,
                data: CryptoUtils::encrypt_aes_gcm(reply.as_bytes(), &key.key, None)?,
                http_response: None,
            })
        },
    );
    SecretsManager::new(options).expect("SecretsManager::new")
}

fn uids(list: &[&str]) -> Vec<String> {
    list.iter().map(|u| u.to_string()).collect()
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

/// Every test uses its own UIDs, so each one reads only its own lines from the shared sink.
/// The SDK also logs the request payload, which names the UIDs, so only failure lines count.
fn failure_lines(uid: &str) -> Vec<String> {
    INSTALL_LOGGER.call_once(|| {
        log::set_boxed_logger(Box::new(Capture)).unwrap();
        log::set_max_level(log::LevelFilter::Trace);
    });
    CAPTURED
        .lock()
        .unwrap()
        .iter()
        .filter(|l| l.contains("Failed to delete") && l.contains(uid))
        .cloned()
        .collect()
}

fn arm_logger() {
    let _ = failure_lines("");
}

/// A response with fewer results than UIDs sent is an error, so no UID goes unreported.
///
/// A pass proves delete_secret returns an error that holds both counts when the server
/// answers 1 result for 3 UIDs. A failure with `Ok` means the call still accepts a short
/// answer and the caller cannot tell that two records were never reported.
#[test]
fn delete_secret_errors_when_the_response_holds_fewer_results_than_uids() {
    let mut sm = client_answering(json!({
        "records": [{ "recordUid": "r-short-1", "responseCode": "ok" }]
    }));

    let err = sm
        .delete_secret(uids(&["r-short-1", "r-short-2", "r-short-3"]))
        .expect_err("a short response must be an error");

    let text = err.to_string();
    assert!(
        text.contains('3') && text.contains('1'),
        "counts missing: {}",
        text
    );
}

/// The same check for delete_folder.
///
/// A pass proves delete_folder returns an error that holds both counts when the server
/// answers an empty list for 2 UIDs. A failure with `Ok` means the short answer passes.
#[test]
fn delete_folder_errors_when_the_response_holds_fewer_results_than_uids() {
    let mut sm = folder_client_answering(&["f-short-1", "f-short-2"], json!({ "folders": [] }));

    let err = sm
        .delete_folder(uids(&["f-short-1", "f-short-2"]), false)
        .expect_err("a short response must be an error");

    let text = err.to_string();
    assert!(
        text.contains('2') && text.contains('0'),
        "counts missing: {}",
        text
    );
}

/// One result per UID comes back, failed items included, and each failure is logged with
/// its UID, response code, and error message.
///
/// A pass proves delete_secret returns both results and writes one failure line for the
/// failed UID. A failure on the log means the failure logging was removed or changed.
#[test]
fn delete_secret_returns_one_result_per_uid_and_logs_the_failed_one() {
    arm_logger();
    let mut sm = client_answering(json!({
        "records": [
            { "recordUid": "r-mix-ok", "responseCode": "ok" },
            { "recordUid": "r-mix-bad", "responseCode": "access_denied", "errorMessage": "no permission" }
        ]
    }));

    let results = sm
        .delete_secret(uids(&["r-mix-ok", "r-mix-bad"]))
        .expect("delete_secret");
    assert_eq!(results.len(), 2);

    let failures: Vec<String> = failure_lines("r-mix-bad");
    assert_eq!(failures.len(), 1, "failure lines: {:?}", failures);
    assert!(failures[0].contains("access_denied") && failures[0].contains("no permission"));
    assert!(
        failure_lines("r-mix-ok").is_empty(),
        "the ok item must log nothing"
    );
}

/// The same for delete_folder.
///
/// A pass proves delete_folder returns both results and writes one failure line for the
/// failed UID, and none for the ok UID. A failure on the log means the logging changed.
#[test]
fn delete_folder_returns_one_result_per_uid_and_logs_the_failed_one() {
    arm_logger();
    let mut sm = folder_client_answering(
        &["f-mix-ok", "f-mix-bad"],
        json!({
            "folders": [
                { "folderUid": "f-mix-ok", "responseCode": "ok" },
                { "folderUid": "f-mix-bad", "responseCode": "fail_reason", "errorMessage": "folder not empty" }
            ]
        }),
    );

    let results = sm
        .delete_folder(uids(&["f-mix-ok", "f-mix-bad"]), false)
        .expect("delete_folder");
    assert_eq!(results.len(), 2);

    let failures: Vec<String> = failure_lines("f-mix-bad");
    assert_eq!(failures.len(), 1, "failure lines: {:?}", failures);
    assert!(failures[0].contains("fail_reason") && failures[0].contains("folder not empty"));
    assert!(
        failure_lines("f-mix-ok").is_empty(),
        "the ok item must log nothing"
    );
}
