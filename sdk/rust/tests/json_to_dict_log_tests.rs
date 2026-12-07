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

// This test binary installs one logger. Each test captures logs on its own thread.

use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
use keeper_secrets_manager_core::crypto::CryptoUtils;
use keeper_secrets_manager_core::dto::KsmHttpResponse;
use keeper_secrets_manager_core::storage::InMemoryKeyValueStorage;
use keeper_secrets_manager_core::utils::{bytes_to_base64, json_to_dict};
use log::{Level, LevelFilter, Log, Metadata, Record};
use serde_json::{json, Value};
use std::cell::RefCell;
use std::sync::Once;

type LogLines = Vec<(Level, String)>;

thread_local! {
    static CAPTURED: RefCell<Option<LogLines>> = const { RefCell::new(None) };
}

static INSTALL_LOGGER: Once = Once::new();
static LOGGER: CaptureLogger = CaptureLogger;

struct CaptureLogger;

impl Log for CaptureLogger {
    fn enabled(&self, _: &Metadata) -> bool {
        true
    }
    fn log(&self, record: &Record) {
        let _ = CAPTURED.try_with(|captured| {
            if let Some(lines) = captured.borrow_mut().as_mut() {
                lines.push((record.level(), record.args().to_string()));
            }
        });
    }
    fn flush(&self) {}
}

fn capture_logs<T>(run: impl FnOnce() -> T) -> (T, LogLines) {
    INSTALL_LOGGER.call_once(|| {
        log::set_logger(&LOGGER).unwrap();
        log::set_max_level(LevelFilter::Trace);
    });
    CAPTURED.with_borrow_mut(|captured| *captured = Some(Vec::new()));
    let result = run();
    (result, CAPTURED.with(RefCell::take).unwrap())
}

#[test]
fn json_to_dict_does_not_log_the_decoded_value() {
    let marker = "S3cr3t-Pa55w0rd!";
    let (result, lines) = capture_logs(|| json_to_dict(&json!(marker).to_string()));

    assert!(result.is_none());
    assert!(
        lines.iter().any(|(level, _)| *level == Level::Warn),
        "Expected a JSON decode warning."
    );
    assert!(
        !lines.iter().any(|(_, line)| line.contains(marker)),
        "The log contains a record value."
    );
}

fn encrypt(data: &[u8], key: &[u8]) -> String {
    bytes_to_base64(&CryptoUtils::encrypt_aes_gcm(data, key, None).unwrap())
}

fn record(uid: &str, data: &str, key: &[u8]) -> Value {
    json!({"recordUid": uid, "data": encrypt(data.as_bytes(), key)})
}

fn mock_client(app_key: &[u8], response: Value) -> SecretsManager {
    let private_key = CryptoUtils::generate_private_key_der().unwrap();
    let config = json!({
        "appKey": bytes_to_base64(app_key),
        "clientId": "TEST_CLIENT_ID",
        "hostname": "vault.example.invalid",
        "privateKey": bytes_to_base64(&private_key),
        "serverPublicKeyId": "10"
    });
    let storage = InMemoryKeyValueStorage::new_config_storage(Some(config.to_string())).unwrap();
    let mut options = ClientOptions::new_client_options(storage);
    let response = response.to_string();
    options.set_custom_post_function(move |_, key, _| {
        Ok(KsmHttpResponse {
            status_code: 200,
            data: CryptoUtils::encrypt_aes_gcm(response.as_bytes(), &key.key, None)?,
            http_response: None,
        })
    });
    SecretsManager::new(options).unwrap()
}

#[test]
fn get_secrets_skips_invalid_records_without_logging_record_data() {
    let app_key = CryptoUtils::generate_encryption_key_bytes();
    let folder_key = CryptoUtils::generate_encryption_key_bytes();
    let record_key = CryptoUtils::generate_encryption_key_bytes();
    let wrapped_record_key = encrypt(&record_key, &folder_key);
    let folder_record = |uid: &str, data: &str| {
        let mut entry = record(uid, data, &record_key);
        entry["recordKey"] = json!(wrapped_record_key);
        entry
    };

    let valid_data = r#"{"type":"login","title":"Test record","fields":[]}"#;
    let invalid_json = "test-standalone-record-data";
    let record_value = "test-folder-record-value";
    let attachment_url = "https://file.example.invalid/test?ref=sample";
    let mut invalid_folder_record =
        folder_record("folder-invalid", &json!(record_value).to_string());
    invalid_folder_record["files"] = json!([{"fileUid": "test-file", "url": attachment_url}]);

    let response = json!({
        "records": [
            record("standalone-first", valid_data, &app_key),
            record("standalone-invalid", invalid_json, &app_key),
            record("standalone-last", valid_data, &app_key)
        ],
        "folders": [{
            "folderUid": "test-folder",
            "folderKey": encrypt(&folder_key, &app_key),
            "records": [
                folder_record("folder-first", valid_data),
                invalid_folder_record,
                folder_record("folder-last", valid_data)
            ]
        }]
    });
    let mut client = mock_client(&app_key, response);
    let (records, lines) = capture_logs(|| client.get_secrets(Vec::new()).unwrap());

    let uids: Vec<&str> = records.iter().map(|record| record.uid.as_str()).collect();
    assert_eq!(
        uids,
        [
            "standalone-first",
            "standalone-last",
            "folder-first",
            "folder-last"
        ]
    );
    for uid in ["standalone-invalid", "folder-invalid"] {
        assert!(
            lines.iter().any(|(_, line)| line.contains(uid)),
            "The log does not contain the skipped record UID: {uid}."
        );
    }
    for data in [invalid_json, record_value, attachment_url] {
        assert!(
            !lines.iter().any(|(_, line)| line.contains(data)),
            "The log contains record data."
        );
    }
}
