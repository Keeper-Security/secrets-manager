#[cfg(test)]
mod write_lookup_tests {
    use crate::cache::{FileCache, KSMCache, MemoryCache};
    use crate::config_keys::ConfigKeys;
    use crate::core::{ClientOptions, SecretsManager};
    use crate::crypto::CryptoUtils;
    use crate::custom_error::KSMRError;
    use crate::dto::dtos::RecordCreate;
    use crate::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
    use crate::enums::KvStoreType;
    use crate::storage::{InMemoryKeyValueStorage, KeyValueStorage};
    use crate::utils::bytes_to_base64;
    use serde_json::{json, Value};
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    const APP_KEY: [u8; 32] = [17; 32];
    const DRIVE_UID: &str = "drive-folder";
    const DRIVE_RECORD: &str = "drive-record";
    const OTHER_RECORD: &str = "other-record";

    fn client_options() -> ClientOptions {
        let mut storage = KvStoreType::InMemory(InMemoryKeyValueStorage::new(None).unwrap());
        for (key, value) in [
            (ConfigKeys::KeyClientId, "TEST_CLIENT_ID".to_string()),
            (ConfigKeys::KeyAppKey, bytes_to_base64(&APP_KEY)),
            (ConfigKeys::KeyHostname, "vault.invalid".to_string()),
            (
                ConfigKeys::KeyPrivateKey,
                bytes_to_base64(&CryptoUtils::generate_private_key_der().unwrap()),
            ),
        ] {
            storage.set(key, value).unwrap();
        }
        ClientOptions::new_client_options(storage)
    }

    fn client(with_custom_post: bool) -> SecretsManager {
        let mut options = client_options();
        if with_custom_post {
            options.set_custom_post_function(
                |_url: String, _key: TransmissionKey, _payload: EncryptedPayload| {
                    Ok::<_, crate::custom_error::KSMRError>(KsmHttpResponse {
                        status_code: 200,
                        data: Vec::new(),
                        http_response: None,
                    })
                },
            );
        }
        SecretsManager::new(options).expect("SecretsManager::new")
    }

    /// The lookup before an NSF write asks the server only for the folder that it needs.
    ///
    /// A custom post function such as the caching one stores each `get_secret` response, so a
    /// filtered response would replace the full one in its offline fallback. With a custom post
    /// function the lookup stays unfiltered. A pass proves the filter has each UID once, drops an
    /// empty UID because the server cannot take one, and is absent with a custom post function.
    #[test]
    fn write_lookup_filters_the_folder_unless_a_custom_post_function_is_set() {
        let uids = vec![
            "folder-a".to_string(),
            String::new(),
            "folder-b".to_string(),
            "folder-a".to_string(),
        ];

        let filtered = client(false).write_lookup_options(&uids);
        assert_eq!(filtered.folders_filter, vec!["folder-a", "folder-b"]);
        assert!(filtered.records_filter.is_empty());

        let unfiltered = client(true).write_lookup_options(&uids);
        assert!(unfiltered.folders_filter.is_empty());
        assert!(unfiltered.records_filter.is_empty());
    }

    fn encrypt_json(value: Value, key: &[u8]) -> Vec<u8> {
        CryptoUtils::encrypt_aes_gcm(value.to_string().as_bytes(), key, None).unwrap()
    }

    fn drive_folder(uid: &str, key: &[u8], record_uid: &str) -> Value {
        let record_key = [23; 32];
        json!({
            "folderUid": uid,
            "folderKey": bytes_to_base64(&CryptoUtils::encrypt_aes_gcm(key, &APP_KEY, None).unwrap()),
            "data": bytes_to_base64(&encrypt_json(json!({"name": "Drive folder"}), key)),
            "records": [{
                "recordUid": record_uid,
                "recordKey": bytes_to_base64(&CryptoUtils::encrypt_aes_gcm(&record_key, key, None).unwrap()),
                "data": bytes_to_base64(&encrypt_json(
                    json!({"title": "Test record", "type": "login", "fields": []}),
                    &record_key,
                )),
            }],
        })
    }

    fn check_nsf_create_preserves_cache(cache: KSMCache) {
        let drive = drive_folder(DRIVE_UID, &[19; 32], DRIVE_RECORD);
        let other = drive_folder("other-folder", &[21; 32], OTHER_RECORD);
        let all_folders = json!({"folders": [drive.clone(), other], "records": null});
        let some_folders = json!({"folders": [drive], "records": null});
        let no_folders = json!({"folders": [], "records": null});
        let target = json!([DRIVE_UID]);
        let offline = || {
            Err(KSMRError::HTTPError(
                "error sending request for url (https://vault.invalid/api/rest/sm/v1/get_secret)"
                    .to_string(),
            ))
        };
        let replies = Arc::new(Mutex::new(VecDeque::from([
            ("get_secret", Value::Null, Ok(Some(all_folders))),
            ("get_folders", Value::Null, Ok(Some(no_folders.clone()))),
            ("get_secret", target.clone(), Ok(Some(some_folders))),
            ("create_secret", Value::Null, Ok(None)),
            ("get_secret", Value::Null, offline()),
            ("get_folders", Value::Null, Ok(Some(no_folders))),
            ("get_secret", target, offline()),
        ])));

        let mut client = client(false);
        client.cache = cache;
        let pending = Arc::clone(&replies);
        client.set_default_post_for_test(Arc::new(move |url, key, payload| {
            let (endpoint, filter, reply) = pending
                .lock()
                .unwrap()
                .pop_front()
                .expect("Unexpected request");
            assert_eq!(url.rsplit('/').next(), Some(endpoint));
            let request: Value = serde_json::from_slice(&CryptoUtils::decrypt_aes(
                &payload.encrypted_payload,
                &key.key,
            )?)
            .unwrap();
            assert_eq!(request["requestedFolders"], filter);
            if endpoint == "create_secret" {
                assert_eq!(request["folderUid"], DRIVE_UID);
            }
            Ok(KsmHttpResponse {
                status_code: 200,
                data: reply?.map_or_else(Vec::new, |body| encrypt_json(body, &key.key)),
                http_response: None,
            })
        }));

        let record_uids = |client: &mut SecretsManager| {
            let mut uids: Vec<_> = client
                .get_secrets(Vec::new())
                .unwrap()
                .into_iter()
                .map(|record| record.uid)
                .collect();
            uids.sort();
            uids
        };
        assert_eq!(record_uids(&mut client), [DRIVE_RECORD, OTHER_RECORD]);
        let initial_cache = client.cache.get_cached_value().unwrap();

        let record = || RecordCreate::new("login", "New record", None);
        client.create_secret(DRIVE_UID, record()).unwrap();
        assert_eq!(record_uids(&mut client), [DRIVE_RECORD, OTHER_RECORD]);
        assert_eq!(client.cache.get_cached_value().unwrap(), initial_cache);

        assert!(client.create_secret(DRIVE_UID, record()).is_err());
        assert_eq!(client.cache.get_cached_value().unwrap(), initial_cache);
        assert!(replies.lock().unwrap().is_empty());
    }

    #[test]
    fn nsf_create_preserves_file_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cache.bin");
        check_nsf_create_preserves_cache(KSMCache::File(
            FileCache::new(path.to_str().unwrap()).unwrap(),
        ));
    }

    #[test]
    fn nsf_create_preserves_memory_cache() {
        check_nsf_create_preserves_cache(KSMCache::Memory(MemoryCache::new()));
    }

    #[test]
    fn nsf_create_refuses_marked_custom_cache_response() {
        let drive = drive_folder(DRIVE_UID, &[19; 32], DRIVE_RECORD);
        let secrets = json!({"folders": [drive], "records": null});
        let requests = Arc::new(Mutex::new(VecDeque::from([
            "get_secret",
            "get_folders",
            "get_secret",
        ])));
        let pending = Arc::clone(&requests);
        let mut options = client_options();
        options.set_custom_post_function(move |url, key, payload| {
            let endpoint = pending
                .lock()
                .unwrap()
                .pop_front()
                .expect("Unexpected request");
            assert_eq!(url.rsplit('/').next(), Some(endpoint));
            let request: Value = serde_json::from_slice(&CryptoUtils::decrypt_aes(
                &payload.encrypted_payload,
                &key.key,
            )?)
            .unwrap();
            assert!(request["requestedFolders"].is_null());
            assert!(request["requestedRecords"].is_null());
            let (body, marker) = if endpoint == "get_secret" {
                (
                    secrets.clone(),
                    Some(KsmHttpResponse::CACHED_RESPONSE_MARKER.to_string()),
                )
            } else {
                (json!({"folders": []}), None)
            };
            Ok::<_, KSMRError>(KsmHttpResponse {
                status_code: 200,
                data: encrypt_json(body, &key.key),
                http_response: marker,
            })
        });
        let mut client = SecretsManager::new(options).unwrap();
        let records = client.get_secrets(Vec::new()).unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].uid, DRIVE_RECORD);
        let result =
            client.create_secret(DRIVE_UID, RecordCreate::new("login", "New record", None));
        assert!(
            matches!(result, Err(KSMRError::HTTPError(message)) if message == "A live response is required for get_secret")
        );
        assert!(requests.lock().unwrap().is_empty());
    }
}
