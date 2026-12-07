#[cfg(test)]
mod write_lookup_tests {
    use crate::config_keys::ConfigKeys;
    use crate::core::{ClientOptions, SecretsManager};
    use crate::crypto::CryptoUtils;
    use crate::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
    use crate::enums::KvStoreType;
    use crate::storage::{InMemoryKeyValueStorage, KeyValueStorage};
    use crate::utils::bytes_to_base64;

    fn client(with_custom_post: bool) -> SecretsManager {
        let mut storage = KvStoreType::InMemory(InMemoryKeyValueStorage::new(None).unwrap());
        for (key, value) in [
            (ConfigKeys::KeyClientId, "TEST_CLIENT_ID".to_string()),
            (
                ConfigKeys::KeyAppKey,
                bytes_to_base64(&CryptoUtils::generate_encryption_key_bytes()),
            ),
            (
                ConfigKeys::KeyHostname,
                "fake.keepersecurity.com".to_string(),
            ),
        ] {
            storage.set(key, value).unwrap();
        }
        let mut options = ClientOptions::new_client_options(storage);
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
}
