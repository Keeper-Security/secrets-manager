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

//! `get_folders` reads the name of a top-level folder encrypted with AES-GCM.
//!
//! The server sends an NSF folder name zero-padded to 255 bytes. A GCM tag can end in a
//! zero byte, so the trimmed value can be shorter than the real ciphertext.

#[cfg(test)]
mod root_folder_gcm_tests {
    use keeper_secrets_manager_core::config_keys::ConfigKeys;
    use keeper_secrets_manager_core::core::{ClientOptions, SecretsManager};
    use keeper_secrets_manager_core::crypto::CryptoUtils;
    use keeper_secrets_manager_core::custom_error::KSMRError;
    use keeper_secrets_manager_core::dto::dtos::KeeperFolder;
    use keeper_secrets_manager_core::dto::{EncryptedPayload, KsmHttpResponse, TransmissionKey};
    use keeper_secrets_manager_core::enums::KvStoreType;
    use keeper_secrets_manager_core::storage::{InMemoryKeyValueStorage, KeyValueStorage};
    use keeper_secrets_manager_core::utils::bytes_to_base64;
    use serde_json::json;

    const SERVER_PAD_LEN: usize = 255;

    fn create_test_storage(app_key_b64: String) -> Result<KvStoreType, KSMRError> {
        let mut kv_store = KvStoreType::InMemory(InMemoryKeyValueStorage::new(None)?);
        let private_key = CryptoUtils::generate_private_key_ecc()?;
        let private_key_der = CryptoUtils::generate_private_key_der()?;
        let public_key_bytes = CryptoUtils::public_key_ecc(&private_key);

        kv_store.set(ConfigKeys::KeyClientId, "TEST_CLIENT_ID".to_string())?;
        kv_store.set(ConfigKeys::KeyAppKey, app_key_b64)?;
        kv_store.set(ConfigKeys::KeyServerPublicKeyId, "10".to_string())?;
        kv_store.set(
            ConfigKeys::KeyHostname,
            "fake.keepersecurity.com".to_string(),
        )?;
        kv_store.set(ConfigKeys::KeyPrivateKey, bytes_to_base64(&private_key_der))?;
        kv_store.set(
            ConfigKeys::KeyOwnerPublicKey,
            bytes_to_base64(&public_key_bytes),
        )?;
        Ok(kv_store)
    }

    /// Runs `get_folders` against a mocked response holding one root folder per entry of
    /// `root_data` (uid `root-<index>`), plus a good CBC root `good-uid` that must always
    /// survive.
    fn get_folders_with_roots(
        root_data: Vec<Vec<u8>>,
        folder_key: &[u8],
        app_key: &[u8],
    ) -> Vec<KeeperFolder> {
        let folder_key_enc = CryptoUtils::encrypt_aes_gcm(folder_key, app_key, None).unwrap();
        let good_data = CryptoUtils::encrypt_aes_cbc(
            &json!({ "name": "Good Folder" }).to_string().into_bytes(),
            folder_key,
            None,
        )
        .unwrap();

        let mut entries = vec![json!({
            "folderUid": "good-uid",
            "folderKey": bytes_to_base64(&folder_key_enc),
            "data": bytes_to_base64(&good_data),
        })];
        for (i, data) in root_data.iter().enumerate() {
            entries.push(json!({
                "folderUid": format!("root-{i}"),
                "folderKey": bytes_to_base64(&folder_key_enc),
                "data": bytes_to_base64(data),
            }));
        }
        let folders = get_folders_from_entries(entries, app_key);
        assert!(
            folders.iter().any(|f| f.folder_uid == "good-uid"),
            "the good folder must survive whatever happens to the others"
        );
        folders
    }

    /// Runs `get_folders` against a mocked response that holds exactly `entries`.
    fn get_folders_from_entries(
        entries: Vec<serde_json::Value>,
        app_key: &[u8],
    ) -> Vec<KeeperFolder> {
        let response = json!({
            "folders": entries,
            "records": [],
            "expiresOn": 0,
            "warnings": []
        })
        .to_string()
        .into_bytes();

        let storage = create_test_storage(bytes_to_base64(app_key)).unwrap();
        let mut client_options = ClientOptions::new_client_options(storage);
        client_options.set_custom_post_function(
            move |_url: String, transmission_key: TransmissionKey, _payload: EncryptedPayload| {
                let encrypted =
                    CryptoUtils::encrypt_aes_gcm(&response, &transmission_key.key, None)?;
                Ok(KsmHttpResponse {
                    status_code: 200,
                    data: encrypted,
                    http_response: None,
                })
            },
        );
        let mut sm = SecretsManager::new(client_options).unwrap();
        sm.get_folders()
            .expect("get_folders must not return an error for a root folder it cannot read")
    }

    fn root<'a>(folders: &'a [KeeperFolder], index: usize) -> Option<&'a KeeperFolder> {
        let uid = format!("root-{index}");
        folders.iter().find(|f| f.folder_uid == uid)
    }

    /// Key for the stored GCM vectors below: bytes 0x00 to 0x1f.
    fn fixed_key() -> Vec<u8> {
        (0u8..32).collect()
    }

    /// AES-GCM values of `{"name":"<name>"}` under `fixed_key()`, produced once so the
    /// tests do not search for a nonce at run time. The tag of each ends in exactly 0, 1
    /// or 2 zero bytes.
    const GCM_NO_ZERO_TAIL: (&str, &str) = (
        "Padded Root",
        "9c35bab8eca6b6e76a978ad271c0f39e1b11a3549a7c1bd3ce965f9eedf62163053d40876c1030a45dc14696a4c80ffc9957",
    );
    const GCM_ONE_ZERO_TAIL: (&str, &str) = (
        "One Zero",
        "1b2366abaa603683ae607a59846bd8ca46ec195f3ad234667af6ad6f703af25a27e030e9bc7a162a4ebc6a26ad3700",
    );
    const GCM_TWO_ZERO_TAIL: (&str, &str) = (
        "Two Zeros",
        "4d7449127d286e0dcfc75eb52f32a7cc9256dcb40a865a8b6bcc8291fed21704722f5fcae71f0e8f7a0ad8a97f110000",
    );

    fn from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect()
    }

    fn pad_like_server(mut data: Vec<u8>) -> Vec<u8> {
        data.resize(SERVER_PAD_LEN, 0);
        data
    }

    fn keys() -> (Vec<u8>, Vec<u8>) {
        (
            CryptoUtils::generate_encryption_key_bytes(),
            CryptoUtils::generate_encryption_key_bytes(),
        )
    }

    /// AC1 and AC2. A root folder with an AES-GCM name, zero-padded to 255 bytes like the
    /// server sends it, returns that name with `use_gcm` true.
    /// Before the fix the root is read as CBC and the name is empty.
    /// A pass proves the reader tries GCM and trims the padding first, which the full
    /// 255-byte value would fail the tag check on.
    #[test]
    fn root_folder_gcm_name_padded_to_255_bytes_is_read() {
        let app_key = CryptoUtils::generate_encryption_key_bytes();
        let (name, hex) = GCM_NO_ZERO_TAIL;
        let data = pad_like_server(from_hex(hex));
        let folders = get_folders_with_roots(vec![data], &fixed_key(), &app_key);
        let f = root(&folders, 0).expect("padded GCM root must be returned");
        assert_eq!(f.name, name);
        assert!(f.use_gcm);
    }

    /// AC3. The GCM tag ends in one or two zero bytes, so trimming removes real bytes.
    /// A pass proves the reader adds zeros back one at a time until the tag authenticates.
    /// Without that retry, or with a retry of one byte, the two-zero root falls through
    /// to CBC and its name is empty.
    #[test]
    fn root_folder_gcm_tag_ending_in_one_or_two_zero_bytes_is_read() {
        let app_key = CryptoUtils::generate_encryption_key_bytes();
        for (name, hex) in [GCM_ONE_ZERO_TAIL, GCM_TWO_ZERO_TAIL] {
            let data = pad_like_server(from_hex(hex));
            let folders = get_folders_with_roots(vec![data], &fixed_key(), &app_key);
            let f = root(&folders, 0).expect("root must be returned");
            assert_eq!(f.name, name);
            assert!(f.use_gcm);
        }
    }

    /// AES-CBC value of `{"name":"Classic Root"}` under `fixed_key()` with a fixed IV,
    /// produced once. Its last ciphertext byte is zero.
    const CBC_ZERO_TAIL: &str = "000000f00000000000000000000000006781752572342eb63cd6ef436687a44de0463bf36bd1c4afd219383b98937000";

    /// AC4 and AC9. A classic CBC root whose ciphertext ends in a zero byte reads with
    /// `use_gcm` false.
    /// This passes on the unfixed code, so it is a regression guard for the new GCM-first
    /// order: it fails if the CBC fallback receives the trimmed value instead of the full
    /// one. The cipher-from-length rule is covered by
    /// `root_folder_unpadded_gcm_name_of_block_aligned_length_is_read_as_gcm`.
    #[test]
    fn root_folder_cbc_name_ending_in_zero_byte_is_read_as_cbc() {
        let app_key = CryptoUtils::generate_encryption_key_bytes();
        let folder_key = fixed_key();
        let data = from_hex(CBC_ZERO_TAIL);
        assert_eq!(data.last(), Some(&0));
        let folders = get_folders_with_roots(vec![data], &folder_key, &app_key);
        let f = root(&folders, 0).expect("CBC root must be returned");
        assert_eq!(f.name, "Classic Root");
        assert!(!f.use_gcm);
    }

    /// CBC data (16-byte IV plus one block) that decrypts under `key` to exactly `plain`.
    /// The plaintext is D(c) xor iv, so the IV is chosen to give the wanted bytes.
    fn cbc_data_decrypting_to(key: &[u8], plain: &[u8; 16]) -> Vec<u8> {
        let c = [7u8; 16];
        let probe = [vec![0u8; 16], c.to_vec()].concat();
        let d = CryptoUtils::decrypt_aes_cbc(&probe, key).expect("probe decrypt");
        let iv: Vec<u8> = d.iter().zip(plain).map(|(a, b)| a ^ b).collect();
        [iv, c.to_vec()].concat()
    }

    /// AC5 and AC10. Data that is neither GCM nor CBC returns the root with an empty name
    /// and `use_gcm` false, and the call still succeeds. The inputs are a bad pad byte,
    /// data shorter than the smallest GCM value (12-byte nonce + 16-byte tag), and all
    /// zeros (which trims to length 0). The call must not panic in `unpad_data`.
    #[test]
    fn root_folder_with_unreadable_data_has_empty_name() {
        let (app_key, folder_key) = keys();
        // AES-CBC has no authentication, so random block-aligned bytes decrypt to a random
        // last byte, and about 1 in 256 of them is a valid pad byte. This input decrypts to
        // a last byte of 0x20 under any key. That is larger than the 16-byte block size, so
        // the pad check always fails.
        let mut bad_plain = [b'a'; 16];
        bad_plain[15] = 0x20;
        let bad_pad = cbc_data_decrypting_to(&folder_key, &bad_plain);
        let inputs = vec![bad_pad, vec![1u8; 20], vec![0u8; 20]];
        let folders = get_folders_with_roots(inputs.clone(), &folder_key, &app_key);
        for i in 0..inputs.len() {
            let f = root(&folders, i).unwrap_or_else(|| panic!("input {i} must be returned"));
            assert_eq!(f.name, "", "input {i}");
            assert!(!f.use_gcm, "input {i}");
        }
    }

    /// AC8. Data that authenticates with GCM but is not JSON returns the folder with an
    /// empty name and `use_gcm` true.
    /// A pass proves a GCM success is final: the reader does not fall back to CBC or skip
    /// the folder because the plaintext is not JSON.
    #[test]
    fn root_folder_gcm_with_non_json_plaintext_has_empty_name() {
        let (app_key, folder_key) = keys();
        let data = CryptoUtils::encrypt_aes_gcm(b"not json", &folder_key, None).unwrap();
        let folders = get_folders_with_roots(vec![data], &folder_key, &app_key);
        let f = root(&folders, 0).expect("authenticated root must be returned");
        assert_eq!(f.name, "");
        assert!(f.use_gcm);
    }

    fn root_new(data: &[u8], key: &[u8], use_gcm: bool) -> Result<KeeperFolder, KSMRError> {
        let mut map = std::collections::HashMap::new();
        map.insert("folderUid".to_string(), json!("root-uid"));
        map.insert("data".to_string(), json!(bytes_to_base64(data)));
        KeeperFolder::new(&map, key.to_vec(), use_gcm)
    }

    /// The first `blocks` blocks of the CBC ciphertext of `plain`, so that the SDK's
    /// block decrypt returns `plain` itself, pad bytes included.
    fn cbc_ciphertext_of_exact_blocks(plain: &[u8], key: &[u8]) -> Vec<u8> {
        assert_eq!(plain.len() % 16, 0);
        let full = CryptoUtils::encrypt_aes_cbc(plain, key, None).unwrap();
        full[..16 + plain.len()].to_vec()
    }

    /// When the SDK cannot read a root's name, the root comes back with an empty name and
    /// its subfolders come back too. A subfolder takes its key from the list of accepted
    /// roots, so the root must stay in that list. The unrelated root is unaffected.
    #[test]
    fn root_with_unreadable_name_keeps_its_subfolders() {
        let app_key = CryptoUtils::generate_encryption_key_bytes();
        let [root_key, child_key, grand_key, other_key] =
            std::array::from_fn(|_| CryptoUtils::generate_encryption_key_bytes());
        let wrap_gcm = |k: &[u8], w: &[u8]| {
            bytes_to_base64(&CryptoUtils::encrypt_aes_gcm(k, w, None).unwrap())
        };
        let wrap_cbc = |k: &[u8], w: &[u8]| {
            bytes_to_base64(&CryptoUtils::encrypt_aes_cbc(k, w, None).unwrap())
        };
        let cbc_name = |name: &str, k: &[u8]| {
            bytes_to_base64(
                &CryptoUtils::encrypt_aes_cbc(
                    &json!({ "name": name }).to_string().into_bytes(),
                    k,
                    None,
                )
                .unwrap(),
            )
        };
        let rejected_root_data =
            bytes_to_base64(&CryptoUtils::encrypt_aes_cbc(b"[1]", &root_key, None).unwrap());
        let entries = vec![
            json!({"folderUid": "bad-root", "folderKey": wrap_gcm(&root_key, &app_key), "data": rejected_root_data}),
            json!({"folderUid": "child", "parent": "bad-root", "folderKey": wrap_cbc(&child_key, &root_key), "data": cbc_name("Child", &child_key)}),
            json!({"folderUid": "grandchild", "parent": "child", "folderKey": wrap_cbc(&grand_key, &root_key), "data": cbc_name("Grandchild", &grand_key)}),
            json!({"folderUid": "other", "folderKey": wrap_gcm(&other_key, &app_key), "data": cbc_name("Other", &other_key)}),
        ];

        let folders = get_folders_from_entries(entries, &app_key);
        let mut got: Vec<(&str, &str)> = folders
            .iter()
            .map(|f| (f.folder_uid.as_str(), f.name.as_str()))
            .collect();
        got.sort();
        assert_eq!(
            got,
            vec![
                ("bad-root", ""),
                ("child", "Child"),
                ("grandchild", "Grandchild"),
                ("other", "Other")
            ]
        );
    }

    /// For a root, the `use_gcm` argument to `KeeperFolder::new` has no effect on the
    /// cipher. The result reports the cipher that actually read the data.
    ///
    /// `Classic Root` has a 9-byte pad of 0x09, which the JSON parser accepts as
    /// whitespace, so it parses even when unpadding is skipped. `Classic Root2` has a pad
    /// of 0x08, which it does not. Both are needed. Fails on the unfixed code with
    /// `use_gcm` true for both CBC names and an empty name for the second.
    #[test]
    fn root_folder_use_gcm_argument_does_not_change_the_cipher() {
        let key = fixed_key();
        for name in ["Classic Root", "Classic Root2"] {
            let data = CryptoUtils::encrypt_aes_cbc(
                &json!({ "name": name }).to_string().into_bytes(),
                &key,
                Some(&[3u8; 16]),
            )
            .unwrap();
            for flag in [false, true] {
                let f = root_new(&data, &key, flag).unwrap();
                assert_eq!(f.name, name, "CBC root, use_gcm argument {flag}");
                assert!(!f.use_gcm, "CBC root, use_gcm argument {flag}");
            }
        }
        let (name, hex) = GCM_NO_ZERO_TAIL;
        for flag in [false, true] {
            let f = root_new(&from_hex(hex), &key, flag).unwrap();
            assert_eq!(f.name, name, "GCM root, use_gcm argument {flag}");
            assert!(f.use_gcm, "GCM root, use_gcm argument {flag}");
        }
    }

    /// A CBC root whose plaintext is not a JSON object, or has no string name, returns an
    /// empty name. This covers non-JSON text, JSON that is not an object, `{}`, and a name
    /// that is not a string. Python and JS keep a non-string name as it is, which a Rust
    /// `String` cannot hold.
    #[test]
    fn root_folder_with_cbc_name_that_is_not_readable_has_empty_name() {
        let key = fixed_key();
        for plain in ["not json", "123", "\"str\"", "[1]", "{}", "{\"name\":5}"] {
            let data = CryptoUtils::encrypt_aes_cbc(plain.as_bytes(), &key, None).unwrap();
            let f = root_new(&data, &key, false).unwrap();
            assert_eq!(f.name, "", "{plain}");
            assert!(!f.use_gcm, "{plain}");
        }
    }

    /// A pad byte of 0x11 is larger than the 16-byte block, so the pad is invalid even
    /// though it is smaller than the data length. It guards the upper bound of the pad
    /// check: with the bound at 255 this root is returned with the name `abcd`.
    #[test]
    fn root_folder_with_cbc_pad_byte_above_block_size_has_empty_name() {
        let key = fixed_key();
        let mut plain = br#"{"name":"abcd"}"#.to_vec();
        plain.extend_from_slice(&[0x11u8; 17]);
        let data = cbc_ciphertext_of_exact_blocks(&plain, &key);
        let f = root_new(&data, &key, false).unwrap();
        assert_eq!(f.name, "");
    }

    /// An AES-GCM root with no padding and a block-aligned length is read as GCM. The
    /// value is 12 + 20 + 16 = 48 bytes. Passes on the unfixed code. It fails for any
    /// rule that picks the cipher from the data length.
    #[test]
    fn root_folder_unpadded_gcm_name_of_block_aligned_length_is_read_as_gcm() {
        let key = fixed_key();
        let data = CryptoUtils::encrypt_aes_gcm(br#"{"name":"abcdefghi"}"#, &key, None).unwrap();
        assert_eq!(data.len(), 48);
        let f = root_new(&data, &key, false).unwrap();
        assert_eq!(f.name, "abcdefghi");
        assert!(f.use_gcm);
    }
}
