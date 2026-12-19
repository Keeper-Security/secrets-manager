# Changelog

All notable changes to this project will be documented in this file.

## [Unreleased]

### Added

- **KSM-2093**: Federated (OIDC) client authentication. A configuration with `authType` `oauth` has a `clientId` and an `appKey` but no private key. The SDK never binds it and never generates keys. It sends no `publicKey`. Each request carries an OIDC token, encrypted with the request's transmission key, as `Authorization: EncryptedBearer <base64>`, and nothing is signed. Only the exact value `oauth` counts. A case or whitespace variant is an error, so the SDK never signs a request for a mistyped federated configuration. Other configurations work as before.
  - The token comes from `ClientOptions::set_oidc_token_function` (or `ClientOptionsBuilder::oidc_token_function`), else `set_oidc_token` (or `oidc_token`), else the file named by `KSM_OIDC_TOKEN_FILE`, else `KSM_OIDC_TOKEN`. Setting both options is an error. The SDK resolves the token again before every request attempt, including retries after a throttle reply or a server key rotation. A token must be a compact JWT of at most 16384 characters. The token file must be a regular file of at most 16384 bytes. The SDK follows symbolic links, and it does not block on a FIFO. If `KSM_OIDC_TOKEN_FILE` is set but the file cannot be used, the request fails and the SDK does not fall back to `KSM_OIDC_TOKEN`.
  - A rejected request returns `KSMRError::HTTPError` with the HTTP status and the server's `error` and `message`. It names the token source and adds a hint for the known causes. The token never appears in an error, in `Debug` output, or in a log at any level. `ClientOptions` now implements `Debug`, and it hides the one-time token, the OIDC token and the proxy URL.
  - A federated configuration may be read-only, for example a mounted Kubernetes Secret. The SDK writes no default `serverPublicKeyId` to it. A missing or unknown stored id uses the default in memory. If a server key rotation cannot save the new id, the SDK keeps it in memory, and logs one warning. The saved id wins again once the stored id changes.
  - `ConfigKeys::KeyAuthType` (`authType`) is a new variant of the public `ConfigKeys` enum, so a `match` on `ConfigKeys` with no wildcard arm no longer compiles. The file and in-memory storages now keep the key when they rewrite a configuration. Before, both refused a configuration that had it, as an unknown key.
  - `EncryptedPayload` has a new public field `authorization: Option<String>` and a constructor `EncryptedPayload::new_federated`. **Note**: this is a breaking change for code that builds `EncryptedPayload` with a struct literal or matches it exhaustively. Such code must add `authorization: None` to the literal, or `..` to the pattern. `EncryptedPayload::new` is unchanged. A custom post function must send `EncryptedPayload::authorization_header()` as the `Authorization` header and not build `Signature ...` from `signature`. For a federated request, `signature` holds a fixed placeholder. `caching::make_caching_post_function` already does this. `EncryptedPayload` no longer derives `Debug`. Its `Debug` output hides `authorization`.
  - A federated configuration is never written. A blank one-time token counts as no token. The `server_public_key_id` option is kept in memory, as a rotated id that could not be saved is (an option that comes with `server_public_key` is still written).
  - New items: the `oidc` module (`AUTH_TYPE_OIDC`, `ENV_OIDC_TOKEN_FILE`, `ENV_OIDC_TOKEN`, `OIDC_TOKEN_MAX_LENGTH`, `OidcTokenFunction`) and `SecretsManager::is_federated`.
  - New dependency on Unix: `libc`, to open the token file with `O_NONBLOCK`.

### Fixed

- One request now follows at most 3 server key rotations, for every configuration. Before, a configuration that could not keep the new key id, or a custom server public key (IL5), made the request retry forever.

## [18.0.1]

### Fixed

- Fix password generation for default and custom options. Use the same default special character set as the Python SDK.
- Keep support for passwords longer than 4096 characters, including passwords with exact counts.
- Use the default generation options in `Password::new` when `password_complexity` is `None`. Use all character classes when explicit complexity sets all four counts to `0`.
- Accept `lowercase` as a JSON input key for `PasswordComplexity`. JSON output still uses `lower`.
- Reject options that cannot produce a nonempty password that meets the specified counts. When the generator uses a custom special character set, it ignores duplicate characters.
- Return an error if the sum of the absolute values of the counts is more than `i32::MAX`. Also return an error if the generator cannot reserve memory for the password.
- Fix builds with default features disabled. The synchronous HTTP client remains available. The `blocking` feature still works in existing manifests.

### Changed

- The generator checks a custom special character set when it uses the set. The set must not contain ASCII letters, digits, control characters, or Unicode default ignorable characters. It can contain the ASCII space, but no other whitespace.

## [18.0.0]

### Security

- Updated `quinn-udp`, `form_urlencoded`, `pin-project-lite`, and `rustix` in `Cargo.lock`.
- **KSM-1962**: Set minimum versions for `url`, `tokio`, `rustls`, `rustls-webpki`, and `h2`. Follow the [resolver instructions](README.md#installation) before you run `cargo update` in an existing application. The minimum Rust version stays 1.87.
- **KSM-1966**: `Debug` shows only summary data for `Record`, `KeeperFile`, `KeeperFolder`, `Folder`, `SecretsManagerResponse`, `Context` and `TransmissionKey`. `Debug` omits field values for `KeeperField`, `Password` and `KeyPair`.
  - **Note**: This is a breaking change. `Record`, `SecretsManagerResponse`, `Context` and `TransmissionKey` no longer implement `Serialize` or `Deserialize`. To export record data as JSON, serialize `record.record_dict` or use `record.raw_json` directly. Do not log these fields. `Record::record_key_bytes`, `KeeperFolder::folder_key` and `TransmissionKey::key` change from `Vec<u8>` to `SecretBytes`. `Record::folder_key_bytes` changes from `Option<Vec<u8>>` to `Option<SecretBytes>`. `Folder::get_folder_key` returns `SecretBytes`. Use `.into()` to convert `Vec<u8>` to `SecretBytes`. `SecretBytes` dereferences to `&[u8]`. Use `.to_vec()` to get a `Vec<u8>`.

### Fixed

- **KSM-1779**: `CryptoUtils::generate_ecc_keys` no longer panics in about 1 call in 256. When the random value started with a zero byte, the copy into the key array failed on a length mismatch. The function now returns the same result as `generate_private_key_ecc`, and the doc comment describes a 32-byte key.
- **KSM-1063**: `get_folders` now reads a subfolder whose key is wrapped with AES-GCM (60 bytes) as well as one wrapped with AES-CBC (64 bytes). `update_folder` writes the new name in the cipher that the folder already uses.
  - **Note**: this is a breaking change. `KeeperFolder::new` takes a third argument, `use_gcm: bool`, and `KeeperFolder` has a new public field `use_gcm`. Pass `false` to keep the previous behavior (AES-CBC folder data). Code that builds `KeeperFolder` with a struct literal must set `use_gcm`.
- **KSM-1893**: `update_folder` keeps other folder data, such as the folder color, when it changes the name. It reads current folder data before it sends the update. If it cannot read the data, it returns an error without sending an update.
- The disaster recovery cache stores responses only for `get_secret` requests. A `get_folders` call no longer falls back to the cache when the network is down, and a cached response is no longer written for other endpoints.
- **KSM-1849**: `create_folder` in a classic shared folder writes AES-CBC for the folder key and the folder name, the same format as 17.4.0. Commander and earlier SDK versions can read a folder that this release creates.
- **KSM-1687**: `get_folders` now reads the name of a top-level folder that is encrypted with AES-GCM, and sets `use_gcm` to true on it. Before, the name came back empty. The server zero-pads the encrypted name, so the SDK finds the length at which the value authenticates. A top-level folder with an AES-CBC name reads as before. A top-level folder whose name cannot be read as either is returned with an empty name, so its subfolders are returned too.
- **KSM-1074**: `PamSettingsConnection` now has a `db_connection_method` field. Before, `pamSettings.connection` on a `pamDatabase` record lost `dbConnectionMethod` when read through this type, with no error. `PamSettingsConnection::new` keeps its signature. Code that builds the struct with a struct literal must set the new field.
- **KSM-1083**: `get_folders` now skips a folder that it cannot decrypt, logs the folder UID, and returns the other folders. Before, one such folder made the whole call return an error. `get_folders` also no longer panics when a folder entry has no string `folderUid` and the listing holds a child folder.
- **KSM-1623**: Fix error messages for invalid proxy URLs.
- `KeeperFolder` accepts saved JSON without `use_gcm` and defaults it to `false`.
- **KSM-1784**: `unpad_data` now returns an error when the padding length is 0 or larger than the data. Before, a padding length larger than the data made it panic, and a length of 0 passed. `get_folders` no longer panics on a folder whose name data has invalid padding. When `get_folders` cannot read a folder name (the decrypt fails, the padding length is above 16, or the name is not JSON), it returns the folder with an empty name and logs the folder UID once. The folder keeps its UID, key, and parent UID, so its readable subfolders are returned too. The docs of `decrypt_aes_cbc` now say that it returns the plaintext with the padding still on.
- **KSM-1873**: `get_secrets` now skips a record whose decrypted data is not a valid JSON object, logs the record UID, and returns the other records. Before, `Record::new_from_json` panicked on such a record, so one bad record stopped every `get_secrets` call. `new_from_json` now returns a `RecordDataError` for that record. The JSON parse warning no longer includes the record text, only the line and column of the error.
- **KSM-1089 / KSM-1129**: `delete_secret` now returns full per-item detail (`recordUid`, `responseCode`, `errorMessage`) for every UID passed in, success or failure, matching `delete_folder`'s existing shape. Previously it collapsed the response down to a comma-joined `String` of only the *successful* UIDs; a failed UID's `responseCode`/`errorMessage` were logged but not returned, so callers had no programmatic way to detect a partial-delete failure. Both `delete_secret` and `delete_folder` now return an error when the response holds fewer results than the UIDs sent.
  - **Note**: this is a breaking change. `delete_secret`'s return type changes from `Result<String, KSMRError>` to `Result<Vec<HashMap<String, Value>>, KSMRError>`. Callers that treated the return value as a joined string of successful UIDs must update to inspect the `Vec<HashMap>` instead (e.g. filter on `responseCode == "ok"` to recover the old "successful UIDs" list). The now-unused `calculate_successful_deletes` helper has been removed.
- **KSM-1956**: `PamSetting`, `PamSettingsConnection`, and `PamSettingsPortForward` now read and write the camelCase field names that the vault uses (`userRecords`, `ignoreCert`, `resizeMethod`, `colorScheme`, `portForward`, `reusePort`). Before, parsing a `pamDatabase` record dropped `userRecords`, `ignoreCert`, `resizeMethod`, `colorScheme`, `database`, and `disableCopy` with no error, and serializing wrote snake_case keys that other clients did not recognize. The types now hold every connection and port-forward field that the Java SDK holds, plus the new `SftpConnection` type. `connection` and `portForward` are now one object each, as in the Web Vault and the Java SDK. Reads still accept the one-element array form that earlier Rust SDK releases wrote, and the snake_case key names from Rust SDK 17.4.0. Writes use the object form and camelCase names. The SDK rejects arrays with more than one element for the keys it uses. Keys that the types do not model, such as `rbiSettings` and `allowKeeperDBProxy`, are kept in an `extra` field, so a typed edit does not drop them.
  - **Note**: this is a breaking change. Serialized key names change from snake_case to camelCase, and `connection` and `portForward` are written as objects, not arrays. `PamSetting.connection` and `PamSetting.port_forward` change from `Vec<T>` to `Option<T>`, and `PamSetting::new` takes `Option` arguments. `PamSettingsConnection.user_records` and `ignore_cert` become `Option` types, `PamSettingsPortForward.reuse_port` becomes `Option<bool>`, `PamSettingsPortForward.port` becomes `Option<String>`, and `color_depth` becomes `Option<ColorDepth>` so that it holds the string form that VNC uses. The structs gain public fields, so code that builds them with a struct literal must set the new fields. `PamSettingsConnection::new` and `PamSettingsPortForward::new` keep their signatures. Unset optional fields are now left out of the written JSON instead of being written as `null`, and an absent `ignoreCert` stays absent. A string field that is absent, such as `protocol` or `security`, now reads as `None`, not `Some("")`. Port values (`port` and `localPort`) read as a string or an integer and are written as a string. A port that is absent, `null`, or an empty string reads as `None` and is left out of the written JSON. An empty string for `connection`, `portForward`, or `allowSupplyHost`, which Commander writes for omitted keys, reads as absent.
  - The SDK uses `portForward` if it is an object or a one-element array. This includes `{}` and `[{}]`. The SDK uses `port_forward` only when `portForward` is absent, `null`, `""`, or `[]`.
  - `PamSetting` and `SftpConnection` also keep unmodeled keys in `extra`. In struct literals, use `UnmodeledKeys::default()` if there are no extra keys.

### Added

- **KSM-1055**: `get_folders_with_options(FolderOptions::default().include_nsf(true))` returns separate lists of classic and NSF (Keeper Drive) folders. It sends one unfiltered `get_secret` request, which is subject to the server record limit. `get_folders()` is unchanged.
- **KSM-1055**: Use `Folder::is_drive()` and `SecretsManagerResponse::is_drive_record()` to identify NSF folders and records in a secrets response.
- **KSM-1055**: `create_secret` can create a record in an NSF folder that is shared directly to the application and contains at least one record. The live folder lookup does not replace the built-in offline cache.
  - When the parent folder UID is not in the `get_folders` result, `create_secret` now sends a live `get_secret` request to look for an NSF folder before it returns an error.
- `SecretBytes` is a new public type that holds key bytes. It dereferences to `&[u8]`, and its `Debug` output hides the bytes.
- `CryptoUtils::decrypt_aes_gcm_padded` decrypts AES-GCM data that the server zero-pads, and `utils::pad_aes_gcm` pads record data to the size that the server requires for NSF records.

### Changed

- **KSM-1055**: NSF folders are read-only. Pass `classic_folders` from `get_folders_with_options` to the classic folder write methods.
- **KSM-1055**: `delete_folder` checks `get_folders` first and sends only classic subfolder UIDs. It returns `access_denied` for a classic shared root and `doesnt_exist` for an unlisted UID, including an NSF folder. If the lookup fails, the SDK deletes nothing.
- **KSM-1055**: `create_folder` always reads `get_folders` and returns an error if the parent folder is not in that list. A caller that passes a folder list now sends one extra `get_folders` request. A caller that passes an empty list sends the same requests as before. Update test code that queues mock responses for `create_folder`.

## [17.4.0]

### Security

- **KSM-1766**: Updated locked dependencies to current releases: `rustls` 0.23.46, `rustls-webpki` 0.103.16, `webpki-root-certs` 1.0.11, `quinn-proto` 0.11.19, `h2` 0.4.20, `tokio` 1.54.1, and `anyhow` 1.0.104. The `webpki-root-certs` update refreshes the bundled root certificate list. Projects with an existing `Cargo.lock` must run `cargo update` to pick up these versions.
- **KSM-1767**: Upgraded `p256` from 0.13 to 0.14 and `ecdsa` from 0.16 to 0.17. This moves `crypto-bigint` from 0.5.5 to 0.7.10 and resolves [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html). The advisory reports that some `crypto-bigint` operations meant to run in constant time can take secret-dependent branches, depending on the compiler and CPU. The fix needs the new `p256` line, so this release changes public types (see Changed). Public keys and ECDH results are identical to the previous release. ECDSA signatures are identical too, except for about 1 in 4 billion messages, where this release follows RFC 6979 exactly. Both forms are valid. Existing PKCS#8 private keys load as before.

### Changed

- **KSM-1767 (breaking)**: The `p256` and `ecdsa` types in the public API are now the `p256` 0.14 and `ecdsa` 0.17 types. This affects `CryptoUtils::generate_ecc_keys`, `generate_private_key_ecc`, `generate_new_ecc_key`, `public_key_ecc`, `sign_data`, `der_base64_private_key_to_private_key`, and `decrypt_ec`, and the `Signature<NistP256>` field and `EncryptedPayload::new` in `dto/payload.rs`. Code that names these types must depend on `p256` 0.14 and `ecdsa` 0.17. The same applies to code that uses its own `p256` or `ecdsa` traits on them, or passes its own `p256` keys to these functions.
  - Method calls on the returned keys can also need a change, even in code that does not depend on `p256` or `ecdsa`. For example, `ecdsa` 0.17 renames `VerifyingKey::to_encoded_point` to `to_sec1_point`. Code that passes the `rand` 0.8 `OsRng` to `SecretKey::random` no longer compiles. Use `SecretKey::generate()` from the `p256::elliptic_curve::Generate` trait instead.
  - To upgrade, run `cargo update`. If the lock file holds an older `ctutils`, a targeted `cargo update -p keeper-secrets-manager-core` keeps 17.3.0 and reports no error. In that case, run `cargo update -p ctutils` first.
  - `p256` 0.14 depends on `sha2` 0.11, and `sha2` 0.11.1 needs Rust 1.88. This crate keeps `rust-version` 1.87 and pins `sha2` 0.11.0 in its lockfile.
  - Projects that build with Rust 1.87 must also use `sha2` 0.11.0. The lasting fix is to set `incompatible-rust-versions = "fallback"` in the `[resolver]` table of `.cargo/config.toml`, then run `cargo update`. Edition 2024 projects get this behavior by default. Without the fallback setting, a new resolution can also select other releases that need Rust 1.88, such as `encoding_rs` 0.8.44 and the `icu_*` 2.4.0 crates. Running `cargo update sha2@0.11.1 --precise 0.11.0` is enough only when the rest of the lock file already builds with Rust 1.87. The next plain `cargo update` moves `sha2` back to 0.11.1. Setting `rust-version` alone does not change the result on edition 2021.
  - The PKCS#8 parser now rejects two malformed key forms that common key tools do not write: embedded curve parameters that name a different curve than the key algorithm, and an attributes field with a primitive tag. Some parser error messages changed, and several now include a byte offset.
- **KSM-1767**: `CryptoUtils::public_encrypt`, `encrypt_aes_gcm`, and `encrypt_aes_cbc` now return an error, instead of panicking, when the OS random number generator fails.

## [17.3.0]

### Added

- **KSM-882**: Automatic throttle retry with exponential backoff. On HTTP 403 `{"error":"throttled"}`, `post_query` now retries up to 5 times with exponentially increasing delays (11s, 22s, 44s, 88s, 176s) plus ±25% jitter, honoring `retry_after` from the response when present; returns the new `KSMRError::Throttled` once retries are exhausted. Existing key-rotation retry behavior is unchanged.
- **KSM-904**: Connect to isolated deployments whose server uses a non-standard public key that is not built into the SDK. Supply the custom key in any of three ways: an extended one-time token in the 4-segment format `<region>:clientKey:keyId:serverPublicKeyBase64`, the `serverPublicKey` config field, or programmatically with `ClientOptions::set_server_public_key()` / `set_server_public_key_id()` (programmatic values take precedence). Region keywords for isolated deployments are now recognized server identifiers. While a custom key is in use, server-pushed key-rotation hints are ignored so the custom key is preserved.
- **KSM-997 / KSM-1009**: Typed access to a record's linked PAM credentials through `Record::get_links()`, which returns `KeeperRecordLink` values; the raw `links` field remains available unchanged. Each link exposes permission flags (`allows_rotation`, `allows_connections`, `allows_port_forwards`, `allows_session_recording`, `allows_typescript_recording`, `allows_remote_browser_isolation`, `ai_enabled`, `ai_session_terminate`), credential flags (`is_admin_user`, `is_launch_credential`, `is_iam_user`, `belongs_to`, `no_update_services`, `rotates_on_termination`), and structured settings (`get_allowed_settings`, `get_rotation_settings`, `get_meta_data`, `get_ai_settings_data`, `get_jit_settings_data`, `get_link_data`). Encrypted AI/JIT settings are decrypted with the record key, and the complete original payload is preserved so fields newer than this release are never dropped.
- **KSM-999**: `KeeperFile::save_to_file(path)` downloads (if needed) and writes a decrypted file to disk in one call; it accepts `&str`, `String`, `&Path`, or `PathBuf`.

### Fixed

- **KSM-998**: Connecting to an environment whose active server key is not the default could hang in an infinite 401 retry loop. The rotated key is now applied on retry, so the connection succeeds.

### Changed

- **KSM-999**: Read-only string parameters now accept `impl AsRef<str>` (`get_notation`, `get_notation_result`, `create_secret`, `update_folder`) and `KeeperFile::save_file` accepts `impl AsRef<Path>`; constructors accept `impl Into<String>` (`ClientOptions::new`, `RecordCreate::new`, `KeeperField::new`, `complete_transaction`). You can now pass a `&str` where a `String` was previously required; existing `String` callers compile unchanged.
- **KSM-891/892/893**: Optional functionality moved behind Cargo features: log initialization is now the `tracing-init` feature and blocking HTTP is the `blocking` feature (both still included in `default`). Building with `default-features = false` no longer pulls them in.
- **KSM-1000**: The `totp` feature can now be turned off. It was previously impossible to disable because core functionality depended on it; that dependency has been removed.

### Documentation

- **KSM-973**: `SecretsManager::new()` now documents the deferred bind contract: the one-time token is redeemed on the first network call, not in the constructor. Callers that persist config to external storage (OS keychain, AWS Secrets Manager, etc.) should call `get_secrets(vec![])` immediately after `new()` to force the bind before exporting.

## [17.2.0]

### Security

- **reqwest 0.12 → 0.13.3** (KSM-922): resolves four `rustls-webpki` advisories
  - GHSA-82J2-J2CH-GFR8 (High): certificate validation bypass
  - GHSA-PWJX-7F5V-R8JG, GHSA-XGP8-6FX6-WHRG, GHSA-965H-77QH-FMWD (Low/Medium)
- **openssl 0.10.75 → 0.10.78**: resolves four Critical CVEs
  - CVE-2026-41676, CVE-2026-41677, CVE-2026-41678, CVE-2026-41681 (CVSS 9.1-9.8)
- **TLS backend**: reqwest 0.13 switches from ring-backed rustls to `aws-lc-rs`-backed rustls, the required foundation for FIPS 140-3 compliance in the Rust SDK

### Fixed

- **KSM-886**: File downloads and thumbnail downloads crashed with "builder error" when called from inside a tokio runtime
  - Root cause: `get_file_data()` and `get_thumbnail_data()` built a new `reqwest::blocking::Client` per call inside `tokio::spawn_blocking`, which creates a nested tokio runtime conflict
  - Fix: one `reqwest::blocking::Client` is built in `SecretsManager::new()` and propagated to all `KeeperFile` instances; file operations reuse it
  - See: [reqwest#1017](https://github.com/seanmonstar/reqwest/issues/1017)
- **KSM-812**: `get_folders()` consumed `SecretsManager` by value, preventing any subsequent call on the same instance without cloning first
  - Signature changed from `self` to `&mut self` to match `get_secrets()`, `create_secret()`, and the rest of the API
  - **Note**: this is a breaking change for callers that relied on the consuming signature (e.g. via turbofish or trait bounds); the fix is to remove any `.clone()` added to work around the original bug
- **KSM-925**: Three internal callsites (`update_folder`, `create_folder`, `create_secret`) were still calling `self.clone().get_folders()` after KSM-812 fixed the signature; each clone triggered a wasted extra network round-trip on a throwaway instance. The clones are removed.
- **KSM-926**: `post_function` (every API call) and `upload_file_function` (multipart file upload) each built a new `reqwest::blocking::Client` per call, leaving the same nested-runtime panic risk under `tokio::spawn_blocking` that KSM-886 fixed for file downloads; both callsites now reuse the shared client built in `SecretsManager::new()`
- **KSM-926**: Resolved a long-standing semantic inversion of `verify_ssl_certs`: the field was assigned with two opposite conventions (constructor option vs. env var) and read with two opposite conventions (API path vs. multipart upload). The field now uniformly means "do verify", and all `danger_accept_invalid_certs` calls route through a single `skip_ssl_verify()` accessor. Net behavior change: `insecure_skip_verify=true` and `KSM_SKIP_VERIFY=true` now both correctly relax TLS verification on every HTTP path; the default (neither set) is now strict on every HTTP path
- Proxy configuration errors (malformed URL, unsupported scheme) now surface at `SecretsManager::new()` with a clear `SecretManagerCreationError` instead of silently bypassing the proxy and sending traffic direct
- Authenticated proxy URLs (`http://user:pass@host:port`) are now correctly applied when `KeeperFile` is used outside the standard `get_secrets()` fetch path (e.g. deserialized from storage)
- TLS initialisation failures now surface at `SecretsManager::new()` instead of deferring to the first API call
- **KSM-931**: `caching::caching_post_function` built a new `reqwest::blocking::Client` on every API call, leaving the same nested-runtime panic risk under `tokio::spawn_blocking` that KSM-886 / KSM-926 fixed for the standard paths
  - Fix: new `caching::make_caching_post_function(client)` factory captures a `reqwest::blocking::Client` built outside any async context and reuses it across all calls; the bare `caching_post_function` is retained for synchronous callers but its docs now warn against use under async runtimes
  - **Note**: `CustomPostFunction` is now `Arc<dyn Fn(...) + Send + Sync>` instead of a bare `fn` pointer, a minor breaking change for callers that stored the alias directly; existing `options.set_custom_post_function(my_fn)` call sites compile unchanged because bare `fn` implements `Fn + Send + Sync + 'static`
  - See: [reqwest#1017](https://github.com/seanmonstar/reqwest/issues/1017)
- **KSM-933**: `get_secrets()` was propagating `SecretsManager.verify_ssl_certs` (positive-sense: `true` = strict) directly into `KeeperFile.skip_ssl_verify` (negative-sense: `true` = skip); in strict mode, every file attachment received `skip_ssl_verify=true`, the opposite of intended. Fix: both propagation sites (standalone record path and shared folder record path) now use the `skip_ssl_verify()` accessor, which correctly returns `!verify_ssl_certs`. Currently masked by the shared `http_client` path, but would have become a silent security regression on any future refactor.
- **KSM-936**: `RecordField::new` unconditionally wrapped the supplied `Value` in a single-element array, so callers passing a `Value::Array` (the documented way to create multi-value fields like `phone` and `securityQuestion`) produced `[[obj1, obj2]]` on the wire instead of `[obj1, obj2]`. The server stored the wrong shape, causing `keeper://UID/field/phone[1]` to return "idx out of range: 1" and records to appear single-valued to all other SDKs. Fix: input arrays pass through unchanged; `null` becomes `[]`; scalars and objects are wrapped as before.
- **KSM-937**: `examples/manual_tests/06_caching_function.rs` still used the deprecated bare `caching::caching_post_function` after KSM-934 updated the module doc and README. Users copying the example into a tokio app would intermittently hit the KSM-886 panic. Updated to build one `reqwest::blocking::Client` outside any async context and pass it to `caching::make_caching_post_function(client)`. Examples README updated to match.

### Changed

- `KeeperFile::http_client` and `KeeperFile::skip_ssl_verify` are now `pub(crate)`; they are internal propagation fields and were never part of the public API contract
- `hex` crate removed; hex encoding now uses `data-encoding` (already a direct dependency); no public API change (KSM-924)

## [17.1.0]

### Added

#### Core API Methods
- **`update_secret(record)`** - Update an existing secret record
  - Encrypts and sends modified fields to the server
  - Returns `Result<(), KSMRError>`
- **`update_secret_with_transaction(record, transaction_type)`** - Transactional update for rotation workflows
  - Use `UpdateTransactionType::Rotation` for password rotation
  - Requires a follow-up `complete_transaction()` call to commit or roll back
- **`update_secret_with_options(record, update_options)`** - Update with file link removal
  - Accepts an `UpdateOptions` value to specify transaction type and links to remove
  - When `links_to_remove` is non-empty, the SDK automatically selects the correct transaction type to ensure the server honours the removal
- **`complete_transaction(record_uid, rollback)`** - Finalise or roll back a rotation transaction
  - Pass `rollback = false` to commit, `rollback = true` to abort
- **`get_secrets_by_title(title)`** - Return all records with an exact title match (`Vec<Record>`)
- **`get_secret_by_title(title)`** - Return the first record with an exact title match (`Option<Record>`)
- **`get_secrets_with_options(query_options)`** - Fetch secrets with additional request options
  - Set `QueryOptions.request_links` to retrieve GraphSync linked records; results are available on `Record.links`

#### File Operations
- **`download_file_by_title(records, title)`** - Download a file attachment by name instead of UID
  - Returns decrypted file data as `Vec<u8>`
- **`KeeperFile.get_thumbnail_data()`** - Download and decrypt a file's thumbnail
  - Returns `Option<Vec<u8>>`; `None` if no thumbnail is available

#### New Types and Fields
- **`UpdateOptions`** struct - Options for `update_secret_with_options()`
  - `transaction_type: UpdateTransactionType` (`General` or `Rotation`)
  - `links_to_remove: Vec<String>` - UIDs of file links to detach
  - Constructors: `new()`, `with_transaction_type()`, `with_links_removal()`, `default()`
- **`Record.links`** (`Vec<HashMap<String, Value>>`) - Linked records from a GraphSync response
- **`QueryOptions.request_links`** (`Option<bool>`) - Whether to request linked records; use the `QueryOptions::with_links()` constructor
- **`KeeperFile.url`** (`Option<String>`) - Explicit download URL populated from the API response
- **`KeeperFile.thumbnail_url`** (`Option<String>`) - Thumbnail download URL

#### Infrastructure
- **Proxy support** (KSM-584) - Route SDK traffic through an HTTP/HTTPS proxy
  - Configure via `ClientOptions.proxy_url` or the `HTTP_PROXY`/`HTTPS_PROXY` environment variables
  - Supports authenticated proxies: `http://user:pass@host:port`
  - Applied consistently to all HTTP paths: API calls, file uploads, file downloads, thumbnail downloads, and caching requests
  - The caching module reads the `KSM_PROXY_URL` environment variable when using `caching_post_function`
- **Caching module** - Disaster-recovery caching for offline operation
  - `caching_post_function()` is a drop-in replacement for the standard HTTP call; it automatically falls back to cached data when the server is unreachable
  - Cache location is configured via the `KSM_CACHE_DIR` environment variable
- **Custom HTTP injection** - Inject a custom HTTP handler for testing and mocking
  - Set via `ClientOptions.custom_post_function` / `ClientOptions.set_custom_post_function()`
- **Transmission public key #18** - Support for Keeper Gov Cloud Dev servers

### Changed

#### Minimum Rust Version
- **Rust 1.87 or later** is now required (previously 1.56)
  - Required for Edition 2024 dependencies and stabilised APIs used by security-patch upgrades

#### Enhanced Existing Methods
- **`KeeperFile.get_url()`** - Now checks the new `url` field before falling back to the `f` HashMap; backward compatible

### Security
- **openssl**: Updated from 0.10.68 to 0.10.75
  - Fixes RUSTSEC-2025-0022 (CVE-2025-3416): Use-After-Free in `Md::fetch` and `Cipher::fetch`
  - Severity: MEDIUM
- **ring**: Updated from 0.17.8 to 0.17.14
  - Fixes RUSTSEC-2025-0009 (CVE-2025-4432): AES panic vulnerability
  - Severity: MEDIUM

### Fixed
- **KSM-787**: `CryptoError` during offline cache fallback caused by a transmission key mismatch
  - Cached responses are now re-keyed for the current session before being returned to the caller
- **KSM-782**: Password generation ignored exact character-count mode
  - Negative values in `PasswordOptions` now correctly mean "exactly N of this character type" (e.g. `.lowercase(-8)` → exactly 8 lowercase characters)
  - In exact mode the password length is derived from the sum of the absolute values; the `length` parameter is ignored and a warning is logged
- **KSM-769**: `custom_field` notation selector searched the wrong array
  - Custom fields live in the `custom` array; the SDK was incorrectly searching `fields` for both selectors
- **KSM-735**: Notation lookup returned the wrong record when the vault contains shortcuts
  - Shortcuts produce duplicate UIDs in the secrets list; the SDK now deduplicates by preferring the original record over any shortcut
- **KSM-639**: Key rotation failed when the server returned `key_id` as a JSON number
  - Both number and string formats are now accepted
- **KSM-700**: Config files are now created with secure permissions (0600) on Unix
- **KSM-783**: SDK panicked when initialised with an empty JSON config (`{}`) and no token
  - Initialisation now returns a proper `Err` instead of panicking
- **KSM-775**: Corrupt records with bad encryption were returned with blank fields instead of being excluded
  - Corrupt records are now filtered from results; the record UID is logged for debugging
- **KSM-774**: Record and folder UIDs were missing from encryption error log messages, making failures hard to diagnose
- Resolved Clippy warnings for Rust beta compatibility
- Fixed missing `env_logger` dependency in `Cargo.toml` that caused a compilation error in `main.rs`

### Links

- [Repository](https://github.com/Keeper-Security/secrets-manager/tree/master/sdk/rust)
- [Documentation](https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/rust-sdk)
- [crates.io](https://crates.io/crates/keeper-secrets-manager-core)
