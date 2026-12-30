# Changelog

## [18.0.0]

### Added
- **KSM-1054**: `create_secret` and the other record calls work in an NSF (Keeper Drive) folder that is shared directly to the application. `get_folders(include_nsf: true)` lists NSF folders, and `KeeperFolder` and `KeeperRecord` have an `is_drive` flag. `create_folder` and `update_folder` raise an error for an NSF folder and send no request. `delete_folder` sends a request only for a subfolder. It returns `access_denied` for a folder without a parent, such as a shared folder or an NSF folder, and `doesnt_exist` for a UID that `get_folders` does not list, with no request for either. `update_folder` raises for a folder without a parent.
- **KSM-1979**: The README has a new "Throttled requests" section about the automatic throttle retry. One wait is at most 220 seconds. With no `retry_after` in the reply, the 5 waits of one request total 341 to 426.25 seconds. The SDK sets no overall time limit for a call.
- **KSM-2092**: Federated (OIDC) client support. A configuration with `authType` `oauth` has no private key. Each request carries an OIDC token, encrypted with the request's transmission key, as `Authorization: EncryptedBearer <base64>`, and the SDK does not sign it. The token comes from the `oidc_token_provider:` option (called before every request attempt, including retries) or the `oidc_token:` option, else from the file named by `KSM_OIDC_TOKEN_FILE` (read before every request), else from `KSM_OIDC_TOKEN`. A token that is not a compact signed JWT of at most 16384 characters raises `OidcTokenError` before any request. A server rejection raises `OidcRequestError`, a `ServerError` that keeps the HTTP status and the server's error and message, names the token source and adds a hint for known messages. A one-time token with a federated configuration raises `ConfigurationError` before anything is written. The SDK does not write the default server key id or the `hostname:`, `server_public_key:` and `server_public_key_id:` options to a federated configuration; it keeps them in memory, and keeps a rotated server key id in memory when the configuration can't save it. `ConfigKeys::KEY_AUTH_TYPE` and `Dto::EncryptedPayload#authorization_header` are new; `CachingPostFunction` sends the new header.

### Changed
- **KSM-1224, KSM-2015**: `get_file_data(file_uid)` now returns decrypted file bytes. Pass the owner record UID as `record_uid:` to request only that record.
- **KSM-1869**: **BREAKING**: The minimum Ruby version is now 3.3. Ruby 3.1 and 3.2 are end of life. The `json` gem is now a runtime dependency at version 2.21.2 or later, which removes the older versions with published advisories and limits how much input a parse error message quotes.
- **KSM-2016**: **BREAKING**: `update_secret` no longer accepts `transaction_type:` and no longer calls `complete_transaction`. It now applies the update immediately. `update_secret_with_options` and `save_with_options` also apply updates immediately, unless the caller sets `transaction_type` in `UpdateOptions`. To stage an update, pass `transaction_type:` to `save`, or set it in `UpdateOptions` for `update_secret_with_options`. Then call `complete_transaction` to finalize or roll back the update. For example, replace `update_secret(record, transaction_type: 'rotation')` with `save(record, transaction_type: 'rotation')` and `complete_transaction(record.uid)`. `save` needs a record from `get_secrets`. `save` and `complete_transaction` do not update `record.revision`. Read the record again with `get_secrets` before the next update.
- **KSM-1992**: **BREAKING**: `CachingPostFunction` no longer caches `get_folders` replies. A `get_folders` call always goes to the network, and with the network off it raises `NetworkError`. The cache holds `get_secret` replies only, as in the Python SDK.
- **KSM-2018**: **BREAKING**: `update_secret_with_options` and `update_secret` now send the revision of the given record, not the current revision on the server. An update from an old copy of a record raises `ServerError` ("out of sync") and does not change the record. For a hash, the SDK uses its `revision` value and its `record_key` value (32 raw bytes) if they are present. It keeps the `uid`, `revision`, and `record_key` values out of the encrypted record data. Use the `record_key` of the same record from `get_secrets`. A wrong key makes the record data unreadable. `save` and `save_with_options` now also accept a hash with the `record_key` and `revision` values of a record from `get_secrets`. A revision must be an Integer of 0 or more, or a String of digits such as `"7"`. The SDK sends it as an Integer. Any other revision raises `ArgumentError` before the update. If the record has no revision (nil or 0), `update_secret` and `update_secret_with_options` send the current revision from the server. Only `update_secret` with a `KeeperRecord` sets `record.revision` to the new revision after the update. It does this only if the record on the server has the same data as the update. If it does not, read the record again with `get_secrets` before the next update. Do the same after `update_secret_with_options`, `save`, `save_with_options`, `complete_transaction`, `upload_file`, or `upload_file_from_path`. Before the update, the SDK no longer reads a record that has a record key and a revision. If the application can no longer access that record, the update raises `ServerError` (`access_denied`), not `RecordNotFoundError`.
- **KSM-2017**: **BREAKING**: `Utils.generate_password` defaults to `length: 32`, a count of `0` now excludes that group, and counts above `length` no longer raise. The default special characters change, so pass `special_characterset:` for a custom set or `length: 64` for the old default length.
- **KSM-2111**: **BREAKING**: The disk cache now uses a private directory. On Linux, macOS, and other POSIX systems, the default is `~/.ksm-ruby-cache`.
- **KSM-1350**: **BREAKING**: The disk cache uses a new format. Entries expire after 24 hours.
- **KSM-2121**: **BREAKING**: On native Windows, the disk cache is in `%USERPROFILE%\AppData\Local\ksm-ruby-cache`. Its permissions give access only to the process account and LocalSystem. On native Windows, the disk cache needs 64-bit (x64) Ruby and a local, domain, or Microsoft Entra ID user account. LocalSystem, LocalService, NetworkService, and virtual accounts get no disk cache. A `KSM_CACHE_DIR` value that is not blank turns off the disk cache on native Windows. With Bundler on Ruby 4.0, add `fiddle` to the Gemfile to use the disk cache.

### Fixed
- **KSM-2092**: One request follows the server's "use a different public key" reply at most 3 times, then raises `Error`. Earlier versions could retry forever when the server kept asking for a different key.
- **KSM-1702**: File notation (`keeper://<UID>/file/<name>`) now works on records from the server. It finds a file by its name, title or file UID. Earlier versions raised `NoMethodError`, and `try_get_notation_results` returned an empty list. With `auto_process: true` and `auto_download: true`, `get_value` now returns the file content.
- **KSM-1398**: The automatic throttle retry now also runs when the backend answers HTTP 429 with `{"error":"throttled"}`. Earlier versions retried only HTTP 403, so a 429 response raised `ThrottledError` at once with no retry.
- **KSM-1992**: With `CachingPostFunction`, an offline `get_secrets` call now returns the cached records also when the last online call was `get_folders`. Earlier versions kept one cached reply for both calls, so the offline call could return no records.
- **KSM-1848**: `create_folder` writes classic subfolders with AES-CBC for both the folder key and the folder data. Earlier SDK versions, Commander, and the Web Vault can read the new folder.
- **KSM-1062**: `get_folders` reads subfolders whose keys use AES-GCM or AES-CBC, and `update_folder` writes the new name with the folder's own cipher. Debug logs no longer include folder names.
- **KSM-1892**: `update_folder` keeps the other folder data, such as the color, when it renames a classic subfolder. It reads the folders again when the data is missing, and raises an error without sending an update if the data stays missing.
- **KSM-1686**: `get_folders` and `get_secrets` read the name of a top-level folder that is encrypted with AES-GCM, including a name that the server zero-padded to 255 bytes, and set `use_gcm` on the folder. A top-level folder with AES-CBC data reads as before.
- **KSM-1046**: `get_folders` now works as the first call on a newly bound application. After the bind reply it sends one more request, so a write right after that first call (for example `create_secret` in a classic folder) succeeds.
- **KSM-2013**: The Ruby SDK now requires `base32` (`~> 0.3`), even if you do not use TOTP. RubyGems and Bundler install it with the SDK.
- **KSM-1390**: An offline `get_secrets` call uses the cache only for the same server, client, and request. The SDK uses the cache after a connection error or a timeout before it receives an HTTP status. It also uses the cache when the proxy in `http_proxy` answers the `CONNECT` request with 502, 503, or 504. It no longer uses the cache after a TLS error, a protocol error, or another error reply from the proxy.

### Security
- **KSM-1964**: `inspect` on `SecretsManager` and on the storage classes no longer prints the application key, the private key or the proxy credentials. `SecretsManager#inspect` now shows the hostname only, and a storage object shows its class name only. Values that reach irb, test failure messages or a log line through `inspect` no longer carry key material.
- **KSM-1279**: A `proxy_url` that contains a user name and password no longer appears in `ArgumentError` messages or in the DEBUG log. The validation errors now describe the expected form, and the DEBUG line logs the scheme, host and port only.
- **KSM-1225**: The DEBUG log no longer shows keys, signatures or payload values. The payload line shows the field names and the size only. The DEBUG line for a file download no longer shows the URL query.
- **KSM-1872**: The error log for a record, file or folder that fails to decrypt now shows the UID and the exception class only. It no longer includes the exception message, which for a JSON parse error quotes part of the decrypted text.
- **KSM-1992**: The disaster-recovery cache file `ksm_cache.bin` is now created with mode 0600, and a rewrite also sets 0600 on an existing file that has a wider mode. Other accounts on the host can no longer read the file.

## [17.2.1]

### Security
- **KSM-1193**: `create_secret` now encrypts the record key to the application owner's public key before sending it, matching the other SDKs. Previously the record key was placed in the create payload without that wrap, while the same request carried the record data encrypted under it. All earlier published versions are affected: 17.0.3, 17.0.4, 17.1.0 and 17.2.0; 17.0.0-17.0.2 were never published to RubyGems. A record key cannot be changed after creation, so upgrading protects newly created records only; records created by an earlier version must be re-created to place them under a new key. `create_secret` now also raises an error when the application configuration has no owner public key, instead of continuing without the encryption step.

## [17.2.0]

### Fixed
- **KSM-1095**: `update_secret` now calls `complete_transaction` after staging the update, so changes are committed to the server rather than remaining in a staged state indefinitely; works for both `KeeperRecord` objects and plain hash inputs
- **KSM-1094**: `update_secret` no longer raises `NameError: undefined local variable 'record_uid'` when called with a `KeeperRecord` object; the revision refresh now correctly references `record.uid`
- **KSM-1096**: `download_thumbnail` no longer raises `NoMethodError` when passed a `KeeperFile` object; `KeeperFile` now exposes a `file_key` attribute and the method dispatches on type before attempting hash access
- **KSM-824**: `to_h` now always includes `custom` in the V3 API payload, even when the array is empty, matching Commander and Vault behavior
- **KSM-906**: Added IL5 region mapping (`IL5` → `il5.keepersecurity.us`) to `KEEPER_SERVERS`
- **KSM-987**: `url_safe_str_to_bytes` and `base64_to_bytes` in `Utils` now raise `Error` when passed `nil`; all Base64 decoding in `core.rb` routes through `Utils`
- **KSM-1090**: `base64` and `logger` are now declared as explicit runtime dependencies in the gemspec; Ruby 4.0 removed these from the default standard library, so any clean install on Ruby 4.0+ previously raised `LoadError` on `require 'keeper_secrets_manager'`. Also removed a dead `require 'ostruct'` from `dto.rb`.
- **KSM-1070**: Fixed silent AES-CBC fallback in `decrypt_aes_gcm`: an AES-GCM authentication-tag failure now raises `DecryptionError` immediately rather than retrying decryption as AES-CBC; tampered or wrong-key ciphertext previously could produce output without any error.
- **KSM-685**: `CreateOptions.subfolder_uid` parameter is now correctly sent to the API when creating records
- **KSM-686**: Disaster recovery caching with `CachingPostFunction` is now implemented to match other SDKs; API response caching works for both `get_secret` and `get_folders` endpoints, and unused `@cache` and `@cache_expiry` instance variables are removed from `SecretsManager`
- **KSM-696**: Config storage file is now written with `0600` permissions (owner read/write only), preventing other local users from reading stored credentials
- **KSM-734**: Fixed notation lookup to deduplicate record shortcuts via `uniq { |r| r.uid }` before the ambiguity check; preserves genuine duplicate-title detection while preventing false ambiguity errors when both an original record and its shortcut are in scope
- **KSM-1088**: `delete_secret` and `delete_folder` now log an error for each record/folder whose `responseCode` is not `"ok"`, surfacing partial-failure details that were previously silently discarded
- **KSM-1091**: Invalid `proxy_url` now raises `ArgumentError` at initialization with a descriptive message; a URL with no host previously silently bypassed the proxy, and a fully malformed URL raised `NetworkError` at request time instead
- **KSM-1098**: `get_value`, `get_totp_code`, and `download_file` in `notation_enhancements` no longer raise `NoMethodError` when passed `nil`, an empty string, or a non-String value; `parse` itself now checks `is_a?(String)` before `empty?` to avoid `NoMethodError` for non-String inputs. `notation_enhancements` is now properly required from the main entry point.
- Fixed example files to use correct SDK APIs: `09_totp.rb` corrects `Totp` to `TOTP` and `generate()` to `generate_code()`; `01_quick_start.rb` uses the `secret.login` dynamic getter instead of hash access; `10_custom_caching.rb` uses `Utils.bytes_to_base64`
- Fixed badly anchored regular expression in `test/integration/test_totp.rb` that could cause false positives in test validation

### Added
- **KSM-906**: `SecretsManager` now accepts the 4-part IL5 one-time token `IL5:clientKey:serverPublicKeyId:serverPublicKey`, registering the supplied EC P-256 server public key (keyId 20, outside the built-in 1–18 table) for ECIES transmission-key wrapping, and persists it as `serverPublicKey` in config so it survives restarts. Adds `server_public_key` / `server_public_key_id` constructor options (precedence: programmatic > token > config), a new `ConfigKeys::KEY_SERVER_PUBLIC_KEY`, malformed-OTT validation, and an actionable error when the backend rejects a configured custom key. Non-IL5 tokens are unchanged.
- **KSM-1013**: `KeeperRecordLink` (via `KeeperRecord#get_links`) wraps each raw `links` entry with never-raising typed accessors: permission booleans with an `allowedSettings` fallback (top-level wins), AES-256-GCM `get_decrypted_data`/`get_link_data`, and `meta`/`ai_settings`/`jit_settings` settings accessors. Adds a `request_links:` keyword to `get_secrets`. Purely additive; the raw `record.links` list is unchanged.
- **KSM-883**: On HTTP 403 `{"error":"throttled"}`, `post_query` now retries up to 5 times with exponentially increasing delays (11s, 22s, 44s, 88s, 176s) plus 0–25% jitter (one-sided), honoring `retry_after` from the response when present, and raises `ThrottledError` once retries are exhausted. Replaces the previous fixed 60-second sleep with no backoff, jitter, or retry cap.
- **KSM-1102**: Added `save(record, transaction_type: nil, links_to_remove: nil)` and `save_with_options(record, update_options)`: non-finalizing update aliases that use the stored record key without re-fetching and do not call `complete_transaction`
- **KSM-1101**: Added `inflate_field_value(uids, replace_fields)` and `get_inflate_ref_types(field_type)` for field-reference resolution; `addressRef` resolves to address fields, `cardRef` resolves to paymentCard/text/pinCode/address fields with recursive inflate
- **KSM-1100**: Added `get_notation_results` and `try_get_notation_results`: list-returning notation lookup that always returns `Array[String]`, returns all field values by default (no first-element shortcut), and JSON-serializes complex values
- **KSM-1099**: Added `create_secret_with_options(create_options, record_data, folders: nil)`: explicit options-based creation that accepts a pre-fetched folders list to avoid an extra `get_folders` network call; `create_secret` is unchanged
- **KSM-743**: Added transmission public key #18 for Gov Cloud Dev environment support
- **KSM-687**: Added DTO fields and PAM transaction support for complete SDK parity:
  - `links` field to `KeeperRecord` for linked records support
  - `is_editable` field to `KeeperRecord` to check edit permissions
  - `inner_folder_uid` field to `KeeperRecord` for folder location tracking
  - `thumbnail_url` and `last_modified` fields to `KeeperFile`
  - `UpdateOptions` class with `transaction_type` and `links_to_remove` support
  - `update_secret_with_options` method to support removing file links
  - `request_links` option to `QueryOptions` for fetching linked records
  - `download_thumbnail` method for downloading file thumbnails
  - `expires_on` field to `SecretsManagerResponse`
  - `complete_transaction(record_uid, rollback: false)` method for PAM rotation workflows
  - `CompleteTransactionPayload` DTO class for transaction completion
- **KSM-692**: HTTP proxy support for enterprise environments:
  - `proxy_url` initialization parameter for explicit proxy configuration
  - `HTTPS_PROXY` / `https_proxy` environment variable support (automatic detection)
  - Authenticated proxy support (username:password in URL)
  - Proxy applies to all HTTP operations (API calls, file downloads, file uploads)
- **KSM-694**: Convenience methods for improved developer experience:
  - `upload_file_from_path(owner_record_uid, file_path, file_title: nil)`: upload files directly from disk
  - `try_get_notation(notation_uri)`: error-safe notation access (returns empty array on error)
- `KeeperSecretsManager.from_config(config_base64, options = {})`: convenience method for initializing from a base64 config string; complements `from_token()` and `from_file()` and provides parity with the .NET SDK's `GetVaultConfigFromConfigString()` pattern
- `KeeperSecretsManager::CachingPostFunction`: built-in disaster recovery caching
- `KeeperSecretsManager::Cache`: file-based cache management (save, load, clear); location configurable via `KSM_CACHE_DIR` environment variable
- Development console script (`bin/console`) for interactive SDK exploration using Pry REPL

### Changed
- Documentation: Added Ruby SDK to root repository SDK comparison table
- **Test Coverage:**
  - Added 5 new integration test files (test_pam_rotation.rb, test_proxy.rb, test_pam_linked_records.rb, test_caching.rb)
  - Added 17 unit tests for caching functionality and 27 for new features (CompleteTransactionPayload, QueryOptions, proxy configuration, convenience methods)
  - Enhanced test_file_operations.rb with thumbnail download and file link removal tests
- **Mock Infrastructure:** Implemented proper AES-256-GCM encryption in `mock_helper.rb`:
  - Records now use proper AES-GCM encryption (was Base64 only)
  - Folders use correct AES-CBC encryption for data
  - Added transmission key encryption/decryption
  - Added mock endpoints for transaction completion (finalize_secret_update, rollback_secret_update)
  - Enabled complete offline testing without config.base64
- **Example Files:**
  - Added `11_pam_linked_records.rb`: PAM resources with linked credentials and transaction workflow
  - Added `12_proxy_usage.rb`: HTTP proxy configuration examples
  - Updated `06_files.rb`: added `upload_file_from_path` convenience method example
  - Updated `08_notation.rb`: added `try_get_notation` error-safe notation example
  - Removed emojis from all example files for professional appearance
- **Dependencies:** Added base32 gem to test dependencies for TOTP support

## [17.1.0]

### Changed
- **BREAKING**: Minimum Ruby version increased to 3.1.0 (from 2.6.0)
    - Users on older Ruby versions should upgrade or pin to keeper_secrets_manager <= 17.0.4

### Fixed
- ECC key generation now correctly returns 32-byte raw private keys (was returning 121-byte DER format)
- Client version now dynamically uses VERSION constant instead of hardcoded value
- Fixed Tests
- `update_secret` now correctly encrypts record data before sending to server
- `update_secret` now calls `finalize_secret_update` endpoint to persist changes
- Local record's revision number is automatically refreshed after successful update
- Consecutive updates on the same record object now work without manual refetching
- `download_file` now properly respects SSL certificate verification settings and disables CRL checking
- `upload_file` now uses correct `add_file` endpoint and includes required `ownerRecordRevision` in payload
- `create_folder` now properly encrypts folder key with AES-CBC and sets correct parent_uid (nil for root-level folders)
- Fixed AES-CBC encryption to not double-pad data (OpenSSL handles padding automatically)

## [17.0.4]

### Changed
- Maintenance release with internal improvements

## [17.0.3]

### Changed
- Cleaned up directory structure
- Removed development and debug files from distribution

## [17.0.2]

### Security
- Updated all examples to use environment variables or placeholders

## [17.0.1]

### Fixed
- Added missing files to gem package (folder_manager, notation_enhancements, totp)

## [17.0.0]

### Added
- Initial release of Keeper Secrets Manager Ruby SDK
- Ruby 2.6+ compatibility

### Security
- Zero-knowledge encryption using AES-GCM
- Secure key management
- SSL certificate verification

### Notes
- Version 17.0.0 to align with other Keeper SDKs
- No runtime dependencies (base32 is optional)

[17.2.1]: https://github.com/Keeper-Security/secrets-manager/compare/ruby-sdk-v17.2.0...ruby-sdk-v17.2.1
[17.2.0]: https://github.com/Keeper-Security/secrets-manager/compare/ruby-sdk-v17.1.0...ruby-sdk-v17.2.0
