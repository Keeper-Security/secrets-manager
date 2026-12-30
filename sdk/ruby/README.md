## Keeper Secrets Manager Ruby SDK

For more information see our official documentation page https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/ruby-sdk

# Change Log

## 18.0.0
- KSM-2092 - Added federated (OIDC) client support. A configuration with `authType` `oauth` has no private key. Each request carries an OIDC token, encrypted with the request's transmission key, as `Authorization: EncryptedBearer`, and the SDK does not sign it. The token comes from the `oidc_token_provider:` or `oidc_token:` option, or from the file named by `KSM_OIDC_TOKEN_FILE` (read before every request), or from `KSM_OIDC_TOKEN`. One request now follows at most 3 server key rotations. See "Federated (OIDC) clients" below.
- KSM-1869 - **BREAKING**: The minimum Ruby version is now 3.3. Ruby 3.1 and 3.2 are end of life. The `json` gem is now a runtime dependency at version 2.21.2 or later, which removes the older versions with published advisories and limits how much input a parse error message quotes.
- KSM-1964 - Security fix: `inspect` on `SecretsManager` and on the storage classes no longer prints the application key, the private key or the proxy credentials. `SecretsManager#inspect` now shows the hostname only, and a storage object shows its class name only. Values that reach irb, test failure messages or a log line through `inspect` no longer carry key material.
- KSM-1279 - Security fix: a `proxy_url` that contains a user name and password no longer appears in `ArgumentError` messages or in the DEBUG log. The validation errors now describe the expected form, and the DEBUG line logs the scheme, host and port only.
- KSM-1872 - Security fix: the error log for a record, file or folder that fails to decrypt now shows the UID and the exception class only. It no longer includes the exception message, which for a JSON parse error quotes part of the decrypted text.
- KSM-1054 - `create_secret` and the other record calls work in an NSF (Keeper Drive) folder that is shared directly to the application. `get_folders(include_nsf: true)` lists NSF folders, and `KeeperFolder` and `KeeperRecord` have an `is_drive` flag. `create_folder` and `update_folder` raise an error for an NSF folder and send no request. `delete_folder` sends a request only for a subfolder. It returns `access_denied` for a folder without a parent, such as a shared folder or an NSF folder, and `doesnt_exist` for a UID that `get_folders` does not list, with no request for either. `update_folder` raises for a folder without a parent.
- KSM-1848 - `create_folder` writes classic subfolders with AES-CBC for both the folder key and the folder data. Earlier SDK versions, Commander, and the Web Vault can read the new folder.
- KSM-1062 - `get_folders` reads subfolders whose keys use AES-GCM or AES-CBC, and `update_folder` writes the new name with the folder's own cipher. Debug logs no longer include folder names.
- KSM-1892 - `update_folder` keeps the other folder data, such as the color, when it renames a classic subfolder. It reads the folders again when the data is missing, and raises an error without sending an update if the data stays missing.
- KSM-1686 - `get_folders` and `get_secrets` read the name of a top-level folder that is encrypted with AES-GCM, including a name that the server zero-padded to 255 bytes, and set `use_gcm` on the folder. A top-level folder with AES-CBC data reads as before.
- KSM-1046 - `get_folders` now works as the first call on a newly bound application. After the bind reply it sends one more request, so a write right after that first call (for example `create_secret` in a classic folder) succeeds.
- KSM-2016 - **BREAKING**: `update_secret` no longer accepts `transaction_type:` and no longer calls `complete_transaction`. See [Update transactions](#update-transactions).
- KSM-2017 - **BREAKING**: `Utils.generate_password` defaults to `length: 32`, a count of `0` now excludes that group, and counts above `length` no longer raise. The default special characters change, so pass `special_characterset:` for a custom set or `length: 64` for the old default length.
- KSM-2111 - **BREAKING**: The disk cache now uses a private directory. See [Disaster recovery cache](#disaster-recovery-cache).
- KSM-1350 - **BREAKING**: The disk cache uses a new format. See [Disaster recovery cache](#disaster-recovery-cache).
- KSM-1390 - Offline `get_secrets` requires a matching cache entry. See [Disaster recovery cache](#disaster-recovery-cache).
- KSM-2121 - **BREAKING**: On native Windows, the disk cache is in a private folder in the user profile. On native Windows, a `KSM_CACHE_DIR` value that is not blank turns off the disk cache. See [Native Windows](#native-windows).
- KSM-2018 - **BREAKING**: `update_secret_with_options` and `update_secret` send the revision of the given record. An update from an old copy of a record raises `ServerError` ("out of sync"). See [Update transactions](#update-transactions).

## 17.2.1
- KSM-1193 - Security fix: `create_secret` now encrypts the record key to the application owner's public key before sending it, matching the other SDKs. Earlier versions placed the record key in the create payload without that wrap, while the same request carried the record data encrypted under it. All previously published versions are affected (17.0.3, 17.0.4, 17.1.0, 17.2.0). A record key cannot be changed after creation, so upgrading protects newly created records only; records created by an earlier version must be re-created to place them under a new key. `create_secret` now raises an error if the application configuration has no `appOwnerPublicKey`. This key is only persisted during binding, so an already-bound configuration cannot acquire it after the fact; re-bind with a fresh one-time token, or set the `KSM_APPOWNERPUBLICKEY` environment variable when using the read-only `EnvironmentStorage`.

## 17.2.0
- KSM-685 - Fixed `CreateOptions.subfolder_uid` parameter API transmission
- KSM-686 - Implemented disaster recovery caching with `CachingPostFunction`
- KSM-687 - Added missing DTO fields for complete SDK parity (links, is_editable, inner_folder_uid, thumbnail_url, last_modified, expires_on)
- KSM-1013 - Added typed linked-credential accessors (`KeeperRecordLink` via `record.get_links`) and a `request_links:` option on `get_secrets`
- KSM-692 - Added HTTP proxy support for enterprise environments
- KSM-694 - Added convenience methods (`upload_file_from_path`, `try_get_notation`)
- KSM-696 - Fixed file permissions for Ruby SDK config files
- KSM-697 - Comprehensive unit test coverage improvements (+358 tests, 63.3% coverage)
- KSM-734 - Fixed notation lookup to handle duplicate UIDs from record shortcuts
- KSM-743 - Added transmission public key #18 for Gov Cloud Dev environment support
- Added `from_config()` convenience method for base64 config initialization
- Added `update_secret_with_options()` method for removing file links
- Added `download_thumbnail()` method for file thumbnails
- Added development console (`bin/console`) for interactive SDK exploration
- Fixed example files to use correct SDK APIs
- Improved mock infrastructure with proper AES-256-GCM encryption

## 17.1.0
- **BREAKING**: Minimum Ruby version increased to 3.1.0 (from 2.6.0)
- Fixed ECC key generation to return 32-byte raw private keys
- Fixed `update_secret` to correctly encrypt and persist changes
- Fixed `download_file` SSL certificate verification
- Fixed `upload_file` to use correct endpoint
- Fixed `create_folder` encryption and parent_uid handling

For full version history, see [CHANGELOG.md](CHANGELOG.md)

# Quick Start

## Installation

```bash
gem install keeper_secrets_manager
```

## Basic Usage

```ruby
require 'keeper_secrets_manager'

# Initialize from config file
secrets_manager = KeeperSecretsManager.from_file('keeper_config.json')

# Get all secrets
records = secrets_manager.get_secrets

# Access secret fields
record = records.first
password = record.password
```

## Update transactions

`update_secret(record)` applies the update immediately. `update_secret_with_options` and `save_with_options` also apply updates immediately, unless the caller sets `transaction_type` in `UpdateOptions`. To stage an update, pass `transaction_type:` to `save`, or set it in `UpdateOptions` for `update_secret_with_options`. Then call `complete_transaction(record_uid)` to finalize the staged update, or `complete_transaction(record_uid, rollback: true)` to roll it back. The transaction type is `'general'` or `'rotation'`.

`update_secret`, `update_secret_with_options`, `save`, and `save_with_options` send the revision of the given record. An update from an old copy of a record raises `ServerError` ("out of sync") and does not change the record. If the record has no revision (nil or 0), `update_secret` and `update_secret_with_options` read the record and send its current revision. That update does not detect changes that other clients made before this read. A revision must be an Integer of 0 or more, or a String of digits such as `"7"`. Any other revision raises `ArgumentError` before the update. A hash record can have `uid`, `revision`, and `record_key` (32 raw bytes) keys. The SDK keeps these keys out of the encrypted record data. Use the `record_key` of the same record from `get_secrets`. A wrong key makes the record data unreadable. `save` and `save_with_options` need the `record_key` and `revision` keys, because they do not read the record. Without these keys, they raise an error before the update. Only `update_secret` with a `KeeperRecord` sets `record.revision` to the new revision after the update. It does this only if the record on the server has the same data as the update. If it does not, read the record again with `get_secrets` before the next update. Do the same after `update_secret_with_options`, `save`, `save_with_options`, `complete_transaction`, `upload_file`, or `upload_file_from_path`.

## Disaster recovery cache

To enable the disk cache for a bound client, set `custom_post_function`:

```ruby
secrets_manager = KeeperSecretsManager.from_file(
  'keeper_config.json',
  custom_post_function: KeeperSecretsManager::CachingPostFunction
)
```

Pass `KeeperSecretsManager::CachingPostFunction` directly, as shown. A custom wrapper that uses the old four-argument call does not use the disk cache.

The SDK tries the network first. If a connection error or timeout occurs before the SDK receives an HTTP status, it can use the last successful `get_secret` reply.
If the proxy in `http_proxy` answers the `CONNECT` request with status 502, 503, or 504, the SDK can also use the cache.
The cached reply must match the server, client, and request. Use the same filters in the same order and the same `request_links` setting.
If no valid entry matches, the SDK raises the original `NetworkError`.
The SDK does not use the cache for other HTTP errors, TLS errors, or protocol errors.

On Linux, macOS, and other POSIX systems, the default file is `~/.ksm-ruby-cache/ksm_cache.bin`.
To use a different directory, set `KSM_CACHE_DIR` to an existing directory with mode `0700`.
The process user must own the directory. Other accounts must not be able to change the path.
If a check fails, the SDK does not use the disk cache. On these systems, set `KSM_DEBUG` to see the reason on standard error.
Do not use a symbolic link as the cache directory.

A cache entry expires 24 hours after the SDK saves it.
The SDK does not use entries in the previous format or look in the previous default location.
After you upgrade, make a successful online `get_secrets` call to fill the new cache.

### Native Windows

On native Windows, the file is `%USERPROFILE%\AppData\Local\ksm-ruby-cache\ksm_cache.bin`.
The SDK gets the profile folder of the process account from Windows. It does not use environment variables for this path.
The SDK makes the folder and each cache file with the process account as owner. Only that account and LocalSystem get access.

Before each cache operation, the SDK checks each folder on the path and the cache folder. It also checks each cache file that it opens or creates.
For the folders on the path, the SDK trusts only the process account, LocalSystem, the Administrators group, and TrustedInstaller.
Other accounts must not be able to own, rename, or delete these folders, or change their access rules.
If a check fails, the SDK does not use the disk cache. Online requests continue to work.
On native Windows, `KSM_DEBUG` does not show why a check fails. It shows only errors, for example when a cache read fails or the `fiddle` gem does not load.

If the cache folder has another owner or other access rules, the SDK does not use, change, or remove it. To reset the disk cache, delete the `ksm-ruby-cache` folder. The next successful online `get_secrets` call makes the folder again.

The disk cache needs all of these:
- 64-bit (x64) Ruby. ARM64 and 32-bit Ruby do not use the disk cache.
- A local, domain, or Microsoft Entra ID user account. This includes a service or a scheduled task that runs as that user.
- A profile folder on a local NTFS drive.

The SDK does not use the disk cache on native Windows when:
- `KSM_CACHE_DIR` has a value that is not blank. A blank value has no effect.
- The process runs as LocalSystem, LocalService, or NetworkService.
- The process runs as a virtual account, such as `NT SERVICE\...` or `IIS APPPOOL\...`.
- The process runs as ContainerAdministrator or ContainerUser in a Windows container.
- The calling thread impersonates an account.
- The `fiddle` gem does not load.

Ruby 3.3, 3.4, and 4.0 include the `fiddle` gem. With Bundler on Ruby 4.0, add `fiddle` to your Gemfile:

```ruby
gem 'fiddle', platforms: :windows
```

With Bundler on Ruby 3.4 or 4.0, Ruby shows a warning if the Gemfile does not list `fiddle`. The warning can also ask you to contact the author of a gem. You do not have to: the line above stops the warning. On Ruby 4.0 without the line, the SDK does not use the disk cache. Ruby 3.3 shows no warning.

The `fiddle` gem has no prebuilt Windows version. When Bundler installs a newer `fiddle` than your Ruby includes, it builds the gem from source.
This needs the MSYS2 development tools, which the Ruby+Devkit installer of RubyInstaller includes.

The access rules prevent access by other user accounts. They do not prevent access by administrators or by accounts with backup or restore rights. They also do not prevent access by other processes of the same account. The SDK does not add per-user DPAPI encryption to the cache file.

After a restart, the SDK can use the cache only on the same computer, with the same account, profile, and SDK configuration. The cache does not protect against the loss of the computer or the profile.
Windows deletes a temporary profile, and the cache in it, when the user signs out.
With Administrator protection in Windows 11, an elevated process runs as a separate account with its own profile. It does not use the same cache as processes that are not elevated.

The release workflow publishes the gem to RubyGems only after the native Windows tests pass on the release commit.

## Linked Credentials (PAM)

PAM records can carry linked credentials. Request them with `request_links: true`, then use the typed `KeeperRecordLink` accessors returned by `record.get_links` (the raw entries remain available on `record.links`):

```ruby
records = secrets_manager.get_secrets(request_links: true)

records.each do |record|
  record.get_links.each do |link|
    puts "-> #{link.record_uid} (path: #{link.path.inspect})"

    # Permission booleans read allowedSettings when nested (e.g. on "meta" links)
    puts "  rotation allowed: #{link.allows_rotation?}"
    puts "  admin user: #{link.admin_user?}"

    # Encrypted ai_settings / jit_settings decrypt with the owning record's key
    ai = link.get_ai_settings_data(record.record_key)
    puts "  ai settings: #{ai.inspect}" if ai
  end
end
```

Accessors never raise — decode or decryption failures return `nil`/`false`.

## Proxy Support

For enterprise environments behind HTTP proxies:

```ruby
# Method 1: Explicit proxy_url parameter
secrets_manager = KeeperSecretsManager.from_file(
  'keeper_config.json',
  proxy_url: 'http://proxy.company.com:8080'
)

# Method 2: Authenticated proxy
secrets_manager = KeeperSecretsManager.from_file(
  'keeper_config.json',
  proxy_url: 'http://username:password@proxy.company.com:8080'
)

# Method 3: HTTPS_PROXY environment variable (recommended)
# export HTTPS_PROXY=http://proxy.company.com:8080
secrets_manager = KeeperSecretsManager.from_file('keeper_config.json')
# Proxy auto-detected from environment
```

See `examples/ruby/12_proxy_usage.rb` for complete examples.

## Generate a password

`KeeperSecretsManager::Utils.generate_password` returns 32 characters by default.
The default does not guarantee a character from each group.
Set a minimum count for each group that the destination requires.
Do not print or log the password.

- Set `length` to a positive integer. The password can be longer than `length` if the counts require it.
- Use a positive count to set a minimum. Omit a count or use `nil` to allow the group without a minimum.
- Use `0` to exclude a group. If you set all four counts to `0`, the generator uses all groups that contain characters.
- Use a negative count to set an exact count. If all four counts are `0` or negative and the required characters do not reach `length`, the generator uses negative counts as minimums.

The generator raises `ArgumentError` if no group can supply the remaining characters.

Use `special_characterset:` for a custom set.
The generator converts the set to UTF-8 and checks its characters only when it uses the set.
It keeps one copy of each character.
The set can contain visible non-ASCII characters and ASCII space.
The generator rejects ASCII letters and digits, control characters, Unicode default ignorable characters, and whitespace other than ASCII space.
Use a nonempty set with a nonzero special character count.

## Throttled requests

The SDK retries a Keeper API request when the server throttles it. A throttled reply has HTTP status 429 or 403. Its body has `"throttled"` in `result_code` or `error`. The SDK does not retry a throttled body with a different status.

- The SDK retries a request up to 5 times. The count is per Keeper API request, not per SDK call.
- The base waits are 11, 22, 44, 88 and 176 seconds.
- A positive `retry_after` value in the reply replaces the base wait. The SDK caps the base at 176 seconds.
- The SDK adds a random jitter of 0 to 25 percent of the base. The longest single wait is 220 seconds.
- When the reply has no positive `retry_after`, the 5 waits total 341 to 426.25 seconds.
- With `retry_after` at 176 or more on each reply, the 5 waits total 880 to 1100 seconds. One request never waits more than 1100 seconds in total.
- The SDK sets no overall time limit for a call. A call that sends more than one request can wait longer.

After the last retry, the SDK raises `KeeperSecretsManager::ThrottledError` with the message "Request throttled by Keeper backend; exhausted 5 retries".

Each retry logs a WARNING through the SDK logger: "Request throttled (attempt n/5); retrying in Xs". The message does not include the reply body. Use the `logger:` option to set the logger and the `log_level:` option to set its level. The default is `Logger::WARN` on standard output. If you do not set `log_level:`, the SDK also sets your own logger to `Logger::WARN`. A level of `Logger::ERROR` or higher hides the retry lines.

The retry covers Keeper API requests only. This includes the `add_file` request of `upload_file`. The file data upload of `upload_file` does not retry. The file downloads of `download_file` and `download_thumbnail` do not retry.

```ruby
require 'keeper_secrets_manager'
require 'logger'

secrets_manager = KeeperSecretsManager.from_file(
  'keeper_config.json',
  logger: Logger.new($stderr),
  log_level: Logger::WARN
)

begin
  records = secrets_manager.get_secrets
rescue KeeperSecretsManager::ThrottledError => e
  # All retries are used. Try again later.
  puts e.message
end
```

## Federated (OIDC) clients

A federated client has no private key. Keeper trusts tokens from one OIDC issuer, for one exact subject, instead. Examples are a GitHub Actions job or a Kubernetes ServiceAccount. The client's configuration has `"authType": "oauth"`, and each request carries a token from that issuer. Create the client in Keeper Commander with `secrets-manager client add --app <APP> --federated --oidc-issuer <ISS> --oidc-subject <SUB>`. It writes the configuration for you.

The token's audience must be `https://<Keeper host>`, for example `https://keepersecurity.com`. Supply the token in one of these ways:

- **`KSM_OIDC_TOKEN_FILE`** names a file that holds the token. The SDK reads the file before every request, so a token that is rotated in place is picked up. A Kubernetes projected ServiceAccount token is an example.
- **`KSM_OIDC_TOKEN`** holds the token itself. The SDK reads it only when `KSM_OIDC_TOKEN_FILE` is not set. If `KSM_OIDC_TOKEN_FILE` is set but the file can't be read, the SDK raises an error. It does not fall back to `KSM_OIDC_TOKEN`.
- **`oidc_token_provider:`** takes any object that responds to `call` (a lambda, for example). The SDK calls it before every request attempt, including retries. **`oidc_token:`** takes a fixed token. Either option takes precedence over the environment. Pass one of them, not both. A supplied token or provider must be valid; a blank selected source does not fall back to another source.

```ruby
require 'keeper_secrets_manager'

secrets_manager = KeeperSecretsManager.from_config(
  ENV['KSM_CONFIG'], # the federated config
  oidc_token_provider: -> { File.read('/var/run/secrets/keeper.security/oidc/token') }
)
records = secrets_manager.get_secrets
```

The token is encrypted with each request's transmission key and is sent as `Authorization: EncryptedBearer <base64>`. It is never sent in the clear, and the SDK never logs it. A token must be a signed JWT of at most 16384 characters. A token that can't be used raises `KeeperSecretsManager::OidcTokenError` before any request is sent. A server rejection raises `KeeperSecretsManager::OidcRequestError`, a `ServerError` with `status_code`, `result_code`, `server_message`, `token_source` and `hint`. Neither error message contains the token or the token file's path.

A one-time access token can't be used with a federated configuration. The configuration can be read-only, for example a mounted Secret or `EnvironmentStorage` (`KSM_AUTHTYPE=oauth`). The SDK does not write the default server key id or the `hostname:`, `server_public_key:` and `server_public_key_id:` options to it; it keeps them in memory. If the server moves the client to a different server key and the new id can't be saved, the SDK keeps the id in memory and logs one warning. A custom post function should send `encrypted_payload.authorization_header` as the `Authorization` header.

# Documentation

For complete documentation, see: https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/ruby-sdk
