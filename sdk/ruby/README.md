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
- KSM-2017 - **BREAKING**: `Utils.generate_password` defaults to `length: 32`, a count of `0` now excludes that group, and counts above `length` no longer raise. The default special characters change, so pass `special_characterset:` for a custom set or `length: 64` for the old default length.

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

`update_secret_with_options` and `save_with_options` apply updates without a transaction type by default. To stage an update, set `transaction_type: 'general'` in `UpdateOptions`. Call `complete_transaction` to finalize the staged update. `update_secret` still stages and finalizes the update for you by default.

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
