# Keeper Secrets Manager Python SDK

For more information, see our official documentation page https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/python-sdk

**Python Requirements**: Python 3.10 or higher

## Custom Server Public Key (Isolated Deployments)

For deployments where the server public key is not shipped with the SDK,
a caller-supplied EC P-256 public key can be supplied via any of three
paths (precedence is programmatic > one-time token > pre-existing config):

```python
from keeper_secrets_manager_core import SecretsManager
from keeper_secrets_manager_core.storage import FileKeyValueStorage

# Programmatic — wins over the other two if all are present
sm = SecretsManager(
    token='REGION:ONE_TIME_TOKEN',
    server_public_key='url-safe-base64-EC-P256-public-key',
    server_public_key_id='your-key-id',
    config=FileKeyValueStorage(),
)
```

The one-time-token form embeds the key material directly:
`REGION:clientKey:keyId:serverPublicKeyBase64` (4 colon-separated
segments). The config-file form sets `serverPublicKey` and
`serverPublicKeyId` in the JSON config before the first call.

For deployment-specific details (region prefixes, key id assignments)
see the official docs link above.

## Federated (OIDC) clients

A federated client has no key pair. It proves its identity with a token from your identity provider. Examples are a GitHub Actions OIDC token and a Kubernetes service account token. The client must be a federated client of your Secrets Manager application. Create it with Commander 18.1.11 or later:

```
secrets-manager client add --app <APP NAME OR UID> --federated --oidc-issuer <ISSUER URL> --oidc-subject <SUBJECT>
```

Commander saves the config and prints its path after `Config saved to:` (the default file is `federated-ksm-config.json`). Commander also prints the `Token Audience`. The config has `"authType": "oauth"`.

- Give the path to `FileKeyValueStorage(path)`, or set `KSM_CONFIG_FILE`. If you give no config and do not set `KSM_CONFIG` or `KSM_CONFIG_FILE`, `SecretsManager()` reads `client-config.json`, not the Commander file.
- Put a base64 config (`--config-init b64`) into `KSM_CONFIG` or `InMemoryKeyValueStorage(text)`. `FileKeyValueStorage` reads JSON only.
- The token issuer and subject must match the values that you gave to Commander. The token audience must contain `https://` followed by your Keeper host, exactly as Commander prints it, for example `https://keepersecurity.eu`.
- A config that Commander makes for vault-session access is for Commander. It does not work with this SDK.

```python
from keeper_secrets_manager_core import SecretsManager
from keeper_secrets_manager_core.storage import FileKeyValueStorage

# The path that Commander prints after 'Config saved to:'
config = FileKeyValueStorage('/path/to/federated-ksm-config.json')

# get_provider_token is your own function. It returns a token from your identity provider.
secrets_manager = SecretsManager(config=config, oidc_token=get_provider_token)
records = secrets_manager.get_secrets()
```

The SDK looks for the token in this order. It does this again for each request attempt, so a rotated token works without a restart.

1. The `oidc_token` option: a string, or a function that returns a string. The SDK calls the function for each attempt. An async function is an error. If your function raises an error, the SDK raises `KeeperOidcError` with the class name of your error. It does not chain your error, because its message can hold the token or a path.
2. The file named by `KSM_OIDC_TOKEN_FILE`. The file must be a regular file of at most 16384 bytes, including the line end. It holds the token as UTF-8 text. A FIFO or a process substitution such as `<(cmd)` does not work.
3. `KSM_OIDC_TOKEN`.

A blank variable counts as not set. When `KSM_OIDC_TOKEN_FILE` is set but the SDK cannot use the file, the SDK does not use `KSM_OIDC_TOKEN`. Prefer the function or the file over a string. A string stays in the client for the life of the process.

In Kubernetes, use a projected service account token with the audience from Commander. Mount it in the application container, and set `KSM_OIDC_TOKEN_FILE` to its path. Give the config to the pod in a Secret, for example the base64 config in `KSM_CONFIG`:

```yaml
containers:
  - name: app
    env:
      - name: KSM_OIDC_TOKEN_FILE
        value: /var/run/secrets/keeper/token
      - name: KSM_CONFIG          # the base64 config (--config-init b64)
        valueFrom:
          secretKeyRef:
            name: ksm-config
            key: config
    volumeMounts:
      - name: ksm-token
        mountPath: /var/run/secrets/keeper
        readOnly: true
volumes:
  - name: ksm-token
    projected:
      sources:
        - serviceAccountToken:
            path: token
            audience: https://keepersecurity.com   # the Token Audience from Commander
            expirationSeconds: 3600
```

The application then calls `SecretsManager()` with no config. The SDK reads `KSM_CONFIG` and `KSM_OIDC_TOKEN_FILE`.

In GitHub Actions, give the job the `id-token: write` permission. Then pass a function that gets the token from GitHub:

```python
import os
import requests

def get_github_token():
    response = requests.get(
        os.environ['ACTIONS_ID_TOKEN_REQUEST_URL'],
        params={'audience': 'https://keepersecurity.com'},  # the Token Audience from Commander
        headers={'Authorization': 'bearer ' + os.environ['ACTIONS_ID_TOKEN_REQUEST_TOKEN']},
        timeout=30)
    response.raise_for_status()
    return response.json()['value']

secrets_manager = SecretsManager(config=config, oidc_token=get_github_token)
```

Other rules:

- The SDK never binds a federated config, and it never writes a token into the config. A one-time token with a federated config is an error.
- The SDK uses `KSM_HOSTNAME` first, then the hostname in the config, then the `hostname` option. The SDK needs one of them. The token audience must match this host.
- The `authType` must be `oauth` in lowercase, with no spaces. The SDK refuses a variant such as `OAuth`.
- A config from Commander has no `serverPublicKeyId`. So the first request can get a key rotation reply, which costs one extra request. The SDK saves the new id in the config. A config can be read-only, for example a mounted Kubernetes Secret. Then the SDK keeps the id in memory for that client and shows one warning. The client still works. A config from `KSM_CONFIG` also keeps the id in memory only. Create the client one time and use it again, because a new client repeats the key rotation. The SDK does the same for a `server_public_key` or `server_public_key_id` option that it cannot save.
- If Commander warned `Unable to resolve the public key of the app owner`, the config has no `appOwnerPublicKey`. Reads work, but creating records in classic shared folders and uploading files fail.
- The SDK ignores `oidc_token` for a config that is not federated, and shows a warning.
- A custom post function (`custom_post_function`) must get the `Authorization` header from `encrypted_payload_and_signature.authorization_header()`. A federated payload has no signature.

Errors:

- A config or token problem raises `KeeperOidcError`, and the SDK does not send the request that failed. A create can send a read request before the error. `KeeperOidcError` is a subclass of `KeeperError` and of `ValueError`. Import it from `keeper_secrets_manager_core.exceptions`. A token error names the token source. No message holds the token or the token file path.
- If the server refuses the token, the SDK raises `KeeperError` with `result_code`, `status_code`, and `additional_info`. The message has this form: `The server rejected the OIDC request (HTTP 403, access_denied): Token is invalid. The SDK sent the token from KSM_OIDC_TOKEN_FILE`, and a hint follows when the SDK knows one.
- The server message `Token is invalid` covers every token check. Check the issuer, the subject, the audience, and the expiry of the token. With `Unable to verify token`, the server could not get the signing keys from your identity provider.

## Change Log

### 18.1.0
* KSM-1912 - Added federated (OIDC) client authentication. A config with `"authType": "oauth"` sends a token from your identity provider in place of a signature. The token comes from the new `oidc_token` option, the file named by `KSM_OIDC_TOKEN_FILE`, or `KSM_OIDC_TOKEN`. A read-only federated config works. Config and token errors raise the new `KeeperOidcError`. Added `EncryptedPayload.authorization_header()` for custom post functions. See "Federated (OIDC) clients" above.
* KSM-1912 - Fixed config issues. On Linux and macOS, the warning that the config file mode is too open now shows one time for each file. Before, it showed for each read. A base64 config with line breaks or a line end now loads. Config text that the SDK cannot parse raises `KeeperError` in place of a `TypeError`.
* KSM-1912 - The SDK now trims `KSM_HOSTNAME`, the hostname in the config, and the `hostname` option. A blank value counts as not set, and so does a value that is not a string. A region key such as `eu` also works in lowercase. A host name that contains `http`, such as `myhttp.example.com`, now works. A one-time token with no server prefix, or a blank one, needs the `hostname` option. If it is not set, the SDK raises `ValueError`.
* KSM-1069 - Fixed the server key-rotation retry path looping without a limit. The SDK now retries at most 3 times. With a custom server public key (IL5 deployments), the SDK raises `KeeperError` at the first key-rotation reply. It does not switch to a standard key.

### 18.0.0
* **Breaking**: The minimum Python version is now 3.10 (KSM-1214). The `urllib3` fix for CVE-2026-44432 needs Python 3.10. Python 3.9 users stay on 17.3.0, and pip selects that version automatically.
* KSM-1693 - Raised the dependency floors to `cryptography>=50.0.0`, `requests>=2.33.0`, and `urllib3>=2.8.0`. Added `certifi>=2026.10.19` as an explicit floor. These versions include the fixes for CVE-2026-39892 and CVE-2026-69247 (`cryptography`); CVE-2026-25645 (`requests`); CVE-2026-44432, CVE-2026-97687, CVE-2026-97688, and CVE-2026-97689 (`urllib3`); and GHSA-6q48-6c7w-9gw2 (`certifi`). KSM-1213 raised the earlier `cryptography` floor.
* KSM-1842 - Added `idna>=3.15` as an explicit floor. pip upgrades an older `idna` when it installs this release.
* KSM-1122 - `KSMCache` now writes the cache file with mode 0600 (owner read and write only). The SDK also sets mode 0600 on an existing cache file at the next write.
* KSM-1823 - On Windows, `KSMCache` now gives the cache file an owner-only ACL before it writes the data. Only the current user and Administrators have access, as for the config file. The SDK creates a new cache file with this ACL. At the next write, it also sets this ACL on an existing cache file and makes the current user its owner. Each Windows account must use its own cache file, for example its own `KSM_CACHE_DIR`. If the SDK cannot set the ACL, it removes the cache file and does not write the data. To skip the ACL, set `KSM_CONFIG_SKIP_MODE` to `TRUE`. Mode 0600 (KSM-1122) applies on Linux and macOS.
* KSM-1019 - `KSMCache` honors an explicit `kms_cache_file_name` assignment again. Version 17.3.0 ignored it. An explicit assignment now takes precedence over `KSM_CACHE_DIR`. If the SDK cannot write the cache file after a successful request, `KSMCache.caching_post_function` now returns the live response. It also logs a warning when SDK logging is enabled.
* KSM-1043 - `get_folders()` decrypts nested folders of any depth. The SDK chooses AES-CBC or AES-GCM from the size of each folder key.
* KSM-1057, KSM-1811 - `create_folder()` encrypts the folder key and the folder name with AES-CBC, as in 17.3.0.
* KSM-1059 - `update_folder()` uses the same cipher as the folder. A folder with a GCM key now carries a `use_gcm` flag.
* KSM-1877 - Fix `update_folder()` to keep the color and other JSON fields when it renames a classic subfolder. `KeeperFolder.data` holds the decrypted JSON. If complete data is missing, the SDK reads `get_folders()` once more. It sends no update if the data is still unavailable. NSF behavior stays the same.
* KSM-1271 - `get_folders()` now works as the first call of a client that uses a new one-time token. Before, it raised "Required config key 'appKey' is missing". It also finishes the binding of the client, so the server accepts the next write. If this first call fails, the SDK removes the incomplete config file and raises the "Initialization failed" error, as `get_secrets()` does.
* KSM-1051 - Added write support for NSF (Keeper Drive) folders that are shared directly to the application. When the target folder is an NSF folder, `create_secret()` and `create_secret_with_options()` send the NSF payload. These two methods get NSF folders from `get_secrets()`, and they request only the target folders. `delete_secret()` and `delete_folder()` log each result item that is not `ok`. When the response has no items, both methods now return an empty list. Before, they returned `None` or an empty dictionary. `KeeperError` has the new attributes `result_code`, `status_code`, and `additional_info`.
* KSM-1051 - The SDK does not create, rename, or delete NSF (Keeper Drive) folders for now. `create_folder()` raises `KeeperError` when `folders` comes from `get_folders(include_nsf=True)` and shows that the parent folder or the shared folder is an NSF folder. `get_folders()` without `include_nsf` cannot identify an NSF folder, so the SDK cannot refuse the create for it. If the shared folder is not in `folders`, `create_folder()` raises `KeeperError` and sends nothing. Otherwise it sends the request, and the request always has a shared folder UID. `update_folder()` renames only a subfolder of a shared folder. For any other folder, it raises `KeeperError` and sends no `update_folder` request. For a shared folder, that `KeeperError` has the `result_code` `access_denied` and no `status_code`. If you pass `folders`, pass the result of `get_folders()`. `delete_folder()` sends a `get_folders` request first, so each call sends one more request. Pass all UIDs in one call to send that request once. On a new client, this first request also finishes the binding, as `get_folders()` does. `delete_folder()` sends only subfolders of shared folders. For each other UID, it sends nothing and returns the item that the server gives for a shared folder or for an unknown folder. In 17.3.0, `delete_folder()` sent every UID to the server, also the UID of an NSF folder. Now it sends nothing for an NSF folder and returns the item for an unknown folder, with the `responseCode` `doesnt_exist`. Do not treat that result as proof that the folder is gone. Pass one UID string or a list of UID strings. Any other value that is not an iterable of strings raises `KeeperError`. Test code that queues responses must also serve the `get_folders` request. `prepare_create_folder_payload()` raises `KeeperError` for `is_drive=True` or an empty or blank shared folder UID.
* KSM-1051 - `get_folders()` has a new keyword argument `include_nsf` (default `False`). With `include_nsf=True`, it also sends one `get_secret` request with no filter. It adds each NSF (Keeper Drive) folder that the response lists: a folder that is shared directly to the application and holds at least one record. That request downloads every record that the application can access, and it fails above the server record limit. An NSF folder in the result has no parent and has `is_drive=True`. The default result does not change.
* KSM-1683 - `get_folders()` now reads a top-level folder name that is encrypted with AES-GCM and sets `use_gcm` for that folder. Before, it skipped the folder. The SDK also reads an NSF folder name that the server sends zero-padded. In `get_secrets()`, a folder entry with folder data is an NSF folder. `Folder.is_drive`, the new `Record.is_drive`, and the new `SecretsManagerResponse.drive_folder_uids` show this.
* KSM-1080 - `get_folders()` skips a folder that it cannot decrypt and logs an error. It returns the other folders.
* KSM-1145 - `get_secrets()` returns each record once when the record is reachable through both a shared folder and a direct share.
* KSM-1281 - `get_folders()` no longer hangs when folder data contains a parent cycle. The SDK raises a `KeeperError` for that folder, skips it, and returns the other folders.
* KSM-1612 - A malformed proxy URL now raises a `KeeperInvalidURLError` that does not contain the URL. It is both a `KeeperError` and a `requests.exceptions.InvalidURL`, so existing handlers still match. Before, the `requests` error text could include the proxy password.
* KSM-1582 - `get_secrets()` skips a record in a shared folder that it cannot decrypt, and returns the other records of that folder. The skipped record appears in `bad_records` of the full response. Before, one bad record hid the whole folder.

### 17.3.0
* KSM-992 - Added a typed `KeeperRecordLink` linked-credential accessor layer and `Record.get_links()`. Provides Java-parity accessors (`is_admin_user()`, `is_launch_credential()`, permission booleans such as `allows_rotation()`/`allows_connections()`, `get_link_data_version()`, `get_decoded_data()`, encryption detection, AES-256-GCM `get_decrypted_data()`, `get_link_data()`, and `get_ai_settings_data()`/`get_jit_settings_data()`/`get_settings_for_path()`) plus accessors for the current link payload shape verified against the live backend: `meta` self-links (`get_meta_data()`, `get_allowed_settings()`), `is_iam_user()`, `belongs_to()`, `no_update_services()`, `ai_enabled()`, `ai_session_terminate()` and `get_rotation_settings()`. Permission booleans read both top-level keys and the nested `allowedSettings`. Purely additive — the raw `record.links` list is unchanged, and each typed link keeps the untouched original dict in `.raw`.
* KSM-877 - Added automatic throttle retry with exponential backoff. On HTTP 403 `{"error":"throttled"}`, requests are retried up to 5 times with exponentially increasing delays (11s, 22s, 44s, 88s, 176s) plus ±25% jitter, honoring `retry_after` from the response when present; a typed `KeeperThrottleError` (subclass of `KeeperError`) is raised once retries are exhausted. Existing key-rotation retry behavior is unchanged.
* KSM-807 - Fixed partial `client-config.json` left behind after a failed initialization (expired or consumed One-Time Token). The SDK now deletes the incomplete config file on failure so users are not silently trapped in a retry loop. The error message names the file and instructs the user to generate a fresh token.
* KSM-932 - IL5 custom server public key support — supports three provisioning paths: config field (`serverPublicKey`), OTS token extension (4-segment IL5 format), and programmatic parameter (`server_public_key` on `SecretsManager`)
* KSM-808 - Config-decoding utilities (`base64_to_bytes`, `url_safe_str_to_bytes`, `base64_to_string`, `CryptoUtils.url_safe_str_to_bytes`) now raise `KeeperError` with actionable messages instead of cryptic `TypeError` when passed `None` from an incomplete config or empty server response field. Per-call-site guards in `core.py` name the specific missing `ConfigKey` (`appKey`, `clientKey`) and direct users to reinitialize with a fresh One-Time Token.
* KSM-813 - Fixed `set_config_mode()` Windows ACL sequence to remove all Everyone access (not just Full Control)
* KSM-819 - Fixed `RecordCreate.to_dict()` silently dropping `"custom": []` from the serialized payload (Python falsy check treated empty list as absent). Records created via the SDK now correctly include `"custom": []`, matching Commander and Vault behavior.
* KSM-1004 - `KSMCache` now resolves the cache file path from `KSM_CACHE_DIR` at call time instead of once at import. The documented env var is honored whenever it is set, not only when set before `keeper_secrets_manager_core.core` is imported. Default behavior is unchanged (`ksm_cache.bin` in the current working directory when the var is unset).

### 17.2.1
* KSM-900 - Added IL5 (DoD Impact Level 5) region support — token prefix `IL5` resolves to `il5.keepersecurity.us`

### 17.2.0
* **Breaking**: Minimum Python version raised from 3.6 to 3.9
  - Python 3.6-3.8 users: pip will automatically install v17.1.x (no action needed)
  - Security/bug fixes backported to v17.1.x until August 2026 via `legacy/sdk/python/core/v17.1.x` branch
* **Security**: KSM-777 - Raised dependency floors to resolve multiple CVEs
  - `cryptography>=46.0.5` (was >=39.0.1, resolves CVE-2026-26007 elliptic curve vulnerability)
  - `urllib3>=2.6.3` unconditionally (was split between urllib3 1.x/2.x, resolves CVE-2026-21441, CVE-2025-66471, CVE-2025-66418, CVE-2025-50181, CVE-2025-50182)
  - `requests>=2.32.4` (resolves CVE-2024-47081 .netrc credentials leak)
* Removed `importlib_metadata` dependency (stdlib `importlib.metadata` available since Python 3.8)
* Added Python 3.13 support and CI testing

### 17.1.0
* **Security**: KSM-760 - Fixed CVE-2026-23949 (jaraco.context path traversal) in SBOM generation workflow
  - Upgraded jaraco.context to >= 6.1.0 in SBOM build environment
  - Build-time dependency only, does not affect runtime or published packages
* **Security**: Added version-specific urllib3 dependency to address CVE-2025-66418 and CVE-2025-66471 (HIGH severity)
  - Python 3.10+: uses urllib3>=2.6.0 (latest security fixes)
  - Python 3.6-3.9: uses urllib3>=1.26.0,<1.27 (compatible with boto3/AWS storage)
* **Security**: KSM-695 - Fixed file permissions for client-config.json (created with 0600 permissions)
* KSM-763 - Fixed file upload/download operations failing when using proxy with verify_ssl_certs=False
  - Added verify_ssl_certs and proxy_url parameters to file upload/download functions
  - Previously, these settings were ignored, causing SSL verification errors when using proxies
* KSM-749 - Fixed client version detection to prevent stale .dist-info metadata causing "invalid client version id" errors
  - Introduced single source of truth for version via _version.py
  - Client version now prioritizes package __version__ attribute over importlib_metadata
  - Fixes issue where package upgrades left stale metadata causing backend authentication failures
* KSM-740 - Added transmission public key #18 for Gov Cloud Dev support
* KSM-732 - Fixed notation lookup when record shortcuts exist (duplicate UID handling)
* KSM-650 - Improved error messages for malformed configuration files
* KSM-628 - Added GraphSync links support

### 17.0.0
* KSM-566 - Added parsing for KSM tokens with prefix
* KSM-631 - Added links2Remove parameter for files removal
* KSM-635 - HTTPError should include response object

### 16.6.6
* KSM-552 - Stop generating UIDs that start with "-"

### 16.6.5
* KSM-529 - Handle broken encryption in records and files

### 16.6.4
* KSM-488 - Remove unused package dependencies

### 16.6.3
* KSM-479 - Remove dependency on `distutils` due to Python 3.12 removing it

### 16.6.2
* KSM-463 - Python SDK - Fix a bug when fields is null
* KSM-458 - Python SDK - Remove core's dependency on the helper module. Fixes [issue 488](https://github.com/Keeper-Security/secrets-manager/issues/488)

### 16.6.1
* KSM-444 - Python - Added folderUid and innerFolderUid to Record

### 16.6.0
* KSM-413 - Added support for Folders
* KSM-434 - Improved Passkey field type support

### 16.5.4
* KSM-405 - Added new script field type and oneTimeCode to PAM record types
* KSM-410 - New field type: Passkey
* KSM-394 - Ability to load configuration from AWS Secrets Manager using AWS AIM role in EC2 instance or AWS IAM user
* KSM-416 - Fix OS detection bug
* KSM-400 - Unpinned few dependencies

### 16.5.3
* KSM-393 - Fix file permissions on localized Windows OS

### 16.5.2
* KSM-375 - Make HTTPError to be more informative
* KSM-376 - Support for PAM record types
* KSM-381 - Transactions
* Fixed [Issue 441](https://github.com/Keeper-Security/secrets-manager/issues/441) - Bug caused by space in username

### 16.5.1
* KSM-371 - Fix Windows Config file permissions issue
* KSM-370 - Upgrade to latest cryptography>=39.0.1 library

### 16.5.0
* KSM-313 - Improved Keeper Notations. New parser, new escape characters, Notation URI, search records by title and other meta data values in the record
* KSM-319 - `KEY_CLIENT_KEY` in configurations is missing in certain situations
* KSM-356 - Ability to create of the new custom field

### 16.4.2
* Fix to support dynamic client version

### 16.4.1
* Upgrading and pinning `cryptography` dependency to 38.0.3

### 16.4.0
* Record deletion
* KSM-305 - Support for Canada and Japan data centers
* KSM-308 - Improve password generation entropy
* KSM-240 - Config file permission checking (Create new client-config.json with locked down permission/ACL mode. Print STDERR warning if client-config.json ACL mode is too
  open. To disable ACL mode checking and setting, set environmental variable `KSM_CONFIG_SKIP_MODE` to `TRUE`. To prevent
  warnings of the client-config.json being too open, set environmental variable `KSM_CONFIG_SKIP_MODE_WARNING` to `TRUE`.
  For Unix, `client-config.json` is set to `0600` mode. For Windows, `client-config.json` has only the user that created
  the `client-config.json` and the **Administrator** group.)

### 16.3.5
* Removed non-ASCII characters from source code. Added Python comment flag to allow non-ASCII to source code, just in case.
* Allow `enforceGeneration`, `privacyScreen`, and `complexity` in record fields when creating a record.
* Record creation validation. Making sure that only legitimate record field types, notes section, and title of the record can be saved

### 16.3.4
* Provide better exception messages when the config JSON file is not utf-8 encoded.
