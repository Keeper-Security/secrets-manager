# Keeper Secrets Manager Rust SDK

The Rust SDK for Keeper Secrets Manager provides type-safe, zero-knowledge access to secrets stored in Keeper's vault with comprehensive error handling.

## Features

- **Type-Safe API**: Leverages Rust's type system for compile-time safety
- **Error Handling**: Client operations report errors with `KSMRError`
- **Multiple Storage Options**: File-based, in-memory, and caching support
- **Comprehensive Crypto**: AES-256-GCM, ECDH (P-256), ECDSA using industry-standard crates
- **Notation Support**: Access specific fields using `keeper://` URI notation
- **Password Rotation**: Transaction-based rotation with commit/rollback
- **GraphSync Support**: Linked record retrieval for managing relationships
- **Disaster Recovery Caching**: Automatic fallback to cached data on network failures
- **Federated (OIDC) Clients**: Authenticate with an OIDC token instead of a private key
- **Rust 1.87+**: Modern Rust with async runtime (reqwest)

## Installation

Add this to your `Cargo.toml`:

```toml
[dependencies]
keeper-secrets-manager-core = "18.0.1"
```

Version 17.4.0 changes the `p256` and `ecdsa` types in the public API. See the [CHANGELOG](CHANGELOG.md) for the upgrade steps.

Version 18.0.0 removes `Serialize` and `Deserialize` from `Record`, `SecretsManagerResponse`, `Context` and `TransmissionKey`. The key bytes on these types and on `KeeperFolder` and `Folder` now use `SecretBytes`, and `Debug` on the record, file, folder and transmission key types prints identifiers only. See the [CHANGELOG](CHANGELOG.md) for the upgrade steps.

Projects that build with Rust 1.87 on edition 2021 must set `incompatible-rust-versions = "fallback"` in the `[resolver]` table of `.cargo/config.toml`, then run `cargo update`. Edition 2024 projects use this setting by default.

## Quick Start

### Initialize with One-Time Token

```rust
use keeper_secrets_manager_core::{
    core::{ClientOptions, SecretsManager},
    custom_error::KSMRError,
    enums::KvStoreType,
    storage::FileKeyValueStorage,
};

fn main() -> Result<(), KSMRError> {
    // Create file storage (saves config to keeper_config.json)
    let storage = FileKeyValueStorage::new(Some("keeper_config.json".to_string()))?;
    let config = KvStoreType::File(storage);

    // Initialize with one-time token
    let token = "US:ONE_TIME_TOKEN_HERE".to_string();
    let options = ClientOptions::new_client_options_with_token(token, config);
    let mut secrets_manager = SecretsManager::new(options)?;

    // Retrieve all secrets
    let secrets = secrets_manager.get_secrets(Vec::new())?;

    for secret in secrets {
        println!("Title: {}", secret.title);
        if let Ok(password) = secret.get_standard_field_value("password", true) {
            println!("  Password: {}", password);
        }
    }

    Ok(())
}
```

### Initialize with Existing Configuration

```rust
use keeper_secrets_manager_core::{
    core::{ClientOptions, SecretsManager},
    custom_error::KSMRError,
    enums::KvStoreType,
    storage::InMemoryKeyValueStorage,
};

fn main() -> Result<(), KSMRError> {
    // From base64 config string (useful for serverless/Docker)
    let base64_config = std::env::var("KSM_CONFIG")
        .expect("KSM_CONFIG environment variable required");

    let storage = InMemoryKeyValueStorage::new(Some(base64_config))?;
    let config = KvStoreType::InMemory(storage);

    let options = ClientOptions::new_client_options(config);
    let mut secrets_manager = SecretsManager::new(options)?;

    let secrets = secrets_manager.get_secrets(Vec::new())?;
    println!("Retrieved {} secrets", secrets.len());

    Ok(())
}
```

### Federated (OIDC) Clients

A federated client has no private key. Keeper trusts tokens from one OIDC issuer, for one exact
subject, instead. Examples are a GitHub Actions job or a Kubernetes ServiceAccount. The client's
configuration has `"authType": "oauth"`, a `clientId` and an `appKey`, and each request carries a
token from that issuer. Create the client in Keeper Commander with
`secrets-manager client add --app <APP> --federated --oidc-issuer <ISS> --oidc-subject <SUB>`. It
writes the configuration for you. Other configurations work as before.

The token's audience must be `https://<Keeper host>`, for example `https://keepersecurity.com`.
Supply the token in one of these ways. The SDK resolves it again before every request attempt,
including retries, so a rotated token is never reused.

- **`ClientOptions::set_oidc_token_function`** (or `ClientOptionsBuilder::oidc_token_function`)
  sets a function that returns the token. The SDK calls it once for each attempt.
- **`ClientOptions::set_oidc_token`** (or `ClientOptionsBuilder::oidc_token`) sets a fixed token.
  Set the function or the fixed token, not both.
- **`KSM_OIDC_TOKEN_FILE`** names a file that holds the token. The SDK reads it before every
  request, so a token that is rotated in place is picked up (a Kubernetes projected ServiceAccount
  token, for example). The file must be a regular file of at most 16384 bytes. Symbolic links are
  followed. If the variable is set but the file cannot be used, the request fails. The SDK does not
  fall back to `KSM_OIDC_TOKEN`.
- **`KSM_OIDC_TOKEN`** holds the token itself. The SDK reads it only when `KSM_OIDC_TOKEN_FILE` is
  not set.

```rust
use keeper_secrets_manager_core::{
    ClientOptionsBuilder, InMemoryKeyValueStorage, KSMRError, KvStoreType, SecretsManager,
};

fn main() -> Result<(), KSMRError> {
    // The federated configuration, as base64 or JSON.
    let config = std::env::var("KSM_CONFIG").expect("KSM_CONFIG required");
    let storage = InMemoryKeyValueStorage::new(Some(config))?;
    let options = ClientOptionsBuilder::new(KvStoreType::InMemory(storage))
        .oidc_token_function(|| {
            std::fs::read_to_string("/var/run/secrets/keeper.security/oidc/token")
        })
        .build();
    let mut secrets_manager = SecretsManager::new(options)?;
    let secrets = secrets_manager.get_secrets(Vec::new())?;
    println!("Retrieved {} secrets", secrets.len());
    Ok(())
}
```

The token must be a compact JWT (three base64url parts) of at most 16384 characters. The SDK
encrypts it with each request's transmission key and sends it as `Authorization: EncryptedBearer`.
It is never sent in the clear and never logged, and `Debug` output of `ClientOptions` hides it.
A one-time token is an error with a federated configuration. When the server rejects a request,
the error keeps the HTTP status and the server's message, names where the token came from, and
adds a hint for the common causes (an invalid token, or an issuer whose signing keys Keeper cannot
fetch over public HTTPS).

The configuration can be read-only, for example a mounted Kubernetes Secret. The SDK does not write
to a federated configuration to store the default server key id. If the server moves the client to a
different server key and the new id cannot be saved, the SDK keeps it in memory and logs one
warning. A configuration without `appOwnerPublicKey` can read secrets, but cannot create records in
classic shared folders or upload files. `SecretsManager::is_federated` tells you which kind of client you have.

## Secret Retrieval

### Get All Secrets

```rust
// Get all secrets
let secrets = secrets_manager.get_secrets(Vec::new())?;

// Get specific secrets by UID
let uids = vec!["RECORD_UID_1".to_string(), "RECORD_UID_2".to_string()];
let secrets = secrets_manager.get_secrets(uids)?;
```

### Search by Title

```rust
// Get all secrets matching title (case-sensitive)
let matching = secrets_manager.get_secrets_by_title("Production Database")?;
println!("Found {} matching secrets", matching.len());

// Get first secret with title
if let Some(secret) = secrets_manager.get_secret_by_title("Production Database")? {
    println!("Found: UID {}", secret.uid);
}
```

### Get Secrets with GraphSync Links

```rust
use keeper_secrets_manager_core::dto::payload::QueryOptions;

// Request linked records
let query = QueryOptions::with_links(
    Vec::new(),  // all records
    Vec::new(),  // all folders
    true         // request_links
);

let secrets = secrets_manager.get_secrets_with_options(query)?;

// Access linked records via the typed accessor (v17.3.0+)
for secret in &secrets {
    for link in secret.get_links() {
        println!(
            "{} -> {} (admin={}, rotation={})",
            secret.title,
            link.record_uid,
            link.is_admin_user(),
            link.allows_rotation(), // reads top-level keys and the nested allowedSettings
        );

        // "meta" self-links carry the record's own PAM settings as plain JSON
        if let Some(meta) = link.get_meta_data(None) {
            println!("  meta: {meta:?}, allowed: {:?}", link.get_allowed_settings());
        }

        // ai_settings / jit_settings link data is decrypted with the record key
        if let Some(settings) = link.get_ai_settings_data(&secret.record_key_bytes) {
            println!("  ai_settings: {settings:?}");
        }
    }
}

// The raw `secret.links` field (Vec<HashMap<String, Value>>) remains available for
// backward compatibility, and each typed link keeps its untouched original entry
// in `link.raw`.
```

## Accessing Field Values

### Standard Fields

```rust
use keeper_secrets_manager_core::enums::StandardFieldTypeEnum;

// Get single value (first occurrence)
let login = secret.get_standard_field_value("login", true)?;
let password = secret.get_standard_field_value("password", true)?;
let url = secret.get_standard_field_value("url", true)?;

// Get all values (returns array)
let emails = secret.get_standard_field_value("email", false)?;

// Using enum for type safety
let login = secret.get_standard_field_value(
    StandardFieldTypeEnum::LOGIN.get_type(),
    true
)?;
```

### Custom Fields

```rust
// Get custom field by label
let environment = secret.get_custom_field_value("Environment", true)?;
let api_key = secret.get_custom_field_value("API Key", true)?;
```

### Using Keeper Notation

```rust
// Access fields without retrieving full records
let password = secrets_manager.get_notation(
    "keeper://RECORD_UID/field/password".to_string()
)?;

// Access by title
let api_key = secrets_manager.get_notation(
    "keeper://Production API/custom_field/API Key".to_string()
)?;

// Access complex field properties
let hostname = secrets_manager.get_notation(
    "keeper://RECORD_UID/field/host[hostName]".to_string()
)?;

// Array indexing
let first_email = secrets_manager.get_notation(
    "keeper://RECORD_UID/field/email[0]".to_string()
)?;
```

## Creating Secrets

```rust
use keeper_secrets_manager_core::{
    dto::{dtos::RecordCreate, field_structs::{Login, Password}},
    enums::DefaultRecordType,
};

fn main() -> Result<(), KSMRError> {
    // ... initialize secrets_manager ...

    // Create new login record
    let mut new_record = RecordCreate::new(
        DefaultRecordType::Login.get_type().to_string(),
        "My Server Login".to_string(),
        Some("Production server credentials".to_string()),
    );

    // Add login field
    let login_field = Login::new(
        "admin@example.com".to_string(),
        None,         // label
        Some(false),  // required
        Some(false),  // privacy_screen
    );
    new_record.append_standard_fields(login_field);

    // Add password field
    let password_field = Password::new(
        String::new(), // Generate a password instead of using a supplied value.
        None,          // label
        Some(true),    // required
        Some(true),    // enforce_generation
        Some(true),    // privacy_screen
        None,          // Use the default generation options.
    )?;
    new_record.append_standard_fields(password_field);

    // Create in Keeper vault
    let folder_uid = "SHARED_FOLDER_UID".to_string();
    let record_uid = secrets_manager.create_secret(folder_uid, new_record)?;

    println!("Created secret with UID: {}", record_uid);
    Ok(())
}
```

## Updating Secrets

### Basic Update

```rust
use keeper_secrets_manager_core::enums::StandardFieldTypeEnum;

// Get secret to update
let mut secrets = secrets_manager.get_secrets(vec!["RECORD_UID".to_string()])?;
let mut record = secrets.into_iter().next()
    .ok_or_else(|| KSMRError::RecordNotFoundError("Record not found".to_string()))?;

// Modify password field
record.set_standard_field_value_mut(
    StandardFieldTypeEnum::PASSWORD.get_type(),
    "NewPassword123!".into()
)?;

// Save changes
secrets_manager.update_secret(record)?;
println!("Secret updated successfully");
```

### Password Rotation with Transactions

```rust
use keeper_secrets_manager_core::{
    custom_error::KSMRError,
    dto::payload::UpdateTransactionType,
};

// Get secret to rotate
let mut secrets = secrets_manager.get_secrets(vec!["RECORD_UID".to_string()])?;
let mut record = secrets.into_iter().next()
    .ok_or_else(|| KSMRError::RecordNotFoundError("Record not found".to_string()))?;
let record_uid = record.uid.clone();

// Update password
record.set_standard_field_value_mut("password", "NewRotatedPassword123!".into())?;

// Start rotation transaction
secrets_manager.update_secret_with_transaction(record, UpdateTransactionType::Rotation)?;

// Test the new password in your application...
println!("Testing new password...");

// Commit the transaction if successful
secrets_manager.complete_transaction(record_uid.clone(), false)?;

// Or rollback if testing failed:
// secrets_manager.complete_transaction(record_uid, true)?;

println!("Password rotation completed");
```

### Update with Link Removal

```rust
use keeper_secrets_manager_core::{
    custom_error::KSMRError,
    dto::payload::{UpdateOptions, UpdateTransactionType},
};

// Get secret
let mut secrets = secrets_manager.get_secrets(vec!["RECORD_UID".to_string()])?;
let mut record = secrets.into_iter().next()
    .ok_or_else(|| KSMRError::RecordNotFoundError("Record not found".to_string()))?;

// Modify fields as needed...

// Remove file attachments
let options = UpdateOptions::new(
    UpdateTransactionType::General,
    vec!["FILE_UID_TO_REMOVE".to_string()]
);

secrets_manager.update_secret_with_options(record, options)?;
println!("Secret updated and file removed");
```

## File Operations

### Download Files

```rust
// Download file from a secret
for mut secret in secrets {
    for file in &secret.files {
        let file_uid = &file.file_uid;
        secret.download_file(file_uid, &format!("./downloads/{}", file.name))?;
        println!("Downloaded: {}", file.name);
    }
}
```

### Download File by Title

```rust
// Download file by name without knowing UID
let secrets = secrets_manager.get_secrets(Vec::new())?;

if let Some(file_data) = secrets_manager.download_file_by_title("Production Database", "backup.sql")? {
    std::fs::write("./backup.sql", file_data)?;
    println!("Downloaded backup.sql");
} else {
    println!("File not found");
}
```

### Download Thumbnails

```rust
for secret in secrets {
    for mut file in secret.files {
        if let Some(thumbnail_data) = file.get_thumbnail_data()? {
            let thumb_path = format!("./thumbnails/{}_thumb.jpg", file.name);
            std::fs::write(&thumb_path, thumbnail_data)?;
            println!("Downloaded thumbnail: {}", thumb_path);
        }
    }
}
```

### Upload Files

```rust
use keeper_secrets_manager_core::{
    custom_error::KSMRError,
    dto::dtos::KeeperFileUpload,
};

// Get secret to attach file to
let mut secrets = secrets_manager.get_secrets(vec!["RECORD_UID".to_string()])?;
let secret = secrets.into_iter().next()
    .ok_or_else(|| KSMRError::RecordNotFoundError("Record not found".to_string()))?;

// Prepare file for upload
let file_upload = KeeperFileUpload::get_file_for_upload(
    "./document.pdf",           // file path
    Some("document.pdf"),        // file name in vault
    Some("Important Document"),  // file title
    None                         // auto-detect MIME type
)?;

// Upload to secret
let upload_status = secrets_manager.upload_file(secret, file_upload)?;
println!("Upload status: {}", upload_status);
```

## Password Generation

### Basic Password Generation

`generate_password()` returns 32 characters.
It draws them from ASCII letters, digits, and the default special character set.
It does not guarantee a character from each class.
Set minimum counts if the destination requires them.
Do not log the generated password.

```rust
use keeper_secrets_manager_core::utils::generate_password;

let password = generate_password()?;
```

### Custom Password Options

```rust
use keeper_secrets_manager_core::utils::{generate_password_with_options, PasswordOptions};

let options = PasswordOptions::new()
    .length(20)
    .lowercase(5)      // At least 5 lowercase
    .uppercase(5)      // At least 5 uppercase
    .digits(3)         // At least 3 digits
    .special_characters(2)  // At least 2 special chars
    .special_characterset("!@#$%".to_string());

let password = generate_password_with_options(options)?;
```

The generator checks a custom special character set only when it uses the set.
It ignores duplicate characters in the set.
The set must not contain ASCII letters, digits, or control characters.
The set also must not contain Unicode default ignorable characters, such as zero-width characters and text direction marks.
Some emoji contain these characters, for example U+FE0F.
The set can contain the ASCII space, but no other whitespace.
The generator returns an error for a set that breaks these rules.
Prefer ASCII symbols. Some systems normalize Unicode text, and that can change non-ASCII characters.

### Exact Character Counts

Use a positive count to set a minimum. Use a negative count to set an exact count.
Use `0` to exclude a class.
A class with a positive count or no count can fill the remaining length.

```rust
let options = PasswordOptions::new()
    .lowercase(-8)     // Exactly 8 lowercase
    .uppercase(-8)     // Exactly 8 uppercase
    .digits(-4)        // Exactly 4 digits
    .special_characters(-4);  // Exactly 4 special chars
// The counts set the output length to 24.

let password = generate_password_with_options(options)?;
```

### Password Length

Use `PasswordOptions::length` to set the requested length in characters (Unicode scalar values), not bytes.
Omit the length or set it to `0` to request the default length of 32 characters.

The sum of the absolute values of the specified counts must not be more than `i32::MAX`.
This limit applies to the counts, not the requested length.

- If you set all four counts to `0` or negative values, the sum sets the output length.
  The generator ignores the requested length. It returns an error if all four counts are `0`.
- If any count is positive, the sum must not be more than the requested length.
  The generator uses the requested length.
- In other cases, the output length is the larger of the requested length and the sum.

The generator can produce passwords longer than 4096 characters.
It returns `KSMRError::PasswordCreationError` if the options cannot produce a nonempty password
or if it cannot reserve memory for the password.

### Password Fields

When `PasswordComplexity` reads JSON, it uses `lower` for the lowercase count if the key is present.
If `lower` is absent, it uses `lowercase`. A null or absent `lowercase` gives a count of `0`.
When it writes JSON, it uses only `lower` for this count.

## TOTP Code Generation

```rust
use keeper_secrets_manager_core::utils::get_totp_code;
use keeper_secrets_manager_core::enums::StandardFieldTypeEnum;

// Get secret with TOTP
let mut secrets = secrets_manager.get_secrets(vec!["RECORD_UID".to_string()])?;
let secret = secrets.into_iter().next().unwrap();

// Get TOTP URL from field
let totp_value = secret.get_standard_field_value(
    StandardFieldTypeEnum::ONETIMECODE.get_type(),
    true
)?;

// Extract URL and generate code
if let serde_json::Value::Object(obj) = totp_value {
    if let Some(serde_json::Value::String(url)) = obj.get("url") {
        let totp_code = get_totp_code(url)?;
        println!("TOTP Code: {}", totp_code.get_code());
        println!("Time left: {} seconds", totp_code.get_time_left());
    }
}
```

## Folder Operations

### List Folders

```rust
let folders = secrets_manager.get_folders()?;

for folder in folders {
    println!("Folder: {} (UID: {})", folder.name, folder.folder_uid);
    if !folder.parent_uid.is_empty() {
        println!("  Parent: {}", folder.parent_uid);
    }
}
```

### List NSF (Keeper Drive) Folders

`get_folders()` returns classic folders only. To list NSF folders as well, use `get_folders_with_options`. The call sends one unfiltered `get_secret` request, so the server record limit applies.

```rust
use keeper_secrets_manager_core::dto::FolderOptions;

let listing = secrets_manager.get_folders_with_options(FolderOptions::default().include_nsf(true))?;

for folder in &listing.classic_folders {
    println!("Classic folder: {} ({})", folder.name, folder.folder_uid);
}
for folder in &listing.nsf_folders {
    println!("NSF folder: {} ({})", folder.name, folder.folder_uid);
}
```

NSF folders are read-only. Pass `listing.classic_folders` to the folder write methods. `delete_folder` returns `access_denied` for a classic shared root and `doesnt_exist` for a UID that it cannot see, including an NSF folder. Use `Folder::is_drive()` and `SecretsManagerResponse::is_drive_record(uid)` to identify NSF folders and records in a secrets response. `create_secret` can create a record in an NSF folder that is shared directly to the application and contains at least one record.

### Create Folder

```rust
use keeper_secrets_manager_core::dto::payload::CreateOptions;

let parent_folder_uid = "PARENT_FOLDER_UID".to_string();
let create_options = CreateOptions::new(parent_folder_uid, None);

let folder_uid = secrets_manager.create_folder(
    create_options,
    "My New Folder".to_string(),
    Vec::new()
)?;

println!("Created folder: {}", folder_uid);
```

### Update Folder

```rust
let folder_uid = "FOLDER_UID".to_string();

secrets_manager.update_folder(
    folder_uid,
    "Renamed Folder".to_string(),
    Vec::new()
)?;

println!("Folder renamed");
```

### Delete Folder

```rust
// Delete empty folder
let results = secrets_manager.delete_folder(vec!["FOLDER_UID".to_string()], false)?;

// Force delete non-empty folder
let results = secrets_manager.delete_folder(vec!["FOLDER_UID".to_string()], true)?;

// The call returns one result per folder UID. Check each responseCode.
for result in &results {
    if result.get("responseCode").and_then(|v| v.as_str()) != Some("ok") {
        println!("Failed to delete {:?}: {:?}", result.get("folderUid"), result.get("errorMessage"));
    }
}
```

## Advanced Features

### Disaster Recovery Caching

Only `get_secret` requests use the disaster recovery cache. If the network is not available, `get_secrets` can use the last cached response.

```rust
use keeper_secrets_manager_core::caching;

let storage = FileKeyValueStorage::new(Some("keeper_config.json".to_string()))?;
let config = KvStoreType::File(storage);

let token = "YOUR_TOKEN".to_string();
let mut options = ClientOptions::new_client_options_with_token(token, config);

// Build the client once outside any async context (safe for spawn_blocking)
let client = reqwest::blocking::Client::builder().build()?;
options.set_custom_post_function(caching::make_caching_post_function(client));

let mut secrets_manager = SecretsManager::new(options)?;

// First call: saves to cache (default: KSM_CACHE_DIR/ksm_cache.bin)
let secrets = secrets_manager.get_secrets(Vec::new())?;

// Subsequent calls: uses cache if network unavailable
println!("Retrieved {} secrets (with fallback)", secrets.len());
```

Cache location can be customized via `KSM_CACHE_DIR` environment variable.

### In-Memory Caching

```rust
use keeper_secrets_manager_core::cache::KSMRCache;

let storage = FileKeyValueStorage::new(Some("keeper_config.json".to_string()))?;
let config = KvStoreType::File(storage);

let cache = KSMRCache::new_file_cache(Some("./ksm_cache.bin"))?;

let token = "YOUR_TOKEN".to_string();
let mut options = ClientOptions::new_client_options_with_token(token, config);
options.set_cache(cache.into());

let mut secrets_manager = SecretsManager::new(options)?;

// Secrets cached for performance
let secrets = secrets_manager.get_secrets(Vec::new())?;
```

## Error Handling

The SDK uses a comprehensive `KSMRError` enum for all errors. All public methods return `Result`:

```rust
use keeper_secrets_manager_core::custom_error::KSMRError;

match secrets_manager.get_secrets(vec!["INVALID_UID".to_string()]) {
    Ok(secrets) => {
        println!("Retrieved {} secrets", secrets.len());
    }
    Err(KSMRError::RecordNotFoundError(msg)) => {
        eprintln!("Record not found: {}", msg);
    }
    Err(KSMRError::AuthenticationError(msg)) => {
        eprintln!("Authentication failed: {}", msg);
    }
    Err(KSMRError::HTTPError(msg)) => {
        eprintln!("Network error: {}", msg);
    }
    Err(e) => {
        eprintln!("Error: {}", e);
    }
}
```

**Common error types:**
- `RecordNotFoundError` - Record UID not found in vault
- `FieldNotFoundError` - Requested field doesn't exist
- `AuthenticationError` - Invalid token or credentials
- `InvalidTokenError` - Malformed token
- `CryptoError` - Encryption/decryption failure
- `HTTPError` - Network or API error
- `StorageError` - Config file I/O error
- `NotationError` - Invalid `keeper://` URI syntax

## Storage Options

### File Storage (Persistent)

```rust
use keeper_secrets_manager_core::storage::FileKeyValueStorage;
use keeper_secrets_manager_core::enums::KvStoreType;

// Default location: keeper_config.json
let storage = FileKeyValueStorage::new(None)?;

// Custom location
let storage = FileKeyValueStorage::new(Some("/path/to/config.json".to_string()))?;

let config = KvStoreType::File(storage);
```

**File permissions:**
- Automatically created with `0600` (owner read/write only) on Unix
- Secure ACLs on Windows (user + Administrator only)

### In-Memory Storage (Ephemeral)

```rust
use keeper_secrets_manager_core::storage::InMemoryKeyValueStorage;
use keeper_secrets_manager_core::enums::KvStoreType;

// From base64 config string
let base64_config = "eyJ...".to_string();
let storage = InMemoryKeyValueStorage::new(Some(base64_config))?;

// Empty config (useful for one-time token initialization)
let storage = InMemoryKeyValueStorage::new(None)?;

let config = KvStoreType::InMemory(storage);
```

**Use cases:**
- Serverless/Lambda functions
- Docker containers
- CI/CD pipelines
- Applications without filesystem access

## Examples

See `examples/manual_tests/` for comprehensive runnable examples:

| Example | Description |
|---------|-------------|
| `01_initialize_and_get_secrets.rs` | Basic initialization and secret retrieval |
| `02_update_secret.rs` | Update secret fields |
| `03_password_rotation.rs` | Transaction-based password rotation |
| `04_search_by_title.rs` | Title-based secret search |
| `05_update_with_options.rs` | Advanced updates with link removal |
| `06_caching_function.rs` | Disaster recovery caching |
| `07_test_rotation_base64.rs` | Rotation with base64 config |
| `08_test_link_removal.rs` | File link removal |
| `09_check_fileref.rs` | File reference validation |
| `10_test_link_removal_debug.rs` | Debug link removal |
| `11_upload_and_remove_file.rs` | File upload and removal |

Run examples:
```bash
cargo run --example 01_initialize_and_get_secrets
```

See `examples/manual_tests/README.md` for detailed setup instructions.

## Configuration

### Environment Variables

- `KSM_CONFIG` - Base64-encoded JSON configuration (overrides file storage)
- `KSM_CACHE_DIR` - Cache directory for disaster recovery caching (default: current directory)
- `KSM_SKIP_VERIFY` - Skip SSL certificate verification (`true`/`false`)
- `KSM_OIDC_TOKEN_FILE` - File that holds the OIDC token of a federated client (read before every request)
- `KSM_OIDC_TOKEN` - OIDC token of a federated client (used when `KSM_OIDC_TOKEN_FILE` is not set)
- `KSM_PROXY_URL` - Proxy URL used by the bare `caching_post_function` (not used by `make_caching_post_function`; configure proxy on the `reqwest::Client` builder instead)
- `HTTP_PROXY` - HTTP proxy URL (automatically used if `proxy_url` not set)
- `HTTPS_PROXY` - HTTPS proxy URL (automatically used if `proxy_url` not set)
- `NO_PROXY` - Comma-separated list of hosts to exclude from proxying

### Client Options

```rust
use keeper_secrets_manager_core::core::ClientOptions;
use keeper_secrets_manager_core::cache::KSMCache;
use log::Level;

// Full control over initialization
let options = ClientOptions::new(
    "YOUR_TOKEN".to_string(),
    config,
    Level::Info,                // log level
    Some("keepersecurity.com".to_string()),  // hostname override
    Some(false),                // insecure_skip_verify
    Some("http://proxy.example.com:8080".to_string()), // proxy_url
    KSMCache::None              // cache
);

// Or use convenience constructors
let options = ClientOptions::new_client_options_with_token(token, config);
let options = ClientOptions::new_client_options(config);
```

### Proxy Configuration

The Rust SDK supports HTTP/HTTPS proxy configuration for all network operations.

#### Explicit Configuration

```rust
use keeper_secrets_manager_core::core::ClientOptions;
use keeper_secrets_manager_core::enums::KvStoreType;
use keeper_secrets_manager_core::storage::FileKeyValueStorage;

// Create storage
let storage = FileKeyValueStorage::new(None)?;
let config = KvStoreType::File(storage);

// Configure with proxy
let options = ClientOptions::new(
    token,
    config,
    Level::Info,
    None,
    None,
    Some("http://proxy.example.com:8080".to_string()), // proxy_url
    KSMCache::None,
);

let mut secrets_manager = SecretsManager::new(options)?;
```

#### Proxy with Authentication

Include credentials in the proxy URL:

```rust
let proxy_url = "http://username:password@proxy.example.com:8080";

let options = ClientOptions::new(
    token,
    config,
    Level::Info,
    None,
    None,
    Some(proxy_url.to_string()),
    KSMCache::None,
);
```

#### Environment Variable Fallback

If `proxy_url` is not explicitly set (`None`), the SDK automatically respects standard HTTP proxy environment variables:

```bash
export HTTPS_PROXY=http://proxy.example.com:8080
export HTTP_PROXY=http://proxy.example.com:8080
export NO_PROXY=localhost,127.0.0.1
```

**Priority**: Explicit `proxy_url` parameter > Environment variables (`HTTPS_PROXY`/`HTTP_PROXY`)

#### Proxy with caching

With `make_caching_post_function`, configure the proxy on the `reqwest::Client` you pass in:

```rust
let client = reqwest::blocking::Client::builder()
    .proxy(reqwest::Proxy::https("http://proxy.example.com:8080")?)
    .build()?;
client_options.set_custom_post_function(caching::make_caching_post_function(client));
```

The bare `caching_post_function` (non-async contexts only) reads `KSM_PROXY_URL` at call time instead:

```bash
export KSM_PROXY_URL=http://proxy.example.com:8080
```

```rust
client_options.set_custom_post_function(caching::caching_post_function);
```

## Dependencies

- `aes-gcm` - AES-256-GCM encryption
- `p256` - ECDH and ECDSA on NIST P-256 curve
- `reqwest` - HTTP client (blocking mode)
- `serde` / `serde_json` - Serialization
- `base64` - Encoding
- `chrono` - Date/time handling
- `log` - Logging facade

**Development dependencies:**
- `mockall` - Mocking framework for tests
- `serial_test` - Sequential test execution
- `tempfile` - Temporary file handling in tests

## Testing

```bash
# Run all tests
cargo test

# Run specific test file
cargo test --test empty_config_test

# Run with output
cargo test -- --nocapture

# Run single test
cargo test test_empty_json_config_returns_error_not_panic

# Generate documentation
cargo doc --open
```

## Documentation

- **Official Docs**: https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/rust-sdk
- **Repository**: https://github.com/Keeper-Security/secrets-manager/tree/master/sdk/rust
- **crates.io**: https://crates.io/crates/keeper-secrets-manager-core
- **API Docs**: https://docs.rs/keeper-secrets-manager-core

## License

MIT

## Support

For questions or issues:
- **Email**: sm@keepersecurity.com
- **GitHub Issues**: https://github.com/Keeper-Security/secrets-manager/issues
