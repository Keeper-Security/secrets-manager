# Changelog

All notable changes to the Keeper Secrets Manager .NET SDK will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [18.0.0]

### Fixed

- KSM-1914 - PowerShell module: `Register-KeeperVault` now checks the local vault before redeeming the one-time token. A `SecretManagement.KeyChain` local vault on Windows or Linux (it only works on macOS) gets a clear error in place of `'/usr/bin/security' is not recognized`. The check stores and removes a temporary secret in the local vault. A locked or new SecretStore that allows prompts shows its password prompt during the check. A local vault that cannot store the temporary secret is rejected too, so the one-time token is not used. If storing the config in the local vault fails, the Keeper vault is no longer registered without a config. When you pass a one-time token, that error also says that the token is already used.
- KSM-1060 - `GetFolders()` now picks the decryption mode for each subfolder key from its length (60 bytes for AES-GCM, 64 bytes for AES-CBC), so subfolders with AES-GCM keys can be read. `KeeperFolder` gains a `UseGcm` property, and `UpdateFolder()` encrypts with the same cipher the folder uses.
- KSM-1082 - Fixed `GetFolders()` throwing when one folder cannot be decrypted. The SDK now skips the folder, writes an error line to standard error, and returns the remaining folders. The skip lines for folders, records, and files name the item and the exception type only. They never print an exception message, so no part of the decrypted data reaches standard error. The line after a failed second fetch on first use also names the exception type only.
- KSM-1087 - `DeleteSecret()` and `DeleteFolder()` now write a line to standard error for each item the server did not delete, with the response code and error message. Both methods now return the per-item results (see Breaking Changes).
- KSM-1280 - Fixed `GetFolders()` hanging when the folder data from the server contains a parent cycle, including a folder that names itself as its parent. The SDK skips each folder in a cycle. It also skips each folder whose parents lead into a cycle. It writes one line to standard error for each skipped folder each time it reads the folders. It returns the other folders.
- KSM-1685 - `GetFolders()` now reads the name of a top-level folder whose data is encrypted with AES-GCM, including data the server zero-pads to 255 bytes, and sets `UseGcm` to true. A top-level folder with AES-CBC data still reads as before. A GCM folder whose data is not valid JSON is returned with an empty name.
- KSM-1890 - `UpdateFolder()` now changes only the name of a folder and keeps its other fields, for example the folder color. `KeeperFolder` gains a `Data` property with the decrypted folder JSON and an optional `data` constructor argument. A supplied folder without `Data` makes `UpdateFolder()` read the folders again, and the call fails without sending an update if the data stays unavailable. A folder list that you pass in must hold current data, because `UpdateFolder()` writes back the other fields it holds. A change that another client makes between your read and the rename is not detected.
- KSM-1044 - Fixed `GetFolders()` failing with "App key is missing from the storage" when called as the first method on a freshly bound application. `GetFolders()` now processes `encryptedAppKey` from the server binding response the same way `GetSecrets()` does. After a bind it also sends one more request without the public key, as `GetSecrets()` does, so a write right after a first `GetFolders()` call works.
- KSM-1044 - `GetFolders()` sends one more request after a bind. This is the second request that a first-time bind sends. If that request stays throttled, the next call that reads data finishes the bind. A write before that call can fail.
- KSM-1075 - Fixed the typed `pamSettings` classes (`PamSetting`, `PamSettingsConnection`, `PamSettingsPortForward`). They now read `connection` and `portForward` as one object or a list, and keep `dbConnectionMethod` and any key that the classes do not model. A list with one element is now written as one object, as the Web Vault does.
- KSM-1775 - PowerShell module: `Set-Secret` now finds custom fields by label, as `Get-Secret` does. `Get-Secret` and `Set-Secret` now find a standard field by its type when the field label is an empty string, as on records created in Nested Share folders. `Set-Secret` on a field with no value now returns an error instead of throwing, and `Get-Secret` on a field with no value now returns null instead of throwing. When `Get-Secret` returns a whole record, a standard field with an empty label now appears under its type (for example `password`). Before, such fields all shared the key `""`.
- KSM-1775 - PowerShell module: `Set-Secret` on the name `Notes` now changes the record notes, the same value that `Get-Secret` reads. If several fields match a name, `Get-Secret` and `Set-Secret` prefer a field that has a value. Then they prefer a field with the same letter case as that name. Then they prefer a field with a label over a field that uses its type name.
- KSM-1847 - `CreateFolder()` now writes a subfolder of a classic shared folder with AES-CBC, so earlier SDK versions, Commander, and the Web Vault can read it.

### Breaking Changes

- KSM-1082 - The SDK now throws `InvalidOperationException` for application data that cannot be parsed. This includes invalid JSON, JSON of the wrong shape, and empty data. It threw `JsonException` before. The new exception has no inner exception, so code that catches `JsonException` for this case must catch `InvalidOperationException`. The text of the skip lines also changes, so a script that reads the exception message from standard error no longer finds it.
- KSM-1087 - `DeleteSecret()` now returns `Task<DeleteSecretResult[]>` and `DeleteFolder()` now returns `Task<DeleteFolderResult[]>`. They returned `Task`, so this changes the binary signature, and callers must be recompiled. Each result holds the UID, `ResponseCode`, and `ErrorMessage`, in the order of the UIDs sent. A `DeleteSecretResult` also holds `FolderUid`, so a record that more than one folder holds gets one result for each folder. The SDK returns no result for an item that the server leaves out of its response, or for a UID that the call did not send. `DeleteFolder()` returns `doesnt_exist` for each null or empty UID and does not send it. A result with no response code gets the code `unknown`. A conditional expression with no target type that mixes a `DeleteSecret()` call and a `DeleteFolder()` call gives error CS0173. An implicit array that mixes the results of both calls gives error CS0826.
- KSM-1052 - `GetFolders(options)` keeps its 17.x signature, so code that you compiled against 17.x can still call it. The new `GetFolders(options, includeNsf)` is a second overload with an optional `includeNsf` parameter. A reflection lookup of `GetFolders` by name alone now finds two methods, so pass the parameter types to select one. The public `KeeperFolder` constructor has a new optional last parameter, `isDrive`. You must recompile code that calls this constructor if you compiled it against 17.x.
- KSM-1052 - `DeleteFolder()`, `CreateFolder()`, and `UpdateFolder()` send one extra request (`get_folders`) before they change a folder. They also send a `get_secret` request when they cannot read a root folder as a classic folder. Each extra request adds one event to the audit log. For a bound application client, the event type is `app_client_access`.
- KSM-1052 - `UpdateFolder()` now throws an exception for a top-level folder, so it does not rename a classic shared folder. Version 17.1.2 sent an `update_folder` request for it. The server refuses that request.
- KSM-1890 - The public `KeeperFolder` constructor has a new optional `data` argument after `useGcm`. This changes its binary signature, so code compiled against 17.x must be recompiled. Source code that calls the constructor with four arguments still compiles, except inside an expression tree (error CS0854).
- KSM-1890 - `UpdateFolder()` now writes a character such as `<`, `&`, or an accented letter without an escape in the folder data. Version 17.1.2 wrote that character as a `\uXXXX` escape. The plain character and the `\uXXXX` escape are both valid JSON.
- KSM-1868 - `SecretManagement.Keeper` 18.0.0 requires PowerShell 7.6.11 or later. It required 6.0 before. PowerShell 7.4 and 7.5 reached end of support on 2026-11-10. PowerShell uses its own copy of `System.Text.Json`, not the copy in the module, so the module cannot raise the version that it runs. 7.6.11 is the first PowerShell release that includes `System.Text.Json` 10.0.16, which fixes CVE-2026-128145 (CPU exhaustion). Earlier 7.6 releases include a lower version. `Import-Module` on an older host stops with a minimum-version error. Users on 7.5 can install version 17.1.2 with `Install-Module -Name SecretManagement.Keeper -RequiredVersion 17.1.2`. On PowerShell 7.5, if `Update-Module` installs version 18.0.0 and keeps version 17.1.2, `Import-Module` selects version 18.0.0 and stops. To use version 17.1.2 again, run `Uninstall-Module -Name SecretManagement.Keeper -RequiredVersion 18.0.0`. This command can remove both versions. Then run `Install-Module -Name SecretManagement.Keeper -RequiredVersion 17.1.2`. Version 17.1.2 does not work on 7.4, so users on 7.4 must upgrade PowerShell to 7.6.11 or later.
- KSM-1868 - Moved `System.Text.Json` and `System.Text.Encodings.Web` from 9.0.9 to 10.0.16, because the .NET 9 package line reached end of support on 2026-11-10. Applications that use the `Keeper.SecretsManager` package receive these packages as dependencies. An application that pins `System.Text.Json` at 9.x or lower must raise the pin. Otherwise the restore fails with NU1605. A .NET Framework application that keeps its binding redirects by hand must update them for the new assembly versions. On .NET Framework and .NET Standard, these packages also move:
  - `Microsoft.Bcl.AsyncInterfaces`: 9.0.9 to 10.0.16
  - `System.IO.Pipelines`: 9.0.9 to 10.0.16. This also applies on .NET 8. On .NET 9, it is a new dependency at 10.0.16.
  - `System.Buffers`: 4.5.1 to 4.6.1
  - `System.Memory`: 4.5.5 to 4.6.3
  - `System.Runtime.CompilerServices.Unsafe`: 6.0.0 to 6.1.2
  - `System.Threading.Tasks.Extensions`: 4.5.4 to 4.6.3
  - `System.Numerics.Vectors`: to 4.6.1, from 4.5.0 on .NET Framework and from 4.4.0 on .NET Standard 2.0
  - `System.ValueTuple`: 4.5.0 to 4.6.2, on .NET Framework only

### Added

- KSM-2090 - Federated (OIDC) clients. A configuration with `authType` `oauth` has no private key. Each request carries an OIDC token, encrypted with the request's transmission key, as `Authorization: EncryptedBearer`. The SDK does not sign the request, never binds the client, and never sends a public key. The token comes from the new `SecretsManagerOptions.OidcTokenFunction` or `SecretsManagerOptions.OidcToken` property, or from the file named by `KSM_OIDC_TOKEN_FILE` (read before every request), or from `KSM_OIDC_TOKEN`. A case or space variant of `oauth` is an error. Configuration and token problems throw `KeeperOidcException` before any request, and server rejections throw `KeeperOidcRequestException`. `EncryptedPayload` gains an `Authorization` property that a custom `queryFunction` must send when it is set. If a key rotation can't save the new server key id to a federated configuration (a read-only file, for example), the SDK keeps the id in memory. `InitializeStorage()` refuses a federated configuration.
- KSM-2090 - One request now follows at most 3 server key rotations, for every configuration. Before, a configuration that could not keep the new key id could loop forever.
- KSM-1052 - Records in an NSF (Keeper Drive) folder. `CreateSecret2()` creates a record in an NSF folder that is shared directly to the application, and `CreateSecret()` does the same when the folder already holds a record. `KeeperRecord` and `KeeperFolder` have a new `IsDrive` property. `GetFolders(options, includeNsf)` lists NSF folders when `includeNsf` is true. `GetFolders(options, true)` sends one extra request that downloads every record the application can access, and it does not list an empty NSF folder. The SDK does not create, rename, or delete an NSF folder. `CreateFolder()` and `UpdateFolder()` read the folder tree again with `get_folders` before they write. They send the request only when that tree lists the folder in a classic shared folder. Otherwise they throw an exception and send no `create_folder` or `update_folder` request. `DeleteFolder()` returns `doesnt_exist` for an NSF folder without sending a request. `DeleteFolder()` now reads the folder list first and sends only subfolders whose root is a classic shared folder. For a shared folder it returns `access_denied` without a request. For a folder under an NSF root, or one whose root it cannot confirm as classic, it returns `doesnt_exist` without a request.
- KSM-1052 - The default `GetFolders()` list never marks a folder as NSF. The list holds no NSF folder as long as the server leaves NSF folders out of `get_folders`. To create a record in an NSF folder, pass the list from `GetFolders(options, true)` to `CreateSecret2()`.
- KSM-879 - Added automatic throttle retry with exponential backoff. The SDK retries a request up to 5 times when the backend answers HTTP 429 or HTTP 403 with `{"error":"throttled"}`. The waits are 11s, 22s, 44s, 88s, and 176s, plus 0 to 25% jitter. A wait is never shorter than its base. A `retry_after` value above 0 in the response replaces the base, with a cap of 176s. The SDK writes a `WARNING` line to standard error before each wait. After the last retry, the SDK throws `KeeperThrottleException`, which extends `Exception`. To change or end a wait, pass a `throttleSleep` function as the fifth argument of the `SecretsManagerOptions` constructor. `KeeperHttpResponse` now carries the HTTP `StatusCode`, and the retry uses it. Existing key-rotation retry behavior is unchanged.
- KSM-879 - The message of `KeeperThrottleException` is `Request throttled by Keeper backend; exhausted 5 retries`. The message does not include the server response. Version 17.1.2 threw `Exception` for a throttled response, with the server response as its message. `CachingPostFunction` does not return its cached response when the server throttles a request. The SDK retries the request. If every retry is throttled, the SDK throws `KeeperThrottleException`.
- KSM-879 - To get the throttle retry, a custom `queryFunction` must pass the HTTP status as the third argument of `KeeperHttpResponse`. The constructor with two arguments sets `StatusCode` to 0. The SDK does not retry a throttled response that has status 0.
- KSM-879 - The SDK waits 30 seconds at most in total for the second request that a first-time bind sends. If the next wait would take the total past 30 seconds, the SDK stops the retries. The SDK then writes one line to standard error that names `KeeperThrottleException`.
- KSM-879 - The PowerShell module passes its own `throttleSleep`, so Ctrl+C ends a wait.

## [17.1.2]

### Fixed

- KSM-822 - Ensure `"custom": []` is always included in RecordCreate V3 API payload even when no custom fields are set
  - Changed `KeeperRecordData.custom` default from `null` to empty array so the serializer always includes the field
  - Aligns .NET SDK record creation with Commander and Vault behavior
- KSM-843 - Fixed `ObjectDisposedException` in `LocalConfigStorage.SaveToFile()` when writing config to file
  - `stream.Close()` was called before `writer.Dispose()`, causing the writer's flush-on-dispose to fail
  - Switched to explicit `using` blocks so the writer flushes and disposes before the stream closes
  - Regression introduced in v17.1.0 (KSM-698 file permissions fix); resolves GitHub issue #966
- KSM-865 - Fixed `DownloadThumbnail` returning full file content instead of thumbnail
  - Was passing `file.Url` to the internal download call instead of `file.ThumbnailUrl` (copy-paste bug)
- KSM-864 - Fixed `GetSecrets` silently dropping records when boolean fields contain integer values
  - `required`, `privacyScreen`, and `enforceGeneration` were declared as non-nullable `bool`
  - Records created by older clients or Commander send `0`/`1` integers or quoted strings for these fields
  - Changed to `bool?` with `FlexibleBoolConverter` to accept JSON booleans, integers, and quoted strings
- KSM-873 - Fixed `Get-SecretInfo` / `Get-Secret` round-trip silently returning null (PowerShell)
  - `GetSecretsInfo()` was returning names in the format `"UID title"` which `GetSecret()` could not resolve
  - Now returns the record title as the name (falls back to UID when title is null or empty)
- KSM-863 - Removed bundled `System.Management.Automation.dll` from PowerShell module package
  - This DLL conflicts with PowerShell's own copy, causing `Import-Module` to fail on some environments
  - Removed from the file list in `build.ps1`; PowerShell already provides this assembly at runtime
- KSM-874 - Removed `Set-KeeperVault` ghost export from PowerShell module manifest
  - Function was listed in `FunctionsToExport` in `SecretManagement.Keeper.Extension.psd1` but never implemented
  - Any call to `Set-KeeperVault` produced a hard terminating error
- KSM-875 - Fixed `FieldValue()` throwing `NullReferenceException` or `IndexOutOfRangeException` on records with null or empty value arrays
  - Added null/length guard before accessing `value[0]`; returns `null` when the value array is absent
  - Callers can now safely iterate all fields on any record type, including PAM and gateway records

## [17.1.1] - 2026-02-03

### Fixed

- KSM-767 - Fixed PowerShell 7.5.4 compatibility by downgrading System.Text.Json from 10.0.1 to 9.0.9

## [17.1.0] - 2025-12-17

### Added

- KSM-741 - Added transmission public key #18 for Gov Cloud Dev support

### Fixed

- KSM-724 - Fixed duplicate UID issue with GetNotation when record shortcuts exist (resolves #881)
- KSM-698 - Fixed file permissions for client-config.json and cache.dat (secure 600 permissions on Unix/macOS, restricted ACLs on Windows)
- KSM-674 - Fixed parsing of lastModified file data field

## [17.0.0] - 2025-10-10

### Added

- KSM-535 - Added proxy support
- KSM-625 - KSM .Net SDK Add GraphSync links
- KSM-633 - KSM .Net SDK Add links2Remove parameter for files removal

### Changed

- KSM-570 - KSM SecretManagement.Keeper Increase Min PowerShell version to 6.0

### Fixed

- KSM-659 - .NET SDK: Handle broken records, files, and folders

## [16.6.7]

### Added

- KSM-557 - Added new and updated PAM field types

### Fixed

- KSM-550 - Stop generating UIDs that start with "-"

## [16.6.6]

### Added

- KSM-360 - GHA to build and release strong named assemblies
- KSM-490 - Switch some internal classes to public - for use in plugins
- KSM-517 - Add support for netstandard2.0 target

### Changed

- KSM-515 - Update to Bouncy Castle 2.4.0
- KSM-536 - Update to System.Text.Json 8.0.4

### Fixed

- KSM-542 - Fix PowerShell module to allow dot in title

## [16.6.5]

### Changed

- KSM-484 - Update to latest Bouncy Castle version

### Fixed

- KSM-476 - fix public key parsing

## [16.6.4]

### Fixed

- KSM-466 - Fixed ExpiresOn conversion from UnixTimeMilliseconds. Closes [Issue #533](https://github.com/Keeper-Security/secrets-manager/issues/533)

## [16.6.3]

### Fixed

- KSM-462 - Fixed JSON serializer that replaces characters with accents. Closes [Issue #523](https://github.com/Keeper-Security/secrets-manager/issues/523)

## [16.6.2]

### Added

- KSM-456 - Added .NET 4.7 as an additional build target

## [16.6.1]

### Changed

- KSM-445 - Improved folder support

## [16.6.0]

### Added

- KSM-412 - Added support for Folders
- KSM-432 - Improved Passkey field type support
- KSM-383 - Support for record Transactions

### Changed

- KSM-418 - Upgraded .NET version to net48, netstandard2.1 to make sure we are supporting TLS13

## [16.5.1]

### Added

- KSM-408 - New field type: Passkey
- KSM-403 - New field type: script and modification to record types
- KSM-378 - Added support for PAM record types

## [16.4.0]

### Added

- KSM-307 - Support for Canada and Japan data center
- KSM-311 - Improved password generation entropy
- Record deletion
