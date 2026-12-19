@file:JvmName("SecretsManager")

package com.keepersecurity.secretsManager.core

import kotlinx.serialization.*
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException
import java.net.HttpURLConnection.HTTP_FORBIDDEN
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.longOrNull
import kotlinx.serialization.json.doubleOrNull
import java.net.HttpURLConnection.HTTP_OK
import java.net.URI
import java.security.SecureRandom
import java.time.Instant
import java.util.*
import java.util.concurrent.*
import kotlin.random.Random

const val KEEPER_CLIENT_VERSION = "mj17.5.0"

// Throttle retry. The backend throttles with HTTP 429 {"error":"throttled"} (it was 403 until
// June 2026) per clientId+endpoint (100 requests / 10s window; memcached TTL 10s that resets on
// every request, so the counter only clears after 10s of silence).
private const val HTTP_TOO_MANY_REQUESTS = 429
const val MAX_THROTTLE_RETRIES = 5
const val BASE_THROTTLE_DELAY_SEC = 11 // 1s safety margin over the backend's 10s memcached TTL
const val MAX_THROTTLE_DELAY_SEC = 176 // caps a backend-supplied retry_after from forcing an excessive wait
const val MAX_KEY_ROTATION_RETRIES = 3 // parity with JS SDK open PR #1078

// Connection timeouts. Single source for both the SecretsManagerOptions defaults and the
// overloads that take a KeeperFile without options, so the two cannot drift apart.
private const val DEFAULT_CONNECT_TIMEOUT_MS = 5_000
private const val DEFAULT_READ_TIMEOUT_MS = 30_000

const val KEY_HOSTNAME = "hostname" // base url for the Secrets Manager service
const val KEY_SERVER_PUBLIC_KEY_ID = "serverPublicKeyId"
@Deprecated("Typo; use KEY_SERVER_PUBLIC_KEY_ID", ReplaceWith("KEY_SERVER_PUBLIC_KEY_ID"))
const val KEY_SERVER_PUBIC_KEY_ID = KEY_SERVER_PUBLIC_KEY_ID
const val KEY_SERVER_PUBLIC_KEY = "serverPublicKey" // custom server public key bytes (base64url), overrides embedded table
const val KEY_CLIENT_ID = "clientId"
const val KEY_CLIENT_KEY = "clientKey" // The key that is used to identify the client before public key
const val KEY_APP_KEY = "appKey" // The application key with which all secrets are encrypted
const val KEY_OWNER_PUBLIC_KEY = "appOwnerPublicKey" // The application owner public key, to create records
const val KEY_PRIVATE_KEY = "privateKey" // The client's private key
const val KEY_PUBLIC_KEY = "publicKey" // The client's public key
const val KEY_AUTH_TYPE = "authType" // "oauth" marks a federated (OIDC) client, which has no private key

// Federated (OIDC) clients: see OidcSupport.kt.

/** The [KEY_AUTH_TYPE] value that marks a federated (OIDC) configuration. */
const val AUTH_TYPE_OIDC = "oauth"

/**
 * Names a file that holds the OIDC token. The SDK reads it before every request, so a token that the
 * platform rotates in place (a Kubernetes projected ServiceAccount token, for example) is picked up.
 */
const val ENV_OIDC_TOKEN_FILE = "KSM_OIDC_TOKEN_FILE"

/** Holds the OIDC token itself. Read only when [ENV_OIDC_TOKEN_FILE] is not set. */
const val ENV_OIDC_TOKEN = "KSM_OIDC_TOKEN"

/** The largest OIDC token the SDK sends, in characters, and the largest token file, in bytes. */
const val OIDC_TOKEN_MAX_LENGTH = 16384

private const val CLIENT_ID_HASH_TAG = "KEEPER_SECRETS_MANAGER_CLIENT_ID" // Tag for hashing the client key to client id

interface KeyValueStorage {
    fun getString(key: String): String?
    fun saveString(key: String, value: String)
    fun getBytes(key: String): ByteArray?
    fun saveBytes(key: String, value: ByteArray)
    fun delete(key: String)
}

data class SecretsManagerOptions @JvmOverloads constructor(
    val storage: KeyValueStorage,
    val queryFunction: QueryFunction? = null,
    val allowUnverifiedCertificate: Boolean = false,
    val loggingEnabled: Boolean = true,
    val serverPublicKey: String? = null,
    val serverPublicKeyId: String? = null,
    // Override the sleep between throttle retries (primarily for tests). Defaults to Thread.sleep.
    val throttleSleepMillis: ((Long) -> Unit)? = null,
    val connectTimeoutMillis: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    val readTimeoutMillis: Int = DEFAULT_READ_TIMEOUT_MS,
    val proxyUrl: String? = null,
    /**
     * The OIDC token for a federated configuration (authType "oauth"). Use it for a token that
     * outlives these options; for a short-lived or rotated token use [oidcTokenProvider] or
     * KSM_OIDC_TOKEN_FILE. Ignored for other configurations. Set this or [oidcTokenProvider], not both.
     */
    val oidcToken: String? = null,
    /**
     * Supplies the OIDC token for a federated configuration (authType "oauth"). Called once before
     * every request attempt, including retries. Ignored for other configurations. When neither this
     * nor [oidcToken] is set, the SDK reads the file named by KSM_OIDC_TOKEN_FILE before every
     * request, then falls back to KSM_OIDC_TOKEN.
     */
    val oidcTokenProvider: OidcTokenProvider? = null
) {
    companion object {
        // Static factory for Java callers — preferred over the 8-arg @JvmOverloads form.
        // Adding proxyUrl to the primary constructor changed the copy() binary signature;
        // callers compiled against 17.3.0 must recompile against 17.4.0.
        @JvmStatic
        fun withProxy(storage: KeyValueStorage, proxyUrl: String) =
            SecretsManagerOptions(storage = storage, proxyUrl = proxyUrl)
    }

    init {
        testSecureRandom()
        serverPublicKey?.let { storage.saveString(KEY_SERVER_PUBLIC_KEY, it) }
        // A federated configuration may be read-only (a mounted Secret): an id it cannot save is kept in memory.
        serverPublicKeyId?.let { saveServerPublicKeyId(storage, it, isFederatedQuietly(storage), loggingEnabled) }
        if ((oidcTokenProvider != null || !oidcToken.isNullOrBlank()) && loggingEnabled &&
            storage.getString(KEY_AUTH_TYPE)?.trim()?.lowercase() != AUTH_TYPE_OIDC) {
            System.err.println("WARNING: An OIDC token option is set, but the configuration is not a federated (authType 'oauth') configuration. The SDK ignores the token and signs requests.")
        }
    }

    /** A copy of these options with [oidcToken] set. For Java callers. */
    fun withOidcToken(oidcToken: String?): SecretsManagerOptions = copy(oidcToken = oidcToken)

    /** A copy of these options with [oidcTokenProvider] set. For Java callers. */
    fun withOidcTokenProvider(oidcTokenProvider: OidcTokenProvider?): SecretsManagerOptions = copy(oidcTokenProvider = oidcTokenProvider)

    override fun toString(): String =
        "SecretsManagerOptions(storage=$storage, queryFunction=$queryFunction, " +
        "allowUnverifiedCertificate=$allowUnverifiedCertificate, loggingEnabled=$loggingEnabled, " +
        "serverPublicKey=$serverPublicKey, serverPublicKeyId=$serverPublicKeyId, " +
        "throttleSleepMillis=$throttleSleepMillis, connectTimeoutMillis=$connectTimeoutMillis, " +
        "readTimeoutMillis=$readTimeoutMillis, proxyUrl=${if (proxyUrl != null) "<redacted>" else null}, " +
        "oidcToken=${if (oidcToken != null) "<redacted>" else null}, " +
        // A provider's own toString (a data class, say) can print the token it holds.
        "oidcTokenProvider=${if (oidcTokenProvider != null) "<set>" else null})"
}

data class QueryOptions @JvmOverloads constructor(
    val recordsFilter: List<String> = emptyList(),
    val foldersFilter: List<String> = emptyList(),
    val requestLinks: Boolean? = null
)

data class CreateOptions @JvmOverloads constructor(
    val folderUid: String,
    val subFolderUid: String? = null,
)

data class UpdateOptions @JvmOverloads constructor(
    val transactionType: UpdateTransactionType? = null,
    val linksToRemove: List<String>? = null,
)

typealias QueryFunction = (url: String, transmissionKey: TransmissionKey, payload: EncryptedPayload) -> KeeperHttpResponse

data class TransmissionKey(var publicKeyId: Int, var key: ByteArray, val encryptedKey: ByteArray)
data class KeeperHttpResponse(val statusCode: Int, val data: ByteArray)

@Serializable
data class KeeperError(val key_id: Int, val error: String)

abstract class CommonPayload {
    abstract val clientVersion: String
    abstract val clientId: String
}

@Serializable
private data class GetPayload(
    override val clientVersion: String,
    override val clientId: String,
    var publicKey: String? = null,
    var requestedRecords: List<String>? = null,
    var requestedFolders: List<String>? = null,
    var requestLinks: Boolean? = null
): CommonPayload()

@Serializable
enum class UpdateTransactionType(printableName: String) {
    @SerialName("general") GENERAL("general"),
    @SerialName("rotation") ROTATION("rotation")
}

@Serializable
private data class UpdatePayload(
    override val clientVersion: String,
    override val clientId: String,
    val recordUid: String,
    val data: String,
    val revision: Long,
    val transactionType: UpdateTransactionType? = null,
    val links2Remove: List<String>? = null
): CommonPayload()

@Serializable
private data class CompleteTransactionPayload(
    val clientVersion: String,
    val clientId: String,
    val recordUid: String
)

@Serializable
private data class CreatePayload(
    override val clientVersion: String,
    override val clientId: String,
    val recordUid: String,
    val recordKey: String,
    val folderUid: String,
    val folderKey: String,
    val data: String,
    val subFolderUid: String?
): CommonPayload()

@Serializable
private data class DeletePayload(
    override val clientVersion: String,
    override val clientId: String,
    val recordUids: List<String>? = null,
): CommonPayload()

@Serializable
private data class DeleteFolderPayload(
    override val clientVersion: String,
    override val clientId: String,
    val folderUids: List<String>? = null,
    val forceDeletion: Boolean
): CommonPayload()

@Serializable
private data class CreateFolderPayload(
    override val clientVersion: String,
    override val clientId: String,
    val folderUid: String,
    val sharedFolderUid: String,
    val sharedFolderKey: String,
    val data: String,
    val parentUid: String?
): CommonPayload()

@Serializable
private data class UpdateFolderPayload(
    override val clientVersion: String,
    override val clientId: String,
    val folderUid: String,
    val data: String
): CommonPayload()

@Serializable
private data class FileUploadPayload(
    override val clientVersion: String,
    override val clientId: String,
    val fileRecordUid: String,
    val fileRecordKey: String,
    val fileRecordData: String,
    val ownerRecordUid: String,
    val ownerRecordData: String,
    val ownerRecordRevision: Long,
    val linkKey: String,
    val fileSize: Int, // we will not allow upload size > 2GB due to memory constraints
): CommonPayload()

/**
 * One request as handed to a [QueryFunction] or [postFunction]: the encrypted [payload] and what
 * authenticates it. A signed request carries the [signature]. A federated (OIDC) request carries no
 * signature (an empty array) and sets [authorization] to "EncryptedBearer <base64>". A custom
 * transport sends [authorizationHeader] as the Authorization header and works for both.
 */
data class EncryptedPayload @JvmOverloads constructor(
    val payload: ByteArray,
    val signature: ByteArray,
    val authorization: String? = null
) {
    /** The Authorization header value for this request. */
    fun authorizationHeader(): String = authorization ?: "Signature ${bytesToBase64(signature)}"

    override fun toString(): String =
        "EncryptedPayload(payload=${payload.size} bytes, signature=${signature.size} bytes, " +
        "authorization=${if (authorization != null) "<redacted>" else null})"
}

private data class FileUploadPayloadAndFile(val payload: FileUploadPayload, val encryptedFile: ByteArray)

@Serializable
private data class SecretsManagerResponseFolder(
    val folderUid: String,
    val folderKey: String,
    val data: String?,
    val parent: String?,
    val records: List<SecretsManagerResponseRecord>?
)

@Serializable
private data class SecretsManagerResponseRecord(
    val recordUid: String,
    val recordKey: String,
    val data: String,
    val revision: Long,
    val isEditable: Boolean,
    val files: List<SecretsManagerResponseFile>?,
    val innerFolderUid: String?,
    val links: List<KeeperRecordLink>? = null
)

/**
 * Typed view over a single linked-credential entry of a record (the entries in [KeeperRecord.links]).
 *
 * A link entry carries [recordUid], optional base64 [data], and an optional [path] discriminator.
 * Observed payload shapes (verified against the live backend):
 *
 * - path "meta" (self-link, recordUid == owning record): plain base64 JSON with `allowedSettings`
 *   (rotation, connections, portForwards, sessionRecording, typescriptRecording, aiEnabled,
 *   aiSessionTerminate, remoteBrowserIsolation), plus `rotateOnTermination`, `version` and
 *   `no_update_services`.
 * - path null (credential link to another record): plain base64 JSON with `is_admin`,
 *   `is_launch_credential`, `is_iam_user`, `belongs_to` and `rotation_settings`; or no data at all
 *   (a pure record reference).
 * - path "ai_settings" / "jit_settings" (self-links): data is AES-256-GCM encrypted under the
 *   owning record's key; see [getDecryptedData].
 *
 * Accessors never throw: parse, decode or decryption failures yield null/false. [getLinkData]
 * returns the complete parsed payload with nested objects and arrays preserved, so fields unknown
 * to this SDK version are retained.
 */
@Serializable
data class KeeperRecordLink(
    val recordUid: String,
    val data: String? = null,
    val path: String? = null
) {
    
    /**
     * Parse the link data as a JSON object, handling errors gracefully
     */
    private fun parseJsonData(): Map<String, Any?>? {
        if (data == null) return null
        
        return try {
            val decodedData = String(java.util.Base64.getDecoder().decode(data))

            // Check if the decoded data looks like JSON (starts with { or [)
            // If not, it's likely encrypted/binary data, so return null silently
            if (!decodedData.startsWith("{") && !decodedData.startsWith("[")) {
                return null
            }
            
            val jsonElement = Json.parseToJsonElement(decodedData)
            if (jsonElement is JsonObject) {
                jsonObjectToMap(jsonElement)
            } else {
                // Only log if it looked like JSON but wasn't a JSON object
                System.err.println("KeeperRecordLink: Link data is not a JSON object (was JSON array or primitive)")
                null
            }
        } catch (e: IllegalArgumentException) {
            // Base64 decoding failed - likely not base64 encoded
            null
        } catch (e: Exception) {
            // Only log parsing errors for data that looks like it should be JSON
            val decodedData = try {
                String(java.util.Base64.getDecoder().decode(data))
            } catch (_: Exception) {
                return null
            }
            
            if (decodedData.startsWith("{") || decodedData.startsWith("[")) {
                System.err.println("KeeperRecordLink: Failed to parse JSON data - ${e.message}")
            }
            null
        }
    }

    /**
     * Get a strict boolean value from the parsed JSON data; missing or non-boolean values are false.
     *
     * When [checkAllowedSettings] is true the nested `allowedSettings` object is consulted if the
     * key is absent at the top level; a top-level boolean wins. The backend nests permission flags
     * under `allowedSettings` in `path:"meta"` links.
     */
    private fun getBooleanValue(key: String, checkAllowedSettings: Boolean = false): Boolean {
        val parsed = parseJsonData() ?: return false
        (parsed[key] as? Boolean)?.let { return it }
        if (checkAllowedSettings) {
            val allowed = parsed["allowedSettings"] as? Map<*, *>
            (allowed?.get(key) as? Boolean)?.let { return it }
        }
        return false
    }

    /**
     * Get an integer value from the parsed JSON data  
     */
    private fun getIntValue(key: String): Int? {
        return parseJsonData()?.get(key) as? Int
    }

    /**
     * Get a string value from the parsed JSON data
     */
    private fun getStringValue(key: String): String? {
        return parseJsonData()?.get(key) as? String
    }

    /**
     * Recursively convert a [JsonElement] to a plain Kotlin value: objects become
     * `Map<String, Any?>`, arrays become `List<Any?>`, and primitives become typed scalars
     * (String/Boolean/Int/Long/Double). Strings are never coerced, so a quoted "3"/"true"
     * stays a String. JSON nulls become Kotlin null and are preserved on both branches.
     */
    private fun jsonElementToValue(element: JsonElement): Any? = when (element) {
        is JsonNull -> null
        is JsonObject -> jsonObjectToMap(element)
        is JsonArray -> element.map { jsonElementToValue(it) }
        is JsonPrimitive ->
            if (element.isString) element.content
            else element.booleanOrNull
                ?: element.intOrNull
                ?: element.longOrNull
                ?: element.doubleOrNull
                ?: element.content
    }

    /**
     * Convert a [JsonObject] to a nested `Map<String, Any?>`, preserving nested objects, arrays and
     * JSON null values (lossless, matching the Python reference).
     */
    private fun jsonObjectToMap(obj: JsonObject): Map<String, Any?> =
        obj.entries.associate { (key, value) -> key to jsonElementToValue(value) }

    /**
     * Check if the link data indicates admin status for a user
     */
    fun isAdminUser(): Boolean = getBooleanValue("is_admin")
    
    /**
     * Check if this is a launch credential link
     */
    fun isLaunchCredential(): Boolean = getBooleanValue("is_launch_credential")
    
    /**
     * Check if rotation is allowed based on link settings
     */
    fun allowsRotation(): Boolean = getBooleanValue("rotation", checkAllowedSettings = true)
    
    /**
     * Check if connections are allowed based on link settings
     */
    fun allowsConnections(): Boolean = getBooleanValue("connections", checkAllowedSettings = true)
    
    /**
     * Check if port forwards are allowed based on link settings
     */
    fun allowsPortForwards(): Boolean = getBooleanValue("portForwards", checkAllowedSettings = true)
    
    /**
     * Check if session recording is enabled
     */
    fun allowsSessionRecording(): Boolean = getBooleanValue("sessionRecording", checkAllowedSettings = true)
    
    /**
     * Check if TypeScript recording is enabled
     */
    fun allowsTypescriptRecording(): Boolean = getBooleanValue("typescriptRecording", checkAllowedSettings = true)
    
    /**
     * Check if remote browser isolation is enabled
     */
    fun allowsRemoteBrowserIsolation(): Boolean = getBooleanValue("remoteBrowserIsolation", checkAllowedSettings = true)
    
    /**
     * Check if rotation on termination is enabled
     */
    fun rotatesOnTermination(): Boolean = getBooleanValue("rotateOnTermination")

    /**
     * Whether the linked user is an IAM user (`is_iam_user`).
     */
    fun isIamUser(): Boolean = getBooleanValue("is_iam_user")

    /**
     * Whether the linked credential belongs to the record (`belongs_to`).
     */
    fun belongsTo(): Boolean = getBooleanValue("belongs_to")

    /**
     * Whether service updates are disabled for this link (`no_update_services`).
     */
    fun noUpdateServices(): Boolean = getBooleanValue("no_update_services")

    /**
     * Whether AI features are enabled (`aiEnabled`, top-level or in `allowedSettings`).
     */
    fun aiEnabled(): Boolean = getBooleanValue("aiEnabled", checkAllowedSettings = true)

    /**
     * Whether AI session termination is enabled (`aiSessionTerminate`, top-level or in `allowedSettings`).
     */
    fun aiSessionTerminate(): Boolean = getBooleanValue("aiSessionTerminate", checkAllowedSettings = true)

    /**
     * The `allowedSettings` object from the link data (empty map when absent).
     */
    fun getAllowedSettings(): Map<String, Any?> {
        val parsed = parseJsonData() ?: return emptyMap()
        @Suppress("UNCHECKED_CAST")
        return (parsed["allowedSettings"] as? Map<String, Any?>) ?: emptyMap()
    }

    /**
     * The `rotation_settings` object from the link data (schedule, pwd_complexity, disabled, noop,
     * saas_record_uid_list), or null when absent.
     */
    fun getRotationSettings(): Map<String, Any?>? {
        val parsed = parseJsonData() ?: return null
        @Suppress("UNCHECKED_CAST")
        return parsed["rotation_settings"] as? Map<String, Any?>
    }
    
    /**
     * Get the link data version (if available)
     */
    fun getLinkDataVersion(): Int? = getIntValue("version")
    
    /**
     * Get the decoded JSON data as a string (for debugging/advanced use)
     */
    fun getDecodedData(): String? {
        if (data == null) return null
        return try {
            String(java.util.Base64.getDecoder().decode(data))
        } catch (e: Exception) {
            System.err.println("KeeperRecordLink: Failed to decode Base64 data - ${e.message}")
            null
        }
    }
    
    /**
     * Check if the link has readable JSON data (vs. encrypted/binary data)
     */
    fun hasReadableData(): Boolean {
        val decoded = getDecodedData()
        return decoded != null && (decoded.startsWith("{") || decoded.startsWith("["))
    }

    /**
     * Check if this link's path indicates potentially encrypted data
     * Currently known encrypted paths: ai_settings, jit_settings
     * @return true if the path is known to potentially contain encrypted data
     */
    fun mightBeEncrypted(): Boolean {
        // Only return true for known encrypted paths
        // Don't assume all *_settings are encrypted
        return path != null && (path == "ai_settings" || path == "jit_settings")
    }
    
    /**
     * Check if this link contains encrypted data by examining the actual content, rather than
     * relying on path naming conventions (see [mightBeEncrypted]).
     * @return true if the data appears to be encrypted
     */
    fun hasEncryptedData(): Boolean {
        if (data == null) return false
        
        return try {
            val decodedData = String(java.util.Base64.getDecoder().decode(data))
            // If it doesn't start with JSON markers and isn't mostly printable, it's likely encrypted
            !decodedData.startsWith("{") && !decodedData.startsWith("[") && !isPrintableText(decodedData)
        } catch (e: Exception) {
            false
        }
    }
    
    /**
     * Decrypt the link data using the provided record key.
     *
     * @param recordKey The record's encryption key
     * @return Decrypted string data, or null if decryption fails
     */
    @JvmOverloads
    fun getDecryptedData(recordKey: ByteArray? = null): String? {
        if (data == null || recordKey == null) return null
        
        return try {
            // Decode Base64 to get encrypted bytes
            val encryptedData = java.util.Base64.getDecoder().decode(data)
            
            // Decrypt using AES-256-GCM (false = use GCM mode)
            val decryptedBytes = decrypt(encryptedData, recordKey, false)
            
            // Convert to string
            String(decryptedBytes, Charsets.UTF_8)
        } catch (e: Exception) {
            // Decryption failed - could be wrong key or not encrypted
            null
        }
    }
    
    /**
     * Get link data - automatically handles both encrypted and plain JSON.
     *
     * Forward-compatible as Keeper evolves the data structures: returns a Map to preserve all
     * fields, even ones this SDK version doesn't know about yet.
     *
     * @param recordKey Optional key for decrypting encrypted link data
     * @return Parsed data as a Map, or null if parsing fails
     */
    @JvmOverloads
    fun getLinkData(recordKey: ByteArray? = null): Map<String, Any?>? {
        if (data == null) return null
        
        // First, try to decode and check if it's plain JSON
        val decodedData = try {
            String(java.util.Base64.getDecoder().decode(data))
        } catch (e: Exception) {
            return null
        }
        
        // If it looks like JSON, parse it directly; if that fails (coincidental ciphertext that
        // happens to start with { or [), fall through to decryption rather than giving up.
        if (decodedData.startsWith("{") || decodedData.startsWith("[")) {
            parseJsonToMap(decodedData)?.let { return it }
        }
        
        // If not JSON and we have a key, try decryption
        if (recordKey != null) {
            val decryptedData = getDecryptedData(recordKey) ?: return null
            return parseJsonToMap(decryptedData)
        }
        
        // Can't parse - not JSON and no key for decryption
        return null
    }
    
    /**
     * Helper method to parse JSON string to Map
     */
    private fun parseJsonToMap(jsonString: String): Map<String, Any?>? {
        return try {
            val jsonElement = Json.parseToJsonElement(jsonString)
            when (jsonElement) {
                is JsonObject -> jsonObjectToMap(jsonElement)
                else -> null
            }
        } catch (e: Exception) {
            null
        }
    }
    
    /**
     * Helper method to check if a string is mostly printable text
     */
    private fun isPrintableText(str: String): Boolean {
        if (str.isEmpty()) return false
        
        val printableCount = str.take(100).count { c ->
            c in ' '..'~' || c == '\n' || c == '\r' || c == '\t'
        }
        
        val sampleSize = minOf(str.length, 100)
        return (printableCount.toFloat() / sampleSize) > 0.9f
    }

    /**
     * Get AI settings data from this link
     * 
     * Encrypted under the owning record's key. Known fields (live-verified):
     * - version: String - settings schema version, e.g. "v1.0.0"
     * - riskLevels: Map - critical/high/medium/low, each with `tags` (allow/deny lists)
     *   and `aiSessionTerminate`
     * 
     * Note: Additional fields may be present in newer versions.
     * The returned Map will preserve all fields sent by the server.
     * 
     * @param recordKey The record's encryption key
     * @return Settings data as a Map, or null if not available
     */
    fun getAiSettingsData(recordKey: ByteArray): Map<String, Any?>? {
        if (path != "ai_settings") return null
        return getLinkData(recordKey)
    }
    
    /**
     * Get JIT (Just-In-Time) settings data from this link
     * 
     * Encrypted under the owning record's key. Known fields (live-verified):
     * - createEphemeral: Boolean
     * - elevate: Boolean
     * - elevationMethod: String
     * - elevationString: String
     * - baseDistinguishedName: String
     * 
     * Note: Additional fields may be present in newer versions.
     * The returned Map will preserve all fields sent by the server.
     * 
     * @param recordKey The record's encryption key
     * @return Settings data as a Map, or null if not available
     */
    fun getJitSettingsData(recordKey: ByteArray): Map<String, Any?>? {
        if (path != "jit_settings") return null
        return getLinkData(recordKey)
    }
    
    /**
     * Get settings data for any current or future settings path.
     *
     * @param settingsPath The path to check (e.g., "ai_settings", "security_settings")
     * @param recordKey The record's encryption key (required for encrypted data)
     * @return Settings data as a Map, or null if path doesn't match or parsing fails
     */
    @JvmOverloads
    fun getSettingsForPath(settingsPath: String, recordKey: ByteArray? = null): Map<String, Any?>? {
        if (path != settingsPath) return null
        return getLinkData(recordKey)
    }

    /**
     * Get PAM settings data from this link; only valid when [path] == "meta".
     *
     * Meta links are self-links (recordUid == owning record) carrying the record's own PAM settings:
     * `allowedSettings`, `rotateOnTermination`, `version`, `no_update_services`. Plain JSON today;
     * the key is accepted for forward compatibility.
     */
    @JvmOverloads
    fun getMetaData(recordKey: ByteArray? = null): Map<String, Any?>? = getSettingsForPath("meta", recordKey)
}

@Serializable
private data class SecretsManagerResponseFile(
    val fileUid: String,
    val fileKey: String,
    val data: String,
    val url: String?, // server may omit url; nullable prevents NPE on deserialization
    val thumbnailUrl: String?
)

@Serializable
private data class SecretsManagerResponse(
    val appData: String? = null,
    val encryptedAppKey: String?,
    val appOwnerPublicKey: String? = null,
    val folders: List<SecretsManagerResponseFolder>?,
    val records: List<SecretsManagerResponseRecord>?,
    val expiresOn: Long? = null,
    val warnings: List<String>? = null
)

@Serializable
data class SecretsManagerDeleteResponse(
    val records: List<SecretsManagerDeleteResponseRecord>
)

@Serializable
data class SecretsManagerDeleteResponseRecord(
    val errorMessage: String? = null,
    val recordUid: String,
    val responseCode: String
)

@Serializable
data class SecretsManagerDeleteFolderResponseRecord(
    val errorMessage: String? = null,
    val folderUid: String,
    val responseCode: String
)

@Serializable
data class SecretsManagerDeleteFolderResponse(
    val folders: List<SecretsManagerDeleteFolderResponseRecord>
)

@Serializable
private data class SecretsManagerAddFileResponse(
    val url: String,
    val parameters: String,
    val successStatusCode: Int
)

data class KeeperSecrets(val appData: AppData, val records: List<KeeperRecord>, val expiresOn: Instant? = null, val warnings: List<String>? = null) {
    fun getRecordByUid(recordUid: String): KeeperRecord? {
        return records.find { it.recordUid == recordUid }
    }

    fun getSecretsByTitle(recordTitle: String): List<KeeperRecord> {
        return records.filter { it.data.title == recordTitle }
    }

    fun getSecretByTitle(recordTitle: String): KeeperRecord? {
        return records.find { it.data.title == recordTitle }
    }
}

@Serializable
data class AppData(val title: String, val type: String)

data class KeeperRecord @JvmOverloads constructor(
    val recordKey: ByteArray,
    val recordUid: String,
    var folderUid: String? = null,
    var folderKey: ByteArray? = null,
    var innerFolderUid: String? = null,
    val data: KeeperRecordData,
    val revision: Long,
    val files: List<KeeperFile>? = null,
    val links: List<KeeperRecordLink>? = null,
    // Appended rather than inserted: Java sees no default arguments, so an interior
    // parameter would shift the constructor Java callers already compile against.
    /**
     * Write permission for this record, set by the backend from how the application's share was
     * configured: `true` when the application may call [updateSecret] on it, `false` when the
     * share is read-only. Informational only; the SDK does not enforce it before an update.
     *
     * The default applies only to direct construction. Records returned by [getSecrets] always
     * carry the server's value, because the field is required in the response envelope.
     */
    val isEditable: Boolean = false
) {
    fun getPassword(): String? {
        val passwordField = data.getField<Password>() ?: return null
        return if (passwordField.value.size > 0) passwordField.value[0] else null
    }

    fun getTitle(): String {
        return data.title
    }

    fun getType(): String {
        return data.type
    }

    fun updatePassword(newPassword: String) {
        val passwordField = data.getField<Password>() ?: throw SecretsManagerException("Password field is not present on the record $recordUid")

        if (passwordField.value.size == 0)
            passwordField.value.add(newPassword)
        else
            passwordField.value[0] = newPassword
    }

    fun getFileByName(fileName: String): KeeperFile? {
        return files?.find { it.data.name == fileName }
    }

    fun getFileByUid(fileUid: String): KeeperFile? {
        return files?.find { it.fileUid == fileUid }
    }
}

data class KeeperFolder(
    val folderKey: ByteArray,
    val folderUid: String,
    val parentUid: String? = null,
    val name: String
)

@Serializable
data class KeeperFolderName(
    val name: String
)

data class KeeperFile(
    val fileKey: ByteArray,
    val fileUid: String,
    val data: KeeperFileData,
    val url: String?, // nullable; server may omit url for files without a download URL
    val thumbnailUrl: String?
)

data class KeeperFileUpload(
    val name: String,
    val title: String,
    val type: String?,
    val data: ByteArray
)

/**
 * Reports whether [storage] holds a federated (OIDC) configuration: its authType is exactly "oauth".
 * Throws [SecretsManagerException] for a case or whitespace variant of "oauth".
 */
fun isOidcConfig(storage: KeyValueStorage): Boolean = isFederated(storage)

@JvmOverloads
fun initializeStorage(storage: KeyValueStorage, oneTimeToken: String, hostName: String? = null) {
    // A federated configuration can't redeem a one-time token. Refuse it before anything is written.
    if (isFederated(storage)) {
        throw SecretsManagerException("A one-time access token cannot be used with a federated (authType 'oauth') configuration")
    }
    val tokenParts = oneTimeToken.split(':')
    val host: String
    val clientKey: String
    if (tokenParts.size == 1) {
        host = hostName ?: throw SecretsManagerException("The hostname must be present in the token or as a parameter")
        clientKey = oneTimeToken
    } else {
        host = when (tokenParts[0].uppercase(Locale.US)) {
            "US" -> "keepersecurity.com"
            "EU" -> "keepersecurity.eu"
            "AU" -> "keepersecurity.com.au"
            "GOV" -> "govcloud.keepersecurity.us"
            "JP" -> "keepersecurity.jp"
            "CA" -> "keepersecurity.ca"
            "IL5" -> "il5.keepersecurity.us"
            else -> tokenParts[0]
        }
        clientKey = tokenParts[1]
        // Layer 2: extended OTT format REGION:clientKey:keyId:serverPublicKey
        when (tokenParts.size) {
            2 -> {} // plain REGION:clientKey
            4 -> {
                val keyId = tokenParts[2]
                if (keyId.isEmpty() || !keyId.all { it.isDigit() }) {
                    throw SecretsManagerException("Extended OTT token: serverPublicKeyId '$keyId' must be a positive integer")
                }
                if (tokenParts[3].length < 80) {
                    throw SecretsManagerException("Extended OTT token: serverPublicKey appears malformed")
                }
                storage.saveString(KEY_SERVER_PUBLIC_KEY_ID, keyId)
                storage.saveString(KEY_SERVER_PUBLIC_KEY, tokenParts[3])
            }
            else -> throw SecretsManagerException("Extended OTT token has unexpected segment count (${tokenParts.size} parts, expected 2 or 4)")
        }
    }
    val clientKeyBytes = webSafe64ToBytes(clientKey)
    val clientKeyHash = hash(clientKeyBytes, CLIENT_ID_HASH_TAG)
    val clientId = bytesToBase64(clientKeyHash)
    val existingClientId = storage.getString(KEY_CLIENT_ID)
    if (existingClientId != null) {
        if (clientId == existingClientId) {
            return   // the storage is already initialized
        }
        throw SecretsManagerException("The storage is already initialized with a different client Id (${existingClientId})")
    }
    storage.saveString(KEY_HOSTNAME, host)
    storage.saveString(KEY_CLIENT_ID, clientId)
    storage.saveBytes(KEY_CLIENT_KEY, clientKeyBytes)
    val keyPair = generateKeyPair()
    storage.saveBytes(KEY_PRIVATE_KEY, keyPair.private.encoded) // private key is stored in DER, to be compatible with other SDK's
    storage.saveBytes(KEY_PUBLIC_KEY, extractPublicRaw(keyPair.public)) // public key stored raw
}

private const val FAST_SECURE_RANDOM_PREFIX = "Fast SecureRandom detected! "
private const val SLOW_SECURE_RANDOM_PREFIX = "Slow SecureRandom detected! "
private const val SLOW_SECURE_RANDOM_MESSAGE = " Install one of the following entropy sources to improve speed of random number generator on your platform: 'haveged' or 'rng-tools'"
private var SecureRandomTestResult = ""

private fun testSecureRandom() {
    if (SecureRandomTestResult.isNotBlank()) {
        if (SecureRandomTestResult.startsWith(SLOW_SECURE_RANDOM_PREFIX)) {
            println(SecureRandomTestResult)
        }
        return
    }
    val es = Executors.newSingleThreadExecutor()
    val future = es.submit(Callable {
        // on some Linux machines the default secure random provider is blocking
        // and waiting too long for entropy to accumulate.
        val secureRandom = SecureRandom.getInstanceStrong()
        secureRandom.nextInt() // could block for many seconds
        true
    })

    try {
        future.get(3, TimeUnit.SECONDS)
        SecureRandomTestResult = FAST_SECURE_RANDOM_PREFIX
    } catch (e: TimeoutException) {
        SecureRandomTestResult = SLOW_SECURE_RANDOM_PREFIX + SLOW_SECURE_RANDOM_MESSAGE
        println(SecureRandomTestResult)
        future.cancel(true)
        throw SecureRandomSlowGenerationException(SecureRandomTestResult)
    } catch (e: InterruptedException) {
        throw SecureRandomException(e.message ?: e.localizedMessage)
    } catch (e: ExecutionException) {
        throw SecureRandomException(e.message ?: e.localizedMessage)
    } catch (e: Exception) {
        throw SecureRandomException(e.message ?: e.localizedMessage)
    }

    es.shutdown()
}

// The fetch after a binding call is best effort: its failure does not reach the caller. An interrupt is not a
// failure of the fetch, though. Swallowing it would hide the interrupt from the caller, so restore the flag.
private fun refetchAfterBinding(options: SecretsManagerOptions, fetch: () -> Unit) {
    try {
        fetch()
    } catch (e: InterruptedException) {
        Thread.currentThread().interrupt()
    } catch (e: Exception) {
        if (options.loggingEnabled) {
            println(e)
        }
    }
}

@ExperimentalSerializationApi
@JvmOverloads
fun getSecrets(options: SecretsManagerOptions, recordsFilter: List<String> = emptyList()): KeeperSecrets {
    val queryOptions = QueryOptions(recordsFilter)
    val (secrets, justBound) = fetchAndDecryptSecrets(options, queryOptions)
    if (justBound) {
        refetchAfterBinding(options) { fetchAndDecryptSecrets(options, queryOptions) }
    }
    return secrets
}

@ExperimentalSerializationApi
@JvmOverloads
fun getSecrets2(options: SecretsManagerOptions, queryOptions: QueryOptions? = null): KeeperSecrets {
    val (secrets, justBound) = fetchAndDecryptSecrets(options, queryOptions)
    if (justBound) {
        refetchAfterBinding(options) { fetchAndDecryptSecrets(options, queryOptions) }
    }
    return secrets
}

@ExperimentalSerializationApi
fun getFolders(options: SecretsManagerOptions): List<KeeperFolder> {
    return fetchAndDecryptFolders(options)
}

// tryGetNotationResults returns a string list with all values specified by the notation or empty list on error.
// It simply logs any errors and continue returning an empty string list on error.
@ExperimentalSerializationApi
fun tryGetNotationResults(options: SecretsManagerOptions, notation: String): List<String> {
    try {
        return getNotationResults(options, notation)
    } catch (e: Exception) {
        if (options.loggingEnabled) {
            println(e.message)
        }
    }
    return emptyList()
}

// Notation:
// keeper://<uid|title>/<field|custom_field>/<type|label>[INDEX][PROPERTY]
// keeper://<uid|title>/file/<filename|fileUID>
// Record title, field label, filename sections need to escape the delimiters /[]\ -> \/ \[ \] \\
//
// GetNotationResults returns selection of the value(s) from a single field as a string list.
// Multiple records or multiple fields found results in error.
// Use record UID or unique record titles and field labels so that notation finds a single record/field.
//
// If field has multiple values use indexes - numeric INDEX specifies the position in the value list
// and PROPERTY specifies a single JSON object property to extract (see examples below for usage)
// If no indexes are provided - whole value list is returned (same as [])
// If PROPERTY is provided then INDEX must be provided too - even if it's empty [] which means all
//
// Extracting two or more but not all field values simultaneously is not supported - use multiple notation requests.
//
// Files are returned as URL safe base64 encoded string of the binary content
//
// Note: Integrations and plugins usually return single string value - result[0] or ""
//
// Examples:
//  RECORD_UID/file/filename.ext             => ["URL Safe Base64 encoded binary content"]
//  RECORD_UID/field/url                     => ["127.0.0.1", "127.0.0.2"] or [] if empty
//  RECORD_UID/field/url[]                   => ["127.0.0.1", "127.0.0.2"] or [] if empty
//  RECORD_UID/field/url[0]                  => ["127.0.0.1"] or error if empty
//  RECORD_UID/custom_field/name[first]      => Error, numeric index is required to access field property
//  RECORD_UID/custom_field/name[][last]     => ["Smith", "Johnson"]
//  RECORD_UID/custom_field/name[0][last]    => ["Smith"]
//  RECORD_UID/custom_field/phone[0][number] => "555-5555555"
//  RECORD_UID/custom_field/phone[1][number] => "777-7777777"
//  RECORD_UID/custom_field/phone[]          => ["{\"number\": \"555-555...\"}", "{\"number\": \"777...\"}"]
//  RECORD_UID/custom_field/phone[0]         => ["{\"number\": \"555-555...\"}"]

// GetNotationResults returns a string list with all values specified by the notation or throws an error.
// Use TryGetNotationResults to just log errors and continue returning an empty string list on error.
@ExperimentalSerializationApi
fun getNotationResults(options: SecretsManagerOptions, notation: String): List<String> {
    val result = mutableListOf<String>()

    val parsedNotation = parseNotation(notation) // prefix, record, selector, footer
    if (parsedNotation.size < 3)
        throw SecretsManagerException("Invalid notation '$notation'")

    val selector = parsedNotation[2].text?.first ?: // type|title|notes or file|field|custom_field
        throw SecretsManagerException("Invalid notation '$notation'")
    val recordToken = parsedNotation[1].text?.first ?: // UID or Title
        throw SecretsManagerException("Invalid notation '$notation'")

    // to minimize traffic - if it looks like a Record UID try to pull a single record
    var records = listOf<KeeperRecord>()
    if (recordToken.matches(Regex("""^[A-Za-z0-9_-]{22}$"""))) {
        val secrets = getSecrets(options, listOf<String>(recordToken))
        records = secrets.records
        // Remove duplicate UIDs - shortcuts/linked records both shared to same KSM App
        if (records.size > 1) {
            records = records.distinctBy { it.recordUid }
        }
    }

    // If RecordUID is not found - pull all records and search by title
    if (records.isEmpty()) {
        val secrets = getSecrets(options)
        records = secrets.records.filter { it.data.title == recordToken }
    }

    if (records.size > 1)
        throw SecretsManagerException("Notation error - multiple records match record '$recordToken'")
    if (records.isEmpty())
        throw SecretsManagerException("Notation error - no records match record '$recordToken'")

    val record = records[0]
    val parameter = parsedNotation[2].parameter?.first
    val index1 = parsedNotation[2].index1?.first
    //val index2 = parsedNotation[2].index2?.first

    when (selector.lowercase()) {
        "type" -> result.add(record.data.type)
        "title" -> result.add(record.data.title)
        "notes" -> if (record.data.notes != null) result.add(record.data.notes!!)
        "file" -> {
            if (parameter == null)
                throw SecretsManagerException("Notation error - Missing required parameter: filename or file UID for files in record '$recordToken'")
            if ((record.files?.size ?: 0) < 1)
                throw SecretsManagerException("Notation error - Record $recordToken has no file attachments.")
            val files = record.files!!.filter { parameter == it.data.name || parameter == it.data.title || parameter == it.fileUid }
            // file searches do not use indexes and rely on unique file names or fileUid
            if (files.size > 1)
                throw SecretsManagerException("Notation error - Record $recordToken has multiple files matching the search criteria '$parameter'")
            if (files.isEmpty())
                throw SecretsManagerException("Notation error - Record $recordToken has no files matching the search criteria '$parameter'")
            val contents = downloadFile(options, files[0])
            val text = webSafe64FromBytes(contents)
            result.add(text)
        }
        "field", "custom_field" -> {
            if (parameter == null)
                throw SecretsManagerException("Notation error - Missing required parameter for the field (type or label): ex. /field/type or /custom_field/MyLabel")

            val fields = when(selector.lowercase()) {
                "field" -> record.data.fields
                "custom_field" -> record.data.custom
                else -> throw SecretsManagerException("Notation error - Expected /field or /custom_field but found /$selector")
            }

            val flds = fields.filter { parameter == fieldType(it) || parameter == it.label }
            if (flds.size > 1)
                throw SecretsManagerException("Notation error - Record $recordToken has multiple fields matching the search criteria '$parameter'")
            if (flds.isEmpty())
                throw SecretsManagerException("Notation error - Record $recordToken has no fields matching the search criteria '$parameter'")
            val field = flds[0]
            //val fieldType = fieldType(field)

            val idx = index1?.toIntOrNull() ?: -1 // -1 full value
            // valid only if [] or missing - ex. /field/phone or /field/phone[]
            if (idx == -1 && !(parsedNotation[2].index1?.second.isNullOrEmpty() || parsedNotation[2].index1?.second == "[]"))
                throw SecretsManagerException("Notation error - Invalid field index $idx")

            val valuesCount = getFieldValuesCount(field)
            if (idx >= valuesCount)
                throw SecretsManagerException("Notation error - Field index out of bounds $idx >= $valuesCount for field $parameter")

            //val fullObjValue = (parsedNotation[2].index2?.second.isNullOrEmpty() || parsedNotation[2].index2?.second == "[]")
            val objPropertyName = parsedNotation[2].index2?.first

            val res = getFieldStringValues(field, idx, objPropertyName)
            val expectedSize = if (idx >= 0) 1 else valuesCount
            if (res.size != expectedSize && options.loggingEnabled)
                println("Notation warning - extracted ${res.size} out of $valuesCount values for '$objPropertyName' property.")
            if (res.isNotEmpty())
                result.addAll(res)
        }
        else -> throw SecretsManagerException("Invalid notation '$notation'")
    }
    return result
}

@ExperimentalSerializationApi
fun deleteSecret(options: SecretsManagerOptions, recordUids: List<String>): SecretsManagerDeleteResponse {
    val payload = prepareDeletePayload(options.storage, recordUids)
    val responseData = postQuery(options, "delete_secret", payload)
    val response: SecretsManagerDeleteResponse = nonStrictJson.decodeFromString(bytesToString(responseData))
    for (r in response.records) {
        if (r.responseCode != "ok" && options.loggingEnabled) {
            System.err.println("Failed to delete record ${r.recordUid}: ${r.responseCode} ${r.errorMessage ?: ""}")
        }
    }
    return response
}

@ExperimentalSerializationApi
fun deleteFolder(options: SecretsManagerOptions, folderUids: List<String>, forceDeletion: Boolean = false): SecretsManagerDeleteFolderResponse {
    val payload = prepareDeleteFolderPayload(options.storage, folderUids, forceDeletion)
    val responseData = postQuery(options, "delete_folder", payload)
    val response: SecretsManagerDeleteFolderResponse = nonStrictJson.decodeFromString(bytesToString(responseData))
    for (f in response.folders) {
        if (f.responseCode != "ok" && options.loggingEnabled) {
            System.err.println("Failed to delete folder ${f.folderUid}: ${f.responseCode} ${f.errorMessage ?: ""}")
        }
    }
    return response
}

@ExperimentalSerializationApi
fun updateSecret(options: SecretsManagerOptions, record: KeeperRecord, transactionType: UpdateTransactionType? = null) {
    updateSecretWithOptions(options, record, UpdateOptions(transactionType, null))
}

@ExperimentalSerializationApi
fun updateSecretWithOptions(options: SecretsManagerOptions, record: KeeperRecord, updateOptions: UpdateOptions? = null) {
    val payload = prepareUpdatePayload(options.storage, record, updateOptions)
    postQuery(options, "update_secret", payload)
}

@ExperimentalSerializationApi
fun completeTransaction(options: SecretsManagerOptions, recordUid: String, rollback: Boolean = false) {
    val payload = prepareCompleteTransactionPayload(options.storage, recordUid)
    val path = if (rollback) "rollback_secret_update" else "finalize_secret_update"
    postQuery(options, path, payload)
}

@ExperimentalSerializationApi
fun addCustomField(record: KeeperRecord, field: KeeperRecordField) {
    if (field.javaClass.superclass == KeeperRecordField::class.java) {
        record.data.custom.add(field)
    }
}

@ExperimentalSerializationApi
@JvmOverloads
fun createSecret(options: SecretsManagerOptions, folderUid: String, recordData: KeeperRecordData, secrets: KeeperSecrets = getSecrets(options)): String {
    val recordFromFolder = secrets.records.find { it.folderUid == folderUid }
    if (recordFromFolder?.folderKey == null) {
        throw SecretsManagerException("Unable to create record - folder key for $folderUid not found")
    }
    val payload = prepareCreatePayload(options.storage, CreateOptions(folderUid), recordData, recordFromFolder.folderKey!!)
    postQuery(options, "create_secret", payload)
    return payload.recordUid
}

@ExperimentalSerializationApi
@JvmOverloads
fun createSecret2(options: SecretsManagerOptions, createOptions: CreateOptions, recordData: KeeperRecordData, folders: List<KeeperFolder> = getFolders(options)): String {
    val sharedFolder: KeeperFolder = folders.find { it.folderUid == createOptions.folderUid }
        ?: throw SecretsManagerException("Unable to create record - folder key for ${createOptions.folderUid} not found")
    val payload = prepareCreatePayload(options.storage, createOptions, recordData, sharedFolder.folderKey)
    postQuery(options, "create_secret", payload)
    return payload.recordUid
}

@ExperimentalSerializationApi
@JvmOverloads
fun createFolder(options: SecretsManagerOptions, createOptions: CreateOptions, folderName: String, folders: List<KeeperFolder> = getFolders(options)): String {
    val sharedFolder: KeeperFolder = folders.find { it.folderUid == createOptions.folderUid }
        ?: throw SecretsManagerException("Unable to create folder - folder key for ${createOptions.folderUid} not found")
    val payload = prepareCreateFolderPayload(options.storage, createOptions, folderName, sharedFolder.folderKey)
    postQuery(options, "create_folder", payload)
    return payload.folderUid
}

@ExperimentalSerializationApi
@JvmOverloads
fun updateFolder(options: SecretsManagerOptions, folderUid: String, folderName: String, folders: List<KeeperFolder> = getFolders(options)) {
    val folder: KeeperFolder = folders.find { it.folderUid == folderUid }
        ?: throw SecretsManagerException("Unable to update folder - folder key for $folderUid not found")
    val payload = prepareUpdateFolderPayload(options.storage, folderUid, folderName, folder.folderKey)
    postQuery(options, "update_folder", payload)
}

@ExperimentalSerializationApi
fun uploadFile(options: SecretsManagerOptions, ownerRecord: KeeperRecord, file: KeeperFileUpload): String {
    val payloadAndFile = prepareFileUploadPayload(options.storage, ownerRecord, file)
    val responseData = postQuery(options, "add_file", payloadAndFile.payload)
    val response = nonStrictJson.decodeFromString<SecretsManagerAddFileResponse>(bytesToString(responseData))
    val uploadResult = uploadFile(response.url, response.parameters, payloadAndFile.encryptedFile, options.proxyUrl, options.allowUnverifiedCertificate, options.connectTimeoutMillis, options.readTimeoutMillis)
    if (uploadResult.statusCode != response.successStatusCode) {
        throw SecretsManagerException("Upload failed (${bytesToString(uploadResult.data)}), code ${uploadResult.statusCode}")
    }
    return payloadAndFile.payload.fileRecordUid
}

fun downloadFile(options: SecretsManagerOptions, file: KeeperFile): ByteArray {
    val url = file.url ?: throw SecretsManagerException("File ${file.fileUid} has no download URL")
    return downloadFileFromUrl(file, url, options.proxyUrl, options.allowUnverifiedCertificate, options.connectTimeoutMillis, options.readTimeoutMillis)
}

@JvmOverloads
fun downloadFile(file: KeeperFile, proxyUrl: String? = null): ByteArray {
    val url = file.url ?: throw SecretsManagerException("File ${file.fileUid} has no download URL")
    return downloadFileFromUrl(file, url, proxyUrl, false)
}

fun downloadThumbnail(options: SecretsManagerOptions, file: KeeperFile): ByteArray {
    if (file.thumbnailUrl == null) {
        throw SecretsManagerException("Thumbnail does not exist for the file ${file.fileUid}")
    }
    return downloadFileFromUrl(file, file.thumbnailUrl, options.proxyUrl, options.allowUnverifiedCertificate, options.connectTimeoutMillis, options.readTimeoutMillis)
}

@JvmOverloads
fun downloadThumbnail(file: KeeperFile, proxyUrl: String? = null): ByteArray {
    if (file.thumbnailUrl == null) {
        throw SecretsManagerException("Thumbnail does not exist for the file ${file.fileUid}")
    }
    return downloadFileFromUrl(file, file.thumbnailUrl, proxyUrl, false)
}

private fun downloadFileFromUrl(file: KeeperFile, url: String, proxyUrl: String? = null, allowUnverifiedCertificate: Boolean = false, connectTimeoutMillis: Int = DEFAULT_CONNECT_TIMEOUT_MS, readTimeoutMillis: Int = DEFAULT_READ_TIMEOUT_MS): ByteArray {
    val connection = openProxiedConnection(url, proxyUrl, allowUnverifiedCertificate)
    try {
        connection.connectTimeout = connectTimeoutMillis
        connection.readTimeout = readTimeoutMillis
        connection.requestMethod = "GET"
        val statusCode = connection.checkedResponseCode(proxyUrl, url)
        val data = when {
            connection.errorStream != null -> connection.errorStream.readBytes()
            else -> connection.inputStream.readBytes()
        }
        if (statusCode != HTTP_OK) {
            throw SecretsManagerException(String(data))
        }
        return decrypt(data, file.fileKey)
    } finally {
        connection.disconnect()
    }
}

private fun uploadFile(url: String, parameters: String, fileData: ByteArray, proxyUrl: String?, allowUnverifiedCertificate: Boolean = false, connectTimeoutMillis: Int = DEFAULT_CONNECT_TIMEOUT_MS, readTimeoutMillis: Int = DEFAULT_READ_TIMEOUT_MS): KeeperHttpResponse {
    var statusCode: Int
    var data: ByteArray
    val boundary = String.format("----------%x", Instant.now().epochSecond)
    val boundaryBytes: ByteArray = stringToBytes("\r\n--$boundary")
    val paramJson = Json.parseToJsonElement(parameters) as JsonObject
    val connection = openProxiedConnection(url, proxyUrl, allowUnverifiedCertificate)
    try {
        connection.connectTimeout = connectTimeoutMillis
        connection.readTimeout = readTimeoutMillis
        connection.requestMethod = "POST"
        connection.useCaches = false
        connection.doInput = true
        connection.doOutput = true
        connection.setRequestProperty("Content-Type", "multipart/form-data; boundary=$boundary")
        try {
            connection.outputStream.use { os ->
                for (param in paramJson.entries) {
                    os.write(boundaryBytes)
                    os.write(stringToBytes("\r\nContent-Disposition: form-data; name=\"${param.key}\"\r\n\r\n${param.value.jsonPrimitive.content}"))
                }
                os.write(boundaryBytes)
                os.write(stringToBytes("\r\nContent-Disposition: form-data; name=\"file\"\r\nContent-Type: application/octet-stream\r\n\r\n"))
                os.write(fileData)
                os.write(boundaryBytes)
                os.write(stringToBytes("--\r\n"))
            }
        } catch (e: IOException) {
            // For tunneled HTTPS connections the JDK can throw here when the CONNECT tunnel fails.
            if (e.message?.contains("407") == true) {
                val resolved = resolveProxy(proxyUrl, url)
                if (resolved != null && resolved.hasCredentials) {
                    val isAmbientCredentials = !resolved.isExplicit
                    throw SecretsManagerException(proxyAuthFailureMessage(e.message, isAmbientCredentials), e)
                }
            }
            throw e
        }
        statusCode = connection.checkedResponseCode(proxyUrl, url)
        data = when {
            connection.errorStream != null -> connection.errorStream.readBytes()
            else -> connection.inputStream.readBytes()
        }
    } finally {
        connection.disconnect()
    }
    return KeeperHttpResponse(statusCode, data)
}

@ExperimentalSerializationApi
private fun fetchAndDecryptSecrets(
    options: SecretsManagerOptions,
    queryOptions: QueryOptions?
): Pair<KeeperSecrets, Boolean> {
    val storage = options.storage
    val payload = prepareGetPayload(storage, queryOptions)
    val responseData = postQuery(options, "get_secret", payload)
    val jsonString = bytesToString(responseData)
    val response = nonStrictJson.decodeFromString<SecretsManagerResponse>(jsonString)
    var justBound = false
    val appKey: ByteArray
    // A federated client is never bound: its configuration already holds the app key.
    if (response.encryptedAppKey != null && !isFederated(storage)) {
        justBound = true
        val clientKey = storage.getBytes(KEY_CLIENT_KEY) ?: throw SecretsManagerException("Client key is missing from the storage")
        appKey = decrypt(response.encryptedAppKey, clientKey)
        storage.saveBytes(KEY_APP_KEY, appKey)
        storage.delete(KEY_CLIENT_KEY)
        storage.delete(KEY_PUBLIC_KEY)
        response.appOwnerPublicKey?.let {
            storage.saveString(KEY_OWNER_PUBLIC_KEY, it)
        }
    } else {
        appKey = storage.getBytes(KEY_APP_KEY) ?: throw SecretsManagerException("App key is missing from the storage")
    }
    // Records created via non-SDK clients in shared folders appear in response.records[]
    // with innerFolderUid set; their recordKey is encrypted with the folder key, not the app key.
    val folderKeyMap: Map<String, ByteArray> = response.folders
        ?.mapNotNull { f ->
            try { f.folderUid to decrypt(f.folderKey, appKey) } catch (e: Exception) { null }
        }?.toMap() ?: emptyMap()

    val records: MutableList<KeeperRecord> = mutableListOf()
    if (response.records != null) {
        response.records.forEach {
            try {
                val decryptKey = if (it.innerFolderUid != null && folderKeyMap.containsKey(it.innerFolderUid)) {
                    folderKeyMap[it.innerFolderUid]!!
                } else {
                    appKey
                }
                val recordKey = decrypt(it.recordKey, decryptKey)
                val decryptedRecord = decryptRecord(it, recordKey, options)
                if (decryptedRecord != null) {
                    if (it.innerFolderUid != null && folderKeyMap.containsKey(it.innerFolderUid)) {
                        decryptedRecord.folderUid = it.innerFolderUid
                        decryptedRecord.folderKey = folderKeyMap[it.innerFolderUid]
                    }
                    records.add(decryptedRecord)
                }
            } catch (e: Exception) {
                if (options.loggingEnabled) {
                    System.err.println("Record ${it.recordUid} skipped due to error: ${e.javaClass.simpleName}, ${e.message}")
                }
            }
        }
    }
    if (response.folders != null) {
        response.folders.forEach { folder ->
            try {
                val folderKey = decrypt(folder.folderKey, appKey)
                folder.records!!.forEach { record ->
                    try {
                        val recordKey = decrypt(record.recordKey, folderKey)
                        val decryptedRecord = decryptRecord(record, recordKey, options)
                        if (decryptedRecord != null) {
                            decryptedRecord.folderUid = folder.folderUid
                            decryptedRecord.folderKey = folderKey
                            records.add(decryptedRecord)
                        }
                    } catch (e: Exception) {
                        if (options.loggingEnabled) {
                            System.err.println("Record ${record.recordUid} in folder ${folder.folderUid} skipped due to error: ${e.javaClass.simpleName}, ${e.message}")
                        }
                    }
                }
            } catch (e: Exception) {
                if (options.loggingEnabled) {
                    System.err.println("Folder ${folder.folderUid} skipped due to error: ${e.javaClass.simpleName}, ${e.message}")
                }
            }
        }
    }
    val appData = if (response.appData == null)
        AppData("", "") else
        nonStrictJson.decodeFromString(bytesToString(decrypt(webSafe64ToBytes(response.appData), appKey)))
    val warnings = if (response.warnings == null || response.warnings.isEmpty()) null else response.warnings
    val secrets = KeeperSecrets(
        appData,
        records,
        if (response.expiresOn != null && response.expiresOn > 0) Instant.ofEpochMilli(response.expiresOn) else null,
        warnings)
    return Pair(secrets, justBound)
}

@ExperimentalSerializationApi
private fun decryptRecord(record: SecretsManagerResponseRecord, recordKey: ByteArray, options: SecretsManagerOptions): KeeperRecord? {
    val decryptedRecord = decrypt(record.data, recordKey)

    val files: MutableList<KeeperFile> = mutableListOf()

    if (record.files != null) {
        record.files.forEach {
            try {
                val fileKey = decrypt(it.fileKey, recordKey)
                val decryptedFile = decrypt(it.data, fileKey)
                files.add(
                    KeeperFile(
                        fileKey,
                        it.fileUid,
                        Json.decodeFromString(bytesToString(decryptedFile)),
                        it.url,
                        it.thumbnailUrl
                    )
                )
            } catch (e: Exception) {
                if (options.loggingEnabled) {
                    System.err.println("File ${it.fileUid} skipped due to error: ${e.javaClass.simpleName}, ${e.message}")
                }
            }
        }
    }

    // When SDK is behind/ahead of record/field type definitions then
    // strict mapping between JSON attributes and object properties
    // will fail on any unknown field/key - currently just log the error
    // and continue without the field - NB! field will be lost on save
    var recordData: KeeperRecordData? = null
    try {
        recordData = Json.decodeFromString<KeeperRecordData>(bytesToString(decryptedRecord))
    } catch (e: Exception) {
        // Get record type safely without parsing the entire record
        val recordType = try {
            val jsonElement = Json.parseToJsonElement(bytesToString(decryptedRecord))
            jsonElement.jsonObject["type"]?.jsonPrimitive?.content ?: "unknown"
        } catch (_: Exception) {
            "unknown"
        }

        // Get detailed error information
        val errorDetails = when (e) {
            is SerializationException -> {
                when {
                    e.message?.contains("Polymorphic serializer was not found") == true -> {
                        val unknownType = e.message?.substringAfter("class discriminator '")?.substringBefore("'")
                        "Unknown field type: '$unknownType'"
                    }
                    e.message?.contains("Encountered unknown key") == true -> {
                        val unknownKey = e.message?.substringAfter("unknown key '")?.substringBefore("'")
                        "Unknown field property: '$unknownKey'"
                    }
                    else -> "Serialization error: ${e.message}"
                }
            }
            else -> "Unexpected error: ${e.message}"
        }

        if (options.loggingEnabled) {
            println("""
            Record ${record.recordUid} (type: $recordType) parsing error:
            Error: $errorDetails
            This may occur if the Keeper Secrets Manager (KSM) SDK version you're using is not compatible with the record's data schema.
            Please ensure that you are using the latest version of the KSM SDK. If the issue persists, contact support@keepersecurity.com for assistance.
            """.trimIndent()
            )
        }
        try {
            // Attempt to parse with non-strict JSON parser for recovery
            recordData = nonStrictJson.decodeFromString<KeeperRecordData>(bytesToString(decryptedRecord))
        } catch (e2: Exception) {
            val secondaryError = when (e2) {
                is SerializationException -> {
                    "Serialization error during non-strict parsing: ${e2.message}"
                }
                else -> "Unexpected error during non-strict parsing: ${e2.message}"
            }
            if (options.loggingEnabled) {
                println("""
                Failed to parse record ${record.recordUid} (type: $recordType) even with non-strict parser.
                Error: $secondaryError
                Record will be skipped.
                """.trimIndent()
                )
            }
        }
    }

    return if (recordData != null) KeeperRecord(
        recordKey = recordKey,
        recordUid = record.recordUid,
        folderUid = null,
        folderKey = null,
        innerFolderUid = record.innerFolderUid,
        data = recordData,
        revision = record.revision,
        files = files,
        links = record.links,
        isEditable = record.isEditable
    ) else null
}

@ExperimentalSerializationApi
private fun fetchAndDecryptFolders(
    options: SecretsManagerOptions
): List<KeeperFolder> {
    val storage = options.storage
    val payload = prepareGetPayload(storage, null)
    val responseData = postQuery(options, "get_folders", payload)
    val jsonString = bytesToString(responseData)
    val response = nonStrictJson.decodeFromString<SecretsManagerResponse>(jsonString)
    if (response.folders == null) {
        return emptyList()
    }
    val folders: MutableList<KeeperFolder> = mutableListOf()
    val appKey = storage.getBytes(KEY_APP_KEY) ?: throw SecretsManagerException("App key is missing from the storage")
    response.folders.forEach { folder ->
        try {
            val folderKey: ByteArray = if (folder.parent == null) {
                decrypt(folder.folderKey, appKey)
            } else {
                val sharedFolderKey = getSharedFolderKey(folders, response.folders, folder.parent) ?: throw SecretsManagerException("Folder data inconsistent - unable to locate shared folder")
                decrypt(folder.folderKey, sharedFolderKey, true)
            }
            val decryptedData = decrypt(folder.data!!, folderKey, true)
            val folderNameJson = bytesToString(decryptedData)
            val folderName = nonStrictJson.decodeFromString<KeeperFolderName>(folderNameJson)
            folders.add(KeeperFolder(folderKey, folder.folderUid, folder.parent, folderName.name))
        } catch (e: Exception) {
            if (options.loggingEnabled) {
                // Same shape as the skip diagnostics in fetchAndDecryptSecrets. The class name
                // matters because the common causes (a null data field, a tag mismatch) carry no
                // message, which would otherwise log "skipped due to error: null".
                System.err.println("Folder ${folder.folderUid} skipped due to error: ${e.javaClass.simpleName}, ${e.message}")
            }
        }
    }
    return folders
}

private fun getSharedFolderKey(folders: List<KeeperFolder>, responseFolders: List<SecretsManagerResponseFolder>, parent: String): ByteArray? {
    val visited = HashSet<String>()
    var currentParent = parent
    while (visited.add(currentParent)) {
        val parentFolder = responseFolders.find { x -> x.folderUid == currentParent } ?: return null
        currentParent = parentFolder.parent ?: return folders.find { it.folderUid == parentFolder.folderUid }?.folderKey
    }
    throw SecretsManagerException("Folder data inconsistent - parent cycle detected at folder UID $currentParent")
}

// Every payload builder starts here, so a broken federated configuration fails before anything is
// encrypted or sent.
private fun requireClientId(storage: KeyValueStorage): String {
    checkFederatedConfig(storage)
    return storage.getString(KEY_CLIENT_ID) ?: throw SecretsManagerException("Client Id is missing from the configuration")
}

private fun requireOwnerPublicKey(storage: KeyValueStorage): ByteArray =
    storage.getBytes(KEY_OWNER_PUBLIC_KEY) ?: throw SecretsManagerException(
        if (isFederated(storage)) OIDC_OWNER_KEY_MISSING else "Application owner public key is missing from the configuration"
    )

private fun prepareGetPayload(
    storage: KeyValueStorage,
    queryOptions: QueryOptions?
): GetPayload {
    val clientId = requireClientId(storage)
    val payload = GetPayload(
        KEEPER_CLIENT_VERSION,
        clientId,
        null,
        null
    )
    val appKey = storage.getBytes(KEY_APP_KEY)
    // A federated client never binds, so it never sends a public key (requireClientId checked its appKey).
    if (appKey == null && !isFederated(storage)) {
        val publicKey = storage.getBytes(KEY_PUBLIC_KEY) ?: throw SecretsManagerException("Public key is missing from the storage")
        payload.publicKey = bytesToBase64(publicKey)
    }
    if (queryOptions != null) {
        if (queryOptions.recordsFilter.isNotEmpty()) {
            payload.requestedRecords = queryOptions.recordsFilter
        }
        if (queryOptions.foldersFilter.isNotEmpty()) {
            payload.requestedFolders = queryOptions.foldersFilter
        }
        if (queryOptions.requestLinks != null) {
            payload.requestLinks = queryOptions.requestLinks
        }
    }
    return payload
}

@ExperimentalSerializationApi
private fun prepareDeletePayload(
    storage: KeyValueStorage,
    recordUids: List<String>
): DeletePayload {
    val clientId = requireClientId(storage)
    return DeletePayload(KEEPER_CLIENT_VERSION, clientId, recordUids)
}

@ExperimentalSerializationApi
private fun prepareDeleteFolderPayload(
    storage: KeyValueStorage,
    folderUids: List<String>,
    forceDeletion: Boolean
): DeleteFolderPayload {
    val clientId = requireClientId(storage)
    return DeleteFolderPayload(KEEPER_CLIENT_VERSION, clientId, folderUids, forceDeletion)
}

@ExperimentalSerializationApi
private fun prepareUpdatePayload(
    storage: KeyValueStorage,
    record: KeeperRecord,
    updateOptions: UpdateOptions? = null
): UpdatePayload {
    val clientId = requireClientId(storage)

    updateOptions?.linksToRemove?.takeIf { it.isNotEmpty() }?.let {
        val frefs = record.data.getField<FileRef>()
        if (frefs?.value?.isNotEmpty() == true){
            frefs.value.removeAll(it)
        }
    }

    val recordBytes = stringToBytes(Json.encodeToString(record.data))
    val encryptedRecord = encrypt(recordBytes, record.recordKey)

    return UpdatePayload(
        clientVersion = KEEPER_CLIENT_VERSION,
        clientId = clientId,
        recordUid = record.recordUid,
        data = webSafe64FromBytes(encryptedRecord),
        revision = record.revision,
        transactionType = updateOptions?.transactionType,
        links2Remove = updateOptions?.linksToRemove
    )
}

@ExperimentalSerializationApi
private fun prepareCompleteTransactionPayload(
    storage: KeyValueStorage,
    recordUid: String
): CompleteTransactionPayload {
    val clientId = requireClientId(storage)
    return CompleteTransactionPayload(KEEPER_CLIENT_VERSION, clientId, recordUid)
}

@ExperimentalSerializationApi
private fun prepareCreatePayload(
    storage: KeyValueStorage,
    createOptions: CreateOptions,
    recordData: KeeperRecordData,
    folderKey: ByteArray
): CreatePayload {
    val clientId = requireClientId(storage)
    val ownerPublicKey = requireOwnerPublicKey(storage)
    val recordBytes = stringToBytes(Json.encodeToString(recordData))
    val recordKey = getRandomBytes(32)
    val recordUid = generateUid()
    val encryptedRecord = encrypt(recordBytes, recordKey)
    val encryptedRecordKey = publicEncrypt(recordKey, ownerPublicKey)
    val encryptedFolderKey = encrypt(recordKey, folderKey)
    return CreatePayload(KEEPER_CLIENT_VERSION, clientId,
        webSafe64FromBytes(recordUid),
        bytesToBase64(encryptedRecordKey),
        createOptions.folderUid,
        bytesToBase64(encryptedFolderKey),
        webSafe64FromBytes(encryptedRecord),
        createOptions.subFolderUid)
}

@ExperimentalSerializationApi
private fun prepareCreateFolderPayload(
    storage: KeyValueStorage,
    createOptions: CreateOptions,
    folderName: String,
    sharedFolderKey: ByteArray
): CreateFolderPayload {
    val clientId = requireClientId(storage)
    val folderDataBytes = stringToBytes(Json.encodeToString(KeeperFolderName(folderName)))
    val folderKey = getRandomBytes(32)
    val folderUid = generateUid()
    val encryptedFolderData = encrypt(folderDataBytes, folderKey, true)
    val encryptedFolderKey = encrypt(folderKey, sharedFolderKey, true)
    return CreateFolderPayload(KEEPER_CLIENT_VERSION, clientId,
        webSafe64FromBytes(folderUid),
        createOptions.folderUid,
        webSafe64FromBytes(encryptedFolderKey),
        webSafe64FromBytes(encryptedFolderData),
        createOptions.subFolderUid)
}

@ExperimentalSerializationApi
private fun prepareUpdateFolderPayload(
    storage: KeyValueStorage,
    folderUid: String,
    folderName: String,
    folderKey: ByteArray
): UpdateFolderPayload {
    val clientId = requireClientId(storage)
    val folderDataBytes = stringToBytes(Json.encodeToString(KeeperFolderName(folderName)))
    val encryptedFolderData = encrypt(folderDataBytes, folderKey, true)
    return UpdateFolderPayload(KEEPER_CLIENT_VERSION, clientId,
        folderUid,
        webSafe64FromBytes(encryptedFolderData))
}

@ExperimentalSerializationApi
private fun prepareFileUploadPayload(
    storage: KeyValueStorage,
    ownerRecord: KeeperRecord,
    file: KeeperFileUpload
): FileUploadPayloadAndFile {
    val clientId = requireClientId(storage)
    val ownerPublicKey = requireOwnerPublicKey(storage)

    val fileData = KeeperFileData(
        file.title,
        file.name,
        file.type,
        file.data.size.toLong(),
        Instant.now().toEpochMilli()
    )

    val fileRecordBytes = stringToBytes(Json.encodeToString(fileData))
    val fileRecordKey = getRandomBytes(32)
    val fileRecordUid = webSafe64FromBytes(getRandomBytes(16))
    val encryptedFileRecord = encrypt(fileRecordBytes, fileRecordKey)
    val encryptedFileRecordKey = publicEncrypt(fileRecordKey, ownerPublicKey)
    val encryptedLinkKey = encrypt(fileRecordKey, ownerRecord.recordKey)
    val encryptedFileData = encrypt(file.data, fileRecordKey)

    val fileRef = ownerRecord.data.getField<FileRef>()
    if (fileRef == null) {
        ownerRecord.data.fields.add(FileRef(value = mutableListOf(fileRecordUid)))
    } else {
        fileRef.value.add(fileRecordUid)
    }
    val ownerRecordBytes = stringToBytes(Json.encodeToString(ownerRecord.data))
    val encryptedOwnerRecord = encrypt(ownerRecordBytes, ownerRecord.recordKey)

    return FileUploadPayloadAndFile(
        FileUploadPayload(KEEPER_CLIENT_VERSION, clientId,
            fileRecordUid,
            bytesToBase64(encryptedFileRecordKey),
            webSafe64FromBytes(encryptedFileRecord),
            ownerRecord.recordUid,
            webSafe64FromBytes(encryptedOwnerRecord),
            ownerRecord.revision,
            bytesToBase64(encryptedLinkKey),
            encryptedFileData.size
        ),
        encryptedFileData
    )
}

fun cachingPostFunction(url: String, transmissionKey: TransmissionKey, payload: EncryptedPayload): KeeperHttpResponse {
    return try {
        val response = postFunction(url, transmissionKey, payload, false)
        if (response.statusCode == HTTP_OK) {
            saveCachedValue(transmissionKey.key + response.data)
        }
        response
    } catch (e: Exception) {
        val cachedData = try {
            getCachedValue()
        } catch (cacheE: Exception) {
            throw SecretsManagerException("KSM request failed and no cached data is available: ${e.message}", e)
        }
        System.err.println("WARNING: KSM request failed (${e.message}); serving stale cached secrets. " +
            "Note: cachingPostFunction cannot use SecretsManagerOptions.proxyUrl; ambient env proxies " +
            "(HTTPS_PROXY, https.proxyHost) still apply. To use an explicit proxyUrl, use the default " +
            "postFunction instead of cachingPostFunction.")
        val cachedTransmissionKey = cachedData.copyOfRange(0, 32)
        transmissionKey.key = cachedTransmissionKey
        val data = cachedData.copyOfRange(32, cachedData.size)
        KeeperHttpResponse(HTTP_OK, data)
    }
}

// Kept as an explicit overload rather than a default argument on the function below: this is the
// arity Java callers and cachingPostFunction already compile against. No @JvmOverloads, because
// there are no default arguments here for it to generate overloads from.
fun postFunction(
    url: String,
    transmissionKey: TransmissionKey,
    payload: EncryptedPayload,
    allowUnverifiedCertificate: Boolean
): KeeperHttpResponse = postFunction(url, transmissionKey, payload, allowUnverifiedCertificate, null)

fun postFunction(
    url: String,
    transmissionKey: TransmissionKey,
    payload: EncryptedPayload,
    allowUnverifiedCertificate: Boolean,
    proxyUrl: String? = null,
    connectTimeoutMillis: Int = DEFAULT_CONNECT_TIMEOUT_MS,
    readTimeoutMillis: Int = DEFAULT_READ_TIMEOUT_MS,
): KeeperHttpResponse {
    var statusCode: Int
    var data: ByteArray
    val connection = openProxiedConnection(url, proxyUrl, allowUnverifiedCertificate)
    try {
        connection.connectTimeout = connectTimeoutMillis
        connection.readTimeout = readTimeoutMillis
        connection.requestMethod = "POST"
        connection.doOutput = true
        connection.setRequestProperty("PublicKeyId", transmissionKey.publicKeyId.toString())
        connection.setRequestProperty("TransmissionKey", bytesToBase64(transmissionKey.encryptedKey))
        connection.setRequestProperty("Authorization", payload.authorizationHeader())
        try {
            connection.outputStream.write(payload.payload)
            connection.outputStream.flush()
        } catch (e: IOException) {
            // For tunneled HTTPS connections the JDK throws here when the CONNECT tunnel fails.
            if (e.message?.contains("407") == true) {
                val resolved = resolveProxy(proxyUrl, url)
                if (resolved != null && resolved.hasCredentials) {
                    val isAmbientCredentials = !resolved.isExplicit
                    throw SecretsManagerException(proxyAuthFailureMessage(e.message, isAmbientCredentials), e)
                }
            }
            throw e
        }
        statusCode = connection.checkedResponseCode(proxyUrl, url)
        data = when {
            connection.errorStream != null -> connection.errorStream.readBytes()
            else -> connection.inputStream.readBytes()
        }
    } finally {
        connection.disconnect()
    }
    return KeeperHttpResponse(statusCode, data)
}

@ExperimentalSerializationApi
private val nonStrictJson = Json {
    ignoreUnknownKeys = true
    isLenient = true
    coerceInputValues = true
    allowTrailingComma = true
}

var keyId = 7

@Suppress("SpellCheckingInspection")
private val keeperPublicKeys = listOf(
    "BK9w6TZFxE6nFNbMfIpULCup2a8xc6w2tUTABjxny7yFmxW0dAEojwC6j6zb5nTlmb1dAx8nwo3qF7RPYGmloRM",
    "BKnhy0obglZJK-igwthNLdknoSXRrGB-mvFRzyb_L-DKKefWjYdFD2888qN1ROczz4n3keYSfKz9Koj90Z6w_tQ",
    "BAsPQdCpLIGXdWNLdAwx-3J5lNqUtKbaOMV56hUj8VzxE2USLHuHHuKDeno0ymJt-acxWV1xPlBfNUShhRTR77g",
    "BNYIh_Sv03nRZUUJveE8d2mxKLIDXv654UbshaItHrCJhd6cT7pdZ_XwbdyxAOCWMkBb9AZ4t1XRCsM8-wkEBRg",
    "BA6uNfeYSvqagwu4TOY6wFK4JyU5C200vJna0lH4PJ-SzGVXej8l9dElyQ58_ljfPs5Rq6zVVXpdDe8A7Y3WRhk",
    "BMjTIlXfohI8TDymsHxo0DqYysCy7yZGJ80WhgOBR4QUd6LBDA6-_318a-jCGW96zxXKMm8clDTKpE8w75KG-FY",
    "BJBDU1P1H21IwIdT2brKkPqbQR0Zl0TIHf7Bz_OO9jaNgIwydMkxt4GpBmkYoprZ_DHUGOrno2faB7pmTR7HhuI",
    "BJFF8j-dH7pDEw_U347w2CBM6xYM8Dk5fPPAktjib-opOqzvvbsER-WDHM4ONCSBf9O_obAHzCyygxmtpktDuiE",
    "BDKyWBvLbyZ-jMueORl3JwJnnEpCiZdN7yUvT0vOyjwpPBCDf6zfL4RWzvSkhAAFnwOni_1tQSl8dfXHbXqXsQ8",
    "BDXyZZnrl0tc2jdC5I61JjwkjK2kr7uet9tZjt8StTiJTAQQmnVOYBgbtP08PWDbecxnHghx3kJ8QXq1XE68y8c",
    "BFX68cb97m9_sweGdOVavFM3j5ot6gveg6xT4BtGahfGhKib-zdZyO9pwvv1cBda9ahkSzo1BQ4NVXp9qRyqVGU",
    "BNhngQqTT1bPKxGuB6FhbPTAeNVFl8PKGGSGo5W06xWIReutm6ix6JPivqnbvkydY-1uDQTr-5e6t70G01Bb5JA"
).associateBy({ keyId++ }, { webSafe64ToBytes(it) })

private const val DEFAULT_SERVER_PUBLIC_KEY_ID = 7

private fun generateTransmissionKey(storage: KeyValueStorage, federated: Boolean = false): TransmissionKey {
    val transmissionKey = if (TestStubs.transmissionKeyStubReady()) {
        TestStubs.transmissionKeyStub()
    } else {
        getRandomBytes(32)
    }
    val storedKeyId = storage.getString(KEY_SERVER_PUBLIC_KEY_ID)
    val customKey = storage.getString(KEY_SERVER_PUBLIC_KEY)
    val keyNumber: Int = if (customKey != null) {
        // A custom key pairs only with its own stored id.
        storedKeyId?.toInt() ?: DEFAULT_SERVER_PUBLIC_KEY_ID
    } else {
        // An id that a rotation could not save (federated configs only) applies while the stored id
        // is still the one the failed save left behind.
        val unsaved = unsavedServerKeyId(storage)
        val keyId = if (unsaved != null && unsaved.stored == storedKeyId) unsaved.rotated else storedKeyId
        if (federated) {
            // An id this SDK doesn't know (written by a newer SDK, say) can't make a transmission key.
            // Use the default in memory, without writing it to a possibly read-only configuration;
            // the server answers with the id it wants.
            keyId?.trim()?.toIntOrNull()?.takeIf { keeperPublicKeys.containsKey(it) } ?: DEFAULT_SERVER_PUBLIC_KEY_ID
        } else {
            keyId?.toInt() ?: DEFAULT_SERVER_PUBLIC_KEY_ID
        }
    }
    // Layer 1: serverPublicKey in storage (from config JSON, OTT, or constructor) takes priority
    val keeperPublicKey: ByteArray = customKey?.let { webSafe64ToBytes(it) }
        ?: keeperPublicKeys[keyNumber]
        ?: throw SecretsManagerException("Key number $keyNumber is not supported")
    val encryptedKey = publicEncrypt(transmissionKey, keeperPublicKey)
    return TransmissionKey(keyNumber, transmissionKey, encryptedKey)
}

@ExperimentalSerializationApi
private inline fun <reified T> encryptAndSignPayload(
    storage: KeyValueStorage,
    transmissionKey: TransmissionKey,
    payload: T,
    oidcToken: String? = null
): EncryptedPayload {
    val payloadBytes = stringToBytes(Json.encodeToString(payload))
    val encryptedPayload = encrypt(payloadBytes, transmissionKey.key)
    if (oidcToken != null) {
        // A federated client has no private key, so nothing is signed. The token is encrypted with
        // this attempt's transmission key, like the payload, and never sent in the clear.
        val encryptedToken = encrypt(stringToBytes(oidcToken), transmissionKey.key)
        return EncryptedPayload(encryptedPayload, ByteArray(0), "EncryptedBearer ${bytesToBase64(encryptedToken)}")
    }
    val privateKey = storage.getBytes(KEY_PRIVATE_KEY) ?: throw SecretsManagerException("Private key is missing from the storage")
    val signatureBase = transmissionKey.encryptedKey + encryptedPayload
    val signature = sign(signatureBase, privateKey)
    return EncryptedPayload(encryptedPayload, signature)
}

@ExperimentalSerializationApi
// Returns the throttle retry_after (>= 0) when [body] is a backend throttle error
// (result_code/error == "throttled"), otherwise null so the caller falls through to normal
// error handling. Non-JSON / non-object bodies return null.
internal fun parseThrottle(body: String): Double? {
    val obj = try {
        nonStrictJson.parseToJsonElement(body).jsonObject
    } catch (e: Exception) {
        return null
    }
    val resultCode = ((obj["result_code"] ?: obj["error"]) as? JsonPrimitive)?.content
    if (resultCode != "throttled") return null
    val retryAfter = (obj["retry_after"] as? JsonPrimitive)?.content?.toDoubleOrNull() ?: 0.0
    return retryAfter.coerceIn(0.0, MAX_THROTTLE_DELAY_SEC.toDouble())
}

// Backoff delay (milliseconds) for a 0-based [attempt]: retryAfter when > 0, otherwise
// exponential backoff (BASE_THROTTLE_DELAY_SEC * 2**attempt -> 11, 22, 44, 88, 176s). The
// [jitter] fraction (typically in [0, 0.25)) is then applied.
internal fun throttleDelayMillis(attempt: Int, retryAfter: Double, jitter: Double): Long {
    val baseSec = if (retryAfter > 0.0) retryAfter else BASE_THROTTLE_DELAY_SEC.toDouble() * (1L shl attempt)
    val sec = baseSec + baseSec * jitter
    return (sec * 1000).toLong()
}

// Random jitter multiplier in [0, 0.25); one-sided so a delay is only ever padded, never
// undercuts the server-requested (or exponential-backoff) floor. Kept separate so unit tests
// exercise throttleDelayMillis with a pinned jitter instead.
internal fun throttleJitter(): Double = Random.nextDouble(0.0, 0.25)

@ExperimentalSerializationApi
private inline fun <reified T> postQuery(
    options: SecretsManagerOptions,
    path: String,
    payload: T
): ByteArray {
    val federated = checkFederatedConfig(options.storage)
    if (federated) {
        warnFederatedOwnerKeyOnce(options.storage, options.loggingEnabled)
    }
    val hostName = options.storage.getString(KEY_HOSTNAME) ?: throw SecretsManagerException("hostname is missing from the storage")
    val url = "https://${hostName}/api/rest/sm/v1/${path}"
    val throttleSleep = options.throttleSleepMillis ?: { ms -> Thread.sleep(ms) }
    var throttleAttempt = 0
    var keyRotationAttempt = 0
    while (true) {
        // A federated request resolves its token on every attempt, before anything is encrypted.
        val oidcToken = if (federated) resolveOidcToken(options) else null
        val transmissionKey = generateTransmissionKey(options.storage, federated)
        val encryptedPayload = encryptAndSignPayload(options.storage, transmissionKey, payload, oidcToken?.token)
        val response = if (options.queryFunction == null) {
            postFunction(url, transmissionKey, encryptedPayload, options.allowUnverifiedCertificate, options.proxyUrl, options.connectTimeoutMillis, options.readTimeoutMillis)
        } else {
            options.queryFunction.invoke(url, transmissionKey, encryptedPayload)
        }
        if (response.statusCode != HTTP_OK) {
            val errorMessage = String(response.data)
            // Throttle retry with exponential backoff + jitter. Checked before
            // key-rotation so that path (incl. the IL5 custom-key suppression) is untouched, and
            // gated on the status so any other response carrying a {"error":"throttled"} body is
            // not mistaken for a throttle and retried. 403 stays in the gate even though the backend
            // now sends 429: removing it would stop retries on any path that still answers 403.
            if (response.statusCode == HTTP_TOO_MANY_REQUESTS || response.statusCode == HTTP_FORBIDDEN) {
                val retryAfter = parseThrottle(errorMessage)
                if (retryAfter != null) {
                    if (throttleAttempt >= MAX_THROTTLE_RETRIES) {
                        throw KeeperThrottleException("Request throttled by Keeper backend; exhausted $MAX_THROTTLE_RETRIES retries")
                    }
                    val delayMs = throttleDelayMillis(throttleAttempt, retryAfter, throttleJitter())
                    if (options.loggingEnabled) {
                        System.err.println(
                            "WARNING: Request throttled (attempt ${throttleAttempt + 1}/$MAX_THROTTLE_RETRIES); " +
                                "retrying in ${"%.1f".format(Locale.US, delayMs / 1000.0)}s"
                        )
                    }
                    throttleSleep(delayMs)
                    throttleAttempt++
                    continue
                }
            }
            // Parse outside the bare catch so the actionable IL5 throw can escape.
            val error = try { nonStrictJson.decodeFromString<KeeperError>(errorMessage) } catch (_: Exception) { null }
            if (error?.error == "key") {
                val customKey = options.storage.getString(KEY_SERVER_PUBLIC_KEY)
                if (customKey != null) {
                    val currentKeyId = options.storage.getString(KEY_SERVER_PUBLIC_KEY_ID)
                    throw SecretsManagerException("Server rejected the custom server public key (id $currentKeyId). The server suggested key id ${error.key_id}. Please update your IL5 KSM configuration.")
                }
                if (!keeperPublicKeys.containsKey(error.key_id)) {
                    val ids = keeperPublicKeys.keys.sorted()
                    throw SecretsManagerException(
                        "Server suggested unsupported key id ${error.key_id}; this SDK version supports key ids ${ids.first()}-${ids.last()}"
                    )
                }
                if (keyRotationAttempt >= MAX_KEY_ROTATION_RETRIES) {
                    throw SecretsManagerException(
                        "Server key rotation exhausted $MAX_KEY_ROTATION_RETRIES retries; key id ${transmissionKey.publicKeyId} was not accepted"
                    )
                }
                keyRotationAttempt++
                saveServerPublicKeyId(options.storage, error.key_id.toString(), federated, options.loggingEnabled)
                continue
            }
            if (oidcToken != null) {
                throw oidcRejection(response.statusCode, errorMessage, oidcToken.source, hostName, options.queryFunction != null)
            }
            throw SecretsManagerException(errorMessage)
        }
        if (response.data.isEmpty()) {
            return response.data
        }
        return decrypt(response.data, transmissionKey.key)
    }
}

internal object TestStubs {
    lateinit var transmissionKeyStub: () -> ByteArray

    fun transmissionKeyStubReady(): Boolean {
        return this::transmissionKeyStub.isInitialized
    }
}
