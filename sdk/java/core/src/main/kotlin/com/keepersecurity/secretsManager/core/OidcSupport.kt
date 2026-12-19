package com.keepersecurity.secretsManager.core

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.jsonObject
import java.io.IOException
import java.io.InputStream
import java.nio.file.AccessDeniedException
import java.nio.file.Files
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.attribute.BasicFileAttributes
import java.lang.ref.ReferenceQueue
import java.lang.ref.WeakReference
import java.util.concurrent.Callable
import java.util.concurrent.ExecutionException
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException

// Federated (OIDC) clients.
//
// A configuration whose authType is "oauth" belongs to a federated client. It has a clientId and an
// appKey but no private key. Instead of signing each request, the SDK sends an OIDC token issued by
// the identity provider that the Keeper administrator bound to the client (a GitHub Actions job or a
// Kubernetes ServiceAccount, for example). The token is encrypted with the request's transmission key
// and sent as "Authorization: EncryptedBearer <base64>". It is never sent in the clear.

private const val OIDC_TOKEN_RULE = "three base64url parts, at most $OIDC_TOKEN_MAX_LENGTH characters"
private val oidcTokenShape = Regex("^[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+$")

internal const val OIDC_SOURCE_PROVIDER = "SecretsManagerOptions.oidcTokenProvider"
internal const val OIDC_SOURCE_OPTION = "SecretsManagerOptions.oidcToken"

/**
 * Supplies the OIDC token for a federated configuration. The SDK calls it once before every request
 * attempt, including throttle and key-rotation retries, so it can return a fresh token each time.
 *
 * Java: `options.withOidcTokenProvider(() -> new String(Files.readAllBytes(path), UTF_8))`.
 */
fun interface OidcTokenProvider {
    @Throws(Exception::class)
    fun getToken(): String?
}

/** The seam over the process environment, so token resolution stays deterministic under test. */
internal object OidcEnvironment {
    @Volatile
    var getenv: (String) -> String? = { System.getenv(it) }
}

/**
 * Reports whether [storage] holds a federated (OIDC) configuration. Only the exact value "oauth"
 * counts. A case or whitespace variant of it throws, so the SDK never signs a request for a mistyped
 * federated configuration.
 */
internal fun isFederated(storage: KeyValueStorage): Boolean {
    val authType = storage.getString(KEY_AUTH_TYPE) ?: return false
    if (authType == AUTH_TYPE_OIDC) return true
    if (authType.trim().lowercase() == AUTH_TYPE_OIDC) {
        throw SecretsManagerException("The authType in the configuration must be 'oauth' in lowercase, with no spaces")
    }
    return false
}

// isFederated for paths that must not throw (logging decisions, options construction).
internal fun isFederatedQuietly(storage: KeyValueStorage): Boolean =
    try { isFederated(storage) } catch (_: Exception) { false }

/**
 * Checks the configuration before the SDK builds a payload: returns true for a federated config that
 * has what a request needs, false for any other config, and throws for a broken federated config.
 */
internal fun checkFederatedConfig(storage: KeyValueStorage): Boolean {
    if (!isFederated(storage)) return false
    if (storage.getString(KEY_CLIENT_ID).isNullOrBlank()) {
        throw SecretsManagerException("The OIDC configuration is missing clientId")
    }
    if (storage.getString(KEY_APP_KEY).isNullOrBlank()) {
        throw SecretsManagerException("The OIDC configuration is missing appKey")
    }
    return true
}

/**
 * A map from storage objects to per-storage state, keyed by identity (never by equals/hashCode, which
 * a custom storage may override) and holding its keys weakly, so a storage that is no longer used can
 * be collected. Cleared keys are removed through a [ReferenceQueue] on every access. Thread-safe.
 */
internal class WeakIdentityMap<K : Any, V : Any> {
    private class Key<K : Any>(referent: K, queue: ReferenceQueue<K>?) : WeakReference<K>(referent, queue) {
        private val hash = System.identityHashCode(referent)
        override fun hashCode() = hash
        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is Key<*>) return false
            val mine = get()
            return mine != null && mine === other.get()
        }
    }

    private val queue = ReferenceQueue<K>()
    private val entries = HashMap<Key<K>, V>()

    private fun expunge() {
        while (true) {
            val cleared = queue.poll() ?: return
            entries.remove(cleared)
        }
    }

    @Synchronized
    operator fun get(key: K): V? {
        expunge()
        return entries[Key(key, null)]
    }

    @Synchronized
    operator fun set(key: K, value: V) {
        expunge()
        entries[Key(key, queue)] = value
    }

    @Synchronized
    fun remove(key: K): V? {
        expunge()
        return entries.remove(Key(key, null))
    }

    /** Adds [key] with [value] if it is absent; returns true when it was added. */
    @Synchronized
    fun putIfAbsent(key: K, value: V): Boolean {
        expunge()
        if (entries.containsKey(Key(key, null))) return false
        entries[Key(key, queue)] = value
        return true
    }

    @Synchronized
    fun size(): Int {
        expunge()
        return entries.size
    }
}

private val ownerKeyWarned = WeakIdentityMap<KeyValueStorage, Boolean>()

internal fun warnFederatedOwnerKeyOnce(storage: KeyValueStorage, loggingEnabled: Boolean) {
    if (!storage.getString(KEY_OWNER_PUBLIC_KEY).isNullOrBlank() || !ownerKeyWarned.putIfAbsent(storage, true)) return
    if (loggingEnabled) {
        System.err.println("WARNING: The OIDC configuration has no appOwnerPublicKey. Reads work, but creating records in classic shared folders and uploading files will fail.")
    }
}

internal const val OIDC_OWNER_KEY_MISSING =
    "The OIDC configuration has no appOwnerPublicKey. The SDK needs it to create a record in a classic shared folder or to upload a file."

internal class ResolvedOidcToken(val token: String, val source: String) {
    override fun toString() = "ResolvedOidcToken(source=$source, token=<redacted>)"
}

/**
 * Returns the token for one request attempt and names its source. The order is the
 * oidcTokenProvider option, the oidcToken option, the file named by KSM_OIDC_TOKEN_FILE, then
 * KSM_OIDC_TOKEN. It runs for every attempt, so a rotated token is never reused. When
 * KSM_OIDC_TOKEN_FILE is set but the file cannot be used, the SDK does not fall back to
 * KSM_OIDC_TOKEN. Messages name the source and never contain the token, the path, or file content.
 */
internal fun resolveOidcToken(options: SecretsManagerOptions): ResolvedOidcToken {
    val provider = options.oidcTokenProvider
    val fixed = options.oidcToken
    if (provider != null && !fixed.isNullOrBlank()) {
        throw SecretsManagerException("Set SecretsManagerOptions.oidcToken or SecretsManagerOptions.oidcTokenProvider, not both")
    }
    val source: String
    val raw: String?
    when {
        provider != null -> {
            source = OIDC_SOURCE_PROVIDER
            raw = try {
                provider.getToken()
            } catch (e: Exception) {
                if (e is InterruptedException) Thread.currentThread().interrupt()
                // The class name only: the message of an I/O error can hold a path.
                throw OidcTokenException("The $source callback failed (${e.javaClass.simpleName})", source, e)
            }
        }
        !fixed.isNullOrBlank() -> {
            source = OIDC_SOURCE_OPTION
            raw = fixed
        }
        !OidcEnvironment.getenv(ENV_OIDC_TOKEN_FILE).isNullOrBlank() -> {
            source = ENV_OIDC_TOKEN_FILE
            raw = readOidcTokenFile(OidcEnvironment.getenv(ENV_OIDC_TOKEN_FILE)!!.trim())
        }
        !OidcEnvironment.getenv(ENV_OIDC_TOKEN).isNullOrBlank() -> {
            source = ENV_OIDC_TOKEN
            raw = OidcEnvironment.getenv(ENV_OIDC_TOKEN)
        }
        else -> throw OidcTokenException(
            "No OIDC token source is configured: set SecretsManagerOptions.oidcToken or " +
                "SecretsManagerOptions.oidcTokenProvider, or set $ENV_OIDC_TOKEN_FILE or $ENV_OIDC_TOKEN",
            null
        )
    }
    return ResolvedOidcToken(checkOidcToken(raw, source), source)
}

// Trims the token and checks that it is a compact signed JWT.
internal fun checkOidcToken(raw: String?, source: String): String {
    val token = raw?.trim() ?: ""
    if (token.isEmpty()) {
        throw OidcTokenException("The OIDC token from $source is empty", source)
    }
    if (token.length > OIDC_TOKEN_MAX_LENGTH || !oidcTokenShape.matches(token)) {
        throw OidcTokenException("The OIDC token from $source is not a signed JWT ($OIDC_TOKEN_RULE)", source)
    }
    return token
}

/** Test seams for the token file reader. */
internal object OidcTokenFileIo {
    /** Opens the token file. A test replaces it to open a FIFO without the attribute check. */
    @Volatile
    var open: (Path) -> InputStream = { Files.newInputStream(it) }

    /** How long a request waits for the token file to be opened and read. */
    @Volatile
    var timeoutMillis: Long = 10_000

    // Daemon threads, so a read stuck in open() (a FIFO with no writer) never keeps the JVM alive.
    // A stuck thread is never reused; idle ones are reclaimed after 30 s.
    val readers: ExecutorService = Executors.newCachedThreadPool { task ->
        Thread(task, "ksm-oidc-token-file").apply { isDaemon = true }
    }
}

/**
 * Reads the token file named by KSM_OIDC_TOKEN_FILE. The file must be a regular file of at most
 * [OIDC_TOKEN_MAX_LENGTH] bytes, including any line end. Symbolic links are followed: a Kubernetes
 * projected token is token -> ..data/token -> ..<timestamp>/token.
 *
 * The attributes are checked before the file is opened, because opening a FIFO for reading blocks
 * until a writer appears. The JVM has no non-blocking open, so a path that is replaced with a FIFO
 * between the check and the open would still block. The open and the read therefore run on a daemon
 * thread, and the request waits at most [OidcTokenFileIo.timeoutMillis] for them; a thread stuck in
 * open() is left behind. After the open the path is checked again, and the read stops one byte past
 * the limit whatever the file has become.
 */
internal fun readOidcTokenFile(name: String): String {
    fun fail(what: String) = OidcTokenException("The file named by $ENV_OIDC_TOKEN_FILE $what", ENV_OIDC_TOKEN_FILE)
    fun describe(e: Exception) = when (e) {
        is NoSuchFileException -> "does not exist"
        is AccessDeniedException -> "cannot be read: permission denied"
        else -> "cannot be read"
    }
    // No exception from the file system is chained: their messages hold the path.
    val path: Path = try { Paths.get(name) } catch (e: Exception) { throw fail("cannot be read") }
    val before = try {
        Files.readAttributes(path, BasicFileAttributes::class.java)
    } catch (e: IOException) {
        throw fail(describe(e))
    } catch (e: SecurityException) {
        throw fail("cannot be read: permission denied")
    }
    if (!before.isRegularFile) throw fail("is not a regular file")
    if (before.size() > OIDC_TOKEN_MAX_LENGTH) throw fail("is larger than $OIDC_TOKEN_MAX_LENGTH bytes")
    val read = OidcTokenFileIo.readers.submit(Callable {
        OidcTokenFileIo.open(path).use { stream ->
            // The path can change between the check and the open.
            val after = Files.readAttributes(path, BasicFileAttributes::class.java)
            if (!after.isRegularFile) throw fail("is not a regular file")
            readAtMost(stream, OIDC_TOKEN_MAX_LENGTH + 1)
        }
    })
    val data = try {
        read.get(OidcTokenFileIo.timeoutMillis, TimeUnit.MILLISECONDS)
    } catch (e: TimeoutException) {
        read.cancel(true) // unblocks a read, not an open() stuck on a FIFO
        throw fail("could not be read in time")
    } catch (e: InterruptedException) {
        read.cancel(true)
        Thread.currentThread().interrupt()
        throw fail("could not be read: the thread was interrupted")
    } catch (e: ExecutionException) {
        when (val cause = e.cause) {
            is OidcTokenException -> throw cause
            is IOException -> throw fail(describe(cause))
            is SecurityException -> throw fail("cannot be read: permission denied")
            else -> throw fail("cannot be read")
        }
    }
    if (data.size > OIDC_TOKEN_MAX_LENGTH) throw fail("is larger than $OIDC_TOKEN_MAX_LENGTH bytes")
    return String(data, Charsets.UTF_8)
}

// InputStream.readNBytes is Java 9+.
private fun readAtMost(stream: InputStream, limit: Int): ByteArray {
    val buffer = ByteArray(limit)
    var total = 0
    while (total < limit) {
        val n = stream.read(buffer, total, limit - total)
        if (n < 0) break
        total += n
    }
    return buffer.copyOf(total)
}

// A server key id that a key rotation could not save to a federated configuration (a mounted,
// read-only Secret, for example). It applies only while the stored id is still [stored], the value
// the failed save left behind; a later change to the stored id wins. A successful save clears it.
internal data class UnsavedServerKeyId(val stored: String?, val rotated: String)

private val unsavedServerKeyIds = WeakIdentityMap<KeyValueStorage, UnsavedServerKeyId>()
private val unsavedServerKeyIdWarned = WeakIdentityMap<KeyValueStorage, Boolean>()

internal fun unsavedServerKeyId(storage: KeyValueStorage): UnsavedServerKeyId? = unsavedServerKeyIds[storage]

internal fun clearUnsavedServerKeyId(storage: KeyValueStorage) {
    unsavedServerKeyIds.remove(storage)
}

/**
 * Saves a server key id. A federated configuration that cannot save it keeps the id in memory for this
 * storage and logs one warning; any other configuration fails with the save error, as before.
 */
internal fun saveServerPublicKeyId(storage: KeyValueStorage, keyId: String, federated: Boolean, loggingEnabled: Boolean) {
    try {
        storage.saveString(KEY_SERVER_PUBLIC_KEY_ID, keyId)
        clearUnsavedServerKeyId(storage)
    } catch (e: Exception) {
        if (!federated) throw e
        // A failed read must not hide the save error.
        val stored = try { storage.getString(KEY_SERVER_PUBLIC_KEY_ID) } catch (_: Exception) { throw e }
        unsavedServerKeyIds[storage] = UnsavedServerKeyId(stored, keyId)
        // The warning leaves out the save error: its message names the config file.
        if (unsavedServerKeyIdWarned.putIfAbsent(storage, true) && loggingEnabled) {
            System.err.println("WARNING: Could not save the serverPublicKeyId to the configuration. The SDK keeps the id in memory only.")
        }
    }
}

/**
 * Builds the error for a server rejection of a federated request. The text keeps the HTTP status and
 * the server's error code and message, names the token source, and adds a hint for known messages.
 * The server body is used only when it parses as a JSON object; the SDK never adds the token.
 */
@ExperimentalSerializationApi
internal fun oidcRejection(
    statusCode: Int,
    body: String,
    source: String,
    hostname: String?,
    customTransport: Boolean = false
): OidcRequestException {
    val obj: JsonObject? = try { nonStrictJsonForOidc.parseToJsonElement(body).jsonObject } catch (_: Exception) { null }
    fun field(name: String) = ((obj?.get(name)) as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim()?.takeIf { it.isNotEmpty() }
    val code = (field("error") ?: field("result_code"))?.take(100)
    val message = field("message")?.take(300)?.trimEnd()
    val sb = StringBuilder("The server rejected the OIDC request (HTTP $statusCode, ${code ?: "no error code"})")
    if (message != null) sb.append(": ").append(message.removeSuffix("."))
    if (customTransport) {
        sb.append(". The SDK passed the token from ").append(source).append(" to the custom queryFunction.")
    } else {
        sb.append(". The SDK sent the token from ").append(source).append('.')
    }
    // A query function written before federated clients builds "Signature <base64 signature>" itself.
    // A federated request has an empty signature, so it then reaches the server with no token at all.
    val transportHint = if (message?.removeSuffix(".") == "signature is missing" ||
        (customTransport && (code == null || statusCode == 401))) {
        "If the queryFunction sets the Authorization header itself, it must send encryptedPayload.authorizationHeader(): a federated request carries its token there and has no signature."
    } else null
    val sizeHint = if (statusCode == 400 && code == null) {
        "A 400 reply without a Keeper error code can mean the request headers are too large; check the OIDC token's size."
    } else null
    for (hint in listOfNotNull(transportHint, oidcErrorHint(message, hostname), sizeHint)) sb.append(' ').append(hint)
    return OidcRequestException(sb.toString(), statusCode, code, message, source)
}

private fun oidcErrorHint(message: String?, hostname: String?): String? = when (message?.removeSuffix(".")) {
    "Token is invalid" ->
        "Check the token's issuer (iss), subject (sub), audience (aud, which must be https://${hostname ?: "<Keeper host>"}) and expiry (exp) against the federated client."
    "Unable to verify token" ->
        "Keeper could not fetch the issuer's signing keys (OIDC discovery document or JWKS URI) over public HTTPS."
    "Federated authentication is not available" ->
        "Federated authentication is not enabled on this Keeper server."
    "Federated authentication is only allowed for general clients",
    "Secrets Manager access is not allowed for this client" ->
        "Check the federated client settings with your Keeper administrator."
    else -> null
}

@ExperimentalSerializationApi
private val nonStrictJsonForOidc = kotlinx.serialization.json.Json {
    ignoreUnknownKeys = true
    isLenient = true
}
