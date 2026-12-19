@file:JvmName("SecretsManagerException")

package com.keepersecurity.secretsManager.core

/**
 * Base type for errors raised by this SDK.
 *
 * [cause] is optional so a wrapped failure can keep the underlying exception and its stack trace.
 * `@JvmOverloads` keeps the single-argument form Java callers and subclasses already compile against.
 */
open class SecretsManagerException @JvmOverloads constructor(
    message: String,
    cause: Throwable? = null
): Exception(message, cause) {
    companion object {
        // Pins the SUID to the value computed for the original single-constructor shape so jars
        // built before this change can deserialize exceptions from jars built after it (e.g. Jenkins
        // controller/agent remoting). private const val generates private static final in bytecode,
        // which is the conventional form recognized by ObjectStreamClass.
        private const val serialVersionUID: Long = 5401507264959279624L
    }
}

internal class SecureRandomException(message: String): SecretsManagerException(message)
internal class SecureRandomSlowGenerationException(message: String): SecretsManagerException(message)

/**
 * Thrown when the Keeper backend throttles requests (HTTP 429 {"error":"throttled"}) and the SDK
 * has exhausted its automatic retries (see MAX_THROTTLE_RETRIES). Public so callers can catch
 * throttling specifically; extends Exception so existing `catch (e: Exception)` handlers still work.
 */
class KeeperThrottleException(message: String): Exception(message)

/**
 * Thrown before any request when a federated (OIDC) configuration has no usable token: no token source
 * is configured, the callback failed, the token file cannot be used, or the token is not a compact
 * signed JWT. [tokenSource] names the source (an option or an environment variable), or is null when
 * none is configured. The message never contains the token, the token file path, or its content.
 */
class OidcTokenException @JvmOverloads constructor(
    message: String,
    val tokenSource: String?,
    cause: Throwable? = null
) : SecretsManagerException(message, cause)

/**
 * Thrown when the Keeper server rejects a request that carried an OIDC token. It keeps the HTTP
 * [statusCode], the server's error code ([resultCode]) and [serverMessage], and names the
 * [tokenSource]. The message adds a hint for the known rejections and never contains the token.
 */
class OidcRequestException(
    message: String,
    val statusCode: Int,
    val resultCode: String?,
    val serverMessage: String?,
    val tokenSource: String
) : SecretsManagerException(message)
