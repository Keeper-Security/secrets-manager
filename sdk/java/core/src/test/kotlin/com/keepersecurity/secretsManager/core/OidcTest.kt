package com.keepersecurity.secretsManager.core

import kotlinx.serialization.ExperimentalSerializationApi
import kotlinx.serialization.encodeToString
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.Paths
import java.nio.file.StandardCopyOption
import java.nio.file.attribute.PosixFilePermissions
import java.util.Base64
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.TimeoutException
import kotlin.test.*

// KSM-2091: federated (OIDC) clients. A configuration with authType "oauth" has no private key; each
// request carries an OIDC token encrypted with that attempt's transmission key as
// "Authorization: EncryptedBearer <base64>". These tests drive the public API through a recording
// transport that decrypts every request with the attempt's transmission key.
@ExperimentalSerializationApi
internal class OidcTest {

    // ------------------------------------------------------------------ fixtures

    private var previousKeyStub: (() -> ByteArray)? = null
    private val env = HashMap<String, String>()
    private val previousGetenv = OidcEnvironment.getenv
    private val previousOpen = OidcTokenFileIo.open
    private val previousTimeout = OidcTokenFileIo.timeoutMillis
    private val tempDirs = ArrayList<Path>()

    @BeforeTest
    fun setUp() {
        // Random transmission keys, so a test can tell the attempts apart. Other suites leave a stub set.
        previousKeyStub = if (TestStubs.transmissionKeyStubReady()) TestStubs.transmissionKeyStub else null
        clearTransmissionKeyStub()
        OidcEnvironment.getenv = { env[it] }
    }

    @AfterTest
    fun tearDown() {
        previousKeyStub?.let { TestStubs.transmissionKeyStub = it }
        OidcEnvironment.getenv = previousGetenv
        OidcTokenFileIo.open = previousOpen
        OidcTokenFileIo.timeoutMillis = previousTimeout
        for (dir in tempDirs) {
            dir.toFile().walkBottomUp().forEach { it.setWritable(true, true); it.setReadable(true, true) }
            dir.toFile().deleteRecursively()
        }
    }

    private fun tempDir(): Path = Files.createTempDirectory("ksm-oidc").also { tempDirs.add(it) }

    private val isRoot = System.getProperty("user.name") == "root"
    private val isWindows = System.getProperty("os.name").lowercase().contains("win")

    // A token with the shape of a compact signed JWT. The backend checks the signature; the SDK only the shape.
    private fun fakeJwt(tag: String): String {
        fun enc(s: String) = Base64.getUrlEncoder().withoutPadding().encodeToString(s.toByteArray())
        return enc("""{"alg":"RS256","typ":"JWT"}""") + "." + enc("""{"sub":"$tag"}""") + "." + enc("signature-$tag")
    }

    private class Request(
        val url: String,
        val publicKeyId: Int,
        val transmissionKey: List<Byte>,
        val encryptedKey: List<Byte>,
        val authorization: String,
        val signature: ByteArray,
        val token: String?, // the decrypted bearer token, null for a signed request
        val body: JsonObject
    )

    // Answers each request with the next queued reply. A reply is built with the attempt's transmission key, so
    // success replies decrypt in the SDK.
    private inner class FakeServer(val appKey: ByteArray) {
        val requests = ArrayList<Request>()
        private val replies = ArrayDeque<(TransmissionKey) -> KeeperHttpResponse>()

        val transport: QueryFunction = { url, tk, payload ->
            val body = Json.parseToJsonElement(bytesToString(decrypt(payload.payload, tk.key))).jsonObject
            val authorization = payload.authorizationHeader()
            val token = if (authorization.startsWith("EncryptedBearer ")) {
                bytesToString(decrypt(Base64.getDecoder().decode(authorization.removePrefix("EncryptedBearer ")), tk.key))
            } else null
            requests.add(Request(url, tk.publicKeyId, tk.key.toList(), tk.encryptedKey.toList(), authorization, payload.signature, token, body))
            val next = replies.removeFirstOrNull() ?: fail("unexpected request ${requests.size} to $url")
            next(tk)
        }

        fun reply(f: (TransmissionKey) -> KeeperHttpResponse) = apply { replies.addLast(f) }
        fun plain(status: Int, body: String) = reply { KeeperHttpResponse(status, body.toByteArray()) }
        fun empty() = reply { KeeperHttpResponse(200, ByteArray(0)) }
        fun throttled() = plain(403, """{"error":"throttled","message":"throttled"}""")
        fun keyRotation(keyId: Int) = plain(400, """{"error":"key","key_id":$keyId}""")
        fun records(encryptedAppKey: String? = null) = reply { tk ->
            KeeperHttpResponse(200, encrypt(stringToBytes(secretsResponse(appKey, encryptedAppKey)), tk.key))
        }
    }

    private fun secretsResponse(appKey: ByteArray, encryptedAppKey: String?): String {
        val recordKey = getRandomBytes(32)
        val data = KeeperRecordData(
            "OIDC Record", "login",
            mutableListOf(Login(value = mutableListOf("oidc-login")), Password(value = mutableListOf("oidc-password"))),
            mutableListOf()
        )
        val record = buildJsonObject {
            put("recordUid", "OIDC-RECORD-UID-012345")
            put("recordKey", bytesToBase64(encrypt(recordKey, appKey)))
            put("data", bytesToBase64(encrypt(stringToBytes(Json.encodeToString(data)), recordKey)))
            put("revision", 1)
            put("isEditable", true)
            put("files", kotlinx.serialization.json.JsonNull)
            put("innerFolderUid", kotlinx.serialization.json.JsonNull)
        }
        return buildJsonObject {
            put("encryptedAppKey", encryptedAppKey?.let { JsonPrimitive(it) } ?: kotlinx.serialization.json.JsonNull)
            put("folders", kotlinx.serialization.json.JsonArray(emptyList()))
            put("records", kotlinx.serialization.json.JsonArray(listOf(record)))
        }.toString()
    }

    private class Config(val json: Map<String, String>, val appKey: ByteArray) {
        fun text() = JsonObject(json.mapValues { JsonPrimitive(it.value) }).toString()
        fun with(vararg pairs: Pair<String, String?>): Config {
            val copy = LinkedHashMap(json)
            for ((k, v) in pairs) if (v == null) copy.remove(k) else copy[k] = v
            return Config(copy, appKey)
        }
    }

    private fun oidcConfig(withOwnerKey: Boolean = true): Config {
        val appKey = getRandomBytes(32)
        val cfg = linkedMapOf(
            "hostname" to "oidc.example.invalid",
            "clientId" to bytesToBase64(getRandomBytes(64)),
            "appKey" to bytesToBase64(appKey),
            "authType" to "oauth"
        )
        if (withOwnerKey) cfg["appOwnerPublicKey"] = bytesToBase64(extractPublicRaw(generateKeyPair().public))
        return Config(cfg, appKey)
    }

    private fun signatureStorage(): InMemoryStorage {
        val storage = InMemoryStorage()
        initializeStorage(storage, "YyIhK5wXFHj36wGBAOmBsxI3v5rIruINrC8KXjyM58c", "fake.keepersecurity.com")
        storage.saveBytes(KEY_APP_KEY, ByteArray(32))
        storage.saveBytes(KEY_OWNER_PUBLIC_KEY, extractPublicRaw(generateKeyPair().public))
        return storage
    }

    private fun options(
        storage: KeyValueStorage,
        server: FakeServer,
        oidcToken: String? = null,
        provider: OidcTokenProvider? = null
    ) = SecretsManagerOptions(storage, server.transport, throttleSleepMillis = {}, oidcToken = oidcToken, oidcTokenProvider = provider)

    // Captures stdout and stderr (the SDK logs with println and System.err) for the block.
    private fun <T> captureLogs(block: () -> T): Pair<T, String> {
        val buffer = ByteArrayOutputStream()
        val out = System.out
        val err = System.err
        val stream = PrintStream(buffer, true, "UTF-8")
        System.setOut(stream)
        System.setErr(stream)
        try {
            return Pair(block(), buffer.toString("UTF-8"))
        } finally {
            System.setOut(out)
            System.setErr(err)
        }
    }

    private fun assertNoTokenIn(text: String, token: String, what: String) {
        for (part in listOf(token) + token.split('.')) {
            assertFalse(text.contains(part), "token part '$part' leaked into the $what: $text")
        }
    }

    // A storage that cannot save, like a federated configuration mounted read-only from a Kubernetes Secret.
    // [backing] can still be changed, as an operator updating the Secret would.
    private class ReadOnlyStorage(val backing: InMemoryStorage) : KeyValueStorage {
        var saveAttempts = 0
        override fun getString(key: String) = backing.getString(key)
        override fun saveString(key: String, value: String) { saveAttempts++; throw SecretsManagerException("Cannot write config /secret/ksm-config.json") }
        override fun getBytes(key: String) = backing.getBytes(key)
        override fun saveBytes(key: String, value: ByteArray) { saveAttempts++; throw SecretsManagerException("Cannot write config /secret/ksm-config.json") }
        override fun delete(key: String) { saveAttempts++; throw SecretsManagerException("Cannot write config /secret/ksm-config.json") }
    }

    // ------------------------------------------------------------------ request shape

    @Test
    fun getSecretsSendsAnEncryptedBearerAndNoSignature() {
        val cfg = oidcConfig()
        val token = fakeJwt("static")
        val server = FakeServer(cfg.appKey).records()
        val storage = InMemoryStorage(cfg.text())

        val secrets = getSecrets(options(storage, server, oidcToken = token))

        assertEquals("oidc-password", secrets.records.single().getPassword(), "the record must decrypt with the config's app key")
        val rq = server.requests.single()
        assertTrue(rq.authorization.startsWith("EncryptedBearer "), rq.authorization)
        assertEquals(token, rq.token, "the bearer must decrypt with the attempt's transmission key to the exact token")
        assertFalse(rq.authorization.contains(token), "the token is sent in the clear")
        assertEquals(0, rq.signature.size, "a federated request is not signed")
        assertFalse(rq.body.containsKey("publicKey"), "a federated request must not send publicKey (no binding)")
        assertEquals(cfg.json["clientId"], rq.body["clientId"]?.jsonPrimitive?.content)
        assertEquals(7, rq.publicKeyId, "the default server key id")
        assertTrue(rq.url.endsWith("/get_secret"))
        assertTrue(isOidcConfig(storage))
        assertNull(storage.getString(KEY_SERVER_PUBLIC_KEY_ID), "the default key id must not be written to a federated config")
    }

    @Test
    fun writePathsSendAnEncryptedBearer() {
        val cfg = oidcConfig()
        val token = fakeJwt("writes")
        val server = FakeServer(cfg.appKey).records().empty().empty()
            .reply { tk -> KeeperHttpResponse(200, encrypt(stringToBytes("""{"records":[]}"""), tk.key)) }
        val o = options(InMemoryStorage(cfg.text()), server, oidcToken = token)

        val record = getSecrets(o).records.single()
        record.updatePassword("new-password")
        updateSecret(o, record)
        completeTransaction(o, record.recordUid)
        deleteSecret(o, listOf(record.recordUid))

        assertEquals(listOf("get_secret", "update_secret", "finalize_secret_update", "delete_secret"),
            server.requests.map { it.url.substringAfterLast('/') })
        for (rq in server.requests) {
            assertEquals(token, rq.token, "${rq.url}: every request carries the token")
            assertFalse(rq.body.containsKey("publicKey"), rq.url)
        }
    }

    @Test
    fun aSignatureConfigStillSignsAndWarnsAboutAnIgnoredTokenOption() {
        val storage = signatureStorage()
        val server = FakeServer(ByteArray(32)).records()
        val (_, logs) = captureLogs { getSecrets(options(storage, server, oidcToken = fakeJwt("ignored"))) }

        val rq = server.requests.single()
        assertTrue(rq.authorization.startsWith("Signature "), rq.authorization)
        assertNull(rq.token)
        assertEquals("Signature ${bytesToBase64(rq.signature)}", rq.authorization)
        assertTrue(logs.contains("not a federated"), "an OIDC token option on a key-pair configuration should log a warning: $logs")
        assertFalse(isOidcConfig(storage))
    }

    // ------------------------------------------------------------------ token sources and retries

    @Test
    fun theProviderRunsOncePerAttemptAcrossAThrottleAndAKeyRotation() {
        val cfg = oidcConfig()
        val issued = ArrayList<String>()
        val server = FakeServer(cfg.appKey).throttled().keyRotation(12).records()
        val provider = OidcTokenProvider {
            val tok = fakeJwt("attempt-${issued.size + 1}")
            issued.add(tok)
            "  $tok\n" // surrounding whitespace is trimmed
        }

        getSecrets(options(InMemoryStorage(cfg.text()), server, provider = provider))

        assertEquals(3, server.requests.size)
        assertEquals(3, issued.size, "one callback call per attempt")
        assertEquals(issued, server.requests.map { it.token }, "each attempt sends the token issued for it")
        assertEquals(listOf(7, 7, 12), server.requests.map { it.publicKeyId })
        assertEquals(3, server.requests.map { it.transmissionKey }.toSet().size, "each attempt needs a fresh transmission key")
        assertEquals(3, server.requests.map { it.encryptedKey }.toSet().size)
    }

    @Test
    fun theTokenFileIsReadBeforeEveryRequestAndFollowsAProjectedTokenSwap() {
        if (isWindows) return
        val dir = tempDir()
        // A Kubernetes projected token: <mount>/token -> ..data/token -> ..<timestamp>/token.
        val data1 = Files.createDirectory(dir.resolve("..2026_12_18_01"))
        val data2 = Files.createDirectory(dir.resolve("..2026_12_18_02"))
        val tok1 = fakeJwt("file-1")
        val tok2 = fakeJwt("file-2")
        Files.write(data1.resolve("token"), (tok1 + "\n").toByteArray())
        Files.write(data2.resolve("token"), tok2.toByteArray())
        Files.createSymbolicLink(dir.resolve("..data"), data1.fileName)
        val tokenPath = Files.createSymbolicLink(dir.resolve("token"), Paths.get("..data", "token"))
        env[ENV_OIDC_TOKEN_FILE] = tokenPath.toString()
        env[ENV_OIDC_TOKEN] = fakeJwt("env-loses")

        val cfg = oidcConfig()
        val server = FakeServer(cfg.appKey).records().records()
        val o = options(InMemoryStorage(cfg.text()), server)
        getSecrets(o)
        // Rotate the way the kubelet does: swap the ..data link atomically.
        val tmp = Files.createSymbolicLink(dir.resolve("..data_tmp"), data2.fileName)
        Files.move(tmp, dir.resolve("..data"), StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
        getSecrets(o)

        assertEquals(listOf(tok1, tok2), server.requests.map { it.token }, "the file content at each request")
    }

    @Test
    fun theEnvironmentTokenIsTheLastFallbackAndIsTrimmed() {
        val tok = fakeJwt("env")
        env[ENV_OIDC_TOKEN] = "\t$tok\n"
        val cfg = oidcConfig()
        val server = FakeServer(cfg.appKey).records()
        getSecrets(options(InMemoryStorage(cfg.text()), server))
        assertEquals(tok, server.requests.single().token)
    }

    @Test
    fun theOptionsWinOverTheEnvironment() {
        env[ENV_OIDC_TOKEN] = fakeJwt("env")
        val file = tempDir().resolve("token")
        Files.write(file, fakeJwt("file").toByteArray())
        env[ENV_OIDC_TOKEN_FILE] = file.toString()
        val cfg = oidcConfig()

        val fixed = fakeJwt("option")
        val server = FakeServer(cfg.appKey).records()
        getSecrets(options(InMemoryStorage(cfg.text()), server, oidcToken = fixed))
        assertEquals(fixed, server.requests.single().token)

        val fromProvider = fakeJwt("provider")
        val server2 = FakeServer(cfg.appKey).records()
        getSecrets(options(InMemoryStorage(cfg.text()), server2, provider = { fromProvider }))
        assertEquals(fromProvider, server2.requests.single().token)

        // Without options the file wins over KSM_OIDC_TOKEN.
        val server3 = FakeServer(cfg.appKey).records()
        getSecrets(options(InMemoryStorage(cfg.text()), server3))
        assertEquals(fakeJwt("file"), server3.requests.single().token)
    }

    @Test
    fun theJavaFriendlyWithersSetTheTokenOptions() {
        val cfg = oidcConfig()
        val server = FakeServer(cfg.appKey).records().records()
        val base = SecretsManagerOptions(InMemoryStorage(cfg.text()), server.transport)
        getSecrets(base.withOidcToken(fakeJwt("wither-fixed")))
        getSecrets(base.withOidcTokenProvider { fakeJwt("wither-provider") })
        assertEquals(listOf(fakeJwt("wither-fixed"), fakeJwt("wither-provider")), server.requests.map { it.token })
    }

    // ------------------------------------------------------------------ guards

    @Test
    fun brokenFederatedConfigsFailBeforeAnyRequest() {
        val base = oidcConfig()
        val cases = listOf(
            Triple("uppercase authType", base.with("authType" to "OAuth"), "must be 'oauth' in lowercase"),
            Triple("padded authType", base.with("authType" to " oauth "), "must be 'oauth' in lowercase"),
            Triple("missing clientId", base.with("clientId" to null), "missing clientId"),
            Triple("missing appKey", base.with("appKey" to null), "missing appKey"),
        )
        for ((name, cfg, want) in cases) {
            val server = FakeServer(cfg.appKey)
            val e = assertFailsWith<SecretsManagerException>(name) {
                getSecrets(options(InMemoryStorage(cfg.text()), server, oidcToken = fakeJwt("x")))
            }
            assertTrue(e.message!!.contains(want), "$name: ${e.message}")
            assertTrue(server.requests.isEmpty(), "$name: no request may be sent")
        }
        // Both token options.
        val server = FakeServer(base.appKey)
        val e = assertFailsWith<SecretsManagerException> {
            getSecrets(options(InMemoryStorage(base.text()), server, oidcToken = fakeJwt("a"), provider = { fakeJwt("b") }))
        }
        assertTrue(e.message!!.contains("not both"), e.message)
        assertTrue(server.requests.isEmpty())
        // Other authType values keep signing, as before.
        val signed = signatureStorage().apply { saveString(KEY_AUTH_TYPE, "signature") }
        val s2 = FakeServer(ByteArray(32)).records()
        getSecrets(options(signed, s2))
        assertTrue(s2.requests.single().authorization.startsWith("Signature "))
    }

    @Test
    fun aOneTimeTokenIsRefusedBeforeAnythingIsWrittenToTheConfig() {
        val cfg = oidcConfig()
        val file = tempDir().resolve("ksm-config.json").toFile()
        file.writeText(cfg.text())
        val before = file.readBytes()
        val storage = LocalConfigStorage(file.path)
        for (token in listOf("US:abcdefghijklmnopqrstuvwxyz012345", "abcdefghijklmnopqrstuvwxyz012345",
                "US:abcdefghijklmnopqrstuvwxyz012345:12:" + "A".repeat(90))) {
            val e = assertFailsWith<SecretsManagerException> { initializeStorage(storage, token, "x.example") }
            assertTrue(e.message!!.contains("one-time access token cannot be used"), e.message)
        }
        assertContentEquals(before, file.readBytes(), "the configuration changed")
        for (key in listOf(KEY_PRIVATE_KEY, KEY_PUBLIC_KEY, KEY_CLIENT_KEY, KEY_SERVER_PUBLIC_KEY, KEY_SERVER_PUBLIC_KEY_ID)) {
            assertNull(storage.getString(key), "$key was written")
        }
        assertEquals("oidc.example.invalid", storage.getString(KEY_HOSTNAME))
    }

    @Test
    fun tokenGuardsFailBeforeAnyRequest() {
        val longToken = "a".repeat(OIDC_TOKEN_MAX_LENGTH) + ".b.c"
        class Case(val name: String, val fixed: String? = null, val provider: OidcTokenProvider? = null,
                   val envToken: String? = null, val want: String, val source: String?)
        val cases = listOf(
            Case("no source", want = "No OIDC token source is configured", source = null),
            Case("provider throws", provider = { throw java.io.IOException("/very/secret/path missing") },
                want = "SecretsManagerOptions.oidcTokenProvider callback failed (IOException)", source = OIDC_SOURCE_PROVIDER),
            Case("provider blank", provider = { "  " }, want = "from SecretsManagerOptions.oidcTokenProvider is empty", source = OIDC_SOURCE_PROVIDER),
            Case("provider null", provider = { null }, want = "from SecretsManagerOptions.oidcTokenProvider is empty", source = OIDC_SOURCE_PROVIDER),
            Case("not a JWT", fixed = "not-a-jwt", want = "from SecretsManagerOptions.oidcToken is not a signed JWT", source = OIDC_SOURCE_OPTION),
            Case("two parts", fixed = "aaa.bbb", want = "is not a signed JWT", source = OIDC_SOURCE_OPTION),
            Case("four parts", fixed = "aaa.bbb.ccc.ddd", want = "is not a signed JWT", source = OIDC_SOURCE_OPTION),
            Case("empty part", fixed = "aaa..ccc", want = "is not a signed JWT", source = OIDC_SOURCE_OPTION),
            Case("bad characters", fixed = "aa+a.bbb.c/c", want = "is not a signed JWT", source = OIDC_SOURCE_OPTION),
            Case("padding", fixed = "aaa.bbb.ccc=", want = "is not a signed JWT", source = OIDC_SOURCE_OPTION),
            Case("inner space", fixed = "aaa.b b.ccc", want = "is not a signed JWT", source = OIDC_SOURCE_OPTION),
            Case("too long", fixed = longToken, want = "at most 16384 characters", source = OIDC_SOURCE_OPTION),
            Case("env not a JWT", envToken = "plain-secret", want = "from KSM_OIDC_TOKEN is not a signed JWT", source = ENV_OIDC_TOKEN),
        )
        for (c in cases) {
            env.clear()
            c.envToken?.let { env[ENV_OIDC_TOKEN] = it }
            val cfg = oidcConfig()
            val server = FakeServer(cfg.appKey)
            val e = assertFailsWith<OidcTokenException>(c.name) {
                getSecrets(options(InMemoryStorage(cfg.text()), server, oidcToken = c.fixed, provider = c.provider))
            }
            assertTrue(e.message!!.contains(c.want), "${c.name}: ${e.message}")
            assertEquals(c.source, e.tokenSource, c.name)
            assertTrue(server.requests.isEmpty(), "${c.name}: a token guard must fail before any request")
            c.fixed?.let { assertFalse(e.message!!.contains(it), "${c.name}: the error contains the token") }
            assertFalse(e.message!!.contains("/very/secret/path"), "${c.name}: the callback's message leaked")
        }
    }

    @Test
    fun exactlyTheTokenLengthLimitIsAccepted() {
        val tok = "a".repeat(OIDC_TOKEN_MAX_LENGTH - 4) + ".b.c"
        val cfg = oidcConfig()
        val server = FakeServer(cfg.appKey).records()
        getSecrets(options(InMemoryStorage(cfg.text()), server, oidcToken = tok))
        assertEquals(tok, server.requests.single().token)
    }

    @Test
    fun tokenFileGuardsFailWithoutFallbackOrBlocking() {
        val dir = tempDir()
        val secretName = dir.resolve("very-secret-path-name")
        val big = dir.resolve("big").also { Files.write(it, ("a".repeat(OIDC_TOKEN_MAX_LENGTH) + "\n").toByteArray()) }
        val empty = dir.resolve("empty").also { Files.write(it, " \n".toByteArray()) }
        val notJwt = dir.resolve("not-jwt").also { Files.write(it, "secret-content-not-a-jwt".toByteArray()) }
        val cases = ArrayList(listOf(
            Triple("missing file", secretName, "KSM_OIDC_TOKEN_FILE does not exist"),
            Triple("directory", dir, "KSM_OIDC_TOKEN_FILE is not a regular file"),
            Triple("too large including the line end", big, "larger than 16384 bytes"),
            Triple("empty", empty, "from KSM_OIDC_TOKEN_FILE is empty"),
            Triple("not a JWT", notJwt, "from KSM_OIDC_TOKEN_FILE is not a signed JWT"),
        ))
        if (!isWindows) {
            val fifo = dir.resolve("fifo")
            if (runCatching { ProcessBuilder("mkfifo", fifo.toString()).start().waitFor() }.getOrNull() == 0) {
                cases.add(Triple("fifo", fifo, "is not a regular file"))
            }
            val dangling = Files.createSymbolicLink(dir.resolve("dangling"), dir.resolve("nowhere"))
            cases.add(Triple("dangling symlink", dangling, "does not exist"))
            val unreadable = dir.resolve("unreadable").also { Files.write(it, fakeJwt("x").toByteArray()) }
            Files.setPosixFilePermissions(unreadable, PosixFilePermissions.fromString("---------"))
            if (!Files.isReadable(unreadable)) { // root reads anything
                cases.add(Triple("unreadable", unreadable, "permission denied"))
            }
        }
        val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "oidc-file-guard").apply { isDaemon = true } }
        try {
            for ((name, path, want) in cases) {
                env.clear()
                env[ENV_OIDC_TOKEN_FILE] = path.toString()
                env[ENV_OIDC_TOKEN] = fakeJwt("must-not-fall-back")
                val cfg = oidcConfig()
                val server = FakeServer(cfg.appKey).records()
                val future = executor.submit<Throwable?> {
                    try { getSecrets(options(InMemoryStorage(cfg.text()), server)); null } catch (t: Throwable) { t }
                }
                val error = try { future.get(10, TimeUnit.SECONDS) } catch (e: TimeoutException) { fail("$name: getSecrets blocked reading the token file") }
                assertTrue(error is OidcTokenException, "$name: $error")
                assertTrue(error.message!!.contains(want), "$name: ${error.message}")
                assertEquals(ENV_OIDC_TOKEN_FILE, error.tokenSource, name)
                assertFalse(error.message!!.contains(dir.toString()) || error.message!!.contains("very-secret-path-name"), "$name: the error contains the path")
                assertFalse(error.message!!.contains("secret-content"), "$name: the error contains the file content")
                assertNull(error.cause, "$name: a file system exception (which holds the path) must not be chained")
                assertTrue(server.requests.isEmpty(), "$name: a bad token file must not fall back to KSM_OIDC_TOKEN")
            }
        } finally {
            executor.shutdownNow()
        }
    }

    @Test
    fun aTokenFileOfExactlyTheLimitIsAccepted() {
        val exact = tempDir().resolve("exact")
        val tok = "a".repeat(OIDC_TOKEN_MAX_LENGTH - 4) + ".b.c"
        Files.write(exact, tok.toByteArray())
        assertEquals(OIDC_TOKEN_MAX_LENGTH.toLong(), Files.size(exact))
        env[ENV_OIDC_TOKEN_FILE] = exact.toString()
        val cfg = oidcConfig()
        val server = FakeServer(cfg.appKey).records()
        getSecrets(options(InMemoryStorage(cfg.text()), server))
        assertEquals(tok, server.requests.single().token)
    }

    // ------------------------------------------------------------------ server errors

    @Test
    fun serverRejectionsAreTypedAndNameTheSourceWithAHint() {
        class Case(val status: Int, val body: String, val code: String?, val message: String?, val hint: String?)
        val cases = listOf(
            Case(403, """{"error":"access_denied","message":"Token is invalid"}""", "access_denied", "Token is invalid", "audience (aud, which must be https://oidc.example.invalid)"),
            Case(500, """{"error":"unknown","message":"Unable to verify token"}""", "unknown", "Unable to verify token", "signing keys"),
            Case(403, """{"error":"access_denied","message":"Federated authentication is not available"}""", "access_denied", "Federated authentication is not available", "not enabled on this Keeper server"),
            Case(403, """{"error":"access_denied","message":"Federated authentication is only allowed for general clients"}""", "access_denied", "Federated authentication is only allowed for general clients", "Keeper administrator"),
            Case(403, """{"error":"access_denied","message":"Secrets Manager access is not allowed for this client"}""", "access_denied", "Secrets Manager access is not allowed for this client", "Keeper administrator"),
            Case(403, """{"result_code":"access_denied","message":"Unable to validate Keeper application access"}""", "access_denied", "Unable to validate Keeper application access", null),
            Case(400, "<html><body>400 Request Header Or Cookie Too Large</body></html>", null, null, "headers are too large"),
        )
        for (c in cases) {
            val cfg = oidcConfig()
            val tok = fakeJwt("rejected")
            val server = FakeServer(cfg.appKey).plain(c.status, c.body)
            val (e, logs) = captureLogs {
                assertFailsWith<OidcRequestException>(c.body) { getSecrets(options(InMemoryStorage(cfg.text()), server, oidcToken = tok)) }
            }
            assertEquals(c.status, e.statusCode, c.body)
            assertEquals(c.code, e.resultCode, c.body)
            assertEquals(c.message, e.serverMessage, c.body)
            assertEquals(OIDC_SOURCE_OPTION, e.tokenSource)
            assertTrue(e.message!!.contains("HTTP ${c.status}"), e.message)
            assertTrue(e.message!!.contains("the token from SecretsManagerOptions.oidcToken"), e.message)
            c.message?.let { assertTrue(e.message!!.contains(it), e.message) }
            c.hint?.let { assertTrue(e.message!!.contains(it), "hint '$it' missing: ${e.message}") }
            assertFalse(e.message!!.contains("<html>"), "a non-JSON body is not copied into the message")
            assertNoTokenIn(e.message!!, tok, "error")
            assertNoTokenIn(logs, tok, "log")
            assertTrue(e is SecretsManagerException)
            assertEquals(1, server.requests.size)
        }
    }

    @Test
    fun anExhaustedThrottleDoesNotLeakTheToken() {
        val cfg = oidcConfig()
        val tok = fakeJwt("throttle")
        val server = FakeServer(cfg.appKey)
        repeat(6) { server.throttled() }
        val (e, logs) = captureLogs {
            assertFailsWith<KeeperThrottleException> { getSecrets(options(InMemoryStorage(cfg.text()), server, oidcToken = tok)) }
        }
        assertEquals(6, server.requests.size)
        assertTrue(server.requests.all { it.token == tok }, "every throttle retry carries the token")
        assertNoTokenIn(e.message ?: "", tok, "error")
        assertNoTokenIn(logs, tok, "log")
    }

    // ------------------------------------------------------------------ server key id

    @Test
    fun aRotationOnAReadOnlyConfigIsKeptInMemoryWithOneWriteAttempt() {
        val cfg = oidcConfig()
        val storage = ReadOnlyStorage(InMemoryStorage(cfg.text()))
        val server = FakeServer(cfg.appKey).keyRotation(15).records().records()
        val o = options(storage, server, oidcToken = fakeJwt("ro"))
        val (_, logs) = captureLogs {
            getSecrets(o)
            getSecrets(o)
        }
        assertEquals(listOf(7, 15, 15), server.requests.map { it.publicKeyId }, "the rotation retries once, then the id is reused")
        assertEquals(1, storage.saveAttempts, "only the rotation may try to write the read-only configuration")
        assertEquals(1, Regex("keeps the id in memory").findAll(logs).count(), "one in-memory key id warning: $logs")
        assertFalse(logs.contains("/secret/ksm-config.json"), "the warning must not carry the save error (it names the file)")
        // Another options object over the same storage (the same client) keeps the id.
        val server2 = FakeServer(cfg.appKey).records()
        getSecrets(options(storage, server2, oidcToken = fakeJwt("ro")))
        assertEquals(15, server2.requests.single().publicKeyId)
    }

    @Test
    fun aRotationOnAReadOnlyConfigFileIsKeptInMemory() {
        if (isWindows || isRoot) return // needs POSIX permissions and a non-root user
        val cfg = oidcConfig()
        val dir = tempDir()
        val file = dir.resolve("ksm-config.json")
        Files.write(file, cfg.text().toByteArray())
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("r--------"))
        Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("r-x------")) // like a Secret volume
        val before = Files.readAllBytes(file)
        val server = FakeServer(cfg.appKey).keyRotation(15).records().records()
        val o = options(LocalConfigStorage(file.toString()), server, oidcToken = fakeJwt("ro-file"))
        captureLogs {
            getSecrets(o)
            getSecrets(o)
        }
        assertEquals(listOf(7, 15, 15), server.requests.map { it.publicKeyId })
        assertContentEquals(before, Files.readAllBytes(file), "the read-only configuration file changed")
    }

    @Test
    fun aSignatureConfigStillFailsWhenARotationCannotBeSaved() {
        val storage = ReadOnlyStorage(signatureStorage())
        val server = FakeServer(ByteArray(32)).keyRotation(15)
        val e = assertFailsWith<SecretsManagerException> { getSecrets(options(storage, server)) }
        assertTrue(e.message!!.contains("Cannot write config"), e.message)
    }

    @Test
    fun anUnknownStoredKeyIdFallsBackToTheDefaultWithoutAWrite() {
        for (stored in listOf("99", "not-a-number", "")) {
            val cfg = oidcConfig().with("serverPublicKeyId" to stored)
            val storage = ReadOnlyStorage(InMemoryStorage(cfg.text()))
            val server = FakeServer(cfg.appKey).records()
            getSecrets(options(storage, server, oidcToken = fakeJwt("unknown-id")))
            assertEquals(7, server.requests.single().publicKeyId, "stored '$stored'")
            assertEquals(0, storage.saveAttempts, "stored '$stored': the SDK tried to write the read-only federated configuration")
        }
        // Unchanged for a signature config: an unknown id is an error.
        val signed = signatureStorage().apply { saveString(KEY_SERVER_PUBLIC_KEY_ID, "99") }
        val e = assertFailsWith<SecretsManagerException> { getSecrets(options(signed, FakeServer(ByteArray(32)))) }
        assertTrue(e.message!!.contains("Key number 99 is not supported"), e.message)
    }

    @Test
    fun theStoredKeyIdWinsAfterAnUnsavedRotation() {
        val cfg = oidcConfig()
        val backing = InMemoryStorage(cfg.text())
        val storage = ReadOnlyStorage(backing)
        val server = FakeServer(cfg.appKey).keyRotation(15).records().records()
        val o = options(storage, server, oidcToken = fakeJwt("stored-wins"))
        captureLogs { getSecrets(o) }
        // The Secret is updated (by an operator, say) with another key id: that id now wins over the one in memory.
        backing.saveString(KEY_SERVER_PUBLIC_KEY_ID, "13")
        getSecrets(o)
        assertEquals(listOf(7, 15, 13), server.requests.map { it.publicKeyId })
    }

    @Test
    fun aServerPublicKeyIdOptionOnAReadOnlyFederatedConfigIsKeptInMemory() {
        val cfg = oidcConfig()
        val storage = ReadOnlyStorage(InMemoryStorage(cfg.text()))
        val server = FakeServer(cfg.appKey).records()
        captureLogs {
            getSecrets(SecretsManagerOptions(storage, server.transport, serverPublicKeyId = "12", oidcToken = fakeJwt("opt-id")))
        }
        assertEquals(12, server.requests.single().publicKeyId)
    }

    @Test
    fun aFileConfigKeepsAuthTypeAndGainsNoKeyMaterial() {
        val cfg = oidcConfig()
        val file = tempDir().resolve("ksm-config.json")
        Files.write(file, cfg.text().toByteArray())
        val storage = LocalConfigStorage(file.toString())
        // The server also sends an encryptedAppKey: a federated client must not treat it as a binding.
        val server = FakeServer(cfg.appKey).keyRotation(9).records(encryptedAppKey = bytesToBase64(getRandomBytes(60)))
        getSecrets(options(storage, server, oidcToken = fakeJwt("rw")))

        val saved = Json.parseToJsonElement(String(Files.readAllBytes(file))).jsonObject
        assertEquals("oauth", saved["authType"]?.jsonPrimitive?.content)
        assertEquals("9", saved["serverPublicKeyId"]?.jsonPrimitive?.content)
        assertEquals(cfg.json["appKey"], saved["appKey"]?.jsonPrimitive?.content, "the app key must not change")
        for (k in listOf("privateKey", "clientKey", "publicKey")) {
            assertFalse(saved.containsKey(k), "the federated config gained $k")
        }
        // A reload sees the federated config again.
        assertTrue(isOidcConfig(LocalConfigStorage(file.toString())))
    }

    @Test
    fun theKeyRotationLoopIsCappedForFederatedAndSignatureConfigs() {
        val cfg = oidcConfig()
        val configs = listOf<Pair<KeyValueStorage, ByteArray>>(InMemoryStorage(cfg.text()) to cfg.appKey, signatureStorage() to ByteArray(32))
        for ((storage, appKey) in configs) {
            val server = FakeServer(appKey)
            repeat(10) { server.keyRotation(11 + it % 2) }
            val e = assertFailsWith<SecretsManagerException> { getSecrets(options(storage, server, oidcToken = fakeJwt("loop"))) }
            assertTrue(e.message!!.contains("exhausted $MAX_KEY_ROTATION_RETRIES retries"), e.message)
            assertEquals(1 + MAX_KEY_ROTATION_RETRIES, server.requests.size, "1 request + $MAX_KEY_ROTATION_RETRIES rotation retries")
            val federated = isOidcConfig(storage)
            assertTrue(server.requests.all { it.authorization.startsWith(if (federated) "EncryptedBearer " else "Signature ") })
        }
    }

    // ------------------------------------------------------------------ config sources and owner key

    @Test
    fun aBase64KsmConfigLoadsAsAFederatedConfig() {
        val cfg = oidcConfig()
        // The KSM_CONFIG value: base64 of the config JSON, loaded into in-memory storage.
        val storage = InMemoryStorage(Base64.getEncoder().encodeToString(cfg.text().toByteArray()))
        assertTrue(isOidcConfig(storage))
        assertEquals("oauth", storage.getString(KEY_AUTH_TYPE))
        val tok = fakeJwt("ksm-config")
        val server = FakeServer(cfg.appKey).records()
        getSecrets(options(storage, server, oidcToken = tok))
        assertEquals(tok, server.requests.single().token)
    }

    @Test
    fun aMissingOwnerKeyWarnsOnceReadsWorkAndCreateGivesAnOwnerKeyError() {
        val cfg = oidcConfig(withOwnerKey = false)
        val storage = InMemoryStorage(cfg.text())
        val server = FakeServer(cfg.appKey).records().records()
        val o = options(storage, server, oidcToken = fakeJwt("no-owner"))
        val (_, logs) = captureLogs {
            getSecrets(o)
            getSecrets(o)
        }
        assertEquals(1, Regex("has no appOwnerPublicKey").findAll(logs).count(), "one owner key warning: $logs")
        val folder = KeeperFolder(getRandomBytes(32), "someFolderUid", null, "Folder")
        val data = KeeperRecordData("x", "login", mutableListOf(Login(value = mutableListOf("u"))), mutableListOf())
        val e = assertFailsWith<SecretsManagerException> { createSecret2(o, CreateOptions("someFolderUid"), data, listOf(folder)) }
        assertTrue(e.message!!.contains("appOwnerPublicKey"), e.message)
        assertEquals(2, server.requests.size, "the create fails before any request")
    }

    // ------------------------------------------------------------------ storage and API surface

    @Test
    fun storagesKeepAuthTypeAndOtherConfigsGainNone() {
        val inMemory = InMemoryStorage("""{"hostname":"h","clientId":"c","appKey":"YQ==","authType":"oauth"}""")
        assertEquals("oauth", inMemory.getString(KEY_AUTH_TYPE))

        val file = tempDir().resolve("plain.json").toFile()
        val plain = LocalConfigStorage(file.path)
        plain.saveString(KEY_HOSTNAME, "h")
        assertFalse(file.readText().contains("authType"), "a non-federated config must not gain an authType key")
        plain.saveString(KEY_AUTH_TYPE, "oauth")
        assertEquals("oauth", LocalConfigStorage(file.path).getString(KEY_AUTH_TYPE))
    }

    @Test
    fun toStringRedactsTheTokenAndTheBearer() {
        val tok = fakeJwt("to-string")
        val o = SecretsManagerOptions(InMemoryStorage(), oidcToken = tok)
        assertFalse(o.toString().contains(tok))
        assertTrue(o.toString().contains("oidcToken=<redacted>"))
        // A provider's own toString may print its token (a data class does).
        data class FixedProvider(val jwt: String) : OidcTokenProvider { override fun getToken() = jwt }
        val withProvider = SecretsManagerOptions(InMemoryStorage(), oidcTokenProvider = FixedProvider(tok))
        assertFalse(withProvider.toString().contains(tok), withProvider.toString())
        assertTrue(withProvider.toString().contains("oidcTokenProvider=<set>"), withProvider.toString())
        assertTrue(o.toString().contains("oidcTokenProvider=null"))
        val p = EncryptedPayload(ByteArray(4), ByteArray(0), "EncryptedBearer c2VjcmV0")
        assertFalse(p.toString().contains("c2VjcmV0"))
        assertEquals("EncryptedBearer c2VjcmV0", p.authorizationHeader())
        assertEquals("Signature AQI=", EncryptedPayload(ByteArray(1), byteArrayOf(1, 2)).authorizationHeader())
    }

    @Test
    fun thePostFunctionSendsTheEncryptedBearerHeader() {
        val server = TlsEchoServer.start()
        try {
            val tk = TransmissionKey(7, ByteArray(32), ByteArray(16))
            postFunction(server.url, tk, EncryptedPayload(ByteArray(8), ByteArray(0), "EncryptedBearer QUJD"), true)
            postFunction(server.url, tk, EncryptedPayload(ByteArray(8), byteArrayOf(1, 2)), true)
            assertEquals(listOf("EncryptedBearer QUJD", "Signature AQI="), server.authorizations)
        } finally {
            server.stop()
        }
    }
    // ------------------------------------------------------------------ review follow-ups

    @Test
    fun aTokenFileSwappedForAFifoAfterTheCheckFailsWithinTheBound() {
        if (isWindows) return
        val dir = tempDir()
        val fifo = dir.resolve("fifo")
        assertEquals(0, ProcessBuilder("mkfifo", fifo.toString()).start().waitFor(), "mkfifo")
        val regular = dir.resolve("token").also { Files.write(it, fakeJwt("checked").toByteArray()) }
        env[ENV_OIDC_TOKEN_FILE] = regular.toString()
        // The attribute check sees a regular file; the open then lands on a FIFO with no writer, as if the
        // path had been swapped between the two.
        OidcTokenFileIo.open = { java.io.FileInputStream(fifo.toFile()) }
        OidcTokenFileIo.timeoutMillis = 1_000
        val cfg = oidcConfig()
        val server = FakeServer(cfg.appKey).records()
        val executor = Executors.newSingleThreadExecutor { r -> Thread(r, "oidc-fifo-swap").apply { isDaemon = true } }
        try {
            val started = System.nanoTime()
            val future = executor.submit<Throwable?> {
                try { getSecrets(options(InMemoryStorage(cfg.text()), server)); null } catch (t: Throwable) { t }
            }
            val error = try { future.get(8, TimeUnit.SECONDS) } catch (e: TimeoutException) { fail("the request blocked on the FIFO") }
            val elapsedMs = (System.nanoTime() - started) / 1_000_000
            assertTrue(error is OidcTokenException, "$error")
            assertTrue(error.message!!.contains("KSM_OIDC_TOKEN_FILE could not be read in time"), error.message)
            assertFalse(error.message!!.contains(dir.toString()))
            assertTrue(elapsedMs in 900..7_000, "failed after ${elapsedMs}ms, want about the 1 s bound")
            assertTrue(server.requests.isEmpty())
        } finally {
            executor.shutdownNow()
            // Release the reader left behind: an O_RDWR open of a FIFO does not block, and closing it gives EOF.
            runCatching { java.io.RandomAccessFile(fifo.toFile(), "rw").close() }
        }
    }

    // Equal to every other instance, like a data-class storage over the same settings could be.
    private class EqualStorage(val inner: KeyValueStorage) : KeyValueStorage by inner {
        override fun equals(other: Any?) = other is EqualStorage
        override fun hashCode() = 1
    }

    @Test
    fun perStorageStateIsKeptByIdentityNotEquality() {
        val cfg = oidcConfig(withOwnerKey = false)
        val first = EqualStorage(ReadOnlyStorage(InMemoryStorage(cfg.text())))
        val second = EqualStorage(ReadOnlyStorage(InMemoryStorage(cfg.text())))
        assertEquals(first, second)
        val server = FakeServer(cfg.appKey).keyRotation(15).records().records()
        val (_, logs) = captureLogs {
            getSecrets(options(first, server, oidcToken = fakeJwt("first")))
            getSecrets(options(second, server, oidcToken = fakeJwt("second")))
        }
        assertEquals(listOf(7, 15, 7), server.requests.map { it.publicKeyId }, "the id kept in memory belongs to the first storage only")
        assertEquals(2, Regex("has no appOwnerPublicKey").findAll(logs).count(), "one owner key warning per storage: $logs")
    }

    @Test
    fun theWeakIdentityMapDropsCollectedKeys() {
        val map = WeakIdentityMap<Any, String>()
        val kept = Any()
        map[kept] = "kept"
        fun addGarbage() { map[Any()] = "garbage" }
        repeat(10) { addGarbage() }
        val deadline = System.currentTimeMillis() + 10_000
        while (map.size() > 1 && System.currentTimeMillis() < deadline) {
            System.gc()
            Thread.sleep(20)
        }
        assertEquals(1, map.size(), "collected keys must be removed")
        assertEquals("kept", map[kept])
        assertTrue(map.putIfAbsent(Any(), "x"))
        assertFalse(map.putIfAbsent(kept, "again"))
        assertEquals("kept", map.remove(kept))
        assertNull(map[kept])
    }

    @Test
    fun aCustomTransportThatSignsItselfGetsAHint() {
        val cfg = oidcConfig()
        // A query function written for signed requests: it builds the header from the (empty) signature.
        val sent = ArrayList<String>()
        val oldStyle: (Int, String) -> QueryFunction = { status, body ->
            { _, _, payload ->
                sent.add("Signature " + bytesToBase64(payload.signature))
                KeeperHttpResponse(status, body.toByteArray())
            }
        }
        val cases = listOf(
            400 to """{"error":"bad_request","message":"signature is missing"}""",
            401 to "",
            401 to """{"error":"access_denied"}"""
        )
        for ((status, body) in cases) {
            val tok = fakeJwt("old-transport")
            val o = SecretsManagerOptions(InMemoryStorage(cfg.text()), oldStyle(status, body), oidcToken = tok)
            val e = assertFailsWith<OidcRequestException>("$status $body") { getSecrets(o) }
            assertTrue(e.message!!.contains("authorizationHeader()"), e.message)
            assertTrue(e.message!!.contains("passed the token from SecretsManagerOptions.oidcToken to the custom queryFunction"), e.message)
            assertNoTokenIn(e.message!!, tok, "error")
        }
        assertEquals("Signature ", sent.first())
    }

    private fun folderResponse(appKey: ByteArray, folderUid: String, folderKey: ByteArray): String = buildJsonObject {
        put("encryptedAppKey", kotlinx.serialization.json.JsonNull)
        put("records", kotlinx.serialization.json.JsonNull)
        put("folders", kotlinx.serialization.json.JsonArray(listOf(buildJsonObject {
            put("folderUid", folderUid)
            put("folderKey", bytesToBase64(encrypt(folderKey, appKey)))
            put("data", bytesToBase64(encrypt(stringToBytes(Json.encodeToString(KeeperFolderName("Shared"))), folderKey, true)))
            put("parent", kotlinx.serialization.json.JsonNull)
            put("records", kotlinx.serialization.json.JsonNull)
        })))
    }.toString()

    private fun FakeServer.json(body: String) = reply { tk -> KeeperHttpResponse(200, encrypt(stringToBytes(body), tk.key)) }

    private fun assertAllFederated(server: FakeServer, token: String, paths: List<String>) {
        assertEquals(paths, server.requests.map { it.url.substringAfterLast('/') })
        for (rq in server.requests) {
            assertTrue(rq.authorization.startsWith("EncryptedBearer "), "${rq.url}: ${rq.authorization}")
            assertEquals(token, rq.token, rq.url)
            assertEquals(0, rq.signature.size, "${rq.url}: a federated request is not signed")
            assertFalse(rq.body.containsKey("publicKey"), rq.url)
        }
    }

    @Test
    fun folderCallsSendAnEncryptedBearer() {
        val cfg = oidcConfig()
        val token = fakeJwt("folders")
        val folderKey = getRandomBytes(32)
        val server = FakeServer(cfg.appKey).json(folderResponse(cfg.appKey, "SHARED-FOLDER-UID-0123", folderKey))
            .empty().empty().json("""{"folders":[]}""")
        val o = options(InMemoryStorage(cfg.text()), server, oidcToken = token)

        val folders = getFolders(o)
        assertEquals(listOf("Shared"), folders.map { it.name })
        createFolder(o, CreateOptions("SHARED-FOLDER-UID-0123"), "Sub", folders)
        updateFolder(o, "SHARED-FOLDER-UID-0123", "Renamed", folders)
        deleteFolder(o, listOf("SHARED-FOLDER-UID-0123"))

        assertAllFederated(server, token, listOf("get_folders", "create_folder", "update_folder", "delete_folder"))
        assertEquals("SHARED-FOLDER-UID-0123", server.requests[1].body["sharedFolderUid"]?.jsonPrimitive?.content)
    }

    @Test
    fun createSecretSucceedsWithAnEncryptedBearer() {
        val cfg = oidcConfig()
        val token = fakeJwt("create")
        val server = FakeServer(cfg.appKey).empty()
        val o = options(InMemoryStorage(cfg.text()), server, oidcToken = token)
        val folderKey = getRandomBytes(32)
        val inFolder = KeeperRecord(getRandomBytes(32), "EXISTING-RECORD-UID-01", "SHARED-FOLDER-UID-0123", folderKey,
            data = KeeperRecordData("Existing", "login", mutableListOf(), mutableListOf()), revision = 1)
        val data = KeeperRecordData("New", "login", mutableListOf(Login(value = mutableListOf("u"))), mutableListOf())

        val uid = createSecret(o, "SHARED-FOLDER-UID-0123", data, KeeperSecrets(AppData("", ""), listOf(inFolder)))

        assertAllFederated(server, token, listOf("create_secret"))
        val body = server.requests.single().body
        assertEquals(uid, body["recordUid"]?.jsonPrimitive?.content)
        assertEquals("SHARED-FOLDER-UID-0123", body["folderUid"]?.jsonPrimitive?.content)
        // The folder key wraps the new record key, so the record decrypts for the folder's members.
        val recordKey = decrypt(body["folderKey"]!!.jsonPrimitive.content, folderKey)
        val sentData = bytesToString(decrypt(webSafe64ToBytes(body["data"]!!.jsonPrimitive.content), recordKey))
        assertTrue(sentData.contains("\"New\""), sentData)
    }

    @Test
    fun uploadFileRegistersWithAnEncryptedBearerAndUploadsWithoutIt() {
        val tls = TlsEchoServer.start()
        try {
            val cfg = oidcConfig()
            val token = fakeJwt("upload")
            val addFile = buildJsonObject {
                put("url", "https://127.0.0.1:${tls.port}/upload")
                put("parameters", """{"key":"value"}""")
                put("successStatusCode", 200)
            }.toString()
            val server = FakeServer(cfg.appKey).json(addFile)
            val o = SecretsManagerOptions(InMemoryStorage(cfg.text()), server.transport, allowUnverifiedCertificate = true,
                throttleSleepMillis = {}, oidcToken = token)
            val owner = KeeperRecord(getRandomBytes(32), "OWNER-RECORD-UID-0123",
                data = KeeperRecordData("Owner", "login", mutableListOf(), mutableListOf()), revision = 3)

            uploadFile(o, owner, KeeperFileUpload("a.txt", "A", "text/plain", "file-content".toByteArray()))

            assertAllFederated(server, token, listOf("add_file"))
            assertEquals(listOf("/upload"), tls.requests.map { it.path })
            assertNull(tls.requests.single().authorization, "the storage upload must not carry the bearer")
        } finally {
            tls.stop()
        }
    }

    @Test
    fun cachingPostFunctionSendsTheEncryptedBearer() {
        val tls = TlsEchoServer.start()
        val previousFactory = javax.net.ssl.HttpsURLConnection.getDefaultSSLSocketFactory()
        val key = ByteArray(32) { (it * 7 + 3).toByte() }
        try {
            // cachingPostFunction always verifies the certificate, so trust the test server for this test.
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(tls.trustingSocketFactory())
            TestStubs.transmissionKeyStub = { key }
            // A rejection is not cached, so the test leaves no cache.dat behind.
            tls.reply = { Pair(403, """{"error":"access_denied","message":"Token is invalid"}""".toByteArray()) }
            val cfg = oidcConfig().with("hostname" to "127.0.0.1:${tls.port}")
            val token = fakeJwt("caching")
            val o = SecretsManagerOptions(InMemoryStorage(cfg.text()), ::cachingPostFunction, oidcToken = token)

            val e = assertFailsWith<OidcRequestException> { getSecrets(o) }

            assertEquals(403, e.statusCode)
            val seen = tls.requests.single()
            assertEquals("/api/rest/sm/v1/get_secret", seen.path)
            val authorization = seen.authorization ?: fail("no Authorization header")
            assertTrue(authorization.startsWith("EncryptedBearer "), authorization)
            assertEquals(token, bytesToString(decrypt(Base64.getDecoder().decode(authorization.removePrefix("EncryptedBearer ")), key)))
        } finally {
            javax.net.ssl.HttpsURLConnection.setDefaultSSLSocketFactory(previousFactory)
            clearTransmissionKeyStub()
            tls.stop()
        }
    }
}

// An HTTPS server on 127.0.0.1 with a throwaway self-signed key from keytool, recording the request headers.
private class TlsEchoServer(private val server: com.sun.net.httpserver.HttpsServer, private val dir: File, val keyStore: java.security.KeyStore) {
    class Seen(val path: String, val authorization: String?, val transmissionKey: String?)
    val requests: MutableList<Seen> = java.util.Collections.synchronizedList(ArrayList())
    val authorizations get() = requests.map { it.authorization ?: "<none>" }
    @Volatile var reply: () -> Pair<Int, ByteArray> = { Pair(200, ByteArray(0)) }
    val port get() = server.address.port
    val url get() = "https://127.0.0.1:$port/api/rest/sm/v1/get_secret"

    // An SSL socket factory that trusts this server's certificate, for code that does not take
    // allowUnverifiedCertificate (cachingPostFunction).
    fun trustingSocketFactory(): javax.net.ssl.SSLSocketFactory {
        val tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()).apply { init(keyStore) }
        return javax.net.ssl.SSLContext.getInstance("TLS").apply { init(null, tmf.trustManagers, null) }.socketFactory
    }

    fun stop() {
        server.stop(0)
        dir.deleteRecursively()
    }

    companion object {
        fun start(): TlsEchoServer {
            val home = File(System.getProperty("java.home"))
            val keytool = listOf(File(home, "bin/keytool"), File(home, "../bin/keytool"), File(home, "bin/keytool.exe"), File(home, "../bin/keytool.exe"))
                .firstOrNull { it.exists() } ?: fail("keytool not found under ${home.path}; the TLS test server needs it")
            val dir = Files.createTempDirectory("ksm-oidc-tls").toFile()
            val store = File(dir, "server.p12")
            val pass = "changeit"
            val process = ProcessBuilder(keytool.path, "-genkeypair", "-alias", "s", "-keyalg", "RSA", "-keysize", "2048",
                // allowUnverifiedCertificate skips the trust check, not the host name check.
                "-dname", "CN=127.0.0.1", "-ext", "SAN=ip:127.0.0.1", "-validity", "2", "-storetype", "PKCS12", "-keystore", store.path,
                "-storepass", pass, "-keypass", pass).redirectErrorStream(true).start()
            val output = String(process.inputStream.readBytes())
            if (process.waitFor() != 0) { dir.deleteRecursively(); fail("keytool failed: $output") }
            val ks = java.security.KeyStore.getInstance("PKCS12").apply { store.inputStream().use { load(it, pass.toCharArray()) } }
            val kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm()).apply { init(ks, pass.toCharArray()) }
            val ctx = javax.net.ssl.SSLContext.getInstance("TLS").apply { init(kmf.keyManagers, null, null) }
            val https = com.sun.net.httpserver.HttpsServer.create(java.net.InetSocketAddress("127.0.0.1", 0), 0)
            https.httpsConfigurator = com.sun.net.httpserver.HttpsConfigurator(ctx)
            val result = TlsEchoServer(https, dir, ks)
            https.createContext("/") { ex ->
                ex.requestBody.readBytes()
                result.requests.add(Seen(ex.requestURI.path, ex.requestHeaders.getFirst("Authorization"), ex.requestHeaders.getFirst("TransmissionKey")))
                val (status, body) = result.reply()
                ex.sendResponseHeaders(status, if (body.isEmpty()) -1 else body.size.toLong())
                if (body.isNotEmpty()) ex.responseBody.use { it.write(body) }
                ex.close()
            }
            https.start()
            return result
        }
    }
}

private fun clearTransmissionKeyStub() {
    // A lateinit has no public way back to uninitialized, and the SDK falls back to random bytes only while it is unset.
    TestStubs::class.java.getDeclaredField("transmissionKeyStub").apply { isAccessible = true }.set(TestStubs, null)
}
