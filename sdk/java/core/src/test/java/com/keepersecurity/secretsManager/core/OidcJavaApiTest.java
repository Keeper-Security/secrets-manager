package com.keepersecurity.secretsManager.core;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

// KSM-2091: the federated (OIDC) options as a Java 8 caller writes them. Compiled with the Java 8 toolchain.
public class OidcJavaApiTest {

    private static String jwt(String tag) {
        Base64.Encoder enc = Base64.getUrlEncoder().withoutPadding();
        return enc.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + enc.encodeToString(("{\"sub\":\"" + tag + "\"}").getBytes(StandardCharsets.UTF_8)) + "."
                + enc.encodeToString(("sig-" + tag).getBytes(StandardCharsets.UTF_8));
    }

    private static String federatedConfig() {
        byte[] appKey = new byte[32];
        return "{\"hostname\":\"oidc.example.invalid\",\"clientId\":\"Y2xpZW50\",\"appKey\":\""
                + Base64.getEncoder().encodeToString(appKey) + "\",\"" + SecretsManager.KEY_AUTH_TYPE + "\":\""
                + SecretsManager.AUTH_TYPE_OIDC + "\"}";
    }

    @Test
    public void aJavaLambdaThatThrowsCheckedExceptionsIsATokenProvider() throws Exception {
        Path tokenFile = Files.createTempFile("ksm-oidc", ".token");
        try {
            Files.write(tokenFile, (jwt("java") + "\n").getBytes(StandardCharsets.UTF_8));
            InMemoryStorage storage = new InMemoryStorage(federatedConfig());
            assertTrue(SecretsManager.isOidcConfig(storage));
            List<String> headers = new ArrayList<>();
            AtomicInteger calls = new AtomicInteger();
            SecretsManagerOptions options = new SecretsManagerOptions(storage, (url, transmissionKey, payload) -> {
                headers.add(payload.authorizationHeader());
                assertEquals(0, payload.getSignature().length);
                return new KeeperHttpResponse(403, "{\"error\":\"access_denied\",\"message\":\"Token is invalid\"}".getBytes(StandardCharsets.UTF_8));
            }).withOidcTokenProvider(() -> {
                calls.incrementAndGet();
                return new String(Files.readAllBytes(tokenFile), StandardCharsets.UTF_8); // throws IOException
            });
            try {
                SecretsManager.getSecrets(options);
                fail("the server rejected the request");
            } catch (Exception caught) {
                // The SDK functions declare no checked exceptions, so Java catches Exception and tests the type.
                assertTrue(String.valueOf(caught), caught instanceof OidcRequestException);
                OidcRequestException e = (OidcRequestException) caught;
                assertEquals(403, e.getStatusCode());
                assertEquals("access_denied", e.getResultCode());
                assertEquals("Token is invalid", e.getServerMessage());
                assertEquals("SecretsManagerOptions.oidcTokenProvider", e.getTokenSource());
                assertFalse(e.getMessage().contains(jwt("java")));
            }
            assertEquals(1, calls.get());
            assertEquals(1, headers.size());
            assertTrue(headers.get(0).startsWith("EncryptedBearer "));
            assertFalse(headers.get(0).contains(jwt("java")));
        } finally {
            Files.deleteIfExists(tokenFile);
        }
    }

    @Test
    public void aFixedTokenAndTheTokenErrorsAreReachableFromJava() throws Exception {
        SecretsManagerOptions options = new SecretsManagerOptions(new InMemoryStorage(federatedConfig()), (url, tk, payload) -> {
            throw new AssertionError("no request may be sent");
        }).withOidcToken("not-a-jwt");
        try {
            SecretsManager.getSecrets(options);
            fail("a malformed token must fail before any request");
        } catch (Exception caught) {
            assertTrue(String.valueOf(caught), caught instanceof OidcTokenException);
            OidcTokenException e = (OidcTokenException) caught;
            assertEquals("SecretsManagerOptions.oidcToken", e.getTokenSource());
            assertTrue(e.getMessage().contains("is not a signed JWT"));
        }
        assertEquals("KSM_OIDC_TOKEN_FILE", SecretsManager.ENV_OIDC_TOKEN_FILE);
        assertEquals("KSM_OIDC_TOKEN", SecretsManager.ENV_OIDC_TOKEN);
        assertEquals(16384, SecretsManager.OIDC_TOKEN_MAX_LENGTH);
        // The two-argument constructor Java callers already use still exists.
        assertEquals("Signature AQI=", new EncryptedPayload(new byte[0], new byte[]{1, 2}).authorizationHeader());
    }
}
