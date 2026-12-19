## Keeper Secrets Manager .NET (C#) SDK

For release history and changelog, see [CHANGELOG.md](CHANGELOG.md).

For more information see our official documentation page https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/.net-sdk

### Federated (OIDC) clients

A federated client has no private key. Keeper trusts tokens from one OIDC issuer, for one exact subject, instead. Examples are a GitHub Actions job or a Kubernetes ServiceAccount. The client's configuration has `"authType": "oauth"`, and each request carries a token from that issuer. Create the client in Keeper Commander with `secrets-manager client add --app <APP> --federated --oidc-issuer <ISS> --oidc-subject <SUB>`. It writes the configuration for you.

The token's audience must be `https://<Keeper host>`, for example `https://keepersecurity.com`. Supply the token in one of these ways:

- **`KSM_OIDC_TOKEN_FILE`** names a file that holds the token. The SDK reads the file before every request, so a token that is rotated in place is picked up. A Kubernetes projected ServiceAccount token is an example.
- **`KSM_OIDC_TOKEN`** holds the token itself. The SDK reads it only when `KSM_OIDC_TOKEN_FILE` is not set. If `KSM_OIDC_TOKEN_FILE` is set but the file can't be read, the SDK throws. It does not fall back to `KSM_OIDC_TOKEN`.
- **`SecretsManagerOptions.OidcTokenFunction`** is called before every request attempt, including retries. `SecretsManagerOptions.OidcToken` takes a fixed token. Either option takes precedence over the environment. Set one of them, not both.

```csharp
var storage = new InMemoryStorage(Environment.GetEnvironmentVariable("KSM_CONFIG")); // the federated config
var options = new SecretsManagerOptions(storage)
{
    OidcTokenFunction = () => Task.FromResult(File.ReadAllText("/var/run/secrets/keeper.security/oidc/token")),
};
var secrets = await SecretsManagerClient.GetSecrets(options);
```

The token is encrypted with each request's transmission key and is never sent in the clear. The SDK never logs it. A token must be a signed JWT of at most 16384 characters. A configuration or token problem throws `KeeperOidcException` before any request. A server rejection throws `KeeperOidcRequestException`, which keeps the HTTP status and the server's error, names the token source, and adds a hint for the known causes. A custom `queryFunction` must send `EncryptedPayload.Authorization` as the `Authorization` header when it is set. A federated request has no signature.

The configuration can be read-only, for example a mounted Secret. If the server moves the client to a different server key, the SDK keeps the new key id in memory and writes one warning to standard error.

### Throttled requests

When the backend throttles a request, the SDK waits and sends the request again. A throttled request is an HTTP 429 or HTTP 403 response with the body `{"error":"throttled"}`.

- The SDK retries up to 5 times. The waits are 11, 22, 44, 88, and 176 seconds.
- A `retry_after` value above 0 in the response replaces the base of the wait. The SDK caps the base at 176 seconds.
- The SDK adds random jitter of 0 to 25% to each wait. A wait is never shorter than its base.
- The default waits total 341 to just under 426.25 seconds. With `retry_after` at the cap, the waits total 880 to just under 1100 seconds. No deadline bounds the total time of a call.
- The default and `retry_after` totals apply to each request to the Keeper API. A call that sends more than one request can wait longer than the total for one request. The second request that a first-time bind sends has a lower limit. Its waits total 30 seconds at most. The SDK stops the retries of that request when the next wait would take the total past 30 seconds.
- The SDK writes a `WARNING` line to standard error before each wait.
- The last `WARNING` line can name a wait that did not finish. A wait does not finish when a `throttleSleep` function throws. A wait does not finish when the SDK stops the retries of the second request that a first-time bind sends.
- After the last retry, the SDK throws `KeeperThrottleException`. It extends `Exception`. Its message does not include the server response.
- The SDK retries requests to the Keeper API. It does not retry the file upload and download requests to the file storage URL.
- To get the throttle retry, a custom `queryFunction` must pass the HTTP status as the third argument of `KeeperHttpResponse`. The constructor with two arguments sets `StatusCode` to 0. The SDK does not retry a throttled response that has status 0.
- To change or end a wait, pass a `throttleSleep` function as the fifth argument of the `SecretsManagerOptions` constructor. The function receives the wait in milliseconds. An exception that it throws reaches the caller. One case differs: the second request that a first-time bind sends. For that request, the SDK writes one line with the exception type to standard error and does not throw it.
