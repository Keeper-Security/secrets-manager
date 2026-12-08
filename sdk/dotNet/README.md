## Keeper Secrets Manager .NET (C#) SDK

For release history and changelog, see [CHANGELOG.md](CHANGELOG.md).

For more information see our official documentation page https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/.net-sdk

### Throttled requests

When the backend throttles a request, the SDK waits and sends the request again. A throttled request is an HTTP 429 or HTTP 403 response with the body `{"error":"throttled"}`.

- The SDK retries up to 5 times. The waits are 11, 22, 44, 88, and 176 seconds.
- A `retry_after` value above 0 in the response replaces the base of the wait. The SDK caps the base at 176 seconds.
- The SDK adds random jitter of 0 to 25% to each wait. A wait is never shorter than its base.
- The default waits total 341 to just under 426.25 seconds. With `retry_after` at the cap, the waits total 880 to just under 1100 seconds. No deadline bounds the total time of a call.
- The SDK writes a `WARNING` line to standard error before each wait.
- After the last retry, the SDK throws `KeeperThrottleException`. It extends `Exception`. Its message does not include the server response.
- The SDK retries requests to the Keeper API. It does not retry the file upload and download requests to the file storage URL.
- To change or end a wait, pass a `throttleSleep` function as the fifth argument of the `SecretsManagerOptions` constructor. The function receives the wait in milliseconds. An exception that it throws reaches the caller. One case differs: the second request that a first-time bind sends. For that request, the SDK writes the error to standard error and does not throw it.
