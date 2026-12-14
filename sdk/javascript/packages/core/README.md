## Keeper Secrets Manager JavaScript SDK

For more information see our official documentation page https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/javascript-sdk

### OIDC (federated) authentication

A federated client has no key pair. It proves its identity with a token from your identity provider, for example a Kubernetes service account token. The client must be a federated client of your Secrets Manager application. Create it in Commander 18.1.12 or later:

```
secrets-manager client add --app <APP NAME OR UID> --federated --oidc-issuer <ISSUER URL> --oidc-subject <SUBJECT>
```

Commander saves the config to a file and prints the file path (`Config saved to:`) and the `Token Audience`. The token issuer and subject must match the values that you gave to Commander. The token audience must contain `https://` followed by your Keeper host, as Commander prints it.

This example is for Node only. Create the storage one time, outside the function that calls `getSecrets`, and use it again for each call. A new storage object can repeat the key rotation and the warnings.

```ts
import {readFileSync} from 'fs'
import {getSecrets, loadJsonConfig} from '@keeper-security/secrets-manager-core'

// configPath is the path that Commander prints after 'Config saved to:'.
const configPath = '/path/to/federated-ksm-config.json'
const storage = loadJsonConfig(readFileSync(configPath, 'utf8'))

// getProviderToken is your own function. It returns a token from your identity provider.
export const readSecrets = () => getSecrets({
    storage,
    oidcToken: async () => getProviderToken(),
})
```

The SDK looks for the token in this order:

1. The `oidcToken` option: a string, or a function that returns a string or a `Promise` of a string. The SDK calls the function for each request attempt.
2. The file named by `KSM_OIDC_TOKEN_FILE` (Node only).
3. `KSM_OIDC_TOKEN` (Node only).

An empty variable counts as not set. In the browser, you must pass `oidcToken`. An error that your `oidcToken` function throws passes through unchanged.

`KSM_OIDC_TOKEN_FILE` must name a regular file of at most 16384 bytes, including the line end. A FIFO or a process substitution such as `<(cmd)` does not work. The file must hold the token as UTF-8 or ASCII text. The SDK reads the file again for each request, so a rotated token works without a restart.

Prefer the function or the file over a string. A string stays in the options object for the life of the process.

A custom `queryFunction` that builds its own `Authorization` header must use `authorizationHeader(payload)`.

A federated config from Commander has no server key id. So the first call on a new storage object can get a key rotation reply, which costs one extra request. The storage from `loadJsonConfig` keeps the new id in memory and never writes to the file.

`localConfigStorage(path)` saves the new id to the config file. If the file is in a read-only directory, for example a mounted Secret, the save fails. Then the SDK keeps the id in memory for that storage object, logs one warning, and the client still works. The SDK does the same for a `serverPublicKeyId` option that it cannot save.

If the server does not accept the token, the error shows the server message. The message "Token is invalid" (HTTP 403) covers every token check and does not say which check failed. Check the issuer, the subject, and the audience against the rules above. Also make sure that the token did not expire and that your identity provider signed it. With "Unable to verify token" (HTTP 500), the server could not get the signing keys from your identity provider.

See [CHANGELOG.md](CHANGELOG.md) for version history.
