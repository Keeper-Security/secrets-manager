## Keeper Secrets Manager JavaScript SDK

For more information see our official documentation page https://docs.keeper.io/secrets-manager/secrets-manager/developer-sdk-library/javascript-sdk

### OIDC (federated) authentication

A federated client has no key pair. It proves its identity with a token from your identity provider, for example a Kubernetes service account token. Create the client in Commander with `secrets-manager client add --federated`, then save the config it prints.

Pass the token as a function, so each request gets a fresh token:

```ts
import {getSecrets, loadJsonConfig} from '@keeper-security/secrets-manager-core'

// getProviderToken is your own function. It returns a token whose audience is https://<your Keeper host>.
const secrets = await getSecrets({
    storage: loadJsonConfig(process.env.KSM_CONFIG!),
    oidcToken: async () => getProviderToken(),
})
```

On Node, you can leave out `oidcToken`. The SDK then reads the file named by `KSM_OIDC_TOKEN_FILE` on every request, so a rotated token is picked up. If that variable is not set, it uses `KSM_OIDC_TOKEN`.

Prefer the function or the file over a string. A string stays in the options object for the life of the process.

The config can be in a read-only directory, for example a mounted Secret. The SDK cannot save the server key id there. It keeps the id in memory, logs one warning, and the client works. Each new process makes one extra request to learn the id again.

See [CHANGELOG.md](CHANGELOG.md) for version history.
