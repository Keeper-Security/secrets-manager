## Keeper Secrets Manager PowerShell Extension

For more information see our official documentation page https://docs.keeper.io/secrets-manager/secrets-manager/integrations/powershell-plugin

### Throttled requests

If Keeper throttles a request, the module waits and then sends the request again, up to 5 times. The waits are 11, 22, 44, 88 and 176 seconds, plus 0 to 25 percent of each wait. Press Ctrl+C during a wait to stop the command. A Ctrl+C that comes while the module sends a request does not stop the wait that follows. Press Ctrl+C again.
