## Keeper Secrets Manager PowerShell Extension

For more information see our official documentation page https://docs.keeper.io/secrets-manager/secrets-manager/integrations/powershell-plugin

### Requirements

- Version 18.0.0 requires PowerShell 7.6.11 or later. On an older host, `Import-Module` stops with a minimum-version error. PowerShell loads `System.Text.Json` from its own installation, not from the module, and 7.6.11 is the first PowerShell release that includes version 10.0.16 (the fix for CVE-2026-128145).
- On PowerShell 7.5, install version 17.1.2: `Install-Module -Name SecretManagement.Keeper -RequiredVersion 17.1.2`.
- On PowerShell 7.5, if `Update-Module` installs version 18.0.0 and keeps version 17.1.2, `Import-Module` selects version 18.0.0 and stops. To use version 17.1.2 again, run `Uninstall-Module -Name SecretManagement.Keeper -RequiredVersion 18.0.0`. This command can remove both versions. Then run `Install-Module -Name SecretManagement.Keeper -RequiredVersion 17.1.2`.
- Version 17.1.2 does not work on PowerShell 7.4. On 7.4, upgrade PowerShell to 7.6.11 or later.

### Throttled requests

If Keeper throttles a request, the module waits and then sends the request again, up to 5 times. The waits are 11, 22, 44, 88 and 176 seconds, plus 0 to 25 percent of each wait. If Keeper sends a retry time, that time replaces the default wait. The module caps it at 176 seconds and adds the same 0 to 25 percent. Press Ctrl+C during a wait to stop the command. A Ctrl+C that comes while the module sends a request does not stop the wait that follows. Press Ctrl+C again.
