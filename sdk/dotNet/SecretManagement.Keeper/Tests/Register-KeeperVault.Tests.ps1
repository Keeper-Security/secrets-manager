# Pester unit tests for Register-KeeperVault.
# SecretManagement cmdlets and token redemption are mocked: no vault is touched and no network call is made.
#
# Run: Invoke-Pester ./SecretManagement.Keeper/Tests/Register-KeeperVault.Tests.ps1

BeforeDiscovery {
    # A vault module reports a failure in one of two ways.
    # The SecretStore extension mostly writes a non-terminating error.
    $failureKinds = @(
        @{ Failure = 'non-terminating'; Terminating = $false }
        @{ Failure = 'terminating'; Terminating = $true }
    )
}

BeforeAll {
    Import-Module Microsoft.PowerShell.SecretManagement -ErrorAction Stop
    Import-Module (Join-Path $PSScriptRoot '../SecretManagement.Keeper.psm1') -Force -ErrorAction Stop

    # This module stands in for the local vault module that Register-KeeperVault imports.
    # It has Set-Secret and Remove-Secret. It keeps its secrets in a table.
    # It writes each call to the event list. A test uses the list to check the order of the calls.
    # A failing call writes a non-terminating error, as the SecretStore extension does.
    # The text of a failing Set-Secret call is "Write failed. The disk is full."
    # It has a period inside it and a period at the end, as many PowerShell error messages do.
    # Option Terminating makes a failing call throw an error instead.
    # Option FailSetCall lists the Set-Secret calls that fail. Call 1 is the first call.
    # Option RemoveError is the error text of a failing Remove-Secret call.
    # Option RemoveErrorAfterRemoving makes Remove-Secret remove the entry before it fails.
    function New-FakeLocalVaultModule {
        param ([hashtable] $Options = @{}, $Events = [System.Collections.Generic.List[string]]::new())
        New-Module -Name FakeLocalVault -ArgumentList $Options, $Events -ScriptBlock {
            param ($options, $events)
            $script:Options = $options
            $script:Events = $events
            $script:SetCount = 0
            $script:Store = @{}
            $script:Calls = [System.Collections.Generic.List[hashtable]]::new()
            function Set-Secret {
                [CmdletBinding()]
                param ($Name, $Secret, $VaultName)
                $script:SetCount++
                $script:Calls.Add(@{ Operation = 'Set'; Name = $Name; Secret = $Secret; VaultName = $VaultName })
                $script:Events.Add("set $Name")
                if ($script:SetCount -in $script:Options.FailSetCall) {
                    if ($script:Options.Terminating) { throw 'Write failed. The disk is full.' }
                    Write-Error 'Write failed. The disk is full.'
                    return
                }
                $script:Store[$Name] = $Secret
            }
            function Remove-Secret {
                [CmdletBinding()]
                param ($Name, $VaultName)
                $script:Calls.Add(@{ Operation = 'Remove'; Name = $Name; VaultName = $VaultName })
                $script:Events.Add("remove $Name")
                $failsBeforeRemoving = $script:Options.RemoveError -and -not $script:Options.RemoveErrorAfterRemoving
                if (-not $failsBeforeRemoving) { $script:Store.Remove($Name) }
                if ($script:Options.RemoveError) {
                    if ($script:Options.Terminating) { throw $script:Options.RemoveError }
                    Write-Error $script:Options.RemoveError
                }
            }
            function Get-Calls { $script:Calls.ToArray() }
            function Get-Store { $script:Store }
        }
    }

    function Set-LocalVault {
        param ([string] $Name, [string] $ModuleName)
        $vault = [pscustomobject]@{ Name = $Name; ModuleName = $ModuleName }
        Mock -ModuleName SecretManagement.Keeper Get-SecretVault { $vault }.GetNewClosure()
    }

    # Replaces the local vault module that Register-KeeperVault imports.
    function Set-FakeLocalVault {
        param ([hashtable] $Options = @{})
        $script:fakeModule = New-FakeLocalVaultModule -Options $Options -Events $script:events
        $fake = $script:fakeModule
        Mock -ModuleName SecretManagement.Keeper Import-Module { $fake }.GetNewClosure()
    }
}

AfterAll {
    Remove-Module SecretManagement.Keeper -Force -ErrorAction SilentlyContinue
}

Describe 'Register-KeeperVault' {
    BeforeEach {
        $script:events = [System.Collections.Generic.List[string]]::new()
        $events = $script:events
        Set-FakeLocalVault
        Mock -ModuleName SecretManagement.Keeper Test-SecretVault { $true }
        Mock -ModuleName SecretManagement.Keeper Register-SecretVault { }
        Mock -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig {
            $events.Add('redeem')
            [pscustomobject]@{ IsFailure = $false; Data = @{ clientId = 'x' }; ErrorMessage = $null }
        }.GetNewClosure()
        Mock -ModuleName SecretManagement.Keeper Test-KeeperIsMacOS { $false }
        Mock -ModuleName SecretManagement.Keeper Write-Host { }
    }

    Context 'local vault is macOS-only (SecretManagement.KeyChain)' {
        BeforeEach { Set-LocalVault -Name LocalKeeperStore -ModuleName SecretManagement.KeyChain }

        It 'fails before redeeming the token when not on macOS' {
            $err = $null
            Register-KeeperVault -Name Keeper -LocalVaultName LocalKeeperStore -OneTimeToken 'US:TOKEN' -ErrorVariable err -ErrorAction SilentlyContinue

            $err | Should -HaveCount 1
            "$($err[0])" | Should -BeLike '*SecretManagement.KeyChain*only works on macOS*Microsoft.PowerShell.SecretStore*'
            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 0 -Exactly
            Should -Invoke -ModuleName SecretManagement.Keeper Test-SecretVault -Times 0 -Exactly
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 0 -Exactly
            # The temporary secret must not reach a vault that cannot work on this system.
            @(& $script:fakeModule Get-Calls) | Should -HaveCount 0
        }

        It 'is allowed on macOS' {
            Mock -ModuleName SecretManagement.Keeper Test-KeeperIsMacOS { $true }

            Register-KeeperVault -Name Keeper -LocalVaultName LocalKeeperStore -OneTimeToken 'US:TOKEN' -ErrorAction Stop

            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 1 -Exactly
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 1 -Exactly
        }
    }

    Context 'local vault cannot store a temporary secret' {
        BeforeEach {
            Set-LocalVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore
            Set-FakeLocalVault -Options @{ FailSetCall = @(1) }
        }

        It 'fails before redeeming the token and shows the reason (<Failure> error)' -ForEach $failureKinds {
            Set-FakeLocalVault -Options @{ FailSetCall = @(1); Terminating = $Terminating }
            $err = $null
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorVariable err -ErrorAction SilentlyContinue

            # -ErrorVariable also collects the Set-Secret error that Register-KeeperVault catches; ours is last.
            "$($err[-1])" | Should -BeLike '*LocalStore*(Microsoft.PowerShell.SecretStore) cannot store the Keeper Vault config: Write failed. The disk is full. Keeper Vault Keeper was not registered. The one-time token is not used.'
            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 0 -Exactly
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 0 -Exactly
            @(& $script:fakeModule Get-Calls) | Should -HaveCount 1
        }

        It 'does not mention a token when the caller passes a config string' {
            $err = $null
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -Config 'BASE64CONFIG' -ErrorVariable err -ErrorAction SilentlyContinue

            "$($err[-1])" | Should -BeLike '*cannot store the Keeper Vault config: Write failed. The disk is full. Keeper Vault Keeper was not registered.'
            "$($err[-1])" | Should -Not -BeLike '*token*'
            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 0 -Exactly
        }
    }

    Context 'local vault is locked or new' {
        BeforeEach {
            Set-LocalVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore
            # Test-SecretVault never asks for a password, so it returns false for a locked or new SecretStore.
            Mock -ModuleName SecretManagement.Keeper Test-SecretVault { $false }
        }

        It 'reaches the vault password prompt before the token is redeemed, then registers the Keeper vault' {
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorAction Stop

            # The first Set-Secret call is where the vault asks for its password.
            $order = @($script:events)
            $order | Should -HaveCount 4
            $order[0] | Should -BeLike 'set KeeperVault.Keeper.probe.*'
            $order[1] | Should -BeLike 'remove KeeperVault.Keeper.probe.*'
            $order[2] | Should -Be 'redeem'
            $order[3] | Should -Be 'set KeeperVault.Keeper'
            Should -Invoke -ModuleName SecretManagement.Keeper Test-SecretVault -Times 0 -Exactly
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 1 -Exactly
        }
    }

    Context 'local vault name has a bracket' {
        BeforeEach {
            Set-LocalVault -Name 'Store[1]' -ModuleName Microsoft.PowerShell.SecretStore
            # Test-SecretVault -Name reads the name as a wildcard pattern, so it never matches a name with a bracket.
            Mock -ModuleName SecretManagement.Keeper Test-SecretVault { $false }
        }

        It 'stores the config and registers the Keeper vault' {
            Register-KeeperVault -Name Keeper -LocalVaultName 'Store[1]' -OneTimeToken 'US:TOKEN' -ErrorAction Stop

            Should -Invoke -ModuleName SecretManagement.Keeper Test-SecretVault -Times 0 -Exactly
            $calls = @(& $script:fakeModule Get-Calls)
            $calls | Should -HaveCount 3
            foreach ($call in $calls) { $call.VaultName | Should -BeExactly 'Store[1]' }
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 1 -Exactly -ParameterFilter { $VaultParameters.LocalVaultName -eq 'Store[1]' }
        }
    }

    Context 'storing the config in the local vault fails' {
        BeforeEach {
            Set-LocalVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore
            # The first Set-Secret call is the temporary secret. The second call is the config.
            Set-FakeLocalVault -Options @{ FailSetCall = @(2) }
        }

        It 'writes an error that says the token is used and does not register the Keeper vault (<Failure> error)' -ForEach $failureKinds {
            Set-FakeLocalVault -Options @{ FailSetCall = @(2); Terminating = $Terminating }
            $err = $null
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorVariable err -ErrorAction SilentlyContinue

            # -ErrorVariable also collects the Set-Secret error that Register-KeeperVault catches; ours is last.
            "$($err[-1])" | Should -BeLike '*Could not store Keeper Vault config KeeperVault.Keeper in Vault LocalStore: Write failed. The disk is full. Keeper Vault Keeper was not registered. The one-time token is already used.'
            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 1 -Exactly
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 0 -Exactly
        }

        It 'does not mention a token when the caller passes a config string' {
            $err = $null
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -Config 'BASE64CONFIG' -ErrorVariable err -ErrorAction SilentlyContinue

            "$($err[-1])" | Should -BeLike '*Could not store Keeper Vault config KeeperVault.Keeper in Vault LocalStore: Write failed. The disk is full. Keeper Vault Keeper was not registered.'
            "$($err[-1])" | Should -Not -BeLike '*token*'
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 0 -Exactly
        }

        It 'leaves no temporary secret and keeps an existing config' {
            & $script:fakeModule { $script:Store['KeeperVault.Keeper'] = 'existing config' }

            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorAction SilentlyContinue

            $store = & $script:fakeModule Get-Store
            @($store.Keys) | Should -HaveCount 1
            $store['KeeperVault.Keeper'] | Should -Be 'existing config'
        }
    }

    Context 'token redemption fails' {
        BeforeEach {
            Set-LocalVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore
            Mock -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig {
                [pscustomobject]@{ IsFailure = $true; Data = 'access_denied'; ErrorMessage = 'access_denied' }
            }
        }

        It 'writes the error and stores no config' {
            $err = $null
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorVariable err -ErrorAction SilentlyContinue

            "$($err[0])" | Should -Be 'access_denied'
            @((& $script:fakeModule Get-Calls) | Where-Object { $_.Name -eq 'KeeperVault.Keeper' }) | Should -HaveCount 0
            @((& $script:fakeModule Get-Store).Keys) | Should -HaveCount 0
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 0 -Exactly
        }
    }

    Context 'working local vault' {
        BeforeEach { Set-LocalVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore }

        It 'stores the config and registers the Keeper vault (token)' {
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorAction Stop

            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 1 -Exactly -ParameterFilter { $OneTimeToken -eq 'US:TOKEN' }
            $calls = @((& $script:fakeModule Get-Calls) | Where-Object { $_.Operation -eq 'Set' -and $_.Name -eq 'KeeperVault.Keeper' })
            $calls | Should -HaveCount 1
            $calls[0].Secret | Should -BeOfType [hashtable]
            $calls[0].Secret.clientId | Should -Be 'x'
            $calls[0].VaultName | Should -Be 'LocalStore'
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 1 -Exactly -ParameterFilter {
                $Name -eq 'Keeper' -and $ModuleName -eq 'SecretManagement.Keeper' -and $VaultParameters.LocalVaultName -eq 'LocalStore'
            }
        }

        It 'passes a config string through to redemption (config)' {
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -Config 'BASE64CONFIG' -ErrorAction Stop

            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 1 -Exactly -ParameterFilter { $Config -eq 'BASE64CONFIG' }
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 1 -Exactly
        }

        It 'defaults to the first SecretStore vault when -LocalVaultName is omitted' {
            Register-KeeperVault -Name Keeper -OneTimeToken 'US:TOKEN' -ErrorAction Stop

            $calls = @(& $script:fakeModule Get-Calls)
            $calls | Should -HaveCount 3
            foreach ($call in $calls) { $call.VaultName | Should -Be 'LocalStore' }
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 1 -Exactly -ParameterFilter { $VaultParameters.LocalVaultName -eq 'LocalStore' }
        }

        It 'removes the temporary secret and leaves only the config in the vault' {
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorAction Stop

            $calls = @(& $script:fakeModule Get-Calls)
            $probeSet = $calls | Where-Object { $_.Operation -eq 'Set' -and $_.Name -ne 'KeeperVault.Keeper' }
            $probeRemove = $calls | Where-Object { $_.Operation -eq 'Remove' }
            @($probeSet) | Should -HaveCount 1
            @($probeRemove) | Should -HaveCount 1
            $probeRemove.Name | Should -BeExactly $probeSet.Name
            # The temporary secret has the same type as the config. A vault that cannot store this type fails here.
            $probeSet.Secret | Should -BeOfType [hashtable]
            $store = & $script:fakeModule Get-Store
            @($store.Keys) | Should -HaveCount 1
            $store.Keys | Should -Contain 'KeeperVault.Keeper'
        }

        It 'uses a new name for each temporary secret' {
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorAction Stop
            $first = @($script:events)[0]
            $script:events.Clear()
            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -ErrorAction Stop

            @($script:events)[0] | Should -Not -Be $first
        }
    }

    Context 'removing the temporary secret fails' {
        BeforeEach { Set-LocalVault -Name LocalStore -ModuleName Microsoft.PowerShell.SecretStore }

        It 'registers the Keeper vault and warns when the secret stays in the vault (<Failure> error)' -ForEach $failureKinds {
            Set-FakeLocalVault -Options @{ RemoveError = 'Write failed. The disk is full.'; Terminating = $Terminating }
            $warn = $null

            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -WarningVariable warn -WarningAction SilentlyContinue -ErrorAction Stop

            @($warn) | Should -HaveCount 1
            "$($warn[0])" | Should -BeLike '*temporary secret KeeperVault.Keeper.probe.* in Vault LocalStore: Write failed. The disk is full. If the secret is still in the vault, remove it.'
            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 1 -Exactly
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 1 -Exactly
        }

        It 'registers the Keeper vault when Remove-Secret reports an error after it removed the secret' {
            Set-FakeLocalVault -Options @{ RemoveError = 'The pipeline is already running.'; RemoveErrorAfterRemoving = $true }
            $warn = $null

            Register-KeeperVault -Name Keeper -LocalVaultName LocalStore -OneTimeToken 'US:TOKEN' -WarningVariable warn -WarningAction SilentlyContinue -ErrorAction Stop

            @($warn) | Should -HaveCount 1
            $store = & $script:fakeModule Get-Store
            @($store.Keys) | Should -HaveCount 1
            $store.Keys | Should -Contain 'KeeperVault.Keeper'
            Should -Invoke -ModuleName SecretManagement.Keeper Register-SecretVault -Times 1 -Exactly
        }
    }

    Context 'local vault lookup' {
        It 'errors when the named vault does not exist' {
            Set-LocalVault -Name Other -ModuleName Microsoft.PowerShell.SecretStore
            $err = $null
            Register-KeeperVault -Name Keeper -LocalVaultName Missing -OneTimeToken 'US:TOKEN' -ErrorVariable err -ErrorAction SilentlyContinue

            "$($err[0])" | Should -Be 'Vault Missing was not found'
            Should -Invoke -ModuleName SecretManagement.Keeper Get-KeeperVaultConfig -Times 0 -Exactly
        }
    }
}
