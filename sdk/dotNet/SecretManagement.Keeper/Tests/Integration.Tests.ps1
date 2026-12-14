# PowerShell Integration Tests for SecretManagement.Keeper
# Tests module import, basic functionality, and dependency compatibility

[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'

# Get module path
$ModulePath = Resolve-Path "$PSScriptRoot/../out/SecretManagement.Keeper"
$ManifestPath = Join-Path $ModulePath "SecretManagement.Keeper.psd1"

Write-Host "================================================" -ForegroundColor Cyan
Write-Host "PowerShell Integration Tests" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan
Write-Host ""

# Display environment info
Write-Host "Environment:" -ForegroundColor Yellow
Write-Host "  PowerShell Version: $($PSVersionTable.PSVersion)" -ForegroundColor Gray
Write-Host "  OS: $($PSVersionTable.OS)" -ForegroundColor Gray
Write-Host "  Platform: $($PSVersionTable.Platform)" -ForegroundColor Gray
Write-Host "  .NET Version: $([System.Runtime.InteropServices.RuntimeInformation]::FrameworkDescription)" -ForegroundColor Gray
Write-Host ""

$TestsPassed = 0
$TestsFailed = 0

function Test-Step {
    param(
        [string]$Name,
        [scriptblock]$Test
    )

    Write-Host "TEST: $Name" -ForegroundColor Cyan
    try {
        & $Test
        Write-Host "  ✓ PASSED" -ForegroundColor Green
        $script:TestsPassed++
    }
    catch {
        Write-Host "  ✗ FAILED: $_" -ForegroundColor Red
        Write-Host $_.ScriptStackTrace -ForegroundColor Red
        $script:TestsFailed++
    }
    Write-Host ""
}

# Test 1: Module manifest exists
Test-Step "Module manifest exists" {
    if (-not (Test-Path $ManifestPath)) {
        throw "Module manifest not found at: $ManifestPath"
    }
}

# Test 2: Module can be imported
Test-Step "Module can be imported" {
    Import-Module $ManifestPath -Force -ErrorAction Stop
}

# Test 3: Module is loaded
Test-Step "Module is loaded" {
    $module = Get-Module -Name SecretManagement.Keeper
    if (-not $module) {
        throw "Module not loaded after import"
    }
    Write-Host "    Module Version: $($module.Version)" -ForegroundColor Gray
}

# Test 4: System.Text.Json version compatibility (KSM-767 guard)
Test-Step "Module ships with compatible System.Text.Json version" {
    # Check the actual DLL file version shipped with the module
    # (not the loaded assembly, which PowerShell substitutes with its own version)
    $jsonDllPath = Join-Path $ModulePath "System.Text.Json.dll"

    if (-not (Test-Path $jsonDllPath)) {
        throw "System.Text.Json.dll not found in module package"
    }

    $fileVersion = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($jsonDllPath)
    $productVersion = $fileVersion.ProductVersion

    # Parse major version (e.g., "10.0.1526.17501" -> 10)
    if ($productVersion -match '^(\d+)\.') {
        $majorVersion = [int]$matches[1]
    } else {
        throw "Could not parse System.Text.Json.dll version: $productVersion"
    }

    Write-Host "    System.Text.Json.dll file version: $productVersion" -ForegroundColor Gray

    # PowerShell 7.6 runs on .NET 10 and loads System.Text.Json 10.0.0.0, so the module ships 10.x.
    # A module that ships another major version fails to load with "Could not load file or
    # assembly" on a host with a different one. The manifest floor (PowerShellVersion 7.6.11)
    # keeps older hosts out. Change this number only together with that floor.
    if ($majorVersion -ne 10) {
        throw @"
System.Text.Json version incompatibility detected!
  Expected: 10.x (PowerShell 7.6.11 floor)
  Found: $productVersion (major version $majorVersion)

This will cause runtime errors when users call SDK methods.
Set System.Text.Json to 10.x in SecretsManager.csproj, or change PowerShellVersion
in SecretManagement.Keeper.psd1 to the host that matches the new version.
"@
    }

    Write-Host "    ✓ Version matches the PowerShell 7.6.11 floor" -ForegroundColor Gray
}

# Test 5: Module exports expected functions
Test-Step "Module exports expected functions" {
    $commands = Get-Command -Module SecretManagement.Keeper
    $expectedCommands = @('Register-KeeperVault')

    foreach ($cmd in $expectedCommands) {
        if ($cmd -notin $commands.Name) {
            throw "Expected command '$cmd' not found in module exports"
        }
    }

    Write-Host "    Exported commands: $($commands.Count)" -ForegroundColor Gray
}

# Test 6: Extension module is loaded (may be lazy-loaded)
Test-Step "Extension module exists" {
    $extensionPath = Join-Path $ModulePath "SecretManagement.Keeper.Extension"
    if (-not (Test-Path $extensionPath)) {
        throw "Extension module directory not found"
    }
    Write-Host "    Extension path exists: $extensionPath" -ForegroundColor Gray
}

# Test 7: Extension manifest exists
Test-Step "Extension manifest exists" {
    $extensionManifest = Join-Path $ModulePath "SecretManagement.Keeper.Extension/SecretManagement.Keeper.Extension.psd1"
    if (-not (Test-Path $extensionManifest)) {
        throw "Extension manifest not found"
    }

    # Verify it exports the expected functions
    $manifestData = Import-PowerShellDataFile $extensionManifest
    $expectedCommands = @('Get-Secret', 'Set-Secret', 'Remove-Secret', 'Get-SecretInfo', 'Test-SecretVault')
    $exportedFunctions = $manifestData.FunctionsToExport

    foreach ($cmd in $expectedCommands) {
        if ($cmd -notin $exportedFunctions) {
            throw "Expected function '$cmd' not declared in extension manifest"
        }
    }

    Write-Host "    Extension exports: $($exportedFunctions.Count) functions" -ForegroundColor Gray
}

# Test 8: SecretsManager assembly file exists
Test-Step "SecretsManager assembly file exists" {
    $smDll = Join-Path $ModulePath "SecretsManager.dll"
    if (-not (Test-Path $smDll)) {
        throw "SecretsManager.dll not found in module directory"
    }

    # Get version from file
    $fileInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($smDll)
    Write-Host "    SecretsManager.dll Version: $($fileInfo.FileVersion)" -ForegroundColor Gray
}

# Test 9: Required dependency files exist
Test-Step "Required dependency files exist" {
    $requiredDlls = @(
        'BouncyCastle.Cryptography.dll',
        'System.Text.Json.dll',
        'System.Text.Encodings.Web.dll'
    )

    foreach ($dll in $requiredDlls) {
        $dllPath = Join-Path $ModulePath $dll
        if (-not (Test-Path $dllPath)) {
            throw "$dll not found in module directory"
        }
    }

    Write-Host "    All required dependency DLLs present" -ForegroundColor Gray
}

# Test 10: 7.6.11 is the first PowerShell release that bundles System.Text.Json 10.0.16 (the fix for
# CVE-2026-128145). PowerShell uses its own copy, so a lower floor leaves 7.6.0 to 7.6.10 on an
# older System.Text.Json at run time.
Test-Step "Manifest requires PowerShell 7.6.11 or later" {
    $manifest = Import-PowerShellDataFile $ManifestPath
    if (-not $manifest.PowerShellVersion -or [version]$manifest.PowerShellVersion -lt [version]'7.6.11') {
        throw "PowerShellVersion is '$($manifest.PowerShellVersion)'. The floor must be 7.6.11 or later, the first release that bundles System.Text.Json 10.0.16."
    }

    Write-Host "    PowerShellVersion: $($manifest.PowerShellVersion)" -ForegroundColor Gray
}

# Test 11: Both manifests carry the SDK version
Test-Step "Module versions match the SDK version" {
    $sdkInfo = [System.Diagnostics.FileVersionInfo]::GetVersionInfo((Join-Path $ModulePath "SecretsManager.dll"))
    $sdkVersion = [version]"$($sdkInfo.FileMajorPart).$($sdkInfo.FileMinorPart).$($sdkInfo.FileBuildPart)"
    $extensionManifest = Join-Path $ModulePath "SecretManagement.Keeper.Extension/SecretManagement.Keeper.Extension.psd1"

    foreach ($path in @($ManifestPath, $extensionManifest)) {
        $moduleVersion = [version](Import-PowerShellDataFile $path).ModuleVersion
        if ($moduleVersion -ne $sdkVersion) {
            throw "$(Split-Path $path -Leaf) has ModuleVersion $moduleVersion but SecretsManager.dll is $sdkVersion"
        }
    }

    Write-Host "    Module and SDK version: $sdkVersion" -ForegroundColor Gray
}

# Test 12: The module's own code runs on this host. A version number cannot show a load failure
# of System.Text.Json, so this call runs the SDK's JSON code.
Test-Step "Module code runs on this host" {
    $result = [SecretManagement.Keeper.Client]::GetVaultConfigFromConfigString('{"hostname":"example.invalid"}').GetAwaiter().GetResult()
    if ($null -eq $result) {
        throw "The module call returned no result"
    }

    Write-Host "    System.Text.Json loaded: $([System.Text.Json.JsonSerializer].Assembly.GetName().Version)" -ForegroundColor Gray
}

# Test 13: PowerShell loads its own System.Text.Json, not the copy in the module, so the version the
# module ships only takes effect if the host's copy is at least as new. This fails when someone
# raises the System.Text.Json pin in SecretsManager.csproj without raising PowerShellVersion.
Test-Step "Host System.Text.Json is at least the version the module ships" {
    function Get-DllVersion([string]$Path) {
        [version](([System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path).ProductVersion -split '[+-]')[0])
    }

    $shipped = Get-DllVersion (Join-Path $ModulePath 'System.Text.Json.dll')
    $loadedPath = [System.Text.Json.JsonSerializer].Assembly.Location
    $loaded = Get-DllVersion $loadedPath
    Write-Host "    Shipped: $shipped. Loaded: $loaded ($loadedPath)" -ForegroundColor Gray

    if ($loaded -lt $shipped) {
        throw "This host loads System.Text.Json $loaded, which is older than the $shipped that the module ships. Raise PowerShellVersion to the first PowerShell release that bundles $shipped."
    }
}

# Test 14: Module can be removed without errors
Test-Step "Module can be removed cleanly" {
    Remove-Module -Name SecretManagement.Keeper -Force -ErrorAction Stop
    Remove-Module -Name SecretManagement.Keeper.Extension -Force -ErrorAction SilentlyContinue
}

# Summary
Write-Host "================================================" -ForegroundColor Cyan
Write-Host "Test Summary" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan
Write-Host "  Passed: $TestsPassed" -ForegroundColor Green
Write-Host "  Failed: $TestsFailed" -ForegroundColor $(if ($TestsFailed -gt 0) { 'Red' } else { 'Green' })
Write-Host "  Total:  $($TestsPassed + $TestsFailed)" -ForegroundColor Gray
Write-Host ""

if ($TestsFailed -gt 0) {
    Write-Host "RESULT: FAILED" -ForegroundColor Red
    exit 1
}
else {
    Write-Host "RESULT: PASSED" -ForegroundColor Green
    exit 0
}
