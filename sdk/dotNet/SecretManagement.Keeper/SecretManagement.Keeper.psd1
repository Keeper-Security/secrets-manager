@{
    ModuleVersion = '18.0.0'
    CompatiblePSEditions = @('Core')
    GUID = '20ab89cb-f0dd-4e8e-b276-f3a7708c1eb2'
    Author = 'Sergey Aldoukhov'
    CompanyName = 'Keeper Security'
    Copyright = '(c) 2024 Keeper Security, Inc.'
    Description = 'SecretManagement extension vault for Keeper'
    RootModule = './SecretManagement.Keeper.psm1'
    NestedModules = @('./SecretManagement.Keeper.Extension')
    PowerShellVersion = '7.6.11'
    FunctionsToExport = @('Register-KeeperVault')
    CmdletsToExport = @()
    VariablesToExport = @()
    AliasesToExport = @()
    PrivateData = @{
        PSData = @{
            Tags = @('SecretManagement','Keeper','SecretVault','Vault','Secret','MacOS','Linux','Windows')
            LicenseUri = 'https://github.com/Keeper-Security/secrets-manager/blob/master/LICENSE'
            ProjectUri = 'https://github.com/Keeper-Security/secrets-manager'
            IconUri  = 'https://keeper-email-images.s3.amazonaws.com/common/powershell.png'
            ReleaseNotes = 'Requires PowerShell 7.6.11 or later, the first release that includes System.Text.Json 10.0.16. PowerShell 7.4 and 7.5 reached end of support on 2026-11-10. Users on PowerShell 7.5 can install version 17.1.2 with Install-Module -Name SecretManagement.Keeper -RequiredVersion 17.1.2. On PowerShell 7.5, if Update-Module installs version 18.0.0 and keeps version 17.1.2, Import-Module selects version 18.0.0 and stops. To use version 17.1.2 again, run Uninstall-Module -Name SecretManagement.Keeper -RequiredVersion 18.0.0. This command can remove both versions. Then run Install-Module -Name SecretManagement.Keeper -RequiredVersion 17.1.2. This release moves System.Text.Json to 10.0.16.'
        }
    }
}
