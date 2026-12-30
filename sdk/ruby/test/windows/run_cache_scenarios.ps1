#Requires -Version 7.4
<#
.SYNOPSIS
Runs the Windows disk cache scenarios (cache_scenarios.rb) as different Windows accounts.

.DESCRIPTION
The Windows job in .github/workflows/test.ruby.yml runs this script on a disposable GitHub runner, as an
elevated administrator, after it installs the built gem. The script creates two local standard users,
installs RSpec and WebMock in the Ruby folder, changes the access control of the Ruby folder, gives user A
the right to log on as a service, and registers a Windows service. Do not run it on your own computer.

The accounts:
- the runner account (an elevated administrator),
- standard user A, in a new process, in a scheduled task and in a Windows service that log on with the
  password of A. User A also runs the Windows cache spec files with the installed gem.
- standard user B, who tries to get to the cache of A,
- LocalSystem, LocalService and NetworkService in scheduled tasks. These accounts get no disk cache.
#>
param(
    [Parameter(Mandatory)] [string] $Ruby,
    [int] $TimeoutMinutes = 5,
    # The spec run as user A takes longer than one scenario step.
    [int] $SpecTimeoutMinutes = 2 * $TimeoutMinutes
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version 3.0
# RbConfig.ruby gives forward slashes. cmd.exe and icacls get the Windows form of the path.
$Ruby = [System.IO.Path]::GetFullPath($Ruby)

$Root = 'C:\ksm-ci'
$Fixture = Join-Path $Root 'fixture'
$Out = Join-Path $Root 'out'
$TaskOut = Join-Path $Root 'task-out'
$SpecDir = Join-Path $Root 'specs\spec'
$ServiceHost = Join-Path $Root 'service\cache_scenario_service.exe'
$Scenario = Join-Path $Fixture 'cache_scenarios.rb'
$LocalService = 'S-1-5-19'
$NetworkService = 'S-1-5-20'
$PerformanceLogUsers = 'S-1-5-32-559'
$Passed = [System.Collections.Generic.List[string]]::new()

function Get-AccountName([string] $Sid) {
    ([System.Security.Principal.SecurityIdentifier]::new($Sid)).Translate([System.Security.Principal.NTAccount]).Value
}

# 14 characters with all 4 character classes. net.exe asks a question for a longer password.
function New-CiPassword {
    $sets = @('ABCDEFGHJKLMNPQRSTUVWXYZ', 'abcdefghijkmnopqrstuvwxyz', '23456789', '_!#+')
    $all = -join $sets
    $rng = [System.Security.Cryptography.RandomNumberGenerator]
    $chars = [System.Collections.Generic.List[char]]::new()
    foreach ($set in $sets) { $chars.Add($set[$rng::GetInt32($set.Length)]) }
    while ($chars.Count -lt 14) { $chars.Add($all[$rng::GetInt32($all.Length)]) }
    for ($i = $chars.Count - 1; $i -gt 0; $i--) {
        $j = $rng::GetInt32($i + 1); $t = $chars[$i]; $chars[$i] = $chars[$j]; $chars[$j] = $t
    }
    $k = 0
    while (-not [char]::IsLetter($chars[$k])) { $k++ }
    $t = $chars[0]; $chars[0] = $chars[$k]; $chars[$k] = $t
    -join $chars
}

function New-CiUser([string] $Name) {
    $password = New-CiPassword
    Write-Host "::add-mask::$password"
    & net.exe user $Name $password /add /expires:never /passwordchg:no | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "net user /add failed for $Name (exit $LASTEXITCODE)" }
    $account = [System.Security.Principal.NTAccount]::new($env:COMPUTERNAME, $Name)
    [pscustomobject]@{
        Name       = $Name
        Sid        = $account.Translate([System.Security.Principal.SecurityIdentifier]).Value
        Credential = [pscredential]::new("$env:COMPUTERNAME\$Name", (ConvertTo-SecureString $password -AsPlainText -Force))
    }
}

function Invoke-Icacls([string[]] $Arguments) {
    $output = & icacls.exe @Arguments 2>&1
    if ($LASTEXITCODE -ne 0) { throw "icacls $($Arguments -join ' ') failed: $output" }
}

function Write-Log([string] $Label, [string] $Text) {
    Write-Host "::group::$Label"
    Write-Host $Text
    Write-Host '::endgroup::'
}

# A step passes only when it exits with 0 and prints its PASS line. A missing line is a failure.
function Assert-Pass([string] $Label, [string] $Step, [string] $Text, $Code) {
    $line = "SCENARIO PASS $Step"
    $found = @($Text -split "`r?`n" | Where-Object { $_.Trim() -eq $line }).Count -gt 0
    if ($null -eq $Code -or $Code -ne 0 -or -not $found) { throw "$Label failed (exit $Code)" }
    $Passed.Add($Label)
}

function Get-StepName([string[]] $Arguments) { ($Arguments | Where-Object { $_ }) -join ' ' }

# Quotes each argument for a command line.
function Join-Arguments([string[]] $Arguments) {
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($argument in $Arguments) { if ($argument) { $parts.Add("`"$argument`"") } }
    $parts -join ' '
}

# Runs a step as the runner account.
function Invoke-AsRunner([string] $Label, [string[]] $Arguments) {
    Push-Location $Fixture
    try { $text = (& $Ruby $Scenario @Arguments 2>&1 | ForEach-Object { "$_" } | Out-String); $code = $LASTEXITCODE }
    finally { Pop-Location }
    Write-Log "$Label (exit $code)" $text
    Assert-Pass $Label (Get-StepName $Arguments) $text $code
}

# Runs a program as a user in a new logon with the profile and the environment of that user.
# The parent opens the output files, so the user needs no access to them.
function Invoke-AsUser($User, [string] $Label, [string] $FilePath, [string] $ArgumentLine, [int] $Minutes = $TimeoutMinutes) {
    $stdout = Join-Path $Out "$Label.stdout.txt"
    $stderr = Join-Path $Out "$Label.stderr.txt"
    $start = @{
        FilePath               = $FilePath
        ArgumentList           = $ArgumentLine
        Credential             = $User.Credential
        LoadUserProfile        = $true
        UseNewEnvironment      = $true
        WorkingDirectory       = $Fixture
        RedirectStandardOutput = $stdout
        RedirectStandardError  = $stderr
        PassThru               = $true
    }
    $process = Start-Process @start
    if (-not $process.WaitForExit($Minutes * 60 * 1000)) {
        & taskkill.exe /PID $process.Id /T /F 2>&1 | Out-Null
        $partial = (Get-Content -LiteralPath $stdout -Raw -ErrorAction SilentlyContinue) + "`n" +
                   (Get-Content -LiteralPath $stderr -Raw -ErrorAction SilentlyContinue)
        Write-Log "$Label as $($User.Name) did not finish" $partial
        throw "$Label did not finish in $Minutes minutes"
    }
    $process.WaitForExit()
    $text = (Get-Content -LiteralPath $stdout -Raw -ErrorAction SilentlyContinue) + "`n" +
            (Get-Content -LiteralPath $stderr -Raw -ErrorAction SilentlyContinue)
    Write-Log "$Label as $($User.Name) (exit $($process.ExitCode))" $text
    [pscustomobject]@{ Text = $text; Code = $process.ExitCode }
}

function Invoke-ScenarioAsUser($User, [string] $Label, [string[]] $Arguments, [int] $Minutes = $TimeoutMinutes) {
    $result = Invoke-AsUser $User $Label $Ruby (Join-Arguments (@($Scenario) + $Arguments)) $Minutes
    Assert-Pass $Label (Get-StepName $Arguments) $result.Text $result.Code
}

# Runs icacls as a user. A failure stops the script.
function Invoke-IcaclsAsUser($User, [string] $Label, [string[]] $Arguments) {
    $result = Invoke-AsUser $User $Label "$env:SystemRoot\System32\icacls.exe" (Join-Arguments $Arguments)
    if ($result.Code -ne 0) { throw "icacls $($Arguments -join ' ') failed as $($User.Name) (exit $($result.Code))" }
}

# Writes a wrapper .cmd file for a scheduled task or a service. The wrapper writes the output and the
# exit code to a log file that the task account or the service account can write.
function New-ScenarioWrapper([string] $Label, [string[]] $Arguments) {
    $log = Join-Path $TaskOut "$Label.txt"
    $wrapper = Join-Path $Fixture "$Label.cmd"
    $line = Join-Arguments (@($Ruby, $Scenario) + $Arguments)
    Set-Content -LiteralPath $wrapper -Encoding ascii -Value @(
        '@echo off'
        "cd /d `"$Fixture`""
        "$line > `"$log`" 2>&1"
        "(echo SCENARIO EXIT %ERRORLEVEL%)>> `"$log`""
    )
    [pscustomobject]@{ Wrapper = $wrapper; Log = $log }
}

# Waits for the SCENARIO EXIT line in the log of a wrapper, and returns the log text. $Ended gets the
# name of the task or the service. It returns a reason when the task or the service stopped, and nothing
# while it runs. After a reason, the loop reads the log one more time in 2 seconds, because the process
# can write the last line after the check.
function Wait-ScenarioExit([string] $Label, [string] $Log, [string] $Name, [scriptblock] $Ended) {
    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    $text = ''
    while ((Get-Date) -lt $deadline) {
        $text = Get-Content -LiteralPath $Log -Raw -ErrorAction SilentlyContinue
        if ($text -match 'SCENARIO EXIT (\d+)') { return $text }
        $reason = & $Ended $Name
        if ($reason) {
            Start-Sleep -Seconds 2
            $text = Get-Content -LiteralPath $Log -Raw -ErrorAction SilentlyContinue
            if ($text -match 'SCENARIO EXIT (\d+)') { return $text }
            Write-Log "$Label ended with no SCENARIO EXIT line" $text
            throw "$Label ended with no SCENARIO EXIT line: $reason"
        }
        Start-Sleep -Seconds 1
    }
    Write-Log "$Label did not finish" $text
    throw "$Label did not finish in $TimeoutMinutes minutes"
}

# Shows the task state and the Task Scheduler events for a task.
function Write-TaskDiagnostics([string] $Label, [string] $Name, [datetime] $Since) {
    $lines = [System.Collections.Generic.List[string]]::new()
    try {
        $info = Get-ScheduledTaskInfo -TaskName $Name -ErrorAction SilentlyContinue
        if ($info) { $lines.Add("Last result 0x$('{0:X8}' -f $info.LastTaskResult), last run $($info.LastRunTime)") }
        $filter = @{ LogName = 'Microsoft-Windows-TaskScheduler/Operational'; StartTime = $Since }
        foreach ($entry in @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue)) {
            if ("$($entry.Message)" -like "*$Name*") { $lines.Add("Event $($entry.Id) at $($entry.TimeCreated.ToString('o')): $($entry.Message)") }
        }
    } catch {
        $lines.Add("Cannot read the task diagnostics: $($_.Exception.Message)")
    }
    Write-Log "$Label task diagnostics" ($lines -join "`n")
}

# Runs a step in a scheduled task.
function Invoke-ScenarioAsTask([string] $Label, [string[]] $Arguments, $Principal, [string] $User, [string] $Password) {
    $files = New-ScenarioWrapper $Label $Arguments
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\cmd.exe" -Argument "/d /c `"$($files.Wrapper)`"" -WorkingDirectory $Fixture
    $settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes $TimeoutMinutes) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    $name = "ksm-cache-$Label"
    # A task that did not stop has one of these results: 0x41301 (the task runs), 0x41303 (the task did
    # not run yet) or 0x41325 (the task is in the queue).
    $ended = {
        param([string] $TaskName)
        $state = "$((Get-ScheduledTask -TaskName $TaskName).State)"
        $result = (Get-ScheduledTaskInfo -TaskName $TaskName).LastTaskResult
        if ($state -eq 'Ready' -and $result -notin @(267009, 267011, 267045)) { return 'task result 0x{0:X8}' -f $result }
        # Start-ScheduledTask returns when the task runs. A task that is still ready with no result after
        # 2 minutes did not start.
        if ($state -eq 'Ready' -and $result -eq 267011 -and ((Get-Date) - $taskStart).TotalMinutes -ge 2) {
            'the task did not start in 2 minutes (state Ready, result 0x00041303)'
        }
    }
    try {
        if ($User) {
            Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -User $User -Password $Password -RunLevel Limited | Out-Null
        } else {
            Register-ScheduledTask -TaskName $name -Action $action -Settings $settings -Principal $Principal | Out-Null
        }
        $taskStart = Get-Date
        Start-ScheduledTask -TaskName $name
        try {
            $text = Wait-ScenarioExit $Label $files.Log $name $ended
        } catch {
            Write-TaskDiagnostics $Label $name $taskStart
            throw
        }
        $info = Get-ScheduledTaskInfo -TaskName $name
        Write-Log "$Label in a scheduled task (last result $($info.LastTaskResult))" $text
        if (-not ($text -match 'SCENARIO EXIT (\d+)')) { throw "$Label did not finish in $TimeoutMinutes minutes" }
        Assert-Pass $Label (Get-StepName $Arguments) $text ([int] $Matches[1])
    } finally {
        Unregister-ScheduledTask -TaskName $name -Confirm:$false -ErrorAction SilentlyContinue
    }
}

# Joins the messages of an exception and its inner exceptions, with no repeated message.
function Get-ExceptionText([System.Exception] $Exception) {
    $text = ''
    for ($e = $Exception; $e; $e = $e.InnerException) {
        if (-not $text.Contains($e.Message)) { $text = "$text $($e.Message)".Trim() }
    }
    $text
}

# Shows the service state, the service host log and the Service Control Manager events for a service.
function Write-ServiceDiagnostics([string] $Label, [string] $Name, [string] $HostLog, [datetime] $Since) {
    $lines = [System.Collections.Generic.List[string]]::new()
    try {
        $service = Get-CimInstance Win32_Service -Filter "Name='$Name'"
        if ($service) {
            $lines.Add("State $($service.State), exit code $($service.ExitCode), service exit code $($service.ServiceSpecificExitCode), account $($service.StartName)")
        } else {
            $lines.Add('The service is not registered.')
        }
        $hostText = Get-Content -LiteralPath $HostLog -Raw -ErrorAction SilentlyContinue
        $lines.Add("Service host log:`n$hostText")
        $filter = @{ LogName = 'System'; ProviderName = 'Service Control Manager'; StartTime = $Since }
        foreach ($entry in @(Get-WinEvent -FilterHashtable $filter -ErrorAction SilentlyContinue)) {
            if ("$($entry.Message)" -like "*$Name*") { $lines.Add("Event $($entry.Id) at $($entry.TimeCreated.ToString('o')): $($entry.Message)") }
        }
    } catch {
        $lines.Add("Cannot read the service diagnostics: $($_.Exception.Message)")
    }
    Write-Log "$Label service diagnostics" ($lines -join "`n")
}

# Runs a step in a Windows service that logs on with the password of a user. The service host starts
# a wrapper .cmd file, as a scheduled task does. The user needs the right to log on as a service.
function Invoke-ScenarioAsService([string] $Label, [string[]] $Arguments, $User) {
    $files = New-ScenarioWrapper $Label $Arguments
    $hostLog = Join-Path $TaskOut "$Label.host.txt"
    $name = "ksm-cache-$Label"
    $service = @{
        Name           = $name
        BinaryPathName = Join-Arguments @($ServiceHost, $name, $files.Wrapper, $hostLog)
        Credential     = $User.Credential
        StartupType    = 'Manual'
    }
    # The service host does not stop the service when the wrapper ends, so a stopped service has failed.
    $ended = {
        param([string] $ServiceName)
        $state = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'"
        if (-not $state) { 'the service is not registered' }
        elseif ($state.State -eq 'Stopped') { "the service stopped (exit code $($state.ExitCode), service exit code $($state.ServiceSpecificExitCode))" }
    }
    $since = Get-Date
    $registered = $false
    try {
        New-Service @service | Out-Null
        $registered = $true
        try {
            (Get-Service -Name $name).Start()
        } catch {
            Write-ServiceDiagnostics $Label $name $hostLog $since
            throw "$Label did not start as a service: $(Get-ExceptionText $_.Exception)"
        }
        try {
            $text = Wait-ScenarioExit $Label $files.Log $name $ended
        } catch {
            Write-ServiceDiagnostics $Label $name $hostLog $since
            throw
        }
        $hostText = Get-Content -LiteralPath $hostLog -Raw -ErrorAction SilentlyContinue
        Write-Log "$Label in a Windows service as $($User.Name)" "$text`nService host log:`n$hostText"
        if (-not ($text -match 'SCENARIO EXIT (\d+)')) { throw "$Label did not finish in $TimeoutMinutes minutes" }
        Assert-Pass $Label (Get-StepName $Arguments) $text ([int] $Matches[1])
    } finally {
        if ($registered) {
            # Stop-Service has no time limit, so the script uses the service controller with a limit.
            $controller = Get-Service -Name $name -ErrorAction SilentlyContinue
            if ($controller -and $controller.Status -ne 'Stopped') {
                try { $controller.Stop(); $controller.WaitForStatus('Stopped', [timespan]::FromSeconds(30)) }
                catch { Write-Warning "Cannot stop the service ${name}: $(Get-ExceptionText $_.Exception)" }
            }
            $output = & sc.exe delete $name 2>&1
            if ($LASTEXITCODE -ne 0) { Write-Warning "Cannot delete the service ${name}: $output" }
        }
    }
}

# Gives a user right to an account, or removes it, with the LSA policy functions. secedit.exe can do the
# same, but it exports and imports the full list of user rights as a file, and it reports only an exit
# code. These functions change one right of one account and return a Windows error code.
$AccountRightsSource = @'
using System;
using System.Runtime.InteropServices;

public static class KsmCacheAccountRights
{
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct LsaUnicodeString
    {
        public ushort Length;
        public ushort MaximumLength;
        public string Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LsaObjectAttributes
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    // POLICY_CREATE_ACCOUNT and POLICY_LOOKUP_NAMES.
    private const uint PolicyAccess = 0x00000010 | 0x00000800;

    [DllImport("advapi32.dll")]
    private static extern uint LsaOpenPolicy(IntPtr systemName, ref LsaObjectAttributes attributes, uint access, out IntPtr policy);

    [DllImport("advapi32.dll")]
    private static extern uint LsaAddAccountRights(IntPtr policy, byte[] sid, LsaUnicodeString[] rights, uint count);

    [DllImport("advapi32.dll")]
    private static extern uint LsaRemoveAccountRights(IntPtr policy, byte[] sid, [MarshalAs(UnmanagedType.U1)] bool allRights, LsaUnicodeString[] rights, uint count);

    [DllImport("advapi32.dll")]
    private static extern int LsaNtStatusToWinError(uint status);

    [DllImport("advapi32.dll")]
    private static extern uint LsaClose(IntPtr handle);

    // Returns 0, or the Windows error code of the failure.
    public static int Change(byte[] sid, string right, bool add)
    {
        LsaObjectAttributes attributes = new LsaObjectAttributes();
        attributes.Length = Marshal.SizeOf(typeof(LsaObjectAttributes));
        IntPtr policy;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, PolicyAccess, out policy);
        if (status != 0)
        {
            return LsaNtStatusToWinError(status);
        }
        try
        {
            LsaUnicodeString[] rights = new LsaUnicodeString[1];
            rights[0].Buffer = right;
            rights[0].Length = (ushort)(right.Length * 2);
            rights[0].MaximumLength = (ushort)(right.Length * 2 + 2);
            status = add ? LsaAddAccountRights(policy, sid, rights, 1) : LsaRemoveAccountRights(policy, sid, false, rights, 1);
            return status == 0 ? 0 : LsaNtStatusToWinError(status);
        }
        finally
        {
            LsaClose(policy);
        }
    }
}
'@

function Set-AccountRight([string] $Sid, [string] $Right, [bool] $Add) {
    if (-not ('KsmCacheAccountRights' -as [type])) { Add-Type -TypeDefinition $AccountRightsSource }
    $id = [System.Security.Principal.SecurityIdentifier]::new($Sid)
    $bytes = [byte[]]::new($id.BinaryLength)
    $id.GetBinaryForm($bytes, 0)
    $code = [KsmCacheAccountRights]::Change($bytes, $Right, $Add)
    if ($code -ne 0) {
        $action = if ($Add) { 'give' } else { 'remove' }
        throw "Cannot $action $Right for ${Sid}: $([System.ComponentModel.Win32Exception]::new($code).Message) (error $code)"
    }
}

$created = @()
$serviceRightSid = $null
try {
    # CreateProcessWithLogonW needs the Secondary Logon service.
    $seclogon = Get-Service seclogon
    if ($seclogon.StartType -eq 'Disabled') { throw 'The Secondary Logon service (seclogon) is disabled' }
    if ($seclogon.Status -ne 'Running') { Start-Service seclogon }

    $prefix = [System.IO.Path]::GetFullPath((& $Ruby -e 'print RbConfig::CONFIG["prefix"]'))
    $gemDir = & $Ruby -e 'print Gem.dir'
    $realPrefix = [System.IO.Directory]::ResolveLinkTarget($prefix, $true)
    $realPrefix = if ($realPrefix) { $realPrefix.FullName } else { $prefix }
    Write-Host "Ruby: $Ruby ($(& $Ruby -v)); prefix: $realPrefix; gems: $gemDir"
    # Gem.dir is a real path, so compare it with the real path of the prefix.
    $gemFull = [System.IO.Path]::GetFullPath($gemDir)
    $prefixFull = [System.IO.Path]::GetFullPath($realPrefix).TrimEnd('\') + '\'
    if (-not $gemFull.StartsWith($prefixFull, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Gem.dir $gemDir is not in the Ruby folder $realPrefix"
    }

    $created += New-CiUser 'ksmcia'
    $created += New-CiUser 'ksmcib'
    $a, $b = $created

    # The fixture folders: no inherited access, so user B cannot change the scripts that user A runs.
    $readers = @("*$($a.Sid):(OI)(CI)RX", "*$($b.Sid):(OI)(CI)RX", "*${LocalService}:(OI)(CI)RX", "*${NetworkService}:(OI)(CI)RX")
    New-Item -ItemType Directory -Force -Path $Fixture, $Out, $TaskOut, $SpecDir, (Split-Path -Parent $ServiceHost) | Out-Null
    Invoke-Icacls (@($Root, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F') + $readers)
    Invoke-Icacls @($Out, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F')
    Invoke-Icacls @($TaskOut, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F',
        "*$($a.Sid):(OI)(CI)M", "*${LocalService}:(OI)(CI)M", "*${NetworkService}:(OI)(CI)M")
    Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'cache_scenarios.rb') -Destination $Scenario
    $specSource = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..\spec'))
    Copy-Item -Path (Join-Path $specSource '*') -Destination $SpecDir -Recurse -Force

    # The script builds the service host with the C# 5 compiler of the .NET Framework, which is part of
    # Windows.
    $csc = Join-Path $env:SystemRoot 'Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path -LiteralPath $csc)) { throw "The .NET Framework compiler $csc is missing" }
    $output = & $csc /nologo /target:exe /reference:System.ServiceProcess.dll "/out:$ServiceHost" (Join-Path $PSScriptRoot 'cache_scenario_service.cs') 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "csc.exe cannot build the service host: $output" }

    # User A cannot install gems. So the runner installs the spec gems in the Ruby folder before it
    # changes the access list of that folder.
    $specGems = [ordered]@{ 'rspec' = '~> 3.12'; 'webmock' = '~> 3.18' }
    $gemRunner = 'require "rubygems/gem_runner"; Gem::GemRunner.new.run(ARGV.clone)'
    foreach ($name in $specGems.Keys) {
        # A short rubygems.org failure must not stop the run, so the runner tries 3 times.
        for ($attempt = 1; ; $attempt++) {
            $output = & $Ruby -e $gemRunner install --no-document $name -v $specGems[$name] 2>&1 | Out-String
            if ($LASTEXITCODE -eq 0) { break }
            if ($attempt -ge 3) { throw "gem install $name failed: $output" }
            Write-Log "gem install $name failed, attempt $attempt of 3" $output
            Start-Sleep -Seconds (20 * $attempt)
        }
        Write-Log "gem install $name $($specGems[$name])" $output
    }
    $inGemDir = 'ARGV.each { |name| path = Gem::Specification.find_by_name(name).full_gem_path; ' +
                'abort "#{name} is in #{path}, not in #{Gem.dir}" unless path.start_with?(Gem.dir + File::SEPARATOR) }'
    $output = & $Ruby -e $inGemDir rspec-core rspec-expectations rspec-mocks webmock 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "The spec gems are not in the Ruby folder: $output" }

    # Only administrators and LocalSystem can change the Ruby folder, so user B cannot change the code that user A runs.
    Invoke-Icacls (@($realPrefix, '/inheritance:r', '/grant:r', '*S-1-5-32-544:(OI)(CI)F', '*S-1-5-18:(OI)(CI)F') + $readers + @('/C', '/Q'))

    # The first logon makes the profile. Each user must have a standard, medium integrity token.
    foreach ($user in $created) {
        $result = Invoke-AsUser $user "whoami-$($user.Name)" "$env:SystemRoot\System32\whoami.exe" '/user /groups /priv /fo list'
        if ($result.Code -ne 0) { throw "whoami failed for $($user.Name)" }
        if ($result.Text -match 'S-1-5-32-544') { throw "$($user.Name) has the Administrators group" }
        if ($result.Text -notmatch 'S-1-16-8192') { throw "$($user.Name) does not have a medium integrity token" }
        if ($result.Text -match 'SeBackupPrivilege|SeRestorePrivilege|SeTakeOwnershipPrivilege') {
            throw "$($user.Name) has an administrator privilege"
        }
    }
    $profileA = Get-CimInstance Win32_UserProfile -Filter "SID='$($a.Sid)'" | Select-Object -First 1 -ExpandProperty LocalPath
    if (-not $profileA) { throw "No profile for $($a.Name)" }

    # The runner account is an elevated administrator. Its default owner is the Administrators group,
    # so this leg proves that the SDK sets the account itself as owner.
    if ((& "$env:SystemRoot\System32\whoami.exe" /groups /fo csv /nh | Out-String) -notmatch 'S-1-16-12288') { throw 'The runner account is not elevated' }
    Invoke-AsRunner 'runner-check-install' @('check-install')
    Invoke-AsRunner 'runner-fill' @('fill')
    Invoke-AsRunner 'runner-outage' @('outage')
    Invoke-AsRunner 'runner-inspect' @('inspect')

    # User A: fill, then a new process with no network gets the records from the cache.
    Invoke-ScenarioAsUser $a 'a-check-install' @('check-install')
    Invoke-ScenarioAsUser $a 'a-fill' @('fill')
    Invoke-ScenarioAsUser $a 'a-outage' @('outage')
    Invoke-ScenarioAsUser $a 'a-inspect' @('inspect')

    # User B cannot read, change, replace or remove the cache of user A. User A gives user B change access
    # to the AppData\Local folder of user A. Then only the access lists that the SDK sets can stop user B.
    # Windows copies the new entry to the child folders. To do this, it reads the access list of each
    # child folder. Only user A and LocalSystem can read the access list of the cache folder, so user A
    # runs icacls.
    Invoke-ScenarioAsUser $b 'b-check-install' @('check-install')
    $localA = Join-Path $profileA 'AppData\Local'
    Invoke-IcaclsAsUser $a 'a-grant-b' @($localA, '/grant', "*$($b.Sid):(OI)(CI)M")
    try {
        Invoke-ScenarioAsUser $b 'b-other-account' @('other-account', $profileA)
    } finally {
        Invoke-IcaclsAsUser $a 'a-revoke-b' @($localA, '/remove:g', "*$($b.Sid)")
    }
    Invoke-ScenarioAsUser $a 'a-outage-after-b' @('outage')
    Invoke-ScenarioAsUser $a 'a-override' @('override')

    # A changed entry is not used. A new save replaces a changed entry.
    foreach ($kind in @('entry-ace', 'entry-inheritance')) {
        Invoke-ScenarioAsUser $a "a-tamper-$kind" @('tamper', $kind)
        Invoke-ScenarioAsUser $a "a-miss-$kind" @('expect-miss')
        Invoke-ScenarioAsUser $a "a-refill-$kind" @('fill')
        Invoke-ScenarioAsUser $a "a-inspect-$kind" @('inspect')
        Invoke-ScenarioAsUser $a "a-outage-$kind" @('outage')
    }
    # A save cannot repair these changes, so the step undoes them. While a folder change is in place, an
    # online request works, and the SDK does not change the cache.
    foreach ($kind in @('folder-ace', 'folder-junction', 'hard-link')) {
        Invoke-ScenarioAsUser $a "a-tamper-$kind" @('tamper', $kind)
        Invoke-ScenarioAsUser $a "a-miss-$kind" @('expect-miss')
        if ($kind -like 'folder-*') { Invoke-ScenarioAsUser $a "a-online-skip-$kind" @('online-skip') }
        Invoke-ScenarioAsUser $a "a-untamper-$kind" @('untamper', $kind)
        Invoke-ScenarioAsUser $a "a-outage-$kind" @('outage')
    }

    # The task diagnostics read the Task Scheduler operational log, which is off by default.
    & "$env:SystemRoot\System32\wevtutil.exe" set-log Microsoft-Windows-TaskScheduler/Operational /enabled:true 2>&1 | Out-Null

    # A scheduled task that logs on as user A uses the same cache. Such a task needs the batch logon right,
    # which Performance Log Users have.
    & net.exe localgroup ((Get-AccountName $PerformanceLogUsers) -replace '^BUILTIN\\', '') $a.Name /add | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Cannot add $($a.Name) to Performance Log Users" }
    Invoke-ScenarioAsTask 'a-task-outage' @('outage') $null $a.Credential.UserName $a.Credential.GetNetworkCredential().Password

    # A Windows service that logs on as user A uses the same cache. Such a service needs the right to log
    # on as a service.
    Set-AccountRight $a.Sid 'SeServiceLogonRight' $true
    $serviceRightSid = $a.Sid
    Invoke-ScenarioAsService 'a-service-outage' @('outage') $a

    # User A runs the Windows cache spec files with the installed gem. This leg comes after the other legs
    # of user A, so the spec files cannot change the cache that those legs use.
    Invoke-ScenarioAsUser $a 'a-specs' @('specs', $SpecDir) $SpecTimeoutMinutes

    # Service accounts get no disk cache, and their online requests still work.
    foreach ($sid in @('S-1-5-18', $LocalService, $NetworkService)) {
        $principal = New-ScheduledTaskPrincipal -UserId (Get-AccountName $sid) -LogonType ServiceAccount -RunLevel Limited
        Invoke-ScenarioAsTask "service-$sid" @('skip-identity') $principal $null $null
    }

    Write-Host "All $($Passed.Count) Windows cache scenarios passed:"
    $Passed | ForEach-Object { Write-Host "  $_" }
}
finally {
    if ($serviceRightSid) {
        try { Set-AccountRight $serviceRightSid 'SeServiceLogonRight' $false }
        catch { Write-Warning "Cannot remove the service logon right: $($_.Exception.Message)" }
    }
    foreach ($user in $created) {
        Get-CimInstance Win32_UserProfile -Filter "SID='$($user.Sid)'" -ErrorAction SilentlyContinue |
            Remove-CimInstance -ErrorAction SilentlyContinue
        $output = & net.exe user $user.Name /delete 2>&1
        if ($LASTEXITCODE -ne 0) { Write-Warning "Cannot delete the user $($user.Name): $output" }
    }
}
# The GitHub step exits with $LASTEXITCODE, and a cleanup command can set it.
exit 0
