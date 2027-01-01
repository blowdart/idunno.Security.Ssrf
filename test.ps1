<#
.SYNOPSIS
Builds the solution and runs the test suite, optionally on every target framework.

.DESCRIPTION
Requires PowerShell 7. Builds idunno.Security.Ssrf.slnx in Debug and runs the tests. Logs, the build binary log and
elapsed times are kept under the ignored TestResults/test-runs directory.

By default the build is incremental, skips analyzers, and only the net10.0 and net11.0 tests run. Pass -AllFrameworks to test
every target framework, or -Full for the clean, analyzer-enabled build on every framework that matches CI.

When every framework is tested, the .NET runtime for each test target framework is installed, or updated to its
latest patch, in a per-user folder outside the repository (LocalApplicationData/idunno.Security.Ssrf/test-runtimes)
using Microsoft's dotnet-install script, and DOTNET_ROOT points the tests at it. The SDK version global.json selects
is installed there too and runs the tests, because dotnet test can point test hosts at the directory of the dotnet
that launched them. Runtimes that are no longer installed machine-wide, such as the out-of-support .NET 8 and 9,
can therefore still be tested, and nothing is installed machine-wide. On Windows the script's Authenticode signature
must be valid and from Microsoft Corporation. If an update cannot be downloaded, an existing runtime for that channel
is used with a warning.

.PARAMETER Full
Runs the clean (--no-incremental) build with analyzers enabled, and every target framework, instead of the fast local run.

.PARAMETER AllFrameworks
Runs the tests on every target framework. By default only net10.0 and net11.0 are tested; -Full implies this.
Sets TestAllTargetFrameworks for the build and test runs, so every framework's test build is a test application.
#>
#Requires -Version 7.0
[CmdletBinding()]
param(
    [switch] $Full,
    [switch] $AllFrameworks
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$logDirectory = Join-Path $PSScriptRoot "TestResults/test-runs/$([Guid]::NewGuid().ToString('N'))"
$runtimeArchitecture = [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString().ToUpperInvariant()
$runtimeLock = $null
$environmentNames = @('TestAllTargetFrameworks', 'TestTargetFrameworks', 'DOTNET_ROOT', "DOTNET_ROOT_$runtimeArchitecture")
$previousEnvironment = @{}
# The machine-wide dotnet builds; when every framework is tested, the tests run with the private installation instead.
$script:dotnetCommand = 'dotnet'
$total = [Diagnostics.Stopwatch]::StartNew()

function Invoke-DotNet
{
    param([string] $Name, [string[]] $Arguments)

    $logPath = Join-Path $logDirectory "$Name.log"
    Write-Host "Running $Name. Log: $logPath"
    $watch = [Diagnostics.Stopwatch]::StartNew()
    & $script:dotnetCommand @Arguments *> $logPath
    $result = $LASTEXITCODE
    $watch.Stop()
    Get-Content -LiteralPath $logPath -Tail 12 | Out-Host
    "$Name seconds: $($watch.Elapsed.TotalSeconds); exit code: $result" |
        Tee-Object -FilePath (Join-Path $logDirectory 'timing.log') -Append | Out-Host
    if ($result -ne 0)
    {
        throw "$Name failed with exit code $result. Logs: $logDirectory"
    }
}

# Opens the lock file guarding the private runtime folder. Concurrent runs (for example from other worktrees) share
# a read lock while testing; an install takes it exclusively, so a runtime is never updated while another run uses it.
function Open-RuntimeLock
{
    param([string] $Path, [switch] $Exclusive)

    $access = if ($Exclusive) { [IO.FileAccess]::ReadWrite } else { [IO.FileAccess]::Read }
    $share = if ($Exclusive) { [IO.FileShare]::None } else { [IO.FileShare]::Read }
    $deadline = [DateTimeOffset]::UtcNow.AddMinutes(30)
    $announced = $false
    while ($true)
    {
        try
        {
            return [IO.File]::Open($Path, [IO.FileMode]::OpenOrCreate, $access, $share)
        }
        catch [IO.IOException]
        {
            if ([DateTimeOffset]::UtcNow -ge $deadline) { throw "Timed out waiting for the test runtime lock $Path." }
            if (!$announced)
            {
                Write-Host "Waiting for another test run to release $Path."
                $announced = $true
            }
            Start-Sleep -Seconds 2
        }
    }
}

# Installs, or updates to the latest patch, the .NET runtime for each test target framework into a per-user folder,
# so frameworks that are not installed machine-wide can still be tested. The SDK that global.json selects is installed
# there too, so the tests can be run with that folder's dotnet: dotnet test can point test hosts at the directory of
# the dotnet that launched them, overriding DOTNET_ROOT.
# Returns a read lock on the folder that must be held while tests use it.
function Install-TestRuntimes
{
    param([string] $InstallDirectory)

    [xml] $testProps = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'test/Directory.Build.props') -Raw
    $channels = @($testProps.SelectNodes('//TargetFrameworks') | ForEach-Object { $_.InnerText -split ';' } |
        ForEach-Object { if ($_.Trim() -match '^net(\d+\.\d+)$') { $Matches[1] } } | Sort-Object -Unique)
    if ($channels.Count -eq 0) { throw 'No test target frameworks were found in test/Directory.Build.props.' }
    $sdkVersion = (& dotnet --version).Trim()
    if ($LASTEXITCODE -ne 0 -or $sdkVersion -notmatch '^\d+\.\d+\.\d+') { throw "Could not determine the SDK version: $sdkVersion" }
    $installs = @($channels | ForEach-Object {
            @{ Name = ".NET $_ runtime"; Log = "runtime-$_"; Existing = "shared/Microsoft.NETCore.App/$_.*"
                Arguments = @{ Runtime = 'dotnet'; Channel = $_ }; ShArguments = @('--runtime', 'dotnet', '--channel', $_) }
        })
    $installs += @{ Name = ".NET SDK $sdkVersion"; Log = "sdk-$sdkVersion"; Existing = "sdk/$sdkVersion"
        Arguments = @{ Version = $sdkVersion }; ShArguments = @('--version', $sdkVersion) }

    New-Item -ItemType Directory -Force -Path $InstallDirectory | Out-Null
    $lockPath = Join-Path $InstallDirectory '.lock'
    $lock = Open-RuntimeLock -Path $lockPath -Exclusive
    try
    {
        $scriptName = if ($IsWindows) { 'dotnet-install.ps1' } else { 'dotnet-install.sh' }
        $installScript = Join-Path $logDirectory $scriptName
        $scriptAvailable = $true
        try
        {
            Invoke-WebRequest -Uri "https://dot.net/v1/$scriptName" -OutFile $installScript
        }
        catch
        {
            $scriptAvailable = $false
            Write-Warning "Could not download ${scriptName}: $_"
        }
        if ($scriptAvailable -and $IsWindows)
        {
            $signature = Get-AuthenticodeSignature -FilePath $installScript
            $expectedSigner = 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
            if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -ne $expectedSigner)
            {
                throw "$scriptName signature was not valid and from Microsoft Corporation: $($signature.Status) $($signature.SignerCertificate.Subject)"
            }
        }

        foreach ($install in $installs)
        {
            $installLog = Join-Path $logDirectory "$($install.Log).log"
            $installed = $false
            if ($scriptAvailable)
            {
                try
                {
                    if ($IsWindows)
                    {
                        $arguments = $install.Arguments
                        & $installScript @arguments -InstallDir $InstallDirectory -NoPath *> $installLog
                        $installed = $true
                    }
                    else
                    {
                        & bash $installScript @($install.ShArguments) --install-dir $InstallDirectory --no-path *> $installLog
                        $installed = $LASTEXITCODE -eq 0
                    }
                }
                catch
                {
                    "$_" | Add-Content -LiteralPath $installLog
                }
            }
            if (!$installed)
            {
                if (!(Test-Path -Path (Join-Path $InstallDirectory $install.Existing))) { throw "The $($install.Name) could not be installed. Log: $installLog" }
                Write-Warning "The $($install.Name) could not be updated; using the existing installation. Log: $installLog"
            }
        }
    }
    finally
    {
        $lock.Dispose()
    }

    $readLock = Open-RuntimeLock -Path $lockPath
    $versions = (Get-ChildItem -Directory -Path (Join-Path $InstallDirectory 'shared/Microsoft.NETCore.App')).Name -join ', '
    "Test runtimes: $versions" | Tee-Object -FilePath (Join-Path $logDirectory 'timing.log') -Append | Out-Host
    "Test SDK: $sdkVersion" | Tee-Object -FilePath (Join-Path $logDirectory 'timing.log') -Append | Out-Host
    return $readLock
}

Push-Location $PSScriptRoot
try
{
    New-Item -ItemType Directory -Path $logDirectory | Out-Null
    foreach ($name in $environmentNames)
    {
        $previousEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
    }

    # The default is an incremental build without analyzers for fast local iteration. -Full is the clean,
    # analyzer-enabled build that matches CI.
    $buildArguments = @(
        'build', 'idunno.Security.Ssrf.slnx', '-c', 'Debug', '--verbosity', 'quiet',
        '-p:UseSharedCompilation=true', '-maxcpucount', "-bl:$logDirectory/build-{}.binlog")
    if ($Full)
    {
        $buildArguments += '--no-incremental'
    }
    else
    {
        $buildArguments += '-p:RunAnalyzers=false'
    }
    # By default only the net10.0 and net11.0 test builds are test applications (see test/Directory.Build.targets); opt every
    # framework in for both the build and the test run.
    $env:TestAllTargetFrameworks = if ($Full -or $AllFrameworks) { 'true' } else { $null }
    $env:TestTargetFrameworks = $null
    Invoke-DotNet -Name 'build' -Arguments $buildArguments

    if ($Full -or $AllFrameworks)
    {
        $runtimeDirectory = Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'idunno.Security.Ssrf/test-runtimes'
        $runtimeLock = Install-TestRuntimes -InstallDirectory $runtimeDirectory
        # The architecture-specific variable takes precedence, so set both in case either is already set.
        $env:DOTNET_ROOT = $runtimeDirectory
        [Environment]::SetEnvironmentVariable("DOTNET_ROOT_$runtimeArchitecture", $runtimeDirectory, 'Process')
        $script:dotnetCommand = Join-Path $runtimeDirectory ($IsWindows ? 'dotnet.exe' : 'dotnet')
    }

    Invoke-DotNet -Name 'test' -Arguments @(
        'test', '--solution', 'idunno.Security.Ssrf.slnx', '-c', 'Debug', '--no-build', '--no-restore',
        '--results-directory', $logDirectory, '--report-xunit-junit')
}
finally
{
    ${runtimeLock}?.Dispose()
    foreach ($name in $environmentNames)
    {
        [Environment]::SetEnvironmentVariable($name, $previousEnvironment[$name], 'Process')
    }
    Pop-Location
    $total.Stop()
    if (Test-Path -LiteralPath $logDirectory)
    {
        "Total seconds: $($total.Elapsed.TotalSeconds)" |
            Tee-Object -FilePath (Join-Path $logDirectory 'timing.log') -Append | Out-Host
    }
}
