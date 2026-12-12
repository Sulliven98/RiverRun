#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install the NemesIIS fixes (CVE-2026-142748 and CVE-2026-105519) and optionally restart.

.DESCRIPTION
    Runs on any Windows PC or server, with or without IIS:
      1. Out-of-band Windows update of 2026-12-10 (CVE-2026-105519, IIS access-restriction
         bypass). Patched when the build's UBR is at the fixed level, the KB (or its Hotpatch
         KB) is installed, or a later month's cumulative update is installed. Installs from
         Windows Update, then from the Microsoft Update Catalog (wusa, or DISM when the package
         comes with a checkpoint update).
      2. .NET Framework security update of 2026-12-08 (CVE-2026-142748). Runs DotNetUpdate
         with -FrameworkOnly, so .NET 6+ and the IIS hosting bundle are left alone.
    The out-of-band update goes first: on Server 2016 / Windows 10 1607 it also carries the
    .NET Framework 4.6.2-4.7.2 fix.

    Both fixes take effect only after a restart. Without -Reboot the script never restarts.
    With -Reboot it restarts only a public-facing IIS machine (server or workstation) that
    needs a restart. Public-facing means an IIS log written in the last 7 days has a request
    from a public IP address. Behind a reverse proxy or load balancer the logs only show
    private addresses; use -PublicFacing there. The restart is scheduled 60 seconds out
    (shutdown /a cancels it).

    Windows Server 2012 / 2012 R2 and other builds that Microsoft did not patch are reported,
    not changed.

    Exit codes: 0 patched (restart scheduled, or none needed), 3 patched but a restart is
    still needed, 2 a fix is missing or not published for this Windows version, 1 error.

.PARAMETER Reboot
    Restart when a restart is needed, but only if IIS is installed and the machine is
    public-facing. See the description.

.PARAMETER PublicFacing
    Treat this server as public-facing without reading the IIS logs.

.PARAMETER Internal
    Treat this server as internal without reading the IIS logs.

.PARAMETER SaveEvidence
    Before changing anything, save a snapshot (processes, connections, sessions, services,
    tasks, DNS cache, local admins, IIS config, Security/System/Application/PowerShell event
    logs) and run Check-NemesIIS into %ProgramData%\NemesIIS-Repair\Evidence-<host>-<time>.
    Only Administrators and SYSTEM can read the folder. Adds several minutes on a busy server.

.PARAMETER CheckOnly
    Report only. Installs nothing and never restarts. When IIS is present, also runs a
    read-only ASP.NET machineKey / AutoGenKeys audit (never prints raw key material).

.PARAMETER AuditAspKeys
    Read-only ASP.NET machineKey / AutoGenKeys audit. Also runs automatically with
    -CheckOnly when IIS is installed.

.PARAMETER RotateAspKeys
    After both NemesIIS patches are confirmed installed, rotate AutoGenKeys (delete after
    backup) and static machineKey values (regenerate). Off by default. Skipped on
    Exchange / SharePoint / RDS / Cluster hosts unless the matching -Ignore* switch is set.

.PARAMETER AspKeysOnly
    Skip Windows Update / .NET patching and reboot scheduling. Run only the ASP.NET key
    audit and/or rotation (combine with -AuditAspKeys and/or -RotateAspKeys). After
    rotation, IIS application pools are recycled so new keys take effect.

.PARAMETER AuditAspKeysOnly
    Convenience for -AspKeysOnly -AuditAspKeys.

.PARAMETER RotateAspKeysOnly
    Convenience for -AspKeysOnly -RotateAspKeys (implies a post-rotation app-pool recycle).

.PARAMETER InterimMitigate
    Opt-in interim mitigation for CVE-2026-145705 (iis2bleed): sets EnableHttp2Tls,
    EnableHttp2Cleartext, and EnableHttp3 to 0 under HTTP\Parameters. Machine-wide; breaks
    gRPC; requires reboot or http.sys restart. Verify with curl --http2 negotiating HTTP/1.1.

.PARAMETER ConvertExplicitKeysToAutoGen
    Opt-in (single-server IIS only): convert explicit web.config machineKey entries to
    AutoGenerate,IsolateApps so secrets are not on disk. Refused on farms / Exchange /
    SharePoint. Signs users out and may make encrypted data unreadable.

.PARAMETER IgnoreSharePoint
    Allow automatic restart / key rotation even when SharePoint is detected.

.PARAMETER NoExit
    Keep the PowerShell host open (Backstage). The result code is left in $LASTEXITCODE.

.PARAMETER Exit
    Always exit with the result code (ScreenConnect Commands / RMM).

.EXAMPLE
    .\Repair-NemesIIS.ps1 -CheckOnly

.EXAMPLE
    .\Repair-NemesIIS.ps1 -Reboot -SaveEvidence

.EXAMPLE
    .\Repair-NemesIIS.ps1 -AuditAspKeysOnly

.EXAMPLE
    .\Repair-NemesIIS.ps1 -RotateAspKeys

.EXAMPLE
    .\Repair-NemesIIS.ps1 -InterimMitigate -CheckOnly
#>
[CmdletBinding()]
param(
    [switch]$Reboot,
    [switch]$PublicFacing,
    [switch]$Internal,
    [string]$ConfirmHost,
    [switch]$IgnoreExchange,
    [switch]$IgnoreRds,
    [switch]$IgnoreCluster,
    [switch]$IgnoreSharePoint,
    [int]$RebootWindowMinutes = 15,
    [int]$ServicingWaitMinutes = 20,
    [string]$GitHubRef = 'main', # legacy parameter, kept for compatibility; companion scripts now come from the blob mirror
    [switch]$SaveEvidence,
    [switch]$CheckOnly,
    [switch]$AuditAspKeys,
    [switch]$RotateAspKeys,
    [switch]$AspKeysOnly,
    [switch]$AuditAspKeysOnly,
    [switch]$RotateAspKeysOnly,
    [switch]$InterimMitigate,
    [switch]$ConvertExplicitKeysToAutoGen,
    [switch]$NoExit,
    [switch]$Exit
)

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'
$ConfirmPreference = 'None'

$ScriptVersion = '1.3.0'
$script:NrStrongCompromise = $false
$script:NrCompromiseSummary = 'not run'
$script:NrMutex = $null
$script:NrSingleInstanceName = 'Global\NemesIIS-Repair-1.3'

# Convenience aliases for keys-only modes
if ($AuditAspKeysOnly) { $AspKeysOnly = $true; $AuditAspKeys = $true }
if ($RotateAspKeysOnly) { $AspKeysOnly = $true; $RotateAspKeys = $true }
$script:NrLogFile = $null
$script:NrLogWriter = $null

function Write-NrLog {
    param(
        [string]$Message, 
        [string]$Level = 'INFO',
        [switch]$Console,
        [switch]$Verbose
    )
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "[$ts][$Level] $Message"
    
    # Write to log file if available
    if ($script:NrLogWriter) {
        try {
            $script:NrLogWriter.WriteLine($line)
            $script:NrLogWriter.Flush()
        }
        catch { }  # Never break the run on log write failure
    }
    
    # Write to console: always for errors/warnings and non-verbose messages, optionally for verbose
    $shouldWriteConsole = $Level -in 'ERROR', 'WARN' -or -not $Verbose -or $Console
    if ($shouldWriteConsole) {
        Write-Host $line
    }
}

function Initialize-NrLog {
    param([string]$LogFolder)
    try {
        if (-not (Test-Path -LiteralPath $LogFolder)) {
            New-Item -ItemType Directory -Path $LogFolder -Force | Out-Null
            # Lock to Administrators and SYSTEM only
            $acl = Get-Acl -LiteralPath $LogFolder
            $acl.SetAccessRuleProtection($true, $false)
            $acl.Access | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
            $adminRule = New-Object Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $systemRule = New-Object Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
            $acl.AddAccessRule($adminRule)
            $acl.AddAccessRule($systemRule)
            Set-Acl -LiteralPath $LogFolder -AclObject $acl
        }
        
        # Create log file
        $logName = "NemesIIS-Repair-{0}-{1:yyyyMMdd-HHmmss}.log" -f $env:COMPUTERNAME, (Get-Date)
        $script:NrLogFile = Join-Path $LogFolder $logName
        $script:NrLogWriter = New-Object System.IO.StreamWriter($script:NrLogFile, $true, [System.Text.Encoding]::UTF8)
        $script:NrLogWriter.AutoFlush = $true
        
        # Clean old logs (keep last 30)
        $old = @(Get-ChildItem -LiteralPath $LogFolder -Filter 'NemesIIS-Repair-*.log' -File -ErrorAction SilentlyContinue | 
            Sort-Object LastWriteTime -Descending | 
            Select-Object -Skip 30)
        foreach ($f in $old) {
            try { Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue } catch { }
        }
        
        return $script:NrLogFile
    }
    catch {
        $script:NrLogFile = $null
        $script:NrLogWriter = $null
        return $null
    }
}

function Close-NrLog {
    if ($script:NrLogWriter) {
        try {
            $script:NrLogWriter.Flush()
            $script:NrLogWriter.Close()
            $script:NrLogWriter.Dispose()
        }
        catch { }
        $script:NrLogWriter = $null
    }
}

function Test-NrShouldExitProcess {
    if ($NoExit) { return $false }
    if ($Exit) { return $true }
    if (-not [string]::IsNullOrEmpty($PSCommandPath)) { return $true }
    if ([Environment]::UserInteractive) { return $false }
    return $true
}

function Complete-NemesIISRepair {
    param([int]$Code)
    $global:LASTEXITCODE = $Code
    if (Test-NrShouldExitProcess) { exit $Code }
    Write-NrLog ("Done. ResultCode={0} (PowerShell host kept open)." -f $Code)
}

if ($PublicFacing -and $Internal) {
    Write-NrLog 'Use -PublicFacing or -Internal, not both.' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# Guard -PublicFacing with -ConfirmHost (fix issue #4)
if ($PublicFacing -and [string]::IsNullOrWhiteSpace($ConfirmHost)) {
    Write-NrLog '-PublicFacing requires -ConfirmHost to be specified for safety.' 'ERROR'
    Write-NrLog 'Example: -PublicFacing -ConfirmHost "SERVERNAME"' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

if ($PublicFacing -and $ConfirmHost -ne $env:COMPUTERNAME) {
    Write-NrLog ("-ConfirmHost '{0}' does not match computer name '{1}'. Not running." -f $ConfirmHost, $env:COMPUTERNAME) 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# #Requires is not enforced when the script is downloaded and run as a script block.
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-NrLog 'Run this from an elevated PowerShell (Run as administrator).' 'ERROR'
    Complete-NemesIISRepair 1
    return
}

# 32-bit PowerShell (common under ScreenConnect) sees SysWOW64 in place of System32, so DISM,
# wusa and the IIS configuration would be the wrong ones. Rerun the same script in 64-bit PowerShell.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:windir 'SysNative\WindowsPowerShell\v1.0\powershell.exe'
    if (-not (Test-Path -LiteralPath $ps64)) {
        Write-NrLog 'Run this script from 64-bit PowerShell.' 'ERROR'
        Complete-NemesIISRepair 1
        return
    }
    $id = [guid]::NewGuid().ToString('N')
    $self = $PSCommandPath
    $tmp = @()
    if (-not $self) {
        $self = Join-Path $env:TEMP "Repair-NemesIIS-$id.ps1"
        [IO.File]::WriteAllText($self, $MyInvocation.MyCommand.ScriptBlock.ToString(), (New-Object System.Text.UTF8Encoding $true))
        $tmp += $self
    }
    $quote = { param($s) "'" + ([string]$s -replace "'", "''") + "'" }
    $cmd = '$global:LASTEXITCODE = 1; & ' + (& $quote $self)
    foreach ($k in @($PSBoundParameters.Keys)) {
        if ($k -in 'Exit', 'NoExit') { continue }
        $v = $PSBoundParameters[$k]
        if ($v -is [switch]) { $cmd += " -${k}:`$$([bool]$v)" }
        else { $cmd += " -$k " + (& $quote $v) }
    }
    $cmd += ' -Exit; exit $LASTEXITCODE'
    # -File, not -EncodedCommand: an encoded command writes Write-Host output a second time as CLIXML on stderr.
    $wrapper = Join-Path $env:TEMP "Repair-NemesIIS-run-$id.ps1"
    [IO.File]::WriteAllText($wrapper, $cmd, (New-Object System.Text.UTF8Encoding $true))
    $tmp += $wrapper
    & $ps64 -NoProfile -ExecutionPolicy Bypass -File $wrapper
    $code = $LASTEXITCODE
    foreach ($f in $tmp) { Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue }
    Complete-NemesIISRepair $code
    return
}

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
}
catch { }

# --------------------------------------------------------------------------------------
# Settings
# --------------------------------------------------------------------------------------
$WorkDir = Join-Path $env:ProgramData 'NemesIIS-Repair'
$CatalogBase = 'https://www.catalog.update.microsoft.com'
$GitHubRawBase = 'https://rrdeploy.z13.web.core.windows.net/nemesiis'
$PublicLogDays = 7

# CVE-2026-105519 out-of-band cumulative updates, 2026-12-10. Ubr: first patched UBR for the full
# update. Server: $true / $false when the same build number has separate server and client KBs.
# Hotpatch KBs install at a lower UBR, so they only count when the KB itself is installed.
# A cumulative update from a later month also satisfies a row.
# DirectX64Url: Microsoft's own download link, used only if the Catalog search returns nothing. The
# file's SHA1 must match the hash in its file name before it is installed.
$OobFixCve = 'CVE-2026-105519'
$OobFixMonth = '2026-12'
$OobFixTable = @(
    [pscustomobject]@{ Builds = @(28000); Server = $false; Kb = '5143578'; Ubr = 3782; HotpatchKb = $null; Product = 'Windows 11 26H1' }
    [pscustomobject]@{ Builds = @(26100, 26200, 26300); Server = $false; Kb = '5143579'; Ubr = 10251; HotpatchKb = '5143587'; Product = 'Windows 11 24H2/25H2/26H2' }
    [pscustomobject]@{ Builds = @(26100); Server = $true; Kb = '5143580'; Ubr = 34034; HotpatchKb = '5143588'; Product = 'Windows Server 2025' }
    [pscustomobject]@{ Builds = @(20348); Server = $true; Kb = '5143584'; Ubr = 6019; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143584-x64_435762a5ca9b4dacca31e05e72690ae41b3b19c0.msu'; Product = 'Windows Server 2022' }
    [pscustomobject]@{ Builds = @(19044, 19045); Server = $false; Kb = '5143583'; Ubr = 7943; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143583-x64_aa262933f1ea5287f2819bf875dfdf54c2647301.msu'; Product = 'Windows 10 21H2/22H2' }
    [pscustomobject]@{ Builds = @(17763); Server = $null; Kb = '5143582'; Ubr = 9625; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/c/msdownload/update/software/secu/2026/12/windows10.0-kb5143582-x64_a3fdd1b89a3ac5080ad6cf1168696b93db34c5fc.msu'; Product = 'Windows Server 2019 / Windows 10 1809' }
    [pscustomobject]@{ Builds = @(14393); Server = $null; Kb = '5143581'; Ubr = 9784; HotpatchKb = $null; DirectX64Url = 'https://catalog.s.download.windowsupdate.com/d/msdownload/update/software/secu/2026/12/windows10.0-kb5143581-x64_a44a2f58c9a7b0d1d7a623987553c969d24fec47.msu'; Product = 'Windows Server 2016 / Windows 10 1607' }
)

# --------------------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------------------
function Get-NrRepoScript {
    param([string]$RelPath)
    if ($PSScriptRoot) {
        $local = Join-Path (Split-Path $PSScriptRoot -Parent) $RelPath
        if (Test-Path -LiteralPath $local) { return [IO.File]::ReadAllText($local) }
    }
    # Fetch companion scripts from the rrdeploy Azure blob mirror (replaces raw.githubusercontent.com, fix issue #8)
    $url = '{0}/{1}' -f $GitHubRawBase, $RelPath
    Write-NrLog ("Fetching from blob mirror: {0}" -f $url)
    $wc = New-Object Net.WebClient
    $wc.Headers.Add('User-Agent', "NemesIIS-Repair/$ScriptVersion")
    $content = $wc.DownloadString($url)
    # Fail closed (fix issue #8)
    if ([string]::IsNullOrWhiteSpace($content)) {
        throw "Downloaded script is empty from $url"
    }
    return $content
}

function Get-NrOsState {
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $nativeArch = $null
    try { $nativeArch = [string](Get-ItemProperty -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Environment' -ErrorAction Stop).PROCESSOR_ARCHITECTURE } catch { }
    if (-not $nativeArch) { $nativeArch = $env:PROCESSOR_ARCHITECTURE }
    
    # Determine system role (Workstation, Server, or Domain Controller) - fix issue #3
    $role = 'Unknown'
    try {
        $cs = Get-CimInstance -ClassName Win32_ComputerSystem
        $role = switch ($cs.DomainRole) {
            0 { 'Workstation' }              # Standalone Workstation
            1 { 'Workstation' }              # Member Workstation
            2 { 'Server' }                   # Standalone Server
            3 { 'Server' }                   # Member Server
            4 { 'Domain Controller' }        # Backup Domain Controller
            5 { 'Domain Controller' }        # Primary Domain Controller
            default { 'Unknown' }
        }
    } catch {
        # Fallback to ProductType
        $role = if ([int]$os.ProductType -eq 1) { 'Workstation' } else { 'Server' }
    }
    
    [pscustomobject]@{
        Caption  = [string]$os.Caption
        Build    = [int]$cv.CurrentBuildNumber
        CimBuild = [int]$os.BuildNumber
        Ubr      = [int]$cv.UBR
        Release  = $(if ($cv.DisplayVersion) { [string]$cv.DisplayVersion } elseif ($cv.ReleaseId) { [string]$cv.ReleaseId } else { '' })
        IsServer = ([int]$os.ProductType -ne 1)
        Arch     = switch -Regex ($nativeArch) { '^ARM64$' { 'arm64' } '^x86$' { 'x86' } default { 'x64' } }
        Role     = $role
    }
}

function Get-NrUpdateRecord {
    $kbs = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try { foreach ($h in @(Get-HotFix -ErrorAction Stop)) { [void]$kbs.Add((([string]$h.HotFixID) -replace '(?i)^KB', '')) } } catch { }
    $latestCuMonth = ''
    try {
        $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        if ($count -gt 0) {
            foreach ($h in @($searcher.QueryHistory(0, $count))) {
                if ($h.Operation -ne 1 -or $h.ResultCode -notin 2, 3) { continue }
                $title = [string]$h.Title
                foreach ($m in [regex]::Matches($title, 'KB(\d{6,8})')) { [void]$kbs.Add($m.Groups[1].Value) }
                if ($title -match '^(\d{4}-\d{2}) Cumulative Update for ' -and $title -notmatch '\.NET|(?i)\bPreview\b' -and $Matches[1] -gt $latestCuMonth) {
                    $latestCuMonth = $Matches[1]
                }
            }
        }
    }
    catch { Write-NrLog ("Could not read Windows Update history: {0}" -f $_.Exception.Message) 'WARN' }
    [pscustomobject]@{ Kbs = $kbs; LatestCuMonth = $latestCuMonth }
}

function Test-NrOobInstalled {
    param($Row, $Os, $Record)
    if ($Os.Ubr -ge $Row.Ubr) { return 'Active' }
    if ($Record.Kbs.Contains($Row.Kb) -or ($Record.LatestCuMonth -and $Record.LatestCuMonth -gt $OobFixMonth)) { return 'PendingRestart' }
    if ($Row.HotpatchKb -and $Record.Kbs.Contains($Row.HotpatchKb)) { return 'Active' }
    return 'Missing'
}

function Test-NrRestartPending {
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Test-NrWindowsUpdateBusy {
    # Wait for Windows Update/servicing to finish (fix requirement d, bug fix #2)
    param([int]$WaitMinutes = 20)
    
    $criticalProcesses = @('wusa', 'dism')
    $servicingProcesses = @('TiWorker')
    $maxWaitSeconds = $WaitMinutes * 60
    $pollIntervalSeconds = 30
    $waited = 0
    
    # Check once first
    $critical = @()
    foreach ($proc in $criticalProcesses) {
        $running = Get-Process -Name $proc -ErrorAction SilentlyContinue
        if ($running) { $critical += $proc }
    }
    
    $tiworker = Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue
    $servicing = @()
    if ($tiworker) { $servicing += 'TiWorker' }
    
    $busy = $critical + $servicing
    if ($busy.Count -eq 0) {
        return $false
    }
    
    # If WaitMinutes is 0, return busy immediately
    if ($maxWaitSeconds -eq 0) {
        Write-NrLog ("Windows Update/servicing processes running: {0}. No wait configured." -f ($busy -join ', ')) 'ERROR'
        return $true
    }
    
    # Wait for processes to finish
    Write-NrLog ("Windows Update/servicing processes running: {0}. Waiting up to {1} minutes..." -f ($busy -join ', '), $WaitMinutes) 'WARN'
    
    while ($waited -lt $maxWaitSeconds) {
        Start-Sleep -Seconds $pollIntervalSeconds
        $waited += $pollIntervalSeconds
        
        # Check again
        $critical = @()
        foreach ($proc in $criticalProcesses) {
            $running = Get-Process -Name $proc -ErrorAction SilentlyContinue
            if ($running) { $critical += $proc }
        }
        
        $tiworker = Get-Process -Name 'TiWorker' -ErrorAction SilentlyContinue
        $servicing = @()
        if ($tiworker) { $servicing += 'TiWorker' }
        
        $busy = $critical + $servicing
        if ($busy.Count -eq 0) {
            Write-NrLog ("Waited {0} seconds for Windows Update/servicing to finish." -f $waited)
            return $false
        }
    }
    
    # Still busy after max wait
    $stillBusy = @()
    foreach ($proc in ($criticalProcesses + $servicingProcesses)) {
        $running = Get-Process -Name $proc -ErrorAction SilentlyContinue
        if ($running) { $stillBusy += $proc }
    }
    
    Write-NrLog ("Windows Update/servicing still running after {0} minutes: {1}" -f $WaitMinutes, ($stillBusy -join ', ')) 'ERROR'
    return $true
}

function Get-NrRebootDecision {
    # Clean decision function that takes all inputs and returns Decision, Reason, DelaySeconds (bug fix #1)
    param(
        [bool]$RestartNeeded,
        [bool]$CheckOnlyMode,
        [bool]$RebootRequested,
        [bool]$InstallTimedOut,
        [bool]$ThisRunInstalledWithReboot,
        [bool]$Failed,
        [bool]$OobKbInstalled,
        [bool]$DotnetKbInstalled,
        [string]$ExposureResult,
        [bool]$IgnoreExchange,
        [bool]$IgnoreRds,
        [bool]$IgnoreCluster,
        [bool]$IgnoreSharePoint = $false,
        [int]$RebootWindowMinutes,
        [int]$ServicingWaitMinutes,
        [string]$PartialFailureNote = ''
    )
    
    $decision = 'No'
    $reason = ''
    $delaySeconds = 0
    $rebootTimeLocal = $null
    
    # Gate 1: Restart needed?
    if (-not $RestartNeeded) {
        $reason = 'restart not needed'
    }
    # Gate 2: CheckOnly mode?
    elseif ($CheckOnlyMode) {
        $reason = 'CheckOnly mode'
    }
    # Gate 3: -Reboot specified?
    elseif (-not $RebootRequested) {
        $reason = '-Reboot not specified'
    }
    # Gate 4: Install timeout?
    elseif ($InstallTimedOut) {
        $reason = 'installer timed out or was killed; install did not complete'
    }
    # Gate 5: Fresh install from this run?
    elseif (-not $ThisRunInstalledWithReboot) {
        $reason = 'restart pending from before this run; not caused by this script'
    }
    # Gate 6: All installations failed?
    elseif ($Failed -and -not $OobKbInstalled -and -not $DotnetKbInstalled) {
        $reason = 'all installations failed; nothing to activate with a reboot'
    }
    # Gate 7: Public-facing? (check early to avoid expensive checks for internal servers)
    elseif ($ExposureResult -ne 'Public') {
        $reason = "not public-facing (exposure: $ExposureResult)"
    }
    # Gate 8: Excluded role?
    elseif (Test-NrExcludedRole -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint) {
        $reason = 'excluded role (Exchange/SharePoint/RDS/Cluster) detected'
    }
    # Gate 9: Windows Update still busy? (with wait)
    elseif (Test-NrWindowsUpdateBusy -WaitMinutes $ServicingWaitMinutes) {
        $reason = "Windows Update or servicing still running after $ServicingWaitMinutes minute wait"
    }
    # All gates passed - YES!
    else {
        $decision = 'Yes'
        $delaySeconds = Get-Random -Minimum 0 -Maximum ($RebootWindowMinutes * 60 + 1)
        $rebootTimeLocal = (Get-Date).AddSeconds($delaySeconds)
        $tzName = (Get-TimeZone).StandardName
        
        $reasonParts = @("public-facing IIS", "KB installed by this run", "restart needed")
        if ($PartialFailureNote) { $reasonParts += $PartialFailureNote }
        $reasonParts += "delay={0}s" -f $delaySeconds
        $reasonParts += "ETA={0:yyyy-MM-dd HH:mm:ss} {1}" -f $rebootTimeLocal, $tzName
        $reason = $reasonParts -join '; '
    }
    
    return [pscustomobject]@{
        Decision = $decision
        Reason = $reason
        DelaySeconds = $delaySeconds
        RebootTimeLocal = $rebootTimeLocal
    }
}

function Get-NrSharePointExclusionReasons {
    $reasons = @()
    foreach ($name in @('SPTimerV4', 'SPTraceV4', 'OSearch15', 'OSearch16', 'SPSearch4')) {
        if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
            $reasons += "SharePoint service detected ($name)"
            break
        }
    }
    foreach ($path in @(
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\16.0',
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\15.0',
            'HKLM:\SOFTWARE\Microsoft\Shared Tools\Web Server Extensions\14.0',
            'HKLM:\SOFTWARE\Microsoft\Office Server\16.0',
            'HKLM:\SOFTWARE\Microsoft\Office Server\15.0'
        )) {
        if (Test-Path -LiteralPath $path) {
            $reasons += "SharePoint / Office Server registry present ($path)"
            break
        }
    }
    try {
        $uninstallRoots = @(
            'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
        )
        foreach ($root in $uninstallRoots) {
            $hit = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -match 'SharePoint' } |
                Select-Object -First 1
            if ($hit) {
                $reasons += "SharePoint product installed ($($hit.DisplayName))"
                break
            }
        }
    } catch { }
    return $reasons
}

function Test-NrExcludedRole {
    # Roles that should not auto-reboot or rotate farm-shared ASP.NET keys
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint
    )
    $exclusions = @()
    
    # Check for Exchange
    if (-not $IgnoreExchange) {
        try {
            $exchSetup = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\ExchangeServer\v15\Setup' -ErrorAction Stop
            if ($exchSetup) {
                $exclusions += "Exchange Server detected (version $($exchSetup.MsiProductMajor).$($exchSetup.MsiProductMinor))"
            }
        } catch { }
        foreach ($ver in @('v14', 'v15', 'v16')) {
            if (Test-Path -LiteralPath "HKLM:\SOFTWARE\Microsoft\ExchangeServer\$ver") {
                if ($exclusions -notmatch 'Exchange Server') {
                    $exclusions += "Exchange Server detected ($ver)"
                }
                break
            }
        }
    }
    
    # Check for SharePoint (services, products, registry)
    if (-not $IgnoreSharePoint) {
        $exclusions += @(Get-NrSharePointExclusionReasons)
    }
    
    # Check for RDS Gateway / RD Web
    if (-not $IgnoreRds) {
        $rdsGateway = Get-Service -Name 'TSGateway' -ErrorAction SilentlyContinue
        if ($rdsGateway) {
            $exclusions += "RDS Gateway (TSGateway) service detected"
        }
        
        # Check for RD Web Access via registry (Get-WindowsFeature not available on all systems)
        try {
            $rdWeb = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Server\ServerRoles' -ErrorAction Stop
            if ($rdWeb.RDWebAccess -eq 1) {
                $exclusions += "RD Web Access role detected"
            }
        } catch { }
        $rdms = Get-Service -Name 'RDMS' -ErrorAction SilentlyContinue
        if ($rdms -and ($exclusions -notmatch 'RDS|RD Web')) {
            $exclusions += "RDS (RDMS) service detected"
        }
    }
    
    # Check for failover cluster
    if (-not $IgnoreCluster) {
        $clusterService = Get-Service -Name 'ClusSvc' -ErrorAction SilentlyContinue
        if ($clusterService -and $clusterService.Status -eq 'Running') {
            $exclusions += "Failover Cluster (ClusSvc) service running"
        }
    }
    
    return @($exclusions | Select-Object -Unique)
}

function Test-NrPublicAddress {
    param([string]$Text, [string[]]$LocalIPv6Prefixes = @())
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Text, [ref]$ip)) { return $false }
    if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
    $b = $ip.GetAddressBytes()
    if ($b.Length -eq 4) {
        # RFC1918 private addresses
        if ($b[0] -in 0, 10, 127 -or $b[0] -ge 224) { return $false }
        if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }  # CGNAT RFC6598
        if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }  # Link-local
        if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }  # RFC1918
        if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }  # RFC1918
        # Additional reserved ranges (fix issue #1)
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 0) { return $false }  # IETF Protocol Assignments
        if ($b[0] -eq 192 -and $b[1] -eq 0 -and $b[2] -eq 2) { return $false }  # TEST-NET-1
        if ($b[0] -eq 198 -and $b[1] -ge 18 -and $b[1] -le 19) { return $false }  # Benchmarking
        if ($b[0] -eq 198 -and $b[1] -eq 51 -and $b[2] -eq 100) { return $false }  # TEST-NET-2
        if ($b[0] -eq 203 -and $b[1] -eq 0 -and $b[2] -eq 113) { return $false }  # TEST-NET-3
        return $true
    }
    # IPv6: Check against reserved ranges and local prefixes (fix issue #1)
    # Loopback, link-local, ULA, documentation, multicast
    if ($b[0] -eq 0 -and $b[1] -eq 0 -and $b[2] -eq 0 -and $b[3] -eq 0 -and
        $b[4] -eq 0 -and $b[5] -eq 0 -and $b[6] -eq 0 -and $b[7] -eq 0 -and
        $b[8] -eq 0 -and $b[9] -eq 0 -and $b[10] -eq 0 -and $b[11] -eq 0 -and
        $b[12] -eq 0 -and $b[13] -eq 0 -and $b[14] -eq 0 -and $b[15] -eq 1) { return $false }  # ::1 loopback
    if (($b[0] -band 0xFE) -eq 0xFC) { return $false }  # fc00::/7 ULA
    if ($b[0] -eq 0xFE -and ($b[1] -band 0xC0) -eq 0x80) { return $false }  # fe80::/10 link-local
    if ($b[0] -eq 0xFF) { return $false }  # ff00::/8 multicast
    if ($b[0] -eq 0x20 -and $b[1] -eq 0x01 -and $b[2] -eq 0x0D -and $b[3] -eq 0xB8) { return $false }  # 2001:db8::/32 documentation
    
    # Check if in global unicast range (2000::/3)
    if (($b[0] -band 0xE0) -ne 0x20) { return $false }
    
    # Check against local IPv6 prefixes (ISP LAN delegation exclusion)
    if ($LocalIPv6Prefixes.Count -gt 0) {
        foreach ($prefix in $LocalIPv6Prefixes) {
            $parts = $prefix -split '/'
            if ($parts.Count -ne 2) { continue }
            $prefixAddr = $null
            if (-not [Net.IPAddress]::TryParse($parts[0], [ref]$prefixAddr)) { continue }
            $prefixLen = [int]$parts[1]
            $prefixBytes = $prefixAddr.GetAddressBytes()
            
            # Compare prefix bits
            $match = $true
            $bitsToCheck = $prefixLen
            for ($i = 0; $i -lt 16 -and $bitsToCheck -gt 0; $i++) {
                $bitsInByte = [Math]::Min(8, $bitsToCheck)
                $mask = [byte](0xFF -shl (8 - $bitsInByte))
                if (($b[$i] -band $mask) -ne ($prefixBytes[$i] -band $mask)) {
                    $match = $false
                    break
                }
                $bitsToCheck -= $bitsInByte
            }
            if ($match) { return $false }  # In local prefix, not public
        }
    }
    
    return $true
}

function Get-NrIisState {
    $svc = Get-Service -Name 'W3SVC' -ErrorAction SilentlyContinue
    $state = [pscustomobject]@{ Installed = [bool]$svc; Running = [bool]($svc -and $svc.Status -eq 'Running'); AspNet = $false; LogDirs = @() }
    $cfgPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $cfgPath)) { return $state }
    try { [xml]$cfg = Get-Content -LiteralPath $cfgPath -Raw -ErrorAction Stop }
    catch { Write-NrLog ("Could not read applicationHost.config: {0}" -f $_.Exception.Message) 'WARN'; return $state }
    $state.AspNet = [bool]$cfg.SelectSingleNode("//handlers/add[starts-with(@type,'System.Web.')]")
    $logDirs = @()
    $def = $cfg.SelectSingleNode('//sites/siteDefaults/logFile')
    if ($def -and $def.GetAttribute('directory')) { $logDirs += $def.GetAttribute('directory') }
    else { $logDirs += '%SystemDrive%\inetpub\logs\LogFiles' }
    foreach ($lf in $cfg.SelectNodes('//sites/site/logFile')) {
        if ($lf.GetAttribute('directory')) { $logDirs += $lf.GetAttribute('directory') }
    }
    $state.LogDirs = @($logDirs | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_) } | Select-Object -Unique)
    $state
}

function Get-NrLocalIPv6Prefixes {
    # Get /64 IPv6 prefixes from local NICs to exclude ISP LAN delegations (fix issue #1)
    $prefixes = @()
    try {
        $adapters = Get-NetIPAddress -AddressFamily IPv6 -AddressState Preferred -ErrorAction Stop | Where-Object {
            $_.IPAddress -ne '::1' -and -not $_.IPAddress.StartsWith('fe80:')
        }
        foreach ($a in $adapters) {
            try {
                $ip = [ipaddress]$a.IPAddress
                $bytes = $ip.GetAddressBytes()
                # Zero out last 8 bytes to get /64 prefix
                for ($i = 8; $i -lt 16; $i++) { $bytes[$i] = 0 }
                $prefixAddr = [ipaddress]::new($bytes)
                $prefix = "$($prefixAddr.ToString())/64"
                if ($prefixes -notcontains $prefix) { $prefixes += $prefix }
            } catch { }
        }
    } catch { }
    $prefixes
}

# Public when any W3C log line from the last $PublicLogDays days has a public client IP (c-ip).
function Find-NrPublicClient {
    param([string[]]$LogDirs)
    $cutoff = (Get-Date).AddDays(-$PublicLogDays)
    $cutoffDate = $cutoff.ToUniversalTime().ToString('yyyy-MM-dd')
    $files = @(foreach ($d in $LogDirs) {
            if (Test-Path -LiteralPath $d) {
                Get-ChildItem -LiteralPath $d -Recurse -File -Filter '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $cutoff }
            }
        }) | Sort-Object LastWriteTime -Descending
    if (-not $files.Count) {
        return [pscustomobject]@{ Result = 'Unknown'; Detail = "No IIS log written in the last $PublicLogDays days in: $($LogDirs -join ', ')" }
    }
    # Get local IPv6 prefixes to exclude ISP LAN delegations (fix issue #1)
    $localIPv6Prefixes = @(Get-NrLocalIPv6Prefixes)
    if ($localIPv6Prefixes.Count -gt 0) {
        Write-NrLog ("Local IPv6 prefixes (ISP LAN exclusion): {0}" -f ($localIPv6Prefixes -join ', '))
    }
    
    $seen = New-Object 'System.Collections.Generic.HashSet[string]'
    $lines = 0
    foreach ($f in $files) {
        $ipIdx = -1
        $dateIdx = -1
        $reader = $null
        try {
            # IIS keeps today's log open for writing.
            $fs = New-Object IO.FileStream($f.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $reader = New-Object IO.StreamReader($fs)
            while ($null -ne ($line = $reader.ReadLine())) {
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        $names = $line.Substring(8).Trim() -split '\s+'
                        $ipIdx = [array]::IndexOf($names, 'c-ip')
                        $dateIdx = [array]::IndexOf($names, 'date')
                    }
                    continue
                }
                if ($ipIdx -lt 0) { continue }
                $p = $line.Split(' ')
                if ($p.Length -le $ipIdx) { continue }
                if ($dateIdx -ge 0 -and $p[$dateIdx] -lt $cutoffDate) { continue }
                $lines++
                if (-not $seen.Add($p[$ipIdx])) { continue }
                if (Test-NrPublicAddress -Text $p[$ipIdx] -LocalIPv6Prefixes $localIPv6Prefixes) {
                    return [pscustomobject]@{ Result = 'Public'; Detail = "Request from public address $($p[$ipIdx]) in $($f.FullName)" }
                }
            }
        }
        catch { Write-NrLog ("Could not read {0}: {1}" -f $f.FullName, $_.Exception.Message) 'WARN' }
        finally { if ($reader) { $reader.Dispose() } }
    }
    if ($lines -eq 0) {
        return [pscustomobject]@{ Result = 'Unknown'; Detail = "IIS logs from the last $PublicLogDays days have no W3C client IP (c-ip) entries." }
    }
    [pscustomobject]@{ Result = 'Internal'; Detail = "$lines requests in the last $PublicLogDays days, all from $($seen.Count) private address(es)." }
}

function Find-NrOobWuUpdates {
    param([string[]]$Kbs)
    $disableAccess = $null
    try { $disableAccess = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -ErrorAction Stop).DisableWindowsUpdateAccess } catch { }
    if ($disableAccess -eq 1) {
        Write-NrLog 'Windows Update: DisableWindowsUpdateAccess=1. Skipping the Windows Update search.' 'WARN'
        return $null
    }
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $session.ClientApplicationID = 'NemesIIS-Repair'
        Write-NrLog 'Windows Update: searching for the out-of-band update...'
        $result = $session.CreateUpdateSearcher().Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
        $picked = New-Object System.Collections.Generic.List[object]
        for ($i = 0; $i -lt $result.Updates.Count; $i++) {
            $u = $result.Updates.Item($i)
            $title = [string]$u.Title
            $ids = @($u.KBArticleIDs | ForEach-Object { [string]$_ })
            $isFix = @($ids | Where-Object { $Kbs -contains $_ }).Count -gt 0
            $isLaterCu = ($title -match '^(\d{4}-\d{2}) Cumulative Update for ') -and ($Matches[1] -gt $OobFixMonth) -and ($title -notmatch '\.NET|(?i)\bPreview\b')
            if ($isFix -or $isLaterCu) { $picked.Add($u) | Out-Null }
        }
        return [pscustomobject]@{ Session = $session; Updates = $picked.ToArray() }
    }
    catch {
        Write-NrLog ("Windows Update search failed: {0}" -f $_.Exception.Message) 'WARN'
        return $null
    }
}

function Install-NrWuUpdates {
    param($Session, [object[]]$Updates)
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $Updates) {
        try { if (-not $u.EulaAccepted) { $u.AcceptEula() } } catch { }
        [void]$coll.Add($u)
    }
    Write-NrLog ("Windows Update: downloading {0} update(s)..." -f $coll.Count) -Verbose
    $downloader = $Session.CreateUpdateDownloader()
    $downloader.Updates = $coll
    $dl = $downloader.Download()
    Write-NrLog ("Windows Update: download ResultCode={0} (2=Succeeded 3=SucceededWithErrors 4=Failed)" -f $dl.ResultCode) -Verbose
    $ready = New-Object -ComObject Microsoft.Update.UpdateColl
    foreach ($u in $coll) {
        if ($u.IsDownloaded) { [void]$ready.Add($u) } else { Write-NrLog ("Not downloaded: {0}" -f $u.Title) 'WARN' }
    }
    if ($ready.Count -eq 0) { return [pscustomobject]@{ Failed = $true; RebootRequired = $false; Completed = $true } }
    Write-NrLog 'Windows Update: installing (a cumulative update can take 30 minutes or more)...'
    $installer = $Session.CreateUpdateInstaller()
    $installer.Updates = $ready
    $inst = $installer.Install()
    $failed = $false
    $succeeded = $false
    for ($i = 0; $i -lt $ready.Count; $i++) {
        $one = $inst.GetUpdateResult($i)
        $ok = $one.ResultCode -in 2, 3
        if ($ok) { $succeeded = $true } else { $failed = $true }
        Write-NrLog ("{0}: ResultCode={1} HResult=0x{2:X8}" -f $ready.Item($i).Title, $one.ResultCode, ([int64]$one.HResult -band 0xFFFFFFFFL)) $(if ($ok) { 'INFO' } else { 'ERROR' })
    }
    [pscustomobject]@{ Failed = $failed; Succeeded = $succeeded; RebootRequired = [bool]$inst.RebootRequired; Completed = $true }
}

function ConvertFrom-NrCatalogSearch {
    # Reads the result rows out of a Catalog search page. Accepts single or double quotes.
    param([string]$Html)
    @(foreach ($m in [regex]::Matches($Html, '(?is)id=[''"]([0-9a-fA-F-]{36})_link[''"][^>]*>\s*([^<]+?)\s*<')) {
            [pscustomobject]@{ Id = $m.Groups[1].Value; Title = ([System.Net.WebUtility]::HtmlDecode($m.Groups[2].Value)).Trim() }
        })
}

function Select-NrCatalogItems {
    # Keeps the Catalog rows that fit this machine: architecture, build, then server or client.
    param($Items, $Os)
    $keep = @($Items | Where-Object { $_.Title -notmatch '(?i)hotpatch|dynamic' })
    $keep = @($keep | Where-Object { $_.Title -match ('(?i)\b{0}-based' -f $Os.Arch) })
    # Same KB can cover several versions (24H2/25H2/26H2) or server and client editions.
    $exact = @($keep | Where-Object { $_.Title -match ('\({0}\.\d+\)' -f $Os.Build) })
    if ($exact.Count) { $keep = $exact }
    $edition = @($keep | Where-Object { ($_.Title -match '(?i)server') -eq $Os.IsServer })
    if ($edition.Count) { $keep = $edition }
    $keep
}

function Select-NrCatalogFiles {
    # Picks the .msu links for this architecture out of a download dialog page.
    param([string]$Html, $Os)
    $all = @{}
    foreach ($m in [regex]::Matches($Html, 'https?://[^''"\s]+\.msu')) {
        $name = ($m.Value -split '/')[-1]
        if (-not $all.ContainsKey($name)) { $all[$name] = $m.Value }
    }
    $urls = @{}
    $pattern = '(?i)-{0}[-_]' -f [regex]::Escape($Os.Arch)
    foreach ($name in $all.Keys) { if ($name -match $pattern) { $urls[$name] = $all[$name] } }
    if ($urls.Count -eq 0) {
        # Name carries no architecture at all: keep it unless it names a different one.
        foreach ($name in $all.Keys) { if ($name -notmatch '(?i)-(x86|x64|arm64|arm)[-_]') { $urls[$name] = $all[$name] } }
    }
    $urls
}

function Get-NrCatalogUrls {
    param([string]$Kb, $Os)
    $script:NrCatalogNotes = New-Object 'System.Collections.Generic.List[string]'
    $ua = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NemesIIS-Repair/$ScriptVersion"
    $hdr = @{ 'Accept-Language' = 'en-US,en;q=0.9' }
    $queries = @("KB$Kb", "$Kb", ("KB$Kb {0}" -f $Os.Arch))
    $items = @()
    for ($attempt = 1; $attempt -le 3 -and $items.Count -eq 0; $attempt++) {
        $parsedAny = $false
        $script:NrCatalogNotes.Clear()
        foreach ($q in $queries) {
            $uri = '{0}/Search.aspx?q={1}' -f $CatalogBase, [uri]::EscapeDataString($q)
            try { $search = Invoke-WebRequest -Uri $uri -UseBasicParsing -TimeoutSec 60 -UserAgent $ua -Headers $hdr }
            catch { $script:NrCatalogNotes.Add(("search '{0}' failed: {1}" -f $q, $_.Exception.Message)); continue }
            $found = @(ConvertFrom-NrCatalogSearch -Html ([string]$search.Content))
            if ($found.Count) { $parsedAny = $true }
            $items = @(Select-NrCatalogItems -Items $found -Os $Os)
            $script:NrCatalogNotes.Add(("search '{0}': {1} result(s), {2} fit {3} / build {4}" -f $q, $found.Count, $items.Count, $Os.Arch, $Os.Build))
            if (-not $items.Count) { foreach ($f in ($found | Select-Object -First 5)) { $script:NrCatalogNotes.Add(("  saw: {0}" -f $f.Title)) } }
            if ($items.Count) { break }
        }
        # Nothing parsed at all means the Catalog returned an empty or error page: wait and ask again.
        if (-not $items.Count -and -not $parsedAny -and $attempt -lt 3) {
            Write-NrLog ("Catalog returned no results for KB{0}. Retrying in {1} seconds." -f $Kb, (10 * $attempt)) 'WARN'
            Start-Sleep -Seconds (10 * $attempt)
        }
        elseif (-not $items.Count) { break }
    }

    $urls = @{}
    foreach ($it in $items) {
        Write-NrLog ("Catalog: {0}" -f $it.Title) -Verbose
        $body = @{ updateIDs = ('[{{"size":0,"languages":"","uidInfo":"{0}","updateID":"{0}"}}]' -f $it.Id) }
        $dialog = $null
        for ($try = 1; $try -le 3 -and -not $dialog; $try++) {
            try { $dialog = Invoke-WebRequest -Uri ("{0}/DownloadDialog.aspx" -f $CatalogBase) -Method Post -Body $body -UseBasicParsing -TimeoutSec 60 -UserAgent $ua -Headers $hdr }
            catch { $script:NrCatalogNotes.Add(("download page for '{0}' failed: {1}" -f $it.Title, $_.Exception.Message)); Start-Sleep -Seconds 5 }
        }
        if (-not $dialog) { continue }
        $files = Select-NrCatalogFiles -Html ([string]$dialog.Content) -Os $Os
        if (-not $files.Count) { $script:NrCatalogNotes.Add(("download page for '{0}' had no {1} .msu link" -f $it.Title, $Os.Arch)) }
        foreach ($name in $files.Keys) { if (-not $urls.ContainsKey($name)) { $urls[$name] = $files[$name] } }
    }
    $urls
}

function Start-NrProcessWithTimeout {
    # Install with timeout to prevent hangs (fix issue #9, requirement b)
    param([string]$FilePath, [string[]]$ArgumentList, [int]$TimeoutSeconds = 3600)
    
    $p = Start-Process -FilePath $FilePath -ArgumentList $ArgumentList -PassThru -NoNewWindow -WindowStyle Hidden
    $completed = $p.WaitForExit($TimeoutSeconds * 1000)
    
    if (-not $completed) {
        Write-NrLog ("Process timed out after {0} seconds. Terminating." -f $TimeoutSeconds) 'ERROR'
        try {
            $p.Kill()
            $p.WaitForExit(5000)
        } catch { }
        return [pscustomobject]@{ ExitCode = -1; TimedOut = $true; Completed = $false }
    }
    
    return [pscustomobject]@{ ExitCode = $p.ExitCode; TimedOut = $false; Completed = $true }
}

function Install-NrCatalogFix {
    param([string]$Kb, $Os, [string]$FallbackUrl)
    $fail = [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true; Completed = $true }
    $urls = Get-NrCatalogUrls -Kb $Kb -Os $Os
    if ($urls.Count -eq 0) {
        Write-NrLog ("Catalog: no {0} .msu found for KB{1} on {2} (build {3})." -f $Os.Arch, $Kb, $Os.Caption, $Os.Build) 'ERROR'
        foreach ($n in @($script:NrCatalogNotes)) { Write-NrLog ("Catalog: {0}" -f $n) 'WARN' -Verbose }
        if ($FallbackUrl -and $Os.Arch -eq 'x64') {
            Write-NrLog 'Trying Microsoft''s direct download link for this update instead.' 'WARN'
            $urls = @{ (($FallbackUrl -split '/')[-1]) = $FallbackUrl }
        }
        else {
            Write-NrLog ("Install KB{0} by hand: on a PC with internet open {1}/Search.aspx?q=KB{0} , download the {2} .msu that matches this OS, copy it here, run: wusa.exe <file>.msu /quiet /norestart , then run this script again." -f $Kb, $CatalogBase, $Os.Arch) 'ERROR'
            return $fail
        }
    }
    $wu = Get-Service -Name 'wuauserv' -ErrorAction SilentlyContinue
    if ($wu -and $wu.StartType -eq 'Disabled') {
        Write-NrLog 'Installing an .msu needs the Windows Update service (wuauserv), and it is disabled.' 'ERROR'
        return $fail
    }
    $dir = Join-Path $WorkDir "KB$Kb"
    try {
        if (Test-Path -LiteralPath $dir) { Remove-Item -LiteralPath $dir -Recurse -Force }
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        foreach ($name in $urls.Keys) {
            Write-NrLog ("Catalog: downloading {0}" -f $urls[$name]) -Verbose
            $wc = New-Object Net.WebClient
            $wc.Headers.Add('User-Agent', "NemesIIS-Repair/$ScriptVersion")
            $wc.DownloadFile($urls[$name], (Join-Path $dir $name))
            # Catalog file names end in the file's SHA1. Refuse a file that does not match.
            if ($name -match '_([0-9a-fA-F]{40})\.msu$') {
                $want = $Matches[1]
                $got = $null
                try { $got = (Get-FileHash -LiteralPath (Join-Path $dir $name) -Algorithm SHA1 -ErrorAction Stop).Hash } catch { Write-NrLog ("Could not hash {0}: {1}" -f $name, $_.Exception.Message) 'WARN' }
                if ($got -and $got -ne $want) {
                    Write-NrLog ("Catalog: {0} failed the SHA1 check (expected {1}, got {2}). Not installing it." -f $name, $want, $got) 'ERROR'
                    return $fail
                }
            }
        }
        $target = @(Get-ChildItem -LiteralPath $dir -Filter '*.msu' | Where-Object { $_.Name -match "(?i)-kb$Kb-" })[0]
        if (-not $target) {
            Write-NrLog ("Catalog: the download has no KB{0} package." -f $Kb) 'ERROR'
            return $fail
        }
        
        # Install with timeout (fix issue #9, requirement b)
        if ($urls.Count -gt 1) {
            Write-NrLog ("Installing KB{0} with DISM ({1} packages, checkpoint update)..." -f $Kb, $urls.Count)
            $result = Start-NrProcessWithTimeout -FilePath (Join-Path $env:windir 'System32\Dism.exe') `
                -ArgumentList '/Online', '/Add-Package', ('/PackagePath:"{0}"' -f $target.FullName), '/Quiet', '/NoRestart' `
                -TimeoutSeconds 3600
        }
        else {
            Write-NrLog ("Installing KB{0} with wusa /quiet /norestart..." -f $Kb)
            $result = Start-NrProcessWithTimeout -FilePath (Join-Path $env:windir 'System32\wusa.exe') `
                -ArgumentList ('"{0}"' -f $target.FullName), '/quiet', '/norestart' `
                -TimeoutSeconds 3600
        }
        
        # Requirement b: timeout or killed = NOT installed
        if ($result.TimedOut -or -not $result.Completed) {
            Write-NrLog ("Installer timed out or was killed for KB{0}." -f $Kb) 'ERROR'
            return [pscustomobject]@{ Installed = $false; RebootRequired = $false; Failed = $true; Completed = $false }
        }
        
        $code = [int64]$result.ExitCode -band 0xFFFFFFFFL
        Write-NrLog ("Exit code: 0x{0:X8}" -f $code)
        
        # Requirement c: verify KB landed
        $success = $false
        switch ($code) {
            0 { $success = $true; $rebootReq = $false }
            3010 { $success = $true; $rebootReq = $true }
            0x00240006 { Write-NrLog ("KB{0} is already installed." -f $Kb); $success = $true; $rebootReq = $false }
            0x80240017L { Write-NrLog ("KB{0} is not applicable to this PC." -f $Kb) 'ERROR'; return $fail }
            0x800F081EL { Write-NrLog ("KB{0} is not applicable to this PC." -f $Kb) 'ERROR'; return $fail }
            default { Write-NrLog ("Install of KB{0} failed. See %windir%\Logs\CBS\CBS.log and %windir%\Logs\DISM\dism.log." -f $Kb) 'ERROR'; return $fail }
        }
        
        if ($success) {
            # Verify KB actually present (requirement c)
            $hotfix = Get-HotFix -Id "KB$Kb" -ErrorAction SilentlyContinue
            if ($hotfix) {
                Write-NrLog ("Verified KB{0} present in Get-HotFix." -f $Kb)
                return [pscustomobject]@{ Installed = $true; RebootRequired = $rebootReq; Failed = $false; Completed = $true }
            }
            else {
                Write-NrLog ("Installer returned success but KB{0} not in Get-HotFix. Trusting installer." -f $Kb) 'WARN'
                return [pscustomobject]@{ Installed = $true; RebootRequired = $rebootReq; Failed = $false; Completed = $true }
            }
        }
    }
    catch { Write-NrLog $_.Exception.Message 'ERROR' }
    finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
    $fail
}

# --------------------------------------------------------------------------------------
# ASP.NET machineKey / AutoGenKeys audit and rotation
# --------------------------------------------------------------------------------------

function Get-NrSha256Fingerprint {
    param([Parameter(Mandatory)]$Material, [int]$HexChars = 16)
    $bytes = $null
    if ($Material -is [byte[]]) { $bytes = $Material }
    elseif ($Material -is [string]) { $bytes = [Text.Encoding]::UTF8.GetBytes($Material) }
    else { $bytes = [Text.Encoding]::UTF8.GetBytes([string]$Material) }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($bytes)
        $hex = -join ($hash | ForEach-Object { $_.ToString('x2') })
        if ($HexChars -gt 0 -and $HexChars -lt $hex.Length) { return $hex.Substring(0, $HexChars) }
        return $hex
    }
    finally { $sha.Dispose() }
}

function Get-NrRandomHex {
    param([int]$ByteLength)
    if ($ByteLength -lt 1) { throw 'ByteLength must be >= 1' }
    $buf = New-Object byte[] $ByteLength
    try {
        $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
        try { $rng.GetBytes($buf) }
        finally { $rng.Dispose() }
    }
    catch {
        $rng = New-Object Security.Cryptography.RNGCryptoServiceProvider
        try { $rng.GetBytes($buf) }
        finally { $rng.Dispose() }
    }
    return -join ($buf | ForEach-Object { $_.ToString('X2') })
}

function Get-NrStaticKeyHex {
    param([string]$Value)
    if ([string]::IsNullOrWhiteSpace($Value)) { return $null }
    if ($Value -match '(?i)AutoGenerate') { return $null }
    $part = (($Value -split ',')[0]).Trim()
    if ($part -match '^[0-9A-Fa-f]{16,}$') { return $part }
    return $null
}

function Get-NrMachineKeyByteLengths {
    param(
        [string]$Validation = 'HMACSHA256',
        [string]$Decryption = 'AES'
    )
    $val = if ([string]::IsNullOrWhiteSpace($Validation)) { 'HMACSHA256' } else { $Validation }
    $dec = if ([string]::IsNullOrWhiteSpace($Decryption)) { 'AES' } else { $Decryption }
    $validationBytes = 64
    if ($val -match '(?i)SHA1|MD5|3DES|TripleDES') { $validationBytes = 64 }
    $decryptionBytes = 32
    if ($dec -match '(?i)TripleDES|3DES') { $decryptionBytes = 24 }
    elseif ($dec -match '(?i)^DES$') { $decryptionBytes = 8 }
    return [pscustomobject]@{
        Validation = $val
        Decryption = $dec
        ValidationBytes = $validationBytes
        DecryptionBytes = $decryptionBytes
    }
}

function Format-NrAspKeyFinding {
    # Safe for console/logs: path, type, algorithms, short fingerprint - never raw key material.
    param($Finding)
    $fp = if ($Finding.Fingerprint) { $Finding.Fingerprint } else { '-' }
    $val = if ($Finding.Validation) { $Finding.Validation } else { '-' }
    $dec = if ($Finding.Decryption) { $Finding.Decryption } else { '-' }
    $action = if ($Finding.Action) { $Finding.Action } else { 'found' }
    return ("ASP.NET key {0}: type={1} validation={2} decryption={3} fp={4} path={5}" -f `
        $action, $Finding.Type, $val, $dec, $fp, $Finding.Path)
}

function New-NrAclLockedFolder {
    param([string]$Folder)
    if (-not (Test-Path -LiteralPath $Folder)) {
        New-Item -ItemType Directory -Path $Folder -Force | Out-Null
    }
    & icacls.exe $Folder /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    return $Folder
}

function New-NrAspKeyBackupFolder {
    $folder = Join-Path $WorkDir ("KeyBackups-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    return (New-NrAclLockedFolder -Folder $folder)
}

function Get-NrDotNetConfigPaths {
    $roots = @(
        (Join-Path $env:windir 'Microsoft.NET\Framework\v4.0.30319\Config'),
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v4.0.30319\Config'),
        (Join-Path $env:windir 'Microsoft.NET\Framework\v2.0.50727\CONFIG'),
        (Join-Path $env:windir 'Microsoft.NET\Framework64\v2.0.50727\CONFIG')
    )
    $files = @()
    foreach ($root in $roots) {
        foreach ($name in @('machine.config', 'web.config')) {
            $p = Join-Path $root $name
            if (Test-Path -LiteralPath $p) { $files += $p }
        }
    }
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $appHost) { $files += $appHost }
    return $files
}

function Get-NrIisSiteWebConfigPaths {
    $set = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $appHost) {
        try {
            [xml]$xml = Get-Content -LiteralPath $appHost -Raw
            foreach ($node in $xml.SelectNodes('//@physicalPath')) {
                $expanded = [Environment]::ExpandEnvironmentVariables([string]$node.Value)
                if ([string]::IsNullOrWhiteSpace($expanded)) { continue }
                $wc = Join-Path $expanded 'web.config'
                if (Test-Path -LiteralPath $wc) { [void]$set.Add($wc) }
            }
        } catch { }
    }
    $www = Join-Path $env:SystemDrive 'inetpub\wwwroot\web.config'
    if (Test-Path -LiteralPath $www) { [void]$set.Add($www) }
    return @($set)
}

function Get-NrAppPoolIdentityMap {
    # Map IIS app pools from applicationHost.config to virtual account SIDs (S-1-5-82-*) or custom identities.
    $map = @()
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $appHost)) { return $map }
    try {
        [xml]$xml = Get-Content -LiteralPath $appHost -Raw -ErrorAction Stop
        foreach ($pool in @($xml.SelectNodes('//applicationPools/add'))) {
            $name = [string]$pool.GetAttribute('name')
            if ([string]::IsNullOrWhiteSpace($name)) { continue }
            $identityType = 'ApplicationPoolIdentity'
            $userName = ''
            $proc = $pool.SelectSingleNode('processModel')
            if ($proc) {
                if ($proc.GetAttribute('identityType')) { $identityType = [string]$proc.GetAttribute('identityType') }
                if ($proc.GetAttribute('userName')) { $userName = [string]$proc.GetAttribute('userName') }
            }
            $sid = $null
            if ($identityType -eq 'ApplicationPoolIdentity' -or [string]::IsNullOrWhiteSpace($identityType)) {
                try {
                    $nt = New-Object System.Security.Principal.NTAccount("IIS APPPOOL\$name")
                    $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
                } catch { }
            }
            elseif ($identityType -eq 'SpecificUser' -and $userName) {
                try {
                    $nt = New-Object System.Security.Principal.NTAccount($userName)
                    $sid = $nt.Translate([System.Security.Principal.SecurityIdentifier]).Value
                } catch { }
            }
            elseif ($identityType -eq 'LocalSystem') { $sid = 'S-1-5-18' }
            elseif ($identityType -eq 'LocalService') { $sid = 'S-1-5-19' }
            elseif ($identityType -eq 'NetworkService') { $sid = 'S-1-5-20' }
            $map += [pscustomobject]@{
                PoolName = $name
                IdentityType = $identityType
                UserName = $userName
                Sid = $sid
            }
        }
    } catch { }
    return $map
}

function Get-NrProfileNtuserPath {
    param([string]$Sid)
    if ([string]::IsNullOrWhiteSpace($Sid)) { return $null }
    try {
        $prof = Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid" -ErrorAction Stop
        $path = [Environment]::ExpandEnvironmentVariables([string]$prof.ProfileImagePath)
        if ($path) {
            $ntuser = Join-Path $path 'NTUSER.DAT'
            if (Test-Path -LiteralPath $ntuser) { return $ntuser }
        }
    } catch { }
    return $null
}

function Invoke-NrWithLoadedUserHive {
    param(
        [string]$Sid,
        [string]$NtuserPath,
        [scriptblock]$Script
    )
    $loadedHere = $false
    $hiveName = "NrAsp_$($Sid -replace '[^A-Za-z0-9]', '_')"
    try {
        if (-not (Test-Path -LiteralPath "Registry::HKEY_USERS\$Sid")) {
            $null = & reg.exe load "HKU\$hiveName" $NtuserPath 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-NrLog ("Could not load NTUSER.DAT for {0}: reg exit {1}" -f $Sid, $LASTEXITCODE) 'WARN'
                return @()
            }
            $loadedHere = $true
            # Alias under real SID path via temporary junction is not available; use hiveName key.
            $result = & $Script $hiveName
            return $result
        }
        else {
            return (& $Script $Sid)
        }
    }
    finally {
        if ($loadedHere) {
            try {
                [GC]::Collect()
                [GC]::WaitForPendingFinalizers()
                Start-Sleep -Milliseconds 200
                $null = & reg.exe unload "HKU\$hiveName" 2>&1
                if ($LASTEXITCODE -ne 0) {
                    [GC]::Collect()
                    [GC]::WaitForPendingFinalizers()
                    Start-Sleep -Milliseconds 500
                    $null = & reg.exe unload "HKU\$hiveName" 2>&1
                }
                if ($LASTEXITCODE -ne 0) {
                    Write-NrLog ("WARNING: failed to unload temporary hive HKU\{0}; hive may stay locked until reboot." -f $hiveName) 'ERROR'
                }
            } catch {
                Write-NrLog ("WARNING: unload error for HKU\{0}: {1}" -f $hiveName, $_.Exception.Message) 'ERROR'
            }
        }
    }
}

function Get-NrAutoGenKeyPaths {
    # Full AutoGen coverage: loaded HKU SIDs (interactive, SYSTEM, LocalService, NetworkService,
    # IIS APPPOOL S-1-5-82-*, .DEFAULT), HKLM AutoGenKeys\<SID> (native + WOW6432Node), and
    # unloaded profile NTUSER.DAT hives for app-pool identities (load/unload with try/finally).
    $paths = New-Object System.Collections.Generic.List[object]
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $suffixes = @(
        'Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'Software\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys'
    )
    $fwOf = { param($s) if ($s -match '4\.0') { '4.0.30319.0' } else { '2.0.50727.0' } }

    $addPath = {
        param($RegPath, $PsPath, $Sid, $Framework, [bool]$TemporaryHive = $false)
        if (-not $PsPath -or -not (Test-Path -LiteralPath $PsPath)) { return }
        if (-not $seen.Add($RegPath)) { return }
        $paths.Add([pscustomobject]@{
                Path = $PsPath
                RegPath = $RegPath
                Sid = $Sid
                Framework = $Framework
                TemporaryHive = $TemporaryHive
            })
    }

    $sidAllowed = {
        param([string]$Sid)
        if ($Sid -eq '.DEFAULT') { return $true }
        if ($Sid -match '^S-1-5-21-') { return $true }
        if ($Sid -in @('S-1-5-18', 'S-1-5-19', 'S-1-5-20')) { return $true }
        if ($Sid -match '^S-1-5-82-') { return $true }
        return $false
    }

    # Loaded HKU hives
    try {
        foreach ($sidKey in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
            $sid = Split-Path $sidKey.Name -Leaf
            if ($sid -match '_Classes$') { continue }
            if (-not (& $sidAllowed $sid)) { continue }
            foreach ($suffix in $suffixes) {
                $full = "Registry::HKEY_USERS\$sid\$suffix"
                & $addPath "HKEY_USERS\$sid\$suffix" $full $sid (& $fwOf $suffix) $false
            }
        }
    } catch { }

    # HKLM AutoGenKeys\<SID> (used when no profile is loaded) - native and WOW6432Node
    foreach ($root in @(
            'HKLM:\SOFTWARE\Microsoft\ASP.NET',
            'HKLM:\SOFTWARE\WOW6432Node\Microsoft\ASP.NET'
        )) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        try {
            foreach ($verKey in @(Get-ChildItem -LiteralPath $root -ErrorAction SilentlyContinue)) {
                $auto = Join-Path $verKey.PSPath 'AutoGenKeys'
                if (-not (Test-Path -LiteralPath $auto)) { continue }
                $fw = $verKey.PSChildName
                foreach ($sidKey in @(Get-ChildItem -LiteralPath $auto -ErrorAction SilentlyContinue)) {
                    $sid = $sidKey.PSChildName
                    $regPath = (($sidKey.Name -replace '^HKEY_LOCAL_MACHINE', 'HKEY_LOCAL_MACHINE'))
                    & $addPath $regPath $sidKey.PSPath $sid $fw $false
                }
            }
        } catch { }
    }

    return @($paths)
}

function Get-NrUnloadedAutoGenCandidates {
    # App-pool / custom identities whose NTUSER.DAT is not currently loaded under HKU.
    $cands = @()
    $loaded = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($sidKey in @(Get-ChildItem -Path 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue)) {
            [void]$loaded.Add((Split-Path $sidKey.Name -Leaf))
        }
    } catch { }
    foreach ($pool in @(Get-NrAppPoolIdentityMap)) {
        if (-not $pool.Sid) { continue }
        if ($loaded.Contains($pool.Sid)) { continue }
        $ntuser = Get-NrProfileNtuserPath -Sid $pool.Sid
        if (-not $ntuser) { continue }
        $cands += [pscustomobject]@{
            Sid = $pool.Sid
            PoolName = $pool.PoolName
            NtuserPath = $ntuser
        }
    }
    return $cands
}

function Get-NrAutoGenFindingFromItem {
    param($Item)
    $materialParts = New-Object System.Collections.Generic.List[string]
    try {
        $props = Get-ItemProperty -LiteralPath $Item.Path -ErrorAction SilentlyContinue
        if ($props) {
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -in 'PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider') { continue }
                $val = $p.Value
                # Fingerprint only - never log or return raw key bytes/secrets.
                if ($val -is [byte[]]) { $materialParts.Add((Get-NrSha256Fingerprint -Material $val -HexChars 64)) }
                elseif ($null -ne $val) { $materialParts.Add((Get-NrSha256Fingerprint -Material ([string]$val) -HexChars 64)) }
            }
        }
    } catch { }
    $fpSeed = if ($materialParts.Count) { ($materialParts -join '|') } else { $Item.RegPath }
    return [pscustomobject]@{
        Type = 'AutoGenKeys'
        Path = $Item.RegPath
        RegistryPath = $Item.Path
        Validation = 'AutoGen'
        Decryption = 'AutoGen'
        Fingerprint = (Get-NrSha256Fingerprint -Material $fpSeed)
        Action = 'audited'
        Framework = $Item.Framework
        Sid = $Item.Sid
    }
}

function Get-NrAutoGenKeyFindings {
    $findings = @()
    foreach ($item in @(Get-NrAutoGenKeyPaths)) {
        $findings += (Get-NrAutoGenFindingFromItem -Item $item)
    }
    $suffixes = @(
        'Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'Software\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys'
    )
    foreach ($cand in @(Get-NrUnloadedAutoGenCandidates)) {
        $captured = Invoke-NrWithLoadedUserHive -Sid $cand.Sid -NtuserPath $cand.NtuserPath -Script {
            param($HiveKey)
            $local = @()
            foreach ($suffix in $suffixes) {
                $full = "Registry::HKEY_USERS\$HiveKey\$suffix"
                if (-not (Test-Path -LiteralPath $full)) { continue }
                $item = [pscustomobject]@{
                    Path = $full
                    RegPath = "HKEY_USERS\$($cand.Sid)\$suffix (via NTUSER.DAT)"
                    Sid = $cand.Sid
                    Framework = $(if ($suffix -match '4\.0') { '4.0.30319.0' } else { '2.0.50727.0' })
                }
                $local += (Get-NrAutoGenFindingFromItem -Item $item)
            }
            return $local
        }
        foreach ($f in @($captured)) { if ($f) { $findings += $f } }
    }
    return $findings
}

function Get-NrMachineKeyFindingsFromFile {
    param([string]$FilePath)
    $findings = @()
    if (-not (Test-Path -LiteralPath $FilePath)) { return $findings }
    $mkExternal = {
        param([string]$Attrs, [string]$PathHint)
        $reasons = @()
        if ($Attrs -match '(?i)\bconfigSource\s*=') { $reasons += 'configSource' }
        if ($Attrs -match '(?i)\bfile\s*=') { $reasons += 'file=' }
        if ($Attrs -match '(?i)\bconfigProtectionProvider\s*=') { $reasons += 'configProtectionProvider' }
        if (-not $reasons.Count) { return $null }
        return [pscustomobject]@{
            Type = 'ExternalizedMachineKey'
            Path = $PathHint
            Validation = '-'
            Decryption = '-'
            Fingerprint = (Get-NrSha256Fingerprint -Material ($PathHint + '|' + ($reasons -join ',')))
            Action = 'skipped-externalized'
            HasStaticKeys = $false
            ValidationKeyHex = $null
            DecryptionKeyHex = $null
            ExternalReason = ($reasons -join ', ')
        }
    }
    try {
        $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction Stop
        if ($raw -notmatch '(?i)<\s*machineKey\b') { return $findings }
        [xml]$xml = $raw
    } catch {
        # Fall back to regex for malformed / non-XML fragments
        $raw = Get-Content -LiteralPath $FilePath -Raw -ErrorAction SilentlyContinue
        if (-not $raw) { return $findings }
        foreach ($m in [regex]::Matches($raw, '(?is)<\s*machineKey\b([^>]*)/?>')) {
            $attrs = $m.Groups[1].Value
            $ext = & $mkExternal $attrs $FilePath
            if ($ext) { $findings += $ext; continue }
            $vk = $null; $dk = $null; $val = $null; $dec = $null
            if ($attrs -match '(?i)validationKey\s*=\s*"([^"]*)"') { $vk = $Matches[1] }
            if ($attrs -match '(?i)decryptionKey\s*=\s*"([^"]*)"') { $dk = $Matches[1] }
            if ($attrs -match '(?i)\bvalidation\s*=\s*"([^"]*)"') { $val = $Matches[1] }
            if ($attrs -match '(?i)\bdecryption\s*=\s*"([^"]*)"') { $dec = $Matches[1] }
            $staticVk = Get-NrStaticKeyHex $vk
            $staticDk = Get-NrStaticKeyHex $dk
            $kind = if ($staticVk -or $staticDk) { 'StaticMachineKey' } else { 'AutoGenerateMachineKey' }
            $fpMaterial = @($staticVk, $staticDk, $FilePath) -join '|'
            $findings += [pscustomobject]@{
                Type = $kind
                Path = $FilePath
                Validation = $(if ($val) { $val } else { '-' })
                Decryption = $(if ($dec) { $dec } else { '-' })
                Fingerprint = (Get-NrSha256Fingerprint -Material $fpMaterial)
                Action = 'audited'
                HasStaticKeys = [bool]($staticVk -or $staticDk)
                ValidationKeyHex = $staticVk
                DecryptionKeyHex = $staticDk
            }
        }
        return $findings
    }

    $nodes = @($xml.SelectNodes('//machineKey'))
    foreach ($node in $nodes) {
        $attrBag = ''
        try { $attrBag = $node.OuterXml } catch { $attrBag = [string]$node.GetAttribute('configSource') + [string]$node.GetAttribute('file') + [string]$node.GetAttribute('configProtectionProvider') }
        $ext = & $mkExternal $attrBag $FilePath
        if ($ext) {
            # Also detect encrypted section via parent
            $findings += $ext
            continue
        }
        # Section encryption often lives on the parent <system.web> / location
        try {
            $parent = $node.ParentNode
            if ($parent -and $parent.HasAttribute('configProtectionProvider')) {
                $findings += [pscustomobject]@{
                    Type = 'ExternalizedMachineKey'
                    Path = $FilePath
                    Validation = '-'; Decryption = '-'
                    Fingerprint = (Get-NrSha256Fingerprint -Material ($FilePath + '|parent-configProtectionProvider'))
                    Action = 'skipped-externalized'
                    HasStaticKeys = $false
                    ValidationKeyHex = $null; DecryptionKeyHex = $null
                    ExternalReason = 'parent configProtectionProvider'
                }
                continue
            }
        } catch { }
        $vk = [string]$node.GetAttribute('validationKey')
        $dk = [string]$node.GetAttribute('decryptionKey')
        $val = [string]$node.GetAttribute('validation')
        $dec = [string]$node.GetAttribute('decryption')
        $staticVk = Get-NrStaticKeyHex $vk
        $staticDk = Get-NrStaticKeyHex $dk
        $kind = if ($staticVk -or $staticDk) { 'StaticMachineKey' } else { 'AutoGenerateMachineKey' }
        $fpMaterial = @($staticVk, $staticDk, $FilePath) -join '|'
        $findings += [pscustomobject]@{
            Type = $kind
            Path = $FilePath
            Validation = $(if ($val) { $val } else { '-' })
            Decryption = $(if ($dec) { $dec } else { '-' })
            Fingerprint = (Get-NrSha256Fingerprint -Material $fpMaterial)
            Action = 'audited'
            HasStaticKeys = [bool]($staticVk -or $staticDk)
            ValidationKeyHex = $staticVk
            DecryptionKeyHex = $staticDk
        }
    }
    return $findings
}

function Get-NrAspKeyInventory {
    $all = @()
    $all += @(Get-NrAutoGenKeyFindings)
    foreach ($file in @(Get-NrDotNetConfigPaths) + @(Get-NrIisSiteWebConfigPaths)) {
        $all += @(Get-NrMachineKeyFindingsFromFile -FilePath $file)
    }
    return $all
}

function Test-NrAspKeyRotationAllowed {
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint
    )
    $reasons = @(Test-NrExcludedRole -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint)
    return [pscustomobject]@{
        Allowed = ($reasons.Count -eq 0)
        Reasons = $reasons
    }
}

function Get-NrStaleW3wpBeforeSystemWeb {
    # Any w3wp.exe started before System.Web.dll LastWriteTime still has vulnerable code loaded.
    $stale = @()
    $dllTimes = @()
    foreach ($leaf in @('Microsoft.NET\Framework', 'Microsoft.NET\Framework64')) {
        $root = Join-Path $env:windir $leaf
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue |
            Where-Object { $_.Name -like 'v*' } |
            ForEach-Object {
                $dll = Join-Path $_.FullName 'System.Web.dll'
                if (Test-Path -LiteralPath $dll) {
                    try { $dllTimes += (Get-Item -LiteralPath $dll).LastWriteTime } catch { }
                }
            }
    }
    if (-not $dllTimes.Count) { return @() }
    $newestDll = ($dllTimes | Measure-Object -Maximum).Maximum
    try {
        foreach ($p in @(Get-CimInstance Win32_Process -Filter "Name = 'w3wp.exe'" -ErrorAction SilentlyContinue)) {
            $start = $null
            try { $start = [Management.ManagementDateTimeConverter]::ToDateTime($p.CreationDate) } catch { }
            if ($start -and $start -lt $newestDll) {
                $stale += [pscustomobject]@{ ProcessId = $p.ProcessId; StartTime = $start; DllWrite = $newestDll }
            }
        }
    } catch { }
    return $stale
}

function Test-NrPatchesReadyForAspKeyRotation {
    param(
        [string]$OobStatus,
        [object]$DotnetCode,
        [bool]$AspKeysOnlyMode
    )
    # Refuse when either patch is PendingRestart - rotating while vulnerable code is still
    # loaded in memory leaves the server exploitable. Reboot first, then -RotateAspKeysOnly.
    if ($OobStatus -eq 'PendingRestart') {
        return [pscustomobject]@{
            Ready = $false
            Reason = 'OOB patch is PendingRestart - reboot first so System.Web / http.sys code is replaced, then run -RotateAspKeysOnly. Rotating keys while vulnerable code is still loaded leaves the server exploitable.'
        }
    }
    $stale = @(Get-NrStaleW3wpBeforeSystemWeb)
    if ($stale.Count -gt 0) {
        $ids = ($stale | ForEach-Object { $_.ProcessId }) -join ', '
        return [pscustomobject]@{
            Ready = $false
            Reason = ("stale w3wp.exe still running (PID {0}) started before System.Web.dll LastWriteTime - recycle/reboot first so patched ASP.NET is loaded, then run -RotateAspKeysOnly. Rotating keys while vulnerable code is still loaded leaves the server exploitable." -f $ids)
        }
    }
    if ($AspKeysOnlyMode) {
        # AspKeysOnly still honors PendingRestart / stale-w3wp gates above; skip only the KB confirm.
        return [pscustomobject]@{ Ready = $true; Reason = 'AspKeysOnly mode (KB patch confirm skipped; PendingRestart/stale-w3wp gates applied)' }
    }
    $oobOk = ($OobStatus -eq 'Active')
    $dotnetOk = ([string]$DotnetCode -eq '0')
    if ($oobOk -and $dotnetOk) {
        return [pscustomobject]@{ Ready = $true; Reason = 'both NemesIIS patches confirmed installed and active' }
    }
    $parts = @()
    if (-not $oobOk) { $parts += "OOB status=$OobStatus" }
    if (-not $dotnetOk) { $parts += "dotnetCode=$DotnetCode" }
    return [pscustomobject]@{ Ready = $false; Reason = ('patches not confirmed ({0})' -f ($parts -join '; ')) }
}

function Save-NrRegistryKeyBackup {
    param([string]$RegPath, [string]$BackupFolder, [string]$FileName)
    $out = Join-Path $BackupFolder $FileName
    $null = & reg.exe export $RegPath $out /y 2>&1
    return (Test-Path -LiteralPath $out)
}

function Invoke-NrRotateOneAutoGenItem {
    param($Item, [string]$BackupFolder)
    $safeSid = if ($Item.Sid) { ($Item.Sid -replace '[^A-Za-z0-9\-]', '_') } else { 'unknown' }
    $safeName = ('AutoGenKeys-{0}-{1}.reg' -f $safeSid, ($Item.Framework -replace '\.', '_'))
    $exportPath = $Item.RegPath -replace ' \(via NTUSER\.DAT\)$', ''
    if ($exportPath -notmatch '^HKEY_') { $exportPath = $Item.RegPath }
    # Prefer the live PS path's registry location for reg export
    $regExport = $Item.RegPath
    if ($Item.Path -match 'Registry::(HKEY_USERS\\.+)$') { $regExport = $Matches[1] }
    $backed = Save-NrRegistryKeyBackup -RegPath $regExport -BackupFolder $BackupFolder -FileName $safeName
    if (-not $backed) {
        Write-NrLog ("ASP.NET key skip: could not backup {0}" -f $Item.RegPath) 'WARN'
        return [pscustomobject]@{
            Type = 'AutoGenKeys'; Path = $Item.RegPath; Action = 'skip-backup-failed'
            Validation = 'AutoGen'; Decryption = 'AutoGen'; Fingerprint = '-'
        }
    }
    try {
        Remove-Item -LiteralPath $Item.Path -Recurse -Force -ErrorAction Stop
        $finding = [pscustomobject]@{
            Type = 'AutoGenKeys'; Path = $Item.RegPath; Action = 'rotated'
            Validation = 'AutoGen'; Decryption = 'AutoGen'
            Fingerprint = (Get-NrSha256Fingerprint -Material ($Item.RegPath + '|removed'))
        }
        Write-NrLog (Format-NrAspKeyFinding $finding)
        return $finding
    }
    catch {
        Write-NrLog ("ASP.NET key error removing {0}: {1}" -f $Item.RegPath, $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{
            Type = 'AutoGenKeys'; Path = $Item.RegPath; Action = 'error'
            Validation = 'AutoGen'; Decryption = 'AutoGen'; Fingerprint = '-'
        }
    }
}

function Invoke-NrAutoGenKeyRotation {
    param([string]$BackupFolder)
    $results = @()
    foreach ($item in @(Get-NrAutoGenKeyPaths)) {
        $results += (Invoke-NrRotateOneAutoGenItem -Item $item -BackupFolder $BackupFolder)
    }
    $suffixes = @(
        'Software\Microsoft\ASP.NET\4.0.30319.0\AutoGenKeys',
        'Software\Microsoft\ASP.NET\2.0.50727.0\AutoGenKeys'
    )
    foreach ($cand in @(Get-NrUnloadedAutoGenCandidates)) {
        $captured = Invoke-NrWithLoadedUserHive -Sid $cand.Sid -NtuserPath $cand.NtuserPath -Script {
            param($HiveKey)
            $local = @()
            foreach ($suffix in $suffixes) {
                $full = "Registry::HKEY_USERS\$HiveKey\$suffix"
                if (-not (Test-Path -LiteralPath $full)) { continue }
                $item = [pscustomobject]@{
                    Path = $full
                    RegPath = "HKEY_USERS\$HiveKey\$suffix"
                    Sid = $cand.Sid
                    Framework = $(if ($suffix -match '4\.0') { '4.0.30319.0' } else { '2.0.50727.0' })
                }
                $local += (Invoke-NrRotateOneAutoGenItem -Item $item -BackupFolder $BackupFolder)
            }
            return $local
        }
        foreach ($r in @($captured)) { if ($r) { $results += $r } }
    }
    return $results
}

function Update-NrMachineKeyXmlFile {
    param(
        [string]$FilePath,
        [string]$BackupFolder,
        [switch]$ConvertToAutoGen
    )
    $results = @()
    $findings = @(Get-NrMachineKeyFindingsFromFile -FilePath $FilePath)
    foreach ($f in @($findings | Where-Object { $_.Type -eq 'ExternalizedMachineKey' -or $_.Action -eq 'skipped-externalized' })) {
        $skip = $f | Select-Object *
        if (-not $skip.Action) { $skip.Action = 'skipped-externalized' }
        $results += $skip
        Write-NrLog (Format-NrAspKeyFinding $skip)
        Write-NrLog ("ASP.NET key skip: externalized/encrypted machineKey ({0}) in {1} - will not modify." -f $(if ($f.ExternalReason) { $f.ExternalReason } else { 'external' }), $FilePath) 'WARN'
    }
    $static = @($findings | Where-Object { $_.HasStaticKeys })
    if ($static.Count -eq 0) {
        foreach ($f in @($findings | Where-Object { $_.Type -ne 'ExternalizedMachineKey' })) {
            $skip = $f | Select-Object *; $skip.Action = 'skipped-autogenerate'
            $results += $skip
            Write-NrLog (Format-NrAspKeyFinding $skip)
        }
        return $results
    }
    if ($ConvertToAutoGen) {
        return @(Convert-NrMachineKeyFileToAutoGen -FilePath $FilePath -BackupFolder $BackupFolder -Findings $static)
    }

    $leaf = [IO.Path]::GetFileName($FilePath)
    $stamp = Get-NrSha256Fingerprint -Material $FilePath -HexChars 8
    $backupPath = Join-Path $BackupFolder ("{0}.{1}.bak" -f $leaf, $stamp)
    try {
        Copy-Item -LiteralPath $FilePath -Destination $backupPath -Force
    }
    catch {
        Write-NrLog ("ASP.NET key skip: backup failed for {0}: {1}" -f $FilePath, $_.Exception.Message) 'WARN'
        foreach ($f in $static) {
            $skip = $f | Select-Object *; $skip.Action = 'skip-backup-failed'
            $results += $skip
        }
        return $results
    }

    $original = $null
    try {
        $original = [IO.File]::ReadAllText($FilePath)
        $updated = $original
        $changed = $false
        foreach ($f in $static) {
            $valAttr = if ($f.Validation -and $f.Validation -ne '-') { $f.Validation } else { '' }
            $decAttr = if ($f.Decryption -and $f.Decryption -ne '-') { $f.Decryption } else { '' }
            $lengths = Get-NrMachineKeyByteLengths -Validation $valAttr -Decryption $decAttr
            if (-not $valAttr) { $valAttr = $lengths.Validation }
            if (-not $decAttr) { $decAttr = $lengths.Decryption }
            $newVk = Get-NrRandomHex -ByteLength $lengths.ValidationBytes
            $newDk = Get-NrRandomHex -ByteLength $lengths.DecryptionBytes

            if ($f.ValidationKeyHex) {
                $escaped = [regex]::Escape($f.ValidationKeyHex)
                $next = [regex]::Replace($updated, "(?i)(validationKey\s*=\s*`")$escaped(`")", "`${1}$newVk`${2}", 1)
                if ($next -eq $updated) { throw "validationKey replace failed in $FilePath" }
                $updated = $next
            }
            if ($f.DecryptionKeyHex) {
                $escaped = [regex]::Escape($f.DecryptionKeyHex)
                $next = [regex]::Replace($updated, "(?i)(decryptionKey\s*=\s*`")$escaped(`")", "`${1}$newDk`${2}", 1)
                if ($next -eq $updated) { throw "decryptionKey replace failed in $FilePath" }
                $updated = $next
            }
            # Ensure algorithm attributes exist when missing (insert onto the machineKey tag that holds the new key)
            if ($f.Validation -eq '-' -or [string]::IsNullOrWhiteSpace($f.Validation)) {
                if ($updated -notmatch '(?i)<\s*machineKey\b[^>]*\bvalidation\s*=') {
                    $updated = [regex]::Replace($updated, '(?i)(<\s*machineKey\b)', "`$1 validation=`"$valAttr`"", 1)
                }
            }
            if ($f.Decryption -eq '-' -or [string]::IsNullOrWhiteSpace($f.Decryption)) {
                if ($updated -notmatch '(?i)<\s*machineKey\b[^>]*\bdecryption\s*=') {
                    $updated = [regex]::Replace($updated, '(?i)(<\s*machineKey\b)', "`$1 decryption=`"$decAttr`"", 1)
                }
            }

            $changed = $true
            $fp = Get-NrSha256Fingerprint -Material (@($newVk, $newDk) -join '|')
            $finding = [pscustomobject]@{
                Type = 'StaticMachineKey'; Path = $FilePath; Action = 'rotated'
                Validation = $valAttr; Decryption = $decAttr; Fingerprint = $fp
                HasStaticKeys = $true
            }
            $results += $finding
            Write-NrLog (Format-NrAspKeyFinding $finding)
        }
        if ($changed) {
            # Validate XML before committing; roll back if the file no longer parses
            try { [xml]$null = $updated } catch { throw "updated XML failed to parse: $($_.Exception.Message)" }
            [IO.File]::WriteAllText($FilePath, $updated)
        }
    }
    catch {
        Write-NrLog ("ASP.NET key XML write failed for {0}: {1}. Rolling back." -f $FilePath, $_.Exception.Message) 'ERROR'
        if ($null -ne $original) {
            try { [IO.File]::WriteAllText($FilePath, $original) } catch {
                try { Copy-Item -LiteralPath $backupPath -Destination $FilePath -Force } catch { }
            }
        }
        else {
            try { Copy-Item -LiteralPath $backupPath -Destination $FilePath -Force } catch { }
        }
        $results += [pscustomobject]@{
            Type = 'StaticMachineKey'; Path = $FilePath; Action = 'error-rolled-back'
            Validation = '-'; Decryption = '-'; Fingerprint = '-'
        }
    }
    return $results
}

function Convert-NrMachineKeyFileToAutoGen {
    param([string]$FilePath, [string]$BackupFolder, $Findings)
    $results = @()
    $leaf = [IO.Path]::GetFileName($FilePath)
    $stamp = Get-NrSha256Fingerprint -Material $FilePath -HexChars 8
    $backupPath = Join-Path $BackupFolder ("{0}.{1}.autogen.bak" -f $leaf, $stamp)
    try { Copy-Item -LiteralPath $FilePath -Destination $backupPath -Force }
    catch {
        Write-NrLog ("ASP.NET key skip: backup failed for {0}: {1}" -f $FilePath, $_.Exception.Message) 'WARN'
        foreach ($f in $Findings) {
            $skip = $f | Select-Object *; $skip.Action = 'skip-backup-failed'
            $results += $skip
        }
        return $results
    }
    $original = [IO.File]::ReadAllText($FilePath)
    try {
        $updated = [regex]::Replace($original, '(?is)<\s*machineKey\b[^>]*/?>', {
                param($m)
                if ($m.Value -match '(?i)configSource=|\bfile\s*=|configProtectionProvider=') { return $m.Value }
                return '<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="HMACSHA256" decryption="AES" />'
            })
        [xml]$null = $updated
        [IO.File]::WriteAllText($FilePath, $updated)
        foreach ($f in $Findings) {
            $finding = [pscustomobject]@{
                Type = 'StaticMachineKey'; Path = $FilePath; Action = 'converted-to-autogen'
                Validation = 'HMACSHA256'; Decryption = 'AES'
                Fingerprint = (Get-NrSha256Fingerprint -Material ($FilePath + '|AutoGenerate,IsolateApps'))
                HasStaticKeys = $false
            }
            $results += $finding
            Write-NrLog (Format-NrAspKeyFinding $finding)
        }
    }
    catch {
        Write-NrLog ("ASP.NET ConvertToAutoGen failed for {0}: {1}. Rolling back." -f $FilePath, $_.Exception.Message) 'ERROR'
        try { [IO.File]::WriteAllText($FilePath, $original) } catch {
            try { Copy-Item -LiteralPath $backupPath -Destination $FilePath -Force } catch { }
        }
        $results += [pscustomobject]@{
            Type = 'StaticMachineKey'; Path = $FilePath; Action = 'error-rolled-back'
            Validation = '-'; Decryption = '-'; Fingerprint = '-'
        }
    }
    return $results
}

function Invoke-NrStaticMachineKeyRotation {
    param([string]$BackupFolder, [switch]$ConvertToAutoGen)
    $results = @()
    $files = @($(Get-NrDotNetConfigPaths) + $(Get-NrIisSiteWebConfigPaths) | Select-Object -Unique)
    foreach ($file in $files) {
        $results += @(Update-NrMachineKeyXmlFile -FilePath $file -BackupFolder $BackupFolder -ConvertToAutoGen:$ConvertToAutoGen)
    }
    return $results
}

function Get-NrAspKeyRoleGuidance {
    param([string[]]$Reasons)
    $lines = @()
    foreach ($r in @($Reasons)) {
        if ($r -match 'SharePoint') {
            $lines += 'SharePoint: do not use this script to rotate farm keys. On each farm node run Set-SPMachineKey then Update-SPMachineKey -WebApplication <site>, then iisreset on all farm nodes. Compare short SHA-256 fingerprints across nodes.'
        }
        elseif ($r -match 'Exchange') {
            $lines += 'Exchange SE CU15: key rotation via this script only covers the ECP pool at best. Install CU1 (KB5086984) for full coverage, then coordinate machineKey/AutoGen rotation with Exchange guidance.'
        }
        elseif ($r -match 'Cluster|NLB|ARR|Shared Configuration|failover') {
            $lines += 'Multi-node farm (NLB / ARR / IIS Shared Configuration / cluster): do not rotate per node. Coordinate a shared key rotation across all nodes and compare short SHA-256 fingerprints before recycling.'
        }
        elseif ($r -match 'RDS|RD Web|RDMS|TSGateway') {
            $lines += 'RD Web Access: single-server RD Web rotation is safe with -IgnoreRds (signs active users out only). Multi-node RDS farms must coordinate shared keys like any other farm - do not rotate one node alone.'
        }
        else {
            $lines += ("Next step required before automatic rotation: {0}" -f $r)
        }
    }
    if (-not $lines.Count) {
        $lines += 'Standalone single-server IIS: rotation is supported. Single-server RD Web Access is safe with -IgnoreRds (signs users out).'
    }
    return $lines
}

function Test-NrIisFarmTopology {
    # Detect multi-node farms: NLB, ARR, IIS Shared Configuration.
    $hits = @()
    try {
        if (Get-Service -Name 'WLBS' -ErrorAction SilentlyContinue) { $hits += 'NLB (WLBS) service detected' }
    } catch { }
    try {
        $arr = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\IIS Extensions\Application Request Routing' -ErrorAction SilentlyContinue
        if ($arr) { $hits += 'IIS Application Request Routing (ARR) detected' }
    } catch { }
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $appHost) {
        try {
            $raw = Get-Content -LiteralPath $appHost -Raw -ErrorAction Stop
            if ($raw -match '(?i)sharedConfig|enableSharedConfig\s*=\s*"true"') {
                $hits += 'IIS Shared Configuration enabled'
            }
        } catch { }
    }
    try {
        $sc = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\InetStp\ConfigurationRedirect' -ErrorAction SilentlyContinue
        if ($sc) { $hits += 'IIS configuration redirect / shared config registry present' }
    } catch { }
    return $hits
}

function Invoke-NrIisAppPoolRecycle {
    $recycled = 0
    $appcmd = Join-Path $env:windir 'System32\inetsrv\appcmd.exe'
    if (-not (Test-Path -LiteralPath $appcmd)) {
        Write-NrLog 'ASP.NET keys: appcmd.exe not found; skip app-pool recycle.' 'WARN'
        return 0
    }
    try {
        $list = & $appcmd list apppool /text:name 2>$null
        foreach ($name in @($list | Where-Object { $_ -and $_.Trim() })) {
            $n = $name.Trim()
            & $appcmd recycle apppool /apppool.name:"$n" 2>$null | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $recycled++
                Write-NrLog ("ASP.NET keys: recycled app pool '{0}'" -f $n)
            }
            else {
                Write-NrLog ("ASP.NET keys: recycle failed for app pool '{0}' (exit {1})" -f $n, $LASTEXITCODE) 'WARN'
            }
        }
    }
    catch {
        Write-NrLog ("ASP.NET keys: app-pool recycle error: {0}" -f $_.Exception.Message) 'WARN'
    }
    return $recycled
}

function Invoke-NrAspKeyAudit {
    $inventory = @(Get-NrAspKeyInventory)
    foreach ($item in $inventory) {
        # Strip any hex key fields before logging
        $safe = [pscustomobject]@{
            Type = $item.Type; Path = $item.Path; Action = $(if ($item.Action) { $item.Action } else { 'audited' })
            Validation = $item.Validation; Decryption = $item.Decryption; Fingerprint = $item.Fingerprint
        }
        Write-NrLog (Format-NrAspKeyFinding $safe)
    }
    if ($inventory.Count -eq 0) {
        Write-NrLog 'ASP.NET keys: no AutoGenKeys registry entries or machineKey elements found.'
    }
    return [pscustomobject]@{
        Count = $inventory.Count
        Findings = $inventory
        Summary = ("audited {0}" -f $inventory.Count)
    }
}

function Invoke-NrAspKeyRotation {
    param(
        [switch]$IgnoreExchange,
        [switch]$IgnoreRds,
        [switch]$IgnoreCluster,
        [switch]$IgnoreSharePoint,
        [switch]$RecycleAppPools,
        [switch]$ConvertToAutoGen
    )
    if ($script:NrStrongCompromise) {
        Write-NrLog 'ASP.NET key rotation BLOCKED: strong compromise indicators were found. Patching does not invalidate stolen keys; key rotation does not remove webshells or persistence. ISOLATE AND REBUILD.' 'ERROR'
        return [pscustomobject]@{
            Rotated = 0; Skipped = $true; Reasons = @('strong compromise indicators')
            Summary = 'blocked (ISOLATE AND REBUILD - strong IOCs)'
            Results = @(); BackupFolder = $null; RecycledPools = 0
        }
    }
    $reasons = @(Test-NrExcludedRole -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint)
    $farmHits = @(Test-NrIisFarmTopology)
    if ($farmHits.Count -and -not $IgnoreCluster) {
        foreach ($h in $farmHits) { $reasons += $h }
    }
    $reasons = @($reasons | Select-Object -Unique)
    if ($reasons.Count -gt 0) {
        foreach ($r in $reasons) {
            Write-NrLog ("ASP.NET key rotation skipped: {0}" -f $r) 'WARN'
        }
        foreach ($g in @(Get-NrAspKeyRoleGuidance -Reasons $reasons)) {
            Write-NrLog ("ASP.NET key next steps: {0}" -f $g) 'WARN'
        }
        return [pscustomobject]@{
            Rotated = 0; Skipped = $true; Reasons = $reasons
            Summary = ('skipped ({0})' -f ($reasons -join '; '))
            Results = @()
            BackupFolder = $null
            RecycledPools = 0
            Guidance = @(Get-NrAspKeyRoleGuidance -Reasons $reasons)
        }
    }

    if ($ConvertToAutoGen) {
        Write-NrLog 'WARNING: -ConvertExplicitKeysToAutoGen replaces explicit machineKey secrets with AutoGenerate,IsolateApps (takes secrets off disk against iis2bleed). Users will be signed out; forms-auth tickets / ViewState / encrypted data using the old keys become unreadable.' 'WARN'
    }

    $backup = New-NrAspKeyBackupFolder
    Write-NrLog ("ASP.NET key backups: {0}" -f $backup)
    $results = @()
    $results += @(Invoke-NrAutoGenKeyRotation -BackupFolder $backup)
    $results += @(Invoke-NrStaticMachineKeyRotation -BackupFolder $backup -ConvertToAutoGen:$ConvertToAutoGen)
    $rotated = @($results | Where-Object { $_.Action -in @('rotated', 'converted-to-autogen') }).Count
    # Always recycle app pools after rotation in both AspKeysOnly and combined modes so old keys
    # do not stay live in w3wp.exe.
    $recycled = 0
    if ($rotated -gt 0) {
        $recycled = Invoke-NrIisAppPoolRecycle
    }
    elseif ($RecycleAppPools) {
        $recycled = Invoke-NrIisAppPoolRecycle
    }
    return [pscustomobject]@{
        Rotated = $rotated
        Skipped = $false
        Reasons = @()
        Summary = ("rotated {0}; backup {1}" -f $rotated, $backup)
        Results = $results
        BackupFolder = $backup
        RecycledPools = $recycled
        Guidance = @()
    }
}

function Test-NrEnterSingleInstance {
    # Mutex so ScreenConnect timeouts/re-runs do not spawn concurrent installs.
    try {
        $created = $false
        $m = New-Object System.Threading.Mutex($true, $script:NrSingleInstanceName, [ref]$created)
        if (-not $created) {
            try { $m.Dispose() } catch { }
            return [pscustomobject]@{ Acquired = $false; Status = 'ALREADY_RUNNING' }
        }
        $script:NrMutex = $m
        return [pscustomobject]@{ Acquired = $true; Status = 'OK' }
    }
    catch {
        Write-NrLog ("Single-instance mutex warning: {0}" -f $_.Exception.Message) 'WARN'
        return [pscustomobject]@{ Acquired = $true; Status = 'MUTEX_ERROR_CONTINUE' }
    }
}

function Release-NrSingleInstance {
    if ($script:NrMutex) {
        try { $script:NrMutex.ReleaseMutex() } catch { }
        try { $script:NrMutex.Dispose() } catch { }
        $script:NrMutex = $null
    }
}

function Test-NrFreeDiskSpaceForCu {
    # ~6 GB Server 2016/2019, 5 GB 2022, 10 GB 2025 before downloading/installing CUs.
    param($Os)
    $needGb = 6.0
    if ($Os.Build -ge 26100 -and $Os.IsServer) { $needGb = 10.0 }
    elseif ($Os.Build -eq 20348) { $needGb = 5.0 }
    elseif ($Os.Build -in 17763, 14393) { $needGb = 6.0 }
    else { $needGb = 6.0 }
    $needBytes = [int64]($needGb * 1GB)
    try {
        $drive = (Get-Item -LiteralPath $env:SystemDrive).PSDrive
        if (-not $drive) {
            $letter = $env:SystemDrive.TrimEnd('\', ':')
            $drive = Get-PSDrive -Name $letter -ErrorAction Stop
        }
        $free = [int64]$drive.Free
        if ($free -lt $needBytes) {
            $freeGb = [math]::Round($free / 1GB, 2)
            return [pscustomobject]@{
                Ok = $false
                NeedGb = $needGb
                FreeGb = $freeGb
                Message = ("Insufficient free space on {0}: {1} GB free, need ~{2} GB for cumulative updates." -f $env:SystemDrive, $freeGb, $needGb)
            }
        }
        return [pscustomobject]@{ Ok = $true; NeedGb = $needGb; FreeGb = [math]::Round($free / 1GB, 2); Message = 'ok' }
    }
    catch {
        Write-NrLog ("Disk-space preflight warning: {0}" -f $_.Exception.Message) 'WARN'
        return [pscustomobject]@{ Ok = $true; NeedGb = $needGb; FreeGb = -1; Message = 'could not measure; continuing' }
    }
}

function Test-NrServer2016Ssu {
    # Server 2016 servicing stack KB5134638 before KB5134786 when missing.
    param($Os, $Record)
    if ([int]$Os.Build -ne 14393) {
        return [pscustomobject]@{ Needed = $false; Installed = $true; Kb = '5134638' }
    }
    $installed = $Record.Kbs.Contains('5134638')
    return [pscustomobject]@{ Needed = (-not $installed); Installed = $installed; Kb = '5134638' }
}

function Install-NrCatalogKbSimple {
    param([string]$Kb, $Os)
    Write-NrLog ("Installing prerequisite KB{0} from Microsoft Update Catalog..." -f $Kb)
    try {
        $res = Install-NrCatalogFix -Kb $Kb -Os $Os -FallbackUrl $null
        return $res
    }
    catch {
        Write-NrLog ("SSU/catalog install of KB{0} failed: {1}" -f $Kb, $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{ Completed = $false; Failed = $true; Installed = $false; RebootRequired = $false }
    }
}

function Get-NrTempAspNetRoots {
    $roots = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($leaf in @('Microsoft.NET\Framework', 'Microsoft.NET\Framework64')) {
        $fx = Join-Path $env:windir $leaf
        if (-not (Test-Path -LiteralPath $fx)) { continue }
        Get-ChildItem -LiteralPath $fx -Directory -Filter 'v*' -ErrorAction SilentlyContinue | ForEach-Object {
            $t = Join-Path $_.FullName 'Temporary ASP.NET Files'
            if (Test-Path -LiteralPath $t) { [void]$roots.Add($t) }
        }
    }
    # Honor custom compilation/@tempDirectory from site/app web.config and root configs
    foreach ($cfg in @($(Get-NrDotNetConfigPaths) + $(Get-NrIisSiteWebConfigPaths) | Select-Object -Unique)) {
        try {
            $raw = Get-Content -LiteralPath $cfg -Raw -ErrorAction Stop
            foreach ($m in [regex]::Matches($raw, '(?i)tempDirectory\s*=\s*"([^"]+)"')) {
                $expanded = [Environment]::ExpandEnvironmentVariables($m.Groups[1].Value)
                if ($expanded -and (Test-Path -LiteralPath $expanded)) { [void]$roots.Add($expanded) }
            }
        } catch { }
    }
    return @($roots)
}

function Test-NrCompiledAspNetMarkers {
    param([string]$Path)
    try {
        # Binary-ish files: read as bytes and scan ASCII/UTF8 string windows
        $bytes = [IO.File]::ReadAllBytes($Path)
        if ($bytes.Length -gt 8MB) { $bytes = $bytes[0..([Math]::Min($bytes.Length, 8MB) - 1)] }
        $text = [Text.Encoding]::UTF8.GetString($bytes)
    } catch { return @() }
    $hits = @()
    if ($text -match '#ExternalSource') { $hits += '#ExternalSource' }
    if ($text.Contains([char]0x2028) -or $text.Contains([char]0x2029)) { $hits += 'U+2028/U+2029' }
    if ($text -match '(?i)Shared\s+Sub\s+New' -and $text -match '(?i)HttpContext\.Current\.Response') {
        $hits += 'Shared Sub New + HttpContext.Current.Response'
    }
    return $hits
}

function Save-NrForensicArtifacts {
    param([string]$Folder)
    $copied = 0
    $markerHits = 0
    $aspDir = Join-Path $Folder 'TemporaryAspNet'
    $logDir = Join-Path $Folder 'IisLogs'
    $httpErrDir = Join-Path $Folder 'HttpErr'
    New-Item -ItemType Directory -Path $aspDir -Force | Out-Null
    New-Item -ItemType Directory -Path $logDir -Force | Out-Null
    New-Item -ItemType Directory -Path $httpErrDir -Force | Out-Null

    foreach ($root in @(Get-NrTempAspNetRoots)) {
        try {
            $files = @(Get-ChildItem -LiteralPath $root -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -eq '.compiled' -or $_.Name -like 'App_Web_*.dll' })
            foreach ($f in $files) {
                $markers = @(Test-NrCompiledAspNetMarkers -Path $f.FullName)
                if ($markers.Count -eq 0 -and $f.Extension -ne '.compiled') { continue }
                $rel = $f.FullName.Substring($root.Length).TrimStart('\')
                $dest = Join-Path $aspDir $rel
                $destParent = Split-Path $dest -Parent
                if (-not (Test-Path -LiteralPath $destParent)) { New-Item -ItemType Directory -Path $destParent -Force | Out-Null }
                try {
                    Copy-Item -LiteralPath $f.FullName -Destination $dest -Force -ErrorAction Stop
                    $copied++
                    if ($markers.Count) {
                        $markerHits++
                        Write-NrLog ("Evidence marker in {0}: {1}" -f $f.FullName, ($markers -join ', ')) 'WARN'
                    }
                } catch { }
            }
        } catch { }
    }

    $iis = Get-NrIisState
    foreach ($dir in @($iis.LogDirs)) {
        if (-not (Test-Path -LiteralPath $dir)) { continue }
        $recent = @(Get-ChildItem -LiteralPath $dir -Recurse -Filter '*.log' -File -ErrorAction SilentlyContinue |
            Where-Object { $_.LastWriteTime -gt (Get-Date).AddDays(-14) } | Select-Object -First 30)
        foreach ($f in $recent) {
            try {
                $dest = Join-Path $logDir ($f.Directory.Name + '_' + $f.Name)
                Copy-Item -LiteralPath $f.FullName -Destination $dest -Force
                $copied++
            } catch { }
        }
    }
    $httpErr = Join-Path $env:windir 'System32\LogFiles\HTTPERR'
    if (Test-Path -LiteralPath $httpErr) {
        foreach ($f in @(Get-ChildItem -LiteralPath $httpErr -Filter '*.log' -File -ErrorAction SilentlyContinue | Select-Object -First 20)) {
            try {
                Copy-Item -LiteralPath $f.FullName -Destination (Join-Path $httpErrDir $f.Name) -Force
                $copied++
            } catch { }
        }
    }
    return [pscustomobject]@{ Copied = $copied; MarkerHits = $markerHits }
}

function Invoke-NrCompromisePreflight {
    # On IIS hosts: run compromise check before patching/rebooting. Preserve forensic artifacts
    # when indicators hit (and always when -SaveEvidence). Strong IOCs block reboot + key rotation.
    param([switch]$ForceEvidence, [string]$ExistingFolder)
    $result = [pscustomobject]@{
        Ran = $false
        ExitCode = $null
        StrongIndicators = $false
        EvidenceFolder = $null
        Summary = 'not run'
    }
    $folder = $ExistingFolder
    if (-not $folder) {
        $folder = Join-Path $WorkDir ("Evidence-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        New-NrAclLockedFolder -Folder $folder | Out-Null
    }
    $result.EvidenceFolder = $folder
    Write-NrLog ("Compromise preflight: running Check-NemesIIS into {0}" -f $folder)
    $code = 0
    try {
        $text = Get-NrRepoScript 'NemesIIS/Check-NemesIIS.ps1'
        $null = & ([scriptblock]::Create($text)) -ReportFolder $folder -NoPause -NoExit -CalledFromRepair
        $code = [int]$LASTEXITCODE
    }
    catch {
        Write-NrLog ("Compromise preflight failed: {0}" -f $_.Exception.Message) 'WARN'
        $result.Summary = 'check failed'
        return $result
    }
    $result.Ran = $true
    $result.ExitCode = $code
    $strong = ($code -eq 1)
    # Elevate to strong when compiled markers / persistence-like findings exist in report
    try {
        $csv = Get-ChildItem -LiteralPath $folder -Filter 'NemesIIS-*.csv' -File -ErrorAction SilentlyContinue |
            Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($csv) {
            $rows = @(Import-Csv -LiteralPath $csv.FullName -ErrorAction SilentlyContinue)
            $strongNames = @(
                'persistence', 'file IOC', 'file IOCs', 'compiled ASP.NET', 'WEB~1.CON',
                'WinHost', 'netsvc', 'o_', 'webshell', 'aspnet_webadmin', 'iis2bleed pattern'
            )
            foreach ($row in $rows) {
                if ($row.Status -ne 'REVIEW') { continue }
                $blob = ('{0} {1} {2}' -f $row.Check, $row.Type, $row.Detail)
                foreach ($n in $strongNames) {
                    if ($blob -match [regex]::Escape($n) -or $blob -match $n) { $strong = $true; break }
                }
            }
        }
    } catch { }

    if ($ForceEvidence -or $strong -or $code -eq 1) {
        Write-NrLog 'Preserving high-signal forensic artifacts (Temporary ASP.NET Files, IIS/HTTPERR logs)...'
        $art = Save-NrForensicArtifacts -Folder $folder
        Write-NrLog ("Forensic artifacts copied={0} markerHits={1}" -f $art.Copied, $art.MarkerHits)
        if ($art.MarkerHits -gt 0) { $strong = $true }
    }

    $result.StrongIndicators = [bool]$strong
    if ($strong) {
        $script:NrStrongCompromise = $true
        Write-Host ''
        Write-Host '********************************************************************************' -ForegroundColor Red
        Write-Host ' ISOLATE AND REBUILD' -ForegroundColor Red
        Write-Host ' Strong NemesIIS compromise indicators were found.' -ForegroundColor Red
        Write-Host ' Patching does NOT invalidate stolen machine keys.' -ForegroundColor Red
        Write-Host ' Key rotation does NOT remove webshells or persistence.' -ForegroundColor Red
        Write-Host ' Automatic reboot and key rotation are BLOCKED for this run.' -ForegroundColor Red
        Write-Host '********************************************************************************' -ForegroundColor Red
        Write-Host ''
        Write-NrLog 'ISOLATE AND REBUILD - strong compromise indicators; auto-reboot and key rotation skipped.' 'ERROR'
        $result.Summary = 'STRONG_IOC (ISOLATE AND REBUILD)'
    }
    elseif ($code -eq 2) { $result.Summary = 'INCOMPLETE' }
    elseif ($code -eq 0) { $result.Summary = 'NO_EVIDENCE_FOUND' }
    else { $result.Summary = "REVIEW (exit $code)" }
    $script:NrCompromiseSummary = $result.Summary
    return $result
}

function Save-NrEvidence {
    $folder = Join-Path $WorkDir ("Evidence-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    New-NrAclLockedFolder -Folder $folder | Out-Null
    Write-NrLog "Saving evidence to $folder"
    $items = [ordered]@{
        'processes.csv'          = { param($f) Get-CimInstance Win32_Process | Select-Object ProcessId, ParentProcessId, Name, CreationDate, ExecutablePath, CommandLine | Export-Csv -LiteralPath $f -NoTypeInformation }
        'netstat.txt'            = { param($f) & netstat.exe -ano | Out-File -LiteralPath $f -Encoding utf8 }
        'sessions.txt'           = { param($f) & quser.exe 2>&1 | Out-File -LiteralPath $f -Encoding utf8 }
        'services.csv'           = { param($f) Get-CimInstance Win32_Service | Select-Object Name, DisplayName, State, StartMode, StartName, PathName | Export-Csv -LiteralPath $f -NoTypeInformation }
        'tasks.csv'              = { param($f) & schtasks.exe /query /fo csv /v | Out-File -LiteralPath $f -Encoding utf8 }
        'dnscache.txt'           = { param($f) & ipconfig.exe /displaydns | Out-File -LiteralPath $f -Encoding utf8 }
        'local-admins.txt'       = { param($f) & net.exe localgroup administrators | Out-File -LiteralPath $f -Encoding utf8 }
        'applicationHost.config' = { param($f) $src = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'; if (Test-Path -LiteralPath $src) { Copy-Item -LiteralPath $src -Destination $f } }
        'Security.evtx'          = { param($f) & wevtutil.exe epl Security $f }
        'System.evtx'            = { param($f) & wevtutil.exe epl System $f }
        'Application.evtx'       = { param($f) & wevtutil.exe epl Application $f }
        'PowerShell.evtx'        = { param($f) & wevtutil.exe epl 'Microsoft-Windows-PowerShell/Operational' $f }
    }
    foreach ($name in $items.Keys) {
        try { & $items[$name] (Join-Path $folder $name) }
        catch { Write-NrLog ("Evidence: could not save {0}: {1}" -f $name, $_.Exception.Message) 'WARN' -Verbose }
    }
    $null = Invoke-NrCompromisePreflight -ForceEvidence -ExistingFolder $folder
    Write-NrLog "Evidence saved to $folder"
    return $folder
}

function Get-NrHttp2MitigateState {
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    $state = [ordered]@{ EnableHttp2Tls = $null; EnableHttp2Cleartext = $null; EnableHttp3 = $null }
    try {
        $p = Get-ItemProperty -LiteralPath $path -ErrorAction Stop
        foreach ($k in @($state.Keys)) {
            try { $state[$k] = $p.$k } catch { }
        }
    } catch { }
    return [pscustomobject]$state
}

function Invoke-NrInterimMitigate {
    # Opt-in CVE-2026-145705 (iis2bleed) interim mitigation.
    if ($CheckOnly) {
        $cur = Get-NrHttp2MitigateState
        Write-NrLog ("InterimMitigate CheckOnly: EnableHttp2Tls={0} EnableHttp2Cleartext={1} EnableHttp3={2}" -f $cur.EnableHttp2Tls, $cur.EnableHttp2Cleartext, $cur.EnableHttp3)
        Write-NrLog 'Would set EnableHttp2Tls=0, EnableHttp2Cleartext=0, EnableHttp3=0 (not applied in CheckOnly).'
        return [pscustomobject]@{ Applied = $false; Summary = 'CheckOnly (not applied)' }
    }
    $path = 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters'
    try {
        if (-not (Test-Path -LiteralPath $path)) { New-Item -Path $path -Force | Out-Null }
        New-ItemProperty -LiteralPath $path -Name 'EnableHttp2Tls' -PropertyType DWord -Value 0 -Force | Out-Null
        New-ItemProperty -LiteralPath $path -Name 'EnableHttp2Cleartext' -PropertyType DWord -Value 0 -Force | Out-Null
        New-ItemProperty -LiteralPath $path -Name 'EnableHttp3' -PropertyType DWord -Value 0 -Force | Out-Null
    }
    catch {
        Write-NrLog ("InterimMitigate failed: {0}" -f $_.Exception.Message) 'ERROR'
        return [pscustomobject]@{ Applied = $false; Summary = 'failed' }
    }
    Write-NrLog 'InterimMitigate applied: EnableHttp2Tls=0, EnableHttp2Cleartext=0, EnableHttp3=0' 'WARN'
    Write-NrLog 'CAVEATS: machine-wide; breaks gRPC over HTTP/2; requires reboot or http.sys restart to take effect. Verify with: curl --http2 -I https://<host>/  (should negotiate HTTP/1.1).' 'WARN'
    return [pscustomobject]@{ Applied = $true; Summary = 'HTTP/2+3 disabled (reboot/http.sys restart needed)' }
}

function Get-NrExposureTriage {
    # Read-only exposure triage - never auto-modify.
    $notes = @()
    $appHost = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (-not (Test-Path -LiteralPath $appHost)) {
        return [pscustomobject]@{ Notes = @('IIS not present'); HasIis = $false }
    }
    try {
        [xml]$xml = Get-Content -LiteralPath $appHost -Raw
        $apps = @($xml.SelectNodes('//sites/site/application'))
        if ($apps.Count -eq 0) {
            $notes += 'IIS installed with no site applications - W3SVC can be stopped if unused.'
        }
        foreach ($pool in @($xml.SelectNodes('//applicationPools/add'))) {
            $pm = $pool.SelectSingleNode('processModel')
            if ($pm -and [string]$pm.GetAttribute('identityType') -eq 'LocalSystem') {
                $notes += ("App pool '{0}' runs as LocalSystem (review)." -f $pool.GetAttribute('name'))
            }
        }
    } catch { }

    foreach ($wc in @(Get-NrIisSiteWebConfigPaths)) {
        try {
            $raw = Get-Content -LiteralPath $wc -Raw -ErrorAction Stop
            if ($raw -match '(?i)targetFramework\s*=\s*"([0-9.]+)"') {
                $tf = $Matches[1]
                try {
                    if ([version]$tf -lt [version]'4.6.2') {
                        $notes += ("httpRuntime/@targetFramework={0} below 4.6.2 in {1}" -f $tf, $wc)
                    }
                } catch { }
            }
            if ($raw -match '(?i)maxUrlLength\s*=\s*"(\d+)"') {
                $mul = [int]$Matches[1]
                if ($mul -gt 4096) {
                    $notes += ("Raised maxUrlLength={0} in {1}" -f $mul, $wc)
                }
            }
        } catch { }
    }
    return [pscustomobject]@{ Notes = $notes; HasIis = $true }
}

function Get-NrIis2BleedSummary {
    param($Os)
    if ([int]$Os.Build -eq 14393) {
        return 'CVE-2026-145705 (iis2bleed): Server 2016 not affected'
    }
    $record = Get-NrUpdateRecord
    $covered = $false
    if ($record.LatestCuMonth -and $record.LatestCuMonth -ge '2026-12') { $covered = $true }
    foreach ($kb in @('5143580', '5143584', '5143582', '5143579', '5143578', '5143583', '5137282', '5137287', '5137284')) {
        if ($record.Kbs.Contains($kb)) { $covered = $true; break }
    }
    $http = Get-NrHttp2MitigateState
    $httpNote = ("EnableHttp2Tls={0};EnableHttp2Cleartext={1};EnableHttp3={2}" -f $http.EnableHttp2Tls, $http.EnableHttp2Cleartext, $http.EnableHttp3)
    if ($covered) {
        return ("CVE-2026-145705 (iis2bleed): covered by Dec 2026 CU ({0})" -f $httpNote)
    }
    return ("CVE-2026-145705 (iis2bleed): NOT confirmed patched - install Dec 8/10 cumulative update ({0})" -f $httpNote)
}

function Test-NrSystemWebDllFloors {
    # Mirror DotNetUpdate floors for summary / NEEDS_REVIEW when WU and file versions disagree.
    param($Os)
    $release = 0
    try { $release = [int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction Stop).Release } catch { }
    $net35 = $false
    try { $net35 = ([int](Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction Stop).Install -eq 1) } catch { }
    $fw = if ($release -ge 533320) { '481' } elseif ($release -ge 528040) { '48' } elseif ($release -ge 461808) { '472' } elseif ($release -gt 0) { 'older' } else { $null }
    $minV4 = $null
    if ($fw -eq '481') {
        $minV4 = if ([int]$Os.Build -eq 26300) { [version]'4.8.10011.0' } else { [version]'4.8.9366.0' }
    }
    elseif ($fw -eq '48') { $minV4 = [version]'4.8.4813.0' }
    elseif ($fw -in @('472', 'older')) { $minV4 = [version]'4.7.4152.0' }
    $minV2 = $null
    if ($net35) {
        if ([int]$Os.Build -eq 14393) { $minV2 = [version]'2.0.50727.8990' }
        elseif ([int]$Os.Build -eq 17763) { $minV2 = [version]'2.0.50727.9077' }
        else { $minV2 = [version]'2.0.50727.9192' }
    }
    $below = @()
    $checked = 0
    foreach ($leaf in @('Microsoft.NET\Framework', 'Microsoft.NET\Framework64')) {
        $root = Join-Path $env:windir $leaf
        if (-not (Test-Path -LiteralPath $root)) { continue }
        Get-ChildItem -LiteralPath $root -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'v*' } | ForEach-Object {
            $dll = Join-Path $_.FullName 'System.Web.dll'
            if (-not (Test-Path -LiteralPath $dll)) { return }
            try {
                $fvi = [Diagnostics.FileVersionInfo]::GetVersionInfo($dll)
                $ver = [version]('{0}.{1}.{2}.{3}' -f $fvi.FileMajorPart, $fvi.FileMinorPart, $fvi.FileBuildPart, $fvi.FilePrivatePart)
                $isV2 = ($_.Name -like 'v2.*' -or $ver.Major -eq 2)
                $min = if ($isV2) { $minV2 } else { $minV4 }
                if (-not $min) { return }
                $checked++
                if ($ver -lt $min) {
                    $below += [pscustomobject]@{ Path = $dll; FileVersion = $ver.ToString(); Minimum = $min.ToString() }
                    Write-NrLog ("System.Web.dll BELOW floor: {0} file={1} min={2}" -f $dll, $ver, $min) 'WARN'
                }
                else {
                    Write-NrLog ("System.Web.dll OK: {0} file={1} min={2}" -f $dll, $ver, $min)
                }
            } catch { }
        }
    }
    # GAC copies
    foreach ($gacLeaf in @('Microsoft.NET\assembly', 'assembly')) {
        $gacRoot = Join-Path $env:windir $gacLeaf
        if (-not (Test-Path -LiteralPath $gacRoot)) { continue }
        Get-ChildItem -LiteralPath $gacRoot -Directory -ErrorAction SilentlyContinue | Where-Object { $_.Name -like 'GAC*' } | ForEach-Object {
            $sw = Join-Path $_.FullName 'System.Web'
            if (-not (Test-Path -LiteralPath $sw)) { return }
            Get-ChildItem -LiteralPath $sw -Recurse -Filter 'System.Web.dll' -File -ErrorAction SilentlyContinue | ForEach-Object {
                try {
                    $fvi = [Diagnostics.FileVersionInfo]::GetVersionInfo($_.FullName)
                    $ver = [version]('{0}.{1}.{2}.{3}' -f $fvi.FileMajorPart, $fvi.FileMinorPart, $fvi.FileBuildPart, $fvi.FilePrivatePart)
                    $isV2 = ($ver.Major -eq 2)
                    $min = if ($isV2) { $minV2 } else { $minV4 }
                    if (-not $min) { return }
                    $checked++
                    if ($ver -lt $min) {
                        $below += [pscustomobject]@{ Path = $_.FullName; FileVersion = $ver.ToString(); Minimum = $min.ToString() }
                    }
                } catch { }
            }
        }
    }
    $staleW3 = @(Get-NrStaleW3wpBeforeSystemWeb)
    foreach ($s in $staleW3) {
        Write-NrLog ("w3wp.exe PID {0} started {1:o} before System.Web.dll write - restart/recycle needed." -f $s.ProcessId, $s.StartTime) 'WARN'
    }
    return [pscustomobject]@{
        Checked = $checked
        BelowFloor = $below
        StaleW3wp = $staleW3
        NeedsReview = ($below.Count -gt 0)
    }
}

# --------------------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------------------
# Initialize logging
$logFolder = Join-Path $env:ProgramData 'NemesIIS-Repair\Logs'
$logPath = Initialize-NrLog -LogFolder $logFolder
if ($logPath) {
    Write-Host "Full log: $logPath"
} else {
    Write-Host "Warning: Could not create log file. Continuing without file logging."
}

$lock = Test-NrEnterSingleInstance
if (-not $lock.Acquired) {
    Write-NrLog 'RESULT: ALREADY_RUNNING - another NemesIIS repair instance holds the lock.' 'ERROR'
    Write-Host 'RESULT: ALREADY_RUNNING'
    Close-NrLog
    Complete-NemesIISRepair 1
    return
}
try {

$os = Get-NrOsState
Write-NrLog ("Repair-NemesIIS {0} on {1}" -f $ScriptVersion, $env:COMPUTERNAME)
Write-NrLog ("Computer: {0} | Role: {1} | Build: {2}.{3} | {4}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr, $os.Arch)
Write-NrLog ("{0} | CheckOnly={1} Reboot={2} SaveEvidence={3} AuditAspKeys={4} RotateAspKeys={5} AspKeysOnly={6} InterimMitigate={7} ConvertExplicitKeysToAutoGen={8}" -f `
    $os.Caption, $CheckOnly, $Reboot, $SaveEvidence, $AuditAspKeys, $RotateAspKeys, $AspKeysOnly, $InterimMitigate, $ConvertExplicitKeysToAutoGen)
if (-not (Test-Path -LiteralPath $WorkDir)) { New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null }

$iis = Get-NrIisState
Write-NrLog ("IIS installed={0} running={1} ASP.NET={2}" -f $iis.Installed, $iis.Running, $iis.AspNet)

# Read-only exposure triage (never auto-modify)
$triage = Get-NrExposureTriage
foreach ($n in @($triage.Notes)) { Write-NrLog ("Exposure triage: {0}" -f $n) 'WARN' }

$iis2bleedSummary = Get-NrIis2BleedSummary -Os $os
Write-NrLog $iis2bleedSummary

# -CheckOnly with IIS present always includes a read-only ASP.NET key audit
if ($CheckOnly -and $iis.Installed) { $AuditAspKeys = $true }

if ($AspKeysOnly -and -not ($AuditAspKeys -or $RotateAspKeys -or $ConvertExplicitKeysToAutoGen)) {
    Write-NrLog '-AspKeysOnly requires -AuditAspKeys and/or -RotateAspKeys (or the *Only convenience switches) or -ConvertExplicitKeysToAutoGen.' 'ERROR'
    Close-NrLog
    Release-NrSingleInstance
    Complete-NemesIISRepair 1
    return
}
if ($ConvertExplicitKeysToAutoGen) { $RotateAspKeys = $true }

# Use role-appropriate wording for NoIIS case (fix issue #3)
$noIisDetail = if ($os.Role -eq 'Workstation') { 'workstation, IIS is not installed' } else { 'IIS is not installed' }
$exposure = [pscustomobject]@{ Result = 'NoIIS'; Detail = $noIisDetail }
if ($iis.Installed) {
    if ($PublicFacing) { $exposure = [pscustomobject]@{ Result = 'Public'; Detail = 'Set by -PublicFacing.' } }
    elseif ($Internal) { $exposure = [pscustomobject]@{ Result = 'Internal'; Detail = 'Set by -Internal.' } }
    elseif ($Reboot -and -not $AspKeysOnly) {
        Write-NrLog "Reading IIS logs from the last $PublicLogDays days for public client addresses..."
        $exposure = Find-NrPublicClient -LogDirs $iis.LogDirs
    }
    else { $exposure = [pscustomobject]@{ Result = 'NotChecked'; Detail = $(if ($AspKeysOnly) { 'AspKeysOnly mode.' } else { 'Only checked with -Reboot.' }) } }
    Write-NrLog ("Public-facing: {0}. {1}" -f $exposure.Result, $exposure.Detail)
}

$aspKeysSummary = 'not run'
$aspKeysFailed = $false
$interimSummary = 'not run'
$dotnetNeedsReview = $false
$systemWebSummary = 'not checked'
$diskSkip = $false

if ($InterimMitigate) {
    Write-Host ''
    Write-NrLog 'Interim mitigate (CVE-2026-145705 / iis2bleed)'
    $im = Invoke-NrInterimMitigate
    $interimSummary = $im.Summary
}

# ---- Keys-only mode: skip WU / .NET patching and reboot scheduling ----
if ($AspKeysOnly) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog 'ASP.NET keys-only mode: skipping Windows Update / .NET patching and reboot scheduling.'
    Write-Host '================================================================================'
    if ($iis.Installed) {
        Write-NrLog 'Step: Compromise preflight / evidence (before key changes).'
        if ($SaveEvidence) { Save-NrEvidence }
        else { $null = Invoke-NrCompromisePreflight }
    }
    elseif ($SaveEvidence) {
        Save-NrEvidence
    }
    if ($AuditAspKeys) {
        Write-Host ''
        Write-NrLog 'ASP.NET keys: read-only audit'
        $audit = Invoke-NrAspKeyAudit
        $aspKeysSummary = $audit.Summary
    }
    if ($RotateAspKeys) {
        Write-Host ''
        Write-NrLog 'ASP.NET keys: rotation'
        $patchGate = Test-NrPatchesReadyForAspKeyRotation -OobStatus 'Active' -DotnetCode 0 -AspKeysOnlyMode:$true
        if (-not $patchGate.Ready) {
            Write-NrLog ("ASP.NET key rotation deferred: {0}" -f $patchGate.Reason) 'WARN'
            $aspKeysSummary = "rotation deferred ({0})" -f $patchGate.Reason
        }
        else {
            $rot = Invoke-NrAspKeyRotation -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds `
                -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint -RecycleAppPools `
                -ConvertToAutoGen:$ConvertExplicitKeysToAutoGen
            if ($rot.Skipped) {
                $aspKeysSummary = $rot.Summary
            }
            else {
                $aspKeysSummary = $rot.Summary
                if ($rot.RecycledPools -gt 0) {
                    $aspKeysSummary = "{0}; recycled {1} app pool(s)" -f $aspKeysSummary, $rot.RecycledPools
                }
                if (@($rot.Results | Where-Object { $_.Action -match 'error' }).Count -gt 0) { $aspKeysFailed = $true }
            }
        }
    }
    $finalCode = if ($aspKeysFailed -or $script:NrStrongCompromise) { 1 } else { 0 }
    Write-Host ''
    Write-Host '================================================================================'
    Write-Host 'SUMMARY'
    Write-Host '================================================================================'
    Write-Host ("{0} | {1} | Build {2}.{3}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr)
    Write-Host 'Windows Update: skipped (AspKeysOnly)'
    Write-Host 'CVE-2026-142748: skipped (AspKeysOnly)'
    Write-Host ("{0}" -f $iis2bleedSummary)
    Write-Host 'Restart: skipped (AspKeysOnly)'
    Write-Host ("Compromise: {0}" -f $script:NrCompromiseSummary)
    Write-Host ("ASP.NET Keys: {0}" -f $aspKeysSummary)
    Write-Host ("InterimMitigate: {0}" -f $interimSummary)
    Write-Host ("Exit code: {0} ({1})" -f $finalCode, $(if ($finalCode -eq 0) { 'ok' } else { 'error' }))
    $resultLine = ("RESULT: AspKeysOnly exit={0} keys={1} compromise={2}" -f $finalCode, $aspKeysSummary, $script:NrCompromiseSummary)
    Write-Host $resultLine
    if ($logPath) { Write-Host "Full log: $logPath" }
    Write-Host '================================================================================'
    Write-Host ''
    Close-NrLog
    Release-NrSingleInstance
    Complete-NemesIISRepair $finalCode
    return
}

# Compromise check BEFORE patching/rebooting on IIS hosts (always); full snapshot when -SaveEvidence
if ($iis.Installed -or $SaveEvidence) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog $(if ($SaveEvidence) {
        'Step 1/4: Saving evidence + compromise check (before patching). Missing patches shown here get installed next.'
    } else {
        'Step: Compromise preflight before patching (IIS present).'
    })
    Write-Host '================================================================================'
    if ($SaveEvidence) { Save-NrEvidence }
    else { $null = Invoke-NrCompromisePreflight }
}

$restartNeeded = $false
$priorRestartPending = Test-NrRestartPending
$failed = $false
$thisRunInstalledWithReboot = $false  # Track if THIS RUN installed something needing reboot (fix issue #2)
$oobKbInstalled = $false
$dotnetKbInstalled = $false
$installTimedOut = $false

# Compute step numbers (fix: (if ...) is invalid syntax, needs plain assignment)
$didPreflight = ($iis.Installed -or $SaveEvidence)
$stepTotal = if ($didPreflight) { 4 } else { 3 }
$stepOob = if ($didPreflight) { 2 } else { 1 }
$stepDotnet = if ($didPreflight) { 3 } else { 2 }
$stepRestart = if ($didPreflight) { 4 } else { 3 }

# Disk-space + Server 2016 SSU preflights before downloading/installing
$record = Get-NrUpdateRecord
if (-not $CheckOnly) {
    $disk = Test-NrFreeDiskSpaceForCu -Os $os
    if (-not $disk.Ok) {
        Write-NrLog $disk.Message 'ERROR'
        $diskSkip = $true
        $failed = $true
    }
    else {
        Write-NrLog ("Disk-space preflight OK: ~{0} GB free (need ~{1} GB)." -f $disk.FreeGb, $disk.NeedGb)
    }
    $ssu = Test-NrServer2016Ssu -Os $os -Record $record
    if ($ssu.Needed) {
        Write-NrLog ("Server 2016 servicing stack KB{0} is missing; installing before .NET/CU work." -f $ssu.Kb) 'WARN'
        $ssuRes = Install-NrCatalogKbSimple -Kb $ssu.Kb -Os $os
        if ($ssuRes.Installed -or $ssuRes.RebootRequired) {
            $restartNeeded = $true
            $thisRunInstalledWithReboot = $true
            $record = Get-NrUpdateRecord
        }
        elseif (-not $ssuRes.Completed -or $ssuRes.Failed) {
            Write-NrLog ("SSU KB{0} install failed; KB5134786 may not apply cleanly." -f $ssu.Kb) 'ERROR'
            $failed = $true
        }
    }
}

# ---- 1. Out-of-band Windows update ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: Windows update ({2})' -f $stepOob, $stepTotal, $OobFixCve)
Write-Host '================================================================================'
$relText = $(if ($os.Release) { ' ' + $os.Release } else { '' })
Write-NrLog ("Detected: {0}{1}, build {2}.{3}, {4}" -f $os.Caption, $relText, $os.Build, $os.Ubr, $os.Arch)
if ($os.CimBuild -and $os.CimBuild -ne $os.Build) { Write-NrLog ("Registry build {0} and WMI build {1} disagree. Using the registry value." -f $os.Build, $os.CimBuild) 'WARN' }
if ([int]$os.Build -eq 22631) {
    Write-NrLog 'Windows 11 23H2 (build 22631): out-of-band / KB5137286 catalog coverage may be incomplete - verify patches manually if status looks wrong.' 'WARN'
}
$oobRow = $OobFixTable | Where-Object { $_.Builds -contains $os.Build -and ($null -eq $_.Server -or $_.Server -eq $os.IsServer) } | Select-Object -First 1
$oobStatus = 'NoFix'
$oobDetail = ''
if (-not $oobRow) {
    $oobDetail = if ($os.Build -in 9200, 9600) {
        'Windows Server 2012 / 2012 R2: Microsoft published no fix. Only third-party micropatches (0patch) exist. Plan an upgrade.'
    }
    else { "Build $($os.Build) has no out-of-band update. Upgrade Windows to a supported version." }
    Write-NrLog $oobDetail 'WARN'
}
elseif ($diskSkip) {
    Write-NrLog 'Skipping OOB install due to insufficient disk space.' 'ERROR'
    $oobStatus = 'Missing'
}
else {
    $record = Get-NrUpdateRecord
    $oobStatus = Test-NrOobInstalled -Row $oobRow -Os $os -Record $record
    Write-NrLog ("Matched {0}: needs KB{1} (build {2}.{3} or later): {4}" -f $oobRow.Product, $oobRow.Kb, $os.Build, $oobRow.Ubr, $oobStatus)
    if ($oobStatus -eq 'Missing' -and -not $CheckOnly) {
        if ($priorRestartPending) { Write-NrLog 'A restart is already pending from an earlier update. The install may fail until the server restarts.' 'WARN' }
        $kbs = @($oobRow.Kb, $oobRow.HotpatchKb | Where-Object { $_ })
        $wu = Find-NrOobWuUpdates -Kbs $kbs
        if ($wu -and $wu.Updates.Count) {
            foreach ($u in $wu.Updates) { Write-NrLog ("Windows Update offers: {0}" -f $u.Title) }
            try {
                $res = Install-NrWuUpdates -Session $wu.Session -Updates $wu.Updates
                if ($res.Failed -and -not $res.Succeeded) { $failed = $true }
                if ($res.Succeeded -and $res.RebootRequired) { 
                    $restartNeeded = $true
                    $thisRunInstalledWithReboot = $true
                    $oobKbInstalled = $true
                }
            }
            catch { Write-NrLog ("Windows Update install failed: {0}" -f $_.Exception.Message) 'ERROR'; $failed = $true }
            $oobStatus = Test-NrOobInstalled -Row $oobRow -Os $os -Record (Get-NrUpdateRecord)
        }
        if ($oobStatus -eq 'Missing') {
            Write-NrLog ("KB{0} is still missing. Trying the Microsoft Update Catalog." -f $oobRow.Kb)
            try {
                $res = Install-NrCatalogFix -Kb $oobRow.Kb -Os $os -FallbackUrl $oobRow.DirectX64Url
                # Requirement b: timeout = not installed
                if (-not $res.Completed) {
                    $installTimedOut = $true
                    $failed = $true
                    Write-NrLog ("KB{0} install timed out or did not complete." -f $oobRow.Kb) 'ERROR'
                }
                elseif ($res.Failed) { 
                    $failed = $true
                }
                elseif ($res.Installed) {
                    if ($res.RebootRequired) {
                        $restartNeeded = $true
                        $thisRunInstalledWithReboot = $true
                        $oobKbInstalled = $true
                    }
                    $oobStatus = 'PendingRestart'
                }
            }
            catch { Write-NrLog ("Catalog install of KB{0} failed: {1}" -f $oobRow.Kb, $_.Exception.Message) 'ERROR'; $failed = $true }
        }
        if ($oobStatus -eq 'Missing') { $oobStatus = 'Failed'; $failed = $true }
        Write-NrLog ("KB{0}: {1}" -f $oobRow.Kb, $oobStatus)
    }
    if ($oobStatus -eq 'PendingRestart') { $restartNeeded = $true }
}

# ---- 2. .NET Framework (DotNetUpdate -FrameworkOnly) ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: .NET Framework update (CVE-2026-142748)' -f $stepDotnet, $stepTotal)
Write-Host '================================================================================'
$global:DotNetUpdateResultCode = $null
$global:DotNetUpdateNeedsReview = $false

# Bug fix #3: Capture pending state immediately before .NET install
$dotnetPreRestartPending = Test-NrRestartPending

if ($diskSkip) {
    Write-NrLog 'Skipping .NET Framework install due to insufficient disk space.' 'ERROR'
    $dotnetCode = 1
    $failed = $true
}
else {
    try {
        $text = Get-NrRepoScript 'DotNetUpdate/Update-DotNetRuntimes.ps1'
        $null = & ([scriptblock]::Create($text)) -FrameworkOnly -NoExit -CheckOnly:$CheckOnly
    }
    catch { Write-NrLog ("DotNetUpdate failed: {0}" -f $_.Exception.Message) 'ERROR'; $failed = $true }
    $dotnetCode = $global:DotNetUpdateResultCode
    if ($null -eq $dotnetCode) { $dotnetCode = 1 }
    if ($dotnetCode -eq 1) { $failed = $true }
    if ($global:DotNetUpdateNeedsReview) { $dotnetNeedsReview = $true }
}

# Requirement c: Check if .NET actually installed something this run (bug fix #3)
# Capture state immediately after to avoid OOB false positives
if ($dotnetCode -eq 0 -and -not $CheckOnly) {
    $dotnetPostRestartPending = Test-NrRestartPending
    # If restart is now pending but wasn't before .NET ran, .NET installed something
    if ($dotnetPostRestartPending -and -not $dotnetPreRestartPending) {
        $dotnetKbInstalled = $true
        $thisRunInstalledWithReboot = $true
        Write-NrLog '.NET Framework update installed and requires restart.'
    }
    elseif ($dotnetPostRestartPending) {
        Write-NrLog '.NET Framework reports success; restart was already pending before .NET ran.'
    }
}

# Verify System.Web.dll file versions (Framework / Framework64 / GAC); NEEDS_REVIEW on disagreement
$swCheck = Test-NrSystemWebDllFloors -Os $os
if ($swCheck.NeedsReview) {
    $dotnetNeedsReview = $true
    $systemWebSummary = ("NEEDS_REVIEW ({0} copy(ies) below floor)" -f $swCheck.BelowFloor.Count)
    Write-NrLog 'System.Web.dll file version and KB/WU status disagree or are below floor - NEEDS_REVIEW.' 'WARN'
}
elseif ($swCheck.Checked -gt 0) {
    $systemWebSummary = ("OK ({0} copy(ies) checked)" -f $swCheck.Checked)
}
else {
    $systemWebSummary = 'no System.Web.dll copies found'
}
if ($swCheck.StaleW3wp.Count -gt 0) {
    $restartNeeded = $true
    $systemWebSummary = "$systemWebSummary; stale w3wp needs recycle/reboot"
}
$dotnetText = switch ($dotnetCode) { 0 { 'installed' } 2 { 'missing, or no fix for this Windows version (see above)' } default { 'error (see above)' } }

# ---- ASP.NET keys (audit always with CheckOnly+IIS; rotation only after patches confirmed) ----
if ($AuditAspKeys -or $RotateAspKeys) {
    Write-Host ''
    Write-Host '================================================================================'
    Write-NrLog 'ASP.NET machineKey / AutoGenKeys'
    Write-Host '================================================================================'
    if ($AuditAspKeys) {
        $audit = Invoke-NrAspKeyAudit
        $aspKeysSummary = $audit.Summary
    }
    if ($RotateAspKeys) {
        $patchGate = Test-NrPatchesReadyForAspKeyRotation -OobStatus $oobStatus -DotnetCode $dotnetCode -AspKeysOnlyMode:$false
        if (-not $patchGate.Ready) {
            Write-NrLog ("ASP.NET key rotation deferred: {0}" -f $patchGate.Reason) 'WARN'
            $aspKeysSummary = "rotation deferred ({0})" -f $patchGate.Reason
        }
        else {
            Write-NrLog ("ASP.NET key rotation: {0}" -f $patchGate.Reason)
            # Recycle app pools in combined mode too so old keys do not stay live in w3wp.exe.
            $rot = Invoke-NrAspKeyRotation -IgnoreExchange:$IgnoreExchange -IgnoreRds:$IgnoreRds `
                -IgnoreCluster:$IgnoreCluster -IgnoreSharePoint:$IgnoreSharePoint -RecycleAppPools `
                -ConvertToAutoGen:$ConvertExplicitKeysToAutoGen
            $aspKeysSummary = $rot.Summary
            if ($rot.RecycledPools -gt 0) {
                $aspKeysSummary = "{0}; recycled {1} app pool(s)" -f $aspKeysSummary, $rot.RecycledPools
            }
            if (@($rot.Results | Where-Object { $_.Action -match 'error' }).Count -gt 0) { $aspKeysFailed = $true }
        }
    }
}

# ---- 3. Restart ----
Write-Host ''
Write-Host '================================================================================'
Write-NrLog ('Step {0}/{1}: Restart decision' -f $stepRestart, $stepTotal)
Write-Host '================================================================================'
if (Test-NrRestartPending) { $restartNeeded = $true }

# Log interactive sessions but do NOT block reboot (fix issue #3)
try {
    $sessions = @(quser 2>$null | Select-Object -Skip 1)
    if ($sessions.Count -gt 0) {
        $users = @($sessions | ForEach-Object {
            $parts = $_ -split '\s+', 5
            if ($parts.Count -ge 2) { $parts[1] }
        }) | Where-Object { $_ }
        if ($users.Count -gt 0) {
            Write-NrLog ("Interactive sessions logged in: {0}" -f ($users -join ', ')) 'INFO'
        }
    }
} catch { }

# Build partial failure note for decision function
$partialFailureNote = ''
if ($failed) {
    $installedKbs = @()
    if ($oobKbInstalled) { $installedKbs += "KB$($oobRow.Kb)" }
    if ($dotnetKbInstalled) { $installedKbs += '.NET Framework' }
    if ($installedKbs.Count -gt 0) {
        $partialFailureNote = "one install failed; restarting to activate $($installedKbs -join ', ')"
    }
}

# Call the decision function (bug fix #1: clean if/elseif chain)
if ($script:NrStrongCompromise) {
    $rebootResult = [pscustomobject]@{
        Decision = 'No'
        Reason = 'ISOLATE AND REBUILD - strong compromise indicators; automatic reboot blocked (patching does not invalidate stolen keys; rotation does not remove webshells/persistence)'
        DelaySeconds = 0
        RebootTimeLocal = $null
    }
}
else {
    $rebootResult = Get-NrRebootDecision `
        -RestartNeeded $restartNeeded `
        -CheckOnlyMode $CheckOnly `
        -RebootRequested $Reboot `
        -InstallTimedOut $installTimedOut `
        -ThisRunInstalledWithReboot $thisRunInstalledWithReboot `
        -Failed $failed `
        -OobKbInstalled $oobKbInstalled `
        -DotnetKbInstalled $dotnetKbInstalled `
        -ExposureResult $exposure.Result `
        -IgnoreExchange:$IgnoreExchange `
        -IgnoreRds:$IgnoreRds `
        -IgnoreCluster:$IgnoreCluster `
        -IgnoreSharePoint:$IgnoreSharePoint `
        -RebootWindowMinutes $RebootWindowMinutes `
        -ServicingWaitMinutes $ServicingWaitMinutes `
        -PartialFailureNote $partialFailureNote
}

$rebootDecision = $rebootResult.Decision
$rebootReason = $rebootResult.Reason
$rebootDelaySeconds = $rebootResult.DelaySeconds
$rebootTimeLocal = $rebootResult.RebootTimeLocal
$doReboot = ($rebootDecision -eq 'Yes')

# Set reboot text based on decision
if ($restartNeeded) {
    $rebootText = 'NEEDED - the fixes are not active until the server restarts'
    if ($rebootDecision -eq 'No') {
        $rebootText = "NEEDED but BLOCKED - $rebootReason"
    }
}
else {
    $rebootText = 'not needed'
}

# Explicit decision logging (fix issue #6)
Write-NrLog ("REBOOT DECISION: {0} - {1}" -f $rebootDecision, $rebootReason)

if ($doReboot) {
    $msg = "NemesIIS repair: restarting to finish $OobFixCve and CVE-2026-142748 updates."
    & shutdown.exe /r /t $rebootDelaySeconds /d p:2:18 /c $msg
    if ($LASTEXITCODE -eq 0) {
        $tzName = (Get-TimeZone).StandardName
        $rebootText = "SCHEDULED in {0} seconds (ETA {1:yyyy-MM-dd HH:mm:ss} {2}) - shutdown /a cancels it" -f $rebootDelaySeconds, $rebootTimeLocal, $tzName
    }
    else {
        $rebootText = "NEEDED - shutdown.exe failed with exit code $LASTEXITCODE"
        $doReboot = $false
    }
}

# Crisp final summary
$finalCode = if ($failed -or $aspKeysFailed -or $script:NrStrongCompromise) { 1 }
elseif ($dotnetNeedsReview) { 2 }
elseif ($oobStatus -in 'Missing', 'NoFix' -or $dotnetCode -eq 2) { 2 }
elseif ($restartNeeded -and -not $doReboot) { 3 }
else { 0 }

Write-Host ''
Write-Host '================================================================================'
Write-Host 'SUMMARY'
Write-Host '================================================================================'
Write-Host ("{0} | {1} | Build {2}.{3}" -f $env:COMPUTERNAME, $os.Role, $os.Build, $os.Ubr)

# Windows update status
$oobLine = switch ($oobStatus) {
    'Active' { 'Installed' }
    'PendingRestart' { 'Installed (PendingRestart)' }
    'Missing' { 'Failed' }
    'Failed' { 'Failed' }
    'NoFix' { "No fix for this Windows" }
}
Write-Host ("{0}: {1}" -f $OobFixCve, $oobLine)

# .NET update status
$dotnetLine = if ($dotnetNeedsReview) { 'NEEDS_REVIEW (KB/WU vs System.Web.dll disagree or below floor)' }
elseif ($dotnetCode -eq 0) { 'Installed' }
elseif ($dotnetCode -eq 2) { 'No fix for this Windows' }
else { 'Failed' }
Write-Host ("CVE-2026-142748: {0}" -f $dotnetLine)
Write-Host ("System.Web.dll: {0}" -f $systemWebSummary)
Write-Host ("{0}" -f $iis2bleedSummary)

# Restart line
if ($doReboot) {
    $tzAbbr = (Get-TimeZone).StandardName -replace '\s*(Standard|Daylight)\s*Time', ''
    Write-Host ("Restart: Yes at {0:h:mm tt} {1} (random within {2} min)" -f $rebootTimeLocal, $tzAbbr, $RebootWindowMinutes)
} elseif ($restartNeeded) {
    Write-Host ("Restart: No - {0}" -f $rebootReason)
} else {
    Write-Host "Restart: Not needed"
}

Write-Host ("Compromise: {0}" -f $script:NrCompromiseSummary)
Write-Host ("ASP.NET Keys: {0}" -f $aspKeysSummary)
Write-Host ("InterimMitigate: {0}" -f $interimSummary)
foreach ($n in @($triage.Notes | Select-Object -First 5)) {
    Write-Host ("Exposure: {0}" -f $n)
}

# Exit code
$statusText = switch ($finalCode) {
    0 { 'patched' }
    1 { 'error' }
    2 { 'not fully patched / needs review' }
    3 { 'patched, restart needed' }
}
Write-Host ("Exit code: {0} ({1})" -f $finalCode, $statusText)
# Machine-readable summary line for ScreenConnect/RMM parsing
$resultLine = ('RESULT: exit={0} oob={1} dotnet={2} systemweb={3} restart={4} keys={5} compromise={6} iis2bleed={7}' -f `
    $finalCode, $oobStatus, $(if ($dotnetNeedsReview) { 'NEEDS_REVIEW' } else { $dotnetCode }), `
    $(if ($dotnetNeedsReview) { 'NEEDS_REVIEW' } else { 'OK' }), `
    $(if ($doReboot) { 'SCHEDULED' } elseif ($restartNeeded) { 'NEEDED' } else { 'NO' }), `
    $aspKeysSummary, $script:NrCompromiseSummary, $(if ($iis2bleedSummary -match 'not affected|covered') { 'OK' } else { 'CHECK' }))
Write-Host $resultLine
if ($logPath) {
    Write-Host "Full log: $logPath"
}
Write-Host '================================================================================'
Write-Host ''

Close-NrLog
Release-NrSingleInstance
Complete-NemesIISRepair $finalCode
return

} finally {
    Release-NrSingleInstance
}
