<#
.SYNOPSIS
    Applies power and screen lock settings, installs all Windows and driver updates, then asks to reboot.
.PARAMETER UseManagedSource
    Use the machine's configured update source (e.g. WSUS) instead of Microsoft Update.
.PARAMETER MaxPasses
    How many times to re-scan, since some updates only appear after others are installed.
.EXAMPLE
    powershell.exe -ExecutionPolicy Bypass -File .\Update-Workstation.ps1
#>
[CmdletBinding()]
param(
    [switch]$UseManagedSource,
    [int]$MaxPasses = 3
)

$ErrorActionPreference = 'Stop'

$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning 'Please run this from PowerShell opened with "Run as administrator".'
    return
}

$logDir = Join-Path $env:ProgramData 'WorkstationUpdate'
New-Item -ItemType Directory -Path $logDir -Force | Out-Null
$logFile = Join-Path $logDir ("Update_{0:yyyyMMdd_HHmmss}.log" -f (Get-Date))
Start-Transcript -Path $logFile | Out-Null

$failed = @()
$rebootNeeded = $false
$hadError = $false

try {
    # ---------- 1. Power settings ----------
    Write-Host "Applying power settings..." -ForegroundColor Cyan
    $settings = @{
        'standby-timeout-ac'   = 0     # never sleep
        'standby-timeout-dc'   = 0
        'hibernate-timeout-ac' = 0     # never hibernate
        'hibernate-timeout-dc' = 0
        'monitor-timeout-ac'   = 240   # screen off after 4 hours
        'monitor-timeout-dc'   = 240
    }
    foreach ($name in $settings.Keys) {
        powercfg.exe /change $name $settings[$name]
        if ($LASTEXITCODE -ne 0) { Write-Warning "Could not set $name" }
    }

    # Lock the workstation after 1 hour without keyboard or mouse input
    $policyKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System'
    $lockSeconds = 3600
    $current = (Get-ItemProperty -Path $policyKey).InactivityTimeoutSecs
    if ($current -ne $lockSeconds) {
        New-ItemProperty -Path $policyKey -Name 'InactivityTimeoutSecs' -PropertyType DWord -Value $lockSeconds -Force | Out-Null
        $rebootNeeded = $true    # takes effect after a restart
    }

    # ---------- 2. Windows and driver updates ----------
    $session = New-Object -ComObject Microsoft.Update.Session
    $session.ClientApplicationID = 'WorkstationUpdateScript'
    $searcher = $session.CreateUpdateSearcher()

    if (-not $UseManagedSource) {
        # Register Microsoft Update (Windows, drivers, and other Microsoft products)
        $muId = '7971f918-a847-4430-9279-4a52d1efe18d'
        $manager = New-Object -ComObject Microsoft.Update.ServiceManager
        $manager.AddService2($muId, 7, '') | Out-Null
        $searcher.ServerSelection = 3      # use the service named below
        $searcher.ServiceID = $muId
    }

    $attempted = @{}

    for ($pass = 1; $pass -le $MaxPasses; $pass++) {
        Write-Host "`nPass ${pass}: searching for updates (this can take several minutes)..." -ForegroundColor Cyan
        $found = $searcher.Search("IsInstalled=0 and IsHidden=0").Updates

        $toDownload = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($update in $found) {
            $id = $update.Identity.UpdateID
            if ($attempted.ContainsKey($id)) { continue }
            $attempted[$id] = $true
            if (-not $update.EulaAccepted) { $update.AcceptEula() }
            $toDownload.Add($update) | Out-Null
            Write-Host "  Found: $($update.Title)"
        }

        if ($toDownload.Count -eq 0) {
            Write-Host "No new updates found."
            break
        }

        Write-Host "Downloading $($toDownload.Count) update(s)..." -ForegroundColor Cyan
        $downloader = $session.CreateUpdateDownloader()
        $downloader.Updates = $toDownload
        try { $downloader.Download() | Out-Null }
        catch { Write-Warning "Download problem: $($_.Exception.Message)" }

        $toInstall = New-Object -ComObject Microsoft.Update.UpdateColl
        foreach ($update in $toDownload) {
            if ($update.IsDownloaded) { $toInstall.Add($update) | Out-Null }
            else { $failed += "$($update.Title) (download failed)" }
        }
        if ($toInstall.Count -eq 0) { break }

        # Install one at a time so one bad update doesn't hide the status of the rest
        $number = 0
        foreach ($update in $toInstall) {
            $number++
            Write-Host "Installing $number of $($toInstall.Count): $($update.Title)"
            try {
                $single = New-Object -ComObject Microsoft.Update.UpdateColl
                $single.Add($update) | Out-Null
                $installer = $session.CreateUpdateInstaller()
                $installer.Updates = $single
                $result = $installer.Install()

                if ($result.RebootRequired) { $rebootNeeded = $true }
                if ($result.ResultCode -ne 2) {
                    $hresult = '0x{0:X8}' -f $result.GetUpdateResult(0).HResult
                    $failed += "$($update.Title) (result $($result.ResultCode), $hresult)"
                }
            }
            catch {
                $failed += "$($update.Title) ($($_.Exception.Message))"
            }
        }

        # Anything further has to wait until after the restart
        if ($rebootNeeded) { break }
    }

    if ((New-Object -ComObject Microsoft.Update.SystemInfo).RebootRequired) {
        $rebootNeeded = $true
    }
}
catch {
    $hadError = $true
    Write-Warning "Script error: $($_.Exception.Message)"
}

# ---------- Summary ----------
if ($failed.Count -gt 0) {
    Write-Host "`nUpdates that did not install cleanly:" -ForegroundColor Yellow
    $failed | ForEach-Object { Write-Host "  $_" -ForegroundColor Yellow }
}
Write-Host "`nLog saved to $logFile"

# ---------- 3. Ask the user to reboot ----------
if ($rebootNeeded) {
    Add-Type -AssemblyName System.Windows.Forms
    $owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true }
    $answer = [System.Windows.Forms.MessageBox]::Show(
        $owner,
        "A restart is required to finish applying updates or settings.`n`nSave your work, then click Yes to restart. Click No to restart later.",
        'Restart required',
        [System.Windows.Forms.MessageBoxButtons]::YesNo,
        [System.Windows.Forms.MessageBoxIcon]::Question,
        [System.Windows.Forms.MessageBoxDefaultButton]::Button2
    )
    $owner.Dispose()

    if ($answer -eq [System.Windows.Forms.DialogResult]::Yes) {
        Write-Host "Restarting in 60 seconds. Run 'shutdown /a' to cancel."
        shutdown.exe /r /t 60 /c "Restarting to finish applying changes. Please save your work."
    }
    else {
        Write-Host "Restart postponed. Please restart soon to finish applying changes." -ForegroundColor Yellow
    }
}
elseif (-not $hadError) {
    Write-Host "No restart is required." -ForegroundColor Green
}

Stop-Transcript | Out-Null
# Only set an exit code when run as a file; 'exit' would close a pasted-command window
if ($PSCommandPath -and ($hadError -or $failed.Count -gt 0)) { exit 1 }
