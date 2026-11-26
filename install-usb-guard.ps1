<#
    install-usb-guard.ps1 - run in an ELEVATED PowerShell.

    Registers USB Guard as a scheduled task and puts a shortcut on the desktop.

    The task runs as SYSTEM at STARTUP, not at logon, so the drive watcher is
    running even when nobody is signed in - which is when an unattended machine
    is most exposed. Running as SYSTEM also gives Start-MpScan the elevation it
    needs. Notifications go out via msg.exe, which reaches whichever console
    session is active and quietly does nothing when there isn't one; the log is
    written either way.

    Uninstall:
        Unregister-ScheduledTask -TaskName 'USB Guard' -Confirm:$false
#>

$ErrorActionPreference = 'Stop'

$scanner = Join-Path $PSScriptRoot 'usb-guard.ps1'
$console = Join-Path $PSScriptRoot 'usb-guard-console.ps1'
foreach ($f in @($scanner, $console)) {
    if (-not (Test-Path $f)) { throw "missing required file: $f" }
}

$taskName = 'USB Guard'

# ---- 1. scheduled task ---------------------------------------------------
if (Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue) {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    Write-Host "removed previous '$taskName' task"
}

$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "{0}"' -f $scanner)

$trigger = New-ScheduledTaskTrigger -AtStartup

$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' `
    -LogonType ServiceAccount -RunLevel Highest

# No time limit and no battery conditions: this must run for as long as the
# machine is powered on, not just while it is plugged in and idle.
$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings `
    -Description 'Watches for removable drives and inspects them on arrival: autorun.inf, executables, hidden/system files, disguised extensions, plus a Defender scan. Read-only; never executes anything from the drive.' | Out-Null

Write-Host "registered scheduled task '$taskName' (SYSTEM, at startup)" -ForegroundColor Green

Start-ScheduledTask -TaskName $taskName
Start-Sleep -Seconds 3
$t = Get-ScheduledTask -TaskName $taskName
Write-Host "  state       : $($t.State)"
Write-Host "  runs as     : $($t.Principal.UserId)"
Write-Host "  log         : $env:ProgramData\UsbGuard\usb-guard.log"

# ---- 2. desktop shortcut -------------------------------------------------
$desktop = [Environment]::GetFolderPath('Desktop')
$lnkPath = Join-Path $desktop 'USB Guard.lnk'
try {
    $ws = New-Object -ComObject WScript.Shell
    $lnk = $ws.CreateShortcut($lnkPath)
    $lnk.TargetPath       = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $lnk.Arguments        = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $console
    $lnk.WorkingDirectory = $PSScriptRoot
    $lnk.IconLocation     = "$env:SystemRoot\System32\shell32.dll,7"   # removable drive icon
    $lnk.Description      = 'Scan or format a USB drive, view the USB Guard log'
    $lnk.Save()
    # Mark the shortcut "Run as administrator" (LinkFlags bit RunAsUser, 0x2000). The console
    # self-elevates anyway, but doing it from a normal window opened a SECOND, unnamed console
    # first, then the elevated one - a flash that looked like something unauthorised running
    # (2026-10-02). With the flag set there is one UAC prompt and one window.
    $b = [IO.File]::ReadAllBytes($lnkPath); $b[0x15] = $b[0x15] -bor 0x20
    [IO.File]::WriteAllBytes($lnkPath, $b)
    Write-Host "desktop shortcut: $lnkPath (runs as administrator)" -ForegroundColor Green
} catch {
    Write-Host "could not create desktop shortcut: $($_.Exception.Message)" -ForegroundColor Yellow
    Write-Host "run the console manually: $console" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Done. The watcher is running now and will start automatically at boot," -ForegroundColor Cyan
Write-Host "before anyone logs in. Plug a USB drive in to test it." -ForegroundColor Cyan
