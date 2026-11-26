<#
    usb-guard-console.ps1 - the thing the desktop shortcut opens.

    Menu-driven front end: scan a drive, format a drive, read the log, check
    that protection is actually on. Self-elevates, because both Start-MpScan and
    Format-Volume need administrator.
#>

# --- self-elevate ---------------------------------------------------------
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList @(
        '-NoProfile','-ExecutionPolicy','Bypass','-File',"`"$PSCommandPath`""
    )
    exit
}

# A named window. Without this the title is the path to powershell.exe, which on its own looks
# like something unidentified running (2026-10-02).
$Host.UI.RawUI.WindowTitle = 'USB Guard'

$ErrorActionPreference = 'Continue'
$ScanScript = Join-Path $PSScriptRoot 'usb-guard.ps1'
$LogFile    = Join-Path $env:ProgramData 'UsbGuard\usb-guard.log'

function Get-RemovableVolumes {
    Get-Volume |
        Where-Object { $_.DriveLetter -and $_.DriveType -eq 'Removable' } |
        Sort-Object DriveLetter
}

function Show-Drives {
    param([switch]$RemovableOnly)
    $vols = if ($RemovableOnly) { Get-RemovableVolumes }
            else { Get-Volume | Where-Object { $_.DriveLetter } | Sort-Object DriveLetter }
    if (-not $vols) { Write-Host "  (none found)" -ForegroundColor DarkGray; return @() }
    foreach ($v in $vols) {
        "{0}  {1,-16} {2,-6} {3,-9} {4,8:N1} GB free of {5,8:N1} GB" -f `
            $v.DriveLetter, $v.FileSystemLabel, $v.FileSystem, $v.DriveType,
            ($v.SizeRemaining/1GB), ($v.Size/1GB) | Write-Host
    }
    return @($vols)
}

function Invoke-Scan {
    Write-Host "`n--- Removable drives ---" -ForegroundColor Cyan
    $vols = Show-Drives -RemovableOnly
    Write-Host "`n(Fixed drives are hidden here. To scan one anyway, run usb-guard.ps1 -DriveLetter X directly.)" -ForegroundColor DarkGray
    $L = (Read-Host "`nDrive letter to scan (blank to cancel)").Trim().TrimEnd(':')
    if (-not $L) { return }
    & $ScanScript -DriveLetter $L
    Read-Host "`nPress Enter"
}

function Invoke-Format {
    Write-Host "`n=====================================================" -ForegroundColor Red
    Write-Host "  FORMAT - this ERASES EVERYTHING on the drive" -ForegroundColor Red
    Write-Host "=====================================================" -ForegroundColor Red

    Write-Host "`n--- Removable drives ---" -ForegroundColor Cyan
    $vols = Show-Drives -RemovableOnly
    if (-not $vols -or $vols.Count -eq 0) {
        Write-Host "`nNo removable drive attached. Formatting is deliberately restricted to" -ForegroundColor Yellow
        Write-Host "removable media so an internal disk can never be picked by mistake." -ForegroundColor Yellow
        Read-Host "`nPress Enter"; return
    }

    $L = (Read-Host "`nDrive letter to FORMAT (blank to cancel)").Trim().TrimEnd(':').ToUpper()
    if (-not $L) { return }

    $vol = $vols | Where-Object { $_.DriveLetter -eq $L }
    if (-not $vol) {
        Write-Host "`n$L is not in the removable list above - refusing." -ForegroundColor Red
        Read-Host "`nPress Enter"; return
    }

    $sizeGB = [math]::Round($vol.Size/1GB,1)

    # Show what is about to be destroyed. A size number is abstract; filenames are not.
    Write-Host "`nDrive ${L}: '$($vol.FileSystemLabel)'  $sizeGB GB  currently $($vol.FileSystem)"
    try {
        $items = @(Get-ChildItem -LiteralPath "${L}:\" -Force -ErrorAction SilentlyContinue)
        $files = @(Get-ChildItem -LiteralPath "${L}:\" -Recurse -Force -File -ErrorAction SilentlyContinue)
        Write-Host "Contains $($files.Count) file(s). Top level:" -ForegroundColor Yellow
        $items | Select-Object -First 15 | ForEach-Object { Write-Host "    $($_.Name)" }
        if ($items.Count -gt 15) { Write-Host "    ... and $($items.Count - 15) more" }
    } catch { Write-Host "  (could not list contents)" -ForegroundColor DarkGray }

    Write-Host "`nFilesystem:"
    Write-Host "  1) NTFS   - Windows only. Any size. Best for files over 4 GB."
    Write-Host "  2) FAT32  - reads everywhere (TVs, cameras, car stereos)."
    Write-Host "              Max 4 GB per file. Windows will not format above 32 GB."
    Write-Host "  3) exFAT  - reads almost everywhere, no 4 GB limit. Good middle ground."
    $fsChoice = (Read-Host "Choice [1-3]").Trim()
    $fs = switch ($fsChoice) { '1' {'NTFS'} '2' {'FAT32'} '3' {'exFAT'} default {$null} }
    if (-not $fs) { Write-Host "Cancelled." -ForegroundColor Yellow; Read-Host "`nPress Enter"; return }

    if ($fs -eq 'FAT32' -and $sizeGB -gt 32) {
        Write-Host "`nThis drive is $sizeGB GB. Windows' own formatter refuses FAT32 above 32 GB," -ForegroundColor Yellow
        Write-Host "so this will fail. Use exFAT instead - same broad compatibility, no 4 GB" -ForegroundColor Yellow
        Write-Host "file limit, and no third-party tool needed." -ForegroundColor Yellow
        if ((Read-Host "Try FAT32 anyway? (y/N)").Trim().ToLower() -ne 'y') { return }
    }

    $label = (Read-Host "Volume label (blank = none)").Trim()

    Write-Host "`nAbout to format ${L}: as $fs. Everything on it is destroyed." -ForegroundColor Red
    $confirm = Read-Host "Type the drive letter '$L' to confirm"
    if ($confirm.Trim().ToUpper() -ne $L) { Write-Host "Cancelled." -ForegroundColor Yellow; Read-Host "`nPress Enter"; return }
    $confirm2 = Read-Host "Type FORMAT to proceed"
    if ($confirm2.Trim().ToUpper() -ne 'FORMAT') { Write-Host "Cancelled." -ForegroundColor Yellow; Read-Host "`nPress Enter"; return }

    try {
        Write-Host "`nFormatting..." -ForegroundColor Cyan
        $p = @{ DriveLetter = $L; FileSystem = $fs; Confirm = $false; Force = $true }
        if ($label) { $p['NewFileSystemLabel'] = $label }
        Format-Volume @p -ErrorAction Stop | Out-Null
        $now = Get-Volume -DriveLetter $L
        Write-Host "Done. ${L}: is now $($now.FileSystem), label '$($now.FileSystemLabel)'." -ForegroundColor Green
        Add-Content -Path $LogFile -Value ("{0}  FORMATTED {1}: as {2} (label '{3}')" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $L, $fs, $label) -Encoding utf8
    } catch {
        Write-Host "Format FAILED: $($_.Exception.Message)" -ForegroundColor Red
        if ($fs -eq 'FAT32') { Write-Host "If this was the 32 GB limit, use exFAT." -ForegroundColor Yellow }
    }
    Read-Host "`nPress Enter"
}

function Show-Status {
    Write-Host "`n--- Protection status ---" -ForegroundColor Cyan
    $m = Get-MpComputerStatus
    "  Real-time protection      : $($m.RealTimeProtectionEnabled)"
    "  Signatures age (days)     : $($m.AntivirusSignatureAge)"
    $p = Get-MpPreference
    "  Scans removable drives    : $(-not $p.DisableRemovableDriveScanning)"
    $usbRule = 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'
    $idx = [array]::IndexOf($p.AttackSurfaceReductionRules_Ids, $usbRule)
    "  Block code from USB (ASR) : $(if($idx -ge 0){$p.AttackSurfaceReductionRules_Actions[$idx]}else{'NOT SET'})"
    $ar = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name NoDriveTypeAutoRun -ErrorAction SilentlyContinue).NoDriveTypeAutoRun
    "  AutoRun disabled          : $(if($ar -eq 0xFF){'yes (all drive types)'}else{"NOT SET (value=$ar)"})"
    $t = Get-ScheduledTask -TaskName 'USB Guard' -ErrorAction SilentlyContinue
    "  Watcher task              : $(if($t){"$($t.State), runs as $($t.Principal.UserId)"}else{'NOT INSTALLED'})"
    Read-Host "`nPress Enter"
}

function Show-Log {
    if (-not (Test-Path $LogFile)) { Write-Host "`nNo log yet - nothing has been scanned." -ForegroundColor DarkGray; Read-Host "`nPress Enter"; return }
    Write-Host "`n--- last 60 lines of $LogFile ---" -ForegroundColor Cyan
    Get-Content $LogFile -Tail 60
    Read-Host "`nPress Enter"
}

# ------------------------------- menu -------------------------------------
while ($true) {
    Clear-Host
    Write-Host "===============================" -ForegroundColor Cyan
    Write-Host "         USB  GUARD" -ForegroundColor Cyan
    Write-Host "===============================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  1) Scan a drive"
    Write-Host "  2) Format a drive   (NTFS / FAT32 / exFAT)"
    Write-Host "  3) View log"
    Write-Host "  4) Protection status"
    Write-Host "  5) Exit"
    Write-Host ""
    switch ((Read-Host "Choice").Trim()) {
        '1' { Invoke-Scan }
        '2' { Invoke-Format }
        '3' { Show-Log }
        '4' { Show-Status }
        '5' { exit 0 }
        default { }
    }
}
