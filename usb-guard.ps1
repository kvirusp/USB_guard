<#
    usb-guard.ps1

    Watches for removable-drive arrival and inspects the drive WITHOUT executing
    anything on it. Everything here is read-only enumeration plus a Defender scan.

    Modes:
        .\usb-guard.ps1                 -> watcher (blocks, waits for arrivals)
        .\usb-guard.ps1 -DriveLetter E  -> scan one drive now and exit
        .\usb-guard.ps1 -NoPopup        -> log only, no on-screen summary

    Log: C:\ProgramData\UsbGuard\usb-guard.log
#>

param(
    [string]$DriveLetter,
    [switch]$NoPopup,
    # Above this size a full Defender sweep would run for hours and saturate the
    # disk, so we scan the flagged files individually instead. The skip is always
    # logged - a narrowed scan must never look like a clean full scan.
    [int]$MaxScanGB = 256
)

$ErrorActionPreference = 'Continue'
$LogDir  = Join-Path $env:ProgramData 'UsbGuard'
$LogFile = Join-Path $LogDir 'usb-guard.log'
if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }

function Write-Log {
    param([string]$Message)
    $line = "{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Message
    Add-Content -Path $LogFile -Value $line -Encoding utf8
    Write-Host $line
}

function Show-Popup {
    param([string]$Text, [string]$Title, [int]$Icon)
    if ($NoPopup) { return }

    $isSystem = ([Security.Principal.WindowsIdentity]::GetCurrent()).User.Value -eq 'S-1-5-18'
    if ($isSystem) {
        # Running as SYSTEM the process sits in session 0, so a WScript popup
        # would render where nobody can see it. msg.exe delivers into whichever
        # console session is active, and simply does nothing when nobody is
        # logged in - which is the correct behaviour, since the log still records
        # everything for when someone does log in.
        try { & msg.exe * /TIME:30 "$Title`r`n`r`n$Text" 2>$null } catch { }
    } else {
        # Auto-dismisses after 20s so an unattended machine is never left blocked.
        try { (New-Object -ComObject Wscript.Shell).Popup($Text, 20, $Title, $Icon) | Out-Null } catch { }
    }
}

function Invoke-UsbScan {
    param([string]$Drive)

    $Drive = $Drive.TrimEnd('\')
    if ($Drive -notmatch '^[A-Za-z]:$') { $Drive = $Drive.Substring(0,1) + ':' }
    $root = $Drive + '\'

    Write-Log "=============================================="
    Write-Log "ARRIVAL: $Drive"

    # Arrival fires slightly before the volume is mountable.
    $ready = $false
    for ($i = 0; $i -lt 15; $i++) {
        if (Test-Path $root) { $ready = $true; break }
        Start-Sleep -Milliseconds 500
    }
    if (-not $ready) { Write-Log "  drive never became readable - aborting"; return }

    $vol = Get-Volume -DriveLetter $Drive.Substring(0,1) -ErrorAction SilentlyContinue
    if ($vol) {
        Write-Log ("  label={0} fs={1} type={2} size={3}GB free={4}GB" -f `
            $vol.FileSystemLabel, $vol.FileSystem, $vol.DriveType,
            [math]::Round($vol.Size/1GB,1), [math]::Round($vol.SizeRemaining/1GB,1))
    }

    $findings = New-Object System.Collections.Generic.List[string]

    # ---- 1. autorun.inf ----------------------------------------------------
    $autorun = Join-Path $root 'autorun.inf'
    if (Test-Path -LiteralPath $autorun) {
        $findings.Add("autorun.inf PRESENT at root")
        Write-Log "  [!] autorun.inf found - contents below, read as text, never executed:"
        try {
            Get-Content -LiteralPath $autorun -TotalCount 40 -ErrorAction Stop |
                ForEach-Object { Write-Log "      | $_" }
        } catch { Write-Log "      | <unreadable: $($_.Exception.Message)>" }
    } else {
        Write-Log "  autorun.inf: absent"
    }

    # ---- 2. enumerate, read-only -------------------------------------------
    try {
        $all = @(Get-ChildItem -LiteralPath $root -Recurse -Force -File -ErrorAction SilentlyContinue)
    } catch { $all = @() }
    Write-Log ("  files scanned: {0}" -f $all.Count)

    # ---- 3. executables and scripts ----------------------------------------
    $execExt = @('.exe','.scr','.com','.pif','.bat','.cmd','.ps1','.psm1','.vbs','.vbe',
                 '.js','.jse','.wsf','.wsh','.hta','.msi','.msp','.jar','.reg','.cpl','.dll')
    $execs = @($all | Where-Object { $execExt -contains $_.Extension.ToLower() })
    if ($execs.Count -gt 0) {
        $findings.Add("$($execs.Count) executable/script file(s)")
        Write-Log "  [!] executable or script files:"
        $execs | Select-Object -First 40 | ForEach-Object {
            Write-Log ("      {0,10}  {1}" -f $_.Length, $_.FullName)
        }
        if ($execs.Count -gt 40) { Write-Log "      ... and $($execs.Count - 40) more" }
    } else {
        Write-Log "  executables/scripts: none"
    }

    # ---- 4. shortcuts at root (classic USB-worm trait) ---------------------
    # .NET reports DirectoryName as "X:\" for files at a drive root, not "X:",
    # so both forms have to be accepted here.
    $rootPath = $root.TrimEnd('\')
    $lnks = @($all | Where-Object {
        $_.Extension -eq '.lnk' -and
        ($_.DirectoryName -eq $rootPath -or $_.DirectoryName -eq $root)
    })
    if ($lnks.Count -gt 0) {
        $findings.Add("$($lnks.Count) .lnk shortcut(s) at root")
        Write-Log "  [!] shortcuts at drive root - worms hide real folders and leave .lnk decoys:"
        $lnks | ForEach-Object { Write-Log "      $($_.Name)" }
    }

    # ---- 5. hidden + system files ------------------------------------------
    $hidden = @($all | Where-Object {
        ($_.Attributes -band [IO.FileAttributes]::Hidden) -and
        ($_.Attributes -band [IO.FileAttributes]::System)
    })
    if ($hidden.Count -gt 0) {
        $findings.Add("$($hidden.Count) hidden+system file(s)")
        Write-Log "  [!] hidden+system files:"
        $hidden | Select-Object -First 20 | ForEach-Object { Write-Log "      $($_.FullName)" }
    }

    # ---- 6. double extensions, e.g. report.pdf.exe -------------------------
    $dbl = @($all | Where-Object {
        $_.Name -match '\.(pdf|docx?|xlsx?|jpe?g|png|txt|mp4|zip)\.[a-z0-9]{2,4}$'
    })
    if ($dbl.Count -gt 0) {
        $findings.Add("$($dbl.Count) double-extension file(s)")
        Write-Log "  [!] double extensions - disguised file type:"
        $dbl | ForEach-Object { Write-Log "      $($_.FullName)" }
    }

    # ---- 7. right-to-left override in filenames ----------------------------
    $rtlChar = [string][char]0x202E
    $rtl = @($all | Where-Object { $_.Name.Contains($rtlChar) })
    if ($rtl.Count -gt 0) {
        $findings.Add("$($rtl.Count) filename(s) with RTL-override character")
        Write-Log "  [!] RTL-override in filename - hides the real extension:"
        $rtl | ForEach-Object { Write-Log "      $($_.FullName)" }
    }

    # ---- 8. Defender scan --------------------------------------------------
    $sizeGB = if ($vol) { [math]::Round($vol.Size/1GB,1) } else { 0 }
    $fullScan = ($sizeGB -le $MaxScanGB)

    try {
        if ($fullScan) {
            Write-Log "  running full Defender scan of $root ..."
            Start-MpScan -ScanType CustomScan -ScanPath $root -ErrorAction Stop
        } else {
            # Say so loudly. A partial scan reported as "clean" is worse than no scan.
            $findings.Add("drive is ${sizeGB}GB - FULL SCAN SKIPPED, only flagged files scanned")
            Write-Log "  [!] drive is ${sizeGB}GB (limit ${MaxScanGB}GB) - skipping full sweep"
            Write-Log "      scanning only the $($execs.Count) flagged executable/script file(s)"
            Write-Log "      re-run with -MaxScanGB $([math]::Ceiling($sizeGB)) to force a full scan"
            $targets = @($execs | Select-Object -First 200)
            foreach ($t in $targets) {
                try { Start-MpScan -ScanType CustomScan -ScanPath $t.FullName -ErrorAction Stop } catch { }
            }
            if ($execs.Count -gt 200) { Write-Log "      NOTE: only the first 200 of $($execs.Count) were scanned" }
        }
        $threats = @(Get-MpThreatDetection -ErrorAction SilentlyContinue |
                     Where-Object { $_.InitialDetectionTime -gt (Get-Date).AddMinutes(-10) })
        if ($threats.Count -gt 0) {
            $findings.Add("DEFENDER DETECTED $($threats.Count) THREAT(S)")
            Write-Log "  [!!] Defender detections:"
            $threats | ForEach-Object {
                $tn = (Get-MpThreat -ThreatID $_.ThreatID -ErrorAction SilentlyContinue).ThreatName
                Write-Log "      $tn  ->  $($_.Resources -join ', ')"
            }
        } else {
            Write-Log "  Defender scan: clean"
        }
    } catch {
        Write-Log "  Defender scan FAILED: $($_.Exception.Message)"
        Write-Log "  (Start-MpScan needs elevation - install the task with highest privileges)"
    }

    # ---- 9. Defender / ASR events in the last 10 minutes -------------------
    try {
        $asr = @(Get-WinEvent -FilterHashtable @{
                    LogName   = 'Microsoft-Windows-Windows Defender/Operational'
                    Id        = 1121,1122,1116,1117
                    StartTime = (Get-Date).AddMinutes(-10)
                 } -ErrorAction SilentlyContinue)
        if ($asr.Count -gt 0) {
            $findings.Add("$($asr.Count) Defender/ASR event(s)")
            Write-Log "  [!] Defender/ASR events in the last 10 min:"
            $asr | Select-Object -First 10 | ForEach-Object {
                Write-Log ("      {0} id={1} {2}" -f $_.TimeCreated, $_.Id, (($_.Message -split "`n")[0]).Trim())
            }
        }
    } catch { }

    # ---- verdict -----------------------------------------------------------
    if ($findings.Count -eq 0) {
        Write-Log "VERDICT: clean - nothing notable on $Drive"
        Show-Popup "USB $Drive scanned.`n`nNothing suspicious found.`n$($all.Count) files checked, Defender clean." "USB Guard - clean" 0x40
    } else {
        $summary = $findings -join "`n  - "
        Write-Log "VERDICT: $($findings.Count) finding(s) - $($findings -join '; ')"
        Show-Popup "USB $Drive needs a look:`n`n  - $summary`n`nDetails: $LogFile" "USB Guard - FINDINGS" 0x30
    }
    Write-Log "=============================================="
}

# ============================ entry point ================================
if ($DriveLetter) {
    Invoke-UsbScan -Drive $DriveLetter
    exit 0
}

Write-Log "watcher started (pid $PID)"
$query = "SELECT * FROM Win32_VolumeChangeEvent WHERE EventType = 2"   # 2 = arrival
Register-WmiEvent -Query $query -SourceIdentifier UsbGuardArrival | Out-Null

try {
    while ($true) {
        $evt = Wait-Event -SourceIdentifier UsbGuardArrival
        $drive = $evt.SourceEventArgs.NewEvent.DriveName
        Remove-Event -EventIdentifier $evt.EventIdentifier
        Start-Sleep -Seconds 2
        try { Invoke-UsbScan -Drive $drive } catch { Write-Log "scan error: $($_.Exception.Message)" }
    }
} finally {
    Unregister-Event -SourceIdentifier UsbGuardArrival -ErrorAction SilentlyContinue
    Write-Log "watcher stopped"
}
