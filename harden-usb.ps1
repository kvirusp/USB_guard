# harden-usb.ps1 - run in an ELEVATED PowerShell (Run as Administrator)
# Blocks code execution from removable media and makes Defender actually scan it.
# Every change is reversible; rollback commands are at the bottom.

Write-Host "=== 1. Defender: scan removable drives (was disabled) ===" -ForegroundColor Cyan
Set-MpPreference -DisableRemovableDriveScanning $false
Write-Host "    DisableRemovableDriveScanning = $((Get-MpPreference).DisableRemovableDriveScanning)"

Write-Host "=== 2. ASR: block untrusted/unsigned processes from USB ===" -ForegroundColor Cyan
# This is the rule that actually stops an executable running off the stick.
Add-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 `
                 -AttackSurfaceReductionRules_Actions Enabled
# These two are set to AUDIT, not block. Both are known to produce false
# positives on legitimate development work - minified/bundled JavaScript reads as
# "obfuscated", and installers and node/Electron tooling routinely use script
# wrappers to launch downloaded binaries. In audit mode they log to the Defender
# event channel so you can see what WOULD have been blocked, without breaking a
# build. Flip either to Enabled later if the audit log stays quiet.
Add-MpPreference -AttackSurfaceReductionRules_Ids 5beb7efe-fd9a-4556-801d-275e5ffc04cc `
                 -AttackSurfaceReductionRules_Actions AuditMode   # obfuscated scripts
Add-MpPreference -AttackSurfaceReductionRules_Ids d3e037e1-3eb8-44c8-a917-57927947596d `
                 -AttackSurfaceReductionRules_Actions AuditMode   # JS/VBS launching downloads

$p = Get-MpPreference
for($i=0; $i -lt $p.AttackSurfaceReductionRules_Ids.Count; $i++){
    Write-Host "    $($p.AttackSurfaceReductionRules_Ids[$i]) = $($p.AttackSurfaceReductionRules_Actions[$i])"
}

Write-Host "=== 3. Kill AutoRun / AutoPlay for every drive type ===" -ForegroundColor Cyan
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer'
if(-not (Test-Path $k)){ New-Item -Path $k -Force | Out-Null }
Set-ItemProperty -Path $k -Name NoDriveTypeAutoRun -Value 0xFF -Type DWord
Set-ItemProperty -Path $k -Name NoAutorun          -Value 1    -Type DWord
Write-Host "    NoDriveTypeAutoRun = 0xFF (all drive types), NoAutorun = 1"

Write-Host "=== 4. Neutralise autorun.inf entirely ===" -ForegroundColor Cyan
# Maps autorun.inf parsing to a registry key that does not exist, so Windows
# cannot act on the file even if one is present on the stick.
$ini = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\IniFileMapping\Autorun.inf'
if(-not (Test-Path $ini)){ New-Item -Path $ini -Force | Out-Null }
Set-ItemProperty -Path $ini -Name '(default)' -Value '@SYS:DoesNotExist' -Type String
Write-Host "    autorun.inf -> @SYS:DoesNotExist"

Write-Host ""
Write-Host "DONE. Changes take effect immediately; no reboot needed." -ForegroundColor Green
Write-Host ""
Write-Host "--- ROLLBACK (elevated) ---" -ForegroundColor Yellow
Write-Host 'Set-MpPreference -DisableRemovableDriveScanning $true'
Write-Host 'Remove-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4,5beb7efe-fd9a-4556-801d-275e5ffc04cc,d3e037e1-3eb8-44c8-a917-57927947596d'
Write-Host 'Remove-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" -Name NoDriveTypeAutoRun,NoAutorun'
Write-Host 'Remove-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\IniFileMapping\Autorun.inf" -Recurse'
