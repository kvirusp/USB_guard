# USB Guard - first run

Install notes for a machine that has never had this. `README.md` is the reference; this is
the order to do things in.

## Before you install

Two settings change for the whole machine, not just your account:

AutoPlay stops appearing. Plug in a phone, camera or SD card and no "Import photos"
dialog opens. You use Explorer instead. This is the change you notice day to day.

Unsigned programs on a USB stick stop running. If you use portable apps from a stick,
copy them to the internal disk first and run them from there.

Internal drives are unaffected. Compilers, IDEs, package managers, Docker and WSL are
unaffected, and so is anything you build and run from `C:`, `D:`, `E:` or `G:` - Windows
reports all of those as fixed disks, and the blocking rule only covers removable media.

## Requirements

Windows 10 or 11, an administrator account, and Microsoft Defender running. There is
nothing to download.

Both install steps need an elevated PowerShell. Without elevation the Defender parts fail
while the rest appears to succeed, so check rather than assume.

## 1. Elevated PowerShell

Right-click Start, choose Terminal (Admin) or Windows PowerShell (Admin), accept the UAC
prompt. Check:

```powershell
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
```

If that prints `False`, close the window and open a new one before continuing.

Then:

```powershell
cd <the folder containing this file>
Set-ExecutionPolicy Bypass -Scope Process -Force
```

`-Scope Process` applies to this window only and lapses when you close it.

## 2. Hardening

```powershell
.\harden-usb.ps1
```

Takes a few seconds and prints what it changed:

- Defender's removable-drive scanning is switched on. It is often off, and the Windows
  Security window gives no indication either way.
- The ASR rule that blocks untrusted programs running from USB is enabled.
- AutoRun and AutoPlay are disabled for all drive types, and `autorun.inf` is mapped so
  Windows cannot act on one.

Two further ASR rules are set to audit mode instead of blocking. Both produce false
positives during development - minified JavaScript looks the same as obfuscated malware to
the heuristic - so they record what they would have blocked without breaking builds.
`README.md` has the command for reviewing that log later.

The script prints rollback commands for everything it changed. Copy them somewhere before
you move on.

## 3. The watcher

```powershell
.\install-usb-guard.ps1
```

Registers a scheduled task called USB Guard and adds a USB Guard shortcut to your desktop.

The task runs as SYSTEM at startup rather than at logon. Starting at boot means the
machine is watched before anyone signs in. Running as SYSTEM provides the elevation
`Start-MpScan` needs; without it the Defender scan is the one check that fails quietly.

## 4. Check it is on

Open the USB Guard desktop shortcut and choose `4) Protection status`. It self-elevates.
Every line should report as active: real-time protection, removable-drive scanning, the
USB ASR rule, the AutoRun policy, and the task running as SYSTEM.

From a command line, use an **elevated** prompt:

```powershell
Get-ScheduledTask     -TaskName 'USB Guard'
Get-ScheduledTaskInfo -TaskName 'USB Guard'
Get-MpPreference | Select-Object DisableRemovableDriveScanning, AttackSurfaceReductionRules_Ids
```

Elevation matters here for a reason that will otherwise waste your time. The task is
registered to run as SYSTEM, and its security descriptor does not grant read access to
ordinary users. From a normal prompt, `Get-ScheduledTask -TaskName 'USB Guard'` returns
nothing at all - not an access error, just nothing - while other tasks list fine, so the
command looks like it worked. A working installation reads as missing. `schtasks /query`
behaves the same way.

Re-check after Windows feature updates, which can reset policy settings.

## 5. Try it

Plug in a USB stick you already have. Within a few seconds a popup summarises the result
and dismisses itself after 20 seconds. The detail goes to the log:

```powershell
Get-Content C:\ProgramData\UsbGuard\usb-guard.log -Tail 40
```

To watch a scan as it happens, leave this running and then plug the stick in:

```powershell
Get-Content C:\ProgramData\UsbGuard\usb-guard.log -Wait -Tail 40
```

Any drive can be scanned on demand:

```powershell
.\usb-guard.ps1 -DriveLetter E
```

### Reading the output

An ordinary installer stick trips the executable check every time, because it is full of
executables. The tool reports what is on the drive; whether that is a problem depends on
what you expected to find there.

The findings worth a second look are the ones legitimate files rarely produce: an
`autorun.inf` naming something to run, shortcut files at the root of a drive whose real
folders are missing, files that are both hidden and system, names like `invoice.pdf.exe`,
and right-to-left override characters hiding the real extension.

## Troubleshooting

`Defender scan FAILED` in the log - the task is not running elevated and that check is not
happening. Re-run `install-usb-guard.ps1` from an elevated prompt.

Nothing happens on insertion - check the task from an elevated prompt, per section 4. Also
note the watcher only sees drives that get a drive letter; a device presenting no mountable
volume never triggers it.

A script will not run - `Set-ExecutionPolicy Bypass -Scope Process -Force` has not been run
in this window, or the window is not elevated.

A portable app on a stick will not start - this is the USB rule working. Copy it to the
internal disk, or put that rule into audit mode for the session using the command in
`README.md`.

## Removing it

Each part comes off independently:

```powershell
# stop the scanner, keep the hardening
Unregister-ScheduledTask -TaskName 'USB Guard' -Confirm:$false

# restore AutoPlay prompts
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name NoDriveTypeAutoRun,NoAutorun

# stop blocking USB execution, keep watching
Add-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 -AttackSurfaceReductionRules_Actions AuditMode
```

`harden-usb.ps1` prints the full rollback set when it runs, and `README.md` lists it.

## Scope

Apart from the Defender scan it calls, the checks are heuristic: they match file shapes
that malware often uses, not behaviour. A signed, well-disguised payload will not trip
them.

A BadUSB device that presents itself as a keyboard and types commands is a hardware
attack, and nothing here addresses it.

Drives larger than `-MaxScanGB` (256 by default) are not scanned in full - only the flagged
executables are, since sweeping a multi-terabyte disk takes hours. The log and the verdict
both say when this happened.
