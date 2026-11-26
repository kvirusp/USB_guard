# USB Guard

Automatic inspection of removable drives on insertion, for this Windows machine.
Built 2026-08-20.

**Installing this for the first time? Read `FIRST-RUN.md` instead.** It walks through the
install in order, says what each step changes, and covers how to read the output. This
file is the reference you come back to afterwards.

Two independent layers:

1. **`harden-usb.ps1`** - stops code running from removable media at all.
2. **`usb-guard.ps1`** - inspects every drive as it arrives and tells you what is on it.

Layer 1 is prevention, layer 2 is visibility. Neither replaces the other.

---

## Install (both steps need an ELEVATED PowerShell)

```powershell
Set-ExecutionPolicy Bypass -Scope Process -Force
.\harden-usb.ps1
.\install-usb-guard.ps1
```

The installer registers a scheduled task, **USB Guard**, running as **SYSTEM at
startup** - not at logon. It therefore watches from boot, before anyone signs in.
SYSTEM also supplies the elevation `Start-MpScan` needs; without it the Defender
scan is the one check that silently fails.

It also puts a **USB Guard** shortcut on the desktop, opening the console app
below.

---

## What the hardening changes

| Change | Effect |
|---|---|
| `DisableRemovableDriveScanning = false` | Defender was configured to **skip** removable drives. This was off on this machine and is invisible in the Windows Security GUI. |
| ASR `b2b3f03d-…` | Blocks untrusted/unsigned processes running from USB. This is the rule that actually stops execution. |
| ASR `5beb7efe-…`, `d3e037e1-…` | **Audit only, deliberately.** Obfuscated scripts and JS/VBS launching downloads. Both false-positive on ordinary dev work - minified JS reads as "obfuscated". They log what *would* have been blocked without breaking anything. |
| `NoDriveTypeAutoRun = 0xFF`, `NoAutorun = 1` | No AutoRun or AutoPlay for any drive type. |
| `autorun.inf` → `@SYS:DoesNotExist` | Windows cannot act on an `autorun.inf` even if present. |

Rollback commands print at the end of the hardening script.

**Not available in the Windows Security GUI:** removable-drive scanning and ASR
rules are policy/PowerShell only. AutoPlay lives in Settings → Bluetooth &
devices → AutoPlay, not in Security.

---

## What the scanner checks

Read-only enumeration. It never executes anything from the drive; `autorun.inf`
is read as plain text.

1. `autorun.inf` at root - logs the full contents so you can see what it *wanted* to run
2. Executables and scripts - 21 extensions (`.exe .scr .bat .ps1 .vbs .js .hta .lnk .msi` …)
3. `.lnk` shortcuts at the drive root - the classic worm pattern: hide the real folders, leave shortcuts
4. Hidden **+** system files - the attribute combination normal files rarely have
5. Double extensions - `invoice.pdf.exe`
6. Right-to-left override characters in filenames - used to disguise the real extension
7. Full Microsoft Defender scan of the drive
8. Defender/ASR events from the last 10 minutes - so a *blocked* execution attempt still shows up

Result: a popup summary (auto-dismisses after 20s) plus a full log.

**Log:** `C:\ProgramData\UsbGuard\usb-guard.log`

---

## Usage

```powershell
# scan a drive on demand
.\usb-guard.ps1 -DriveLetter E

# log only, no popup
.\usb-guard.ps1 -DriveLetter E -NoPopup

# watch the log live
Get-Content C:\ProgramData\UsbGuard\usb-guard.log -Wait -Tail 40

# task state
Get-ScheduledTask -TaskName 'USB Guard'
Get-ScheduledTaskInfo -TaskName 'USB Guard'
```

Uninstall: `Unregister-ScheduledTask -TaskName 'USB Guard' -Confirm:$false`

---

## Verification performed

Tested against a fabricated drive (`subst` onto a folder containing an
`autorun.inf` with an `open=` directive, a `.exe`, a `.bat`, a root `.lnk`, a
hidden+system file, and `invoice.pdf.exe`). All five categories were detected.

One bug was found and fixed during that test: `.lnk` files at a drive root were
missed, because .NET reports `DirectoryName` as `X:\` rather than `X:`. Worth
remembering - the check looked correct and silently matched nothing.

The Defender scan step fails without elevation, which is why the task runs with
highest privileges. If the log ever shows `Defender scan FAILED`, the task is not
elevated and that check is not running.

---

## Limitations

- **Not an antivirus.** Detection beyond Defender is heuristic: it flags file
  *shapes* that malware commonly uses, not malicious behaviour. A signed,
  well-disguised payload will not trip any of the heuristics.
- **Findings are not verdicts.** A legitimate installer USB will trip the
  executable check every time. The output tells you what is there; you decide.
- **Only fires on drives that get a letter.** A device presenting no mountable
  volume is not seen.
- **Nothing here stops a malicious USB *controller*** - a BadUSB device
  impersonating a keyboard is a hardware attack and none of this touches it.

---

## What this interferes with

### No effect

- **Installed applications.** Nothing here touches software on internal drives.
  The USB ASR rule scopes to removable media only.
- **Compilers, IDEs, SDKs, package managers, Docker, WSL.** Untouched.
- **Building and running your own apps** from `C:`, `D:`, `E:`, `G:` - all report
  as *Fixed*, so the removable-media rule does not apply to any of them.
- **Windows Update, drivers, existing Defender exclusions.** Unchanged.

### Real friction

- **Portable apps on a USB stick will be blocked** if unsigned. If you need one: plug in, copy to the internal disk, run it
  there. Or set that rule to `AuditMode` for the session.
- **No AutoPlay prompt** when you plug in a phone, camera or SD card. No more
  "Import photos" dialog - open Explorer instead. This is the change you are
  most likely to notice day to day.
- **Every insertion triggers a scan and a popup.** Use `-NoPopup`, or unregister
  the task, if that becomes tiresome.
- **A big external drive is not fully scanned.** Over `-MaxScanGB` (default 256)
  only flagged executables are scanned, because a full sweep of a multi-terabyte
  disk would run for hours. The skip is stated in the log *and* in the verdict.

### Deliberately set to audit rather than block

The two ASR rules beyond the USB one are the ones that break developer machines:

- `5beb7efe-…` **obfuscated scripts** - minified or bundled JavaScript is
  indistinguishable from obfuscated malware to this heuristic. Webpack output,
  packed PowerShell and some installers all trip it.
- `d3e037e1-…` **JS/VBS launching downloaded executables** - normal behaviour for
  a fair number of installers and node/Electron tooling.

Both log to `Microsoft-Windows-Windows Defender/Operational` (event ID **1122** =
audited, **1121** = blocked). Review after a few weeks:

```powershell
Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-Windows Defender/Operational'; Id=1121,1122} -MaxEvents 50 |
    Select-Object TimeCreated, Id, Message | Format-List
```

If the audit log stays quiet through normal work, promote them to `Enabled`. If
it is full of your own build output, leave them auditing or drop them.

### Turning individual pieces off

```powershell
# stop blocking USB execution, keep watching
Add-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 -AttackSurfaceReductionRules_Actions AuditMode

# get AutoPlay prompts back
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name NoDriveTypeAutoRun,NoAutorun

# stop the scanner, keep the hardening
Unregister-ScheduledTask -TaskName 'USB Guard' -Confirm:$false
```

---

## The console app (desktop shortcut)

`usb-guard-console.ps1`, opened by the **USB Guard** desktop shortcut. It
self-elevates, since scanning and formatting both need administrator.

The shortcut is marked **Run as administrator**, so it opens one elevated window titled
**USB Guard**. Before 2026-10-02 it opened a normal console first, which relaunched itself elevated:
two windows, the second titled only with the path to powershell.exe, which looked like something
unidentified running. The self-elevation is still there as a fallback if the flag is ever lost.

```
  1) Scan a drive
  2) Format a drive   (NTFS / FAT32 / exFAT)
  3) View log
  4) Protection status
  5) Exit
```

**Protection status** is the useful one - it reports whether each layer is
actually active (real-time protection, removable-drive scanning, the USB ASR
rule, AutoRun policy, and whether the watcher task is running and as whom).
Worth checking after any Windows feature update, which can reset policy.

### Formatting - the safety rules

Formatting destroys data, so the guard rails are deliberate:

- **Removable drives only.** Fixed disks are never listed and are refused if
  typed. Your `C:`, `D:`, `E:`, `G:` all report as *Fixed*, so none of them can
  be selected even by accident.
- **Contents are shown first** - file count and top-level names, because a size
  in gigabytes is abstract and a list of filenames is not.
- **Two confirmations**: type the drive letter, then type `FORMAT`.
- **FAT32 over 32 GB is caught before it fails.** Windows' own formatter refuses
  it. The app warns and points at exFAT, which has the same broad compatibility
  with no 4 GB per-file limit.
- Every format is written to the log.

Which filesystem:

| | Use when |
|---|---|
| **NTFS** | Windows only. Any size, any file size. |
| **FAT32** | Maximum compatibility - car stereos, cameras, TVs. Max 4 GB per file, and ≤32 GB volumes. |
| **exFAT** | Nearly as portable as FAT32, no 4 GB limit. Usually the right answer for a big stick. |

---

## Does it protect a machine nobody is logged into?

**Blocking: yes, always.** The hardening is machine-wide - Defender ASR rules,
the `HKLM` AutoRun policy, the `autorun.inf` mapping and removable-drive
scanning all apply at the login screen, on the lock screen, and under any user
account. Nobody needs to be signed in.

**Inspection and logging: yes**, because the task runs as SYSTEM from startup
rather than at logon. It is watching from boot.

**The popup: no.** With nobody signed in there is no session to display it in,
so `msg.exe` no-ops. The finding is still written to the log and you see it when
you next log in.

**What it does not stop:** a BadUSB device that presents itself as a keyboard -
that is a hardware attack, and no file scanner sees it. Nor anyone with physical
access and administrator rights, who can simply switch all of this off. This
raises the bar against malicious *storage*; it is not a defence against someone
with hands on the machine.
