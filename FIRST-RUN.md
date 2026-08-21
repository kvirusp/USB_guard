# USB Guard - first run

A walkthrough for installing this the first time, on a machine that has never had it.
`README.md` is the reference; this is the order to do things in and what you should expect
to see at each step.

Budget about ten minutes, most of it reading output rather than typing.

---

## Before you start, know what you are agreeing to

This changes machine-wide Windows settings. Not a lot of them, and every one is
reversible, but they are not scoped to your user account and they are not scoped to one
drive.

The change you will actually notice, every day, is that **AutoPlay stops appearing**. Plug
in a phone, a camera or an SD card and no "Import photos" dialog opens. Open Explorer
instead. If that will annoy you more than it protects you, decide now rather than after.

The second change worth knowing up front: **unsigned programs on a USB stick will refuse
to run**. That is the point of the tool, but if you routinely run portable applications
from a stick, you will hit it. The workaround is to copy the program to the internal disk
and run it from there.

Everything on your internal drives is untouched. Your compilers, IDEs, package managers,
Docker and WSL are untouched, and so is anything you build and run from `C:`, `D:`, `E:`
or `G:` - all of those report to Windows as fixed disks, and the blocking rule applies
only to removable media.

---

## What you need

- Windows 10 or 11.
- An **administrator** account. Both install steps need an elevated PowerShell; without
  elevation the Defender parts fail silently, which is the worst possible outcome because
  it looks like it worked.
- Microsoft Defender running. This is not a replacement for it, it configures and calls it.

Nothing to download, no dependencies, no internet access required.

---

## Step 1 - open PowerShell as administrator

Right-click the Start button, choose **Terminal (Admin)** or **Windows PowerShell (Admin)**,
and accept the UAC prompt.

Confirm you are actually elevated, because the rest depends on it:

```powershell
([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrators')
```

It must print `True`. If it prints `False`, close the window and start again; do not
continue.

Then move into this folder:

```powershell
cd <the folder containing this file>
Set-ExecutionPolicy Bypass -Scope Process -Force
```

`-Scope Process` matters: it relaxes script execution for this window only, and the
setting dies when you close it. It does not weaken the machine.

---

## Step 2 - apply the hardening

```powershell
.\harden-usb.ps1
```

This is the prevention layer. It takes a few seconds and prints what it changed.

Three things it does that you cannot do through the Windows Security window, because they
are policy settings with no interface:

- Turns removable-drive scanning back **on** in Defender. It is frequently off, and there
  is no visible indication anywhere in the GUI that it is off.
- Enables the attack-surface-reduction rule that blocks untrusted programs running from
  USB. This is the rule that actually stops an execution.
- Disables AutoRun and AutoPlay for every drive type, and neutralises `autorun.inf` so
  Windows cannot act on one even if a stick carries it.

It also enables two further ASR rules in **audit mode only**, deliberately. Those two
generate false positives on ordinary development work - minified JavaScript is
indistinguishable from deliberately obfuscated script to the heuristic. In audit mode they
record what they *would* have blocked without breaking anything, so you can decide later
with evidence instead of guessing. `README.md` has the command to review that log.

**Read the last few lines before moving on.** The script prints the rollback commands for
everything it just did. That is the moment to copy them somewhere, not later.

---

## Step 3 - install the watcher

```powershell
.\install-usb-guard.ps1
```

This registers a scheduled task named **USB Guard** and puts a **USB Guard** shortcut on
your desktop.

The task runs **as SYSTEM, at startup** - not at logon, and not as you. Both details are
deliberate:

- Starting at boot means the machine is watched before anyone signs in, which is exactly
  when an unattended machine is most interesting to someone with a USB stick.
- Running as SYSTEM supplies the elevation that `Start-MpScan` requires. Without it the
  Defender scan is the one check that fails quietly while everything else appears to work.

---

## Step 4 - confirm it is actually on

Do not skip this. Every layer here can fail in a way that looks like success.

Open the **USB Guard** shortcut on the desktop and choose **4) Protection status**.

You want every line to report as active: real-time protection, removable-drive scanning,
the USB ASR rule, the AutoRun policy, and the watcher task running as SYSTEM. If any line
disagrees, the corresponding protection is not there, whatever the install output said.

From the command line, the equivalent checks:

```powershell
Get-ScheduledTask     -TaskName 'USB Guard'
Get-ScheduledTaskInfo -TaskName 'USB Guard'
Get-MpPreference | Select-Object DisableRemovableDriveScanning, AttackSurfaceReductionRules_Ids
```

**Re-check this after any Windows feature update.** Feature updates can reset policy
settings, and they do it without telling you.

---

## Step 5 - try it on a real stick

Take a USB stick you already have and plug it in.

Within a few seconds you should get a popup summary, which dismisses itself after twenty
seconds. Whatever the popup said, the full detail is in the log:

```powershell
Get-Content C:\ProgramData\UsbGuard\usb-guard.log -Tail 40
```

To watch a scan as it happens, leave this running in a window and plug the stick in:

```powershell
Get-Content C:\ProgramData\UsbGuard\usb-guard.log -Wait -Tail 40
```

You can also scan any drive on demand, without waiting for an insertion:

```powershell
.\usb-guard.ps1 -DriveLetter E
```

### Reading the result

**A finding is not a verdict.** This matters more than anything else in this document.

An ordinary installer stick will trip the executable check every single time, because it
is full of executables. That is not a detection, it is a description. The tool reports
what is on the drive and which shapes are worth a second look; deciding what it means is
yours.

What genuinely deserves attention: an `autorun.inf` that names something to run, shortcut
files sitting at the root of a drive whose real folders have gone missing, files that are
both hidden and system, a name like `invoice.pdf.exe`, or a right-to-left override
character hiding the true extension. Those are shapes that legitimate files rarely have.

---

## If something goes wrong

**"Defender scan FAILED" in the log.** The task is not running elevated. That one check is
not happening. Re-run `install-usb-guard.ps1` from an elevated prompt.

**Nothing happens when you insert a drive.** Check the task exists and is Ready with
`Get-ScheduledTask -TaskName 'USB Guard'`. Also worth knowing: the watcher only fires for
drives that receive a drive letter. A device that presents no mountable volume is never
seen.

**A script refuses to run at all.** `Set-ExecutionPolicy Bypass -Scope Process -Force` was
not run in this window, or the window is not elevated.

**A portable app on a stick will not start.** Working as intended. Copy it to the internal
disk and run it there, or put the USB rule into audit mode for the session - the command
is in `README.md`.

---

## Undoing it

Any part can be reversed independently, and none of it requires reinstalling anything.

```powershell
# stop the scanner, keep the hardening
Unregister-ScheduledTask -TaskName 'USB Guard' -Confirm:$false

# get AutoPlay prompts back
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -Name NoDriveTypeAutoRun,NoAutorun

# stop blocking USB execution, keep watching
Add-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 -AttackSurfaceReductionRules_Actions AuditMode
```

The full rollback set is printed by `harden-usb.ps1` when it runs, and listed in
`README.md`.

---

## What this does not do

Stated plainly, because a security tool that oversells itself is worse than none.

- **It is not an antivirus.** Beyond the Defender scan it calls, every check is heuristic.
  It recognises the *shapes* malware commonly takes, not malicious behaviour. A signed,
  competently disguised payload trips nothing here.
- **It does not stop a malicious USB controller.** A BadUSB device that presents itself as
  a keyboard and types commands is a hardware attack. Nothing in this tool touches it, and
  no amount of file inspection would.
- **It does not fully scan very large drives.** Past `-MaxScanGB` (256 by default) only the
  flagged executables are scanned, because sweeping a multi-terabyte disk would take hours.
  When that happens it is stated in the log and in the verdict, not hidden.
- **It does not decide for you.** It reports. You judge.
