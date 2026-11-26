# Work log

## 2026-10-02

- Issue: the desktop shortcut started PowerShell without elevation and the script relaunched itself elevated, so a window flashed and a second one appeared.
- Fix: the shortcut is marked "Run as administrator" (the installer sets this too) and the window is titled "USB Guard".
- Not verified: the shortcut was not launched after the change, because it needs an administrator prompt.
