# UMBRA
A local, Kibana-style change log and SIEM-lite dashboard for one Windows PC. No pip packages, no cloud, no ad network — everything stays in `C:\ChangeLedger`.

## Set up (elevated PowerShell, from this folder)
    powershell -ExecutionPolicy Bypass -File .\Install.ps1
    powershell -ExecutionPolicy Bypass -File .\Enable-FullLogging.ps1
    powershell -ExecutionPolicy Bypass -File .\Install-Sysmon.ps1   # or enable Windows' built-in Sysmon feature instead
    python test_smoke.py
    powershell -ExecutionPolicy Bypass -File .\Test-Live.ps1
    python C:\ChangeLedger\app\viewer.py                              # http://127.0.0.1:8765

The first visit asks you to create the only account. To reset it, delete `C:\ChangeLedger\users.json` as administrator and restart the viewer.

## What it captures
Sign-ins/lockouts, programs started (with command lines) and ended, PowerShell script contents, services/tasks/startup/software drift, USB devices, printing, VPN connects, BitLocker status, firewall/Defender events, DLL loads (unsigned), remote-thread injection, raw disk reads, suspicious named pipes, network connections + DNS lookups (via Sysmon), file creates/deletes system-wide (via Sysmon) plus edits in Desktop/Documents/Downloads, browser **titles and URLs** (not page content), and which app has focus once a minute (window title, not window content).

## Deliberately NOT captured
Keystrokes, clipboard contents, screenshots, microphone/camera/location, message or call content, full page content, file contents. These are what separate a change log from spyware, so they're left out regardless of whose machine this is.

## Tabs
Overview (AI/rule-based review + charts), Alerts (grouped), Discover (search), Processes, Network, Connections (live), Files, Web, Apps, Integrity (baseline drift), Inventory, Ask.

Shortcuts: `/` searches, `Esc` closes details. Pruned events are kept in `C:\ChangeLedger\archive` (this folder grows; clear old months yourself).

## Notes
- Theme switcher and the "Hide this tool" filter are in the top bar; theme choice is saved in the browser.
- The Ask tab uses local search, or a locally-run Ollama model if you install one — nothing is sent off the PC either way.
- Re-baseline after approved changes: run `Snapshot.ps1` (elevated) again.
- Full-logging command lines can contain passwords; treat `changes.db` and any webhook destination as sensitive.
- Uninstall: `Unregister-ScheduledTask ChangeLedger-* -Confirm:$false; Remove-Item C:\ChangeLedger -Recurse -Force`

## v3
- Check integrity and collector health: `python C:\ChangeLedger\app\ledger.py`
- Off-box copy: set `forward_file` in `config.json` to a share that SYSTEM can write to.
- The hash chain catches edits and deletions, but an administrator can rebuild it, or cut off its newest entries. Compare with the off-box copy.
- Upgrade: rerun `Install.ps1`, then `Install-Sysmon.ps1`. Events stored before v3 are not chained.
