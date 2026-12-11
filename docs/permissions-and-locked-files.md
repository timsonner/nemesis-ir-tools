# Permissions, locked files and offline analysis

The tools only read. They never stop services, kill processes, change ACLs or take ownership. When something can't be read, the check records why and the run ends with **Incomplete coverage** (exit 3) instead of an error.

## What needs elevation

At start-up the triage tool prints whether it runs as admin, as SYSTEM, and in 32-bit PowerShell, and lists the checks that need elevation:

| Check | Without admin |
|---|---|
| Temporary ASP.NET Files, machine.config, web.config | Usually readable; app pool folders may be denied |
| IIS logs (`inetpub\logs\LogFiles`) and HTTPERR | Often denied |
| Security event log (4688) | Denied |
| Application, PowerShell, Sysmon event logs | Usually readable |
| Registry AutoGenKeys, scheduled tasks folder | Partly denied |
| `-UseVSS`, robocopy backup-mode copy, `wevtutil epl` of Security | Need admin |

Datto runs components as SYSTEM, which covers all of these. Under the 32-bit Datto agent the scripts relaunch in 64-bit PowerShell (via `Sysnative`) so they see the real `System32` and `Framework64`.

## How files are read

For every artifact (log, `.compiled`, assembly, config) the tool tries, in order:

1. **Live, shared read**: `[IO.File]::Open(path, Open, Read, ReadWrite|Delete)`. This works on IIS logs that w3wp has open for writing and on most files held by other processes.
2. **Copy to a temp working folder** (`%TEMP%\NemesisIR-work-*`): `File.Copy`, then `robocopy /B` (backup mode, admin) if that fails.
3. **Volume shadow copy**, only with `-UseVSS` and only as admin: creates a shadow copy of the volume, reads the file from it, and deletes every shadow copy it created when the run ends (even on failure).

Each artifact is recorded in the manifest with how it was read (`live`, `copy`, `backup-copy`, `vss`, `export`, `unreadable`), where it was read from, and the SHA-256 of the original file when it could be read (hashing is capped for very large files). The error kind (`locked`, `access-denied`, `not-found`) and a hint (`needs elevation`, `try -UseVSS`) go into the coverage section.

Temp copies are deleted at the end unless you pass `-KeepWorkingCopies`.

## How event logs are read

1. `Get-WinEvent -FilterHashtable` on the live log, with "no events found" treated as a clean result, not an error.
2. If that is denied or the log is busy: `wevtutil epl <log> <temp>.evtx` with the same time filter, then `Get-WinEvent -Path` on the export.
3. The result says which happened: `ok`, `no-events`, `not-found` (log doesn't exist, for example Sysmon not installed), `access-denied`, or `failed`, and whether it came from the `live` log, an `export`, or `offline` files.

## Offline analysis

To examine a mounted image or a copied system drive:

```powershell
.\Invoke-NemesisCompiledTriage.ps1 -OfflineRoot E:\ -EvtxPath E:\Windows\System32\winevt\Logs\Application.evtx,E:\Windows\System32\winevt\Logs\Security.evtx
```

`-OfflineRoot` maps `Windows`, `ProgramData` and `inetpub` to the image, skips live-only checks (processes, Get-HotFix, the live registry) and picks up `.evtx` files from `Windows\System32\winevt\Logs` automatically. `-LogPath` adds IIS log folders copied from elsewhere.

## Evidence preservation

If you suspect compromise: keep the host powered on, isolate it from the network, capture memory first (and w3wp process dumps if you can), then run with `-CollectEvidence`. Don't reboot, patch or reimage until the evidence is safe; a reboot clears the in-memory payload and w3wp state.
