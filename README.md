# Nemesis IR Tools

PowerShell incident-response toolkit for **NemesIIS (CVE-2026-142748)**, the ASP.NET / IIS runtime-compilation code injection disclosed 2026-12-08 and added to CISA KEV on 2026-12-09. The tools are read-only on the host, need no internet (except the exposure scanner) and work three ways: run as a `.ps1`, paste into a PowerShell console, or deploy as a Datto RMM component. They run on Windows PowerShell 5.1 and PowerShell 7.

## Quick start for tonight

Grab the single-file scripts from [`standalone/`](standalone/). Each one carries its own copy of the IOCs, so you don't need anything else.

**1. Triage one server (elevated PowerShell, from the folder holding the script):**

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Invoke-NemesisCompiledTriage.ps1 -CollectEvidence
```

Reports go to `%ProgramData%\NemesisIR\<host>_triage_<time>\` (`nemesis-triage_<host>.md`, `.html` and `.json`, the `_manifest.csv` and `_manifest.json` file list, and `nemesis-evidence_<host>.zip` when you pass `-CollectEvidence`). Relative paths such as `-OutputDir out` are taken from the folder you are in. The last line is always `VERDICT: <verdict> | exit <code>`.

If logs or event logs are locked, add `-UseVSS` to read them from a shadow copy (admin only; the tool deletes any shadow copy it created).

**2. Paste into a console** (RDP or ScreenConnect, no file copy): set options as environment variables first, then paste the whole of `standalone\Invoke-NemesisCompiledTriage.ps1`:

```powershell
$env:CollectEvidence = 'true'      # optional
$env:Days = '30'                   # optional, default 45
# now paste the script; it prints the verdict and leaves your session open
```

**3. Datto RMM component:** create a PowerShell component and paste in `standalone\Invoke-NemesisCompiledTriage.ps1`. Add the input variables you need (all optional):

| Variable | Type | Example | Meaning |
|---|---|---|---|
| `CollectEvidence` | Boolean | `true` | zip flagged files and reports |
| `UseVSS` | Boolean | `false` | read locked files from a shadow copy |
| `Days` | String | `45` | how far back to look in logs |
| `UdfSlot` | String | `12` | write the verdict to Custom12 (HKLM\SOFTWARE\CentraStage\Custom12) |
| `ScanRoot` | String | `D:\sites;E:\apps` | extra folders to scan, `;` separated |
| `LogPath` | String | `D:\iislogs` | extra IIS log folders or files |
| `OutputDir` | String | `C:\IR` | where reports go |

Exit codes drive the component result: **0** no evidence, **1** suspicious, **2** confirmed compromise, **3** incomplete coverage, **4** clean but unpatched or restart pending. Datto keeps only the start of long output, so the verdict prints first and last. The triage and patch scripts relaunch themselves in 64-bit PowerShell under the 32-bit Datto agent.

Variables that clash with Windows' own (`Path`, `WinDir`) are never read directly: use `LogPath` or `TargetWinDir` instead. Any option can also be given as `NIR_<Name>`.

**4. Check and install the patches** (dry run by default; installs nothing until you add `-Install`, and never restarts without `-AllowReboot`):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-NemesisPatches.ps1
powershell -NoProfile -ExecutionPolicy Bypass -File .\Install-NemesisPatches.ps1 -Install -IncludeRelated
```

In Datto, set the variables `Install=true` and (optionally) `IncludeRelated=true` and `AllowReboot=true`.

**If the verdict is "Confirmed compromise":** don't reboot or reimage yet. Isolate the host from the network but keep it powered on, capture memory first, then run with `-CollectEvidence`, then follow the numbered next steps in the report (they include rotating machine keys and rebuilding).

## Tools

| Script | What it does |
|---|---|
| `Invoke-NemesisCompiledTriage.ps1` | Host triage. Walks `Temporary ASP.NET Files` (Framework and Framework64, plus any custom `tempDirectory`), parses every `.compiled` file (virtualPath, assembly, timestamps), scans `App_Web_*.dll` for payload evidence (strings, resources, base64, suspicious APIs, webshell markers), reports unexpected `.txt` and other files with a preview, hash and timestamps, then checks patch state, IIS config, machine keys, IOC files, event logs, IIS logs, persistence and w3wp children. Ends with a verdict and next steps. |
| `Invoke-NemesisLogHunt.ps1` | PowerShell port of OffSeq's `hunt_iis_logs.py`. Same rules, same JSONL output and summary as the Python tool (checked byte for byte against every upstream fixture), plus a verdict. |
| `Test-NemesisExposure.ps1` | PowerShell port of OffSeq's `nemesiis_exposure.py`: non-exploiting external check of an IIS site (sends benign probes only, refuses exploit-shaped paths). |
| `Install-NemesisPatches.ps1` | Finds the missing NemesIIS .NET KB (and, with `-IncludeRelated`, the separate IIS OS updates), installs only with `-Install`, verifies, never restarts without `-AllowReboot`. |

Run any script with `Get-Help .\<script>.ps1 -Full` for every parameter.

## Verdicts and exit codes

| Exit | Verdict | Meaning |
|---|---|---|
| 0 | No evidence | All checks ran and found nothing |
| 1 | Suspicious | Leads that need a human (odd files in the compile cache, probe hits in logs) |
| 2 | Confirmed compromise | Strong evidence: breakout `.compiled` virtualPath, payload assembly, IOC hash, w3wp spawning shells |
| 3 | Incomplete coverage | Some checks could not run; the report says which and why ("check could not run: reason") |
| 4 | Unpatched | No evidence found, but the fix is missing, unavailable (2012/R2), or waiting on a restart |

Compromise beats suspicious, suspicious beats unpatched, unpatched beats incomplete. Every check runs in its own try/catch, so one failure never stops the others.

## Machine keys

The triage tool reports where each `<machineKey>` lives (web.config, machine.config or the registry), whether it is explicit or auto-generated, the algorithm, and a short SHA-256 fingerprint so you can tell keys apart. It **never prints key values** (the tests check this). Explicit keys on a host that was exposed to NemesIIS or IIS2Bleed must be rotated, and all sessions invalidated.

## Patches

See [docs/patches.md](docs/patches.md) for the KB for each OS and .NET branch. The separate IIS vulnerabilities are listed on their own in [docs/related-cves.md](docs/related-cves.md):

- **CVE-2026-145705 (IIS2Bleed)**: HTTP.sys memory over-read that can leak the machineKey; Windows cumulative update of 2026-12-08.
- **CVE-2026-105519**: IIS path-equivalence access bypass; out-of-band cumulative update of 2026-12-10 (also includes the 2026-12-08 update).

## Locked files, permissions and offline analysis

See [docs/permissions-and-locked-files.md](docs/permissions-and-locked-files.md). In short: files are opened read-only with full sharing; if that fails the tool copies the file to a temp folder; with `-UseVSS` it reads from a shadow copy. Event logs fall back to a `wevtutil epl` export. It never stops services or kills processes. For a mounted disk image, use `-OfflineRoot E:\` (and `-EvtxPath` for exported logs).

## Developing

```bash
python3 tools/gen_iocs.py        # iocs/nemesiis-iocs.json and .csv
python3 tools/gen_docs.py        # docs/patches.md and docs/related-cves.md
python3 tools/make_samples.py    # test fixtures in samples/
pwsh -NoProfile -File tests/Run-Tests.ps1   # builds standalone/ then runs Pester 5
```

Edit `src/`, never `standalone/` (the build inlines `src/common/*.ps1` and embeds the IOCs). The build lint rejects anything that breaks Windows PowerShell 5.1 or console pasting: non-ASCII, backticks, here-strings, lines starting with `else`/`catch`, ternaries, `??`, `&&`.

The tests mock the Windows-only parts (Get-HotFix, Get-WinEvent, the registry, locked files, access denied, wevtutil). They have not been run against a live compromised IIS host, so treat the first real run as a pilot.

## Credits

- The `.compiled` breakout pattern and indicators come from the VulnCheck write-up, dinosn's PoC repository, Huntress, Elastic Security Labs and nemesiis.org; see `iocs/nemesiis-iocs.json` for every source link.
- `Invoke-NemesisLogHunt.ps1` and `Test-NemesisExposure.ps1` are ports of [offseq/nemesiis-check](https://github.com/offseq/nemesiis-check) (MIT, Copyright (c) 2026 OffSeq).

MIT licensed; see [LICENSE](LICENSE).
