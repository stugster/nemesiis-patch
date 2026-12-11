# nemesiis-patch

One PowerShell script for Windows servers that run IIS, covering three Microsoft vulnerabilities fixed in December 2026:

| CVE | Name | What it is | Fixed by |
|---|---|---|---|
| CVE-2026-142748 | NemesIIS | Unauthenticated remote code execution in ASP.NET on .NET Framework (CVSS 9.8). ASP.NET Core and .NET 5+ are not affected | December 2026 .NET Framework cumulative update |
| CVE-2026-145705 | iis2bleed | Out-of-bounds read in HTTP.sys HTTP/2 and HTTP/3 range handling (CVSS 7.5). Can leak `web.config` or crash the server | December 2026 Windows cumulative update |
| CVE-2026-105519 | | IIS vulnerability that lets an unauthenticated attacker bypass application access restrictions. Microsoft rates it Critical and reports active exploitation. Depending on the application it can expose data, reach protected functions, crash the server or run code | Out-of-band Windows cumulative update, 10 December 2026 (table below) |

The script checks for signs of compromise and saves the evidence **before** anything changes, installs the updates, restarts, then checks the updates applied by itself after the restart.

## Quick start

Copy `nemesiis-patch.ps1` to the server and run it in an elevated PowerShell. If you downloaded it from GitHub, unblock it first:

```powershell
Unblock-File .\nemesiis-patch.ps1
.\nemesiis-patch.ps1
```

With no options at the console you get a menu:

```
  Press:
  1. Check for signs of compromise (and save evidence)
  2. Run the updates
  3. Check the updates applied
  4. Do it all (1, 2, restart, then 3 runs by itself after the restart)
  Q. Quit
```

Option 2 offers to run option 1 first if no check has run in the last 24 hours, because patching and restarting destroy evidence. Options 2 and 4 ask before restarting.

## Options

Any of these skips the menu. They can be combined.

| Option | What it does |
|---|---|
| `-Hunt` | Check for signs of compromise and save evidence |
| `-Update` | Install the updates |
| `-Verify` | Check the updates applied |
| `-All` | `-Hunt` then `-Update`. Verification runs by itself after the restart |
| `-NoReboot` | Never restart |
| `-ForceReboot` | Restart without asking, even on Exchange or after the hunt found something |
| `-SkipWindowsCU` | Install only the .NET Framework update, not the Windows cumulative update |
| `-UseWSUS` | Search the server's configured update source (WSUS) instead of Windows Update |
| `-NetUpdate <path or URL>` | Install this .NET `.msu` instead of looking it up in the Microsoft Update Catalog |
| `-LookbackDays <n>` | How far back the hunt looks. Default 30 |
| `-MaxLogCopyGB <n>` | If the IIS logs in the window are bigger than this, copy only the files with hits. Default 5 |
| `-AllowChild <names>` | Programs an IIS app legitimately starts. Allowed only when they run from inside an IIS site folder. Default `IronCefSubprocess.exe` (IronPDF) |
| `-NinjaField <name>` | NinjaOne device custom field to write the status to. Default `nemesiisStatus` |

Examples:

```powershell
.\nemesiis-patch.ps1 -Hunt
.\nemesiis-patch.ps1 -Update -NoReboot
.\nemesiis-patch.ps1 -All -ForceReboot
.\nemesiis-patch.ps1 -Verify
```

From cmd, or as a NinjaOne automation script (runs as SYSTEM; set the timeout to 90 minutes):

```
powershell.exe -ExecutionPolicy Bypass -File .\nemesiis-patch.ps1 -All
```

With no options and no console (NinjaOne), it runs `-All`.

## What each step does

### 1. Hunt

Runs first, because patching and restarting destroy evidence. It uses CERT-EU's hunting leads, which are leads, not confirmed indicators.

- **Snapshot:** running processes with command lines, `netstat -ano`, scheduled tasks.
- **Programs started by `w3wp.exe`:** live now, plus history from Security event 4688 (needs process creation auditing) and Sysmon event 1 (if installed). `csc.exe`, `vbc.exe`, `cvtres.exe`, `conhost.exe` and `WerFault.exe` are normal ASP.NET children and are not alerted on.
- **IIS and HTTP.sys error logs:** `/.../` and `\..\` paths, cookieless `(X(` tokens, encoded Unicode quotes and line separators such as `%E2%80%A8`, and paths over 1,024 characters. Progress is shown as it goes.
- **Web roots:** every IIS site, application and virtual directory, read from `applicationHost.config` (so Exchange OWA and ECP are included). Flags script and binary files (`.aspx`, `.ashx`, `.asmx`, `.config`, `.dll`, `.exe`, `.ps1` and similar) created or changed in the window. Changes made by Windows updates are recorded in `changed-web-files.csv` but do not alert. A file counts as a Windows update change if it has a valid Microsoft signature (embedded or through a Windows catalog), or if it is under `C:\Windows` and was written between 30 minutes before and 12 hours after a successful Windows Update install; the CSV's Verdict column then names the update and its KB. This covers RD Web Access and RDS broker servers, where cumulative updates replace the files under `C:\Windows\Web\RDWeb` (for example `TSPortalWebPart.dll`, `RDWebServiceAsp.dll` and `login.aspx`).
- **Temporary ASP.NET Files:** generated source containing Unicode line separators or code that starts processes. ASP.NET usually deletes generated source, so a clean result here proves nothing on its own.
- **Microsoft Defender detections**, new accounts (event 4720), and additions to Administrators (4732), Domain Admins (4728) and Enterprise Admins (4756). Every one is recorded in `account-changes.csv` with who made the change. On a member server they all alert. On a domain controller, where admins create domain accounts every week, only changes made by the server itself alert: by `SYSTEM`, `LOCAL SERVICE`, `NETWORK SERVICE`, a computer account (name ending in `$`) or an `IIS APPPOOL` identity. Code running inside `w3wp.exe` would show up as one of those. Changes made by named admin accounts are recorded but do not alert.
- **Event logs exported:** Security, System, Application, Sysmon and Defender (those that exist).

Everything is zipped to `C:\Nemesiis-patch\Evidence\Evidence-<server>-<time>.zip` with a `.sha256` file alongside. Nothing is uploaded anywhere.

### 2. Update

- Searches Windows Update directly, skipping WSUS and NinjaOne patch approval, and lists everything it offers.
- Installs the newest .NET Framework update offered, and the 2026-12 Windows update, skipping previews. Windows Update names it `2026-12 Cumulative Update for Windows ...` on servers and older Windows 11 builds, and `2026-12 Security Update (KBxxxxxxx)` on newer Windows 11 builds; both are accepted.
- The 10 December out-of-band update is also titled `2026-12 Cumulative Update for ...`, contains the 8 December update, and replaces it in Windows Update, so it is picked up the same way. If the Windows build is still below the fixed build and Windows Update offers nothing (for example a WSUS server that has not approved it), the log names the KB to approve or download.
- **If Windows Update does not offer a .NET update** and .NET is still unpatched (seen on Server 2019 with .NET 4.7.2), it:
  1. checks whether the update is already installed and only waiting for a restart;
  2. otherwise looks up the matching December 2026 or later .NET update in the Microsoft Update Catalog, by Windows version, .NET version and x64;
  3. downloads the `.msu`, only from `windowsupdate.com`;
  4. refuses it unless it has a valid Authenticode signature from Microsoft Corporation;
  5. installs it with `wusa.exe /quiet /norestart`.

### 3. Restart

Before restarting, it registers a startup task, `ConsiderIT-NemesIIS-Verify`, which runs the check 5 minutes after the next boot, whenever that is.

It does **not** restart by itself:
- if the hunt found anything, because a restart wipes memory evidence. Decide with whoever is handling the incident first;
- on Exchange servers, which need maintenance mode and DAG copies moved first;
- with `-NoReboot`.

`-ForceReboot` overrides the first two. At the menu it asks instead.

### 4. Verify

Runs automatically after the restart, then removes its own task. Retries at the next two boots if a restart is still pending. Checks:

- the .NET Framework 4.x build (`mscorlib.dll`) is at or above the fixed build;
- the Windows build (`CurrentBuildNumber.UBR`) is at or above the 10 December out-of-band build below. A server with only the 8 December update fails this check. Windows versions not in the table fall back to any successful 2026-12 cumulative update in the history;
- no restart is still pending;
- no unexpected programs are running under `w3wp.exe`.

Fixed .NET builds, from Aikido's copy of Microsoft's Security Update Guide (matches watchTowr):

| .NET | Fixed build |
|---|---|
| 4.8.1 | 4.8.9366.0 |
| 4.8 | 4.8.4813.0 |
| 4.7.2 | 4.7.4152.0 |

.NET 3.5 is updated by the same packages but is not checked separately.

Fixed Windows builds, from Microsoft's KB articles for the 10 December 2026 out-of-band updates (each is cumulative and includes the 8 December update):

| Windows | KB | Fixed build |
|---|---|---|
| Server 2016 / Windows 10 1607 | KB5143581 | 14393.9784 |
| Server 2019 / Windows 10 1809 | KB5143582 | 17763.9625 |
| Server 2022 (including Hotpatch) | KB5143584 | 20348.6019 |
| Server 2025 | KB5143580 | 26100.34034 |
| Windows 10 21H2 / 22H2 | KB5143583 | 19044.7943 / 19045.7943 |
| Windows 11 24H2 / 25H2 / 26H2 | KB5143579 | 26100.10251 / 26200.10251 / 26300.10251 |
| Windows 11 26H1 | KB5143578 | 28000.3782 |

Hotpatch builds for Server 2025 (KB5143588) and Windows 11 (KB5143587) are not in the table yet.

If a server was compromised, Microsoft also advises checking whether ASP.NET machine keys were exposed and rotating them. Rotating keys does not remove an attacker or replace the update.

## Alerts and results

| Where | What |
|---|---|
| Application event log, source `ConsiderIT-NemesIIS` | Every result. See the IDs below |
| NinjaOne device custom field `nemesiisStatus` | Latest result, if the field exists (text, script write access) |
| `C:\Nemesiis-patch\Logs\status.txt` | Latest result |
| `C:\Nemesiis-patch\Logs\NemesIIS.log` | Full log of every run |

| Event ID | Type | Meaning |
|---|---|---|
| 1000 | Information | Patched and verified, hunt clean |
| 1001 | Warning | Installed, waiting for a restart |
| 1002 | Information | Hunt clean |
| 2001 | Error | Hunt found something. Review the evidence zip |
| 2002 | Error | Not patched |
| 2003 | Error | Script error |

To be alerted, create a NinjaOne condition on Windows Event, source `ConsiderIT-NemesIIS`, IDs 2001 to 2003.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Patched and clean |
| 3010 | Installed, restart pending, hunt clean |
| 4 | Hunt found something (even if patching succeeded) |
| 2 | Not patched |
| 1 | Error |

## Files on the server

```
C:\Nemesiis-patch\
  Logs\NemesIIS.log
  Logs\status.txt
  Evidence\Evidence-<server>-<time>.zip
  Evidence\Evidence-<server>-<time>.zip.sha256
  Downloads\            .msu files fetched from the catalog
  state.json            hunt result and options, read by the verify step
  nemesiis-patch.ps1    copy used by the startup task
```

## Known limits

- **Server 2012 and 2012 R2:** Microsoft has published no fix. The script hunts and alerts but cannot patch. Take IIS off the internet or remove ASP.NET.
- **False positives:** your own deployments (unsigned, or not signed by Microsoft) in the lookback window show up as changed web files. Rule them out when reviewing.
- **A clean hunt is not proof of a clean server.** Check your EDR as well.
- **Catalog lookup** has been tested against the live catalog for Server 2019 with .NET 4.7.2 and 4.8. The rules for Server 2016, 2022 and 2025 are written but not yet tested.
- **QuickEdit Mode** in the PowerShell console freezes a script when you click in the window. The script switches it off while it runs and puts it back afterwards.

## Credits

- Danny at Offsite Cloud, for reporting the RD Web Access false positive: the November 2026 cumulative update replaced the files under `C:\Windows\Web\RDWeb` on every RDS broker server, and the hunt flagged them as changed web files.
- Danny at Offsite Cloud, for reporting the domain controller false positive: on a DC every domain account an admin created in the window raised the new-accounts alert.
- Paul at Blue Planet Networking, for flagging Microsoft's 10 December 2026 out-of-band IIS update (CVE-2026-105519), which led to the Windows build check in verify.

## Sources

- [CERT-EU advisory 2026-024](https://cert.europa.eu/publications/security-advisories/2026-024/)
- [Aikido: NemesIIS affected versions and fix](https://www.aikido.dev/blog/nemesiis)
- [watchTowr: NemesIIS FAQ](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-cve-2026-142748-faq/)
- [Microsoft Security Update Guide: CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Microsoft Security Update Guide: CVE-2026-145705](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-145705)
- [MSRC: Customer guidance for the out-of-band IIS security update, CVE-2026-105519](https://www.microsoft.com/en-us/msrc/blog/2026/12/customer-guidance-for-the-out-of-band-iis-security-update-cve-2026-105519)
- [Microsoft Security Update Guide: CVE-2026-105519](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-105519)
