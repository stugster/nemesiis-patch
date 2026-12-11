<#
.SYNOPSIS
  NemesIIS (CVE-2026-142748), iis2bleed (CVE-2026-145705) and the IIS access-restriction bypass
  (CVE-2026-105519, out-of-band 2026-12-10): check for compromise, preserve
  evidence, patch, restart, then verify automatically after the restart.

.DESCRIPTION
  HOW TO RUN
    At the server (elevated PowerShell), no parameters: shows a menu
        1. Check for signs of compromise (and save evidence)
        2. Run the updates
        3. Check the updates applied
        4. Do it all
      The menu asks before restarting.
    NinjaOne (runs as SYSTEM, timeout 90 minutes), no parameters: does it all, unattended.

    Flags skip the menu. Combine them as you like:
        -Hunt          check for signs of compromise and save evidence
        -Update        install the updates (restart rules below)
        -Verify        check the updates applied
        -All           -Hunt then -Update (verification runs by itself after the restart)
        -NoReboot      never restart
        -ForceReboot   restart without asking, even on Exchange or after hunt findings
        -NetUpdate X   install this .NET .msu instead of looking it up in the catalog
                       (local path, UNC path or URL; must be signed by Microsoft)
    Examples:
        .\nemesiis-patch.ps1 -Update -NoReboot
        .\nemesiis-patch.ps1 -All -ForceReboot
        .\nemesiis-patch.ps1 -Verify
    From cmd or NinjaOne: powershell.exe -ExecutionPolicy Bypass -File .\nemesiis-patch.ps1 -All

  Everything lives in C:\Nemesiis-patch\
    Logs\NemesIIS.log, Logs\status.txt, Evidence\*.zip (+ .sha256), state.json, a copy of this script

  PHASE 1  HUNT (before anything changes, because patching and restarting destroy evidence)
    - Snapshot: running processes with command lines, netstat, scheduled tasks.
    - Programs started by w3wp.exe: live now, plus Security 4688 and Sysmon 1 history.
      csc.exe, vbc.exe, cvtres.exe, conhost.exe and WerFault.exe are normal ASP.NET
      children and are listed but not alerted on. -AllowChild names app helpers (default
      IronCefSubprocess.exe, IronPDF's Chromium, used by apps that render PDFs) that are allowed only when
      they run from inside an IIS site folder; the same name anywhere else still alerts.
    - IIS and HTTPERR logs: CERT-EU's hunting leads (/.../ and \..\ paths, cookieless
      (X( tokens, encoded Unicode quotes and line separators such as %E2%80%A8, very long paths).
    - Web roots of every IIS site, application and virtual directory (read from
      applicationHost.config, so Exchange OWA/ECP are included): script and binary files
      created or changed in the lookback window. Files with a valid Microsoft signature
      (Windows updates, for example RDWeb on RDS servers), or under C:\Windows and changed within
      12 hours of a logged Windows Update install, are recorded (with the KB) but not alerted on.
    - Temporary ASP.NET Files: generated source containing Unicode line separators or
      process-launching code. ASP.NET usually deletes generated source, so a clean result
      here proves nothing on its own.
    - Microsoft Defender detections, new accounts (4720), additions to Administrators (4732),
      Domain Admins (4728) and Enterprise Admins (4756). On a domain controller only changes
      made by the machine itself (SYSTEM, a computer account, an IIS app pool) alert; changes
      by named admins are recorded in account-changes.csv.
    - Evidence (logs in the window, flagged files, CSVs, Security/System/Application/Sysmon/
      Defender event logs) is zipped and SHA-256 hashed. Nothing is uploaded anywhere.

  PHASE 2  PATCH
    Searches Windows Update directly (skips WSUS / NinjaOne approval), lists everything it offers, and installs:
      the newest ".NET Framework" update offered                fixes CVE-2026-142748
      "2026-12 Cumulative Update for Windows / server OS ..." or "2026-12 Security Update (KB...)"  fixes CVE-2026-145705 (skip with -SkipWindowsCU)
        Windows Update offers the 2026-12-10 out-of-band cumulative update (KB5143581 Server 2016,
        KB5143582 Server 2019, KB5143584 Server 2022, KB5143580 Server 2025), which also fixes
        CVE-2026-105519. Verify checks the OS build reached it, not just that a 2026-12 CU installed.
    If no .NET update is offered and .NET is unpatched, it finds the matching December 2026 (or later)
    .NET update in the Microsoft Update Catalog, downloads the .msu from windowsupdate.com, checks it
    is signed by Microsoft and installs it with wusa.exe. -NetUpdate overrides this with your own file.

  PHASE 3  RESTART
    Restarts 2 minutes after install, EXCEPT:
      - if the hunt found anything (a restart wipes memory; get IR to decide)
      - on Exchange servers (maintenance mode / DAG first)
      - with -NoReboot
    -ForceReboot overrides the first two. From the menu, it asks instead.
    In every case a startup task is registered first, so whenever the server next restarts,
    verification runs by itself.

  PHASE 4  VERIFY (runs as SYSTEM 5 minutes after the next boot, then removes its own task)
    .NET Framework 4.x build at or above the fixed build, the December cumulative update in
    the update history, no restart still pending, no new w3wp.exe children.

  ALERTING (every phase)
    - Application event log, source "ConsiderIT-NemesIIS":
        1000 Information  patched and verified, hunt clean
        1002 Information  hunt clean
        1001 Warning      installed, waiting for restart
        2001 Error        hunt found something: review the evidence zip
        2002 Error        not patched after verification
        2003 Error        script error
      Make a NinjaOne condition on Windows Event, source ConsiderIT-NemesIIS, IDs 2001-2003.
    - NinjaOne device custom field (text, script write access) named by -NinjaField,
      default "nemesiisStatus", if it exists.
    - C:\Nemesiis-patch\Logs\status.txt and NemesIIS.log

  Fixed .NET builds (from Aikido's copy of Microsoft's Security Update Guide, matches watchTowr):
    4.8 -> 4.8.4813.0   4.8.1 -> 4.8.9366.0   4.7.2 -> 4.7.4152.0 (Server 2016/2019)
  Server 2012 / 2012 R2: no fix published. The script hunts and alerts, but cannot patch.

  Exit codes: 0 patched and clean / 3010 installed, restart pending, clean /
  4 hunt found something / 2 not patched and nothing to install / 1 error
#>
param(
  [switch]$Hunt,
  [switch]$Update,
  [switch]$Verify,
  [switch]$All,
  [switch]$NoReboot,
  [switch]$ForceReboot,
  [switch]$SkipWindowsCU,
  [switch]$UseWSUS,
  [int]$LookbackDays = 30,
  [int]$MaxLogCopyGB = 5,
  [string]$NinjaField = 'nemesiisStatus',
  # Fallback when Windows Update does not offer the .NET update: path or URL of the .msu from the Microsoft Update Catalog
  [string]$NetUpdate,
  # Programs an IIS app legitimately starts. Allowed only when they run from inside an IIS site folder.
  [string[]]$AllowChild = @('IronCefSubprocess.exe', 'IronCefSubprocess')
)

$ErrorActionPreference = 'Stop'
$Base      = 'C:\Nemesiis-patch'
$LogDir    = Join-Path $Base 'Logs'
$EvDir     = Join-Path $Base 'Evidence'
$Log       = Join-Path $LogDir 'NemesIIS.log'
$StateFile = Join-Path $Base 'state.json'
$SelfCopy  = Join-Path $Base 'nemesiis-patch.ps1'
$TaskName  = 'ConsiderIT-NemesIIS-Verify'
$EvtSource = 'ConsiderIT-NemesIIS'
$W3wpPath  = 'C:\Windows\System32\inetsrv\w3wp.exe'
$Benign    = 'csc.exe','vbc.exe','cvtres.exe','conhost.exe','WerFault.exe'
New-Item -ItemType Directory -Path $Base, $LogDir, $EvDir -Force | Out-Null

function Write-Log($msg) {
  $line = "{0}  {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $msg
  Write-Host $line
  Add-Content -Path $Log -Value $line
}

function Invoke-Native([scriptblock]$Cmd) {
  $old = $ErrorActionPreference; $ErrorActionPreference = 'Continue'
  try { & $Cmd 2>&1 | ForEach-Object { "$_" } } finally { $ErrorActionPreference = $old }
}

function Send-Status([int]$EventId, [string]$Text) {
  $type = if ($EventId -ge 2000) { 'Error' } elseif ($EventId -eq 1001) { 'Warning' } else { 'Information' }
  $stamped = "{0} {1}" -f (Get-Date -Format 'yyyy-MM-dd HH:mm'), $Text
  Write-Log "STATUS [$EventId]: $Text"
  Set-Content -Path (Join-Path $LogDir 'status.txt') -Value $stamped
  try {
    if (-not [System.Diagnostics.EventLog]::SourceExists($EvtSource)) { New-EventLog -LogName Application -Source $EvtSource }
    Write-EventLog -LogName Application -Source $EvtSource -EventId $EventId -EntryType $type -Message $stamped
  } catch { Write-Log "Event log write failed: $($_.Exception.Message)" }
  if (-not $script:NinjaFieldMissing) {
    $cli = 'C:\ProgramData\NinjaRMMAgent\ninjarmm-cli.exe'
    $out = $null
    try {
      if (Get-Command Ninja-Property-Set -ErrorAction SilentlyContinue) { $out = Invoke-Native { Ninja-Property-Set $NinjaField $stamped } }
      elseif (Test-Path $cli) { $out = Invoke-Native { & $cli set $NinjaField $stamped } }
    } catch { $out = $_.Exception.Message }
    if ("$out" -match 'Unable to find|not found|error') {
      $script:NinjaFieldMissing = $true
      Write-Log "NOTE: NinjaOne custom field '$NinjaField' does not exist (or the script cannot write it). Status is still in the event log and status.txt."
    }
  }
}

function Get-NetFxStatus {
  $dll = Join-Path $env:WINDIR 'Microsoft.NET\Framework64\v4.0.30319\mscorlib.dll'
  if (-not (Test-Path $dll)) { $dll = Join-Path $env:WINDIR 'Microsoft.NET\Framework\v4.0.30319\mscorlib.dll' }
  if (-not (Test-Path $dll)) { return [pscustomobject]@{ Version = 'not installed'; Patched = $true } }
  $v = (Get-Item $dll).VersionInfo
  $ver = '{0}.{1}.{2}.{3}' -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart
  $b = $v.FileBuildPart
  if     ($v.FileMinorPart -eq 8 -and $b -ge 9000) { $need = 9366 }
  elseif ($v.FileMinorPart -eq 8)                  { $need = 4813 }
  elseif ($v.FileMinorPart -eq 7)                  { $need = 4152 }
  else                                             { $need = [int]::MaxValue }
  [pscustomobject]@{ Version = $ver; Patched = ($b -ge $need); Minor = $v.FileMinorPart; Build = $b }
}

function Test-RebootPending {
  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
  (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
}

function Get-W3wpChildrenLive {
  $procs = Get-CimInstance Win32_Process
  $w3 = @($procs | Where-Object Name -eq 'w3wp.exe' | ForEach-Object ProcessId)
  @($procs | Where-Object { $w3 -contains $_.ParentProcessId })
}

function Get-FileSha256($p) { (Get-FileHash -Path $p -Algorithm SHA256).Hash }

# ---------------------------------------------------------------- PHASE 1: HUNT
function Invoke-Hunt {
  $since = (Get-Date).AddDays(-$LookbackDays)
  $ms    = [int64]$LookbackDays * 86400000
  $ev    = Join-Path $EvDir ("Evidence-{0}-{1}" -f $env:COMPUTERNAME, (Get-Date -Format 'yyyyMMdd-HHmmss'))
  foreach ($d in 'logs\iis','logs\httperr','files\web','files\generated','eventlogs') { New-Item -ItemType Directory -Path (Join-Path $ev $d) -Force | Out-Null }
  $f = [ordered]@{ LogHits = 0; W3wpChildren = 0; ChangedWebFiles = 0; SuspectGeneratedSource = 0; DefenderDetections = 0; NewAccounts = 0; AdminGroupAdds = 0 }
  Write-Log "HUNT: lookback $LookbackDays days (since $($since.ToString('yyyy-MM-dd'))), evidence in $ev"

  # Snapshot of the live system
  $procs = Get-CimInstance Win32_Process
  $procs | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate |
    Export-Csv (Join-Path $ev 'processes.csv') -NoTypeInformation
  Invoke-Native { netstat.exe -ano } | Out-File (Join-Path $ev 'netstat.txt')
  Invoke-Native { schtasks.exe /query /fo csv /v } | Out-File (Join-Path $ev 'scheduledtasks.csv')

  # IIS sites, applications, virtual directories and log folders from applicationHost.config
  $roots = @(); $logDirs = @()
  $ahc = Join-Path $env:WINDIR 'System32\inetsrv\config\applicationHost.config'
  if (Test-Path $ahc) {
    $cfg = [xml](Get-Content $ahc -Raw)
    $sitesNode = $cfg.configuration.'system.applicationHost'.sites
    $defLog = '%SystemDrive%\inetpub\logs\LogFiles'
    if ($sitesNode.siteDefaults.logFile.directory) { $defLog = $sitesNode.siteDefaults.logFile.directory }
    foreach ($s in @($sitesNode.site)) {
      $ld = if ($s.logFile.directory) { $s.logFile.directory } else { $defLog }
      $logDirs += Join-Path ([Environment]::ExpandEnvironmentVariables($ld)) "W3SVC$($s.id)"
      foreach ($a in @($s.application)) { foreach ($vd in @($a.virtualDirectory)) { if ($vd.physicalPath) { $roots += [Environment]::ExpandEnvironmentVariables($vd.physicalPath) } } }
    }
  } else { Write-Log "  IIS not installed (no applicationHost.config). Skipping IIS checks." }
  $roots = @($roots | Where-Object { $_ -and -not $_.StartsWith('\\') -and (Test-Path $_) } | Sort-Object -Unique)
  $roots | Out-File (Join-Path $ev 'web-roots.txt')
  Write-Log "  Web roots: $($roots.Count). IIS log folders: $(@($logDirs | Where-Object { Test-Path $_ }).Count)"

  # Known application helpers: allowed only when the program sits inside an IIS site folder
  $rootsAndParents = @($roots + @($roots | ForEach-Object { Split-Path $_ -Parent }) | Where-Object { $_ } | Sort-Object -Unique)
  function Test-KnownChild($name, $path) {
    if ($Benign -contains $name) { return $true }
    if ($AllowChild -notcontains $name -or -not $path) { return $false }
    foreach ($r in $rootsAndParents) { if ($path.StartsWith($r.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    return $false
  }
  function Format-Short($t) { if (-not $t) { return '' }; if ($t.Length -gt 200) { $t.Substring(0, 200) + '...' } else { $t } }

  # w3wp.exe children: live
  Write-Log "  Checking programs started by w3wp.exe..."
  $kids = Get-W3wpChildrenLive
  $kids | Select-Object ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, CreationDate | Export-Csv (Join-Path $ev 'w3wp-children-live.csv') -NoTypeInformation
  $badLive = @($kids | Where-Object { -not (Test-KnownChild $_.Name $_.ExecutablePath) })
  $okLive  = @($kids | Where-Object { $Benign -notcontains $_.Name -and (Test-KnownChild $_.Name $_.ExecutablePath) })
  foreach ($g in ($okLive | Group-Object Name)) { Write-Log "  ok: $($g.Count) x $($g.Name) (known app helper, inside an IIS site folder)" }
  foreach ($k in $badLive) { Write-Log "  ALERT live w3wp child: $($k.Name) pid $($k.ProcessId) $($k.ExecutablePath)  $(Format-Short $k.CommandLine)" }
  $f.W3wpChildren += $badLive.Count

  # w3wp.exe children: history (Security 4688 needs process creation auditing; Sysmon if installed)
  $hist = @()
  $xp4688 = "*[System[(EventID=4688) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='ParentProcessName']='$W3wpPath']]"
  try { $hist += Get-WinEvent -LogName Security -FilterXPath $xp4688 -ErrorAction Stop | ForEach-Object {
          $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
          [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Security4688'; Image = $d.NewProcessName; CommandLine = $d.CommandLine } } } catch {}
  $any4688 = $null
  try { $any4688 = Get-WinEvent -LogName Security -FilterXPath "*[System[(EventID=4688)]]" -MaxEvents 1 -ErrorAction Stop } catch {}
  if (-not $any4688) { Write-Log "  NOTE: no 4688 events at all; process creation auditing is off. Check Huntress/Defender for w3wp.exe children." }
  $xpSys = "*[System[(EventID=1) and TimeCreated[timediff(@SystemTime) <= $ms]]] and *[EventData[Data[@Name='ParentImage']='$W3wpPath']]"
  try { $hist += Get-WinEvent -LogName 'Microsoft-Windows-Sysmon/Operational' -FilterXPath $xpSys -ErrorAction Stop | ForEach-Object {
          $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
          [pscustomobject]@{ Time = $_.TimeCreated; Source = 'Sysmon1'; Image = $d.Image; CommandLine = $d.CommandLine } } } catch {}
  $hist | Export-Csv (Join-Path $ev 'w3wp-children-history.csv') -NoTypeInformation
  $badHist = @($hist | Where-Object { $_.Image -and -not (Test-KnownChild (Split-Path $_.Image -Leaf) $_.Image) })
  foreach ($h in $badHist) { Write-Log "  ALERT historic w3wp child ($($h.Source)) $($h.Time): $($h.Image)  $(Format-Short $h.CommandLine)" }
  $f.W3wpChildren += $badHist.Count

  # IIS and HTTP.sys logs: CERT-EU hunting leads (streamed with a compiled regex; Select-String is far too slow on big logs)
  $rx = New-Object System.Text.RegularExpressions.Regex('/\.\.\./|\\\.\.\\|%5C\.\.%5C|\(X\(|%E2%80%A[89]|%E2%80%9[89CD]|[  “”‘’]|\s(GET|POST|HEAD|PUT)\s/\S{1024,}', ([System.Text.RegularExpressions.RegexOptions]'Compiled, IgnoreCase'))
  $logFiles = @()
  foreach ($d in $logDirs) { if (Test-Path $d) { $logFiles += Get-ChildItem $d -Filter *.log -File -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $since } }
  $httperr = Join-Path $env:WINDIR 'System32\LogFiles\HTTPERR'
  $errFiles = @(); if (Test-Path $httperr) { $errFiles = @(Get-ChildItem $httperr -Filter *.log -File | Where-Object LastWriteTime -ge $since) }
  $scan = @($logFiles + $errFiles)
  $totalBytes = ($scan | Measure-Object Length -Sum).Sum
  Write-Log ("  Scanning {0} log file(s), {1:N2} GB..." -f $scan.Count, ($totalBytes / 1GB))
  $hits = New-Object System.Collections.Generic.List[object]
  $done = 0; $sw = [Diagnostics.Stopwatch]::StartNew(); $n = 0
  foreach ($lf in $scan) {
    $n++
    $pct = if ($totalBytes) { [int](100 * $done / $totalBytes) } else { 100 }
    Write-Progress -Id 1 -Activity "Searching IIS logs ($n of $($scan.Count) files, $($hits.Count) hits)" -Status $lf.FullName -PercentComplete ([Math]::Min(100, $pct))
    try {
      $fs = New-Object IO.FileStream($lf.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
      $sr = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8)
      $ln = 0
      while ($null -ne ($line = $sr.ReadLine())) {
        $ln++
        if ($line.Length -gt 0 -and $line[0] -ne '#' -and $rx.IsMatch($line)) {
          $hits.Add([pscustomobject]@{ File = $lf.FullName; Line = $ln; Text = $line.Substring(0, [Math]::Min(2000, $line.Length)) })
        }
      }
      $sr.Close()
    } catch { Write-Log "  Could not read $($lf.FullName): $($_.Exception.Message)" }
    $done += $lf.Length
    if ($sw.Elapsed.TotalSeconds -ge 15 -or $n -eq $scan.Count) {
      Write-Log ("    Logs: {0}/{1} files, {2:N0}% of data, {3} hit(s) so far" -f $n, $scan.Count, $(if ($totalBytes) { 100 * $done / $totalBytes } else { 100 }), $hits.Count)
      $sw.Restart()
    }
  }
  Write-Progress -Id 1 -Activity 'Searching IIS logs' -Completed
  $hits | Export-Csv (Join-Path $ev 'log-hits.csv') -NoTypeInformation
  $f.LogHits = $hits.Count
  if ($hits.Count) { Write-Log "  Sample hit: $(Format-Short $hits[0].Text)" }
  if ($hits.Count) { Write-Log "  ALERT $($hits.Count) IIS/HTTPERR log line(s) match CERT-EU hunting leads (log-hits.csv)" }
  $totalGB = $totalBytes / 1GB
  $hitFiles = @($hits | ForEach-Object File | Sort-Object -Unique)
  foreach ($lf in $logFiles) { if ($totalGB -le $MaxLogCopyGB -or $hitFiles -contains $lf.FullName) { Copy-Item $lf.FullName (Join-Path $ev ("logs\iis\{0}_{1}" -f $lf.Directory.Name, $lf.Name)) } }
  foreach ($lf in $errFiles) { if ($totalGB -le $MaxLogCopyGB -or $hitFiles -contains $lf.FullName) { Copy-Item $lf.FullName (Join-Path $ev "logs\httperr\$($lf.Name)") } }
  if ($totalGB -gt $MaxLogCopyGB) { Write-Log ("  Logs total {0:N1} GB > {1} GB: copied only files with hits. Originals left in place." -f $totalGB, $MaxLogCopyGB) }

  # Web roots: script and binary files created or changed in the window
  $exts = '.aspx','.ashx','.asmx','.asax','.ascx','.asp','.cshtml','.vbhtml','.config','.dll','.exe','.ps1','.bat','.cmd','.vbs'
  $changed = New-Object System.Collections.Generic.List[object]
  $rootN = 0
  foreach ($r in $roots) {
    $rootN++
    Write-Log "  Scanning web root $rootN/$($roots.Count) for new or changed files: $r"
    $seen = 0; $sw = [Diagnostics.Stopwatch]::StartNew()
    Get-ChildItem $r -Recurse -File -Force -ErrorAction SilentlyContinue | ForEach-Object {
      $seen++
      if ($seen % 500 -eq 0) {
        Write-Progress -Id 2 -Activity "Web root $rootN of $($roots.Count): $r" -Status "$seen files checked, $($changed.Count) new or changed so far" -CurrentOperation $_.DirectoryName
        if ($sw.Elapsed.TotalSeconds -ge 15) { Write-Log "    Web root: $seen files checked, $($changed.Count) new or changed so far"; $sw.Restart() }
      }
      if (($exts -contains $_.Extension.ToLower()) -and ($_.LastWriteTime -ge $since -or $_.CreationTime -ge $since)) { $changed.Add($_) }
    }
    Write-Log "    Done: $seen files checked"
  }
  Write-Progress -Id 2 -Activity 'Web roots' -Completed
  $changed = @($changed | Sort-Object FullName -Unique)
  $i = 0
  # Files Windows Update replaced (for example C:\Windows\Web\RDWeb after a cumulative update) carry a valid
  # Microsoft signature, embedded or through a Windows catalog. Any edit to the file breaks that signature, so
  # these are recorded but not alerted on. Anything unsigned, or signed by anyone else, still alerts.
  # Successful Windows Update installs, used to explain files under C:\Windows that an update replaced
  # (for example C:\Windows\Web\RDWeb on RD Web Access and RDS broker servers). QueryHistory dates are UTC.
  $wuHist = @()
  if ($changed.Count) {
    try {
      $hs = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher(); $hn = $hs.GetTotalHistoryCount()
      if ($hn -gt 0) { $wuHist = @($hs.QueryHistory(0, $hn) | Where-Object { $_.ResultCode -in 2, 3 -and $_.Title -notmatch 'Definition|Defender Antivirus|Malicious Software' }) }
    } catch { Write-Log "  Could not read Windows Update history: $($_.Exception.Message)" }
  }
  $changedRows = foreach ($c in $changed) {
    $i++
    if ($c.Length -le 20MB) { Copy-Item $c.FullName (Join-Path $ev ("files\web\{0:D4}_{1}" -f $i, $c.Name)) -ErrorAction SilentlyContinue }
    $sig = $null; try { $sig = Get-AuthenticodeSignature -LiteralPath $c.FullName -ErrorAction Stop } catch { }
    $signer = if ($sig -and $sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { '' }
    $msOk = [bool]($sig -and $sig.Status -eq 'Valid' -and $signer -match 'O=Microsoft Corporation')
    $byUpdate = $null
    if (-not $msOk -and $c.FullName -like "$env:windir\*") {
      # Written by Windows servicing: changed from 30 minutes before a successful update install was logged
      # to 12 hours after it (files in use are replaced at the next restart). Nearest install wins.
      $byUpdate = $wuHist | Where-Object { $m = ($c.LastWriteTimeUtc - $_.Date).TotalMinutes; $m -ge -30 -and $m -le 720 } |
        Sort-Object { [Math]::Abs(($c.LastWriteTimeUtc - $_.Date).TotalMinutes) } | Select-Object -First 1
    }
    [pscustomobject]@{ N = $i; Path = $c.FullName; Created = $c.CreationTime; Modified = $c.LastWriteTime; Size = $c.Length
      SHA256 = (Get-FileSha256 $c.FullName); Signature = $(if ($sig) { "$($sig.Status) $($sig.SignatureType)" } else { 'Unreadable' }); Signer = $signer
      Verdict = $(if ($msOk) { 'Microsoft-signed, not alerted' } elseif ($byUpdate) { "Windows update, not alerted: $($byUpdate.Title)" } else { 'REVIEW' }) }
  }
  $changedRows = @($changedRows)
  $changedRows | Export-Csv (Join-Path $ev 'changed-web-files.csv') -NoTypeInformation
  $msFiles = @($changedRows | Where-Object Verdict -ne 'REVIEW')
  $review  = @($changedRows | Where-Object Verdict -eq 'REVIEW')
  $f.ChangedWebFiles = $review.Count
  if ($msFiles.Count) {
    Write-Log "  $($msFiles.Count) changed file(s) in web roots came from Windows updates (valid Microsoft signature, or under C:\Windows and written by a logged update install). Recorded in changed-web-files.csv, not alerted."
    $msFiles | Group-Object Verdict | ForEach-Object { Write-Log "    $($_.Count) x $($_.Name)" }
  }
  if ($review.Count) {
    Write-Log "  ALERT $($review.Count) script/binary file(s) created or changed in web roots without a valid Microsoft signature (changed-web-files.csv). Rule out legitimate deployments."
    $review | Select-Object -First 10 | ForEach-Object { Write-Log "    $($_.Modified.ToString('yyyy-MM-dd HH:mm'))  $($_.Signature)  $($_.Path)" }
  }

  # Temporary ASP.NET Files: generated source
  Write-Log "  Checking Temporary ASP.NET Files..."
  $tmpDirs = foreach ($fw in 'Framework64','Framework') { foreach ($v in 'v4.0.30319','v2.0.50727') { Join-Path $env:WINDIR "Microsoft.NET\$fw\$v\Temporary ASP.NET Files" } }
  $genPat = '[\u2028\u2029\u0085]|Process\.Start|System\.Diagnostics\.Process|cmd\.exe|powershell'
  $j = 0
  foreach ($t in $tmpDirs) {
    if (-not (Test-Path $t)) { continue }
    Get-ChildItem $t -Recurse -File -Include *.cs, *.vb -ErrorAction SilentlyContinue | Where-Object LastWriteTime -ge $since | ForEach-Object {
      if (Select-String -Path $_.FullName -Pattern $genPat -Quiet -ErrorAction SilentlyContinue) {
        $j++; Copy-Item $_.FullName (Join-Path $ev ("files\generated\{0:D4}_{1}" -f $j, $_.Name))
        Add-Content (Join-Path $ev 'generated-source-hits.txt') "$($_.FullName)  $($_.LastWriteTime)  $(Get-FileSha256 $_.FullName)"
        Write-Log "  ALERT suspicious generated source: $($_.FullName)"
      }
    }
  }
  $f.SuspectGeneratedSource = $j

  # Defender detections
  try {
    $det = @(Get-MpThreatDetection -ErrorAction Stop | Where-Object InitialDetectionTime -ge $since)
    $det | Select-Object InitialDetectionTime, ThreatID, ProcessName, @{n='Resources';e={$_.Resources -join '; '}}, ActionSuccess |
      Export-Csv (Join-Path $ev 'defender-detections.csv') -NoTypeInformation
    $f.DefenderDetections = $det.Count
    if ($det.Count) { Write-Log "  ALERT $($det.Count) Microsoft Defender detection(s) in the window" }
  } catch { Write-Log "  Defender detections not readable: $($_.Exception.Message)" }

  # New accounts and Administrators additions. On a domain controller 4720 logs every domain account an
  # admin creates, so there only changes made by the machine itself alert: SYSTEM, LOCAL/NETWORK SERVICE,
  # a computer account (name ending in $) or an IIS app pool, which is what code running inside w3wp.exe
  # would show as. Changes made by named accounts are recorded in account-changes.csv but do not alert.
  $isDC = $false; try { $isDC = (Get-CimInstance Win32_ComputerSystem -ErrorAction Stop).DomainRole -ge 4 } catch {}
  $acctXPath = "*[System[(EventID=4720 or EventID=4732 or EventID=4728 or EventID=4756) and TimeCreated[timediff(@SystemTime) <= $ms]]]"
  $acctRows = @()
  try {
    $acctRows = @(Get-WinEvent -LogName Security -FilterXPath $acctXPath -ErrorAction Stop | ForEach-Object {
      $x = [xml]$_.ToXml(); $d = @{}; $x.Event.EventData.Data | ForEach-Object { $d[$_.Name] = $_.'#text' }
      $kind = switch ($_.Id) {
        4720 { 'Account created' }
        4732 { if ($d['TargetSid'] -eq 'S-1-5-32-544') { 'Added to Administrators' } }
        4728 { if ($d['TargetSid'] -match '-512$') { 'Added to Domain Admins' } }
        4756 { if ($d['TargetSid'] -match '-519$') { 'Added to Enterprise Admins' } }
      }
      if (-not $kind) { return }
      $by = "$($d['SubjectDomainName'])\$($d['SubjectUserName'])"
      $machine = ($d['SubjectUserSid'] -in 'S-1-5-18', 'S-1-5-19', 'S-1-5-20') -or ($d['SubjectUserName'] -like '*$') -or ($d['SubjectDomainName'] -eq 'IIS APPPOOL')
      $who = if ($_.Id -eq 4720) { "$($d['TargetDomainName'])\$($d['TargetUserName'])" } else { "$($d['MemberName']) $($d['MemberSid'])" }
      [pscustomobject]@{ Time = $_.TimeCreated; EventId = $_.Id; Change = $kind; Account = $who; Group = $(if ($_.Id -ne 4720) { "$($d['TargetDomainName'])\$($d['TargetUserName'])" })
        By = $by; ByMachine = $machine; Alert = ((-not $isDC) -or $machine) }
    })
  } catch { if ($_.Exception.Message -notmatch 'No events were found') { Write-Log "  Security log not readable: $($_.Exception.Message)" } }
  if ($acctRows.Count) { $acctRows | Export-Csv (Join-Path $ev 'account-changes.csv') -NoTypeInformation }
  $f.NewAccounts    = @($acctRows | Where-Object { $_.Alert -and $_.EventId -eq 4720 }).Count
  $f.AdminGroupAdds = @($acctRows | Where-Object { $_.Alert -and $_.EventId -ne 4720 }).Count
  if ($isDC) {
    $quiet = @($acctRows | Where-Object { -not $_.Alert })
    Write-Log "  Domain controller: account changes made by named accounts are recorded, not alerted ($($quiet.Count) in account-changes.csv)"
  }
  $acctRows | Where-Object Alert | Select-Object -First 10 | ForEach-Object { Write-Log "    $($_.Time.ToString('yyyy-MM-dd HH:mm'))  $($_.Change): $($_.Account)  by $($_.By)" }
  if ($f.NewAccounts)    { Write-Log "  ALERT $($f.NewAccounts) account(s) created (4720)$(if ($isDC) { ' by the machine itself, not a named admin' })" }
  if ($f.AdminGroupAdds) { Write-Log "  ALERT $($f.AdminGroupAdds) addition(s) to Administrators / Domain Admins / Enterprise Admins$(if ($isDC) { ' by the machine itself, not a named admin' })" }

  # Event logs
  Write-Log "  Exporting event logs..."
  foreach ($ln in 'Security','System','Application','Microsoft-Windows-Sysmon/Operational','Microsoft-Windows-Windows Defender/Operational') {
    $out = Join-Path $ev ("eventlogs\{0}.evtx" -f ($ln -replace '[/ ]','_'))
    if (-not (Get-WinEvent -ListLog $ln -ErrorAction SilentlyContinue)) { Write-Log "    $ln not present, skipped"; continue }
    $r = Invoke-Native { wevtutil.exe epl $ln $out }
    if ($LASTEXITCODE -ne 0) { Write-Log "    Could not export ${ln}: $r" } else { Write-Log "    Exported $ln" }
  }

  # Summary, zip, hash
  $summary = ($f.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join ' '
  Set-Content (Join-Path $ev 'summary.txt') "Host $env:COMPUTERNAME  Run $(Get-Date -Format s)  Lookback $LookbackDays days`r`n$summary"
  Write-Log "  Zipping evidence..."
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $zip = "$ev.zip"
  [System.IO.Compression.ZipFile]::CreateFromDirectory($ev, $zip)
  $zipHash = Get-FileSha256 $zip
  Set-Content "$zip.sha256" "$zipHash  $(Split-Path $zip -Leaf)"
  Remove-Item $ev -Recurse -Force
  Write-Log "HUNT done: $summary"
  Write-Log "Evidence: $zip  SHA256 $zipHash"

  $score = $f.LogHits + $f.W3wpChildren + $f.ChangedWebFiles + $f.SuspectGeneratedSource + $f.DefenderDetections + $f.NewAccounts + $f.AdminGroupAdds
  [pscustomobject]@{ Suspicious = ($score -gt 0); Summary = $summary; Zip = $zip }
}

# ---------------------------------------------------------------- PHASE 2: PATCH
function Get-NetKbHint {
  if ($script:NetCatalogTitle) { return $script:NetCatalogTitle }
  'the December 2026 (or later) .NET Framework cumulative update for this server'
}

function Find-NetMsuFromCatalog {
  # Looks the .NET update up in the Microsoft Update Catalog, the same way the website does
  $net = Get-NetFxStatus
  $os = [int](Get-CimInstance Win32_OperatingSystem).BuildNumber
  switch ($os) {
    14393 { $osSearch = 'Windows Server 2016'; $osRx = 'Server 2016|1607' }
    17763 { $osSearch = 'Windows Server 2019'; $osRx = 'Server 2019|1809' }
    20348 { $osSearch = 'server operating system version 21H2'; $osRx = 'server operating system version 21H2|Server 2022' }
    26100 { $osSearch = 'Windows Server 2025'; $osRx = 'Server 2025|24H2' }
    default { Write-Log "  Catalog: no search rule for OS build $os"; return $null }
  }
  if ($net.Minor -eq 8 -and $net.Build -ge 9000) { $netRx = '4\.8\.1'; $netNot = '^$' }
  elseif ($net.Minor -eq 8)                      { $netRx = '4\.8(?!\.1)'; $netNot = '4\.8\.1' }
  elseif ($net.Minor -eq 7)                      { $netRx = '4\.7\.2'; $netNot = '4\.8' }
  else { Write-Log "  Catalog: .NET $($net.Version) is older than 4.7.2; upgrade .NET first"; return $null }

  [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
  $ProgressPreference = 'SilentlyContinue'
  $linkRx = '<a id=[''"]?([0-9a-fA-F-]{36})_link[''"]?[^>]*>\s*([^<]+?)\s*</a>'
  $found = @()
  foreach ($q in @(".NET Framework $osSearch x64", "2026-12 .NET Framework $osSearch x64")) {
    Write-Log "  Catalog: searching '$q'"
    try {
      $html = (Invoke-WebRequest -Uri ("https://www.catalog.update.microsoft.com/Search.aspx?q=" + [uri]::EscapeDataString($q)) -UseBasicParsing -TimeoutSec 60).Content
    } catch { Write-Log "  Catalog search failed: $($_.Exception.Message)"; continue }
    foreach ($m in [regex]::Matches($html, $linkRx)) {
      $t = $m.Groups[2].Value.Trim()
      $mo = [regex]::Match($t, '^(\d{4}-\d{2}) ')
      if (-not $mo.Success -or $mo.Groups[1].Value -lt '2026-12') { continue }
      if ($t -notmatch '\.NET Framework' -or $t -match 'Preview|ARM64|x86' -or $t -notmatch 'x64') { continue }
      if ($t -notmatch $osRx -or $t -notmatch $netRx -or $t -match $netNot) { continue }
      $found += [pscustomobject]@{ Id = $m.Groups[1].Value; Title = $t; Month = $mo.Groups[1].Value }
    }
    if ($found.Count) { break }
  }
  if (-not $found.Count) { Write-Log "  Catalog: no December 2026 or later .NET update found for this OS and .NET $($net.Version)"; return $null }
  $pick = $found | Sort-Object Month -Descending | Select-Object -First 1
  $script:NetCatalogTitle = $pick.Title
  Write-Log "  Catalog: $($pick.Title)"

  $body = @{ updateIDs = ('[{"size":0,"languages":"","uidInfo":"' + $pick.Id + '","updateID":"' + $pick.Id + '"}]') }
  try {
    $dlg = (Invoke-WebRequest -Uri 'https://www.catalog.update.microsoft.com/DownloadDialog.aspx' -Method Post -Body $body -UseBasicParsing -TimeoutSec 60).Content
  } catch { Write-Log "  Catalog download link request failed: $($_.Exception.Message)"; return $null }
  $url = [regex]::Matches($dlg, "files\[\d+\]\.url\s*=\s*'([^']+)'") | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -match '\.msu$' } | Select-Object -First 1
  if (-not $url) { Write-Log "  Catalog: no .msu link found for $($pick.Title)"; return $null }
  if (([uri]$url).Host -notmatch '(^|\.)windowsupdate\.com$') { Write-Log "  Catalog: refusing link not on windowsupdate.com: $url"; return $null }
  Write-Log "  Catalog: $url"
  $url
}

function Install-NetMsu([string]$Source) {
  $dlDir = Join-Path $Base 'Downloads'
  New-Item -ItemType Directory -Path $dlDir -Force | Out-Null
  $file = $Source
  if ($Source -match '^https?://') {
    $file = Join-Path $dlDir (Split-Path ([uri]$Source).AbsolutePath -Leaf)
    Write-Log "  Downloading $Source"
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $Source -OutFile $file -UseBasicParsing
  }
  if (-not (Test-Path $file)) { Write-Log "  .NET update file not found: $file"; return $false }
  $sig = Get-AuthenticodeSignature $file
  if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
    Write-Log "  REFUSED: $file is not validly signed by Microsoft ($($sig.Status), $($sig.SignerCertificate.Subject))"; return $false
  }
  Write-Log "  Installing $file with wusa.exe (signature OK, can take 10 to 20 minutes)..."
  $p = Start-Process wusa.exe -ArgumentList "`"$file`" /quiet /norestart" -Wait -PassThru
  switch ($p.ExitCode) {
    0          { Write-Log "  wusa: installed"; return $true }
    3010       { Write-Log "  wusa: installed, restart required"; return $true }
    2359302    { Write-Log "  wusa: already installed"; return $true }
    -2145124329 { Write-Log "  wusa: NOT APPLICABLE to this server (wrong KB for this OS or .NET version?)"; return $false }
    default    { Write-Log ("  wusa: failed, exit code {0} (0x{0:X8})" -f $p.ExitCode); return $false }
  }
}

function Invoke-Patch {
  $session = New-Object -ComObject Microsoft.Update.Session
  $session.ClientApplicationID = 'ConsiderIT NemesIIS patch'
  $searcher = $session.CreateUpdateSearcher()
  if (-not $UseWSUS) { $searcher.ServerSelection = 2 }   # Windows Update directly
  Write-Log "PATCH: searching $(if ($UseWSUS) { 'configured source' } else { 'Windows Update' })..."
  $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")

  # If Microsoft Update (the wider service) is already registered on this server, search that too
  $muId = '7971f918-a847-4430-9279-4a52d1efe18d'
  $sm = New-Object -ComObject Microsoft.Update.ServiceManager
  $extra = @()
  if (-not $UseWSUS -and @($sm.Services | Where-Object { $_.ServiceID -eq $muId }).Count) {
    $s2 = $session.CreateUpdateSearcher(); $s2.ServerSelection = 3; $s2.ServiceID = $muId
    try { $extra = @($s2.Search("IsInstalled=0 and Type='Software' and IsHidden=0").Updates) } catch { Write-Log "  Microsoft Update search failed: $($_.Exception.Message)" }
  }

  $offered = @(@($result.Updates) + $extra | Group-Object { $_.Identity.UpdateID } | ForEach-Object { $_.Group[0] })
  Write-Log "  Windows Update offered $($offered.Count) update(s):"
  foreach ($u in $offered) { Write-Log "    offered: $($u.Title)" }

  $wanted = New-Object -ComObject Microsoft.Update.UpdateColl
  $ids = @{}
  $netOffered = $false
  foreach ($u in $offered) {
    $t = $u.Title
    if ($t -match 'Preview' -or $ids.ContainsKey($u.Identity.UpdateID)) { continue }
    # Any .NET Framework update (Windows Update only offers the newest, which supersedes the rest)
    $isNet = $t -match '\.NET Framework' -and $t -notmatch '\.NET (Core|[5-9]|1\d)'
    $isCU  = (-not $SkipWindowsCU) -and ($t -match '^2026-12 (Cumulative Update for (Windows|Microsoft server operating system)|Security Update \(KB\d+\))') -and ($t -notmatch '\.NET')
    if ($isNet -or $isCU) {
      if ($isNet) { $netOffered = $true }
      if (-not $u.EulaAccepted) { $u.AcceptEula() }
      [void]$wanted.Add($u); $ids[$u.Identity.UpdateID] = $true
      Write-Log "  Will install: $t"
    }
  }

  # Windows CU: say so plainly if the out-of-band fix (CVE-2026-105519) is needed but was not offered
  if (-not $SkipWindowsCU) {
    $cu = Get-WinCuStatus
    $cuOffered = @($wanted | Where-Object { $_.Title -notmatch '\.NET' }).Count -gt 0
    if ($cu.Known -and -not $cu.Patched -and -not $cuOffered) {
      if (Test-RebootPending) { Write-Log "  Windows build $($cu.Build) is below $($cu.Required) and nothing new was offered; a restart is pending, which may finish it." }
      else { Write-Log "  WARNING Windows build $($cu.Build) is below $($cu.Required) and Windows Update did not offer $($cu.Kb). If this server uses WSUS, approve $($cu.Kb); otherwise install it from https://www.catalog.update.microsoft.com/Search.aspx?q=$($cu.Kb)" }
    }
  }

  $net = Get-NetFxStatus
  $netPendingRestart = $false
  $netManual = $false
  if (-not $netOffered -and -not $net.Patched) {
    # Already installed and only waiting for a restart?
    $n = $searcher.GetTotalHistoryCount()
    $h = if ($n -gt 0) { @($searcher.QueryHistory(0, [Math]::Min($n, 200))) } else { @() }
    $recent = @($h | Where-Object { $_.Title -match '\.NET Framework' -and $_.Title -match '^2026-1[2]' -and $_.ResultCode -eq 2 })
    if ($recent.Count -and (Test-RebootPending)) {
      $netPendingRestart = $true
      Write-Log "  .NET update already installed, waiting for a restart: $($recent[0].Title)"
    } else {
      Write-Log "  Windows Update did not offer a .NET Framework update, and .NET $($net.Version) is not patched. Getting it from the Microsoft Update Catalog."
      $src = $NetUpdate
      if (-not $src) { $src = Find-NetMsuFromCatalog }
      if (-not $src -and $Interactive) { $src = Read-Host "  Could not get it automatically. Path or URL of the .NET .msu to install (blank to skip)" }
      if ($src) { $netManual = Install-NetMsu $src }
      else { Write-Log "  Skipping .NET. Re-run with -NetUpdate <path or URL to the .msu>." }
    }
  }

  $ir = $null
  if ($wanted.Count -gt 0) {
    $dl = $session.CreateUpdateDownloader(); $dl.Updates = $wanted
    Write-Log "  Downloading (no progress shown; a cumulative update is over 1 GB and can take a while)..."
    Write-Log "  Download result: $($dl.Download().ResultCode) (2 = succeeded)"
    $inst = $session.CreateUpdateInstaller(); $inst.Updates = $wanted
    Write-Log "  Installing (can take 20 to 60 minutes)..."
    $ir = $inst.Install()
    for ($i = 0; $i -lt $wanted.Count; $i++) { $r = $ir.GetUpdateResult($i); Write-Log ("  {0}  result={1} hresult=0x{2:X8}" -f $wanted.Item($i).Title, $r.ResultCode, $r.HResult) }
    Write-Log "  Install result: $($ir.ResultCode) (2 = succeeded, 3 = with errors)  RebootRequired=$($ir.RebootRequired)"
  } else { Write-Log "  Nothing to install from Windows Update." }

  $netCovered = $net.Patched -or $netOffered -or $netPendingRestart -or $netManual
  [pscustomobject]@{
    Installed      = $wanted.Count + [int]$netManual
    RebootRequired = (($ir -and $ir.RebootRequired) -or (Test-RebootPending))
    Failed         = ($ir -and ($ir.ResultCode -notin 2, 3))
    NetMissing     = (-not $netCovered)
  }
}

# ---------------------------------------------------------------- PHASE 4: VERIFY
# Windows cumulative update that fixes CVE-2026-145705 (iis2bleed, 2026-12-08) and CVE-2026-105519
# (IIS access-restriction bypass, exploited, out-of-band 2026-12-10). The out-of-band updates are cumulative
# and contain the 2026-12-08 update, so the OS build (CurrentBuildNumber.UBR) must reach these numbers.
# Source: Microsoft KB articles for KB5143578 to KB5143584, all titled "December 10, 2026 ... Out-of-band".
function Get-WinCuStatus {
  $cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue
  $build = [int]$cv.CurrentBuildNumber; $ubr = [int]$cv.UBR
  $server = ($cv.InstallationType -ne 'Client')
  $need = switch ($build) {
    14393 { @{ Ubr = 9784;  Kb = 'KB5143581' } }                    # Server 2016 / Windows 10 1607
    17763 { @{ Ubr = 9625;  Kb = 'KB5143582' } }                    # Server 2019 / Windows 10 1809
    19044 { @{ Ubr = 7943;  Kb = 'KB5143583' } }                    # Windows 10 21H2
    19045 { @{ Ubr = 7943;  Kb = 'KB5143583' } }                    # Windows 10 22H2
    20348 { @{ Ubr = 6019;  Kb = 'KB5143584' } }                    # Server 2022 (Hotpatch too)
    26100 { if ($server) { @{ Ubr = 34034; Kb = 'KB5143580' } }     # Server 2025
            else         { @{ Ubr = 10251; Kb = 'KB5143579' } } }   # Windows 11 24H2
    26200 { @{ Ubr = 10251; Kb = 'KB5143579' } }                    # Windows 11 25H2
    26300 { @{ Ubr = 10251; Kb = 'KB5143579' } }                    # Windows 11 26H2
    28000 { @{ Ubr = 3782;  Kb = 'KB5143578' } }                    # Windows 11 26H1
  }
  [pscustomobject]@{
    Build = "$build.$ubr"; Known = [bool]$need
    Required = $(if ($need) { "$build.$($need.Ubr)" }); Kb = $(if ($need) { $need.Kb })
    Patched = [bool]($need -and $ubr -ge $need.Ubr)
  }
}

function Invoke-Verify([bool]$CheckCU) {
  $net = Get-NetFxStatus
  $cuOk = $true; $cuText = 'skipped'
  if ($CheckCU) {
    $cu = Get-WinCuStatus
    if ($cu.Known) {
      # The running build only changes after the restart; until then a pending restart reports PENDING below
      $cuOk = $cu.Patched
      $cuText = "Windows build $($cu.Build) $(if ($cu.Patched) { 'OK' } else { "MISSING, needs $($cu.Required) ($($cu.Kb), out-of-band 2026-12-10)" })"
    } else {
      # OS not in the table: fall back to any successful 2026-12 cumulative update in the history
      $s = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
      $n = $s.GetTotalHistoryCount()
      $hist = if ($n -gt 0) { @($s.QueryHistory(0, $n)) } else { @() }
      $cuOk = [bool]($hist | Where-Object { $_.Title -match '^2026-12 (Cumulative Update for (Windows|Microsoft server operating system)|Security Update \(KB\d+\))' -and $_.Title -notmatch '\.NET' -and $_.ResultCode -eq 2 })
      $cuText = "Windows build $($cu.Build) not in the fixed-build table, 2026-12 CU in history $(if ($cuOk) { 'yes' } else { 'MISSING' })"
    }
  }
  $pending = Test-RebootPending
  $bad = @(Get-W3wpChildrenLive | Where-Object { $Benign -notcontains $_.Name })
  Write-Log "VERIFY: .NET $($net.Version) patched=$($net.Patched)  WindowsCU: $cuText  RestartPending=$pending  NewW3wpChildren=$($bad.Count)"
  foreach ($k in $bad) { Write-Log "  ALERT live w3wp child: $($k.Name) $($k.CommandLine)" }
  $state = if ($net.Patched -and $cuOk -and -not $pending) { 'PASS' } elseif ($pending) { 'PENDING' } else { 'FAIL' }
  [pscustomobject]@{ State = $state; Text = ".NET $($net.Version), $cuText, restart pending $pending"; NewChildren = $bad.Count }
}

# ---------------------------------------------------------------- MAIN
function Write-Banner {
  $os = Get-CimInstance Win32_OperatingSystem
  $script:OsBuild = [int]$os.BuildNumber
  $script:IsExchange = [bool](Get-Service MSExchangeServiceHost -ErrorAction SilentlyContinue)
  $ras = Get-Service RemoteAccess -ErrorAction SilentlyContinue
  $h2 = Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\HTTP\Parameters' -ErrorAction SilentlyContinue
  Write-Log "=== NemesIIS $Mode on $env:COMPUTERNAME, $($os.Caption) build $($os.BuildNumber)"
  $cu = Get-WinCuStatus
  if ($cu.Known) { Write-Log "Windows build $($cu.Build); CVE-2026-145705 and CVE-2026-105519 need $($cu.Required) or later ($($cu.Kb), out-of-band 2026-12-10): $(if ($cu.Patched) { 'OK' } else { 'NOT YET' })" }
  if ($script:OsBuild -lt 14393) { Write-Log "WARNING: Server 2012 / 2012 R2 or older. No fix published. Take IIS off the internet or remove ASP.NET." }
  Write-Log ("Exchange={0}  RRAS/SSTP service={1}  HTTP.sys EnableHttp2Tls={2} EnableHttp3={3} (blank = default, on)" -f $script:IsExchange, $(if ($ras) { $ras.Status } else { 'absent' }), $h2.EnableHttp2Tls, $h2.EnableHttp3)
}

function Read-State {
  if (Test-Path $StateFile) { Get-Content $StateFile -Raw | ConvertFrom-Json }
  else { [pscustomobject]@{ Run = $null; SkipWindowsCU = [bool]$SkipWindowsCU; Suspicious = $false; HuntSummary = 'not run'; Zip = $null; HuntTime = $null; VerifyAttempts = 0 } }
}
function Save-State($st) { $st | ConvertTo-Json | Set-Content $StateFile }

function Step-Hunt {
  $h = Invoke-Hunt
  $st = Read-State
  $st.Suspicious = $h.Suspicious; $st.HuntSummary = $h.Summary; $st.Zip = $h.Zip
  $st | Add-Member -NotePropertyName HuntTime -NotePropertyValue (Get-Date -Format s) -Force
  Save-State $st
  if ($h.Suspicious) { Send-Status 2001 "HUNT FOUND ITEMS: $($h.Summary). Evidence $($h.Zip)" }
  else               { Send-Status 1002 "Hunt clean. Evidence $($h.Zip)" }
  $h
}

function Step-Verify {
  $st = Read-State
  $st.VerifyAttempts = [int]$st.VerifyAttempts + 1
  $v = Invoke-Verify -CheckCU (-not [bool]$st.SkipWindowsCU)
  $huntNote = if ($st.Suspicious) { "HUNT FOUND ITEMS ($($st.HuntSummary)) evidence $($st.Zip)" } elseif ($st.Zip) { 'hunt clean' } else { 'hunt not run' }
  if ($v.State -eq 'PENDING' -and $st.VerifyAttempts -lt 3 -and -not $Interactive) {
    Save-State $st
    Send-Status 1001 "PENDING: restart still pending (attempt $($st.VerifyAttempts)/3). $($v.Text). $huntNote"
    return 3010
  }
  Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
  Save-State $st
  if ($v.State -eq 'PENDING')                    { Send-Status 1001 "RESTART NEEDED to finish: $($v.Text). $huntNote"; return 3010 }
  if ($v.State -ne 'PASS')                       { Send-Status 2002 "NOT PATCHED: $($v.Text). $huntNote"; return 2 }
  if ($st.Suspicious -or $v.NewChildren)         { Send-Status 2001 "PATCHED but REVIEW: $($v.Text). $huntNote"; return 4 }
  Send-Status 1000 "PATCHED and verified: $($v.Text). $huntNote"
  return 0
}

function Step-Patch {
  $st = Read-State
  $before = Get-NetFxStatus
  Write-Log "Before: .NET $($before.Version) patched=$($before.Patched)"
  $p = Invoke-Patch
  if ($p.Failed) { Send-Status 2003 "Update install FAILED. See $Log"; return 1 }
  if ($p.NetMissing) { Send-Status 2002 "NOT PATCHED for NemesIIS: Windows Update did not offer the .NET Framework update ($(Get-NetKbHint)). Re-run with -NetUpdate <path or URL to the .msu>." }
  $st.SkipWindowsCU = [bool]$SkipWindowsCU; $st.VerifyAttempts = 0; $st.Run = (Get-Date -Format s)
  Save-State $st

  if (-not $p.RebootRequired) {
    $rc = Step-Verify
    if ($rc -eq 2) { Write-Log "Nothing installable found. Check WSUS/GPO blocks or try -UseWSUS.$(if ($script:OsBuild -lt 14393) {' No fix exists for this OS.'})" }
    return $rc
  }

  # Restart needed: register verification at next boot first
  if ($PSCommandPath -and ($PSCommandPath -ne $SelfCopy)) { Copy-Item $PSCommandPath $SelfCopy -Force }
  if (Test-Path $SelfCopy) {
    $taskArgs  = "-NoProfile -ExecutionPolicy Bypass -File `"$SelfCopy`" -Verify -NoReboot -NinjaField `"$NinjaField`""
    $taskAction = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $taskArgs
    $trigger   = New-ScheduledTaskTrigger -AtStartup; $trigger.Delay = 'PT5M'
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName $TaskName -Action $taskAction -Trigger $trigger -Principal $principal -Force | Out-Null
    Write-Log "Registered startup task '$TaskName': verification runs 5 minutes after the next boot."
  } else {
    Write-Log "WARNING: could not save a copy of this script, so no automatic verification. Run it again with -Verify after the restart."
  }

  $why = $null
  if ($NoReboot) { $why = '-NoReboot given' }
  elseif ($ForceReboot) { $why = $null }
  elseif ($st.Suspicious) { $why = 'hunt found items; restarting wipes memory evidence. Decide with IR, then restart (or use -ForceReboot)' }
  elseif ($script:IsExchange) { $why = 'Exchange server; maintenance mode / move DAG copies first, then restart (or use -ForceReboot)' }

  if ($Interactive -and -not $NoReboot -and -not $ForceReboot) {
    if ($why -and $why -ne '-NoReboot given') { Write-Host "`nCAUTION: $why" -ForegroundColor Yellow }
    $ans = Read-Host "Updates installed. Restart now? Verification runs by itself after the restart. [y/N]"
    if ($ans -match '^(y|yes)$') { $why = $null } else { $why = 'chose not to restart now' }
  }

  if ($why) {
    Send-Status 1001 "INSTALLED, restart NOT done ($why). Verification runs automatically after the next restart."
    if ($st.Suspicious) { return 4 } else { return 3010 }
  }
  Send-Status 1001 "INSTALLED, restarting in 2 minutes. Verification runs 5 minutes after boot."
  $script:Restarting = $true
  Invoke-Native { shutdown.exe /r /t 120 /c "Consider IT: .NET Framework and Windows security updates (CVE-2026-142748, CVE-2026-105519)" /d p:2:17 } | Out-Null
  return 3010
}

function Test-RecentHunt {
  $st = Read-State
  $st.HuntTime -and ((Get-Date) - [datetime]$st.HuntTime).TotalHours -lt 24
}

function Show-Menu {
  while ($true) {
    $st = Read-State
    $net = Get-NetFxStatus
    Write-Host ""
    Write-Host "  NemesIIS (CVE-2026-142748) / iis2bleed (CVE-2026-145705) / CVE-2026-105519   $env:COMPUTERNAME" -ForegroundColor Cyan
    Write-Host "  .NET 4.x build $($net.Version)  patched: $($net.Patched)"
    Write-Host "  Last compromise check: $(if ($st.HuntTime) { "$($st.HuntTime)  $($st.HuntSummary)" } else { 'never' })"
    Write-Host "  Logs: $LogDir    Evidence: $EvDir"
    Write-Host ""
    Write-Host "  Press:"
    Write-Host "  1. Check for signs of compromise (and save evidence)"
    Write-Host "  2. Run the updates"
    Write-Host "  3. Check the updates applied"
    Write-Host "  4. Do it all (1, 2, restart, then 3 runs by itself after the restart)"
    Write-Host "  Q. Quit"
    $c = Read-Host "`nChoice"
    switch -Regex ($c) {
      '^1$' { [void](Step-Hunt) }
      '^2$' {
        if (-not (Test-RecentHunt)) {
          $a = Read-Host "No compromise check in the last 24 hours. Patching and restarting destroy evidence. Run the check first? [Y/n]"
          if ($a -notmatch '^(n|no)$') { [void](Step-Hunt) }
        }
        $rc = Step-Patch; if ($script:Restarting) { return $rc }
      }
      '^3$' { [void](Step-Verify) }
      '^4$' { [void](Step-Hunt); $rc = Step-Patch; if ($script:Restarting) { return $rc } }
      '^[qQ]$' { return 0 }
      default { Write-Host "Choose 1, 2, 3, 4 or Q." }
    }
  }
}

# QuickEdit Mode freezes the script whenever someone clicks in the console window, until Enter is pressed.
# Switch it off while the script runs and put it back afterwards.
$script:QuickEditRestore = $null
function Disable-QuickEdit {
  try {
    if (-not ('CIT.ConsoleMode' -as [type])) {
      Add-Type -Namespace CIT -Name ConsoleMode -MemberDefinition @'
[DllImport("kernel32.dll", SetLastError = true)] public static extern IntPtr GetStdHandle(int nStdHandle);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool GetConsoleMode(IntPtr hConsoleHandle, out uint lpMode);
[DllImport("kernel32.dll", SetLastError = true)] public static extern bool SetConsoleMode(IntPtr hConsoleHandle, uint dwMode);
'@
    }
    $h = [CIT.ConsoleMode]::GetStdHandle(-10)
    $mode = 0
    if ([CIT.ConsoleMode]::GetConsoleMode($h, [ref]$mode) -and ($mode -band 0x40)) {
      $script:QuickEditRestore = $mode
      [void][CIT.ConsoleMode]::SetConsoleMode($h, (($mode -band (-bnot 0x40)) -bor 0x80))
    }
  } catch {}
}
function Restore-QuickEdit {
  if ($null -ne $script:QuickEditRestore) {
    try { [void][CIT.ConsoleMode]::SetConsoleMode([CIT.ConsoleMode]::GetStdHandle(-10), $script:QuickEditRestore) } catch {}
  }
}

try {
  Disable-QuickEdit
  if ($NoReboot -and $ForceReboot) { Write-Host "Use -NoReboot or -ForceReboot, not both." -ForegroundColor Red; exit 1 }
  $script:Restarting = $false
  if ($All) { $Hunt = $true; $Update = $true }

  # No step flags: menu if a person is at the console, otherwise do everything (NinjaOne runs as SYSTEM, non-interactive)
  $Interactive = $false
  if (-not ($Hunt -or $Update -or $Verify)) {
    if ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) { $Interactive = $true }
    else { $Hunt = $true; $Update = $true }
  }
  $Mode = if ($Interactive) { 'Menu' } else { (@(if ($Hunt) {'Hunt'}; if ($Update) {'Update'}; if ($Verify) {'Verify'}) -join '+') + $(if ($NoReboot) {' NoReboot'} elseif ($ForceReboot) {' ForceReboot'}) }
  Write-Banner

  if ($Interactive) { exit (Show-Menu) }

  $rc = 0
  if ($Hunt)   { $h = Step-Hunt; if ($h.Suspicious) { $rc = 4 } }
  if ($Update) { $r = Step-Patch; if ($rc -ne 4 -or $r -notin 0, 3010) { $rc = $r } }
  if ($Verify -and -not $script:Restarting) { $r = Step-Verify; if ($rc -ne 4 -or $r -notin 0, 3010) { $rc = $r } }
  exit $rc
}
catch {
  Send-Status 2003 "Script ERROR: $($_.Exception.Message)"
  exit 1
}
finally {
  Restore-QuickEdit
}
