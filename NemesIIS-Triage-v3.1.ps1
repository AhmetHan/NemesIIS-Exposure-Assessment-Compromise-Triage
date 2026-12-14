#requires -Version 3.0
<#
.SYNOPSIS
    NemesIIS (CVE-2026-142748) local, read-only exposure assessment and compromise triage script. Version 3.0
.DESCRIPTION
    Part A - Exposure: IIS, classic ASP.NET, .NET Framework version, expected KB, and reboot status.
    Part B - Compromise: IIS W3C logs, known file/directory artifacts, SHA-256 IOCs, potential web shells,
              Security 4688 / Sysmon 1 (w3wp child processes, including vbc.exe), Security/System persistence and account events,
              Defender detections and exclusions, and timeline correlation.
    The script does not modify system settings or send network requests. It only writes a JSON report.
    The output is a triage assessment; it is not a substitute for forensic investigation or EDR analysis.
    Compatibility: Windows Server 2012 R2 / 2016 / 2019 / 2022 / 2025, Windows 10/11, PowerShell 3.0+.
.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\NemesIIS-Triage-v3.ps1
.EXAMPLE
    .\NemesIIS-Triage-v3.ps1 -Since '2026-12-01T00:00:00Z' -ExtraLogRoot 'D:\IISLogs' -FullProcessScan
#>
[CmdletBinding()]
param(
    [string]$Since = '2026-12-08T00:00:00Z',
    [string]$JsonPath,
    [string[]]$ExtraLogRoot = @(),
    [string[]]$ExtraWebRoot = @(),
    [string[]]$VerifiedSupersedingKB = @(),
    [ValidateRange(100, 1000000)][int]$MaxEventsPerQuery = 50000,
    [switch]$FullProcessScan,
    [switch]$PassThru
)

$ErrorActionPreference = 'Continue'
Set-StrictMode -Off

function Say([string]$Text, [string]$Color = 'Gray') { Write-Host $Text -ForegroundColor $Color }
function RX([string]$Pattern) {
    New-Object System.Text.RegularExpressions.Regex($Pattern, [System.Text.RegularExpressions.RegexOptions]'IgnoreCase, CultureInvariant')
}

trap {
    Say ('[ERROR] ' + $_.Exception.Message) 'Red'
    Say ([string]$_.InvocationInfo.PositionMessage) 'DarkRed'
    exit 9
}

# =====================================================================
# [1/8] Prerequisite checks
# =====================================================================
Say '[1/8] Prerequisite checks' 'Cyan'
if ($env:OS -ne 'Windows_NT') { throw 'This script runs on Windows only.' }
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    throw '32-bit PowerShell was detected. Run the script using 64-bit Windows PowerShell.'
}
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run this script as Administrator.'
}
$Inv = [Globalization.CultureInfo]::InvariantCulture
try { $start = [datetimeoffset]::Parse($Since, $Inv).UtcDateTime }
catch { throw "Unable to parse the Since value: $Since (example: 2026-12-08T00:00:00Z)" }
$end = [datetime]::UtcNow
if ($start -gt $end) { throw 'Since cannot be in the future.' }
foreach ($k in $VerifiedSupersedingKB) { if ($k -notmatch '^KB\d{6,8}$') { throw "Invalid KB format: $k" } }
Say ("      Analysis window (UTC): {0} -> {1}" -f $start.ToString('yyyy-MM-dd HH:mm', $Inv), $end.ToString('yyyy-MM-dd HH:mm', $Inv))

$Gaps = New-Object System.Collections.Generic.List[string]
$Findings = New-Object System.Collections.Generic.List[object]
$Counts = @{}
$Coverage = [ordered]@{}
$HttpTimes = New-Object System.Collections.Generic.List[datetime]
$ChildTimes = New-Object System.Collections.Generic.List[datetime]
$PostTimes = New-Object System.Collections.Generic.List[datetime]
$script:CriticalGap = $false
$MaxFindings = 5000

function Gap([string]$Text, [switch]$Critical) {
    if ($Critical) { $script:CriticalGap = $true }
    if ($Gaps.Count -lt 300 -and -not $Gaps.Contains($Text)) { $Gaps.Add($Text) }
}
function Hit([string]$Kind, [string]$Source, $TimeUtc, [hashtable]$Data) {
    $Counts[$Kind] = 1 + [int]$Counts[$Kind]
    if ($Findings.Count -lt $MaxFindings -or $Kind -eq 'MaliciousHash') {
        $Findings.Add([pscustomobject]@{ Kind = $Kind; Source = $Source; TimeUtc = $TimeUtc; Data = $Data })
    }
}
function Resolve-LocalPath([string]$Path) {
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $v = [Environment]::ExpandEnvironmentVariables($Path.Trim())
    if ($v -notmatch '^[A-Za-z]:\\' -or $v -match '%[^%]+%') { Gap "Skipped non-local or unresolved path: $Path"; return $null }
    try { return [IO.Path]::GetFullPath($v) } catch { Gap "Invalid path: $Path"; return $null }
}
function Get-FilesSafe([string]$Root) {
    $item = $null
    try { $item = Get-Item -LiteralPath $Root -Force -ErrorAction Stop } catch { Gap "Directory not found or inaccessible: $Root"; return }
    if (-not ($item -is [IO.DirectoryInfo])) { return }
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Gap "Skipped root directory because it is a reparse point: $Root"; return }
    $stack = New-Object System.Collections.Generic.Stack[string]
    $stack.Push($item.FullName)
    while ($stack.Count -gt 0) {
        $dir = $stack.Pop()
        $children = $null
        try { $children = @(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop) } catch { Gap "Unable to read directory: $dir"; continue }
        foreach ($c in $children) {
            if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) { Gap "Skipped reparse point: $($c.FullName)"; continue }
            if ($c -is [IO.DirectoryInfo]) { $stack.Push($c.FullName) } else { $c }
        }
    }
}
$HasGetFileHash = [bool](Get-Command Get-FileHash -ErrorAction SilentlyContinue)
function Get-Sha256([string]$Path) {
    try {
        if ($HasGetFileHash) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
        $fs = [IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
        try {
            $sha = [Security.Cryptography.SHA256]::Create()
            return ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '').ToLowerInvariant()
        } finally { $fs.Dispose() }
    } catch { Gap "Unable to calculate hash: $Path"; return $null }
}
function Get-EventDataMap($Event) {
    $m = @{}
    try {
        [xml]$x = $Event.ToXml()
        foreach ($n in $x.GetElementsByTagName('Data')) {
            $name = $n.GetAttribute('Name')
            if ($name) { $m[$name] = $n.InnerText }
        }
    } catch {}
    return $m
}
function Get-EventsSafe {
    param([string]$LogName, [string]$Key, [int[]]$Ids, [string]$XPath, [switch]$Optional, [switch]$CriticalIfMissing)
    $meta = [ordered]@{ State = 'Unknown'; Returned = 0; OldestRecordUtc = $null; LimitHit = $false }
    $Coverage[$Key] = $meta
    $ch = $null
    try { $ch = Get-WinEvent -ListLog $LogName -ErrorAction Stop }
    catch {
        $meta.State = 'NotFound'
        if (-not $Optional) { Gap "Event channel not found or inaccessible: $LogName" -Critical:$CriticalIfMissing }
        return
    }
    if (-not $ch.IsEnabled) {
        $meta.State = 'Disabled'
        if (-not $Optional) { Gap "Event channel is disabled: $LogName" -Critical:$CriticalIfMissing }
        return
    }
    try {
        $o = Get-WinEvent -LogName $LogName -Oldest -MaxEvents 1 -ErrorAction Stop
        $meta.OldestRecordUtc = $o.TimeCreated.ToUniversalTime()
        if ($meta.OldestRecordUtc -gt $start -and -not $Optional) {
            Gap ("The oldest record in channel {0} ({1:yyyy-MM-dd HH:mm} UTC) is newer than the analysis start time; log rotation may have caused data loss." -f $LogName, $meta.OldestRecordUtc) -Critical:$CriticalIfMissing
        }
    } catch {}
    try {
        if ($XPath) { $ev = @(Get-WinEvent -LogName $LogName -FilterXPath $XPath -MaxEvents ($MaxEventsPerQuery + 1) -ErrorAction Stop) }
        else { $ev = @(Get-WinEvent -FilterHashtable @{ LogName = $LogName; Id = $Ids; StartTime = $start.ToLocalTime() } -MaxEvents ($MaxEventsPerQuery + 1) -ErrorAction Stop) }
        $meta.State = 'Read'
        if ($ev.Count -gt $MaxEventsPerQuery) {
            $meta.LimitHit = $true
            Gap "Event limit exceeded ($Key); the oldest events were not inspected. Increase -MaxEventsPerQuery." -Critical
            $ev = $ev[0..($MaxEventsPerQuery - 1)]
        }
        $meta.Returned = $ev.Count
        $ev
    } catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $meta.State = 'Read'; return }
        $meta.State = 'Error'
        if (-not $Optional) { Gap ("Unable to read events ({0}): {1}" -f $Key, $_.Exception.Message) -Critical:$CriticalIfMissing }
    }
}
function Find-Near($A, $B, [int]$Minutes) {
    if ($A.Count -eq 0 -or $B.Count -eq 0) { return $null }
    $sa = @($A | Sort-Object); $sb = @($B | Sort-Object); $j = 0
    foreach ($t in $sa) {
        $lo = $t.AddMinutes(-$Minutes); $hi = $t.AddMinutes($Minutes)
        while ($j -lt $sb.Count -and $sb[$j] -lt $lo) { $j++ }
        if ($j -lt $sb.Count -and $sb[$j] -le $hi) { return [ordered]@{ IISRequestUtc = $t; HostEventUtc = $sb[$j]; WindowMinutes = $Minutes } }
    }
    return $null
}

# =====================================================================
# [2/8] Windows, .NET, and patch inventory
# =====================================================================
Say '[2/8] Windows, .NET, and patch inventory' 'Cyan'
try { $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop }
catch { $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction Stop }
$build = [int]$os.BuildNumber
$ubr = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -ErrorAction SilentlyContinue).UBR
if ($os.LastBootUpTime -is [datetime]) { $boot = $os.LastBootUpTime.ToUniversalTime() }
else { $boot = [Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime).ToUniversalTime() }
$isServer = ([int]$os.ProductType -ne 1)
$isDC = ([int]$os.ProductType -eq 2)
$ndp4 = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue
$release = 0; if ($ndp4 -and $ndp4.Release) { $release = [int]$ndp4.Release }
$net35 = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v3.5' -ErrorAction SilentlyContinue).Install

# December 2026 .NET Framework updates (Microsoft release notes). This is a baseline list, not a supersedence list.
$expectedKB = @()
switch ($build) {
    14393 { if ($release -ge 528040) { $expectedKB += 'KB5137295' } elseif ($release -ge 394802 -or $net35 -eq 1) { $expectedKB += 'KB5134786' } }
    17763 { if ($release -ge 528040) { $expectedKB += 'KB5137289' } elseif ($release -ge 461808 -or $net35 -eq 1) { $expectedKB += 'KB5137290' } }
    20348 { if ($release -ge 533320) { $expectedKB += 'KB5137284' } elseif ($release -ge 528040 -or $net35 -eq 1) { $expectedKB += 'KB5137287' } }
    19044 { if ($release -ge 533320) { $expectedKB += 'KB5137285' } elseif ($release -ge 528040 -or $net35 -eq 1) { $expectedKB += 'KB5137288' } }
    19045 { if ($release -ge 533320) { $expectedKB += 'KB5137285' } elseif ($release -ge 528040 -or $net35 -eq 1) { $expectedKB += 'KB5137288' } }
    26100 { $expectedKB += 'KB5137282' }
    26200 { $expectedKB += 'KB5137282' }
    28000 { $expectedKB += 'KB5137297' }
}
$acceptKB = @(@($expectedKB) + @($VerifiedSupersedingKB) | Where-Object { $_ } | Sort-Object -Unique)
$hotfixes = @()
try { $hotfixes = @(Get-HotFix -ErrorAction Stop) } catch { Gap 'Unable to read the Get-HotFix inventory.' }
$matchedKB = @($hotfixes | Where-Object { $acceptKB -contains $_.HotFixID })
$rebootPending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
                 (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
$patch = 'PATCH_NOT_VERIFIED'
if ($expectedKB.Count -eq 0) {
    Gap "No KB mapping is defined for this build/.NET combination (build $build, .NET release $release). Verify the update through WSUS, Intune, or MDE TVM."
}
if ($matchedKB.Count -gt 0) {
    $patch = 'KB_FOUND_REBOOT_UNVERIFIED'
    foreach ($h in $matchedKB) {
        $inst = $null; try { $inst = $h.InstalledOn } catch {}
        if ($inst -is [datetime] -and $boot.ToLocalTime().Date -gt $inst.Date -and -not $rebootPending) { $patch = 'KB_FOUND_REBOOTED' }
    }
}
Say ("      {0} | build {1}.{2} | .NET release {3} | Expected KB: {4} | Installed: {5}" -f $os.Caption, $build, $ubr, $release, ($(if ($expectedKB.Count) { $expectedKB -join ',' } else { '-' })), ($(if ($matchedKB.Count) { ($matchedKB | ForEach-Object { $_.HotFixID }) -join ',' } else { 'none' })))

# =====================================================================
# [3/8] IIS and ASP.NET inventory
# =====================================================================
Say '[3/8] IIS and ASP.NET inventory' 'Cyan'
$iis = 'IIS_NOT_FOUND'; $aspnet = $false; $sites = @()
$webRoots = @($ExtraWebRoot); $logRoots = @($ExtraLogRoot)
$defaultWeb = Join-Path $env:SystemDrive 'inetpub\wwwroot'
$defaultLog = Join-Path $env:SystemDrive 'inetpub\logs\LogFiles'
$cfgDir = Join-Path $env:windir 'System32\inetsrv\config'
$cfg = Join-Path $cfgDir 'applicationHost.config'
$svc = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$w3wpRunning = @(Get-Process -Name w3wp -ErrorAction SilentlyContinue)
$inetStp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp' -ErrorAction SilentlyContinue
$cfgExists = Test-Path -LiteralPath $cfg -PathType Leaf
if ($svc -or $w3wpRunning.Count -gt 0 -or $cfgExists) { $iis = 'IIS_FOUND' }
elseif ($inetStp) { $iis = 'IIS_REMNANT_ONLY'; Gap 'IIS registry remnants were found, but the W3SVC service is absent.' }
$iisFound = ($iis -eq 'IIS_FOUND')
$rxAspIsapi = RX 'aspnet_isapi\.dll'
$rxSysWeb = RX 'System\.Web'
$rxAspExt = RX '\.(?:aspx|ashx|asmx|axd)'

if ($cfgExists) {
    try {
        $redir = Join-Path $cfgDir 'redirection.config'
        if (Test-Path -LiteralPath $redir) {
            [xml]$rx = Get-Content -LiteralPath $redir -Raw -ErrorAction Stop
            $cr = $rx.SelectSingleNode('//configurationRedirection')
            if ($cr -and $cr.GetAttribute('enabled') -eq 'true') {
                Gap 'IIS Shared Configuration is enabled; paths were read from the local configuration. If paths are missing, use -ExtraLogRoot and/or -ExtraWebRoot.'
            }
        }
        [xml]$x = Get-Content -LiteralPath $cfg -Raw -ErrorAction Stop
        $sitesNode = $x.SelectSingleNode('/configuration/system.applicationHost/sites')
        $siteDefaultLog = $x.SelectSingleNode('/configuration/system.applicationHost/sites/siteDefaults/logFile')
        $logNode = $x.SelectSingleNode('/configuration/system.applicationHost/log')
        $centralMode = ''
        if ($logNode) { $centralMode = $logNode.GetAttribute('centralLogFileMode') }
        if ($centralMode -eq 'CentralW3C') {
            $c = $logNode.SelectSingleNode('centralW3CLogFile')
            $dir = $defaultLog
            if ($c -and $c.GetAttribute('directory')) { $dir = $c.GetAttribute('directory') }
            if ($c -and $c.GetAttribute('enabled') -eq 'false') { Gap 'Central W3C logging is disabled.' -Critical }
            $logRoots += $dir
        } elseif ($centralMode -eq 'CentralBinary') { Gap 'CentralBinary IIS logging is not supported.' -Critical }
        if ($sitesNode) {
            foreach ($s in $sitesNode.SelectNodes('site')) {
                $name = $s.GetAttribute('name'); $id = $s.GetAttribute('id')
                $roots = @($s.SelectNodes('application/virtualDirectory') | ForEach-Object { $_.GetAttribute('physicalPath') } | Where-Object { $_ })
                $webRoots += $roots
                $opt = @{ directory = '%SystemDrive%\inetpub\logs\LogFiles'; enabled = 'true'; logFormat = 'W3C'; logTargetW3C = 'File' }
                foreach ($node in @($siteDefaultLog, $s.SelectSingleNode('logFile'))) {
                    if ($null -eq $node) { continue }
                    foreach ($k in @('directory', 'enabled', 'logFormat', 'logTargetW3C')) { if ($node.HasAttribute($k)) { $opt[$k] = $node.GetAttribute($k) } }
                }
                $siteLog = $null
                if ($centralMode -ne 'CentralW3C' -and $centralMode -ne 'CentralBinary') {
                    if ($opt['enabled'] -eq 'false') { Gap "Logging is disabled for site: $name" -Critical }
                    elseif ($opt['logFormat'] -ne 'W3C') { Gap "The log format for site $name is not W3C ($($opt['logFormat']))." -Critical }
                    elseif ($opt['logTargetW3C'] -notmatch 'File') { Gap "W3C logs for site $name are not written to files (ETW only)." -Critical }
                    else { $siteLog = $opt['directory'].TrimEnd('\') + '\W3SVC' + $id; $logRoots += $siteLog }
                }
                $sites += [pscustomobject]@{ Name = $name; Id = $id; WebRoots = ($roots -join '; '); LogPath = $siteLog }
            }
        }
        foreach ($h in @($x.SelectNodes('//handlers/add'))) {
            if ($rxAspExt.IsMatch([string]$h.GetAttribute('path')) -and ($rxSysWeb.IsMatch([string]$h.GetAttribute('type')) -or $rxAspIsapi.IsMatch([string]$h.GetAttribute('scriptProcessor')))) { $aspnet = $true; break }
        }
    } catch { Gap ('Unable to read applicationHost.config: ' + $_.Exception.Message) -Critical }
}
$comp = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\InetStp\Components' -ErrorAction SilentlyContinue
if ($comp -and ($comp.ASPNET -eq 1 -or $comp.ASPNET45 -eq 1 -or $comp.NetFxExtensibility45 -eq 1)) { $aspnet = $true }
if (Test-Path -LiteralPath $defaultWeb -PathType Container) { $webRoots += $defaultWeb }
if (Test-Path -LiteralPath $defaultLog -PathType Container) { $logRoots += $defaultLog }
$webRoots = @($webRoots | ForEach-Object { Resolve-LocalPath $_ } | Where-Object { $_ } | Sort-Object -Unique)
$logRoots = @($logRoots | ForEach-Object { Resolve-LocalPath $_ } | Where-Object { $_ } | Sort-Object -Unique)
$Coverage['WebRoots'] = $webRoots
$Coverage['IISLogRoots'] = $logRoots
if ($iisFound -and $webRoots.Count -eq 0) { Gap 'Unable to determine the IIS web root.' -Critical }
if ($iisFound -and $logRoots.Count -eq 0) { Gap 'Unable to determine the IIS log directory.' -Critical }

if (-not $iisFound) { $exposure = 'NOT_APPLICABLE_IIS_NOT_FOUND' }
elseif (-not $aspnet) { $exposure = 'IIS_FOUND_ASPNET_NOT_DETECTED' }
elseif ($patch -eq 'KB_FOUND_REBOOTED') { $exposure = 'PATCHED_AND_REBOOTED' }
elseif ($matchedKB.Count -gt 0) { $exposure = 'PATCH_INSTALLED_REBOOT_PENDING_OR_UNVERIFIED' }
elseif (($build -eq 9200 -or $build -eq 9600) -and $isServer) { $exposure = 'LEGACY_SERVER_POTENTIALLY_AFFECTED' }
else { $exposure = 'POTENTIALLY_AFFECTED_PATCH_NOT_VERIFIED' }
Say ("      IIS: {0} | Classic ASP.NET: {1} | Site count: {2} | Web root: {3} | Log root: {4}" -f $iis, $aspnet, @($sites).Count, $webRoots.Count, $logRoots.Count)

# =====================================================================
# [4/8] Filesystem artifacts and SHA-256 IOCs
# =====================================================================
Say '[4/8] Filesystem artifacts and SHA-256 IOCs' 'Cyan'
# Source: Zscaler ThreatLabz, NemesIIS campaign IOC list (December 2026).
$KnownHashes = @{
    'f004643fe2538eae4051661e0a567498d46c81c934bf0e0a8ea2ed454e39cc41' = 'Zscaler: miner'
    '614d9655e4b4b5378a071b05249325c0458f56c2619e591073320fbbe4570903' = 'Zscaler: nm-helper'
    'ff831846e0d711dd62e52d67d5c227eba485ce13a2ca2e7df43a1afc39830fee' = 'Zscaler: nm-helper'
    '283ef4e594e3734351c9a194282f0fde0d33f5858d6fb0c540c96a30fa61af9a' = 'Zscaler: nm-dog'
    '06976b61abf2984b2640788c1c97b719aa61cd9db54c8d483356d68d39c82511' = 'Zscaler: nm-dog'
}
$SeenFiles = @{}
function Add-FileFinding($Item, [string]$Kind) {
    if ($SeenFiles.ContainsKey($Item.FullName)) { return }
    $SeenFiles[$Item.FullName] = $true
    $sha = $null
    if ($Item -is [IO.FileInfo]) {
        if ($Item.Length -le 100MB) { $sha = Get-Sha256 $Item.FullName } else { Gap "File larger than 100 MB was not hashed: $($Item.FullName)" }
    }
    $intel = $null
    if ($sha -and $KnownHashes.ContainsKey($sha)) { $Kind = 'MaliciousHash'; $intel = $KnownHashes[$sha] }
    Hit $Kind 'FileSystem' $Item.LastWriteTimeUtc @{ Path = $Item.FullName; SHA256 = $sha; CreatedUtc = $Item.CreationTimeUtc; ModifiedUtc = $Item.LastWriteTimeUtc; Intel = $intel }
    if ($Item.LastWriteTimeUtc -ge $start) { $PostTimes.Add($Item.LastWriteTimeUtc) }
}

$tempRoots = New-Object System.Collections.Generic.List[string]
foreach ($t in @($env:TEMP, (Join-Path $env:windir 'Temp'),
        (Join-Path $env:windir 'System32\config\systemprofile\AppData\Local\Temp'),
        (Join-Path $env:windir 'ServiceProfiles\NetworkService\AppData\Local\Temp'),
        (Join-Path $env:windir 'ServiceProfiles\LocalService\AppData\Local\Temp'))) {
    if ($t -and -not $tempRoots.Contains($t)) { $tempRoots.Add($t) }
}
try {
    foreach ($u in @(Get-ChildItem -LiteralPath (Join-Path $env:SystemDrive 'Users') -Directory -Force -ErrorAction Stop)) {
        if ($u.Attributes -band [IO.FileAttributes]::ReparsePoint) { continue }
        $t = Join-Path $u.FullName 'AppData\Local\Temp'
        if ((Test-Path -LiteralPath $t -PathType Container) -and -not $tempRoots.Contains($t)) { $tempRoots.Add($t) }
    }
} catch { Gap 'Unable to enumerate user profiles.' }

$candidates = New-Object System.Collections.Generic.List[string]
$candidates.Add((Join-Path $env:ProgramData 'netsvc'))
$candidates.Add((Join-Path $env:windir 'Temp\svchost.exe'))
foreach ($t in $tempRoots) { $candidates.Add((Join-Path $t 'o')); $candidates.Add((Join-Path $t 'e')) }
$Coverage['CandidatePaths'] = @($candidates)
foreach ($c in $candidates) {
    if (-not (Test-Path -LiteralPath $c)) { continue }
    try {
        $it = Get-Item -LiteralPath $c -Force -ErrorAction Stop
        Add-FileFinding $it 'CandidatePath'
        if ($it -is [IO.DirectoryInfo]) { foreach ($sub in @(Get-FilesSafe $it.FullName)) { Add-FileFinding $sub 'CandidatePath' } }
    } catch { Gap "Unable to read candidate path: $c" }
}
try {
    foreach ($d in @(Get-ChildItem -LiteralPath $env:ProgramData -Directory -Force -Filter 'wmca-*' -ErrorAction Stop)) {
        foreach ($f in @(Get-FilesSafe $d.FullName)) {
            if ($f.Name -eq 'nm-helper.exe' -or $f.Name -eq 'nm-dog.bat') { Add-FileFinding $f 'CandidatePath' }
        }
    }
} catch { Gap 'Unable to inspect ProgramData wmca-* directories.' }

# Hash executable files created or modified in the analysis window under temporary directories; only IOC matches are reported.
$rxExecExt = RX '\.(?:exe|dll|bat|cmd|ps1|vbs|js)$'
foreach ($t in $tempRoots) {
    $items = $null
    try { $items = @(Get-ChildItem -LiteralPath $t -File -Force -ErrorAction Stop) } catch { continue }
    foreach ($it in $items) {
        if ($it.LastWriteTimeUtc -lt $start -and $it.CreationTimeUtc -lt $start) { continue }
        if (-not $rxExecExt.IsMatch($it.Name) -or $it.Length -gt 100MB) { continue }
        $sha = Get-Sha256 $it.FullName
        if ($sha -and $KnownHashes.ContainsKey($sha)) { Add-FileFinding $it 'MaliciousHash' }
    }
}

# Web roots: potential web shells and dynamic files modified during the analysis window.
$rxWebArtifact = RX '^(?:_vti_[a-f0-9]{6}\.aspx|zz_probe\.txt)$'
$rxWebExt = RX '\.(?:aspx|ashx|asmx|asax|svc|cshtml)$|^web\.config$'
$webFileCount = 0
foreach ($r in $webRoots) {
    foreach ($f in @(Get-FilesSafe $r)) {
        $webFileCount++
        if ($rxWebArtifact.IsMatch($f.Name)) { Add-FileFinding $f 'CandidateWebArtifact' }
        elseif ($rxWebExt.IsMatch($f.Name) -and ($f.LastWriteTimeUtc -ge $start -or $f.CreationTimeUtc -ge $start)) { Add-FileFinding $f 'ChangedWebFile' }
    }
}
$Coverage['WebFilesScanned'] = $webFileCount
Say ("      Web files: {0} | Temp directories: {1} | File findings: {2}" -f $webFileCount, $tempRoots.Count, $SeenFiles.Count)

# =====================================================================
# [5/8] IIS W3C logs
# =====================================================================
Say '[5/8] Scanning IIS W3C logs' 'Cyan'
$rxPre = RX '\.\.\.[/\\]|\([XS]\(|%e2%80%(?:9c|9d|a8|a9)|%u20(?:1[cd]|2[89])|[\u201c\u201d\u2028\u2029]|winsxs|aspnet_webadmin|zz_probe\.txt|artex-p5-|%25'
$rxUnicode = RX '[\u201c\u201d\u2028\u2029]|%u20(?:1[cd]|2[89])|%e2%80%(?:9c|9d|a8|a9)'
$rxToken = RX '\([XS]\('
$rxTraversal = RX '\.\.\.[/\\]'
$rxTarget = RX 'WinSxS|aspnet_webadmin'
$rxMarker = RX 'zz_probe\.txt|ARTEX-P5-'
$dtStyle = [Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal'
function Get-W3CTime($Parts, $Cols) {
    if (-not ($Cols.ContainsKey('date') -and $Cols.ContainsKey('time'))) { return $null }
    if ($Parts.Count -le [Math]::Max([int]$Cols['date'], [int]$Cols['time'])) { return $null }
    $ts = [datetime]::MinValue
    if ([datetime]::TryParseExact(($Parts[$Cols['date']] + ' ' + $Parts[$Cols['time']]), 'yyyy-MM-dd HH:mm:ss', $Inv, $dtStyle, [ref]$ts)) { return $ts }
    return $null
}
$logSeen = @{}; $logFilesScanned = 0; $dataLines = 0; $badLines = 0; $retentionOk = $false
foreach ($root in $logRoots) {
    foreach ($lf in @(Get-FilesSafe $root | Where-Object { $_.Extension -eq '.log' })) {
        if ($logSeen.ContainsKey($lf.FullName)) { continue }
        $logSeen[$lf.FullName] = $true
        if ($lf.LastWriteTimeUtc -lt $start) { $retentionOk = $true; continue }
        $logFilesScanned++
        $fs = $null; $reader = $null; $cols = @{}; $n = 0; $first = $true
        try {
            $fs = New-Object IO.FileStream($lf.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
            $reader = New-Object IO.StreamReader($fs, [Text.Encoding]::UTF8, $true)
            while ($null -ne ($line = $reader.ReadLine())) {
                $n++
                if ($line.Length -eq 0) { continue }
                if ($line[0] -eq '#') {
                    if ($line.StartsWith('#Fields:')) {
                        $cols = @{}; $i = 0
                        foreach ($cname in $line.Substring(8).Trim().Split(' ')) { if ($cname) { $cols[$cname] = $i; $i++ } }
                    }
                    continue
                }
                $dataLines++
                if ($first) {
                    $first = $false
                    $ft = Get-W3CTime ($line.Split(' ')) $cols
                    if ($ft -and $ft -le $start) { $retentionOk = $true }
                }
                if (-not $rxPre.IsMatch($line)) { continue }
                $parts = $line.Split(' ')
                $ts = Get-W3CTime $parts $cols
                if ($null -eq $ts) { $badLines++; continue }
                if ($ts -lt $start -or $ts -gt $end) { continue }
                $uri = ''
                if ($cols.ContainsKey('cs-uri-stem') -and $parts.Count -gt $cols['cs-uri-stem']) { $uri = $parts[$cols['cs-uri-stem']] }
                if ($cols.ContainsKey('cs-uri-query') -and $parts.Count -gt $cols['cs-uri-query'] -and $parts[$cols['cs-uri-query']] -ne '-') { $uri += '?' + $parts[$cols['cs-uri-query']] }
                $dec = $uri
                try { $dec = [Uri]::UnescapeDataString([Uri]::UnescapeDataString($uri)) } catch {}
                $s = $line + ' ' + $dec
                $u = $rxUnicode.IsMatch($s); $tk = $rxToken.IsMatch($s); $tr = $rxTraversal.IsMatch($s)
                $tg = $rxTarget.IsMatch($s); $mk = $rxMarker.IsMatch($s)
                if (-not ($u -or $tk -or $tr -or $tg -or $mk)) { continue }
                $strong = ($u -and ($tk -or $tr -or $tg)) -or ($tk -and $tr -and $tg) -or ($mk -and ($u -or $tk -or $tr))
                $kind = 'IISWeakMarker'
                if ($strong) { $kind = 'IISRequestPattern'; if ($HttpTimes.Count -lt 100000) { $HttpTimes.Add($ts) } }
                $data = @{ File = $lf.FullName; Line = $n; Uri = $(if ($uri.Length -gt 400) { $uri.Substring(0, 400) } else { $uri }); Unicode = $u; Cookieless = $tk; Traversal = $tr; Target = $tg; Marker = $mk }
                foreach ($k in @('c-ip', 'sc-status', 'sc-substatus', 's-sitename', 'cs-method', 'cs(User-Agent)')) {
                    if ($cols.ContainsKey($k) -and $parts.Count -gt $cols[$k]) { $data[$k] = $parts[$cols[$k]] }
                }
                Hit $kind 'IIS-W3C' $ts $data
            }
        } catch { Gap ("Unable to read IIS log: {0} ({1})" -f $lf.FullName, $_.Exception.Message) }
        finally { if ($reader) { $reader.Dispose() } elseif ($fs) { $fs.Dispose() } }
    }
}
$Coverage['IIS'] = [ordered]@{ LogFilesTotal = $logSeen.Count; LogFilesInWindow = $logFilesScanned; DataLinesScanned = $dataLines; UnparsedMatchedLines = $badLines }
if ($iisFound -and $logFilesScanned -eq 0) { Gap 'No IIS W3C log file updated during the analysis window was found.' -Critical }
if ($logFilesScanned -gt 0 -and -not $retentionOk) { Gap 'IIS log retention may not cover the analysis start time; verify that older logs are available.' -Critical }
Say ("      Log files (in window): {0} | Lines: {1} | Strong patterns: {2} | Weak indicators: {3}" -f $logFilesScanned, $dataLines, [int]$Counts['IISRequestPattern'], [int]$Counts['IISWeakMarker'])

# =====================================================================
# [6/8] Windows Security / Sysmon / System events
# =====================================================================
Say '[6/8] Windows Security / Sysmon / System events' 'Cyan'
$rxW3wp = RX '\\w3wp\.exe$'
$rxSuspChild = RX ('\\(?:vbc|cmd|powershell|pwsh|powershell_ise|cscript|wscript|mshta|certutil|curl|wget|bitsadmin|schtasks|at|net|net1|wmic|whoami|' +
    'rundll32|regsvr32|msbuild|installutil|msiexec|reg|sc|tasklist|systeminfo|nltest|ipconfig|quser|query|netstat|arp|nslookup|bash|ftp|tftp|7z|rar)\.exe$|' +
    '\\(?:Windows\\Temp|AppData\\Local\\Temp|ProgramData|Users\\Public|inetpub)\\')
$rxSuspPersist = RX ('\\Temp\\|\\ProgramData\\(?:netsvc|wmca-)|nm-helper|nm-dog|\\Users\\Public\\|\\inetpub\\|FromBase64String|DownloadString|DownloadFile|' +
    'Invoke-Expression|\bIEX\b|-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}|certutil(?:\.exe)?\s+.*-urlcache|bitsadmin|mshta|regsvr32\s+/s\s+/n\s+/u|' +
    'rundll32(?:\.exe)?\s+[^,]*\\(?:Temp|ProgramData|Users\\Public)\\')

function Test-ProcessEvent($Event, [bool]$IsSysmon) {
    $d = Get-EventDataMap $Event
    if ($IsSysmon) { $parent = $d['ParentImage']; $image = $d['Image']; $user = $d['User'] }
    else { $parent = $d['ParentProcessName']; $image = $d['NewProcessName']; $user = $d['SubjectUserName'] }
    if (-not $rxW3wp.IsMatch([string]$parent)) { return }
    $cmd = [string]$d['CommandLine']; if ($cmd.Length -gt 1000) { $cmd = $cmd.Substring(0, 1000) }
    $ts = $Event.TimeCreated.ToUniversalTime()
    $kind = 'IISWorkerChildOther'
    if ($rxSuspChild.IsMatch([string]$image)) { $kind = 'IISWorkerChild'; $ChildTimes.Add($ts) }
    Hit $kind $Event.LogName $ts @{ EventId = $Event.Id; RecordId = $Event.RecordId; Parent = $parent; Image = $image; CommandLine = $cmd; User = $user }
}

# 4688 telemetry pre-check
$sample4688 = $null
try { $sample4688 = Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4688; StartTime = $start.ToLocalTime() } -MaxEvents 1 -ErrorAction Stop | Select-Object -First 1 } catch {}
$has4688Parent = $false
if (-not $sample4688) {
    Gap 'No Security 4688 (Process Creation) event was found in the analysis window; auditing may be disabled. Supplement with EDR telemetry (DeviceProcessEvents).' -Critical:$iisFound
} else {
    $sd = Get-EventDataMap $sample4688
    if ($sd.ContainsKey('ParentProcessName')) { $has4688Parent = $true }
    else { Gap 'The ParentProcessName field is absent from 4688 events (Windows Server 2012 R2 and earlier). Use Sysmon or EDR for w3wp child-process analysis.' -Critical:$iisFound }
    if (-not $sd['CommandLine']) { Gap "4688 command-line logging is disabled (enable the 'Include command line in process creation events' policy)." }
}

$tsX = $start.ToString('yyyy-MM-dd\THH:mm:ss.fff\Z', $Inv)
$parentPaths = New-Object System.Collections.Generic.List[string]
foreach ($w in @($env:windir, (Join-Path $env:SystemDrive 'Windows'), (Join-Path $env:SystemDrive 'WINDOWS'))) {
    foreach ($sub in @('System32', 'system32', 'SysWOW64', 'syswow64')) {
        $p = "$w\$sub\inetsrv\w3wp.exe"
        if (-not $parentPaths.Contains($p)) { $parentPaths.Add($p) }
    }
}
function New-ParentXPath([int]$EventId, [string]$Field) {
    $or = ($parentPaths | ForEach-Object { "Data[@Name='$Field']='$_'" }) -join ' or '
    "*[System[(EventID=$EventId) and TimeCreated[@SystemTime>='$tsX']]] and *[EventData[$or]]"
}

if ($sample4688 -and $has4688Parent) {
    if ($FullProcessScan) {
        Say '      Full 4688 scan (FullProcessScan) - this may take some time on large logs...' 'DarkGray'
        $i = 0
        foreach ($e in @(Get-EventsSafe -LogName 'Security' -Key 'Security4688' -Ids 4688 -CriticalIfMissing)) {
            $i++; if ($i % 5000 -eq 0) { Say "      ... processed $i events" 'DarkGray' }
            Test-ProcessEvent $e $false
        }
    } else {
        foreach ($e in @(Get-EventsSafe -LogName 'Security' -Key 'Security4688_w3wpParent' -XPath (New-ParentXPath 4688 'ParentProcessName') -CriticalIfMissing)) { Test-ProcessEvent $e $false }
    }
}
foreach ($e in @(Get-EventsSafe -LogName 'Microsoft-Windows-Sysmon/Operational' -Key 'Sysmon1_w3wpParent' -XPath (New-ParentXPath 1 'ParentImage') -Optional)) { Test-ProcessEvent $e $true }
if ($Coverage['Sysmon1_w3wpParent'].State -eq 'NotFound') { Gap 'Sysmon is not installed (optional data source).' }

# Security: log clearing, services, scheduled tasks, audit policy, and account changes
$secIds = 1102, 4697, 4698, 4699, 4700, 4701, 4702, 4719, 4720, 4722, 4724, 4732, 4738
foreach ($e in @(Get-EventsSafe -LogName 'Security' -Key 'SecurityContext' -Ids $secIds -CriticalIfMissing)) {
    $d = Get-EventDataMap $e
    $ts = $e.TimeCreated.ToUniversalTime()
    $payload = [string]$d['TaskContent'] + ' ' + [string]$d['ServiceFileName']
    $kind = 'SecurityContext'
    switch ($e.Id) {
        1102 { $kind = 'SecurityLogCleared'; Gap 'A Security log-clearing event (1102) was found in the analysis window.' -Critical }
        { $_ -in 4697, 4698, 4702 } { if ($rxSuspPersist.IsMatch($payload)) { $kind = 'SuspiciousPersistence' } }
        4720 { if (-not $isDC) { $kind = 'LocalAccountCreated' } }
        4732 { if (-not $isDC -and $d['TargetSid'] -eq 'S-1-5-32-544') { $kind = 'LocalAdminGroupChange' } }
    }
    if ($kind -ne 'SecurityContext') { $PostTimes.Add($ts) }
    $task = [string]$d['TaskContent']; if ($task.Length -gt 1500) { $task = $task.Substring(0, 1500) }
    Hit $kind 'Security' $ts @{ EventId = $e.Id; RecordId = $e.RecordId; Subject = $d['SubjectUserName']; Target = $d['TargetUserName']; Member = $d['MemberName']; TaskName = $d['TaskName']; TaskContent = $task; Service = $d['ServiceName']; ServiceFile = $d['ServiceFileName'] }
}
# System 7045: new service installation
foreach ($e in @(Get-EventsSafe -LogName 'System' -Key 'System7045' -Ids 7045)) {
    if ($e.ProviderName -ne 'Service Control Manager') { continue }
    $d = Get-EventDataMap $e
    $ts = $e.TimeCreated.ToUniversalTime()
    $kind = 'ServiceContext'
    if ($rxSuspPersist.IsMatch([string]$d['ImagePath'])) { $kind = 'SuspiciousPersistence'; $PostTimes.Add($ts) }
    Hit $kind 'System' $ts @{ EventId = $e.Id; RecordId = $e.RecordId; Service = $d['ServiceName']; ImagePath = $d['ImagePath']; Account = $d['AccountName'] }
}
Say ("      Suspicious w3wp child processes: {0} | Suspicious persistence: {1} | Local account/admin changes: {2} | Security log clearing: {3}" -f [int]$Counts['IISWorkerChild'], [int]$Counts['SuspiciousPersistence'], ([int]$Counts['LocalAccountCreated'] + [int]$Counts['LocalAdminGroupChange']), [int]$Counts['SecurityLogCleared'])

# =====================================================================
# [7/8] Microsoft Defender
# =====================================================================
Say '[7/8] Microsoft Defender detections and exclusions' 'Cyan'
foreach ($e in @(Get-EventsSafe -LogName 'Microsoft-Windows-Windows Defender/Operational' -Key 'DefenderEvents' -Ids 1116, 1117, 5007 -Optional)) {
    $d = Get-EventDataMap $e
    $ts = $e.TimeCreated.ToUniversalTime()
    if ($e.Id -eq 5007) {
        $chg = [string]$d['New Value'] + ' ' + [string]$d['Old Value']
        if ($chg -match 'Exclusions') { Hit 'DefenderExclusionChange' 'Defender' $ts @{ EventId = 5007; RecordId = $e.RecordId; Change = $chg }; $PostTimes.Add($ts) }
    } else {
        Hit 'DefenderThreatEvent' 'Defender' $ts @{ EventId = $e.Id; RecordId = $e.RecordId; Threat = $d['Threat Name']; Path = $d['Path']; Action = $d['Action Name'] }
        $PostTimes.Add($ts)
    }
}
if ($Coverage['DefenderEvents'].State -eq 'NotFound') { Gap 'The Defender Operational channel is unavailable (Defender may not be installed, or a third-party AV may be in use).' }
$rxSuspExcl = RX '^[a-z]:\\?$|^\*$|\\inetpub|\\wwwroot|\\Temp(?:\\|$)|\\ProgramData\\?$|\\ProgramData\\(?:netsvc|wmca-)|\\Users\\Public|w3wp\.exe|^\.?(?:exe|dll|ps1|bat|cmd|vbs|js|aspx|ashx|asmx)$'
$exclusions = @()
if (Get-Command Get-MpPreference -ErrorAction SilentlyContinue) {
    try {
        $mp = Get-MpPreference -ErrorAction Stop
        foreach ($prop in @('ExclusionPath', 'ExclusionProcess', 'ExclusionExtension')) {
            foreach ($v in @($mp.$prop)) {
                if (-not $v) { continue }
                if ([string]$v -match '^N/A') { Gap 'Defender exclusions could not be enumerated (N/A).'; continue }
                $susp = $rxSuspExcl.IsMatch([string]$v)
                $exclusions += [pscustomobject]@{ Type = $prop; Value = [string]$v; Suspicious = $susp }
                if ($susp) { Hit 'SuspiciousDefenderExclusion' 'Defender' $null @{ Type = $prop; Value = [string]$v } }
            }
        }
    } catch { Gap 'Unable to read Defender exclusions.' }
} else { Gap 'Get-MpPreference is unavailable (Defender may be absent or Windows may be an older version).' }
$Coverage['DefenderCurrentExclusions'] = $exclusions
Say ("      Defender detections: {0} | Exclusion changes: {1} | Current exclusions: {2} (suspicious: {3})" -f [int]$Counts['DefenderThreatEvent'], [int]$Counts['DefenderExclusionChange'], $exclusions.Count, [int]$Counts['SuspiciousDefenderExclusion'])

# =====================================================================
# [8/8] Correlation, verdict, and reporting
# =====================================================================
Say '[8/8] Correlation, verdict, and reporting' 'Cyan'
$corrChild = Find-Near $HttpTimes $ChildTimes 5
$corrPost = Find-Near $HttpTimes $PostTimes 60
$reviewKinds = @('IISWorkerChild', 'CandidatePath', 'CandidateWebArtifact', 'ChangedWebFile', 'DefenderThreatEvent', 'DefenderExclusionChange',
    'SuspiciousDefenderExclusion', 'SecurityLogCleared', 'SuspiciousPersistence', 'LocalAccountCreated', 'LocalAdminGroupChange')
$reviewCount = 0; foreach ($k in $reviewKinds) { $reviewCount += [int]$Counts[$k] }

if ([int]$Counts['MaliciousHash'] -gt 0) { $verdict = 'MALICIOUS_ARTIFACT_CONFIRMED' }
elseif ($corrChild -or $corrPost) { $verdict = 'SUSPECTED_COMPROMISE_CORRELATED' }
elseif ($reviewCount -gt 0) { $verdict = 'HOST_FINDINGS_REVIEW_REQUIRED' }
elseif ([int]$Counts['IISRequestPattern'] -gt 0) { $verdict = 'EXPLOIT_ATTEMPT_PATTERN_ONLY' }
elseif ([int]$Counts['IISWeakMarker'] -gt 0) { $verdict = 'WEAK_MARKERS_ONLY' }
elseif ($script:CriticalGap) { $verdict = 'NO_ARTIFACTS_OBSERVED_LIMITED_COVERAGE' }
else { $verdict = 'NO_ARTIFACTS_OBSERVED' }

$exposureText = switch ($exposure) {
    'NOT_APPLICABLE_IIS_NOT_FOUND' { 'IIS was not detected by the local checks; this host was not assessed as an IIS target.' }
    'IIS_FOUND_ASPNET_NOT_DETECTED' { 'IIS was detected, but classic ASP.NET was not identified by these local checks. This does not rule out exposure; verify application workloads and .NET Framework usage independently.' }
    'PATCHED_AND_REBOOTED' { 'The expected KB is installed and the system was rebooted afterward - the vulnerability appears to be remediated.' }
    'PATCH_INSTALLED_REBOOT_PENDING_OR_UNVERIFIED' { 'The expected KB is installed, but a reboot is pending or could not be verified - reboot the server.' }
    'LEGACY_SERVER_POTENTIALLY_AFFECTED' { 'Legacy Windows Server (2012/2012 R2) with ASP.NET - potentially affected.' }
    'POTENTIALLY_AFFECTED_PATCH_NOT_VERIFIED' { 'IIS and classic ASP.NET were detected, but the patch could not be verified - potentially affected.' }
    default { 'Exposure could not be determined.' }
}
$verdictText = switch ($verdict) {
    'MALICIOUS_ARTIFACT_CONFIRMED' { 'MALICIOUS ARTIFACT: A known malicious SHA-256 hash was found.' }
    'SUSPECTED_COMPROMISE_CORRELATED' { 'HIGH CONFIDENCE COMPROMISE INDICATORS: An IIS exploit pattern is temporally correlated with host events.' }
    'HOST_FINDINGS_REVIEW_REQUIRED' { 'SUSPICIOUS FINDINGS: Analyst review is required.' }
    'EXPLOIT_ATTEMPT_PATTERN_ONLY' { 'An exploit-attempt pattern was found; no evidence of successful exploitation was identified.' }
    'WEAK_MARKERS_ONLY' { 'Only weak IIS indicators were found; no evidence of successful exploitation was identified.' }
    'NO_ARTIFACTS_OBSERVED_LIMITED_COVERAGE' { 'No artifacts were observed (telemetry is incomplete - review the coverage notes).' }
    default { 'No artifacts were observed in the data sources checked.' }
}
$noArtifacts = ($verdict -like 'NO_ARTIFACTS_OBSERVED*')
if ($exposure -eq 'NOT_APPLICABLE_IIS_NOT_FOUND' -and $noArtifacts) { $final = 'HOST NOT APPLICABLE: IIS was not detected and no artifacts were found.'; $color = 'Green' }
elseif ($exposure -eq 'PATCHED_AND_REBOOTED' -and $noArtifacts) { $final = 'PATCH STATUS VERIFIED: The expected update is installed, the host was rebooted, and no artifacts were found in the data sources checked.'; $color = 'Green' }
elseif ($noArtifacts) { $final = 'No artifacts were observed, but exposure risk remains: ' + $exposureText; $color = 'Yellow' }
elseif ($verdict -eq 'MALICIOUS_ARTIFACT_CONFIRMED' -or $verdict -eq 'SUSPECTED_COMPROMISE_CORRELATED') { $final = 'POTENTIAL COMPROMISE: Isolate the host and initiate incident response.'; $color = 'Red' }
elseif ($verdict -eq 'HOST_FINDINGS_REVIEW_REQUIRED') { $final = 'Suspicious findings were identified. Do not consider the host clean until the findings have been reviewed.'; $color = 'Red' }
else { $final = 'Exploit-attempt indicators were found, but no compromise evidence was identified. Verify patch status and continue monitoring.'; $color = 'Yellow' }
if ($noArtifacts -and $script:CriticalGap) { $final += ' (Telemetry is incomplete; review the coverage notes.)' }

$exitCode = 0
if ($verdict -eq 'EXPLOIT_ATTEMPT_PATTERN_ONLY' -or $verdict -eq 'WEAK_MARKERS_ONLY') { $exitCode = 1 }
elseif ($verdict -eq 'HOST_FINDINGS_REVIEW_REQUIRED') { $exitCode = 2 }
elseif ($verdict -eq 'MALICIOUS_ARTIFACT_CONFIRMED' -or $verdict -eq 'SUSPECTED_COMPROMISE_CORRELATED') { $exitCode = 3 }

$totalHits = 0; foreach ($v in $Counts.Values) { $totalHits += [int]$v }
$report = [pscustomobject][ordered]@{
    ScriptVersion = '3.1'; CVE = 'CVE-2026-142748'; Computer = $env:COMPUTERNAME; OS = $os.Caption; Build = "$build.$ubr"
    IsServer = $isServer; IsDomainController = $isDC; SinceUtc = $start; UntilUtc = $end
    IIS = $iis; ClassicAspNet = $aspnet; Sites = $sites
    Exposure = $exposure; ExposureSummary = $exposureText
    PatchStatus = $patch; ExpectedKB = $expectedKB; OperatorVerifiedKB = $VerifiedSupersedingKB
    MatchedKB = @($matchedKB | ForEach-Object { $_.HotFixID }); RebootPending = $rebootPending; LastBootUtc = $boot
    DotNetRelease = $release; DotNet35Install = $net35
    Verdict = $verdict; VerdictSummary = $verdictText; FinalConclusion = $final; ExitCode = $exitCode
    Counts = $Counts; CorrelationChild = $corrChild; CorrelationPost = $corrPost
    CriticalCoverageGap = $script:CriticalGap; CoverageGaps = $Gaps.ToArray(); Coverage = $Coverage
    FindingsTruncated = ($Findings.Count -lt $totalHits); Findings = $Findings.ToArray()
}

if (-not $JsonPath) {
    $dir = $PSScriptRoot; if (-not $dir) { $dir = $env:TEMP }
    $JsonPath = Join-Path $dir ('NemesIIS-{0}-{1}.json' -f $env:COMPUTERNAME, (Get-Date).ToString('yyyyMMdd-HHmmss', $Inv))
}
$jsonWritten = $false
try { $report | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $JsonPath -Encoding utf8 -ErrorAction Stop; $jsonWritten = $true }
catch {
    try {
        $JsonPath = Join-Path $env:TEMP (Split-Path $JsonPath -Leaf)
        $report | ConvertTo-Json -Depth 8 | Out-File -LiteralPath $JsonPath -Encoding utf8 -ErrorAction Stop; $jsonWritten = $true
    } catch { Gap 'Unable to write the JSON report.' }
}

# ---------------- Console summary ----------------
Say ''
Say '======================== NemesIIS TRIAGE SUMMARY ========================' 'White'
Say ("Host            : {0}" -f $env:COMPUTERNAME)
Say ("Operating system: {0} (build {1}.{2})" -f $os.Caption, $build, $ubr)
Say ("IIS / ASP.NET   : {0} / {1}" -f $iis, $aspnet)
Say ("Patch           : Expected {0} | Installed {1} | Reboot pending: {2}" -f ($(if ($expectedKB.Count) { $expectedKB -join ',' } else { 'no mapping' })), ($(if ($matchedKB.Count) { ($matchedKB | ForEach-Object { $_.HotFixID }) -join ',' } else { 'none' })), $rebootPending)
$expColor = 'Yellow'; if ($exposure -eq 'NOT_APPLICABLE_IIS_NOT_FOUND' -or $exposure -eq 'PATCHED_AND_REBOOTED') { $expColor = 'Green' }
Say ("Exposure        : [{0}] {1}" -f $exposure, $exposureText) $expColor
$vColor = 'Green'; if (-not $noArtifacts) { $vColor = $color }
Say ("Compromise      : [{0}] {1}" -f $verdict, $verdictText) $vColor
if ($Counts.Count -gt 0) {
    Say ('Finding counts  : ' + (($Counts.GetEnumerator() | Sort-Object Name | ForEach-Object { '{0}={1}' -f $_.Name, $_.Value }) -join ', '))
}
if ($corrChild) { Say ("Correlation     : IIS request {0:u} <-> w3wp child process {1:u} (+/-5 min)" -f $corrChild.IISRequestUtc, $corrChild.HostEventUtc) 'Red' }
if ($corrPost) { Say ("Correlation     : IIS request {0:u} <-> host event {1:u} (+/-60 min)" -f $corrPost.IISRequestUtc, $corrPost.HostEventUtc) 'Red' }

$important = @($Findings | Where-Object { $_.Kind -ne 'SecurityContext' -and $_.Kind -ne 'ServiceContext' -and $_.Kind -ne 'IISWorkerChildOther' } | Select-Object -First 25)
if ($important.Count -gt 0) {
    Say ''
    Say 'Notable findings (first 25):' 'White'
    $important | Select-Object Kind, Source,
        @{ n = 'TimeUTC'; e = { if ($_.TimeUtc) { ([datetime]$_.TimeUtc).ToString('yyyy-MM-dd HH:mm:ss', $Inv) } else { '-' } } },
        @{ n = 'Details'; e = {
                $d = $_.Data
                $txt = $null
                foreach ($k in @('Path', 'Image', 'Uri', 'Threat', 'TaskName', 'Service', 'Target', 'Value', 'Change')) { if ($d[$k]) { $txt = [string]$d[$k]; break } }
                if (-not $txt -and $d['EventId']) { $txt = 'EventId ' + $d['EventId'] }
                if ($txt -and $txt.Length -gt 120) { $txt = $txt.Substring(0, 120) + '...' }
                $txt } } |
        Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
}
if ($Gaps.Count -gt 0) {
    Say ''
    Say ("Coverage notes ({0}; showing the first 15):" -f $Gaps.Count) 'DarkYellow'
    $Gaps | Select-Object -First 15 | ForEach-Object { Say ('  - ' + $_) 'DarkYellow' }
}
Say ''
Say ('RESULT: ' + $final) $color
if ($jsonWritten) { Say ("JSON report     : {0}" -f $JsonPath) 'Gray' }
Say '========================================================================' 'White'

if ($PassThru) { $report }
exit $exitCode
