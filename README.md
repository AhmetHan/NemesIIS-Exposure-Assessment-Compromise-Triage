# NemesIIS Exposure Assessment & Compromise Triage

A PowerShell-based host assessment script for investigating potential exposure to **CVE-2026-142748 (NemesIIS)** and looking for related post-exploitation indicators on Windows systems running IIS.

The script combines two complementary checks. Version 3.1 includes English-only console messages, a corrected 4688 audit-policy message, and explicit detection of `vbc.exe` when launched directly by `w3wp.exe`.

- **Exposure assessment:** identifies IIS and classic ASP.NET indicators, reads the Windows and .NET Framework inventory, checks the expected update mapping, and reviews reboot status.
- **Compromise triage:** reviews IIS W3C logs, selected filesystem locations, known SHA-256 indicators, Windows Security/System events, Sysmon process-creation telemetry (when available), and Microsoft Defender detections and exclusions.

It correlates suspicious IIS request timestamps with selected host events and produces a structured JSON report alongside a console summary.

## What it checks

| Area | Checks |
|---|---|
| Host inventory | Windows version/build, server or domain-controller role, .NET Framework release |
| Patch status | Embedded expected-KB mapping, installed hotfixes, pending reboot indicators |
| IIS configuration | IIS presence, site configuration, application roots, W3C log locations, classic ASP.NET indicators |
| Filesystem | Selected temporary locations, candidate paths, `ProgramData` artifacts, web roots and recently changed web files |
| File intelligence | SHA-256 calculation and comparison against the IOC hashes embedded in the script |
| IIS telemetry | W3C request patterns associated with the NemesIIS investigation |
| Process telemetry | Security Event ID 4688 and Sysmon Event ID 1, focusing on child processes launched by `w3wp.exe`; `vbc.exe` is explicitly treated as a high-value lead |
| Windows events | Security log clearing, service installation, scheduled-task activity, account and local-administrator changes |
| Microsoft Defender | Threat events, exclusion-change events and currently configured exclusions |
| Correlation | Time proximity between suspicious IIS requests and selected host events |
| Reporting | Console summary and timestamped JSON output |

## Requirements

- Windows 10/11 or Windows Server (the script includes compatibility checks for Windows Server 2012 R2, 2016, 2019, 2022 and 2025).
- Windows PowerShell 3.0 or later.
- 64-bit PowerShell on 64-bit Windows.
- An elevated PowerShell session (**Run as Administrator**).
- Read access to the relevant IIS directories and Windows event logs.
- IIS W3C logging and useful process-creation telemetry are strongly recommended for meaningful coverage.

Sysmon is optional. Microsoft Defender-specific checks are performed only when the relevant Defender cmdlets and event channel are available.

## Usage

Run the script from an elevated PowerShell session:

```powershell
.\NemesIIS-Triage-v3.1.ps1
```

Set the beginning of the investigation window (UTC):

```powershell
.\NemesIIS-Triage-v3.1.ps1 -Since '2026-12-08T00:00:00Z'
```

Include non-default IIS log or web-root locations:

```powershell
.\NemesIIS-Triage-v3.1.ps1 `
  -Since '2026-12-08T00:00:00Z' `
  -ExtraLogRoot 'D:\IISLogs' `
  -ExtraWebRoot 'D:\WebApplications'
```

Run a broader Security 4688 process-event scan:

```powershell
.\NemesIIS-Triage-v3.1.ps1 -FullProcessScan
```

Provide a verified superseding KB when the applicable Microsoft update has been replaced by a newer package:

```powershell
.\NemesIIS-Triage-v3.1.ps1 -VerifiedSupersedingKB 'KB1234567'
```

The example KB above is a placeholder. Supply only a KB that has been independently verified for the target OS and .NET Framework combination.

Useful parameters:

| Parameter | Purpose |
|---|---|
| `-Since` | Start of the investigation window in UTC. Defaults to `2026-12-08T00:00:00Z` in version 3.1. |
| `-JsonPath` | Explicit path for the JSON report. |
| `-ExtraLogRoot` | Additional IIS or centrally stored log directories. Accepts multiple paths. |
| `-ExtraWebRoot` | Additional web application roots to inspect. Accepts multiple paths. |
| `-VerifiedSupersedingKB` | Operator-supplied KB IDs verified to supersede the expected update. |
| `-MaxEventsPerQuery` | Maximum number of events returned for an event query. |
| `-FullProcessScan` | Scans the Security 4688 event set rather than using the parent-process XPath filter. |
| `-PassThru` | Also returns the report object to the PowerShell pipeline. |

## Result interpretation

The JSON report contains separate `Exposure` and `Verdict` fields. They answer different questions:

- **Exposure** describes whether the local checks identified an applicable IIS/ASP.NET configuration and whether the expected patch appears to be installed and activated by a reboot.
- **Verdict** describes the compromise indicators found in the data sources that were successfully inspected.

Common verdicts:

| Verdict | Meaning |
|---|---|
| `MALICIOUS_ARTIFACT_CONFIRMED` | A file matched a known malicious SHA-256 IOC embedded in the script. |
| `SUSPECTED_COMPROMISE_CORRELATED` | A suspicious IIS request pattern was time-correlated with selected host activity. |
| `HOST_FINDINGS_REVIEW_REQUIRED` | One or more host findings require analyst review. |
| `EXPLOIT_ATTEMPT_PATTERN_ONLY` | IIS request patterns were identified, without a corresponding compromise indicator in the checks performed. |
| `WEAK_MARKERS_ONLY` | Weak request indicators were found. |
| `NO_ARTIFACTS_OBSERVED_LIMITED_COVERAGE` | No matching artifacts were found, but one or more critical telemetry or coverage gaps were identified. |
| `NO_ARTIFACTS_OBSERVED` | No matching artifacts were found in the data sources successfully inspected. |

A result with no observed artifacts is **not proof that a system has never been compromised**. Review `CoverageGaps`, `CriticalCoverageGap`, `Coverage` and `Findings` in the JSON report before drawing a conclusion.

Exit codes:

| Code | Meaning |
|---:|---|
| `0` | No exploit or compromise indicators were identified by the script's decision logic. |
| `1` | Exploit-attempt or weak IIS indicators were identified. |
| `2` | Host findings require analyst review. |
| `3` | A malicious hash or correlated suspected-compromise condition was identified. |
| `9` | Script execution error. |

## Detection notes

Microsoft's incident-response guidance specifically calls out `w3wp.exe` spawning `vbc.exe`, followed by suspicious child-process activity, as a useful host-side investigation lead. This script flags `vbc.exe` when it is observed as a direct child of `w3wp.exe`. That event alone is not proof of exploitation: correlate it with IIS request logs, subsequent child processes, file activity, Defender telemetry and the time window. The script does not currently inspect image-load telemetry for `App_Web_*.dll`; use EDR/Sysmon image-load data or Microsoft Defender Advanced Hunting to investigate that signal.

The script's embedded IOC hashes and expected-KB mapping are maintained as static values. Treat them as versioned detection content, not as a live threat-intelligence feed or authoritative patch catalog.

## Important limitations

This is a **triage aid**, not a vulnerability scanner, EDR replacement, or forensic acquisition tool.

- The script performs local checks and does not send network requests, exploit the vulnerability, remediate the host, or change system configuration. It writes a JSON report. The JSON report may contain hostnames, paths, usernames, command lines and other operationally sensitive details; store and share it accordingly.
- The expected KB mapping and embedded IOC list are static data in the script. Validate them against the current Microsoft Security Update Guide and trusted threat-intelligence sources before relying on the result. Supersedence and servicing details can change. The script does not query Microsoft Update, WSUS, or the internet to refresh these values.
- IIS and classic ASP.NET detection is based on local configuration and registry indicators. A negative result from these checks does not conclusively establish that no ASP.NET workload is exposed. Independently inventory hosted applications and .NET Framework usage, including default IIS content and third-party products built on ASP.NET.
- The process checks depend on event availability, audit policy, retention, and event schema. Missing 4688, Sysmon, or Defender telemetry reduces coverage.
- The script scans selected paths and uses known IOC hashes and request patterns. It does not provide exhaustive behavioral detection, memory analysis, full filesystem forensics, or a complete review of every persistence mechanism.
- CentralBinary IIS logging is not parsed. Custom log locations must be supplied when they cannot be discovered from the local IIS configuration.
- Large web roots and event logs can increase execution time. `-FullProcessScan` can be especially expensive on systems with large Security logs.
- A patch check is not a substitute for Microsoft Defender Vulnerability Management, WSUS, Intune, or another authoritative update-compliance source.

For CVE-2026-142748, follow Microsoft's current remediation guidance, including installing the applicable .NET Framework security update and rebooting the server. If compromise is suspected, patching alone does not establish that attacker access or persistence has been removed.

## References

- [Microsoft Security Blog: exploitation, mitigation and Defender guidance (11 December 2026)](https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/)
- [Huntress: NemesIIS exploitation observations and technical overview](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)

- [Microsoft Security Update Guide — CVE-2026-142748](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)
- [Microsoft Tech Community: Addressing NemesIIS (CVE-2026-142748)](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-nemesiis-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [Zscaler ThreatLabz: CVE-2026-142748 technical analysis](https://www.zscaler.com/blogs/security-research/cve-2026-142748-pre-authentication-remote-code-execution-iis-and-asp-net)

## Disclaimer

This project is provided for defensive security assessment and incident-response support. Use it only on systems you own or are explicitly authorized to assess. Findings require validation by a qualified analyst. The author makes no guarantee that the script will identify every vulnerable configuration or compromise.
