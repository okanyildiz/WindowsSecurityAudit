# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Changed

- `Get-ThreatIntelligence -UpdateFeeds`: the URLhaus feed (`csv_recent.txt` answers 410 since 2026-10-21) is replaced by the NetAPI Nightwatch honeypot attacker IP list (`https://netapi.com/api2/netapi-compromised-ips.txt`, IPs seen attacking in the last 48 hours, hourly, CC BY 4.0), loaded as an `IpList` feed. The unused URLhaus CSV parser is removed.

## [1.9.2] - 2026-11-19

### Fixed

- `Find-PersistenceMechanisms`: trust is now based on Authenticode signature and location instead of name patterns; fixes false positives on Defender, Windows print monitors and the default SCM WMI subscription, and closes a name-allowlist bypass.

## [1.9.1] - 2026-11-13

### Added

- Windows integration verification pack (`integration/Invoke-WindowsIntegrationChecks.ps1` + README): scripted elevated-host proofs for the JEA endpoint lifecycle, DPAPI round-trip, native USN/MFT sources, dump validity, AMSI/Defender detection, and optional Sentinel OAuth ingestion (WSA_TEST_* variables). Isolated checks, temporary endpoint/dump cleanup, JSON + console report with exit codes.
- Real cloud queries: `Get-CloudComplianceStatus` now reads Azure Secure Score (Graph) and Azure Policy compliance counts (ARM PolicyStates with pagination) with `Source='Graph'` and transport details; `Test-M365SecurityPosture` computes org-wide MFA registration percentage from `isMfaRegistered` (capable reported separately, registration is not enforcement). Honest `NotEvaluated` remains wherever no reliable API exists. 9 mocked tests.

## [1.9.0] - 2026-11-11

### Added

- `Get-VulnerabilityPriority`: EPSS score/percentile and CISA KEV exploited-status enrichment for vulnerability assessments, with asset-criticality multipliers (DomainController 1.25 / Server 1.10 / Workstation 1.00 or custom 0.5-2.0), a deterministic triage-points heuristic (severity impact proxy + 60 x EPSS, capped at 100; KEV override = 100/Critical), and honest Unscored states whenever feed data is missing. EPSS API + daily CSV.gz, KEV JSON catalog, TTL/stale/offline cache with atomic replacement and Windows ACL protection. New `-IncludePriority` convenience wrapper on `Get-VulnerabilityAssessment`. 74 mocked tests.
- Lateral movement expansion: service creation (7045) with suspicious-path/LOLBin detection, scheduled-task analysis (4698/4699/4700/4702) with encoded-command and user-writable-path heuristics, WMI attribution (4648/4624 with wmiprvse.exe) plus guarded Sysmon 19/20/21 collection; MITRE techniques on every finding; SourcesChecked and per-section Truncated flags. 12 tests.
- Offline $MFT analysis: `Get-FileSystemJournal -Mode OfflineMftAnalysis` parses an acquired $MFT file with mandatory fixup repair, streaming record reads, deleted-record evidence (previous existence, never claimed deletion time), sequence-validated parent-path reconstruction with cycle/depth protection, and a disk-backed timestamp-sorted timeline CSV. Works cross-platform (no live-volume acquisition). 12 tests.

### Fixed

- `Get-EventLogAnalysis`: Security log collection now filters by event ID list instead of the Level filter that dropped audit records with Level 0.

## [1.8.2] - 2026-11-09

### Fixed

- Post cross-review hardening (4 senior reviewers, all FIX-FIRST):
  - Scheduled scans: directory ownership + non-admin write/delete checks on every OutputPath (SYSTEM script replacement privesc closed); temp files created atomically with restrictive FileSecurity ACLs; backup+rollback on replacement failure; webhook errors no longer leak plaintext URLs; cleanup failures warn loudly; platform checks use OSVersion.Platform.
  - SIEM: profile replacement is atomic ([IO.File]::Replace with NullString backup binding); TLS 1.2 is a real floor (lower protocols cleared, fail-closed); plaintext char[]/key buffers cleared in finally.
  - JEA/CLM: degradation paths now work in a REAL ConstrainedLanguage runspace (New-Object PSObject result construction, no prohibited method calls); language-mode reasons are accurate; ProcDump/comsvcs/MiniDumpWriteDump require exit code 0 + nonempty MDMP-valid output, deleting failed artifacts instead of reporting Success.
  - MFT: timestomp alert narrowed to SI.Created < FN.Created (normal drift no longer alerts); every FN attribute evaluated with per-FN findings; raw-tick comparison even for extreme timestamps; complete Summary schema on all paths; NTFS 3.1 exact entry-number match.
- New tests: 5 real constrained-runspace child-process tests, dump failure-injection tests, SIEM replacement/TLS/multibyte regressions, MFT negative/alternate-FN/schema cases.

## [1.8.1] - 2026-11-09

### Added

- Live $MFT SI/FN timestomp scanning: new `Get-FileSystemJournal -Mode MftTimestompScan` uses `FSCTL_GET_NTFS_VOLUME_DATA` / `FSCTL_GET_NTFS_FILE_RECORD` to enumerate in-use FILE records natively (elevated), decoding $STANDARD_INFORMATION and $FILE_NAME timestamps and flagging SI/FN mismatches with directional reasons. Includes `-IncludeAll` and `-MaxSeconds`, record/time caps with honest Truncated/Incomplete/StopReason states, and ordinal-gap notes that never claim deleted-file evidence.
- New private `Get-MftNative.ps1` with a pure `ParseFileRecord` seam (explicit fixup handling for offline records only) and 27 synthetic parser/enumeration/integration tests.

### Added

- Narrow JEA scan support: the new public `Invoke-WsaRemoteFunctionSet` exposes only the existing Quick, Standard, and Deep curated lists with Results/Errors and effective-language diagnostics. `Invoke-EnterpriseSecurityScan -ConfigurationName` uses a preinstalled endpoint module and a literal enum-selected command, skips all ZIP/deployment steps, rejects `-ModulePath`, and preserves the legacy deployment path when omitted.
- Added `RoleCapabilities/WindowsSecurityAudit.Scan.psrc`, `JEA/WindowsSecurityAudit.Sample.pssc`, and installation/security guidance. The role exposes only the qualified wrapper, with no providers, external commands, arbitrary code/path parameters, hardening functions, or memory-dump functions. Publish staging now includes both folders.
- Added effective-language capability checks and CLM-tolerant loader arrays. Password policy, audit policy, WLAN, USN, and process-dump helpers skip runtime compilation when dynamic compilation is not expected, record explicit reasons, and retain their existing fallbacks. WLAN assessment and USN notes now distinguish unavailable enumeration from an empty result.
- Added 27 cross-platform JEA tests covering simulated ConstrainedLanguage, role/session data safety, fixed-list mapping and rejection of elevated primitives, exact remote command text, ConfigurationName propagation, deployment suppression, and WhatIf behavior. Module export count is now 76 functions plus one alias.

### Notes

- JEA `NoLanguage` and effective `ConstrainedLanguage` are different execution modes. A visible trusted function can compile native helpers in `FullLanguage`; effective CLM takes the documented fallback path. This is a curated scan scenario, not a claim that all 76 functions are CLM-compatible. `Get-MultiSystemAudit` remains outside this scenario.
- Real endpoint registration, NoLanguage invocation from Windows PowerShell 5.1 and PowerShell 7, ACL/transcript/RunAs behavior, and WDAC-enforced ConstrainedLanguage still require Windows integration verification.

## [1.8.0] - 2026-11-09

### Security

- `Register-ScheduledSecurityScan` now protects webhook URLs with `ProtectedData` and `DataProtectionScope.LocalMachine`, versioned entropy `WindowsSecurityAudit/ScheduledScan/Webhook/v1`, and the `wsa-dpapi-lm-v1:` marker. Unlike `ConvertFrom-SecureString` CurrentUser encryption, the elevated registering administrator and SYSTEM task can use different identities. DPAPI failure aborts registration without plaintext downgrade.
- Generated scan scripts resolve protected webhooks once in memory before alert branches. Decryption failure emits a sanitized warning, disables webhook delivery without plaintext fallback, and still writes scan results with `AlertSent=false` when no other alert channel succeeds.
- Replacement scripts are written to a locked temporary file and syntax-checked before the old script is replaced; Administrators+SYSTEM ownership/write-access checks remain fail-closed.
- New SIEM profiles store secrets only as scope- and profile/purpose-bound DPAPI `secretRef`/`uriRef` values. Files are ACL-locked before JSON is written and atomically replaced; LocalMachine allows SYSTEM+Administrators and CurrentUser allows only the owning user. `Get-SiemProfile` exposes metadata such as `HasSecret`, never protected or plaintext secret material.
- `Send-SiemEvent` no longer logs full endpoint paths/queries or raw transport errors, preventing webhook URLs and credentials from being reflected in logs. OAuth client secrets remain SecureString inputs, access tokens are memory-only, and Logs Ingestion requires HTTPS plus a validated DCR/stream URI.

### Added

- New `-WebhookSecret` SecureString input (preferred via `Read-Host -AsSecureString`) and `-WebhookProtection DpapiLocalMachine|PlainText`; the explicit PlainText compatibility mode warns loudly. Registration results expose `WebhookProtection`, never secret material, and `-WhatIf` does not protect, emit, or write webhook secrets.
- New private `SecretProtection.ps1` wrappers and 11 cross-platform Pester tests for marker/Base64 validation, wrong scope, no plaintext fallback, secret-output hygiene, protection failure, WhatIf, and scan continuation after decryption failure. Existing tasks keep legacy plaintext scripts until explicitly re-registered; no automatic migration parser was added.
- New `Set-SiemProfile`, `Get-SiemProfile`, and `Remove-SiemProfile` commands (75 exported functions plus the existing alias), with CurrentUser/LocalMachine stores and deterministic Auto lookup that rejects duplicate names.
- `Send-SiemEvent` now has Direct and Profile parameter sets. `SentinelLogsIngestion` uses raw Entra v2 client-credentials REST requests for `https://monitor.azure.com/.default`, cached tokens with a five-minute expiry margin, one 401 re-auth/retry, transient backoff, and JSON-array splitting by actual UTF-8 bytes (`-MaxBatchBytes 900000`). The legacy `Sentinel` SharedKey path remains compatible but warns that Data Collector support ended September 14, 2026.
- `Export-SecurityReport` adds `-StreamProfileName/-StreamProfileScope` and recognizes `SentinelLogsIngestion`; profiles are the report-export OAuth route. New `tests/SiemProfiles.Tests.ps1` adds 29 mocked, cross-platform tests for storage, secret hygiene, OAuth, retries, batching, legacy compatibility, and report pass-through.

### Notes

- LocalMachine DPAPI is machine-bound and does not defend against a malicious administrator or any local account that obtains the ciphertext; the Administrators+SYSTEM ACL remains essential. Real SYSTEM-task, PowerShell 5.1, wrong-machine, and ACL integration verification remains Windows-only.
- SIEM DPAPI and HTTP are mocked on macOS/Linux. Real CurrentUser/LocalMachine ACL and DPAPI round trips, SYSTEM consumption, PowerShell 5.1, and a disposable Entra app/DCR/table ingestion/query require Windows/Azure integration verification. Logs Ingestion does not provision DCEs, DCRs, tables, or transformations; schema and downstream KQL/parser migration remain deployment tasks.

## [1.7.1] - 2026-11-04

### Fixed

- TimestompScan: journal timestamps are now compared against `LastWriteTimeUtc` with native-UTC vs legacy-local normalization — same-instant files no longer produce false backdated verdicts (review-probed across UTC-5/UTC+3).
- `Summary.Source` is initialized on every path (`Unavailable` when no evidence), so strict-mode reads never crash on non-Windows/failed collections.
- Native `Reason` text now uses the same `0x...: FLAG | FLAG` format as the fsutil path (consistent CSV output).
- DriveLetter is validated as exactly one ASCII letter before native or fsutil collection.
- Path-resolution cap note now fires only when an eligible 64-bit record was actually skipped (no more false cap notes for V3-only evidence).

### Added

- 22 additional USN tests (47 total): scripted read-chunk coverage (continuation, regression, ERROR_MORE_DATA growth, mid-stream MaxRecords), V3 scalar assertions, public filename mapping, negative-shape pins, UTC-offset timestomp cases, drive validation, Source availability. Elevated Windows smoke test now asserts `Summary.Source='Native'` or the explicit fallback note instead of shape-only.

### Notes

- Non-advancing continuation (`NextUsn == StartUsn`) intentionally remains a successful break: Microsoft documents it as the normal 'no records available' condition, not an error.

## [1.7.0] - 2026-11-03

### Added

- Native binary USN journal reading: `Get-FileSystemJournal` now collects journal records via `FSCTL_QUERY_USN_JOURNAL` / `FSCTL_READ_USN_JOURNAL` P/Invoke instead of parsing localized `fsutil usn readjournal` text — the last locale exception is closed. Native-first with an fsutil fallback (explicit capability note); partial native evidence preserved with an incomplete-collection note; `Summary.Source` reports `Native` or `Fsutil`.
- USN_RECORD_V2 and V3 parsing (incl. 128-bit ReFS file identifiers) with fully bounds-checked buffer walking; records gain `ParentFileReferenceNumber`; reason flags add `TRANSACTED_CHANGE` and `INTEGRITY_CHANGE`.
- New private helper `Private/Get-UsnJournalNative.ps1` with a pure `ParseBuffer` seam (no OS calls) so parse logic is testable on every platform.
- 25 cross-platform Pester tests with synthetic binary fixtures (valid V2/V3 records, malformed/truncated buffers, UTF-16 names, continuation edge cases).

### Notes

- Live DeviceIoControl integration (privileges, rollover, inactive journals, V3/ReFS) is exercised only on real Windows; CI covers parse logic on all platforms.

## [1.6.2] - 2026-10-29

Verified-fix release driven by an independent post-release audit (every item reproduced before fixing; one commit per item).

### Fixed

- Compliance percentages no longer hide unevaluable controls: `NotEvaluated` (tool could not read the data) stays in the denominator and never counts as compliant; `Manual` (human verification by design) is excluded and listed separately; new `CoveragePercentage` + `EvaluatedControls`; CIS `Summary.NotApplicable` no longer stores the Manual count; `Get-ComplianceReport` passes the new fields through and renders null percentages as N/A. (PCI previously showed 100% with 8 of 18 requirements unevaluated; CIS 100% with 8 of 15.)
- `Get-SecurityMetrics`: `RiskLevel`/`ThreatLevel` report `Unknown` when data is missing (majority collector failure, or all detection collectors failed) instead of `Low`/`Minimal`; new `ScoreConfidence` field (Full/Partial/Insufficient); partial-data warning notes the score is an upper bound.
- `Register-ScheduledSecurityScan`: fail-closed — pre-existing output folder/script ownership is verified (SID-based), script owner set to Administrators, and if the ACL lockdown fails the webhook-secret-bearing script is NOT written and the task NOT registered (previously warn-and-continue).
- `Invoke-SecurityRemediation -WhatIf` writes nothing to disk anymore; the rollback preview is returned in the new `RollbackPreview` result property (WhatIf contract).
- `Test-SystemIntegrity`: the SFC branch no longer prints "Attempting to repair..." without running anything — it emits honest `RepairGuidance` (DISM RestoreHealth then sfc /scannow); `RepairAttempted` is set only where DISM RestoreHealth actually runs.
- `New-ExecutiveReport`: `-IncludeCharts`/`-Audience` now warn that they are recorded but not implemented.
- CSV formula injection: v1.6.1 notes said all compliance CSV exports were escaped; `Export-ComplianceEvidence`, `Get-ComplianceReport` and 21 other exports were not. All now pipe through `ConvertTo-CsvSafeObject` (new shared helper with Pester coverage).
- `Test-PCI-DSS` renamed to `Test-PciDssCompliance` (the double-hyphen function name triggered PowerShell's 'restricted characters' warning on every import); `Test-PCI-DSS` remains as a backward-compatible alias.
- `Get-SecurityBaseline`: score weights now sum to 100 (BitLocker budget 20, proportional to protected volumes) — fully-hardened machines score 100.
- psd1 Description is pure ASCII (PS 5.1 parse safety) and the locale-invariance claim is scoped to core checks with the `Get-FileSystemJournal` fsutil exception; README function tables no longer list features the code does not have; paid-services sections removed (project is MIT + Buy Me a Coffee); static test-count badges replaced with CI-gated wording.
- New regression guards: BOM guard (non-ASCII files must be UTF-8 BOM), compliance-honesty scenarios pinned (PCI 83.33%/coverage, CIS 53.85%), import-without-restricted-characters test, alias test.

## [1.6.1] - 2026-10-27

Post-release audit hardening. Every finding below was verified against the code by independent reviewers before fixing.

### Security

- `Invoke-IncidentResponse`: network isolation now requires `-IsolateSystem` explicitly — `-Severity Critical` alone no longer disables all network adapters (WinRM lockout risk); ConfirmImpact='High' added here and in `Set-SecurityBaseline`, `Enable-PowerShellSecurity`, `Update-DefenderConfiguration`.
- `Export-MemoryDump`: SupportsShouldProcess + ConfirmImpact='High'; dump files are ACL-locked (SYSTEM+Administrators) BEFORE content is written, not after (credential-bearing dumps were world-readable during the write window).
- `Register-ScheduledSecurityScan`: the generated scan script (embeds the webhook secret) is ACL-locked before content is written.
- CSV formula-injection escaping (`Protect-CsvField`) across all forensic/incident/compliance CSV exports; HTML encoding (`ConvertTo-HtmlEncoded`) for UPN/IP/process/computer names in HTML reports; Chart.js pinned to 4.4.0 with SRI integrity hash in both HTML reports.

### Fixed

- `Test-M365SecurityPosture`: removed hardcoded Pass/Fail/Warning results — checks now query Microsoft Graph where possible (Conditional Access, Security Defaults) or honestly report NotEvaluated; score computed only over evaluated checks, null when nothing could be evaluated.
- `Get-SecurityMetrics`: no longer reports 100/Excellent when collectors fail — DataCompleteness reported, >50% collector failure → score null/Unknown, any failure caps health at Good.
- `Get-ThreatIntelligence`: domain/host IOCs now actually correlate (DNS client cache + Sysmon event 22) and hash IOCs are matched against running-process image hashes; new SourcesChecked transparency list.
- `Get-MemoryAnalysis`: replaced the structurally-dead hollowing check with an honest system-process name/image-location heuristic.
- Compliance (CIS/NIST/PCI): controls no longer vanish when a cmdlet is missing (inflating percentages) — they report Manual/NotApplicable with the reason; NIST AC-7 reads the real lockout policy via Get-LocalPasswordPolicy, AC-11 rejects 0, AU-9 no longer reports Compliant on unreadable ACLs; dead -Level/-Revision/-Version parameters now warn and label accurately.
- `Invoke-SecurityAssessment`: WDAC audit mode (1) is no longer reported as Enforced (2); failed port/share/user queries no longer score as Pass; strict-mode crash on a single restore point fixed; -AssessmentType warns it currently runs identical checks.
- Strict-mode crashes fixed in `Get-SecurityBaseline` (-ExportPath `$ComputerName_`), `Get-MultiSystemAudit` (clean hosts no longer abort the run), `Get-EventLogAnalysis` (single matching event).
- `Get-SecurityBaseline`: BitLocker points awarded proportionally (fully-encrypted single-disk machines can reach 100); -ComputerName honestly warns it labels only.
- `Invoke-SecurityRemediation -WhatIf` now generates the rollback script preview as documented.
- `Test-SystemIntegrity`: SFC/DISM verdicts no longer parse localized English text — exit codes + timestamp-correlated CBS.log markers only (locale-independence claim is now true).
- `Find-LateralMovement`/`New-ForensicTimeline`: hitting -MaxEvents now warns loudly and flags Truncated.
- `Get-USBHistory`: LastConnected no longer duplicates the install date (reported as unknown).
- Packaging: manifest exports the explicit 72-function list (Gallery metadata/autoload), psd1 is UTF-8 BOM (PS 5.1 safe), CompatiblePSEditions added, honest dependency description; loader no longer swallows file-load errors (partial loads warn loudly and export only what loaded); quiet import (Write-Verbose); publish workflow stages a clean package (no tests/.github/helper scripts) and fails on tag/manifest version mismatch.
- README: all unverifiable marketing claims and inflated feature descriptions replaced with audited, code-verified wording.

## [1.6.0] - 2026-10-26

### Added

- Locale-invariant Windows support: new internal helpers in `Private/` replace all localized console-output parsing with APIs, GUIDs and SIDs, so the module produces correct results on non-English Windows (Turkish, German, French, ...):
  - `Get-AuditPolicyTable`: advanced audit policy via `AuditQuerySystemPolicy` P/Invoke (GUID-keyed, privilege-failure aware), falling back to `auditpol /backup` fixed-header CSV parsing (numeric Setting Value, German-fixture tested) and GUID-addressed `auditpol /get` with honest "unknown" instead of guessing from localized text. Includes the full 59-subcategory GUID map (MS-GPAC).
  - `Get-LocalPasswordPolicy`: password/lockout policy via `NetUserModalsGet` (levels 0+3, non-admin, locale-invariant) with an elevated `secedit /export` fallback that also covers `PasswordComplexity`/`ClearTextPassword`.
  - `Get-WlanProfileList`: WLAN profiles via `wlanapi.dll` P/Invoke instead of localized `netsh wlan show profiles` output; missing WLAN service/feature is "not applicable", not an error.
  - Identity helpers: `Get-AdminGroupMembers` (SID-first with ADSI fallback, 32-bit-PowerShell and unresolvable-SID safe), `Get-LocalUserByRid` (RID 500/501 instead of localized names), `Test-IdentityReferenceIsSid`, `Get-WellKnownSid`.
- Locale regression test suite (`tests/Locale.Regression.Tests.ps1`): English/German (ANSI cp1252) auditpol fixture equivalence tests and a static "no text readers" guard that fails the build if localized-output parsing (`auditpol /get`, `net accounts`, name-based group/user lookups, string identities in ACL rules) ever re-enters the codebase.

### Fixed

- Silent false PASS on non-English Windows across compliance checks: `Guest`/`Administrator` account checks (PCI 7.1.1, CIS 2.3.1.1/2.3.1.5, NIST AC-2) and `Administrators` group membership checks (Invoke-SecurityAssessment, Get-MultiSystemAudit, Invoke-EnterpriseSecurityScan) failed closed-by-accident (lookup exception swallowed → "0 admins"/"disabled" → pass). All now SID/RID-based and report an honest "unable to determine" state on lookup failure.
- Audit policy checks (PCI 10.2.1/10.3.1, NIST AU-2/AU-12, CIS 17.1.1/17.2.1/17.5.1) and password policy checks (PCI 8.2.3/8.2.4, NIST IA-2/IA-5) never matched on localized `auditpol`/`net accounts` output.
- `Enable-AuditPolicies`: `auditpol /set` now uses subcategory GUIDs (worked only on English Windows before); post-change verification no longer parses localized text; file/registry SACLs for "Everyone" use SID `S-1-1-0` (audit rules were silently never applied on non-English systems).
- ACL lockdowns of the scheduled-scan script (embeds the webhook secret) and of memory dumps (potentially credential-bearing) threw `IdentityNotMappedException` on non-English Windows and left the files world-readable — now SID-based (`S-1-5-18`, `S-1-5-32-544`) with post-`Set-Acl` verification for dump files.
- `Get-SecurityMisconfigurations` world-writable check and `Get-RegistryAnalysis` permissive-ACL check matched localized identity names ('Everyone'/'Users') and never fired on non-English systems — now SID-based.
- `Find-DefenseEvasion` Defender 5007 severity keyed off localized event message text — now uses the structured registry-path property.
- `Get-FileSystemJournal`: elevation/permission detection now uses `$LASTEXITCODE` instead of English error text; localized fsutil output produces an explicit warning instead of silently empty forensic evidence; timestamp parsing is invariant-culture only.
- `Test-SystemIntegrity`: SFC/DISM verdicts no longer rely on localized English sentences — exit codes plus locale-stable CBS.log `[SR]`/`Cannot repair` markers are primary.
- `Set-SecurityBaseline`: `net accounts`/`bcdedit` failures are now surfaced via `$LASTEXITCODE` warnings instead of silently passing.
- `Find-APTIndicators`: service matching uses the non-localized service `Name` only, not the SCM-localized `DisplayName`.

## [1.5.0] - 2026-10-25

### Added

- `Send-SiemEvent`: live streaming of findings to Splunk HEC, Microsoft Sentinel (HMAC-SHA256 SharedKey signature), or generic webhooks, with batching and exponential-backoff retries; `Export-SecurityReport -StreamTo` integration.
- `Get-SysmonAnalytics`: Sysmon Operational log detections (process chains, network beaconing, image loads, LSASS access, file creates, registry events, DNS).
- `Get-FileSystemJournal`: USN journal parsing, MFT summary, and heuristic timestomp detection via fsutil.
- `Invoke-EnterpriseSecurityScan -UseModuleFunctions`: deploys and runs the real module functions on remote hosts (`-RemoteFunctionSet Quick/Standard/Deep`), parallel connectivity probes, per-host timeouts, `-TargetFile` input.
- Alert deduplication in `Register-ScheduledSecurityScan`: fingerprint state file, New/Persisting/Resolved classification, `-RealertAfterDays`, `-DisableAlertDedup`.
- TAXII 2.x pagination and MISP attribute expansion to 12 types in `Get-ThreatIntelligence`.
- `Resolve-CpeName`: curated table grown to ~120 products, vendor version-scheme translation (Java/.NET/Python).

### Security

- Refuse to send SIEM tokens over cleartext HTTP; TLS 1.2 floor in the generated scheduled-scan script; generated scan script ACL-locked to SYSTEM + Administrators (webhook secret protection); remote temp-path validation before remote copy/cleanup; CSV formula-injection escaping in forensic exports.

## [1.4.0] - 2026-10-25

### Added

- `ConvertTo-SiemEvent` and `Export-SecurityReport -Format NDJSON|CEF` (one event per finding) plus `-NoAutoOpen`.
- `Get-CredentialAccessEvents`: Kerberoasting, TGT anomalies, 4771 spray, golden-ticket heuristic, optional LSASS access monitoring; `Find-SuspiciousAuthentication` 4624 Type 9 and NTLM indicators.
- `Find-DefenseEvasion`: AMSI/ETW tamper patterns, Defender exclusion/tamper changes, log-clearing attribution, log-gap analysis.
- `Get-UserActivityArtifacts`: Recycle Bin $I parsing, LNK resolution, JumpList enumeration, Timeline DB copy; `Get-ArtifactCollection` SHA256-at-acquisition, raw registry hives, acquisition log.
- `CHANGELOG.md`, `SECURITY.md`, gallery publish workflow, real manifest metadata.

### Changed

- `Get-CloudComplianceStatus` no longer fabricates compliance statuses (honest NotEvaluated).
- ~30 zero-defect audit fixes across all modules (strict-mode scalar counts, ROT13 decoder, DCSync whitelist, event indexes, ShouldProcess coverage, localization-safe account lookups).

## [1.3.0] - 2026-10-25

### Added

- `Resolve-CpeName` (Vulnerability): resolve an installed product to a CPE 2.3 name via a curated offline mapping table (~35 common products), an optional NVD CPE API lookup (`-UseOnlineLookup -ApiKey`), or a heuristic guess (always Low confidence).
- `Invoke-SecurityRemediation` (Hardening): apply a curated map of 7 safe remediations (firewall profiles, UAC, Defender real-time protection, SMBv1, Guest account, PowerShell script block logging, RDP NLA) from assessment findings, WhatIf-first with `SupportsShouldProcess`, optional `-GenerateRollback` script; unmatched findings go to `ManualReview`.
- `Get-VulnerabilityAssessment -ExactCVEMatch`: version-exact NVD CVE matching via CPE names, with per-application `ExactCVEs` and summary counts.
- `Get-ThreatIntelligence` MISP (`-MISPUrl -MISPApiKey`), TAXII 2.x (`-TaxiiServerUrl -TaxiiCollection`, `SecureString` password), and offline STIX 2.x bundle (`-StixFilePath`) indicator sources.
- Pester suite grew to 353 tests, covering v1.3 parameter help, secret-handling AST checks, and remediation safety.

## [1.2.0] - 2026-10-25

### Added

- `Get-NVDCveData` (Vulnerability): query the NVD API 2.0 by keyword or CPE name with pagination, rate-limit handling, and an optional API key.
- `Get-VulnerabilityAssessment -CheckCVEs -NVDApiKey -MaxCVEChecks`: match installed software against real NVD CVE data (keyword-based candidate matching); matched CVEs attach as `RealCVEs` per application.
- `Get-ThreatIntelligence -UpdateFeeds`: merge live abuse.ch feeds (URLhaus payload URLs, Feodo Tracker C2 IPs) plus an optional AbuseIPDB blacklist into the IOC database, with freshness-aware caching, offline fallback, and per-feed statistics.
- Pester suite grew to 333 tests.

## [1.1.0] - 2026-10-25

### Added

- `Compare-SecurityBaseline` (Core): detect configuration drift between two security baselines with Improved/Degraded/New/Removed classification and JSON/CSV export.
- `Register-ScheduledSecurityScan` (Enterprise): recurring daily/weekly/monthly scans via Scheduled Tasks with Teams/Slack webhook and email alerting on Critical findings.
- `Export-AttackNavigatorLayer` (Threat Hunting): export hunt findings as a MITRE ATT&CK Navigator layer (JSON v4.x) with severity-based scoring and colors.
- `New-ConsolidatedReport` (Reporting): single interactive Chart.js HTML report combining results from all modules, with offline mode from saved JSON.
- `Invoke-SecurityAssessment -IncludeCompliance`, `Get-ExposedServices -CustomPorts`, `Get-ComplianceReport -IncludeEvidence`, `New-ExecutiveReport -CustomLogo`, `Export-SecurityReport -IncludeCharts`.
- Pester test suite (`tests/WindowsSecurityAudit.Tests.ps1`) covering the public API surface.
- GitHub Actions CI (`.github/workflows/ci.yml`) on windows-latest: PSScriptAnalyzer Error gate and module import verified under both PowerShell 7 and Windows PowerShell 5.1.

### Fixed

- Approximately 100 strict-mode and runtime bugs across the module.

## [1.0.0] - 2025-10-10

### Added

- Initial release: 58 functions across 14 category modules, dot-sourced by `WindowsSecurityAudit.psm1`, targeting Windows PowerShell 5.1+.
- Core Security: `Get-SecurityBaseline` (0-100 posture score), `Get-SystemInfo`, `Test-SystemIntegrity` (SFC/DISM), `Get-EventIdDescription`.
- Threat Detection: persistence mechanisms, suspicious processes, network anomalies, authentication attack detection (brute force, lockouts, after-hours).
- Threat Hunting: APT indicators, data exfiltration, lateral movement, LOLBins abuse, MITRE ATT&CK mapping, IOC matching (incl. custom IOC files).
- Compliance: CIS Benchmark, NIST 800-53, and PCI-DSS 4.0 validation with audit-ready evidence export.
- Vulnerability Management: CVE assessment, EOL software, exposed services, certificate health, patch compliance.
- Active Directory: backdoor and DCSync detection, privileged account audit, stale objects, password policies, security posture.
- Forensics & Response: memory dumps, USB history, execution artifacts, forensic timelines, one-command incident response.
- Enterprise & Reporting: multi-system parallel scanning, executive reports, live HTML dashboards, security metrics and KPIs.
- Cloud Security: Azure AD risky sign-ins, M365 security posture, cloud compliance status.
- Hardening: audit policies, PowerShell security (logging, transcription), security baseline enforcement — all with `-WhatIf` support.

[Unreleased]: https://github.com/okanyildiz/WindowsSecurityAudit/compare/v1.9.2...HEAD
[1.9.2]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.9.2
[1.9.1]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.9.1
[1.9.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.9.0
[1.8.2]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.8.2
[1.8.1]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.8.1
[1.8.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.8.0
[1.7.1]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.7.1
[1.7.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.7.0
[1.6.2]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.6.2
[1.6.1]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.6.1
[1.6.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.6.0
[1.5.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.5.0
[1.4.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.4.0
[1.3.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.3.0
[1.2.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.2.0
[1.1.0]: https://github.com/okanyildiz/WindowsSecurityAudit/releases/tag/v1.1.0
[1.0.0]: https://github.com/okanyildiz/WindowsSecurityAudit
