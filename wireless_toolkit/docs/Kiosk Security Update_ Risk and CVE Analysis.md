# Kiosk Security Update: Risk and CVE Analysis

## Assessment status

The archive contains `System_Info_Vulnerability_Scan_Combined_Spec_v4_Tita_Kiosk_Added.docx`. Its contents are a reconnaissance and remediation report based on screenshots, logs, filenames, and inferred system behavior. The archive is useful for prioritization, but it is not a vulnerability scan export with authenticated version evidence. A file name, directory listing, DLL timestamp, or exposed API declaration does not by itself prove exploitability or CVE applicability.

## Highest-risk reported conditions

### 1. Interactive kiosk escape

The report says the public-facing terminal exposes the Windows desktop, Explorer, Notepad/WordPad, and local file browsing. If confirmed, this is a critical control failure even without a CVE: it permits direct access to administrative surfaces, configuration, logs, installers, and local peripherals. The primary remediation is a locked application shell or Assigned Access, a standard runtime account, application allowlisting, removal of unnecessary utilities, and physical control of USB/service ports.

### 2. Very old Windows servicing level

The report identifies Windows 10 Enterprise LTSC 2019 version 1809, build `17763.592`, and says the update pipeline is disabled or failing. The build is from 2019. If it is still the live build, the system should be treated as severely out of date until an authenticated patch inventory proves otherwise.

The archive explicitly names **CVE-2021-34527** (PrintNightmare), **CVE-2021-36934** (HiveNightmare/SeriousSAM), and **CVE-2022-26809** (RPC Runtime) as examples of later Windows security issues. These are reasonable patch-gap checks for a 1809 system, but the archive does not prove that each is exploitable on this specific installation. Applicability depends on the exact build, installed cumulative updates, enabled services, local permissions, and mitigations.

The archive also names **CVE-2020-0796 (SMBGhost)**. That association requires correction: SMBGhost primarily affected Windows 10 versions 1903 and 1909 and corresponding Server releases, not the Windows 10 1809 build identified in the archive. It should not be reported as a confirmed 17763.592 vulnerability without a product/version match. Microsoft’s Security Update Guide should be used for the exact OS build and installed KB baseline.

### 3. Disabled or failing update pipeline

The reported `AUOptions=1`, `AllowMUUpdateService=0`, scan/install failures, and zero retry attempts are configuration findings rather than CVEs. They materially increase risk because they prevent timely remediation. Validate the state from an administrative inventory and repair the update process or migrate to a currently supported platform under the vendor’s application-compatibility plan.

### 4. Financial-control software on a public terminal

The report identifies FateSystem linked-jackpot assemblies, `bgjputil.exe`, MPOST.dll, LiteNetLib, game configuration, logs, and a DACPAC on the terminal. These are high-impact assets because they appear related to game, jackpot, peripheral, or reporting functions. No public CVE can responsibly be assigned to the proprietary FateSystem, MPOST, UPDD deployment, or the site-specific `settings.grover` file from the archive alone. The immediate risks are local tampering, weak ACLs, unauthorized execution, secrets in logs/configuration, and lack of file-integrity enforcement.

### 5. Touch, serial, and peripheral trust boundaries

The report identifies UPDD injection-related APIs, a bill acceptor on COM3, ticket-printing components, and a HASP dongle. These are architectural attack surfaces, not automatically CVEs. Safe validation should be performed only on a bench image or vendor test mode with financial outputs disabled. Controls should include signed/allowlisted binaries, restrictive ACLs, authenticated caller checks where supported, tamper detection, protected service doors, and monitoring of unexpected process, device, and configuration changes.

## Component and CVE association review

| Reported component | CVE conclusion |
|---|---|
| Windows 10 LTSC 2019 build 17763.592 | High patch-gap risk. Check later Windows CVEs against the exact build/KB inventory. Do not treat every CVE named in the archive as applicable. |
| PrintNightmare / CVE-2021-34527 | Plausible patch-gap check for Windows 10 1809; confirm installed fixes and Print Spooler exposure. No exploit testing should be performed on the production terminal. [Microsoft MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527) |
| HiveNightmare / CVE-2021-36934 | Plausible patch-gap check for affected Windows builds; confirm ACLs, build, and cumulative updates. [Microsoft MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36934) |
| RPC Runtime / CVE-2022-26809 | Plausible patch-gap check; applicability depends on the exact OS/build and RPC exposure. [Microsoft MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-26809) |
| SMBGhost / CVE-2020-0796 | Do not associate directly with build 17763.592; the archive’s version association is inaccurate or at least unsupported. [Microsoft MSRC](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-0796) |
| Qt5 binaries dated 2019 | No exact Qt version is given. Qt CVEs require the precise Qt release and enabled modules; use Qt’s advisory index after extracting version metadata. [Qt Security Advisories](https://www.qt.io/security-advisories) |
| NVIDIA 441.41 package | The package date/version may fall within older NVIDIA security-advisory windows, but no CVE should be assigned without identifying the GPU branch, installed driver, and affected bulletin. Start with NVIDIA’s security bulletin index. [NVIDIA Product Security](https://www.nvidia.com/en-us/product-security/) |
| Chrome installer dated 2016 | A 2016 installer is a strong unsupported-software indicator, but it does not identify the installed Chrome version or map to one CVE. Remove it from the production image or replace it through a vendor-approved process. |
| PowerShellGet 1.0.0.1 | The module version alone is not a confirmed CVE. Risk comes from unnecessary PowerShell/module-install capability on an exposed kiosk. Restrict execution and package installation through application control. |
| LiteNetLib | No version is supplied and no CVE is established by the archive. UDP use and any unauthenticated message handling are architecture risks requiring protocol/design review. |
| Newtonsoft.Json and WPF/Qt support libraries | Exact versions are absent. Match CVEs only after extracting assembly version metadata and checking vendor advisories. |
| UPDD, MPOST, FateSystem, `bgjputil.exe`, `settings.grover`, DACPAC | Proprietary/site-specific or insufficiently identified. No responsible CVE assignment is possible from filenames, timestamps, or API headers alone. Treat integrity, ACL, signing, and execution control as the primary findings. |
| HASP/SafeNet components | The archive shows a licensing dependency, but no driver version or advisory match. Confirm the installed runtime/driver and vendor support status. |

## Priority actions

1. Preserve a forensic image and evidence hash before modifying the terminal.
2. Record exact Windows build, cumulative-update KBs, installed applications, DLL assembly versions, driver versions, BIOS, and firmware.
3. Lock the shell and remove the runtime account from local Administrators.
4. Apply WDAC/AppLocker or equivalent allowlisting so only the signed game shell and approved peripherals can run.
5. Restrict or remove PowerShell, installers, browser packages, test utilities, and unapproved command interpreters from the runtime environment.
6. Establish file-integrity monitoring for game configuration, FateSystem/MPOST/UPDD binaries, jackpot utilities, logs, and database packages.
7. Verify ACLs and write permissions on application, game, ProgramData, and log directories.
8. Use a vendor-approved bench environment for any touch, serial, jackpot-communication, or ticket-print validation.
9. Patch or migrate the OS and update third-party components only after compatibility and rollback plans are documented.
10. Obtain vendor-issued golden images, service manuals, and supported-version matrices for the proprietary gaming stack.

## Bottom line

The archive supports a **critical kiosk-hardening finding and a severe patch-management finding**, but it does not establish a complete CVE list. The most defensible CVE posture is: Windows 1809 requires an authenticated patch-gap assessment; CVE-2021-34527, CVE-2021-36934, and CVE-2022-26809 are candidates for verification; CVE-2020-0796 should not be mapped to the reported 1809 build; and the proprietary gaming, touch, jackpot, and peripheral components remain unscored until exact versions and vendor advisories are obtained.

## Sources

- [Microsoft Security Update Guide](https://msrc.microsoft.com/update-guide/)
- [CVE-2021-34527](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-34527)
- [CVE-2021-36934](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2021-36934)
- [CVE-2022-26809](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2022-26809)
- [CVE-2020-0796](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2020-0796)
- [Qt Security Advisories](https://www.qt.io/security-advisories)
- [NVIDIA Product Security](https://www.nvidia.com/en-us/product-security/)
