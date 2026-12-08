# ER605 CVE and RMS/CMS Network Configuration Review

## Scope and conclusion

The updated security report identifies a TP-Link ER605 as the site WAN-edge router and lists several ER605 CVEs. None is confirmed on the deployment because the report does not provide the installed ER605 hardware revision, regional SKU, firmware/build, management mode, or enabled services. The most important immediate action is to capture those values from the device or its approved configuration backup, compare them with TP-Link’s current advisory, and update through the vendor-approved maintenance process.

The Banilla RMS/CMS guide documents physical connectivity, not a complete secure network design. It specifies the modem-to-router path, server connection, POS drops, gaming-network switch, kiosk/SMIB connections, and protected power. It does not specify VLAN IDs, subnets, DHCP scope, ACLs, management-plane isolation, WAN administration, port forwards, VPN/DDNS use, logging, or switch models.

## CVE association and applicability

| CVE | Specific issue | Conditions reported by authoritative source | Deployment status |
|---|---|---|---|
| [CVE-2024-25139](https://www.cve.org/CVERecord?id=CVE-2024-25139) | Integer overflow leading to heap-based buffer overflow in `cloud-brd`, with root-level code execution. | CVE.org identifies TP-Link Omada ER605 1.0.1 through v2.6 firmware 2.2.3 as affected and gives ER605 v2 firmware 2.2.4 Build 020240119 as fixed. | Conditional. Confirm exact hardware/firmware and whether the vendor fix is installed. |
| [CVE-2024-5227](https://nvd.nist.gov/vuln/detail/CVE-2024-5227) | OS command injection in PPTP VPN username handling; NVD describes arbitrary code execution in the router’s root context. | The device must use PPTP VPN with LDAP authentication. NVD describes the attack as network-adjacent and requiring no authentication to the vulnerable path. | Conditional. First determine whether PPTP and LDAP authentication are enabled; also verify exact firmware applicability. |
| [CVE-2024-5228](https://nvd.nist.gov/vuln/detail/CVE-2024-5228) | Heap-based buffer overflow in Comexe DDNS DNS-response handling. | NVD lists ER605 hardware 2.6 with firmware 2.2.2 Build 20231017; Comexe DDNS must be configured. CVSS 3.1 is 7.5 High. | Conditional. Check hardware 2.6, firmware build, and Comexe DDNS status. |
| [CVE-2024-5242](https://nvd.nist.gov/vuln/detail/CVE-2024-5242) | Stack-based buffer overflow in Comexe DDNS error-code handling. | NVD lists ER605 hardware 2.6 with firmware 2.2.2 Build 20231017; Comexe DDNS must be configured. CVSS 3.1 is 7.5 High. | Conditional. Check hardware 2.6, firmware build, and Comexe DDNS status. |
| [CVE-2024-5243](https://nvd.nist.gov/vuln/detail/CVE-2024-5243) | Buffer overflow in Comexe DDNS DNS-name handling, with root-context code execution described by NVD. | NVD lists ER605 hardware 2.6 with firmware 2.2.2 Build 20231017; Comexe DDNS must be configured. CVSS 3.1 is 7.5 High. | Conditional. Check hardware 2.6, firmware build, and Comexe DDNS status. |
| [CVE-2025-7850](https://nvd.nist.gov/vuln/detail/CVE-2025-7850) | Authenticated web-portal command injection. | TP-Link’s advisory lists ER605 versions below 2.3.1 Build 20251015 Rel.78291 as affected and that build or later as fixed. The admin must already be authenticated; NVD/CNA CVSS-B is 9.3 Critical. TP-Link recommends firmware update and password change afterward. | Conditional but high priority. Confirm whether the installed ER605 is below the fixed build and restrict management access while planning the update. |

### Interpretation

The CVE set does not establish that the Banilla/Grover site is vulnerable. The installation guide only says “TP-Link ER605.” Product-family matching is insufficient: the assessment needs the label’s hardware revision, the running firmware/build, and feature state. The DDNS and PPTP findings are configuration-dependent. CVE-2025-7850 is broader because it applies to ER605 firmware below the listed fixed version, but it still requires an authenticated web-portal path and exact version confirmation.

The updated security report also mentions old Windows, Qt, NVIDIA, Chrome, PowerShellGet, UPDD, FateSystem, LiteNetLib, MPOST, and a DACPAC. These are not ER605 CVEs. They are separate endpoint/application assessment items and require their own exact versions and configuration evidence before CVE assignment. The report’s statements about injection, spoofing, DLL hijacking, or jackpot manipulation should be treated as hypotheses for controlled validation, not confirmed CVEs.

## Documented physical configuration requirements

The public RMS/CMS guide specifies the following installation pattern:

1. The location modem provides the upstream connection. If it lacks sufficient ports, the guide permits `modem → switch → ER605 WAN`; otherwise the direct path is `modem → ER605 WAN`.
2. ER605 LAN port 1 connects by Ethernet to the Shuttle DH470 server’s designated Ethernet port.
3. POS terminals receive Ethernet drops from the router. Multiple POS terminals may connect to a switch that uplinks to the router.
4. A provided gaming-network switch aggregates the kiosk and SMIB Ethernet connections.
5. The kiosk CPU connects by USB A–B to its SAS communication-board kit. The kiosk housing and SMIB use Cat5e Ethernet connections to the gaming switch.
6. The EGM’s designated SAS serial port connects to the SMIB serial port through the specified DB-9 null-modem or vendor-compatible SAS cable/adapter.
7. The SMIB connects by Ethernet to the gaming switch. The Elecrow display connects by HDMI to the SMIB for boot/status viewing.
8. Server, router, kiosk, and SMIB power use the documented battery backup, surge protection, or switched protected source.

These are wiring requirements from the guide. They are not proof that the installed site has secure logical segmentation.

## Recommended ER605 baseline

The following is a defensive baseline to verify with the operator and vendor; it is not stated as an existing Banilla configuration:

- Record the ER605 serial number, hardware revision, regional SKU, current firmware/build, controller/standalone mode, and configuration backup hash.
- Update to the current vendor-approved firmware for the exact hardware revision. For the TP-Link advisory covering CVE-2025-7850, TP-Link lists ER605 `2.3.1 Build 20251015 Rel.78291` or later as fixed; confirm regional applicability before maintenance.
- Change the administrator password after firmware maintenance, as TP-Link specifically recommends. Use a unique administrative credential stored in the company’s approved password system.
- Restrict router management to an authorized management segment or console path. Disable WAN-side administration unless there is a documented, vendor-approved need and compensating control.
- Disable unused DDNS, especially Comexe DDNS, unless the business requirement is documented. Disable PPTP and LDAP-backed PPTP if not required. Prefer a currently supported VPN design approved by the operator.
- Disable UPnP, DMZ hosting, unnecessary port forwards, and unused remote-management services. Review NAT rules and VPN peers for stale entries.
- Use stateful ACLs/firewall rules to limit traffic between WAN, server, POS, gaming equipment, and management. Permit only documented application flows; do not assume that a flat LAN is required.
- Use NTP and centralized logging/syslog where supported. Preserve configuration backups and change records before and after maintenance.
- If Omada cloud/controller management is used, restrict administrator roles, review cloud access, enable the organization’s approved strong-authentication controls, and document the controller location and ownership.

TP-Link’s product page confirms support for 802.1Q VLAN, stateful ACLs, firewall policies, DoS defense, IP/MAC/URL filtering, DHCP reservations, VPN, syslog, NTP, and port mirroring. Feature availability can vary by hardware revision, firmware, and controller/standalone mode, so verify the actual interface before relying on any feature.

## Recommended switch requirements

The Banilla guide does not name switch models or say whether they are managed. For a deployment carrying POS, RMS/CMS, kiosk, SMIB, and EGM traffic, the procurement and configuration specification should require, at minimum:

- Gigabit Ethernet ports and Cat5e/Cat6 compatibility for the site distances.
- Managed switching with 802.1Q VLAN support if the approved design separates management, server/POS, gaming, kiosk/SMIB, and vendor-support traffic.
- A dedicated management VLAN or equivalent restricted management path. Do not expose switch management on public-facing or gaming endpoint ports.
- ACLs or port isolation where supported, with unused ports disabled and labeled port assignments.
- DHCP snooping, Dynamic ARP Inspection, storm control, BPDU Guard/edge-port protection, and MAC limits where supported and compatible with the vendor equipment.
- 802.1X only after confirming that SMIBs, kiosks, EGMs, printers, and POS devices support the selected authentication method; otherwise use tightly controlled static port assignments and physical security rather than deploying an incompatible control.
- Configuration export, firmware lifecycle support, local audit logs, NTP, and a documented rollback procedure.
- No PoE requirement unless a specific downstream device needs it. The public guide does not identify PoE-powered components.
- A separate small switch between the modem and ER605 only when required for the modem’s port limitations; it should not be treated as a security boundary unless it is managed and explicitly configured for that role.

## Required site-specific configuration record

Before acceptance, record the following without placing passwords or live keys in the report: ER605 hardware/firmware identity; WAN type; LAN subnet and DHCP scope; reserved addresses; VLAN IDs and switch port map; ACL/firewall policy; NAT/port forwards; DDNS and VPN state; management sources; Omada controller/cloud relationship; switch models and firmware; server/POS/kiosk/SMIB addresses; logging/NTP destinations; backup/restore test; and vendor-approved maintenance/rollback contacts.

## Sources

- [Banilla Games RMS/CMS Installation Guide](https://banillagames.com/wp-content/uploads/2023/10/RMS_CMS-Installation-Guide.pdf)
- [TP-Link ER605 product information](https://www.tp-link.com/us/business-networking/omada-sdn-router/er605/)
- [ER605 V2 support page](https://support.omadanetworks.com/product/er605/v2/?resourceType=document&app=web)
- [TP-Link advisory for CVE-2025-7850 and CVE-2025-7851](https://support.omadanetworks.com/en/document/108456/)
- [CVE-2024-25139 record](https://www.cve.org/CVERecord?id=CVE-2024-25139)
- [NVD CVE-2024-5227](https://nvd.nist.gov/vuln/detail/CVE-2024-5227)
- [NVD CVE-2024-5228](https://nvd.nist.gov/vuln/detail/CVE-2024-5228)
- [NVD CVE-2024-5242](https://nvd.nist.gov/vuln/detail/CVE-2024-5242)
- [NVD CVE-2024-5243](https://nvd.nist.gov/vuln/detail/CVE-2024-5243)
- [NVD CVE-2025-7850](https://nvd.nist.gov/vuln/detail/CVE-2025-7850)
