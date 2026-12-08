# Banilla RMS/CMS Installation: Defensive Technical Report

**Prepared from the supplied research results**  
**Assessment posture:** Defensive, documentation-based, non-invasive. No exploit testing, credential handling, tampering, or gaming/payment-system manipulation is described.

## 1. Scope and assumptions

This report consolidates the publicly documented Banilla Games RMS/CMS installation topology and the supplied product/security research. It covers the site router, RMS/CMS server, POS and local peripherals, kiosks, SMIBs, SAS interfaces/dongles, EGMs, diagnostic display, cabling, and power protection. It also discusses the Banilla Fusion Link series and Silver Kiosk only where the supplied sources distinguish product-level facts from the general RMS/CMS installation architecture.

The primary architecture source is Banilla Games’ **RMS/CMS Installation Guide**, an installation/inventory document rather than a complete bill of materials, network diagram, software inventory, or security architecture specification. Product names in that guide are retained as written. Exact models, serial numbers, firmware, operating-system builds, software versions, quantities marked TBD, VLANs, subnets, firewall rules, and enabled services are not inferred. A product-family match or catalog example is not treated as proof of the installed device.

The documented topology should therefore be read as a reference installation pattern. Actual deployment must be confirmed against the site survey, asset labels, purchase records, configuration backups, and vendor-approved maintenance records. The guide’s wording about EZOAK placement is internally inconsistent—one section associates it with an SMIB USB port and another with an open SMIB serial port—so the physical installation should be verified before service or replacement.

## 2. Executive technical summary

The documented site places a location modem upstream of a **TP-Link ER605** router. If the modem lacks sufficient ports, the guide permits a modem-to-switch-to-ER605-WAN path. The ER605’s first LAN port connects to the **Shuttle DH470** RMS/CMS server. POS terminals attach to router LAN drops directly or through a switch uplinked to the router. A gaming-network switch aggregates Ethernet from kiosk-related equipment and SMIBs. EGMs reach the SMIB through SAS serial connectivity, generally using a DB-9 null-modem cable or vendor-compatible SAS/null-modem adapter; the SMIB then uses Ethernet to the gaming switch.

The server-side **MOAOR** dongle, EGM-board **DGIAM** dongles, and SMIB-side **EZOAK** dongle are named installation components, but their manufacturer, exact part number, firmware, protocol implementation, and security properties are not publicly established by the supplied sources. The Elecrow unit is identified only as a 5-inch LCD in the Banilla guide; RR050 and RC050S are catalog examples, not confirmed identities.

The most actionable conditional security concern in the supplied research is the ER605. NVD records several vulnerabilities for particular ER605 hardware/firmware/configuration combinations, including CVE-2024-25139, CVE-2024-5227, CVE-2024-5228, CVE-2024-5242, CVE-2024-5243, and CVE-2025-7850. None can be declared present from the guide because the installed hardware revision, firmware build, and relevant feature configuration are unspecified. Treat these as verification items, not confirmed findings.

## 3. Verified equipment and specification table

| Component / role | Verified facts from supplied sources | Interfaces / documented placement | Security and identity boundary |
|---|---|---|---|
| **RMS/CMS server — Shuttle DH470** | Banilla guide lists one Shuttle DH470 server. Shuttle identifies the DH470 as an Intel H470/LGA1200 platform supporting 10th-generation Comet Lake processors up to 65 W, up to 64 GB DDR4, dual Intel I210-AT Gigabit LAN, multiple USB ports, HDMI/DisplayPort outputs, serial interfaces, and a 190 × 165 × 43 mm chassis with a 90 W adapter. | ER605 first LAN port to the server’s left-facing Ethernet port; blue MOAOR dongle inserted in the server; server power to battery backup/surge protection. | CPU, RAM, storage, BIOS, OS/build, applications, RMS/CMS version, drivers, and server IP are not identified. No DH470-specific CVE is asserted; exposure depends primarily on installed software/OS/firmware. |
| **WAN-edge router — TP-Link ER605** | Banilla guide names one TP-Link ER605. Official product material describes five Gigabit ports: one WAN, two LAN, two WAN/LAN, plus USB 2.0; firewall, filtering, VLAN, VPN, and Omada-management features are product-family capabilities. | Location modem to ER605 WAN, directly or through a switch if modem ports are insufficient. LAN feeds server, POS, and downstream switching. | Hardware revision, regional SKU, firmware, management mode, WAN services, DDNS, VPN, and rules are unknown. Conditional CVEs are listed in §6 only; no presence is claimed. |
| **POS / Atlas terminal** | Guide lists an Atlas POS terminal; quantity is TBD. It is an operator-facing RMS/CMS endpoint on the router LAN. | Ethernet to router drop, or through a switch uplinked to the router; local USB peripherals. | Exact Atlas model, OS, firmware, ports, and security baseline are unknown; no product-specific CVE is assigned. |
| **Epson receipt printer and cash drawer** | Guide lists one Epson receipt printer and one cash drawer. Printer is connected locally by USB A–B; printer RJ11 connects to the cash drawer. | POS USB A–B; printer drawer-kick/RJ11 connection to cash drawer. No network role is documented. | Exact Epson model/interface variant and firmware are unknown. Epson network-printer advisories cannot be mapped to this unit without a model and network-interface/configuration match. |
| **USB barcode scanner** | Guide lists one USB barcode scanner. | Local USB connection to POS. | Manufacturer, model, scan engine, firmware, and symbologies are unknown; no CVE is assigned. |
| **Bluewhale PayCheck TITO printer** | Guide lists a Bluewhale PayCheck TITO printer; quantity is TBD. | Local USB connection to POS; no network role is documented. | Exact manufacturer/model/interface/firmware are unresolved. PayCheck 4 specifications found in independent documentation are reference-only and are not attributed to the installed unit. |
| **Kiosk / BA or CountR redemption kiosk** | Guide lists Kiosk (BA) and describes a CountR Redemption Kiosk with an SAS communication board. The Silver Kiosk page separately describes a 25-inch cash/redemption kiosk with QR reader, ticket printer, cash dispenser, safe, and RMS/TITO support; public sources do not prove that every such kiosk uses the same internal assembly. | Kiosk CPU to SAS communication-board kit by USB A–B; kiosk lower metal-housing Cat5e to provided gaming-network switch; optional second Cat5e may support an Art Server, while another supports SAS connectivity to RMS. | Exact kiosk model, CPU, OS, board revision, printer/cash hardware, and software are unknown. No kiosk-specific CVE is asserted. |
| **SMIB** | Guide lists SMIBs and places them between gaming equipment’s SAS serial interface and the gaming network. Exact manufacturer/model is TBD. | SMIB Ethernet to gaming-network switch; serial side to EGM SAS port through null-modem/vendor cabling; EZOAK placement as documented but internally inconsistent. | OS, firmware, services, board revision, and management controls are unknown; no SMIB-specific CVE is assigned. |
| **EGM / Banilla and Grover EGMS** | Guide documents Banilla and Grover EGM connectivity, not a uniquely identified cabinet or game-board revision. | Designated EGM SAS serial port ↔ DB-9 null-modem cable or vendor-compatible SAS cable/adapter ↔ SMIB serial port. Blue DGIAM dongle is placed in USB port of all relevant boards. | Exact cabinet, SAS board, game build, firmware, and jurisdictional configuration are unknown. No product-specific CVE is asserted. |
| **MOAOR / DGIAM / EZOAK dongles** | Guide names blue SAS dongles: MOAOR at server with red illuminated status; DGIAM on Banilla/Grover EGM boards; EZOAK at SMIB. Quantities are site-survey dependent. | USB or serial placement as specified by the guide; EZOAK location requires field verification because the guide differs by section. | Manufacturer, part number, chipset, firmware, signing/update process, and protocol details are unknown. No CVE or vendor advisory was identified for the exact labels. |
| **Gaming-network switch(es)** | Guide lists switches, quantity/model TBD. | Aggregates kiosk and SMIB Ethernet; uplinks into site router/LAN infrastructure as directed by the site design. | Exact switch models, firmware, VLANs, ACLs, management exposure, and uplink topology are unknown. |
| **Elecrow 5-inch LCD** | Guide names an Elecrow 5-inch LCD display for SMIB boot-time status/connectivity viewing. | HDMI from SMIB to display; local display function, not documented as a SAS/payment transport. | Exact model is unknown. RR050 and RC050S are distinct catalog examples only; neither is asserted as installed. No display-specific CVE is assigned. |
| **Cabling and power protection** | Guide lists DB-9 null-modem, Cat5e, USB A–B cables, and battery backup/surge protectors; quantities are TBD. | DB-9 for EGM↔SMIB SAS serial; Cat5e for Ethernet; USB A–B for POS printer and kiosk SAS board; protected power for server/router/kiosk/SMIB as specified. | Exact cable pinout/gender/length and UPS/surge model/rating are unknown. These passive/generic items have no software CVE identity in the supplied material. |

## 4. Physical topology

The following diagram represents the documented physical connections. It deliberately does not imply VLANs, IP addresses, port forwards, or a specific switch model.

```mermaid
flowchart LR
    ISP[Location modem / upstream service]
    MSW[Optional modem-side switch\nonly if modem ports are insufficient]
    ER[TP-Link ER605\nWAN edge router]
    SRV[Shuttle DH470\nRMS/CMS server]
    POS[Atlas POS terminal(s)]
    PSW[POS/access switch\nif multiple terminals use one uplink]
    GSW[Gaming-network switch(es)]
    K[Kiosk / BA / CountR\nredemption endpoint]
    SMIB[SMIB]
    EGM[Banilla/Grover EGM\nSAS serial port]
    DISP[Elecrow 5-inch LCD\nSMIB status display]
    PER[POS local peripherals\nEpson + cash drawer\nscanner + TITO printer]

    ISP --> MSW --> ER
    ISP --> ER
    ER -- LAN port 1 --> SRV
    ER --> POS
    ER --> PSW --> POS
    ER --> GSW
    GSW --> K
    GSW --> SMIB
    K -- USB A-B --> SAS[SAS communication-board kit]
    K -- Cat5e --> GSW
    SMIB -- DB-9 null-modem / vendor SAS cable --> EGM
    SMIB -- HDMI --> DISP
    POS -- local USB / RJ11 --> PER
```

**Physical notes:**

- The guide specifies modem → ER605 WAN, with modem → switch → ER605 WAN as an alternative when modem ports are insufficient.
- ER605 LAN port 1 connects to the server’s left-facing Ethernet port.
- The guide uses the provided gaming-network switch for kiosk and SMIB Ethernet. A kiosk may have two Cat5e runs when an optional Art Server is requested; the exact run assignment must be confirmed at the site.
- The EGM’s SAS serial port is not documented as directly connected to the ER605. The SMIB is the serial-to-network intermediary.
- Server/router, kiosk, and SMIB power should use the documented battery backup, surge protection, or switched protected source. The exact electrical equipment is not identified.

## 5. Logical topology and trust boundaries

The guide does not publish logical segmentation. The following is a conservative logical interpretation of the documented roles, not a claim that these are implemented VLANs or firewall zones.

```mermaid
flowchart TB
    WAN[External / location WAN]
    EDGE[WAN edge\nER605 routing, firewall, VPN/DDNS features\nconfiguration unknown]
    RMS[RMS/CMS service tier\nShuttle DH470\nMOAOR licensing/installation dongle]
    OPS[Operations endpoint tier\nAtlas POS terminal(s)\nlocal receipt/TITO/scanner/cash peripherals]
    GAME[Gaming equipment tier\nSMIBs, kiosks, EGMs, SAS boards\nDGIAM/EZOAK dongles]
    DIAG[Local diagnostics\nSMIB HDMI → Elecrow display]
    EXT[Optional vendor support / reporting / route-management services\nexact endpoints and protocols not published]

    WAN --> EDGE
    EDGE --> RMS
    EDGE --> OPS
    EDGE --> GAME
    RMS <--> OPS
    RMS <--> GAME
    GAME --> DIAG
    RMS -. documented existence, exact path unknown .-> EXT
    EDGE -. remote-management/VPN/DDNS capabilities depend on config .-> EXT
```

**Important logical caveat:** “gaming-network switch” and “router LAN” are physical/role descriptions from the guide. There is no supplied evidence of VLAN IDs, subnet ranges, ACLs, NAT rules, firewall policy, port-forwarding, management-plane isolation, or a direct end-to-end data-flow specification between Banilla RMS, Grover CMS/GCMS, reporting portal, POS, kiosks, and EGMs.

## 6. Component roles and interfaces

### 6.1 WAN, router, and server

The ER605 is the WAN-edge gateway. Its WAN side receives the location modem/upstream connection. Its LAN side serves the DH470 server, POS access, and downstream switches. The guide’s physical description of the server’s “left-facing Ethernet port” should not be converted into a logical interface name without checking the installed unit.

The DH470 is the designated RMS/CMS server. The MOAOR dongle is installed in the server and is expected by the guide to illuminate red. The public material does not identify the RMS/CMS application release, database, service accounts, listening ports, OS, or update mechanism.

### 6.2 POS and payment-adjacent peripherals

The Atlas POS terminal is an Ethernet client of the site LAN. Multiple terminals may be connected via an access switch. The Epson receipt printer and barcode scanner are local USB peripherals. The Epson printer’s RJ11 drawer interface connects to the cash drawer. The Bluewhale PayCheck TITO printer is also documented as a local USB peripheral. The supplied material does not establish that any of these peripherals are network-addressable in the installed configuration.

### 6.3 Kiosk, SAS board, SMIB, and EGM

The kiosk CPU connects by USB A–B to the SAS communication-board kit. The kiosk’s lower metal-housing Cat5e port connects to the provided gaming-network switch. The SMIB’s Ethernet port also connects to that switch. The kiosk may have a second Cat5e run for an optional Art Server, while another run supports SAS connectivity to RMS.

For Banilla and Grover EGMs, the documented serial path is EGM SAS serial port → DB-9 null-modem cable or vendor-compatible SAS cable/adapter → SMIB serial port. The DGIAM dongle is placed on the EGM boards, and the EZOAK dongle is associated with the SMIB. Because the guide differs on whether EZOAK is USB- or serial-connected, the installation should be checked against the actual SMIB and dongle assembly.

### 6.4 Dongles and display

MOAOR, DGIAM, and EZOAK are installation labels, not sufficiently specific commercial identities. The guide provides connection context and color/status observations but no manufacturer, part number, firmware, protocol, or update-security information. The Elecrow display is connected over HDMI to the SMIB to view boot-time status/connectivity. It is not described as carrying SAS, payment, or gaming-control traffic.

### 6.5 Fusion Link and Silver Kiosk boundaries

Banilla’s public Fusion Link category lists Fusion Link 1 (32-inch vertical monitor; front-end version 8.2.3.0) and Fusion Link 2 (43-inch touch-screen cabinet). Public pages do not disclose their internal compute platform, OS, firmware, network interfaces, or communications protocols. The RMS/CMS guide documents general Banilla/Grover site components but does not prove that every Fusion Link deployment uses the exact same internal arrangement.

Banilla’s Silver Kiosk page describes a 25-inch cash/redemption kiosk with QR reader, ticket printer, cash dispenser, safe, and RMS/TITO support. The public page does not publish a complete internal bill of materials or uniquely map the product to every CountR/BA kiosk component in the RMS/CMS guide.

## 7. Security and CVE notes

### 7.1 ER605: conditional, version-specific findings

The supplied research identified the following ER605 records. They are **not confirmed vulnerabilities in the deployed site** because the guide does not state the ER605 hardware revision, firmware build, or relevant configuration.

| Record | Supplied applicability description | Required verification before treating as applicable |
|---|---|---|
| **CVE-2024-25139** | Integer-overflow/heap-buffer-overflow issue described for affected ER605 firmware through the listed affected versions; the supplied research identifies a fix at ER605 v2 firmware 2.2.4 Build 020240119. | Exact hardware/region, installed build, service exposure, and current vendor remediation status. |
| **CVE-2024-5227** | PPTP VPN username-handling issue for ER605 hardware/firmware configuration identified by NVD; conditional on PPTP VPN with LDAP authentication. | Whether the affected build is installed and whether PPTP plus LDAP authentication is enabled. |
| **CVE-2024-5228** | Comexe DDNS response/error-code handling issue for the NVD-listed ER605 hardware/firmware configuration. | Hardware revision, firmware build, and whether Comexe DDNS is enabled. |
| **CVE-2024-5242** | Comexe DDNS error-code handling issue for the NVD-listed ER605 hardware/firmware configuration. | Hardware revision, firmware build, and whether Comexe DDNS is enabled. |
| **CVE-2024-5243** | Comexe DDNS DNS-name handling/buffer-overflow RCE condition for the NVD-listed ER605 hardware/firmware configuration; NVD supplied CVSS 3.1 7.5 High. | Hardware revision, firmware build, and whether Comexe DDNS is enabled. |
| **CVE-2025-7850** | Authenticated web-portal command-injection issue in the supplied TP-Link CNA/NVD record; supplied research lists ER605 fixed at 2.3.1 and affected versions below that threshold. | Exact regional firmware/build, management-plane exposure, authentication controls, and vendor advisory match. |

The safe action is asset verification and vendor-approved update planning: record the ER605 hardware revision and complete firmware build, export configuration securely, review enabled WAN-management/DDNS/VPN services, compare against the current TP-Link/Omada advisory, and apply only an approved maintenance update with rollback and service validation. Do not infer that a site is vulnerable merely because an ER605 is listed in the installation guide.

### 7.2 Other components

- **DH470:** The chassis is a hardware platform; no DH470-specific CVE was established. OS, BIOS, drivers, RMS/CMS software, and applications must be inventoried separately.
- **POS, scanner, cash drawer, TITO printer, SMIB, SAS boards, dongles, switches, kiosk, and RMS/CMS application:** Exact identities and versions are absent, so no responsible component-specific CVE mapping is possible from the supplied data.
- **Epson:** Epson advisories concerning network-connected ESC/POS services or WebConfig apply only to identified models/interfaces/configurations. The guide documents local USB for the receipt printer and does not identify the model; therefore those advisories are conditional examples, not findings.
- **Elecrow display:** No security advisory was identified for the exact installed display; the exact model is not given. A similarly named unrelated CVE must not be attributed to Elecrow hardware.
- **MOAOR, DGIAM, and EZOAK:** No CVE or vendor advisory was identified for the exact labels. This is an absence-of-record finding, not proof of safety.
- **Fusion Link and Silver Kiosk:** No product-specific CVE/advisory was established in the supplied public sources. Their undisclosed internal third-party components remain an assessment gap.
- **Remote support:** Banilla advertises secure remote support and a TeamViewer client, but the supplied sources do not identify the deployed TeamViewer version, access controls, or a product-specific advisory. Remote-support exposure must be verified from the installed support process and vendor records.
- **Authenticity:** Banilla’s public counterfeit-device notice is an operational-integrity/authenticity warning, not a CVE. Asset provenance and authorized support status should be verified for unknown or altered equipment.

## 8. Unknown and TBD fields requiring field verification

1. ER605 hardware revision, regional SKU, serial number, firmware/build, management mode, enabled VPN/DDNS services, WAN administration, configuration backup, and security policy.
2. DH470 serial number, CPU, RAM, storage, BIOS, OS/build, patch level, installed RMS/CMS release, database/services, endpoint protection, and network addressing.
3. VLANs, subnet ranges, DHCP/static assignments, switch uplinks, ACLs, firewall rules, NAT/port forwards, DNS, NTP, logging, and remote-support routes.
4. Exact models and versions for the Atlas POS, POS OS/application, Epson printer, Bluewhale/PayCheck TITO printer, barcode scanner, cash drawer, switches, kiosk, SMIB, SAS board, and all dongles.
5. EZOAK interface variant and physical location; SAS electrical/protocol revision, serial settings, pinout, and vendor adapter details.
6. Exact Elecrow display model, resolution, touch type, firmware, and power arrangement.
7. Site-specific quantities, especially POS terminals, kiosks, SMIBs, switches, SAS dongles, cables, TITO printers, and protected-power units.
8. Whether the optional Art Server is installed and which kiosk Cat5e run serves it.
9. Product-to-architecture mapping for Fusion Link 1/2, Fusion 2/3/4/5, Silver Kiosk, Banilla RMS, Grover CMS/GCMS, reporting portal, and any route-management service.
10. Vendor support/update procedures, component flashing records, signed-update controls, maintenance windows, rollback plans, and audit logs.

## 9. Defensive validation checklist

- Build an authorized asset inventory from physical labels, serial numbers, purchase records, and the site survey; do not replace unknown components with catalog lookalikes.
- Capture the ER605 hardware revision and firmware build and compare them with current TP-Link/Omada security guidance. Review whether Comexe DDNS, PPTP/LDAP, WAN management, or other nonessential services are enabled.
- Inventory DH470 OS, patch, BIOS, driver, RMS/CMS, database, and remote-support versions. Restrict administration to authorized management paths and document backups and recovery procedures.
- Confirm switch management exposure and implement documented segmentation/ACLs appropriate to the approved site design. The public guide alone does not establish a secure segmentation scheme.
- Verify that POS, kiosk, SMIB, EGM, and printer interfaces match the vendor installation record; do not alter SAS wiring or dongle placement outside approved service procedures.
- Validate UPS/surge protection, grounding, cable tests, labeling, and recovery behavior without disrupting live gaming or payment operations.
- Maintain vendor contact and RMA records, including serial numbers and authorized software/update provenance, particularly for older or repaired units.

## 10. Source references

### Primary installation and product sources

1. Banilla Games, **RMS/CMS Installation Guide**: <https://banillagames.com/wp-content/uploads/2023/10/RMS_CMS-Installation-Guide.pdf>
2. Banilla Games, **Support Documentation**: <https://banillagames.com/support/documentation/>
3. Banilla Games, **Support**: <https://banillagames.com/support/>
4. Banilla Games, **Fusion Link Series**: <https://banillagames.com/product-category/platforms/skill-games/fusion-link/>
5. Banilla Games, **Fusion Link 1**: <https://banillagames.com/product/fusion-link-1/>
6. Banilla Games, **Fusion Link 2**: <https://banillagames.com/product/fusion-link-2/>
7. Banilla Games, **Silver Kiosk**: <https://banillagames.com/product/silver-kiosk/>
8. Banilla Games, **RMA**: <https://banillagames.com/rma/>
9. Banilla Games, **Counterfeit-device notice**: <https://banillagames.com/2024/09/25/a-message-on-counterfeit-devices/>
10. Grover Gaming, **GCMS**: <https://grovergaming.com/gcms/>
11. Grover Gaming, **About / Games context**: <https://grovergaming.com/about-us/> and <https://grovergaming.com/games/>

### Hardware and peripheral references

12. Shuttle, **DH470 specifications**: <https://global.shuttle.com/products/productsSpec?pn=DH470&c=xpc-slim>
13. Shuttle, **DH470 product details**: <https://global.shuttle.com/products/productsDetail?pn=DH470&c=xpc-slim>
14. TP-Link/Omada, **ER605 support/product information**: <https://support.omadanetworks.com/product/er605/v2/?resourceType=document&app=web> and <https://www.tp-link.com/us/business-networking/omada-sdn-router/er605/>
15. Elecrow, **RR050 catalog page** (reference-only possible match): <https://www.elecrow.com/hdmi-5-inch-800x480-tft-display-for-raspberry-pi-b-p-1384.html>
16. Elecrow, **RC050S catalog/manual** (different reference-only model): <https://www.elecrow.com/rc050s-hdmi-5-inch-800x480-capacitive-touch-monitor-built-in-speaker-with-backlight-control.html>
17. Epson, **Security notification index**: <https://epson.com/support/wa00826>
18. Epson, **Networked POS-printer security advisory**: <https://epson.com/Support/wa00977>
19. Epson, **CVE-2017-6443 advisory**: <https://epson.com/Support/wa00828>
20. Nanoptix, **PayCheck product page and reference documentation**: <https://nanoptix.com/product/paycheck-4/> and <https://nanoptix.com/wp-content/uploads/2022/11/Paycheck4-Brochure-Dec2022.pdf>

### Vulnerability references

21. NVD, **CVE-2024-25139**: <https://www.cve.org/CVERecord?id=CVE-2024-25139>
22. NVD, **CVE-2024-5227**: <https://nvd.nist.gov/vuln/detail/CVE-2024-5227>
23. NVD, **CVE-2024-5228**: <https://nvd.nist.gov/vuln/detail/CVE-2024-5228>
24. NVD, **CVE-2024-5242**: <https://nvd.nist.gov/vuln/detail/CVE-2024-5242>
25. NVD, **CVE-2024-5243**: <https://nvd.nist.gov/vuln/detail/CVE-2024-5243>
26. NVD, **CVE-2025-7850**: <https://nvd.nist.gov/vuln/detail/CVE-2025-7850>
27. TP-Link product security advisory portal: <https://www.tp-link.com/us/product-security/security-advisory/>
28. CISA Known Exploited Vulnerabilities Catalog: <https://www.cisa.gov/known-exploited-vulnerabilities-catalog>

**Interpretive rule:** A source naming a product family, catalog example, or conditional vulnerability is not evidence that the exact installed component is present or vulnerable. Confirmation requires an exact asset identity, version/build, and—where applicable—configuration match.


## 11. Appendix — Newly supplied kiosk-security assessment

The supplied ZIP contains `System_Info_Vulnerability_Scan_Combined_Spec_v4_Tita_Kiosk_Added.docx`. It describes a separate Windows-based gaming-terminal assessment and adds evidence relevant to the broader Banilla/Grover environment. This appendix records the material as **reported evidence**, not as independently verified facts about every RMS/CMS site or every kiosk.

### 11.1 Additional reported endpoint evidence

The attachment reports a public-facing gaming terminal with a portrait touch display, PLAY/TAKE TICKET controls, a bill acceptor, ticket printer, HASP dongle, and UPDD touch-driver stack. It identifies the host as `TERMINALUSER-PC` with local account `terminaluser`, and reports Windows 10 Enterprise LTSC 2019 build `17763.592`. It also reports an update state with notify-only behavior, Microsoft Update disabled, and failed scan/install history. These details should be confirmed from a forensic image or authenticated administrative inventory before being generalized to other terminals.

The attachment reports the following software and data components on the terminal: FateSystem and linked-jackpot assemblies, a Linked Jackpot Configuration Utility with `bgjputil.exe`, LiteNetLib, MPOST.dll, UPDD components including `upddapi.dll` and a test utility, Qt5 runtime files, an older NVIDIA package, a Chrome installer, a SQL Server DACPAC, game configuration, frontend/per-game logs, and printer-subsystem components. The reported paths and dates are useful for asset inventory and integrity monitoring, but file presence alone does not prove that a component is executable, writable, network-exposed, or vulnerable.

### 11.2 Security significance and evidence boundaries

The strongest reported control failures are kiosk-shell exposure, an old operating-system build, a disabled or failing update pipeline, and local access to financial-control-plane files. These are high-priority defensive findings if confirmed on the live unit. The attachment’s claims about synthetic touch injection, jackpot manipulation, serial bill-acceptor spoofing, DLL hijacking, UDP message spoofing, and privilege escalation remain hypotheses until validated in a vendor-approved bench or sandbox environment. This report does not reproduce exploit commands, payloads, credential-hunting procedures, or instructions for altering gaming/payment behavior.

The attachment also describes possible locations for license, configuration, database, and session material. Those locations should be handled as sensitive; access should be limited to authorized personnel, and any evidence collection should preserve chain of custody, avoid copying live secrets into reports, and use sanitized extracts for review.

### 11.3 Defensive validation additions

For an authorized review, add the following non-destructive checks to the field checklist: capture a forensic image before remediation; confirm the runtime account’s group membership and effective permissions; inventory OS, BIOS, driver, application, and firmware versions; record effective Windows Update and application-control policy; hash game/configuration/driver binaries; verify ACLs on game and application directories; identify whether the linked-jackpot utility is present and restricted; document whether the terminal has any active network path; and confirm that bill-acceptor, ticket-printer, HASP, touch, and SMIB interfaces are physically secured.

Any validation involving touch APIs, jackpot communications, serial peripherals, or ticket printing should use a non-production bench image or vendor test mode with financial outputs disabled. Passive observation and configuration review should precede any active test. Results should be recorded with timestamps, asset identifiers, software versions, and rollback/restore evidence.

### 11.4 Items not established by the attachment

The attachment does not provide a complete cryptographic specification for the previously captured QR payload, nor does it identify the QR cipher, key, IV/nonce, or authentication scheme. It also does not establish that the photographed terminal is the same physical unit as the RMS/CMS installation described in the public Banilla guide. The reported Grover cabinet-family identification and inferred internal hardware require confirmation from asset labels, service records, purchase documentation, or vendor-issued diagrams.
