# Report — TikTok: “Researcher Behind Six Unpatched Windows Zero Days Banned From GitHub”

**Source video:** https://www.tiktok.com/t/ZPNHAv2f3/
Full URL: https://www.tiktok.com/@hfudydydy4/video/7710675906355858701
**Creator:** Hfudydydy (@hfudydydy4) — talking-head narrator, *not* the researcher
**Length / stats at check (29 Nov 2026):** 68 seconds · 807 plays · 78 likes · 18 saves · 3 shares · 1 comment
**Report date:** 29 November 2026 (America/Chicago)
**Subject researcher:** Nightmare Eclipse — also Chaotic Eclipse, Nightmare-Eclipse, later Dead Eclipse / INFINITE NIGHTMARE / MSNightmare

---

## 1. Executive summary

The TikTok is a 68-second recap, from ~late May 2026, of a real and well-documented campaign: one pseudonymous researcher publicly dropped **six Windows zero-days in about six weeks (3 April – mid-May 2026)**, with working proof-of-concept (PoC) code, without coordinated disclosure, in protest at Microsoft's Security Response Center (MSRC).

The video's core facts check out, with two important corrections to its framing at the time:

1. **“Unpatched” was only partly true even then, and is false now.** BlueHammer was already patched 14 April. The other five were patched in May–June. **All six are patched as of June 2026 Patch Tuesday (9 June).**
2. **The name rendered in captions as “Undefined” is UnDefend.** No exploit called “Undefined” exists in this campaign.

Three of the six — BlueHammer, RedSun, UnDefend — were **confirmed exploited in the wild within days** of publication, were added to CISA's Known Exploited Vulnerabilities (KEV) catalog, and BlueHammer was later marked by CISA as used in ransomware. The other three were publicly disclosed with PoCs but had no confirmed in-the-wild exploitation at the time Microsoft responded in late May.

Microsoft responded 27–28 May with an MSRC blog defending Coordinated Vulnerability Disclosure, invoking its Digital Crimes Unit — widely read as a legal threat. The researcher was banned from GitHub (~23 May, Microsoft-owned) and GitLab (~26–27 May), moved to a personal blog / self-hosted git, threatened a “bone-shattering” drop on **14 July**, and **kept dropping exploits after the original six** — at least 16 public releases by 10 November, per Cyderes Howler Cell. See §7.

**Bottom line for a Windows user:** if you have the June 2026 cumulative updates + current Defender platform/engine, the original six are closed. The risk now is the *follow-on* campaign, not these six.

---

## 2. What the video actually says — and doesn't

Paraphrased, not transcribed at length:

- Researcher spent “the last six weeks” dropping unpatched Windows zero-days.
- GitHub banned them 23 May; they moved to GitLab; GitLab banned them “three days later”; both wiped the repos.
- Narrator flags the conflict: GitHub is owned by Microsoft — was this a platform decision or a Microsoft decision? Presented as a question.
- The six named, in order spoken: **Blue Hammer, Red Sun, “Undefined” [UnDefend], Yellow Key, Green Plasma, Mini Plasma**.
- Researcher claims copies are mirrored elsewhere and code is still circulating.
- Researcher says documents are coming, marks **14 July** as significant, and claims a **dead man's switch** that would auto-release exploits if something happens to them.

**Not in the video:** any CVE number, any technical mechanism, any patch/version info, any mention of Microsoft legal action, MSRC, Huntress, CISA, or exploitation in the wild. All of that below comes from the per-exploit searches you asked for.

---

## 3. Timeline — verified outside the video

| Date (2026) | Event |
|---|---|
| 2–3 Apr | BlueHammer dropped on GitHub, no prior coordinated disclosure |
| 10 Apr | Huntress first observes BlueHammer exploited in the wild |
| 14 Apr | Patch Tuesday: BlueHammer patched as CVE-2026-33825 |
| ~16 Apr | RedSun + UnDefend dropped; Huntress observes both used 16 Apr |
| 20 Apr | Huntress publishes real-world intrusion using all three (initial access via compromised FortiGate SSL VPN) |
| 22 Apr | CISA adds BlueHammer to KEV — federal deadline 6 May; later flags ransomware use |
| 12 May | YellowKey + GreenPlasma dropped; MiniPlasma follows mid-May |
| 20 May | CISA adds RedSun + UnDefend to KEV — deadline 3 June |
| 21 May | Out-of-band Defender patches for RedSun + UnDefend |
| ~23 May | GitHub account/repos removed |
| 26–27 May | GitLab account suspended |
| 27–28 May | MSRC blog names all six, defends CVD, invokes Digital Crimes Unit |
| ~1 June | Microsoft clarification on X, softening the legal-threat reading (per later reporting) |
| 9 June | Patch Tuesday (206 fixes): YellowKey, GreenPlasma, MiniPlasma patched — all six now closed |
| 10 June | Within hours, researcher drops a 7th: RoguePlanet (see §7) |
| 14 July | Threatened date. No single “bone-shattering” drop that day — Microsoft shipped its largest Patch Tuesday ever; researcher's sequel LegacyHive landed 15 July |

---

## 4. The six zero-days — each searched individually

### 1. BlueHammer — CVE-2026-33825
- **Type / component:** Local privilege escalation (LPE), Microsoft Defender Antimalware Platform. CVSS 7.8.
- **Mechanism:** TOCTOU race in Defender's signature-update workflow. Chains oplocks, Cloud Files API, NTFS junctions and object-manager symlinks to redirect a trusted Defender read to the SAM hive on a Volume Shadow Copy. Defender reads it as SYSTEM, attacker extracts NTLM hashes, pass-the-hash to local admin, then SYSTEM shell. No kernel exploit / memory corruption.
- **Affected:** Defender Platform before the April fix (reported as < 4.18.26030.3011 / fixed build 4.18.26050.3011 — version strings vary slightly by source; treat “April platform update or later” as the check).
- **Exploited:** **Yes.** Huntress from 10 Apr, hands-on-keyboard intrusions. CISA KEV 22 Apr, deadline 6 May, known ransomware use.
- **Patch:** 14 April 2026 Patch Tuesday.
- **Sources:** Vectra, Huntress, The Hacker News, CISA KEV via 0dayNews / InfraFort.

### 2. RedSun — CVE-2026-41091
- **Type / component:** LPE, Microsoft Malware Protection Engine (MpSvc / MsMpEng remediation). CVSS 7.8. CWE-59: improper link resolution before file access.
- **Mechanism:** Defender real-time remediation of a cloud-tagged malicious file. Defender rewrites the file to its original location as SYSTEM without validating NTFS junction redirect — attacker redirects the write into `C:\Windows\System32`, plants `TieringEngineService.exe`, triggers it via Storage Tiers COM, gets SYSTEM. Uses batch oplocks, Cloud Files placeholders, junctions, VSS polling. Reproduced on Win10/11, Server 2019+.
- **Exploited:** **Yes.** Huntress observed PoC use 16 Apr, often paired with UnDefend.
- **Patch:** Out-of-band 19–21 May. Engine ≥ 1.1.26040.8. CISA KEV 20 May, deadline 3 June.
- **Note:** Microsoft credited five other parties for this CVE as well as the disclosure history — a point of dispute in the researcher's posts.
- **Sources:** BleepingComputer, The Hacker News, Notebookcheck, Project Nightcrawler mirror via offsitedark.

### 3. UnDefend — CVE-2026-45498
- **Name note:** Captioned “Undefined” in the TikTok. Real name is **UnDefend**.
- **Type / component:** Denial of service against Defender itself, Defender Antimalware Platform ≤ 4.18.26030.3011 (also System Center Endpoint Protection / Security Essentials). CVSS 4.0 — understates its chain value.
- **Mechanism:** Insufficient input validation / crafted file blocks Defender definition/signature updates, silently. Endpoint can still report healthy to consoles while its threat intelligence freezes. That is its purpose in a chain: blind Defender first, then run BlueHammer/RedSun.
- **Exploited:** **Yes.** Huntress observed use 16 Apr alongside RedSun.
- **Patch:** Out-of-band 19–21 May. Platform ≥ 4.18.26040.7. CISA KEV 20 May, deadline 3 June.
- **Sources:** BleepingComputer, The Hacker News, TechTimes, Broadcom via Genesis IT.

### 4. YellowKey — CVE-2026-45585
- **Type / component:** BitLocker security-feature bypass, Windows Recovery Environment (WinRE). CVSS 6.8. **Physical access required — not remote.**
- **Mechanism:** Abuses a debug / TxF framework left in WinRE — the `autofstx.exe` component run via Session Manager `BootExecute`. Attacker puts a crafted folder structure on USB or the EFI/hidden partition, reboots into recovery holding Ctrl, gets a SYSTEM shell with the BitLocker volume decrypted. ~60 seconds of physical access, standard USB, no password / recovery key / special hardware.
- **Affected:** Windows 11, Server 2022/2025, **TPM-only** BitLocker. Windows 10 reported not affected. **Microsoft confirms TPM+PIN is NOT vulnerable** — the PIN blocks the automatic release of the volume key in early boot.
- **Exploited:** No confirmed in-the-wild exploitation in May reporting. Microsoft/MSRC said “exploitation more likely” because a working PoC was public.
- **Patch / mitigation before patch:** Mitigation guidance first (remove `autofstx.exe` from BootExecute in the WinRE hive; switch to TPM+PIN). **Patched 9 June** Patch Tuesday.
- **Sources:** LevelBlue SpiderLabs (full payload analysis), Wilson Sonsini alert 5 June, BleepingComputer, Arctic Wolf June recap.

### 5. GreenPlasma — CVE-2026-45586
- **Type / component:** LPE to SYSTEM, Windows Collaborative Translation Framework — CTFMON / `ctfmon.exe` (text input / language services). CVSS 7.8.
- **Mechanism:** Object Manager abuse. PoC creates an arbitrary memory-section object inside a directory object writable by SYSTEM, using object-manager symbolic links and CTF-related namespaces to redirect trusted paths — placing attacker-controlled objects where Windows assumes only privileged code can write.
- **Prerequisite:** Logged-on local user. Not remote, not unauthenticated.
- **Dropped:** 12 May, same day as YellowKey.
- **Exploited:** No confirmed exploitation reported before patch.
- **Patch:** 9 June Patch Tuesday.
- **Sources:** LevelBlue, BleepingComputer (10 June), Arctic Wolf, ProBackend summary of BleepingComputer reporting.
- **Caution:** One June roundup (DataWater) conflates GreenPlasma and MiniPlasma under one CVE. The weight of sources — BleepingComputer, Arctic Wolf, MSRC via CTIPilot — separates them: GreenPlasma = CVE-2026-45586 (CTFMON), MiniPlasma = CVE-2020-17103 (Cloud Files). Use that split.

### 6. MiniPlasma — CVE-2020-17103 (re-issued)
- **Type / component:** LPE to SYSTEM, Windows Cloud Files Mini Filter Driver — `cldflt.sys` (the driver behind OneDrive Files On-Demand). CVSS ~7.0.
- **Mechanism:** The `HsmOsBlockPlaceholderAccess` routine in cldflt, and how Cloud Filter handles registry-key creation without adequate access controls — notably under `Software\Policies\Microsoft\CloudFiles\BlockedApps` / `.DEFAULT\Volatile Environment` (ThreatLocker detection guidance).
- **The twist:** Researcher claims this is **the exact bug Google Project Zero's James Forshaw reported in 2020** (original CVE-2020-17103) that Microsoft said it fixed in December 2020 — still present / incompletely patched. BleepingComputer tested the PoC on a fully patched Windows 11 Pro (May 2026 updates) from a standard user and got a SYSTEM prompt.
- **Exploited:** No confirmed in-the-wild exploitation reported before patch.
- **Patch:** 9 June — Microsoft re-released / updated CVE-2020-17103 in the June updates.
- **Sources:** BleepingComputer (17 May test + 10 June patch), LevelBlue, Arctic Wolf, WorldBlink summary of BleepingComputer.

#### At-a-glance

| # | Name | CVE | What it gives | Needs | Exploited in wild? | Patched |
|---|---|---|---|---|---|---|
| 1 | BlueHammer | 2026-33825 | SYSTEM via Defender update race / SAM dump | Local user | **Yes — 10 Apr, ransomware** | 14 Apr |
| 2 | RedSun | 2026-41091 | SYSTEM via Defender remediation write to System32 | Local user | **Yes — 16 Apr** | 21 May OOB |
| 3 | UnDefend | 2026-45498 | Silently blocks Defender updates | Local user / crafted file | **Yes — 16 Apr** | 21 May OOB |
| 4 | YellowKey | 2026-45585 | Read BitLocker drive, SYSTEM shell in WinRE | **Physical + TPM-only** | No confirmed | 9 June |
| 5 | GreenPlasma | 2026-45586 | SYSTEM via CTFMON / Object Manager | Local user | No confirmed | 9 June |
| 6 | MiniPlasma | 2020-17103 | SYSTEM via cldflt.sys | Local user | No confirmed | 9 June (re-issue) |

Common thread: **none of the six is a remote, unauthenticated break-in.** Five need code already running as a local (low-privilege) user; YellowKey needs physical possession. Their danger is as second-stage / chain tools after phishing, a stolen VPN login, or a lost laptop — exactly how Huntress saw the first three used.

---

## 5. The dispute — both sides, as reported

**Researcher's claims (unverified by Microsoft in public reporting):**
- Earlier bugs were reported responsibly, got no bounty (“zero pennies”), no credit, or were dismissed.
- Microsoft deleted / revoked the Microsoft/MSRC account used to report bugs, cutting off the official channel.
- Microsoft “refused to communicate, humiliated and insulted” them; later posts claim a threat to “ruin my life” — no independent verification found.
- Therefore public drops were protest / retaliation, not a failure to try CVD.

**Microsoft's position (MSRC blog, 27–28 May):**
- None of the six was reported through official channels before public release.
- Publishing PoC for unpatched flaws is “never justifiable,” has real-world consequences — three were exploited soon after release.
- Firmly opposed to uncoordinated disclosure; Digital Crimes Unit “will keep bringing cases” against actors enabling criminal activity, with law enforcement globally.

**Community reaction:** Largely critical of Microsoft's tone, even from CVD's architects. Katie Moussouris (who built Microsoft's bounty/CVD programs) criticised the blog; Kevin Beaumont noted Microsoft has hired people who did similar public disclosures and has bought exploits from brokers. Gabriel Landau and others used the moment to share their own MSRC embargo/credit grievances. Criticism of the researcher for weaponised drops that hit real enterprises was also widespread — both things were true in the coverage at once.

**Bans:** GitHub ~23 May, GitLab 26–27 May, both for hosting weaponised exploit code under their terms. GitHub being Microsoft-owned made its ban politically loaded regardless of the policy basis; GitLab — not Microsoft-owned — doing the same three days later undercuts a pure “Microsoft ordered it” reading. Researcher moved to a personal blog and self-hosted git (Project Nightcrawler).

**Legal threat status:** No lawsuit or prosecution of the researcher was reported in the sources checked. Microsoft walked the language back / clarified on X around 1 June, and BleepingComputer's June coverage noted it had “stepped back from its initial legal threats.”

---

## 6. Verification of the TikTok's claims

| Video claim | Verdict |
|---|---|
| Six zero-days dropped in ~six weeks | **True** — 3 Apr to mid-May, six named by MSRC itself |
| All six “unpatched” | **Misleading / dated** — BlueHammer patched 14 Apr, before the video; all six patched by 9 June |
| GitHub ban 23 May | **Matches reporting** — “around May 23” in multiple sources (2026) |
| GitLab ban 3 days later | **Matches reporting** — 26–27 May |
| Both wiped repos, code still circulating / mirrored | **True in substance** — mirrors on self-hosted git and re-implementations (e.g. Cyderes' BlueHammer reimplementation) appeared within days |
| July 14th marked as next move | **True as a threat** — researcher wrote it verbatim; outcome was diffuse (see timeline), not one mega-drop that day |
| Dead man's switch | **Claimed by researcher, unverified** — no independent evidence found; treat as a claim, not a fact |
| Microsoft dismissed initial claims | **Disputed** — researcher's version vs. MSRC's “not reported through official channels”; neither side's account is fully independently verified |
| Names: Blue Hammer / Red Sun / Yellow Key / Green Plasma / Mini Plasma | **Correct** (stylised BlueHammer, RedSun, YellowKey, GreenPlasma, MiniPlasma) |
| Name: “Undefined” | **Wrong / caption error** — the exploit is **UnDefend** |

Overall: a broadly accurate news-recap TikTok for late May, with no technical depth and a title that was already going stale on “unpatched.” It is not disinformation, and it is not a primary source — MSRC, BleepingComputer, Huntress, and CISA are.

---

## 7. Follow-on drops — NOT in the video, do not conflate with the six

The campaign did not stop at six, or at 14 July. Searching the researcher after the video surfaces these later releases (patch status as reported at last check — re-verify before acting on any one):

- **GreatXML** (~11–12 June) — second BitLocker/WinRE bypass, via Defender Offline Scan. Reported unpatched at release.
- **RoguePlanet — CVE-2026-50656** (June, hours after June Patch Tuesday) — Defender Malware Protection Engine race, LPE to SYSTEM, CVSS 7.8. Patched out-of-band ~8–9 July, Engine 1.1.26060.3008. CISA / Dark Reading covered it.
- **LegacyHive** (15 July, the delayed “July 14” sequel) — User Profile Service hive-loading LPE. PoC reported deliberately incomplete; no CVE / no confirmed exploitation at release.
- **ShieldBreak** (mid-August, day after August Patch Tuesday) — claimed full patch bypass for RoguePlanet / CVE-2026-50656, 10th release by TechRadar's count. Independently reproduced per Triskele / Hacker News reporting; no CVE for the bypass itself at that time.
- **Four-vendor batch / “Nightmare Season”** (Sept) — FalconFlank (CrowdStrike Falcon EoP), PrettyPrague (Avast), HardBreacher (Kaspersky), GreenSection (NVIDIA memory corruption), plus others.
- **BigDiskBuster** (22 Sept) — Defender update DoS by filling disk during updates.
- **ShieldCrash** (before Nov) — first release Howler Cell said it could not reproduce. Treat its claims with extra caution.
- **SignDrop** (10 Nov, November Patch Tuesday) — CLFS authentication-mitigation LPE to SYSTEM, via Defender + symbolic links. No CVE, no patch, no confirmed exploitation at publication, per Cyderes Howler Cell (their 9th report on the cluster; **16 releases in ~31 weeks**).
- **FastUnlock** (19 Nov) — lock-screen bypass via Narrator / accessibility + account-recovery on the lock screen. Physical access, limited non-admin account per ThreatLocker testing, does **not** break BitLocker. This is the “new Windows lock screen zero-day” in a wave of late-November TikToks/Reels — same researcher, different bug from YellowKey.

This tail is why a report dated today should not end at “all six patched, story over.”

---

## 8. What to do if you run Windows

1. **Install the June 2026 cumulative update or later** — that single step closes YellowKey, GreenPlasma, and MiniPlasma; April + May Defender updates close the first three.
2. **Check Defender versions:** Platform ≥ 4.18.26040.7 and Engine ≥ 1.1.26040.8 for RedSun/UnDefend; let Defender auto-update — UnDefend's whole trick is silently stopping that.
3. **BitLocker: switch TPM-only → TPM+PIN** on laptops that travel or are physically exposed. That alone neutralised YellowKey even before its patch, per Microsoft.
4. **Treat LPE PoCs as post-compromise risk:** application allowlisting / WDAC, standard-user (not admin) daily accounts, and EDR that watches for junction/symlink + System32 writes matter more here than antivirus signatures.
5. **Don't download “test” PoCs from mirrors** to check your own machine outside a lab — the repos were weaponised within days, and copycat repos are a classic malware lure.

---

## 9. Sources

Primary / near-primary:
- Microsoft MSRC, “A shared responsibility: Protecting customers through Coordinated Vulnerability Disclosure” (27–28 May 2026) — names all six, exploitation of three, DCU language. Summarised in The Record / Mogaz / CTIPilot coverage.
- CISA KEV catalog entries: CVE-2026-33825 (22 Apr), CVE-2026-41091 & CVE-2026-45498 (20 May).
- Huntress, “Nightmare-Eclipse Tooling Seen in Real-World Intrusion” (20 Apr) + The Hacker News summary (17 Apr).
- BleepingComputer: RedSun/UnDefend patch (May), YellowKey/GreenPlasma PoC (May), MiniPlasma test (17 May), June Patch Tuesday patch of YellowKey/GreenPlasma/MiniPlasma (10 June), RoguePlanet patch (July).

Technical analyses:
- Vectra AI, “When the Defender Becomes the Door: BlueHammer, RedSun, and UnDefend in the Wild”
- LevelBlue SpiderLabs, “From WinRE to SYSTEM: Hunting CVE-2026-45585 Exploitation and the MiniPlasma Attack Chain”
- Cyderes Howler Cell, SignDrop report (10 Nov) — campaign count and alias history
- Arctic Wolf, June 2026 Patch Tuesday recap — CVE table for GreenPlasma / YellowKey / MiniPlasma

Secondary / context:
- The Register via Zicos, Notebookcheck (GitHub/GitLab bans, July 14 threat, community backlash), Dark Reading (RoguePlanet), Wilson Sonsini (YellowKey compliance alert), Security Affairs archive (FastUnlock, SignDrop, BigDiskBuster, four-vendor batch), Triskele Labs (ShieldBreak), Ghosxt (LegacyHive).

Video source itself:
- TikTok @hfudydydy4, video 7710675906355858701 — played in full three times with captions for this report.

*Uncertainty note: CVE/version/date conflicts between secondary sources are flagged in-line where they occur (notably GreenPlasma/MiniPlasma CVE conflation in one roundup, and Defender fixed-build strings for BlueHammer). Where sources conflicted, MSRC/BleepingComputer/Huntress were weighted over aggregators.*
