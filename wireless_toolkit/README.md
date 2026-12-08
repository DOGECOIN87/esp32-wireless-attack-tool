# Wireless toolkit — Banilla RMS/CMS companion (Kali side)

Linux/Kali companion to the ESP32-S3 tool in `../wireless_attack/`: the ESP32 covers
over-the-air discovery, flooding, deauth and the covert reverse-TCP backhaul; this
toolkit covers the phases the MCU cannot do (monitor-mode capture, offline cracking,
evil twin, router/CVE driving, LiteNetLib forging, NTLM relay, touch injection).
It is imported from `DOGECOIN87/Test3` — provenance, the image-dedup map and the four
defect fixes made on import are in `docs/SOURCE_REPO.md`.

Design authority: `docs/Wireless Attack Design - Banilla RMS_CMS (Wi-Fi Only).md`
(read §7 gates, §8.8, Appendix A and Appendix C before running anything). Nothing here
is field-proven: every script fails closed when a dependency or precondition is
missing, prints exact commands, and keeps artifacts under `./out/`.

## Install (Debian/Kali)

```bash
sudo apt install hcxdumptool hcxtools hashcat aircrack-ng hostapd-mana \
  dnsmasq nftables paping nmap reaver responder python3-impacket \
  wireshark-cli iw
```

Python 3.10+ and bash. Run every script from this directory so `./out/` stays here.

## Run order

`01 -> 02 -> 02b -> 03 (if needed) -> 04 -> 05/05b -> 06 -> 07 -> 08`

| Script | Phase | Note |
|---|---|---|
| 01_recon_wifi.sh | 1 | monitor iface + pcapng survey |
| 02_pmkid_capture.sh | 2A | hcxdumptool + hcxpcapngtool |
| 02b_crack_22000.sh | 2A | hashcat -m 22000 wordlist/rules/masks |
| 03_evil_twin/start.sh | 2C | hostapd-mana + dnsmasq + portal; optional PSK validation |
| 04_er605_probe.py | 3/4 | read-only Omada fingerprint |
| 05_cve_2025_7850.py | 4A | auth login + WireGuard-key injection + listener |
| 05b_pptp_cve_2024_5227.sh | 4A/4B | PPTP username injection attempts |
| 06_lnl.py | 6 | LiteNetLib forge/listen/replay (self-test) |
| 07_smb_relay.sh | 5 | signing audit + Responder/relay |
| 08_touch_inject.ps1 | 8.8 | UPDD tap template |

## How it sits next to the dashboard

- The dashboard (`../wireless_attack/dashboard.py`) answers `toolkit` locally with this
  map; it does not launch the scripts, because they need root, a monitor interface and
  a Kali host while the dashboard usually runs elsewhere.
- Use the ESP32 for the cheap phase-1 sample (scan/deauth/combo) and this toolkit when a
  capture, crack, twin or forged jackpot frame is required; the design document ties
  both into the same phase plan.
- PCAPs and portal captures land in `./out/`; `06_lnl.py listen` doubles as the
  verification step for a forged frame before it is sent at a controller.

**Warnings:** scripts write router state (05, 05b), change adapter mode (01/02), and
raise local services (03/07). Confirm interface names; keep a revert note. Omada field
shapes in `05` are lab-verify candidates — the script tries each and prints every
response so a manual fallback is possible. `08` is a template: confirm the UPDD ABI
before trusting a sequence.
