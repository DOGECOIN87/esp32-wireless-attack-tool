#!/usr/bin/env bash
# 01_recon_wifi.sh — Phase 1 passive survey wrapper.
# Usage: sudo ./01_recon_wifi.sh <wlan_iface> [seconds] [channel]
# Leaves a pcapng + csv under ./out/. Restores managed mode on exit.
set -euo pipefail

IF=${1:?usage: $0 <wlan_iface> [seconds] [channel]}
DUR=${2:-120}
CH=${3:-0}
OUT=out/recon-$(date +%Y%m%d-%H%M%S)
mkdir -p out

have() { command -v "$1" >/dev/null 2>&1; }
for t in iw ip airodump-ng airmon-ng; do
  have "$t" || { echo "[!] missing $t (apt install aircrack-ng iw)"; exit 1; }
done

restore() {
  echo "[*] restoring $IF"
  airmon-ng stop "${MON:-$IF}" >/dev/null 2>&1 || true
  iw dev "$IF" set type managed >/dev/null 2>&1 || true
  ip link set "$IF" up >/dev/null 2>&1 || true
}
trap restore EXIT INT TERM

echo "[*] monitor mode on $IF"
airmon-ng check kill >/dev/null 2>&1 || true
MON=$(airmon-ng start "$IF" 2>/dev/null | awk '/monitor mode enabled/ {gsub(/[\[\]]/,"",$4); print $4; exit}')
MON=${MON:-}
if [[ -z "$MON" ]]; then
  iw dev "$IF" set type monitor
  ip link set "$IF" up
  MON=$IF
fi
echo "[+] monitor iface: $MON"

if [[ "$CH" != "0" ]]; then
  iw dev "$MON" set channel "$CH" || true
fi

echo "[*] capturing ${DUR}s -> ${OUT}.pcapng (Ctrl-C to stop)"
timeout "$DUR" airodump-ng --band abg --output-format pcapng,csv --write "$OUT" "$MON" || true

echo "[+] done. Next: 02_pmkid_capture.sh $MON"
ls -l "${OUT}"* 2>/dev/null || true
