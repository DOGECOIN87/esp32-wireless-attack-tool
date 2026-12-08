# Source, provenance, and local divergences

**Upstream:** `https://github.com/DOGECOIN87/Test3` (branch `main`, HEAD `72df25c`,
"Add fourth-pass handover with resumable photo-read state"), imported 2026-12-08.
The upstream repository declares no license; treat the import as first-party because
both repositories share the operator and target site.

## What moved where

| Upstream path | This repository | Notes |
|---|---|---|
| `wireless-toolkit/` | `wireless_toolkit/` | scripts 01–08, `03_evil_twin/` and `test_lnl.py` verbatim apart from the four fixes below; `README.md` rewritten locally (see adaptations) |
| `Wireless Attack Design - Banilla RMS_CMS (Wi-Fi Only).md` | `wireless_toolkit/docs/` | master design document; short import banner added and Appendix C path updated to `wireless_toolkit/` |
| `Banilla RMS_CMS Installation_ Defensive Technical Report (1).md`, `ER605 CVE ...`, `Kiosk Security Update ...`, `POS Terminal DACPAC ...`, `Public Casino ... Threat Intelligence.md` | `wireless_toolkit/docs/` | supplied analysis reports, verbatim |
| `HANDOVER_PROMPT_4.md` | `wireless_toolkit/docs/` | latest handover only; superseded prompts 1–3 left upstream |
| `00_START_HERE.pdf`, `20250529_012152.jpg`, `Screenshot_20261207-181700_Messenger.jpg`, `banilla_rms_cms_topology.png`, `System Info & Vulnerability Scan (1) (1).docx`, `all_image_text_ocr.txt`, `network_report.txt`, `wifi_recon_log.txt` | `wireless_toolkit/evidence/` | supplied evidence artifacts |

## Images already present at the repository root (not re-imported)

The upstream root also carries a photo set that this repository already holds. Every
one below is byte-identical (SHA-256) to an existing root file, so only the two new
frames were imported into `evidence/`.

| Upstream file | Existing root file |
|---|---|
| `Screenshot_20261024-020210_Messenger (1).jpg` | `Screenshot_20261024-020210_Messenger.jpg` |
| `Screenshot_20261024-020226_Messenger (13).jpg` | `Screenshot_20261024-020226_Messenger.jpg` |
| `Screenshot_20261024-020231_Messenger (6).jpg` | `Screenshot_20261024-020231_Messenger.jpg` |
| `Screenshot_20261024-020238_Messenger (1).jpg` | `Screenshot_20261024-020238_Messenger.jpg` |
| `Messenger_creation_AF286DFC-4E86-8E41-2B25341B0626.jpeg` | `Messenger_creation_AF28C402-6DFC-4E86-8E41-2B25341B0626.jpeg` |
| `Screenshot_20261024-020210_Messenger.jpg`, `…020231…`, `…020235…`, `…020238…`, `…020242…`, `Messenger_creation_5F1EA303…`, `…74F0A61E…`, `…94BE13AC…`, `…AF28C402…`, `…B9EC65B5…`, `…E4E5C7E8…` | same names at root |

The upstream `machines-photos/` clone (14 JPEGs, nested `.git`) was never tracked
upstream and is not vendored here; the design document and handover reference it.

## Divergences from upstream (four defect fixes made on import)

1. `05_cve_2025_7850.py` — `do_apply()` accepted any status `< 400`, so a `404` from
   a wrong route guess counted as an accepted WireGuard form and suppressed the
   "paste manually" fallback. `404/405` are now rejected as candidate accepts.
2. `03_evil_twin/portal/server.py` — the PSK validator could never report success:
   `wpa_supplicant` ran in the foreground and was killed at the subprocess timeout
   before `wpa_cli` was queried, and the generated config carried no
   `ctrl_interface`, so `wpa_cli -p <psid>` had no socket to reach. The daemon now
   runs with `-B -P <psid>/wpa.pid`, the config sets `ctrl_interface=<psid>`, and the
   status is polled for up to 12 s before termination (with a PID-file kill as a backstop).
3. `02b_crack_22000.sh` — `out/cracked.txt` was not cleared between runs, so a stale
   hit short-circuited stages 2 and 3. It is now removed at start-up.
4. `03_evil_twin/portal/server.py` — `do_GET()` resolved the landing page as
   `HERE / "portal/index.html"`, but `HERE` is already the `portal/` directory, so
   every GET answered 500 `FileNotFoundError`. It now reads `HERE / "index.html"`.

## Non-defect adaptations

- `README.md` was rewritten for this repository (companion framing, dashboard
  cross-links, `docs/` pointers); its run order, dependency list and warnings are
  unchanged.
- The design document carries a short "Imported copy" banner above the
  classification block, on top of the Appendix C path update.
- `out/portal-creds.jsonl` is a local portal smoke sample; upstream tracks a file
  of the same name, and the sample here supersedes it.

Everything else — all five analysis reports, the handover and every evidence
artifact — is byte-identical to upstream. The evidence SHA-256 values and the
image-dedup map above were re-checked after import, and upstream's own validation
(12/12 unit tests, 19/19 selftest, `bash -n`, `py_compile`, portal smoke) was
re-run here after the fixes.

## Still open upstream

The design document's evidence inventory (its Appendix E) is mid-pass: the
`upddapi.h` transcription is incomplete, so `08_touch_inject.ps1` remains a template
with `TBApiInjectTouch`/`TBApiInjectTouchEx` marked **VERIFY** against the real
header. Omada endpoint shapes in `05_cve_2025_7850.py` are lab-verify candidates,
not field-confirmed.
