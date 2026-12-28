# Hardware & platform requirements

Monitor mode and packet injection are **driver and chipset capabilities**.
Skael probes for them and only offers attacks the radio can actually run — but
it cannot *add* a capability the driver refuses to expose. If your adapter
reports "managed only," no option in Skael (and no option in aircrack-ng,
hcxdumptool or Wireshark) changes that. You need a different adapter, a
different OS, or both.

This page says which combinations give you what, so you don't buy or boot the
wrong thing.

## The short version

- **Full capability (monitor capture + deauth/injection)** → **Linux** with a
  supported adapter, **or WSL2 + `usbipd-win`** passing a supported USB adapter
  through to a Linux kernel.
- **Most built-in Windows adapters give you nothing on the radio.** Intel's
  Windows driver is *managed-only* by design — no monitor mode, no capture.
  Confirmed on an Intel Wireless-AC 9260 (Windows test report, 2026-12-28:
  `WlanHelper "Wi-Fi" mode` → `managed` only).
- **The AC 9260 is not a bad card — native Windows is the wall.** The *same*
  chip does monitor-mode capture on Linux via `iwlwifi`.

## Capability by platform

| Platform + adapter | Scan (managed) | Monitor capture | Injection / deauth |
|---|---|---|---|
| Linux (`nl80211`) + supported USB adapter | ✅ | ✅ | ✅ |
| Linux + Intel built-in (9260 / AX2xx) | ✅ | ✅ | ⚠️ unreliable / usually no |
| WSL2 + `usbipd-win` + supported USB adapter | ✅ | ✅ | ✅ (it's a Linux kernel) |
| Windows native + Intel / most built-in | ✅ | ❌ managed-only | ❌ |
| Windows native + Npcap + rare supported chipset | ✅ | ⚠️ sometimes | ❌ |
| macOS built-in | ✅ | ⚠️ (Apple sniffer only) | ❌ |

The two ⚠️ Windows/macOS rows are edge cases, not a plan to build on. **Treat
native Windows and macOS as build / CLI / planner targets, not capture
platforms**, unless a known-good adapter is present.

## Recommended adapters (monitor + injection, on Linux)

Pick a chipset with a mainline or well-maintained driver and a track record for
injection:

| Chipset | Band | Driver | Notes |
|---|---|---|---|
| Atheros AR9271 | 2.4 GHz | `ath9k_htc` | The classic; injection "just works" |
| Ralink RT3070 / RT5370 | 2.4 GHz | `rt2800usb` | Cheap, reliable, in-tree |
| MediaTek MT7612U | 2.4 / 5 GHz | `mt76` | Good modern dual-band choice |
| Realtek RTL8812AU / RTL8811AU | 2.4 / 5 GHz | out-of-tree (`aircrack-ng`/`morrownr`) | Dual-band, needs a DKMS driver |

Built-in **Intel** and **Broadcom** laptop cards are poor choices for active
attacks even on Linux: monitor capture may work, but injection is unreliable or
unsupported, so deauth and clientless-PMKID (which need to transmit) can't be
relied on.

## Why a Windows box reports "managed only"

Intel's own support position: current Intel wireless adapters **do not support
monitor mode or packet injection** on Windows. A `WlanHelper` result of
`managed` only — or Npcap's "Raw 802.11" option greyed out / `SetInterface
error` — is the expected symptom of that, not a Skael or Npcap fault. There is
no software workaround short of a commercial sniffer driver (e.g. CommView) for
a handful of chipsets, which is out of scope.

## What this means for Skael's backends

- **`nl80211` (Linux) is the primary, full-capability backend** — the live
  capture milestone targets it. The same binary on WSL2 with a passed-through
  USB adapter is the Windows-primary user's real path to capture.
- **`npcap` (Windows)** can, at best, do *passive* capture on the narrow set of
  non-Intel adapters whose driver exposes a raw-802.11 device. On a typical
  Intel/Broadcom laptop it can't capture at all. Skael still builds, lints,
  tests and plans identically on native Windows — that part is verified — but
  the radio work lives on Linux.

## References

- Intel — monitor mode / injection support on Intel Wireless-AC adapters:
  <https://www.intel.com/content/www/us/en/support/articles/000058933/wireless/intel-wireless-ac-products.html>
- Linux kernel `iwlwifi` driver (monitor mode, 9260 support):
  <https://wireless.docs.kernel.org/en/latest/en/users/drivers/iwlwifi.html>
- Npcap Wi-Fi adapter compatibility table (SecWiki):
  <https://secwiki.org/w/Npcap/WiFi_adapters>
- `usbipd-win` (USB passthrough into WSL2):
  <https://github.com/dorssel/usbipd-win>
- aircrack-ng — compatible adapters / injection test:
  <https://www.aircrack-ng.org/doku.php?id=compatible_cards>
