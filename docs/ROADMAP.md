# Skael roadmap — the missing pieces

Skael's engine is in place and tested: the capability model, the attack planner,
the scope gate, PMKID + 4-way handshake capture parsing, and hc22000 export.
This document maps Skael against the mature wireless tools to find what's still
missing, and orders it by what unblocks the most.

## Direction: honest orchestrator (decided 2026-12-28)

The radio layer is the hard 90%, and on Linux the mature tools already solve it.
So Skael **orchestrates** them rather than reimplementing a Rust radio stack —
see [`ORCHESTRATOR.md`](ORCHESTRATOR.md). The P0/P1 items below are now about
*driving* `airmon-ng` / `airodump-ng` / `hcxdumptool` / `aireplay-ng` /
`hashcat` through a testable `CommandRunner` seam, not raw `nl80211`. Toolchain
discovery (`skael syscheck`) is the first piece, done.

## How Skael is positioned

Skael deliberately differs from the incumbents, and the roadmap must not lose
that edge:

- **Capability-first & honest** — it probes the adapter and only offers attacks
  the hardware can run, instead of failing mid-attempt.
- **Authorized by design** — a scope gate, empty by default.
- **Cross-platform & light** — one Rust binary and a native UI, Linux and
  Windows, no root-only Python stack.

## Reference tools surveyed

- **wifite2** — the orchestrator. Automates WEP, WPA/WPA2 handshake + PMKID, WPS
  (Pixie-Dust / PIN), and in the maintained fork WPA3-SAE and evil-twin. It
  drives everything below.
- **aircrack-ng suite** — `airmon-ng` (monitor mode), `airodump-ng`
  (scan/capture), `aireplay-ng` (deauth / injection / WEP), `aircrack-ng` (WEP
  PTW+KoreK, WPA dictionary), `packetforge-ng`.
- **hcxdumptool / hcxtools** — PMKID + handshake capture, filter lists,
  `hcxpcapngtool` → hc22000, `hcxhashtool` filtering.
- **reaver / bully / pixiewps** — WPS online PIN brute force and offline
  Pixie-Dust, with lockout detection.
- **hashcat / john / coWPAtty** — cracking (mode 22000) and handshake validation.
- **eaphammer / wifiphisher** — evil-twin, captive portal, WPA-Enterprise (EAP)
  credential capture.

## Capability matrix

| Capability | Incumbent | Skael today |
|---|---|---|
| Monitor-mode control | airmon-ng | design only (stub) |
| Scan / target discovery | airodump-ng | `Target` model, no live scan |
| Channel hopping | airodump-ng | — |
| Frame capture loop | airodump / hcxdumptool | parser ✅, no device loop |
| Injection / deauth | aireplay-ng | planner-aware, no impl |
| PMKID capture | hcxdumptool | parse ✅, no active request |
| 4-way handshake | airodump + wifite | parse + assemble ✅ (M1+M2) |
| Handshake validation | tshark / coWPAtty | — |
| hc22000 export | hcxpcapngtool | ✅ |
| Cracking | hashcat / aircrack / john | export only, no invoke |
| WPS Pixie-Dust / PIN | reaver / bully / pixiewps | — (no WPS concept) |
| WEP attack suite | aireplay / aircrack | planner says "crackable", no impl |
| WPA3 transition downgrade | wifite2 (fork) | treated crackable; no detect/exec |
| PMF / 802.11w awareness | — | — |
| Evil twin / captive portal | wifite2 / wifiphisher | — |
| WPA-Enterprise (EAP) | eaphammer | — |
| Session resume | wifite2 | — |
| Result store / `--cracked` | wifite2 | — |
| MAC randomization | macchanger | — |
| 5 GHz | wifite2 `-5` | — |

## Roadmap by priority

### P0 — Foundation (nothing captures without this)

The engine is ready; it has no radio. This gates everything else.

- **Monitor-mode control** (airmon-ng equivalent): nl80211 on Linux,
  WlanHelper / Npcap on Windows.
- **Scanning & target discovery** (airodump-ng): live AP/client list with
  encryption, channel and signal → fill the `Target` model.
- **Channel hopping** plus a **frame capture loop** feeding the existing
  `frame::HandshakeAssembler` and `pmkid_from_radiotap`.
- Backends in order: `nl80211` (Linux, full capability) first, then `npcap`
  (Windows, passive capture only where the driver allows it).

**Hardware reality** (see [`HARDWARE.md`](HARDWARE.md)): monitor mode and
injection are driver/chipset capabilities. Native Windows on Intel/most built-in
adapters is managed-only — no capture — so the capture milestone targets Linux
(`nl80211`), or WSL2 + a supported USB adapter. Confirmed on an Intel AC 9260
(Windows report, 2026-12-28). This is why P0 is radio-gated on real hardware.

### P1 — Close the capture → crack loop

- **Deauthentication** (aireplay-ng) to force a 4-way handshake — gated on
  injection *and* on PMF not being required.
- **Active PMKID request** plus passive PMKID sniffing (hcxdumptool).
- **Cracker integration**: hand `.hc22000` to hashcat (mode 22000) and `.cap` to
  aircrack-ng; wordlist handling; a `skael crack` path.
- **Capture validation** (the planned quality meter): confirm a PMKID/handshake
  is complete and crackable before moving on.
- **Result store**: persist cracked keys and captures with SSID / BSSID / date /
  method, plus a `--cracked` view.

### P2 — Coverage & honesty refinements

- **WPS**: Pixie-Dust (pixiewps) and online PIN (reaver / bully), NULL-PIN, and
  lockout detection. A whole attack class Skael has no concept of yet.
- **WPA3 refinement**: Skael already treats `Wpa2Wpa3` (transition) as crackable
  and refuses only pure `Wpa3` — so the *planner logic is already right*. The
  gaps are (a) detecting transition vs WPA3-only from the beacon RSN element,
  (b) executing the WPA2 downgrade, and (c) Dragonblood/transition detection.
- **PMF / 802.11w awareness**: parse Protected Management Frames capability from
  beacons; when PMF is required, tell the user deauth won't work and offer only
  passive / PMKID paths. This is the honesty ethos, extended.
- **Ops**: session resume, target filters (BSSID / ESSID / channel), per-target
  timeout, MAC randomization, 5 GHz, and a `syscheck`-style dependency report
  (the capability probe is already half of this).

### P3 — Big expansions (each its own effort)

- **WEP suite** (replay / chopchop / fragment / hirte / caffe-latte + PTW/KoreK).
  Legacy and low prevalence — low priority despite being technically easy.
- **Evil twin / captive portal** (hostapd + dnsmasq + portal) — a different
  attack model and a large surface.
- **WPA-Enterprise / EAP** (eaphammer-style): evil twin against WPA2-Enterprise,
  capturing the MSCHAPv2 challenge/response as a crackable hash.
- **Wardriving extras**: GPS tagging, hidden-SSID decloaking, wpa-sec upload.

## Where the next verifiable work is

Most of P0/P1 needs a radio (a Linux box with a capable adapter) to test. Two
pieces can be built and unit-tested on any machine, extend the frame parser, and
sharpen the honesty story:

1. **Beacon / RSN parsing** — derive encryption, PMF requirement, and WPA3-only
   vs transition from a beacon. Feeds the scanner and the planner.
2. **Capture validation + result store** — pure logic over captured material.

## References

- wifite2 (maintained fork): <https://github.com/kimocoder/wifite2>
- aircrack-ng docs: <https://www.aircrack-ng.org/documentation.html>
- hcxdumptool / hcxtools: <https://github.com/ZerBea/hcxdumptool>
- reaver / bully / pixiewps (WPS): <https://www.kali.org/tools/bully/>
- Dragonblood (WPA3/SAE): <https://wpa3.mathyvanhoef.com/>
- eaphammer (WPA-Enterprise): <https://github.com/s0lst1c3/eaphammer>
