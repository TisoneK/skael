# Changelog

All notable changes to Skael are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Engine core (`skael-core`): domain types, the `CaptureBackend` contract, the
  adapter capability model, and the `Scope` authorization gate.
- Attack planner: decides what's possible against a target from the adapter's
  real capabilities and the network's encryption — and refuses WPA3.
- hashcat 22000 (`.hc22000`) export for PMKID and EAPOL captures.
- Capture session that enforces scope and capability before it acts.
- `skael plan`: evaluate the planner against a described target and adapter,
  no radio required.
- 802.11 / EAPOL-Key frame parser that lifts a PMKID (RSN KDE) from a captured
  message 1 — shared by every capture backend, with radiotap handling.
- 4-way handshake assembler: pairs EAPOL message 1 (ANONCE) with message 2
  (MIC + crackable frame) on the replay counter and emits a `WPA*02` capture.
- Beacon / probe-response parser that reads SSID, channel, encryption
  (Open / WEP / WPA / WPA2 / WPA3 / transition) and Protected Management Frames
  (802.11w) from the RSN element, and detects 802.1X (enterprise) networks.
- Planner now refuses a deauth attack when the AP requires PMF, and still offers
  the clientless PMKID and passive-handshake paths.
- Planner refuses WPA-Enterprise (802.1X) targets as not PSK-crackable, instead
  of treating them like a crackable WPA2-PSK network.
- Capture validation: reports a capture's quality (PMKID, authorized, or weaker
  M1+M2 "challenge" pair) and rejects one with no ESSID or key frame.
- Capture store: keeps the best capture per access point (a weaker one never
  displaces a stronger), persists to/from JSON, and exports a combined hc22000
  file for hashcat.
- `strongest_first` orders scan results by signal; the `scan` command uses it.
- Windows test runbook under `docs/testing/windows/` for agents to run the build
  and report results back into the repo.
- `docs/HARDWARE.md`: adapter and platform capability matrix — which OS/adapter
  combinations give monitor capture and injection, recommended chipsets, and why
  native Windows (Intel) reports "managed only."
- Platform backends (`skael-adapters`): `nl80211` (Linux) and `npcap` (Windows)
  foundations.
- `skael` command line with a `probe` command that reports adapter capability.

- Honest orchestrator foundation (`skael-adapters::orchestrator`): Skael drives
  the proven tools (`hcxdumptool`, the `aircrack-ng` suite, `hashcat`) instead
  of reimplementing the radio stack. A `CommandRunner` seam (real `SystemRunner`
  + a test fake) keeps all command-building and output-parsing logic unit-tested
  without the tools installed or any Wi-Fi hardware. First capability: toolchain
  discovery — `Orchestrator::dependencies()` reports which tools are present,
  their versions, and what the workflow can do. See `docs/ORCHESTRATOR.md`.
- `skael syscheck`: prints the installed toolchain and the workflow it enables.
- Orchestrator workflow over the proven tools, each step a tested argv builder +
  output parser behind the `CommandRunner` seam:
  - **Monitor mode** via `airmon-ng` (`start_monitor`/`stop_monitor`/`check_kill`),
    parsing the created monitor interface from airmon-ng's output.
  - **Scan** via `airodump-ng`: `parse_airodump_csv` reads the CSV dump into
    `Target`s — encryption (incl. WPA2/WPA3 transition and enterprise), channel,
    band, signal, and per-AP client counts.
  - **Capture** via `hcxdumptool` → `hcxpcapngtool`, reporting PMKID and
    EAPOL-pair counts (`CaptureSummary`).
  - **Deauth** via `aireplay-ng`, gated exactly like the planner — refused
    without injection or when the AP requires PMF, before a frame is sent.
  - **Crack** via `hashcat -m 22000` (preferred) or `aircrack-ng`, parsing the
    recovered passphrase.
- CLI commands driving the orchestrator: `skael monitor <iface>` (start/`--stop`
  monitor mode), `skael scan <iface>`, `skael capture`, `skael deauth`
  (`--inject` / `--pmf`, honestly gated), and `skael crack`. `skael scan` no
  longer hits the stub backend.

### Fixed
- Stub backends now return `CaptureError::NotImplemented` (prints the bare
  message) instead of `Unsupported` / `Backend`, which wrongly prefixed the
  `probe`/`scan` stub output with "backend unavailable on this platform" —
  misleading, since Npcap *is* available on Windows, the op is just
  unimplemented. Found by the 2026-12-28 Windows test run (T0.4 / T0.5). Added
  a regression test pinning the stub message.
