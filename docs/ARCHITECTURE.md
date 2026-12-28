# Skael architecture

## Goal

A lightweight, cross-platform wireless auditing tool. One Rust engine, one
native UI, backends that adapt to whatever the radio can actually do.

## Two-track plan

- **Track A (stopgap):** wrap the existing wifite2 engine in a nice UI for a
  fast working tool. Inherits Python weight and GPL — a bridge, not the goal.
- **Track B (this repo):** a ground-up Rust engine with a Tauri UI. Replaces
  Track A piece by piece. Not derived from wifite source → free licensing.

## Crates

- **`skael-core`** — backend-agnostic engine primitives:
  - `types` — `Target`, `Encryption` (with `handshake_crackable()`), `Handshake`.
  - `capture::CaptureBackend` — the trait every platform backend implements.
  - `capability::CapabilityReport` — result of probing an adapter; drives which
    actions are offered (`capture_only()` when monitor works but injection doesn't).
  - `scope::Scope` — the authorization allowlist gate for active attacks.
- **`skael-adapters`** — platform backends implementing `CaptureBackend`:
  - `nl80211` (Linux, full capability)
  - `npcap` (Windows, capture-only)
  - `wsl` (planned — Windows full capability via a bundled Linux engine)
- **`skael` (cli)** — the binary. `probe` first, then `scan`, then capture.
- **`ui`** — Tauri shell (Rust core + web frontend). Added once the engine is stable.

## Design principles

1. **Probe before offer.** Never present an attack the adapter can't perform.
   The capability probe is step zero of every run.
2. **Scope gate.** Active attacks require an explicit operator allowlist.
3. **PMKID-first.** Prefer clientless PMKID capture (no deauth) where possible —
   quieter, and it sidesteps the Windows injection wall for many targets.
4. **Offload cracking.** Export to hashcat mode 22000 (GPU, cross-platform)
   rather than reimplementing a cracker.
5. **Be honest about WPA3.** Surface SAE targets as not-crackable.

## Known hard constraints

- Stock phone and native-Windows chipsets do not inject. This is firmware, not
  software — the Linux backend (native or via WSL2 + a supported USB adapter)
  is the only full-capability path.
- WSL2's default kernel lacks the wireless stack; full Windows support will
  need a **prebuilt kernel + rootfs** shipped with the app, not a user kernel build.
