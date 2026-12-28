# Skael architecture

Skael is a lightweight, cross-platform wireless auditing tool built around one
conviction: **the tool should know what the hardware can do, and never pretend
otherwise.** Everything below follows from that.

## The capability model

A wireless attack is only possible if the adapter supports it. Monitor mode lets
you see raw 802.11 frames; injection lets you send them. A chipset either exposes
these or it doesn't — no software changes that.

So capability is a first-class concept in Skael. Every run begins by probing the
adapter into a `CapabilityReport`, and every action is offered against what that
report says — not against what the user hoped for. An adapter that can capture
but not inject runs in capture-only mode, the user is told, and the deauth-based
flows simply aren't presented.

## Workspace

Skael is a Rust workspace, organized as one package per concern:

- **`skael-core`** — the engine, with no platform code: the domain types
  (`Target`, `Encryption`, `Handshake`), the `CaptureBackend` contract every
  platform implements, the `CapabilityReport` that drives what's offered, and the
  `Scope` authorization gate.
- **`skael-adapters`** — the platform backends: `nl80211` on Linux (full
  capability), `npcap` on Windows (capture-only), and a Windows full-capability
  path that runs the Linux engine over a supported USB adapter.
- **`skael`** — the command-line interface. `probe` first, then `scan`, then
  capture.
- **`skael-ui`** — the desktop app, a Tauri shell over the same engine. Chosen
  for weight: a Tauri bundle is a few megabytes where an Electron one is a hundred.

## Design principles

1. **Probe before you offer.** The capability probe is step zero of every run.
2. **Authorization is a gate, not a disclaimer.** Active attacks require an
   explicit allowlist of networks the operator is cleared to test. Empty by default.
3. **Prefer the quiet path.** Clientless PMKID capture is preferred over deauth
   wherever the target allows it.
4. **Don't reinvent the cracker.** Captures export to hashcat (mode 22000,
   GPU-accelerated).
5. **Tell the truth about WPA3.** SAE defeats offline handshake cracking; Skael
   surfaces that rather than hiding it.

## Hardware realities

These are the constraints the design is shaped around:

- **Phones and stock Windows adapters can't inject.** This is firmware, not
  software. Full capability on Windows comes from running the Linux engine over a
  supported USB adapter.
- **The Windows full-capability path ships its own Linux layer** — a prebuilt
  kernel and rootfs with the wireless stack and driver included, so users never
  compile anything.
- **Injection quality varies by chipset and kernel.** Skael verifies injection
  during the probe rather than assuming it.

## Prior art

Skael stands on the shoulders of the open wireless-security ecosystem —
aircrack-ng, hcxdumptool, and hashcat chief among them. It reimplements the
auditing *workflow* with a capability-first, cross-platform design of its own.
