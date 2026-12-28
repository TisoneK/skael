# Skael

Cross-platform wireless auditing — a ground-up, lightweight rewrite of the
wifite workflow with a Rust engine and a native UI.

> **Not a fork.** Skael reimplements the wifite *workflow* (scan → capture →
> crack) from scratch. It is not derived from wifite's GPL source, so it is
> free to choose its own license.

## Authorized use only

Skael is for auditing networks you **own** or have **written authorization** to
test. Capturing handshakes or injecting frames against networks you do not
control is illegal in most jurisdictions. Active attacks are gated behind an
explicit scope allowlist (`skael-core::Scope`) — by default, Skael does nothing
active until you tell it which targets you are authorized to test.

## Why a rewrite

The hard part of this problem is never the orchestration logic — it is the
radio. A chipset either exposes **monitor mode** and **packet injection** or it
does not, and no amount of code changes that:

| Platform | Monitor | Injection | Path |
|----------|---------|-----------|------|
| Linux (native) | ✅ | ✅ | `nl80211` backend |
| Windows (native) | ✅ (Npcap) | ❌ | `npcap` backend — **capture-only** |
| Windows (full) | ✅ | ✅ | Linux engine via WSL2 + a supported USB adapter |
| Phone (stock) | ❌ | ❌ | not supported |

So Skael is **capability-aware**: it probes the adapter first and only offers
the attacks the hardware can actually perform.

> **WPA3 reality:** WPA3-SAE largely defeats offline handshake cracking. Skael
> flags WPA3 targets as not-crackable rather than pretending otherwise.

## Structure (`packages/` monorepo)

```
skael/
  packages/
    core/      skael-core       engine primitives (types, capture trait, scope, capability)
    adapters/  skael-adapters   platform capture backends (nl80211, npcap, …)
    cli/       skael            the `skael` binary
    ui/        (Tauri)          cross-platform desktop shell — set up later
  docs/
    ARCHITECTURE.md
```

## Status

Early scaffold. The trait surface, domain types, capability probe, and scope
gate are real and compile. The radio I/O in each backend is stubbed (`TODO`).

## Build

Prerequisites: the [Rust toolchain](https://rustup.rs) (`rustc` + `cargo`).

```bash
cargo build
cargo run -p skael -- probe
```

The `ui/` Tauri app is not wired into the Cargo workspace yet; it will be
initialized separately once the engine stabilizes.
