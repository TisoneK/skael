# Skael

**Wi-Fi auditing that's honest about what your hardware can actually do.**

Skael finds the networks around you, captures what they leak, and gets it ready
for your cracker — and it refuses to waste your time. Before it offers a single
attack, it checks what your adapter is really capable of and tells you plainly.
No silent failures. No chasing a handshake your radio was never going to catch.

> 🚧 **Early development** — the engine and the safety model are in place;
> the capture backends are landing next.

## What makes Skael different

- **It probes first.** Skael reads your adapter's real capabilities up front. If
  the hardware can't inject, it says so and switches to capture-only — instead of
  failing halfway through an attack with a cryptic error.
- **It's honest about WPA3.** A WPA3 network won't fall to handshake capture, and
  Skael tells you that before you try, not after.
- **It's authorized by design.** Active attacks stay disabled until you list the
  networks you're cleared to test. Skael is for your own networks and engagements
  you have permission for.
- **It's light.** One small Rust binary and a native desktop app — the same
  engine on Linux and Windows, no heavyweight runtime.

## Where you get what

Wireless auditing is bounded by what the radio allows, not by software. Skael is
upfront about it:

| Platform | Monitor | Injection | What you can do |
|----------|:-------:|:---------:|-----------------|
| Linux | ✅ | ✅ | Everything |
| Windows | ✅ | — | Capture-only |
| Windows + supported USB adapter | ✅ | ✅ | Everything |

## Status

**Working today:** the capability model, the authorization gate, WPA3 detection,
and the command-line core — all under test.

**Landing next:** live adapter probing on Linux, handshake and PMKID capture,
hashcat export, and the desktop app.

## Building from source

Skael is a Rust workspace. You'll need the [Rust toolchain](https://rustup.rs).

```bash
cargo build
cargo run -p skael -- probe
```

See what Skael would do against a target — no adapter required:

```bash
cargo run -p skael -- plan --encryption wpa2 --inject --clients 2
```

## Project

- [Architecture](docs/ARCHITECTURE.md) — how Skael is built, and why
- [Contributing](CONTRIBUTING.md)
- [Security & responsible use](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

MIT © 2026 Tisone Kironget
