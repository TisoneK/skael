# The orchestrator

Skael is an **honest orchestrator**, not a from-scratch radio stack. The hard
90% of wireless auditing — monitor mode, injection, capture, cracking — is
already solved on Linux by mature, battle-tested tools. Reimplementing them in
Rust would be a huge effort competing where Skael is weakest. So Skael drives
them and keeps its value in the layer above:

- **the capability-aware planner** — only offer attacks the hardware *and* the
  toolchain can actually run;
- **the scope gate** — authorized targets only, empty by default;
- **validation and the capture store** — is this handshake actually crackable?
- **a clean, cross-platform UI** over a CLI that reads the same on every host.

That's the thesis wifite proved (it, too, is an orchestrator) — Skael's edge is
doing it *honestly*: never failing mid-attack, never pretending WPA3 is
crackable, always saying plainly why a step won't work.

## The tools Skael drives

| Step | Tool | Role |
|---|---|---|
| Monitor mode | `airmon-ng` | enable/disable monitor mode, kill interfering processes |
| Scan | `airodump-ng` | discover APs and clients → `Target`s |
| Capture | `hcxdumptool` + `hcxpcapngtool` | PMKID + 4-way handshake → hashcat 22000 |
| Deauth | `aireplay-ng` | force a reconnect (gated on injection **and** PMF) |
| Crack | `hashcat` (mode 22000) / `aircrack-ng` | recover the PSK |

## Architecture — the testable seam

Every external call goes through one trait:

```rust
pub trait CommandRunner {
    fn run(&self, program: &str, args: &[&str]) -> io::Result<CommandResult>;
}
```

- **`SystemRunner`** runs real commands via `std::process::Command`.
- **A fake runner** (in tests) returns canned output.

This is the key to the project's testing problem. Capture and injection need a
Linux box with a capable adapter to test for real — but the *logic* Skael owns
(building command lines, parsing tool output into domain types, deciding what
the toolchain can do) is **pure** and tested against faked output, with **no
tools installed and no Wi-Fi hardware**. Keep it that way: parsers and
command-builders are functions over strings; only the thin `run` call touches
the world.

## Status

- **Done:** toolchain discovery — `Orchestrator::dependencies()` probes which
  tools are installed, reads versions, and reports what the workflow can do.
  Exposed as `skael syscheck`. Fully fake-runner tested.
- **Next (in order):**
  1. **Monitor + scan** — `airmon-ng start`, then parse `airodump-ng` CSV into
     `Target`s (pure parser, fake-tested).
  2. **Capture** — build the `hcxdumptool` command, run it, convert with
     `hcxpcapngtool`, feed the existing `frame`/`store` logic.
  3. **Deauth** — `aireplay-ng`, gated by the planner (injection + PMF).
  4. **Crack** — invoke `hashcat -m 22000` / `aircrack-ng`, parse the result.

## Platform note

The orchestrator is the **Linux** path (native, or WSL2 — see
[`HARDWARE.md`](HARDWARE.md)). Native Windows lacks these tools and the radio
access to use them; the Windows story is to run this same workflow under WSL2
with a supported USB adapter. The raw `nl80211`/`npcap` backends remain as the
`CaptureBackend` stubs; the orchestrator supersedes them as the real path.
