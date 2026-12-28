# Windows test runbook

You are running this on a **Windows machine** to test Skael's Windows build and
report back. Work top to bottom, record the real output of every step, and file
a report. Don't fix code here — your job is to observe and report; the core team
acts on what you find.

## What Skael can do on Windows today

**Most built-in Windows adapters give Skael nothing on the radio.** Intel's
Windows driver is managed-only by design — no monitor mode, so not even passive
capture (confirmed on an Intel Wireless-AC 9260: `WlanHelper` reports `managed`
only). At best, native Windows gives *passive capture* on the narrow set of
non-Intel adapters whose driver exposes a raw-802.11 device; injection (deauth,
clientless PMKID) is a WSL2 + Linux concern, never this host. Full capability
means Linux or WSL2 + a supported USB adapter — see
[`../../HARDWARE.md`](../../HARDWARE.md).

So the Windows build is really a **build / CLI / planner** target. Full radio
capture (PMKID / 4-way handshake over Npcap) is also **not implemented yet**:
the engine, parsers, planner and exports are done and testable, but the Npcap
device read is still a stub. So this runbook has two phases:

- **Phase 0 — available now:** build, unit tests, and the platform-independent
  engine (`probe`/`scan` report "not yet implemented"; `plan` works fully).
- **Phase 1 — pending the Npcap capture loop:** real scan and capture. Listed so
  the runbook is ready; mark every Phase 1 case `BLOCKED` until it lands.

## Prerequisites

- **Rust** (stable, MSVC toolchain): install from <https://rustup.rs>. The
  default `x86_64-pc-windows-msvc` target needs the **Visual Studio Build Tools**
  (the "Desktop development with C++" workload) for the linker.
- **Git**, to clone the repo and push your report back.
- For Phase 1 only: **[Npcap](https://npcap.com)** installed, and a Wi-Fi adapter
  whose driver exposes a raw-802.11 (`-wifi`) device. Record the adapter model
  and chipset either way.

## Running the suite

```powershell
git clone https://github.com/TisoneK/skael
cd skael
```

Then work through [`TESTPLAN.md`](TESTPLAN.md) in order, running each command in
**PowerShell** from the repo root and capturing its full output.

## Filing your report

1. Copy [`report-template.md`](report-template.md) to
   `docs/testing/windows/reports/YYYY-MM-DD-<hostname>.md` (today's date and this
   machine's hostname).
2. Fill in every section: environment, then one row per test case with its status
   (`PASS` / `FAIL` / `SKIP` / `BLOCKED`) and the actual output.
3. Put any produced files (e.g. a `.hc22000`) under
   `docs/testing/windows/reports/artifacts/` and reference them.
4. Commit on a branch named `report/windows-YYYY-MM-DD` and push, or hand the
   report file back — whichever the core team asked for. Do **not** push to
   `main`.

Report only what you observed. If a step behaves differently from its "Expected"
line, that's a finding — record the real output verbatim; don't make it pass.
