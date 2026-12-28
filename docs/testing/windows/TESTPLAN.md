# Windows test plan

Run each case from the repo root in PowerShell. For every case record: the exact
command, the **full actual output**, and a status (`PASS` / `FAIL` / `SKIP` /
`BLOCKED`). "Expected" describes the current build; if reality differs, mark
`FAIL` and paste what you actually saw.

---

## Phase 0 — available now

### T0.1 — Toolchain present
```powershell
rustc --version
cargo --version
```
**Expected:** both print a version (stable, `...-msvc`). Record the versions.

### T0.2 — Workspace builds
```powershell
cargo build --workspace
```
**Expected:** finishes with `Finished` and no errors. (If the linker fails, the
Visual Studio C++ Build Tools are missing — record that as the finding.)

### T0.3 — Unit tests pass
```powershell
cargo test --workspace
```
**Expected:** all tests pass, `0 failed`. Record the total passed count (the core
team expects the same count as on macOS/Linux CI — a mismatch is a finding).

### T0.4 — `probe` runs cleanly (stub)
```powershell
cargo run -p skael -- probe
```
**Expected (current):**
```
backend: npcap
probe: npcap probe not yet implemented
```
It must **not panic or crash** — a clean "not yet implemented" line is a pass at
this stage. Record the exact text.

### T0.5 — `scan` runs cleanly (stub)
```powershell
cargo run -p skael -- scan
```
**Expected (current):**
```
scan: scan not yet implemented
```
Again: a clean message, no panic, is a pass.

### T0.6 — Planner parity (platform-independent engine)
The planner must behave **identically to every other platform**. Run all three:
```powershell
cargo run -p skael -- plan --encryption wpa2 --inject --clients 2
cargo run -p skael -- plan --encryption wpa2 --inject --clients 2 --pmf required
cargo run -p skael -- plan --encryption wpa2 --inject --clients 3 --enterprise
```
**Expected:**
- First: offers PMKID, deauth→handshake, and passive handshake.
- Second (`--pmf required`): PMKID and passive only; deauth is blocked with the
  PMF (802.11w) reason.
- Third (`--enterprise`): "No attack is possible" — WPA-Enterprise (802.1X) is
  refused as not handshake-crackable.

Paste all three outputs. Any difference from this is a finding.

### T0.7 — Lint & format (optional but useful)
```powershell
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all --check
```
**Expected:** both succeed with no output/errors.

---

## Phase 1 — pending the Npcap capture loop (mark BLOCKED until it lands)

These need the Npcap `-wifi` device read, which isn't implemented yet. Leave them
`BLOCKED` and note your adapter details so we know what hardware is waiting.

### P1.1 — Npcap + raw-802.11 device
Confirm Npcap is installed and the adapter exposes a monitor/`-wifi` device.
Record: adapter model, chipset, driver version, Npcap version. Also run
`WlanHelper.exe "Wi-Fi" modes` and record what it lists.

**If it reports `managed` only** (expected on Intel and most built-in adapters —
see [`../../HARDWARE.md`](../../HARDWARE.md)), that is an adapter/driver limit,
**not** a Skael or Npcap failure: record it as hardware info and mark
P1.1–P1.5 `BLOCKED`. Native Windows will not capture on that adapter; a
supported USB adapter (or Linux / WSL2) is required.

### P1.2 — `probe` reports real capability
**Expected (future):** `backend: npcap`, an adapter name, `monitor: true`,
`injection: false`, and a "capture-only" line.

### P1.3 — Capture a PMKID → hc22000
Against an **authorized test AP you own**, capture a PMKID and export it.
**Expected:** a valid `WPA*01*...` line; attach the `.hc22000` file.

### P1.4 — Capture a 4-way handshake → hc22000
Passively (native Windows can't deauth) capture an M1+M2 pair.
**Expected:** a valid `WPA*02*...` line; attach the file. Note the message-pair
quality (M1+M2 is the weaker "challenge" pair — expected on a passive capture).

### P1.5 — Store round-trip + crack
Confirm the capture store saves/loads, and (if hashcat is present) that
`hashcat -m 22000 <file> <wordlist>` accepts the exported file.
**Expected:** store JSON round-trips; hashcat parses the hash without format
errors (cracking success depends on the wordlist — note either way).

---

## Authorization

Phase 1 transmits/captures on real networks. Only run it against access points
**you own or are explicitly authorized to test.** If you don't have an
authorized AP, mark P1.3/P1.4 `BLOCKED` with that reason — do not test against a
network you don't control.
