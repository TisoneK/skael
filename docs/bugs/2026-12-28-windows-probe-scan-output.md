# Bug report: Windows `probe`/`scan` stub output does not match the test plan

- **Date:** 2026-12-28
- **Commit tested:** `04df7b7`
- **Host:** Windows 11 Pro 10.0.26300, `x86_64-pc-windows-msvc`, Npcap 1.90
- **Source report:** [2026-12-28-DESKTOP-3LRR8MD.md](../testing/windows/reports/2026-12-28-DESKTOP-3LRR8MD.md)
- **Test cases:** T0.4 (`probe`), T0.5 (`scan`)
- **Severity:** Low — wording only; both commands exit 0, do not panic, and
  still report "not yet implemented".

## Summary

The Phase 0 stub commands work, but their printed text does not match the
`Expected (current)` blocks in
[`docs/testing/windows/TESTPLAN.md`](../testing/windows/TESTPLAN.md). The
mismatch is caused by the CLI printing the full `Display` form of
`CaptureError`, which adds a variant prefix on top of the inner message.

## Reproduction

Run from the repo root in PowerShell on Windows:

```powershell
cargo run -p skael -- probe
cargo run -p skael -- scan
```

### T0.4 — actual vs expected

Expected:

```
backend: npcap
probe: npcap probe not yet implemented
```

Actual:

```
backend: npcap
probe: backend unavailable on this platform: npcap probe not yet implemented
```

### T0.5 — actual vs expected

Expected:

```
scan: scan not yet implemented
```

Actual:

```
scan: backend error: scan not yet implemented
```

## Root cause

1. `packages/core/src/capture.rs` defines the error variants with prefixes:

   ```rust
   #[error("backend unavailable on this platform: {0}")]
   Unsupported(String),

   #[error("backend error: {0}")]
   Backend(String),
   ```

2. `packages/adapters/src/npcap.rs` returns those variants for the stubs:

   - `probe()` → `Err(CaptureError::Unsupported("npcap probe not yet implemented".into()))`
     — the `Unsupported` variant is also semantically odd here: Npcap *is*
     available on this platform; the operation is merely unimplemented.
   - `scan()` → `Err(CaptureError::Backend("scan not yet implemented".into()))`

3. `packages/cli/src/main.rs` prints the error with the outer `Display`:

   - `probe()` → `println!("probe: {e}")`
   - `scan()` → `println!("scan: {e}")`

   so the variant prefix and the command prefix are both emitted.

The same pattern exists in `packages/adapters/src/nl80211.rs` (`probe`, `scan`,
and `capture`), so Linux output would hit the same discrepancy once tested
against the equivalent runbook.

## Recommended fix

Add a dedicated variant for unimplemented stubs so the message is exact without
losing context on real errors:

```rust
// packages/core/src/capture.rs
#[error("{0}")]
NotImplemented(String),
```

Then return it from the stubs:

```rust
// packages/adapters/src/npcap.rs
fn probe(&self) -> Result<CapabilityReport, CaptureError> {
    Err(CaptureError::NotImplemented(
        "npcap probe not yet implemented".into(),
    ))
}

fn scan(&mut self) -> Result<Vec<Target>, CaptureError> {
    Err(CaptureError::NotImplemented(
        "scan not yet implemented".into(),
    ))
}
```

This yields:

```
backend: npcap
probe: npcap probe not yet implemented
```

and

```
scan: scan not yet implemented
```

which matches T0.4 and T0.5 exactly. Existing `Unsupported`/`Backend` prefixes
stay intact for genuine errors. Apply the same change to `nl80211.rs` for
consistency.

### Alternatives considered

- **Strip prefixes in the CLI** — match on `CaptureError::Unsupported(msg)` /
  `CaptureError::Backend(msg)` in `probe()`/`scan()` and print only `msg`. Works
  for these cases, but leaves the misleading `Unsupported` variant in the
  backend and makes the CLI replicate error formatting.
- **Change `Unsupported`/`Backend` `Display` to `{0}`** — minimal diff, but
  removes useful context from any future non-CLI consumer and makes real
  platform/backend errors less clear. Not recommended.
- **Update `TESTPLAN.md` to match current output** — only if the core team
  decides the current prefixed output is the intended contract; in that case
  T0.4/T0.5 would be reclassified as PASS documentation drift rather than a
  code fix. The `Unsupported` wording would still be misleading for an
  unimplemented Windows operation.

## What is missing / how to handle it

- No unit or integration test currently pins the CLI `probe`/`scan` output for
  the stub backends, which is why this drifted from the test plan. Adding a
  CLI-level snapshot/assertion (or at least checking the stub strings) would
  prevent a repeat.
- `capture()` in `npcap.rs` returns `CaptureError::Backend("npcap capture
  requires a Windows host")`; that message is confusing on Windows itself and
  may need the same NotImplemented treatment when Phase 1 lands.
- Phase 1 remains blocked on the Npcap capture loop; P1.1 found that
  `WlanHelper "Wi-Fi" mode/modes` reports only `managed` and the `npcap_wifi`
  service is Stopped/Disabled on this adapter/driver (Intel Wireless-AC 9260,
  driver 23.80.0.7). Before implementing capture, confirm whether Npcap was
  installed with raw 802.11 support and whether this adapter/driver can expose
  monitor mode; otherwise the Windows backend will remain capture-only and
  unable to scan/capture on this hardware.
