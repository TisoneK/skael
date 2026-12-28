# Windows test report

- **Date:** 2026-12-28
- **Tester / agent:** Buffy (Freebuff coding agent)
- **Skael commit:** `04df7b7`
- **Branch:** `main` at test time (report filed on `report/windows-2026-12-28`)

## Environment

| Field | Value |
|---|---|
| Windows version | Microsoft Windows 11 Pro, 10.0.26300 (build 26300.10251) |
| CPU / arch | Intel(R) Core(TM) i5-8365U CPU @ 1.60GHz / x64 (64-bit) |
| Rust toolchain | rustc 1.101.0 (4fe83d837 2026-12-22), host `x86_64-pc-windows-msvc`; cargo 1.101.0 (6b5fa4792 2026-12-16); rustfmt + clippy installed |
| Wi-Fi adapter (model) | Intel(R) Wireless-AC 9260 160MHz (network interface "Wi-Fi") |
| Adapter chipset | Intel Wireless-AC 9260 (`PCI\VEN_8086&DEV_2526&SUBSYS_00108086&REV_29`) |
| Adapter driver version | 23.80.0.7 (Intel) |
| Npcap version | 1.90 (installed during the run; `npcap` service Running, `npcap_wifi` service Stopped/Disabled) |

Environment notes:

- rustup was installed with `--no-modify-path` on this host, so
  `%USERPROFILE%\.cargo\bin` was prepended to `PATH` for the test commands.
- rustup's default host was set to `x86_64-pc-windows-msvc` so
  `rust-toolchain.toml` (`channel = "stable"`) resolves to the MSVC toolchain.
  Before that, the GNU toolchain failed with
  `error calling dlltool 'dlltool.exe': program not found`.
- `WlanHelper.exe "Wi-Fi" mode` and `WlanHelper.exe "Wi-Fi" modes` (Npcap 1.90)
  both report `managed` only; no `monitor` mode is advertised by this adapter.

## Results

| Case | Status | Notes |
|---|---|---|
| T0.1 Toolchain | PASS | rustc/cargo 1.101.0, MSVC host |
| T0.2 Build | PASS | `Finished` in 0.18s, exit 0 |
| T0.3 Unit tests | PASS | passed count: 47 |
| T0.4 probe | FAIL | Clean stub, exit 0, no panic — but output text differs from the Expected block (see F1) |
| T0.5 scan | FAIL | Clean stub, exit 0, no panic — but output text differs from the Expected block (see F2) |
| T0.6 Planner parity | PASS | All three planner outputs match the plan |
| T0.7 Lint & format | PASS | clippy `-D warnings` clean; fmt `--check` clean |
| P1.1 Npcap device | BLOCKED | Npcap 1.90 installed; adapter, chipset and driver recorded above; capture loop not yet implemented; WlanHelper reports `managed` only |
| P1.2 probe capability | BLOCKED | Npcap capture loop not implemented |
| P1.3 PMKID capture | BLOCKED | Npcap capture loop not implemented; no authorized test AP used |
| P1.4 4-way capture | BLOCKED | Npcap capture loop not implemented; no authorized test AP used |
| P1.5 Store + crack | BLOCKED | Depends on P1.3/P1.4 capture artifacts; hashcat not installed |

Status key: `PASS` / `FAIL` / `SKIP` / `BLOCKED`.

## Actual output

### T0.1
```
PS> rustc --version
rustc 1.101.0 (4fe83d837 2026-12-22)

[exit code: 0]

PS> cargo --version
cargo 1.101.0 (6b5fa4792 2026-12-16)

[exit code: 0]
```

### T0.2
```
PS> cargo build --workspace
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.18s

[exit code: 0]
```

### T0.3
```
PS> cargo test --workspace
   Compiling skael-core v0.0.1 (C:\Users\Lameck\Tisone\skael\packages\core)
   Compiling skael-adapters v0.0.1 (C:\Users\Lameck\Tisone\skael\packages\adapters)
   Compiling skael v0.0.1 (C:\Users\Lameck\Tisone\skael\packages\cli)
    Finished `test` profile [unoptimized + debuginfo] target(s) in 3.04s
     Running unittests src\main.rs (target\debug\build\skael/48d3ebe287823624\out\skael-48d3ebe287823624.exe)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src\lib.rs (target\debug\build\skael-adapters/06b7fad2d3f4a209\out\skael_adapters-06b7fad2d3f4a209.exe)

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

     Running unittests src\lib.rs (target\debug\build\skael-core/7af7d854aeb8034f\out\skael_core-7af7d854aeb8034f.exe)

running 47 tests
test beacon::tests::hidden_ssid_is_none ... ok
test beacon::tests::enterprise_is_8021x_without_psk ... ok
test beacon::tests::open_network ... ok
test beacon::tests::rejects_a_non_beacon_frame ... ok
test beacon::tests::pmf_capable_but_not_required ... ok
test beacon::tests::probe_response_also_parses ... ok
test beacon::tests::to_target_bridges_into_the_scan_model ... ok
test beacon::tests::reads_ssid_and_channel ... ok
test beacon::tests::transition_mode_has_psk_and_sae ... ok
test beacon::tests::wep_is_privacy_without_rsn_or_wpa ... ok
test beacon::tests::wpa1_vendor_element ... ok
test beacon::tests::wpa2_psk ... ok
test frame::tests::assembles_m1_m2_into_a_capture ... ok
test beacon::tests::wpa3_sae_requires_pmf ... ok
test frame::tests::extracts_pmkid_and_addresses ... ok
test frame::tests::mismatched_replay_counter_does_not_pair ... ok
test frame::tests::rejects_short_and_non_eapol_frames ... ok
test frame::tests::m2_without_m1_does_not_pair ... ok
test frame::tests::parsed_pmkid_exports_to_hc22000 ... ok
test frame::tests::strips_a_radiotap_header ... ok
test hashcat::tests::eapol_line_has_the_right_shape ... ok
test plan::tests::enterprise_is_refused_as_not_psk ... ok
test plan::tests::full_adapter_offers_everything ... ok
test plan::tests::capture_only_adapter_offers_only_passive ... ok
test plan::tests::no_monitor_mode_blocks_everything ... ok
test plan::tests::transition_mode_is_crackable ... ok
test plan::tests::open_network_is_blocked ... ok
test plan::tests::pmf_required_blocks_deauth_but_not_the_quiet_paths ... ok
test plan::tests::wpa3_is_refused_even_with_a_perfect_adapter ... ok
test hashcat::tests::pmkid_line_has_the_right_shape ... ok
test scope::tests::empty_scope_authorizes_nothing ... ok
test scope::tests::bssid_match_is_case_insensitive ... ok
test session::tests::captures_an_authorized_actionable_target ... ok
test session::tests::refuses_a_target_outside_scope ... ok
test session::tests::refuses_wpa3_even_when_authorized ... ok
test store::tests::a_stronger_capture_replaces_a_weaker_one ... ok
test store::tests::a_weaker_capture_does_not_displace_a_stronger_one ... ok
test store::tests::an_invalid_capture_is_rejected_and_not_stored ... ok
test store::tests::exports_one_hc22000_line_per_ap ... ok
test store::tests::stores_one_capture_per_ap ... ok
test types::tests::sorts_strongest_signal_first ... ok
test validate::tests::a_capture_without_an_essid_is_rejected ... ok
test validate::tests::an_authorized_pair_is_trustworthy ... ok
test validate::tests::an_eapol_capture_without_a_frame_is_rejected ... ok
test validate::tests::m1_m2_is_a_challenge_pair ... ok
test validate::tests::pmkid_is_the_cleanest_quality ... ok
test store::tests::round_trips_through_disk ... ok

test result: ok. 47 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.03s

   Doc-tests skael_adapters

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s

   Doc-tests skael_core

running 0 tests

test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s


[exit code: 0]
```

### T0.4
```
PS> cargo run -p skael -- probe
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.20s
     Running `target\debug\skael.exe probe`
backend: npcap
probe: backend unavailable on this platform: npcap probe not yet implemented

[exit code: 0]
```

### T0.5
```
PS> cargo run -p skael -- scan
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.18s
     Running `target\debug\skael.exe scan`
scan: backend error: scan not yet implemented

[exit code: 0]
```

### T0.6
```
PS> cargo run -p skael -- plan --encryption wpa2 --inject --clients 2
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.17s
     Running `target\debug\skael.exe plan --encryption wpa2 --inject --clients 2`
Target:  <hidden> [Wpa2], PMF Disabled, 2 client(s)
Adapter: monitor=true, injection=true

Available:
  • PMKID — clientless, no deauth
  • deauth → 4-way handshake
  • passive 4-way handshake capture

[exit code: 0]

PS> cargo run -p skael -- plan --encryption wpa2 --inject --clients 2 --pmf required
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.19s
     Running `target\debug\skael.exe plan --encryption wpa2 --inject --clients 2 --pmf required`
Target:  <hidden> [Wpa2], PMF Required, 2 client(s)
Adapter: monitor=true, injection=true

Available:
  • PMKID — clientless, no deauth
  • passive 4-way handshake capture
  ✗ deauth blocked — PMF (802.11w) protects management frames

[exit code: 0]

PS> cargo run -p skael -- plan --encryption wpa2 --inject --clients 3 --enterprise
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 0.21s
     Running `target\debug\skael.exe plan --encryption wpa2 --inject --clients 3 --enterprise`
Target:  <hidden> [Wpa2], PMF Disabled, 3 client(s)
Adapter: monitor=true, injection=true

No attack is possible.
  ✗ WPA-Enterprise (802.1X) — needs an EAP attack, not handshake capture

[exit code: 0]
```

### T0.7
```
PS> cargo clippy --workspace --all-targets -- -D warnings
    Checking windows-link v0.101.0
    Checking serde_core v1.0.230
    Checking zmij v1.0.23
    Checking memchr v2.8.4
    Checking itoa v1.0.19
    Checking once_cell_polyfill v1.70.2
    Checking anstyle v1.0.15
    Checking thiserror v2.0.27
    Checking windows-sys v0.101.0
    Checking utf8parse v0.2.2
    Checking is_terminal_polyfill v1.70.2
    Checking colorchoice v1.0.6
    Checking anstyle-parse v1.0.1
    Checking strsim v0.11.1
    Checking clap_lex v1.1.2
    Checking anyhow v1.0.105
    Checking anstyle-query v1.1.6
    Checking anstyle-wincon v3.0.12
    Checking anstream v1.0.1
    Checking clap_builder v4.6.10
    Checking serde_json v1.0.157
    Checking serde v1.0.230
    Checking skael-core v0.0.1 (C:\Users\Lameck\Tisone\skael\packages\core)
    Checking clap v4.6.10
    Checking skael-adapters v0.0.1 (C:\Users\Lameck\Tisone\skael\packages\adapters)
    Checking skael v0.0.1 (C:\Users\Lameck\Tisone\skael\packages\cli)
    Finished `dev` profile [unoptimized + debuginfo] target(s) in 13.47s

[exit code: 0]

PS> cargo fmt --all --check

[exit code: 0]
```

## Findings

1. **T0.4 — `probe` output text differs from the Expected block.** Ran
   `cargo run -p skael -- probe`; expected
   `probe: npcap probe not yet implemented`, actual
   `probe: backend unavailable on this platform: npcap probe not yet implemented`.
   It is a clean stub (no panic, exit 0), but the `CaptureError::Unsupported`
   display prefix is present where the test plan expects only the inner message.
2. **T0.5 — `scan` output text differs from the Expected block.** Ran
   `cargo run -p skael -- scan`; expected `scan: scan not yet implemented`,
   actual `scan: backend error: scan not yet implemented`. Again a clean stub
   (no panic, exit 0), but the `CaptureError::Backend` display prefix is present.
3. **P1.1 — adapter reports no monitor mode through Npcap 1.90.** With Npcap
   1.90 installed and the `npcap` service running, `WlanHelper.exe "Wi-Fi" mode`
   and `... modes` return only `managed`; the `npcap_wifi` service is
   Stopped/Disabled. The capture loop is not implemented yet, so this is
   recorded as hardware information, not a capture failure.

## Artifacts

None. Phase 0 produced no capture artifacts; Phase 1 was not run because the
Npcap capture loop is not implemented yet and no authorized test AP was used.
