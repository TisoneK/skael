# Contributing to Skael

Thanks for your interest in Skael.

## Ground rules

Skael is a tool for auditing wireless networks you own or are explicitly
authorized to test. Contributions whose purpose is to attack third parties,
evade detection, or weaken Skael's safety model — the authorization gate and the
capability honesty — will not be accepted.

## Development

Skael is a Rust workspace managed with Cargo.

```bash
cargo build                    # build everything
cargo test                     # run the test suite
cargo fmt                      # format
cargo clippy                   # lint
cargo run -p skael -- probe    # try the CLI
```

The workspace is one package per concern, under `packages/`: `core` (the
engine), `adapters` (platform backends), `cli`, and `ui`. Engine logic belongs
in `skael-core`; anything that touches a specific OS, driver, or chipset belongs
in `skael-adapters`.

## Pull requests

- Keep `cargo fmt` and `cargo clippy` clean — CI enforces both.
- Add tests for engine behavior.
- Keep each PR to one focused change.
