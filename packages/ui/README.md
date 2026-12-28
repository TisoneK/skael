# skael-ui (Tauri shell)

The cross-platform desktop UI for Skael — a Tauri app (Rust core + web
frontend) that drives `skael-core` / `skael-adapters`.

Chosen for weight: Tauri bundles are ~3–10 MB versus Electron's ~100 MB+, which
keeps the "lightweight" promise.

## Not initialized yet

This package is intentionally a placeholder. The engine (`skael-core`,
`skael-adapters`) stabilizes first; the UI is wired up afterward so it builds on
a settled trait surface. Initializing Tauri pulls a large dependency tree and a
system webview toolchain, so it is deferred until there is disk headroom.

When ready:

```bash
npm create tauri-app@latest   # from packages/ui, framework of choice
# then add skael-core / skael-adapters as the Rust-side dependencies
```
