# skael-ui

The Skael desktop app — a native window over the Skael engine, built with Tauri.

One view of the airspace: the networks around you, what each one is giving up,
live capture progress, and a clear read on what your adapter can do. Small and
fast — a Tauri bundle is a few megabytes, not a hundred.

The app comes online once the capture backends land. It builds on the same
`skael-core` and `skael-adapters` crates as the command line, so the two never
drift apart.
