# Changelog

All notable changes to Skael are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project aims to
follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- Engine core (`skael-core`): domain types, the `CaptureBackend` contract, the
  adapter capability model, and the `Scope` authorization gate.
- Platform backends (`skael-adapters`): `nl80211` (Linux) and `npcap` (Windows)
  foundations.
- `skael` command line with a `probe` command that reports adapter capability.
