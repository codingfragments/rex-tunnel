# Changelog

## 0.1.0 - Unreleased

- Initial Rust implementation unifying the `rex-tunnel` CLI and the `launchd` tunnel supervisor (`rex-tunnel run <name>`) into a single binary.
- Full behavioral parity with the Fish + Bash 3.2 implementation: workspace & raw SSH tunnels, `ssh -G` config resolution, `ProxyCommand` pinning, progressive backoff with UniFi-safe defaults, error classification, atomic `.state` files, `inspect --json`, and centralized/per-tunnel logging.
- Drop-in compatibility with `~/.config/television/cable/rex-tunnel.toml` (`__list`, `__preview`, `__act`, and `ui` with Rex `pick.lua` popup support).
- Stable `mise` shim resolution in generated `launchd` plists and GitHub Releases workflow for `mise` (`github:codingfragments/rex-tunnel`).
