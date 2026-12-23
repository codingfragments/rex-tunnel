# Changelog

## 0.2.0

- Added `rex-tunnel init [--force] [--no-television]` to copy default `config.env`, SSH templates, and `~/.config/television/cable/rex-tunnel.toml` when absent/empty.
- Fixed Rex popup `Esc` cancellation (Lua empty table `{}` JSON) falling back to a duplicate inline `tv` instance.
- Updated Television source-cycle hint to `Ctrl-G`.

## 0.1.0

- Initial Rust implementation unifying the `rex-tunnel` CLI and the `launchd` tunnel supervisor (`rex-tunnel run <name>`) into a single binary.
- Full behavioral parity with the Fish + Bash 3.2 implementation: workspace & raw SSH tunnels, `ssh -G` config resolution, `ProxyCommand` pinning, progressive backoff with UniFi-safe defaults, error classification, atomic `.state` files, `inspect --json`, and centralized/per-tunnel logging.
- Drop-in compatibility with `~/.config/television/cable/rex-tunnel.toml` (`__list`, `__preview`, `__act`, and `ui` with Rex `pick.lua` popup support).
- Stable `mise` shim resolution in generated `launchd` plists and GitHub Releases workflow for `mise` (`github:codingfragments/rex-tunnel`).
