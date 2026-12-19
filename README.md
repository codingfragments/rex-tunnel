# rex-tunnel

A single-binary Rust CLI and `launchd` supervisor for SSH Unix-socket tunnels to remote [Rex](https://github.com/superlogical/rex) servers.

Replaces the original Fish function + embedded Bash 3.2 runner with a fast, drop-in compatible binary while preserving all on-disk configuration/state formats and the `television` (`tv`) channel contract.

## Installation via `mise`

Add to `~/.config/mise/config.toml`:

```toml
[tools]
"github:codingfragments/rex-tunnel" = { version = "latest", minimum_release_age = "0s" }
```

Then run:

```fish
mise install
```

### Shell completions (Fish)

```fish
rex-tunnel completions fish > ~/.config/fish/completions/rex-tunnel.fish
```

## Usage

```fish
# Interactive television picker (opens in a Rex popup inside Rex, inline otherwise)
rex-tunnel
rex-tunnel ui [--inline] [--all]

# Install or refresh a workspace tunnel (~/.ssh/workspaces/<name>.config)
rex-tunnel install <workspace> [-v]

# Install or refresh a raw SSH tunnel (any ~/.ssh/config alias or user@host)
rex-tunnel install --raw <name> [destination] [--remote-socket PATH] [--remote-rex PATH] [-v]

# Inspect & manage tunnels
rex-tunnel list
rex-tunnel inspect <name> [--json]
rex-tunnel logs [name] [-f|--follow] [-n|--lines N] [--all]
rex-tunnel start <name> [--foreground [--verbose]]
rex-tunnel stop <name>
rex-tunnel delete <name>

# Run supervisor loop directly (invoked by launchd)
rex-tunnel run <name> [--verbose]
```

## Configuration & Files

- `~/.config/codingfragments/rex-tunnel/config.env` — global SSH, retry/backoff, logging, and optional `DEFAULT_IDENTITY_AGENT` settings (see `config/config.env.example`)
- `~/.config/codingfragments/rex-tunnel/ssh-workspace.conf.tmpl` and `ssh-raw.conf.tmpl` — optional template overrides (built-in defaults included)
- `~/.local/state/rex-tunnels/` — `<name>.{ssh_config,env,state,log,ssh-err,sock}` and `rex-tunnel.log`
- `~/Library/LaunchAgents/local.rex-tunnel.<name>.plist` — macOS `launchd` agents (`ProgramArguments` automatically resolves the stable `mise` shim when installed via `mise`, so `mise upgrade` takes effect without re-running `install`)

## Television (`tv`) Compatibility

Drop-in compatible with `~/.config/television/cable/rex-tunnel.toml` via the hidden internal subcommands:

- `rex-tunnel __list --installed | --all | --ssh-hosts` (plain 3-column TSV, honors `REX_TUNNEL_TV_ALL=1`)
- `rex-tunnel __preview inspect | log | config | central-log <spec>`
- `rex-tunnel __act <action> [args...]` (rebinds `/dev/tty` for interactive `execute` actions)

## Development

```fish
just check    # cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test
just build    # cargo build --release
```
