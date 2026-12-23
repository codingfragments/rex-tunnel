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
rex-tunnel init
```

`rex-tunnel init` copies the starter `config.env` and SSH templates into `~/.config/codingfragments/rex-tunnel/` when that directory is missing or empty, and installs `~/.config/television/cable/rex-tunnel.toml` when absent (pass `--force` to overwrite or `--no-television` to skip the Television channel).

### Migrating from the legacy Fish + Bash installation

Because the original installation uses a Fish function (`rex-tunnel.fish`) that shadows `PATH` and launchd plists invoking `~/.local/bin/rex-tunnel <name>`, follow these steps after `mise install`:

```fish
# 1. Remove or disable the old Fish function so Fish and television resolve the Rust binary
rm -f ~/.config/fish/functions/rex-tunnel.fish
functions -e rex-tunnel

# 2. Verify Fish resolves the mise-installed binary
type -a rex-tunnel

# 3. Rewrite and reload existing launchd plists from `[~/.local/bin/rex-tunnel, <name>]`
#    to `[<stable-mise-shim>, run, <name>]`
rex-tunnel migrate

# 4. Update Fish completions and remove the obsolete Bash runner
rex-tunnel completions fish > ~/.config/fish/completions/rex-tunnel.fish
rm -f ~/.local/bin/rex-tunnel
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
rex-tunnel init [--force] [--no-television]
rex-tunnel migrate

# Run supervisor loop directly (invoked by launchd)
rex-tunnel run <name> [--verbose]
```

## Configuration & Files

- `~/.config/codingfragments/rex-tunnel/config.env` — global SSH, retry/backoff, logging, and optional `DEFAULT_IDENTITY_AGENT` settings (see `config/config.env.example`)
- `~/.config/codingfragments/rex-tunnel/ssh-workspace.conf.tmpl` and `ssh-raw.conf.tmpl` — optional template overrides (built-in defaults included)
- `~/.local/state/rex-tunnels/` — `<name>.{ssh_config,env,state,lock,log,ssh-err,sock}` and `rex-tunnel.log`
- `~/Library/LaunchAgents/local.rex-tunnel.<name>.plist` — macOS `launchd` agents (`ProgramArguments` resolves the stable `mise` shim when running from a `mise` install directory, so `mise upgrade` takes effect without re-running `install`)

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
