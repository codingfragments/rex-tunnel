use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::Shell;

#[derive(Debug, Parser)]
#[command(
    name = "rex-tunnel",
    version,
    about = "Manage launchd-supervised SSH tunnels to remote Rex servers",
    after_help = "\
FILES:
  ~/.config/codingfragments/rex-tunnel/              config.env and ssh-*.conf.tmpl templates
  ~/.local/state/rex-tunnels/                        sockets, ssh configs, settings, state, logs
  ~/.local/state/rex-tunnels/rex-tunnel.log          centralized activity log (CENTRAL_LOG_FILE)
  ~/Library/LaunchAgents/local.rex-tunnel.<name>.plist"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Interactive television (tv) picker (rex popup when in rex)
    Ui {
        /// Run tv inline instead of a rex popup
        #[arg(long)]
        inline: bool,
        /// Open on All (+ available workspaces) source
        #[arg(short = 'a', long)]
        all: bool,
    },

    /// Install or update a tunnel + launchd agent
    Install {
        /// Tunnel to any ssh destination, not a workspace
        #[arg(short = 'r', long)]
        raw: bool,
        /// Show what install resolves, generates and runs
        #[arg(short = 'v', long)]
        verbose: bool,
        /// Remote rex server socket path (skip detection)
        #[arg(long = "remote-socket", value_name = "PATH")]
        remote_socket: Option<String>,
        /// Remote rex binary path
        #[arg(long = "remote-rex", value_name = "PATH")]
        remote_rex: Option<String>,
        /// Tunnel or workspace name
        name: String,
        /// SSH destination (with --raw; defaults to <name>)
        destination: Option<String>,
    },

    /// List installed tunnels and their status
    List,

    /// Stop a tunnel (unload agent, keep files)
    Stop {
        /// Installed tunnel name
        name: String,
    },

    /// Stop and remove a tunnel and all its files
    Delete {
        /// Installed tunnel name
        name: String,
    },

    /// Start a stopped tunnel in the background (or --foreground to debug)
    Start {
        /// Run in the foreground for debugging
        #[arg(short = 'f', long)]
        foreground: bool,
        /// With --foreground: show ssh -v output
        #[arg(short = 'v', long)]
        verbose: bool,
        /// Installed tunnel name
        name: String,
    },

    /// Show settings, socket, status and last update for a tunnel
    Inspect {
        /// Output JSON
        #[arg(short = 'j', long)]
        json: bool,
        /// Installed tunnel name
        name: String,
    },

    /// Show or follow centralized or per-tunnel logs
    Logs {
        /// Follow log output live
        #[arg(short = 'f', long)]
        follow: bool,
        /// Number of lines to show (default 50)
        #[arg(short = 'n', long, value_name = "N")]
        lines: Option<u64>,
        /// Show full log from the beginning
        #[arg(short = 'a', long)]
        all: bool,
        /// Optional tunnel name (omit for centralized activity log)
        name: Option<String>,
    },

    /// Run the SSH tunnel supervisor loop (invoked by launchd)
    Run {
        /// Show ssh -v output live
        #[arg(short = 'v', long)]
        verbose: bool,
        /// Tunnel name
        name: String,
    },

    /// Initialize default config.env, SSH templates, and Television channel when absent
    Init {
        /// Overwrite existing config files and Television channel
        #[arg(short = 'f', long)]
        force: bool,
        /// Skip writing ~/.config/television/cable/rex-tunnel.toml
        #[arg(long = "no-television")]
        no_television: bool,
    },

    /// Migrate legacy Fish/Bash launchd plists to the unified Rust binary
    Migrate,

    /// Print shell completion script
    Completions {
        /// Target shell (fish, zsh, bash, ...)
        shell: Shell,
    },

    /// Internal television source listing (hidden)
    #[command(name = "__list", hide = true)]
    InternalList {
        #[arg(long)]
        installed: bool,
        #[arg(long)]
        all: bool,
        #[arg(long = "ssh-hosts")]
        ssh_hosts: bool,
    },

    /// Internal television preview renderer (hidden)
    #[command(name = "__preview", hide = true)]
    InternalPreview {
        mode: String,
        #[arg(default_value = "")]
        spec: String,
    },

    /// Internal television action dispatcher (hidden)
    #[command(name = "__act", hide = true)]
    InternalAct {
        action: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
}

/// Emit shell completions; for Fish, emit rich dynamic completions matching the original script.
pub fn print_completions(shell: Shell) {
    if matches!(shell, Shell::Fish) {
        print!("{}", FISH_COMPLETIONS);
    } else {
        let mut cmd = Cli::command();
        clap_complete::generate(shell, &mut cmd, "rex-tunnel", &mut std::io::stdout());
    }
}

const FISH_COMPLETIONS: &str = r#"function __rex_tunnel_workspaces -d "list workspace names usable for rex-tunnel install"
    for f in ~/.ssh/workspaces/*.config
        test -f $f; or continue
        set -l base (basename $f)
        string match -qr '^00-' -- "$base"; and continue
        string replace -r '\.config$' '' -- "$base"
    end
end

function __rex_tunnel_install_raw -d "true while completing an install --raw command"
    set -l tokens (commandline -opc)
    contains -- install $tokens; or return 1
    contains -- --raw $tokens; or contains -- -r $tokens
end

function __rex_tunnel_installed -d "list workspaces with an installed rex-tunnel agent"
    for f in ~/Library/LaunchAgents/local.rex-tunnel.*.plist
        test -f $f; or continue
        string replace -r '^local\.rex-tunnel\.(.*)\.plist$' '$1' (basename $f)
    end
end

complete -c rex-tunnel -f
complete -c rex-tunnel -n __fish_is_first_token -a ui -d 'interactive television (tv) picker'
complete -c rex-tunnel -n __fish_is_first_token -a install -d 'install or update a tunnel'
complete -c rex-tunnel -n __fish_is_first_token -a list -d 'list installed tunnels'
complete -c rex-tunnel -n __fish_is_first_token -a stop -d 'stop a tunnel'
complete -c rex-tunnel -n __fish_is_first_token -a delete -d 'remove a tunnel and its files'
complete -c rex-tunnel -n __fish_is_first_token -a start -d 'start a stopped tunnel in the background'
complete -c rex-tunnel -n __fish_is_first_token -a inspect -d 'show settings, socket, status and last update'
complete -c rex-tunnel -n __fish_is_first_token -a logs -d 'show or follow centralized or per-tunnel logs'
complete -c rex-tunnel -n __fish_is_first_token -a run -d 'run tunnel supervisor (launchd entrypoint)'
complete -c rex-tunnel -n __fish_is_first_token -a init -d 'initialize default config, templates, and television channel'
complete -c rex-tunnel -n __fish_is_first_token -a migrate -d 'migrate legacy Bash launchd plists to Rust'
complete -c rex-tunnel -n __fish_is_first_token -a completions -d 'print shell completion script'
complete -c rex-tunnel -n __fish_is_first_token -a help -d 'show help'
complete -c rex-tunnel -n '__fish_seen_subcommand_from install; and not __rex_tunnel_install_raw' -a '(__rex_tunnel_workspaces)' -d workspace
complete -c rex-tunnel -n '__fish_seen_subcommand_from install' -s r -l raw -d 'tunnel to any ssh destination, not a workspace'
complete -c rex-tunnel -n __rex_tunnel_install_raw -a '(__fish_print_hostnames)' -d 'ssh destination'
complete -c rex-tunnel -n __rex_tunnel_install_raw -a '(__rex_tunnel_installed)' -d 'installed tunnel (refresh)'
complete -c rex-tunnel -n __rex_tunnel_install_raw -l remote-socket -r -d 'remote rex server socket path (skip detection)'
complete -c rex-tunnel -n __rex_tunnel_install_raw -l remote-rex -r -d 'remote rex binary path'
complete -c rex-tunnel -n '__fish_seen_subcommand_from stop delete start inspect logs run' -a '(__rex_tunnel_installed)' -d 'installed tunnel'
complete -c rex-tunnel -n '__fish_seen_subcommand_from inspect' -s j -l json -d 'output JSON'
complete -c rex-tunnel -n '__fish_seen_subcommand_from logs' -s f -l follow -d 'follow log output live'
complete -c rex-tunnel -n '__fish_seen_subcommand_from logs' -s n -l lines -r -d 'number of lines to show (default 50)'
complete -c rex-tunnel -n '__fish_seen_subcommand_from logs' -s a -l all -d 'show full log from the beginning'
complete -c rex-tunnel -n '__fish_seen_subcommand_from start' -s f -l foreground -d 'run in the foreground for debugging'
complete -c rex-tunnel -n '__fish_seen_subcommand_from install' -s v -l verbose -d 'show what install resolves, generates and runs'
complete -c rex-tunnel -n '__fish_seen_subcommand_from ui' -l inline -d 'run tv inline instead of a rex popup'
complete -c rex-tunnel -n '__fish_seen_subcommand_from ui' -s a -l all -d 'open on All (+ available workspaces) source'
complete -c rex-tunnel -n '__fish_seen_subcommand_from start run' -s v -l verbose -d 'show ssh -v output'
complete -c rex-tunnel -n '__fish_seen_subcommand_from init' -s f -l force -d 'overwrite existing default files'
complete -c rex-tunnel -n '__fish_seen_subcommand_from init' -l no-television -d 'skip writing television channel config'
complete -c rex-tunnel -n '__fish_seen_subcommand_from completions' -a 'fish zsh bash' -d shell
"#;
