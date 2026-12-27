mod cli;
mod commands;
mod config;
mod launchd;
mod logging;
mod paths;
mod runner;
mod ssh;
mod state;
mod tv;

use std::io::{self, IsTerminal};
use std::process::ExitCode;

use clap::{CommandFactory, Parser};

use crate::cli::{Cli, Commands};
use crate::commands::install::InstallOpts;
use crate::config::is_television_enabled;
use crate::paths::{find_in_path, Paths};

fn main() -> ExitCode {
    let cli = Cli::parse();
    let paths = Paths::from_env();

    // Restore standard Unix SIGPIPE termination for short-lived CLI commands
    // (e.g. piped to `head` or closed early by `television`), while keeping
    // SIGPIPE ignored in every supervisor entrypoint (`run` and `start --foreground`).
    let is_supervisor = matches!(
        cli.command,
        Some(Commands::Run { .. })
            | Some(Commands::Start {
                foreground: true,
                ..
            })
    );
    if !is_supervisor {
        // SAFETY: restoring default SIGPIPE disposition at process startup.
        unsafe {
            libc::signal(libc::SIGPIPE, libc::SIG_DFL);
        }
    }

    let result = match cli.command {
        None => {
            if io::stdin().is_terminal()
                && io::stdout().is_terminal()
                && find_in_path("tv").is_some()
                && is_television_enabled()
            {
                commands::ui::run(&paths, false, false)
            } else {
                let mut cmd = Cli::command();
                let _ = cmd.print_help();
                println!();
                return ExitCode::FAILURE;
            }
        }
        Some(Commands::Ui { inline, all }) => commands::ui::run(&paths, inline, all),
        Some(Commands::Install {
            raw,
            verbose,
            remote_socket,
            remote_rex,
            name,
            destination,
        }) => commands::install::run(
            &paths,
            InstallOpts {
                name,
                destination,
                raw,
                verbose,
                remote_socket,
                remote_rex,
            },
        ),
        Some(Commands::List) => commands::list::run(&paths),
        Some(Commands::Stop { name }) => commands::lifecycle::stop(&paths, &name),
        Some(Commands::Delete { name }) => commands::lifecycle::delete(&paths, &name),
        Some(Commands::Start {
            foreground,
            verbose,
            name,
        }) => commands::lifecycle::start(&paths, &name, foreground, verbose),
        Some(Commands::Inspect { json, name }) => commands::inspect::run(&paths, &name, json),
        Some(Commands::Logs {
            follow,
            lines,
            all,
            name,
        }) => commands::logs::run(&paths, name.as_deref(), follow, lines, all),
        Some(Commands::Run { verbose, name }) => runner::run_tunnel(&paths, &name, verbose),
        Some(Commands::Init {
            force,
            no_television,
        }) => commands::init::run(&paths, force, no_television),
        Some(Commands::Migrate) => commands::lifecycle::migrate(&paths),
        Some(Commands::Completions { shell }) => {
            cli::print_completions(shell);
            Ok(())
        }
        Some(Commands::InternalList {
            installed,
            all,
            ssh_hosts,
        }) => tv::internal_list(&paths, installed, all, ssh_hosts),
        Some(Commands::InternalPreview { mode, spec }) => {
            tv::internal_preview(&paths, &mode, &spec)
        }
        Some(Commands::InternalAct { action, args }) => tv::internal_act(&paths, &action, &args),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let msg = format!("{err:#}");
            if !msg.is_empty() {
                eprintln!("{msg}");
            }
            ExitCode::FAILURE
        }
    }
}
