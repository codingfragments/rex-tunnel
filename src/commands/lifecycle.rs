use std::fs;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::config::{Config, LogLevel};
use crate::launchd::{self, BootoutOutcome};
use crate::logging::{log_central, now_iso};
use crate::paths::{is_valid_tunnel_name, Paths};
use crate::runner;
use crate::state::TunnelState;

fn ensure_valid_name(ws: &str) -> Result<()> {
    if ws.is_empty() || !is_valid_tunnel_name(ws) {
        bail!("rex-tunnel: invalid name '{ws}' (letters, digits, '.', '_', '-')");
    }
    Ok(())
}

/// True only for exact state temp files created for `ws`:
/// `<ws>.state.tmp` or `<ws>.state.tmp.<numeric-pid>` (fixes C6).
fn is_tunnel_state_tmp_file(fname: &str, ws: &str) -> bool {
    let exact = format!("{ws}.state.tmp");
    if fname == exact {
        return true;
    }
    let prefix = format!("{ws}.state.tmp.");
    if let Some(rest) = fname.strip_prefix(&prefix) {
        return !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit());
    }
    false
}

pub fn stop(paths: &Paths, ws: &str) -> Result<()> {
    ensure_valid_name(ws)?;
    let plist = paths.plist_file(ws);
    if !plist.is_file() {
        bail!("rex-tunnel: no tunnel installed for '{ws}'");
    }

    let label = paths.plist_label(ws);
    let outcome = launchd::bootout(&label, &plist)?;
    launchd::wait_for_runner_exit(&paths.lock_file(ws), Duration::from_secs(3));

    match outcome {
        BootoutOutcome::Stopped => println!("stopped {label}"),
        BootoutOutcome::NotLoaded => println!("{label} was not running (files kept)"),
    }

    let _ = fs::remove_file(paths.sock_file(ws));

    let state_file = paths.state_file(ws);
    if let Some(prev) = TunnelState::load(&state_file) {
        let updated = TunnelState {
            state: "stopped".to_string(),
            pid: String::new(),
            updated_at: now_iso(),
            connected_at: String::new(),
            last_connected_at: prev.last_connected_at,
            error_class: prev.error_class,
            last_error: prev.last_error,
            attempts: "0".to_string(),
            class_attempts: "0".to_string(),
            max_attempts: "0".to_string(),
            backoff_sec: "0".to_string(),
            next_retry_at: String::new(),
        };
        updated
            .write_atomic(&state_file)
            .with_context(|| format!("failed to update state file {}", state_file.display()))?;
    }

    let cfg = Config::load(paths);
    log_central(&cfg, LogLevel::Info, ws, "cli: stop");
    println!("start again with: rex-tunnel start {ws}");
    Ok(())
}

pub fn delete(paths: &Paths, ws: &str) -> Result<()> {
    ensure_valid_name(ws)?;
    let plist = paths.plist_file(ws);
    let ssh_cfg = paths.ssh_config(ws);
    if !plist.is_file() && !ssh_cfg.is_file() {
        bail!("rex-tunnel: nothing installed for '{ws}'");
    }

    let label = paths.plist_label(ws);
    if plist.is_file() {
        // Refuse to delete files while launchd still reports the agent running/loaded (C5).
        launchd::bootout(&label, &plist)?;
        launchd::wait_for_runner_exit(&paths.lock_file(ws), Duration::from_secs(3));
    }

    for f in [
        plist,
        ssh_cfg,
        paths.sock_file(ws),
        paths.log_file(ws),
        paths.ssh_err_file(ws),
        paths.env_file(ws),
        paths.state_file(ws),
        paths.lock_file(ws),
    ] {
        let _ = fs::remove_file(f);
    }

    // Remove only exact atomic state temp files for `ws` (never prefix-matching another tunnel).
    if let Ok(entries) = fs::read_dir(&paths.state_dir) {
        for entry in entries.flatten() {
            if let Some(fname) = entry.file_name().to_str() {
                if is_tunnel_state_tmp_file(fname, ws) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }

    let cfg = Config::load(paths);
    log_central(&cfg, LogLevel::Info, ws, "cli: delete");
    println!("deleted tunnel for '{ws}'");
    Ok(())
}

pub fn start(paths: &Paths, ws: &str, foreground: bool, verbose: bool) -> Result<()> {
    ensure_valid_name(ws)?;
    if verbose && !foreground {
        bail!(
            "rex-tunnel: --verbose works with --foreground; the agent logs to ~/.local/state/rex-tunnels/<name>.log"
        );
    }

    let cfg = Config::load(paths);
    let plist = paths.plist_file(ws);
    let label = paths.plist_label(ws);

    if foreground {
        if !paths.ssh_config(ws).is_file() && !plist.is_file() {
            bail!(
                "rex-tunnel: no tunnel installed for '{ws}' — install it first: rex-tunnel install {ws}"
            );
        }
        let agent = launchd::query_agent(&label);
        if agent.state == "running" {
            bail!(
                "rex-tunnel: launchd agent '{label}' is already running — stop it first: rex-tunnel stop {ws}"
            );
        }
        log_central(&cfg, LogLevel::Info, ws, "cli: start (foreground)");
        println!("running tunnel for '{ws}' in the foreground — Ctrl-C to stop");
        if verbose {
            let env_file = paths.env_file(ws);
            if let Ok(contents) = fs::read_to_string(&env_file) {
                eprintln!("--- settings: {}", env_file.display());
                for line in contents.lines() {
                    eprintln!("    {line}");
                }
            }
        }
        return runner::run_tunnel(paths, ws, verbose);
    }

    if !plist.is_file() {
        bail!(
            "rex-tunnel: no tunnel installed for '{ws}' — install it first: rex-tunnel install {ws}"
        );
    }

    if let Some(meta) = launchd::read_plist_meta(&plist) {
        if meta.is_legacy_runner(ws) {
            eprintln!(
                "note: '{ws}' plist still targets the legacy runner ({}) — run `rex-tunnel migrate` to upgrade it to the Rust binary.",
                meta.program.as_deref().unwrap_or("~/.local/bin/rex-tunnel")
            );
        }
    }

    let agent = launchd::query_agent(&label);
    if agent.state == "running" {
        println!("{label} is already running — stop it with: rex-tunnel stop {ws}");
        return Ok(());
    }
    if agent.state == "loaded" {
        launchd::kickstart_or_reload(&label, &plist)?;
        log_central(&cfg, LogLevel::Info, ws, "cli: start (restarted)");
        println!(
            "restarted {label} in the background (log: {})",
            paths.log_file(ws).display()
        );
        return Ok(());
    }

    launchd::bootstrap(&plist)?;
    log_central(&cfg, LogLevel::Info, ws, "cli: start");
    println!(
        "started {label} in the background (log: {})",
        paths.log_file(ws).display()
    );
    Ok(())
}

/// Migrate existing launchd plists from the legacy 2-argument Bash runner
/// (`~/.local/bin/rex-tunnel <name>`) to the unified Rust binary (`<runner> run <name>`).
pub fn migrate(paths: &Paths) -> Result<()> {
    let names = paths.list_installed_names();
    if names.is_empty() {
        println!("No installed rex-tunnel launchd agents found.");
        return Ok(());
    }

    let cfg = Config::load(paths);
    let runner_bin = paths.resolve_runner_program();
    let mut migrated = 0usize;
    let mut already_current = 0usize;

    for ws in &names {
        let plist = paths.plist_file(ws);
        let Some(meta) = launchd::read_plist_meta(&plist) else {
            eprintln!(
                "warning: could not parse plist for '{ws}' ({})",
                plist.display()
            );
            continue;
        };
        if !meta.is_legacy_runner(ws) {
            already_current += 1;
            continue;
        }

        let label = paths.plist_label(ws);
        let was_active = launchd::query_agent(&label).state != "stopped";
        if was_active {
            launchd::bootout(&label, &plist)?;
            launchd::wait_for_runner_exit(&paths.lock_file(ws), Duration::from_secs(3));
        }

        launchd::write_plist(paths, &cfg, ws, &runner_bin)?;
        if was_active {
            launchd::bootstrap(&plist)?;
        }

        log_central(
            &cfg,
            LogLevel::Info,
            ws,
            &format!("cli: migrate plist to {}", runner_bin.display()),
        );
        println!(
            "migrated '{ws}' -> {} run {ws}{}",
            runner_bin.display(),
            if was_active { " (reloaded)" } else { "" }
        );
        migrated += 1;
    }

    println!("migration complete: {migrated} migrated, {already_current} already up to date.");
    if migrated > 0 {
        println!("next steps (if migrating from dotfiles Fish + Bash):");
        println!("  1. Remove the old Fish function `~/.config/fish/functions/rex-tunnel.fish`");
        println!("  2. Verify `type -a rex-tunnel` resolves to the Rust binary");
        println!("  3. Remove the obsolete `~/.local/bin/rex-tunnel` Bash script");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_tmp_matcher_does_not_match_other_tunnels() {
        assert!(is_tunnel_state_tmp_file("dev.state.tmp", "dev"));
        assert!(is_tunnel_state_tmp_file("dev.state.tmp.12345", "dev"));
        assert!(!is_tunnel_state_tmp_file("dev.state.tmp2.env", "dev"));
        assert!(!is_tunnel_state_tmp_file(
            "dev.state.tmp2.ssh_config",
            "dev"
        ));
        assert!(!is_tunnel_state_tmp_file("dev.state.tmp.abc", "dev"));
    }
}
