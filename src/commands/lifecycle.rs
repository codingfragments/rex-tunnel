use std::fs;

use anyhow::{bail, Result};

use crate::config::{Config, LogLevel};
use crate::launchd;
use crate::logging::{log_central, now_iso};
use crate::paths::Paths;
use crate::runner;
use crate::state::TunnelState;

pub fn stop(paths: &Paths, ws: &str) -> Result<()> {
    let plist = paths.plist_file(ws);
    if !plist.is_file() {
        bail!("rex-tunnel: no tunnel installed for '{ws}'");
    }

    let label = paths.plist_label(ws);
    if launchd::bootout(&plist) {
        println!("stopped {label}");
    } else {
        println!("{label} was not running (files kept)");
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
        let _ = updated.write_atomic(&state_file);
    }

    let cfg = Config::load(paths);
    log_central(&cfg, LogLevel::Info, ws, "cli: stop");
    println!("start again with: rex-tunnel start {ws}");
    Ok(())
}

pub fn delete(paths: &Paths, ws: &str) -> Result<()> {
    let plist = paths.plist_file(ws);
    let ssh_cfg = paths.ssh_config(ws);
    if !plist.is_file() && !ssh_cfg.is_file() {
        bail!("rex-tunnel: nothing installed for '{ws}'");
    }

    let _ = launchd::bootout(&plist);

    for f in [
        plist,
        ssh_cfg,
        paths.sock_file(ws),
        paths.log_file(ws),
        paths.ssh_err_file(ws),
        paths.env_file(ws),
        paths.state_file(ws),
    ] {
        let _ = fs::remove_file(f);
    }

    // Remove any leftover atomic state temp files `<ws>.state.tmp*`.
    let tmp_prefix = format!("{ws}.state.tmp");
    if let Ok(entries) = fs::read_dir(&paths.state_dir) {
        for entry in entries.flatten() {
            if let Some(fname) = entry.file_name().to_str() {
                if fname.starts_with(&tmp_prefix) {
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
            bail!("rex-tunnel: no tunnel installed for '{ws}' — install it first: rex-tunnel install {ws}");
        }
        let agent = launchd::query_agent(&label);
        if agent.state == "running" {
            eprintln!(
                "warning: the launchd agent is running too — stop it first: rex-tunnel stop {ws}"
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
        bail!("rex-tunnel: no tunnel installed for '{ws}' — install it first: rex-tunnel install {ws}");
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
