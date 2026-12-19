use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::config::{extract_custom_env_lines, parse_kv_file, Config, LogLevel, TunnelEnv};
use crate::launchd;
use crate::logging::log_central;
use crate::paths::{
    find_in_path, is_executable, is_valid_tunnel_name, read_optional_file, write_file_atomic, Paths,
};
use crate::ssh;
use crate::state::read_tail_lines;

#[derive(Debug, Default)]
pub struct InstallOpts {
    pub name: String,
    pub destination: Option<String>,
    pub raw: bool,
    pub verbose: bool,
    pub remote_socket: Option<String>,
    pub remote_rex: Option<String>,
}

fn vshow(title: &str, lines: &[String]) {
    eprintln!("--- {title}");
    for l in lines {
        eprintln!("    {l}");
    }
}

pub fn run(paths: &Paths, opts: InstallOpts) -> Result<()> {
    let ws = &opts.name;
    if ws.is_empty() || !is_valid_tunnel_name(ws) {
        bail!("rex-tunnel: invalid name '{ws}' (letters, digits, '.', '_', '-')");
    }

    if find_in_path(&paths.ssh_bin).is_none() {
        bail!(
            "rex-tunnel: '{}' is not installed or not in PATH",
            paths.ssh_bin
        );
    }

    let cfg = Config::load(paths);
    let ssh_cfg = paths.ssh_config(ws);
    let env_file = paths.env_file(ws);
    let plist = paths.plist_file(ws);

    let stored_kv = parse_kv_file(&env_file);
    let stored_type = stored_kv.get("TYPE").map(String::as_str).unwrap_or("");
    let raw = opts.raw || stored_type == "raw";

    let non_empty_dest = opts.destination.as_deref().filter(|s| !s.is_empty());

    if !raw {
        if opts.destination.is_some() || opts.remote_socket.is_some() || opts.remote_rex.is_some() {
            bail!("rex-tunnel: a destination and --remote-* need --raw");
        }
        let ws_cfg = paths.workspace_config(ws);
        if !ws_cfg.is_file() {
            bail!(
                "rex-tunnel: {} not found — create the workspace first,\n            or use: rex-tunnel install --raw {ws} [destination]",
                ws_cfg.display()
            );
        }
    }

    fs::create_dir_all(&paths.state_dir)
        .with_context(|| format!("failed to create {}", paths.state_dir.display()))?;
    let _ = fs::set_permissions(&paths.state_dir, fs::Permissions::from_mode(0o700));
    fs::create_dir_all(&paths.agents_dir)
        .with_context(|| format!("failed to create {}", paths.agents_dir.display()))?;

    // Preserve any user-customized per-tunnel overrides (e.g. RETRY_*, LOG_LEVEL) across refreshes (M5).
    let custom_env_lines = extract_custom_env_lines(&env_file);

    // Stage candidate ssh_config & TunnelEnv BEFORE modifying any live files (C4).
    let (candidate_ssh_cfg, tunnel_env) = if raw {
        let stored_dest = stored_kv.get("DEST").filter(|s| !s.is_empty()).cloned();
        let dest = non_empty_dest
            .map(ToOwned::to_owned)
            .or_else(|| stored_dest.clone())
            .unwrap_or_else(|| ws.clone());

        let opt_sock = match &opts.remote_socket {
            Some(v) => v.clone(),
            None => stored_kv
                .get("OPT_REMOTE_SOCKET")
                .cloned()
                .unwrap_or_default(),
        };
        let opt_rex = match &opts.remote_rex {
            Some(v) => v.clone(),
            None => stored_kv.get("OPT_REMOTE_REX").cloned().unwrap_or_default(),
        };

        if opt_sock.contains('"')
            || opt_sock.contains('\'')
            || opt_rex.contains('"')
            || opt_rex.contains('\'')
        {
            bail!("rex-tunnel: --remote-socket/--remote-rex must not contain quotes");
        }

        if opts.verbose {
            let stored_label = stored_dest.as_deref().unwrap_or("none");
            vshow(
                &format!("destination: {dest}  (stored: {stored_label})"),
                &[],
            );
            if let Ok(g) = ssh::ssh_g(paths, &dest) {
                let filtered = ssh::filter_ssh_g_keys(
                    &g,
                    &[
                        "hostname",
                        "user",
                        "port",
                        "identityfile",
                        "identitiesonly",
                        "certificatefile",
                        "identityagent",
                        "proxyjump",
                        "proxycommand",
                        "hostkeyalias",
                        "forwardagent",
                    ],
                );
                vshow(&format!("ssh -G {dest} (connection keys)"), &filtered);
            }
        }

        let rendered_ssh_cfg = ssh::build_raw_config(paths, &cfg, ws, &dest)?;

        // Probe against a temporary candidate ssh_config so a failed probe never
        // corrupts an existing working tunnel's live ssh_config (C4).
        let probe_cfg_path = paths
            .state_dir
            .join(format!(".{ws}.ssh_config.probe.{}", std::process::id()));
        fs::write(&probe_cfg_path, &rendered_ssh_cfg).with_context(|| {
            format!(
                "failed to write temporary probe ssh config {}",
                probe_cfg_path.display()
            )
        })?;

        println!("checking rex on {dest} ...");
        let ssh_host = format!("rex-tunnel-{ws}");
        let probe_err_file = paths
            .state_dir
            .join(format!(".{ws}.probe-err.{}", std::process::id()));
        let probe_res = ssh::raw_probe(
            paths,
            &probe_cfg_path,
            &ssh_host,
            &opt_rex,
            opts.verbose,
            &probe_err_file,
        );
        let _ = fs::remove_file(&probe_cfg_path);
        let probe = match probe_res {
            Ok(p) => p,
            Err(e) => {
                let _ = fs::remove_file(&probe_err_file);
                return Err(e);
            }
        };
        let _ = fs::remove_file(&probe_err_file);

        if opts.verbose {
            let out_lines: Vec<String> = probe.stdout.lines().map(ToOwned::to_owned).collect();
            vshow(
                &format!("remote check: exit {}, output", probe.exit_code),
                &out_lines,
            );
            let err_lines: Vec<String> = probe.stderr.lines().map(ToOwned::to_owned).collect();
            vshow("remote check: command + ssh -v", &err_lines);
        }

        let remote_rex = if !opt_rex.is_empty() {
            opt_rex.clone()
        } else {
            probe.remote_rex.unwrap_or_default()
        };
        let remote_sock = if !opt_sock.is_empty() {
            opt_sock.clone()
        } else {
            probe.remote_sock.unwrap_or_default()
        };

        if probe.exit_code != 0 {
            let why = if probe.no_rex {
                "no rex found on the remote (tried rex, /usr/bin, /usr/local/bin, ~/.local/bin, linuxbrew) — pass --remote-rex PATH".to_string()
            } else {
                probe
                    .stderr
                    .lines()
                    .rfind(|l| !l.trim().is_empty())
                    .unwrap_or("ssh probe failed")
                    .to_string()
            };
            if !opt_rex.is_empty() && !opt_sock.is_empty() {
                eprintln!(
                    "warning: could not check the remote ({why}); using --remote-rex/--remote-socket as given"
                );
            } else {
                bail!(
                    "rex-tunnel: cannot set up '{ws}' via {dest}: {why}\n            (it uses BatchMode, so key/agent auth must work without prompts)"
                );
            }
        }
        if remote_rex.is_empty() {
            bail!("rex-tunnel: could not detect remote rex binary path — pass --remote-rex PATH");
        }
        if remote_sock.is_empty() {
            bail!(
                "rex-tunnel: could not read the remote server socket — pass --remote-socket PATH"
            );
        }

        let tenv = TunnelEnv {
            tunnel_type: "raw".to_string(),
            dest,
            ssh_host,
            remote_sock: remote_sock.clone(),
            remote_rex: remote_rex.clone(),
            opt_remote_socket: opt_sock,
            opt_remote_rex: opt_rex,
        };
        println!("remote rex: {remote_rex}, socket: {remote_sock}");
        (rendered_ssh_cfg, tenv)
    } else {
        let dest = format!("workspace-{ws}");
        if opts.verbose {
            if let Ok(g) = ssh::ssh_g(paths, &dest) {
                let filtered = ssh::filter_ssh_g_keys(
                    &g,
                    &[
                        "identityfile",
                        "identitiesonly",
                        "certificatefile",
                        "identityagent",
                        "forwardagent",
                    ],
                );
                vshow(&format!("ssh -G {dest} (auth/agent keys)"), &filtered);
            }
        }
        let rendered_ssh_cfg = ssh::build_workspace_config(paths, &cfg, ws)?;
        let tenv = TunnelEnv {
            tunnel_type: "workspace".to_string(),
            dest: dest.clone(),
            ssh_host: dest,
            remote_sock: cfg.workspace_remote_sock.clone(),
            remote_rex: cfg.workspace_remote_rex.clone(),
            opt_remote_socket: String::new(),
            opt_remote_rex: String::new(),
        };
        (rendered_ssh_cfg, tenv)
    };

    let runner_bin = paths.resolve_runner_program();
    let candidate_env_text = tunnel_env.format_env_file(&custom_env_lines);
    let candidate_plist_xml = launchd::build_plist_xml(paths, &cfg, ws, &runner_bin)?;

    if opts.verbose {
        vshow(
            "config dir",
            &[paths.config_dir.to_string_lossy().into_owned()],
        );
        let env_lines: Vec<String> = candidate_env_text.lines().map(ToOwned::to_owned).collect();
        vshow(&format!("settings: {}", env_file.display()), &env_lines);
        let cfg_lines: Vec<String> = candidate_ssh_cfg.lines().map(ToOwned::to_owned).collect();
        vshow(&format!("ssh config: {}", ssh_cfg.display()), &cfg_lines);
        vshow(
            &format!(
                "agent: {}, runner: {}",
                plist.display(),
                runner_bin.display()
            ),
            &[],
        );
    }

    // Snapshot previous live files strictly (propagating real I/O errors, not just NotFound)
    // and record whether the agent was previously loaded so rollback restores exact prior state (C4).
    let prev_ssh_cfg = read_optional_file(&ssh_cfg)
        .with_context(|| format!("failed to read existing {}", ssh_cfg.display()))?;
    let prev_env = read_optional_file(&env_file)
        .with_context(|| format!("failed to read existing {}", env_file.display()))?;
    let prev_plist = read_optional_file(&plist)
        .with_context(|| format!("failed to read existing {}", plist.display()))?;

    let label = paths.plist_label(ws);
    let was_loaded = if plist.is_file() {
        let st = launchd::query_agent_checked(&label)?;
        st.state != "stopped"
    } else {
        false
    };

    if plist.is_file() {
        launchd::bootout(&label, &plist)?;
    }

    // Hold exclusive tunnel ownership across file replacement, releasing just before bootstrap (C3/C5).
    let lock_guard =
        launchd::acquire_lifecycle_lock(&paths.lock_file(ws), ws, Duration::from_secs(3))?;

    let write_res: Result<()> = (|| {
        ssh::write_ssh_config_atomic(&ssh_cfg, &candidate_ssh_cfg)?;
        write_file_atomic(&env_file, candidate_env_text.as_bytes())
            .with_context(|| format!("failed to write {}", env_file.display()))?;
        write_file_atomic(&plist, &candidate_plist_xml)
            .with_context(|| format!("failed to write {}", plist.display()))?;
        Ok(())
    })();

    // Release lock before bootstrapping so the new launchd runner can acquire it immediately.
    drop(lock_guard);

    let commit_res = write_res.and_then(|()| launchd::bootstrap(&plist));

    if let Err(e) = commit_res {
        let mut rollback_errs = Vec::new();
        // Reacquire the lifecycle lock before mutating files during rollback and verify
        // we still own the installed plist (so a concurrent install is never clobbered).
        match launchd::acquire_lifecycle_lock(&paths.lock_file(ws), ws, Duration::from_secs(3)) {
            Ok(rb_lock) => match read_optional_file(&plist) {
                Ok(current_plist) => {
                    let still_ours = current_plist.as_deref()
                        == Some(candidate_plist_xml.as_slice())
                        || (current_plist.is_none() && prev_plist.is_none());
                    if !still_ours {
                        rollback_errs.push(
                            "skipped rollback: plist changed concurrently by another operation"
                                .to_string(),
                        );
                    } else {
                        for (path, prev) in [
                            (&ssh_cfg, &prev_ssh_cfg),
                            (&env_file, &prev_env),
                            (&plist, &prev_plist),
                        ] {
                            match prev {
                                Some(bytes) => {
                                    if let Err(re) = write_file_atomic(path, bytes) {
                                        rollback_errs
                                            .push(format!("restore {}: {re}", path.display()));
                                    }
                                }
                                None => {
                                    if path.exists() {
                                        if let Err(re) = fs::remove_file(path) {
                                            rollback_errs
                                                .push(format!("remove {}: {re}", path.display()));
                                        }
                                    }
                                }
                            }
                        }
                        drop(rb_lock);
                        if was_loaded && prev_plist.is_some() {
                            if let Err(re) = launchd::bootstrap(&plist) {
                                rollback_errs.push(format!("reload previous agent {label}: {re}"));
                            }
                        }
                    }
                }
                Err(re) => {
                    rollback_errs.push(format!(
                        "skipped rollback: failed to read {} to verify ownership: {re}",
                        plist.display()
                    ));
                }
            },
            Err(le) => {
                rollback_errs.push(format!("failed to reacquire lock for rollback: {le}"));
            }
        }
        if rollback_errs.is_empty() {
            return Err(e);
        }
        bail!("{e:#}\nrollback errors: {}", rollback_errs.join("; "));
    }

    let wait_secs = std::env::var("REX_TUNNEL_INSTALL_WAIT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(5);
    if wait_secs > 0 {
        println!("waiting {wait_secs}s for the tunnel to come up ...");
        thread::sleep(Duration::from_secs(wait_secs));
    }
    if let Some(log_tail) = read_tail_lines(&paths.log_file(ws), 80) {
        print!("{log_tail}");
    }

    let rex_app = paths.rex_app_bin();
    if is_executable(&rex_app) {
        let _ = Command::new(&rex_app)
            .arg("-S")
            .arg(paths.sock_url(ws))
            .arg("--autostart=false")
            .arg("server")
            .arg("status")
            .status();
    }

    println!();
    println!(
        "installed agent: {label} (log: {})",
        paths.log_file(ws).display()
    );
    println!("stop:      rex-tunnel stop {ws}");
    println!("uninstall: rex-tunnel delete {ws}");

    if raw {
        log_central(
            &cfg,
            LogLevel::Info,
            ws,
            &format!("cli: install raw (dest={})", tunnel_env.dest),
        );
    } else {
        log_central(
            &cfg,
            LogLevel::Info,
            ws,
            &format!("cli: install workspace (dest={})", tunnel_env.dest),
        );
    }

    Ok(())
}
