use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use std::thread;
use std::time::Duration;

use anyhow::{bail, Context, Result};

use crate::config::{parse_kv_file, Config, LogLevel, TunnelEnv};
use crate::launchd;
use crate::logging::log_central;
use crate::paths::{find_in_path, is_executable, is_valid_tunnel_name, Paths};
use crate::ssh;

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

    let tunnel_env = if raw {
        let stored_dest = stored_kv.get("DEST").filter(|s| !s.is_empty()).cloned();
        let dest = opts
            .destination
            .clone()
            .or_else(|| stored_dest.clone())
            .unwrap_or_else(|| ws.clone());

        let opt_sock = opts
            .remote_socket
            .clone()
            .or_else(|| stored_kv.get("OPT_REMOTE_SOCKET").cloned())
            .unwrap_or_default();
        let opt_rex = opts
            .remote_rex
            .clone()
            .or_else(|| stored_kv.get("OPT_REMOTE_REX").cloned())
            .unwrap_or_default();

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

        ssh::write_raw_config(paths, &cfg, ws, &dest, &ssh_cfg)?;
        ssh::add_identity_agent_fallback(paths, &cfg, &ssh_cfg)?;

        println!("checking rex on {dest} ...");
        let ssh_host = format!("rex-tunnel-{ws}");
        let err_file = paths.ssh_err_file(ws);
        let probe = ssh::raw_probe(
            paths,
            &ssh_cfg,
            &ssh_host,
            &opt_rex,
            opts.verbose,
            &err_file,
        )?;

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
                    "rex-tunnel: cannot set up '{ws}' via {dest}: {why}\n            (ssh config: {} — it uses BatchMode, so key/agent auth must work without prompts)",
                    ssh_cfg.display()
                );
            }
        }
        if remote_sock.is_empty() {
            bail!(
                "rex-tunnel: could not read the remote server socket — pass --remote-socket PATH"
            );
        }

        let tenv = TunnelEnv {
            tunnel_type: "raw".to_string(),
            dest: dest.clone(),
            ssh_host,
            remote_sock: remote_sock.clone(),
            remote_rex: remote_rex.clone(),
            opt_remote_socket: opt_sock,
            opt_remote_rex: opt_rex,
        };
        fs::write(&env_file, tenv.format_env_file())
            .with_context(|| format!("failed to write {}", env_file.display()))?;
        println!("remote rex: {remote_rex}, socket: {remote_sock}");
        tenv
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
        ssh::write_workspace_config(paths, &cfg, ws, &ssh_cfg)?;
        ssh::add_identity_agent_fallback(paths, &cfg, &ssh_cfg)?;
        let tenv = TunnelEnv {
            tunnel_type: "workspace".to_string(),
            dest: dest.clone(),
            ssh_host: dest,
            remote_sock: cfg.workspace_remote_sock.clone(),
            remote_rex: cfg.workspace_remote_rex.clone(),
            opt_remote_socket: String::new(),
            opt_remote_rex: String::new(),
        };
        fs::write(&env_file, tenv.format_env_file())
            .with_context(|| format!("failed to write {}", env_file.display()))?;
        tenv
    };

    let runner_bin = paths.resolve_runner_program();
    if opts.verbose {
        vshow(
            "config dir",
            &[paths.config_dir.to_string_lossy().into_owned()],
        );
        if let Ok(env_text) = fs::read_to_string(&env_file) {
            let lines: Vec<String> = env_text.lines().map(ToOwned::to_owned).collect();
            vshow(&format!("settings: {}", env_file.display()), &lines);
        }
        if let Ok(cfg_text) = fs::read_to_string(&ssh_cfg) {
            let lines: Vec<String> = cfg_text.lines().map(ToOwned::to_owned).collect();
            vshow(&format!("ssh config: {}", ssh_cfg.display()), &lines);
        }
        vshow(
            &format!(
                "agent: {}, runner: {}",
                plist.display(),
                runner_bin.display()
            ),
            &[],
        );
    }

    launchd::write_plist(paths, &cfg, ws, &runner_bin)?;
    let _ = launchd::bootout(&plist);
    launchd::bootstrap(&plist)?;

    let wait_secs = std::env::var("REX_TUNNEL_INSTALL_WAIT_SECS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(5);
    if wait_secs > 0 {
        println!("waiting {wait_secs}s for the tunnel to come up ...");
        thread::sleep(Duration::from_secs(wait_secs));
    }
    if let Ok(log_text) = fs::read_to_string(paths.log_file(ws)) {
        print!("{log_text}");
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
        "installed agent: {} (log: {})",
        paths.plist_label(ws),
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
