use std::collections::HashSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::{self, IsTerminal, Write};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};

use crate::commands::{inspect, install, lifecycle, logs};
use crate::config::{Config, TunnelEnv};
use crate::launchd::{self, AgentStatus};
use crate::paths::{find_in_path, is_socket, Paths};
use crate::ssh;
use crate::state::{
    effective_state, read_last_log_line, read_tail_lines, replace_control_chars_with_space,
    state_summary, TunnelState,
};

/// Extract `kind::name` spec from either a full 3-column TSV row or a raw spec string.
pub fn extract_spec(raw: &str) -> &str {
    if raw.contains('\t') {
        raw.split('\t').nth(1).unwrap_or("")
    } else {
        raw
    }
}

/// Parse a `kind::name` spec strictly; malformed specs without `::` or with empty name
/// yield `("", "")` so they are never mistaken for valid tunnel names (fixes M15).
pub fn split_spec(raw: &str) -> (&str, &str) {
    let spec = extract_spec(raw).trim();
    match spec.split_once("::") {
        Some((k, n)) if !k.is_empty() && !n.is_empty() => (k, n),
        _ => ("", ""),
    }
}

/// Format one plain (no ANSI) 3-column TSV row for television:
/// col0 = visible row, col1 = `kind::name`, col2 = `name`.
pub fn format_row(
    paths: &Paths,
    cfg: &Config,
    kind: &str,
    ws: &str,
    extra: &str,
    agent_opt: Option<&AgentStatus>,
) -> String {
    if kind == "available" {
        let badge = "◌ AVAILABLE ";
        let visible = format!(
            "{badge:<12} {:<11} {ws:<18} {:<7} not installed (~/.ssh/workspaces/{ws}.config)",
            "[workspace]", "sock:-"
        );
        return format!("{visible}\tavailable::{ws}\t{ws}");
    }

    if kind == "ssh" {
        let badge = "◌ SSH HOST  ";
        let home_prefix = format!("{}/", paths.home.display());
        let src_disp = if extra.is_empty() {
            "~/.ssh/config".to_string()
        } else if let Some(rest) = extra.strip_prefix(&home_prefix) {
            format!("~/{rest}")
        } else {
            extra.to_string()
        };
        let visible = format!(
            "{badge:<12} {:<11} {ws:<18} {:<7} raw candidate ({src_disp})",
            "[raw]", "sock:-"
        );
        return format!("{visible}\tssh::{ws}\t{ws}");
    }

    let queried;
    let agent = match agent_opt {
        Some(a) => a,
        None => {
            queried = launchd::query_agent(&paths.plist_label(ws));
            &queried
        }
    };

    let sock = if is_socket(&paths.sock_file(ws)) {
        "ok"
    } else {
        "no"
    };
    let tenv = TunnelEnv::load(paths, ws, cfg);
    let state_file = paths.state_file(ws);
    let log_file = paths.log_file(ws);
    let st = TunnelState::load(&state_file);

    let tunnel = effective_state(st.as_ref(), &log_file, &agent.state);
    let state_col = state_summary(&tunnel, st.as_ref());
    let last_err = st.as_ref().map(|s| s.last_error.as_str()).unwrap_or("");

    let badge = match tunnel.as_str() {
        "connected" => "● CONNECTED ",
        "retrying" => "◐ RETRYING  ",
        "connecting" | "starting" => "◐ CONNECTING",
        "gave_up" => "✖ GAVE UP   ",
        "stopped" => "○ STOPPED   ",
        _ => "○ STOPPED   ",
    };

    let detail_raw = match tunnel.as_str() {
        "connected" => {
            let since = st.as_ref().map(|s| s.connected_at.as_str()).unwrap_or("");
            if !since.is_empty() {
                format!("since {since}")
            } else {
                format!("agent:{}", agent.state)
            }
        }
        "retrying" | "gave_up" => {
            if !last_err.is_empty() {
                format!("{state_col} — {last_err}")
            } else {
                state_col
            }
        }
        _ => {
            if !last_err.is_empty() {
                last_err.to_string()
            } else {
                let last_conn = st
                    .as_ref()
                    .map(|s| s.last_connected_at.as_str())
                    .unwrap_or("");
                if !last_conn.is_empty() {
                    format!("last connected {last_conn}")
                } else {
                    let last = read_last_log_line(&log_file);
                    if last.is_empty() {
                        format!("agent:{}", agent.state)
                    } else {
                        last
                    }
                }
            }
        }
    };

    let detail = replace_control_chars_with_space(&detail_raw);
    let type_tag = format!("[{}]", tenv.tunnel_type);
    let sock_tag = format!("sock:{sock}");
    let visible = format!("{badge:<12} {type_tag:<11} {ws:<18} {sock_tag:<7} {detail}");
    format!("{visible}\tinstalled::{ws}\t{ws}")
}

/// Internal television source: `rex-tunnel __list [--installed|--all|--ssh-hosts]`.
pub fn internal_list(
    paths: &Paths,
    installed_flag: bool,
    all_flag: bool,
    ssh_hosts_flag: bool,
) -> Result<()> {
    let cfg = Config::load(paths);
    let installed_names = paths.list_installed_names();
    let installed_set: HashSet<&str> = installed_names.iter().map(String::as_str).collect();

    if ssh_hosts_flag {
        let mut installed_dests: HashSet<String> = HashSet::new();
        for ws in &installed_names {
            let tenv = TunnelEnv::load(paths, ws, &cfg);
            if !tenv.dest.is_empty() {
                installed_dests.insert(tenv.dest);
            }
        }
        for (h, src) in ssh::list_ssh_hosts(paths) {
            if installed_set.contains(h.as_str()) || installed_dests.contains(&h) {
                continue;
            }
            let src_s = src.to_string_lossy();
            println!("{}", format_row(paths, &cfg, "ssh", &h, &src_s, None));
        }
        return Ok(());
    }

    let tv_all_env = env::var("REX_TUNNEL_TV_ALL").ok();
    let mut show_all = all_flag;

    if tv_all_env.as_deref() == Some("1") {
        if installed_flag {
            show_all = true;
        } else if all_flag {
            show_all = false;
        }
    }

    let agents = launchd::query_agents_parallel(paths, &installed_names);
    for ws in &installed_names {
        println!(
            "{}",
            format_row(paths, &cfg, "installed", ws, "", agents.get(ws))
        );
    }

    if !show_all && installed_names.is_empty() && tv_all_env.is_none() {
        show_all = true;
    }

    if show_all {
        for ws in paths.list_workspace_names() {
            if installed_set.contains(ws.as_str()) {
                continue;
            }
            println!("{}", format_row(paths, &cfg, "available", &ws, "", None));
        }
    }

    Ok(())
}

/// Internal television preview renderer: `rex-tunnel __preview <mode> [spec]`.
pub fn internal_preview(paths: &Paths, mode: &str, raw: &str) -> Result<()> {
    let (kind, ws) = split_spec(raw);

    if ws.is_empty() && mode != "central-log" {
        println!("No tunnel selected.");
        return Ok(());
    }

    match mode {
        "inspect" => {
            if kind == "installed" {
                if let Err(e) = inspect::run(paths, ws, false) {
                    println!("{e}");
                }
            } else if kind == "ssh" {
                println!("{:<16} {ws}", "ssh host");
                println!("{:<16} raw (not installed)", "type");
                println!(
                    "{:<16} Press Alt-I (or Enter in rex-tunnel ui) to install --raw",
                    "hint"
                );
                if find_in_path(&paths.ssh_bin).is_some() {
                    println!();
                    println!("--- ssh -G {ws} (key settings) ---");
                    match ssh::ssh_g(paths, ws) {
                        Ok(g) => {
                            for l in ssh::filter_ssh_g_keys(
                                &g,
                                &[
                                    "hostname",
                                    "user",
                                    "port",
                                    "identityfile",
                                    "identitiesonly",
                                    "certificatefile",
                                    "identityagent",
                                    "forwardagent",
                                    "proxyjump",
                                    "proxycommand",
                                    "hostkeyalias",
                                ],
                            ) {
                                println!("{l}");
                            }
                        }
                        Err(e) => println!("{e}"),
                    }
                }
            } else {
                let cfg_path = paths.workspace_config(ws);
                println!("{:<16} {ws}", "name");
                println!("{:<16} workspace", "type");
                println!("{:<16} not installed (available workspace)", "status");
                println!("{:<16} {}", "workspace cfg", cfg_path.display());
                println!(
                    "{:<16} Press Alt-I (or Enter in rex-tunnel ui) to install",
                    "hint"
                );
                if let Ok(text) = fs::read_to_string(&cfg_path) {
                    println!();
                    println!("--- {} ---", cfg_path.display());
                    print!("{text}");
                }
            }
        }
        "log" => {
            if kind != "installed" {
                println!("Tunnel '{ws}' is not installed yet — no per-tunnel log.");
                return Ok(());
            }
            let log_file = paths.log_file(ws);
            let err_file = paths.ssh_err_file(ws);
            if log_file.is_file() {
                println!("=== {} (last 80 lines) ===", log_file.display());
                if let Some(tail) = read_tail_lines(&log_file, 80) {
                    print!("{tail}");
                }
            } else {
                println!("No log file yet ({})", log_file.display());
            }
            if let Ok(meta) = fs::metadata(&err_file) {
                if meta.len() > 0 {
                    println!();
                    println!("=== {} (last 30 lines) ===", err_file.display());
                    if let Some(tail) = read_tail_lines(&err_file, 30) {
                        print!("{tail}");
                    }
                }
            }
        }
        "config" => {
            if kind == "installed" {
                let ssh_cfg = paths.ssh_config(ws);
                let env_file = paths.env_file(ws);
                let state_file = paths.state_file(ws);
                if let Ok(text) = fs::read_to_string(&ssh_cfg) {
                    println!("=== {} ===", ssh_cfg.display());
                    print!("{text}");
                } else {
                    println!("No ssh config found ({})", ssh_cfg.display());
                }
                if let Ok(text) = fs::read_to_string(&env_file) {
                    println!();
                    println!("=== {} ===", env_file.display());
                    print!("{text}");
                }
                if let Ok(text) = fs::read_to_string(&state_file) {
                    println!();
                    println!("=== {} ===", state_file.display());
                    print!("{text}");
                }
            } else if kind == "ssh" {
                println!("=== ssh -G {ws} ===");
                if find_in_path(&paths.ssh_bin).is_some() {
                    match ssh::ssh_g(paths, ws) {
                        Ok(g) => {
                            for l in ssh::filter_ssh_g_keys(
                                &g,
                                &[
                                    "hostname",
                                    "user",
                                    "port",
                                    "identityfile",
                                    "identitiesonly",
                                    "certificatefile",
                                    "identityagent",
                                    "forwardagent",
                                    "proxyjump",
                                    "proxycommand",
                                    "hostkeyalias",
                                    "controlmaster",
                                    "controlpath",
                                    "serveraliveinterval",
                                    "connecttimeout",
                                ],
                            ) {
                                println!("{l}");
                            }
                        }
                        Err(e) => println!("{e}"),
                    }
                } else {
                    println!("ssh not found");
                }
            } else {
                let cfg_path = paths.workspace_config(ws);
                if let Ok(text) = fs::read_to_string(&cfg_path) {
                    println!("=== {} ===", cfg_path.display());
                    print!("{text}");
                } else {
                    println!("No workspace config found ({})", cfg_path.display());
                }
            }
        }
        "central-log" => {
            let cfg = Config::load(paths);
            match cfg.central_log_file {
                None => {
                    println!(
                        "Centralized log is disabled (CENTRAL_LOG_FILE is empty in config.env)."
                    );
                }
                Some(central) if !central.is_file() => {
                    println!("No centralized log yet ({}).", central.display());
                }
                Some(central) => {
                    println!("=== {} (last 80 lines) ===", central.display());
                    if let Some(tail) = read_tail_lines(&central, 80) {
                        print!("{tail}");
                    }
                }
            }
        }
        other => {
            println!("Unknown preview mode: {other}");
        }
    }

    Ok(())
}

/// Read one line from stdin; returns `None` on EOF or read error so callers
/// distinguish EOF cancellation from an intentionally submitted empty line (M17).
fn prompt_line(prompt: &str) -> Option<String> {
    print!("{prompt}");
    let _ = io::stdout().flush();
    let mut line = String::new();
    match io::stdin().read_line(&mut line) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(line.trim_end_matches(&['\r', '\n'][..]).to_string()),
    }
}

pub fn pause() {
    println!();
    let _ = prompt_line("Press Enter to continue...");
}

/// Stop background agent if running, run foreground `start --foreground --verbose`
/// in a dedicated child subprocess while ignoring SIGINT in the parent (standard POSIX
/// `system()` semantics so Ctrl-C stops only the child and preserves the restart prompt; M1).
pub fn act_debug(paths: &Paths, ws: &str) -> Result<()> {
    let label = paths.plist_label(ws);
    let was_running = launchd::query_agent_checked(&label)?.state == "running";
    if was_running {
        println!("Stopping background launchd agent for '{ws}' before foreground debug...");
        lifecycle::stop(paths, ws)?;
        println!();
    }

    let exe = env::current_exe().unwrap_or_else(|_| paths.resolve_runner_program());
    // SAFETY: temporarily ignore SIGINT in parent while waiting on foreground debug child,
    // then restore the exact prior disposition before prompting the user.
    let prev_sigint = unsafe { libc::signal(libc::SIGINT, libc::SIG_IGN) };
    let child_res = Command::new(exe)
        .args(["start", ws, "--foreground", "--verbose"])
        .status();
    unsafe {
        libc::signal(libc::SIGINT, prev_sigint);
    }

    let child_status = child_res.context("failed to run foreground debug subprocess")?;

    if was_running {
        println!();
        if let Some(ans) = prompt_line(&format!("Restart background agent for '{ws}'? [Y/n] ")) {
            let ans_l = ans.trim().to_ascii_lowercase();
            if ans_l.is_empty() || ans_l == "y" || ans_l == "yes" {
                lifecycle::start(paths, ws, false, false)?;
            }
        }
    }

    if !child_status.success() {
        // Exit 0 on SIGINT is already handled by `run_tunnel`; propagate unexpected failures.
        if let Some(code) = child_status.code() {
            if code != 130 {
                bail!("foreground debug exited with status {code}");
            }
        }
    }
    Ok(())
}

pub fn act_rex_status(paths: &Paths, ws: &str) -> Result<()> {
    if find_in_path("rex").is_none() {
        bail!("rex-tunnel: 'rex' CLI is not installed");
    }
    let sock = paths.sock_file(ws);
    if !is_socket(&sock) {
        bail!(
            "rex-tunnel: socket not present for '{ws}' ({})",
            sock.display()
        );
    }
    let endpoint = paths.sock_url(ws);
    println!("=== rex server status ({ws}) ===");
    let st1 = Command::new("rex")
        .args(["--server", &endpoint, "--timeout", "5s", "server", "status"])
        .status()
        .context("failed to run rex server status")?;
    println!();
    println!("=== rex sessions ({ws}) ===");
    let st2 = Command::new("rex")
        .args(["--server", &endpoint, "--timeout", "5s", "ls"])
        .status()
        .context("failed to run rex ls")?;
    if !st1.success() || !st2.success() {
        bail!("rex query failed for '{ws}'");
    }
    Ok(())
}

pub fn act_delete_confirm(paths: &Paths, ws: &str) -> Result<()> {
    println!("This will stop and permanently delete rex-tunnel '{ws}':");
    println!("  - {}", paths.plist_file(ws).display());
    println!(
        "  - {}/{ws}.{{ssh_config,sock,env,state,log,ssh-err}}",
        paths.state_dir.display()
    );
    println!();
    let Some(confirm) = prompt_line(&format!("Delete '{ws}'? [y/N] ")) else {
        println!("Cancelled.");
        return Ok(());
    };
    let c = confirm.trim().to_ascii_lowercase();
    if c == "y" || c == "yes" {
        lifecycle::delete(paths, ws)?;
    } else {
        println!("Cancelled.");
    }
    Ok(())
}

fn sanitize_default_name(dest: &str) -> String {
    let replaced: String = dest
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    replaced
        .trim_start_matches(|c: char| !c.is_ascii_alphanumeric())
        .to_string()
}

pub fn act_install_raw(paths: &Paths, dest: &str) -> Result<()> {
    println!("Install new raw rex-tunnel for SSH destination '{dest}'");
    println!("(Press Enter to accept defaults; Ctrl-C to cancel)");
    println!();

    let def_name = sanitize_default_name(dest);
    let Some(entered) = prompt_line(&format!("Tunnel name [{def_name}]: ")) else {
        println!("Cancelled.");
        return Ok(());
    };
    let name = if entered.trim().is_empty() {
        def_name
    } else {
        entered.trim().to_string()
    };
    if name.is_empty() {
        println!("Cancelled.");
        return Ok(());
    }

    let Some(remote_rex_in) = prompt_line("Remote rex path [auto-detect]: ") else {
        println!("Cancelled.");
        return Ok(());
    };
    let remote_rex = remote_rex_in.trim().to_string();

    let Some(remote_sock_in) = prompt_line("Remote socket path [auto-detect]: ") else {
        println!("Cancelled.");
        return Ok(());
    };
    let remote_sock = remote_sock_in.trim().to_string();

    println!();
    install::run(
        paths,
        install::InstallOpts {
            name,
            destination: Some(dest.to_string()),
            raw: true,
            verbose: true,
            remote_socket: (!remote_sock.is_empty()).then_some(remote_sock),
            remote_rex: (!remote_rex.is_empty()).then_some(remote_rex),
        },
    )
}

pub fn act_install_prompt(paths: &Paths) -> Result<()> {
    let installed: HashSet<String> = paths.list_installed_names().into_iter().collect();
    let avail_ws: Vec<String> = paths
        .list_workspace_names()
        .into_iter()
        .filter(|w| !installed.contains(w))
        .collect();

    println!(
        "Install a new rex-tunnel  (hint: Alt-U refreshes an existing tunnel; Ctrl-G cycles SSH hosts)"
    );
    if !avail_ws.is_empty() {
        println!("Available workspaces: {}", avail_ws.join(", "));
    } else {
        println!(
            "Available workspaces: (none — all ~/.ssh/workspaces/*.config are already installed)"
        );
    }
    println!();

    let mode = if !avail_ws.is_empty() {
        let Some(choice_raw) =
            prompt_line("Type — [w]orkspace or [r]aw SSH host? [w/r, default w]: ")
        else {
            println!("Cancelled.");
            return Ok(());
        };
        let choice = choice_raw.trim().to_ascii_lowercase();
        match choice.as_str() {
            "" | "w" | "workspace" => "workspace",
            "r" | "raw" => "raw",
            _ => {
                println!("Cancelled.");
                return Ok(());
            }
        }
    } else {
        let Some(choice_raw) =
            prompt_line("Type — [r]aw SSH host or [w]orkspace? [r/w, default r]: ")
        else {
            println!("Cancelled.");
            return Ok(());
        };
        let choice = choice_raw.trim().to_ascii_lowercase();
        match choice.as_str() {
            "" | "r" | "raw" => "raw",
            "w" | "workspace" => "workspace",
            _ => {
                println!("Cancelled.");
                return Ok(());
            }
        }
    };

    if mode == "workspace" {
        let def_ws = avail_ws.first().cloned().unwrap_or_default();
        let prompt = if def_ws.is_empty() {
            "Workspace name: ".to_string()
        } else {
            format!("Workspace name [{def_ws}]: ")
        };
        let Some(entered) = prompt_line(&prompt) else {
            println!("Cancelled.");
            return Ok(());
        };
        let ws_name = if entered.trim().is_empty() {
            def_ws
        } else {
            entered.trim().to_string()
        };
        if ws_name.is_empty() {
            println!("Cancelled.");
            return Ok(());
        }
        println!();
        return install::run(
            paths,
            install::InstallOpts {
                name: ws_name,
                verbose: true,
                ..Default::default()
            },
        );
    }

    let Some(name_in) = prompt_line("Tunnel name (e.g. homejump): ") else {
        println!("Cancelled.");
        return Ok(());
    };
    let name = name_in.trim().to_string();
    if name.is_empty() {
        println!("Cancelled.");
        return Ok(());
    }
    let Some(dest_in) = prompt_line(&format!("SSH destination [{name}]: ")) else {
        println!("Cancelled.");
        return Ok(());
    };
    let dest = if dest_in.trim().is_empty() {
        name.clone()
    } else {
        dest_in.trim().to_string()
    };
    let Some(remote_rex_in) = prompt_line("Remote rex path [auto-detect]: ") else {
        println!("Cancelled.");
        return Ok(());
    };
    let remote_rex = remote_rex_in.trim().to_string();
    let Some(remote_sock_in) = prompt_line("Remote socket path [auto-detect]: ") else {
        println!("Cancelled.");
        return Ok(());
    };
    let remote_sock = remote_sock_in.trim().to_string();

    println!();
    install::run(
        paths,
        install::InstallOpts {
            name,
            destination: Some(dest),
            raw: true,
            verbose: true,
            remote_socket: (!remote_sock.is_empty()).then_some(remote_sock),
            remote_rex: (!remote_rex.is_empty()).then_some(remote_rex),
        },
    )
}

pub fn act_copy_socket(paths: &Paths, ws: &str) -> Result<()> {
    let url = paths.sock_url(ws);
    let (prog, args): (&str, &[&str]) = if find_in_path("pbcopy").is_some() {
        ("pbcopy", &[])
    } else if find_in_path("wl-copy").is_some() {
        ("wl-copy", &[])
    } else if find_in_path("xclip").is_some() {
        ("xclip", &["-selection", "clipboard"])
    } else {
        bail!("rex-tunnel: no clipboard tool found (pbcopy, wl-copy, or xclip)");
    };

    let mut child = Command::new(prog)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .with_context(|| format!("failed to spawn {prog}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(url.as_bytes())?;
    }
    let st = child.wait()?;
    if !st.success() {
        bail!(
            "clipboard command '{prog}' failed with status {:?}",
            st.code()
        );
    }
    Ok(())
}

/// Rebind stdin/stdout/stderr to `/dev/tty` when stdout is redirected (e.g. inside Rex popup `pick.lua`).
/// Returns an error if no controlling terminal can be opened so we never corrupt the selection pipe (M17).
fn rebind_stdio_to_tty() -> Result<()> {
    if io::stdout().is_terminal() {
        return Ok(());
    }
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .context("rex-tunnel: interactive action requires a controlling terminal (/dev/tty)")?;
    let fd = tty.as_raw_fd();
    // SAFETY: `fd` is a valid open descriptor to `/dev/tty`; check every dup2 return code.
    unsafe {
        if libc::dup2(fd, 0) < 0 || libc::dup2(fd, 1) < 0 || libc::dup2(fd, 2) < 0 {
            return Err(std::io::Error::last_os_error())
                .context("failed to rebind stdio to /dev/tty");
        }
    }
    Ok(())
}

/// Redirect stdout & stderr to `/dev/null` for `fork`-mode television actions so
/// background commands never corrupt television's TUI.
fn silence_stdio() {
    if let Ok(devnull) = OpenOptions::new().write(true).open("/dev/null") {
        let fd = devnull.as_raw_fd();
        // SAFETY: `fd` is a valid open file descriptor to `/dev/null`.
        unsafe {
            let _ = libc::dup2(fd, 1);
            let _ = libc::dup2(fd, 2);
        }
    }
}

/// Internal television action dispatcher: `rex-tunnel __act <action> [args...]`.
pub fn internal_act(paths: &Paths, action: &str, args: &[String]) -> Result<()> {
    match action {
        "start" | "stop" | "restart" => {
            silence_stdio();
            let mut failures = Vec::new();
            for raw in args {
                let (kind, ws) = split_spec(raw);
                if kind != "installed" || ws.is_empty() {
                    continue;
                }
                let res = match action {
                    "start" => lifecycle::start(paths, ws, false, false),
                    "stop" => lifecycle::stop(paths, ws),
                    "restart" => lifecycle::stop(paths, ws)
                        .and_then(|()| lifecycle::start(paths, ws, false, false)),
                    _ => Ok(()),
                };
                if let Err(e) = res {
                    failures.push(format!("{ws}: {e}"));
                }
            }
            if !failures.is_empty() {
                bail!(
                    "rex-tunnel: action '{action}' failed: {}",
                    failures.join("; ")
                );
            }
        }
        "copy-socket" => {
            if let Some(first) = args.first() {
                let (_, ws) = split_spec(first);
                if !ws.is_empty() {
                    act_copy_socket(paths, ws)?;
                }
            }
        }
        "central-logs" => {
            rebind_stdio_to_tty()?;
            logs::run(paths, None, true, None, false)?;
        }
        "logs" | "debug" | "install" | "refresh" | "rex-status" | "delete" => {
            let (kind, ws) = args.first().map(|a| split_spec(a)).unwrap_or(("", ""));
            if action != "install" && ws.is_empty() {
                return Ok(());
            }
            rebind_stdio_to_tty()?;
            internal_act_interactive(paths, action, kind, ws)?;
        }
        other => {
            bail!("rex-tunnel: unknown action '{other}'");
        }
    }
    Ok(())
}

fn internal_act_interactive(paths: &Paths, action: &str, kind: &str, ws: &str) -> Result<()> {
    match action {
        "logs" => {
            if kind != "installed" {
                eprintln!("rex-tunnel: '{ws}' is not installed yet (press Alt-I to install)");
                pause();
                bail!("not installed");
            }
            logs::run(paths, Some(ws), true, None, false)?;
        }
        "debug" => {
            if kind != "installed" {
                eprintln!("rex-tunnel: '{ws}' is not installed yet (press Alt-I to install)");
                pause();
                bail!("not installed");
            }
            act_debug(paths, ws)?;
        }
        "install" => {
            let res = if kind == "available" && !ws.is_empty() {
                install::run(
                    paths,
                    install::InstallOpts {
                        name: ws.to_string(),
                        verbose: true,
                        ..Default::default()
                    },
                )
            } else if kind == "ssh" && !ws.is_empty() {
                act_install_raw(paths, ws)
            } else {
                act_install_prompt(paths)
            };
            if let Err(e) = res {
                eprintln!("{e}");
                pause();
                return Err(e);
            }
            pause();
        }
        "refresh" => {
            if kind != "installed" {
                eprintln!("rex-tunnel: '{ws}' is not installed yet — use Alt-I to install it");
                pause();
                bail!("not installed");
            }
            if let Err(e) = install::run(
                paths,
                install::InstallOpts {
                    name: ws.to_string(),
                    verbose: true,
                    ..Default::default()
                },
            ) {
                eprintln!("{e}");
                pause();
                return Err(e);
            }
            pause();
        }
        "rex-status" => {
            if kind != "installed" {
                eprintln!("rex-tunnel: '{ws}' is not installed yet");
                pause();
                bail!("not installed");
            }
            if let Err(e) = act_rex_status(paths, ws) {
                eprintln!("{e}");
                pause();
                return Err(e);
            }
            pause();
        }
        "delete" => {
            if kind != "installed" {
                eprintln!("rex-tunnel: '{ws}' is not installed — nothing to delete.");
                pause();
                bail!("not installed");
            }
            if let Err(e) = act_delete_confirm(paths, ws) {
                eprintln!("{e}");
                pause();
                return Err(e);
            }
            pause();
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extract_and_split_spec() {
        let row = "● CONNECTED  [workspace] dev sock:ok since 2026\tinstalled::dev\tdev";
        assert_eq!(extract_spec(row), "installed::dev");
        assert_eq!(split_spec(row), ("installed", "dev"));
        assert_eq!(split_spec("available::myws"), ("available", "myws"));
        assert_eq!(split_spec("ssh::homejump"), ("ssh", "homejump"));
        // Malformed specs without `::` or with empty name must yield empty tuple.
        assert_eq!(split_spec("bare-text"), ("", ""));
        assert_eq!(split_spec("installed::"), ("", ""));
        assert_eq!(split_spec("::dev"), ("", ""));
    }

    #[test]
    fn sanitize_default_name_works() {
        assert_eq!(
            sanitize_default_name("alice@box.example.com"),
            "alice-box.example.com"
        );
        assert_eq!(sanitize_default_name("---foo"), "foo");
    }
}
