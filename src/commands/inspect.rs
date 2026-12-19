use std::path::PathBuf;
use std::process::Command;

use anyhow::{bail, Result};
use serde::Serialize;

use crate::config::{Config, TunnelEnv};
use crate::launchd::{self, KeepAliveSetting};
use crate::logging::file_mtime_local;
use crate::paths::{find_in_path, is_socket, is_valid_tunnel_name, Paths};
use crate::ssh::parse_ssh_config_agents;
use crate::state::{
    effective_state, read_last_log_line, state_summary, strip_control_chars, TunnelState,
};

#[derive(Debug, Serialize)]
struct InspectJson {
    workspace: String,
    name: String,
    #[serde(rename = "type")]
    tunnel_type: String,
    destination: String,
    ssh_host: String,
    remote_socket: String,
    remote_rex: String,
    agent_state: String,
    agent_pid: Option<u32>,
    tunnel_state: String,
    state_file: String,
    state_updated_at: String,
    connected_at: String,
    last_connected_at: String,
    error_class: String,
    last_error: String,
    attempts: Option<u64>,
    class_attempts: Option<u64>,
    max_attempts: Option<u64>,
    backoff_sec: Option<u64>,
    next_retry_at: String,
    last_log: String,
    last_log_at: String,
    socket_path: String,
    socket_present: bool,
    config_dir: String,
    log_level: String,
    central_log: String,
    ssh_config: String,
    ssh_config_modified: String,
    identity_agent: String,
    forward_agent: String,
    keepalive: serde_json::Value,
    run_at_load: Option<bool>,
    throttle_interval: Option<u64>,
    plist_modified: String,
    script: String,
    script_modified: String,
    host_registered: Option<bool>,
}

fn check_rex_host_registered(ws: &str) -> Option<bool> {
    find_in_path("rex")?;
    let out = Command::new("rex").args(["hosts", "list"]).output().ok()?;
    if !out.status.success() {
        return Some(false);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let found = text
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .any(|first| first == ws);
    Some(found)
}

pub fn run(paths: &Paths, ws: &str, json_output: bool) -> Result<()> {
    if ws.is_empty() || !is_valid_tunnel_name(ws) {
        bail!("rex-tunnel: invalid name '{ws}' (letters, digits, '.', '_', '-')");
    }

    let plist = paths.plist_file(ws);
    let ssh_cfg = paths.ssh_config(ws);
    if !plist.is_file() && !ssh_cfg.is_file() {
        bail!("rex-tunnel: no tunnel installed for '{ws}'");
    }

    let cfg = Config::load(paths);
    let tenv = TunnelEnv::load(paths, ws, &cfg);
    let agent = launchd::query_agent(&paths.plist_label(ws));

    let sock = paths.sock_file(ws);
    let sock_url = paths.sock_url(ws);
    let sock_present = is_socket(&sock);

    let log_file = paths.log_file(ws);
    let last_log = read_last_log_line(&log_file);
    let last_at = last_log.split(' ').next().unwrap_or("").to_string();

    let state_file = paths.state_file(ws);
    let st = TunnelState::load(&state_file);
    let tunnel = effective_state(st.as_ref(), &log_file, &agent.state);

    let (idagent, fwdagent) = parse_ssh_config_agents(&ssh_cfg);

    let plist_meta = if plist.is_file() {
        launchd::read_plist_meta(&plist)
    } else {
        None
    };

    let keepalive = plist_meta
        .as_ref()
        .map(|m| m.keepalive.clone())
        .unwrap_or(KeepAliveSetting::Unknown);
    let run_at_load = plist_meta.as_ref().and_then(|m| m.run_at_load);
    let throttle_interval = plist_meta.as_ref().and_then(|m| m.throttle_interval);

    let script_path: PathBuf = plist_meta
        .as_ref()
        .and_then(|m| m.program.as_ref())
        .map(PathBuf::from)
        .unwrap_or_else(|| paths.resolve_runner_program());

    let plist_m = file_mtime_local(&plist);
    let cfg_m = file_mtime_local(&ssh_cfg);
    let script_m = file_mtime_local(&script_path);
    let host_registered = check_rex_host_registered(ws);

    let central_log_str = cfg
        .central_log_file
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let st_ref = st.as_ref();
    let s_field = |f: fn(&TunnelState) -> &str| -> String {
        st_ref.map(|s| f(s).to_string()).unwrap_or_default()
    };

    if json_output {
        let payload = InspectJson {
            workspace: strip_control_chars(ws),
            name: strip_control_chars(ws),
            tunnel_type: strip_control_chars(&tenv.tunnel_type),
            destination: strip_control_chars(&tenv.dest),
            ssh_host: strip_control_chars(&tenv.ssh_host),
            remote_socket: strip_control_chars(&tenv.remote_sock),
            remote_rex: strip_control_chars(&tenv.remote_rex),
            agent_state: agent.state,
            agent_pid: agent.pid,
            tunnel_state: tunnel,
            state_file: strip_control_chars(&state_file.to_string_lossy()),
            state_updated_at: strip_control_chars(&s_field(|s| &s.updated_at)),
            connected_at: strip_control_chars(&s_field(|s| &s.connected_at)),
            last_connected_at: strip_control_chars(&s_field(|s| &s.last_connected_at)),
            error_class: strip_control_chars(&s_field(|s| &s.error_class)),
            last_error: strip_control_chars(&s_field(|s| &s.last_error)),
            attempts: st_ref.and_then(TunnelState::attempts_u64),
            class_attempts: st_ref.and_then(TunnelState::class_attempts_u64),
            max_attempts: st_ref.and_then(TunnelState::max_attempts_u64),
            backoff_sec: st_ref.and_then(TunnelState::backoff_sec_u64),
            next_retry_at: strip_control_chars(&s_field(|s| &s.next_retry_at)),
            last_log: strip_control_chars(&last_log),
            last_log_at: strip_control_chars(&last_at),
            socket_path: strip_control_chars(&sock_url),
            socket_present: sock_present,
            config_dir: strip_control_chars(&paths.config_dir.to_string_lossy()),
            log_level: strip_control_chars(&cfg.log_level_raw),
            central_log: strip_control_chars(&central_log_str),
            ssh_config: strip_control_chars(&ssh_cfg.to_string_lossy()),
            ssh_config_modified: cfg_m,
            identity_agent: strip_control_chars(&idagent),
            forward_agent: strip_control_chars(&fwdagent),
            keepalive: keepalive.to_json(),
            run_at_load,
            throttle_interval,
            plist_modified: plist_m,
            script: strip_control_chars(&script_path.to_string_lossy()),
            script_modified: script_m,
            host_registered,
        };
        println!("{}", serde_json::to_string_pretty(&payload)?);
        return Ok(());
    }

    let pid_s = agent.pid.map(|p| format!(" (pid {p})")).unwrap_or_default();
    let sock_s = if sock_present { "present" } else { "absent" };
    let idagent_s = if idagent.is_empty() { "none" } else { &idagent };
    let fwdagent_s = if fwdagent.is_empty() {
        "none"
    } else {
        &fwdagent
    };
    let host_s = match host_registered {
        Some(true) => "true",
        Some(false) => "false",
        None => "unknown",
    };
    let plist_s = if plist.is_file() {
        let rl = run_at_load.map(|b| b.to_string()).unwrap_or_default();
        let th = throttle_interval.map(|t| t.to_string()).unwrap_or_default();
        format!(
            "KeepAlive={} RunAtLoad={} ThrottleInterval={}  modified {}",
            keepalive.display(),
            rl,
            th,
            plist_m
        )
    } else {
        "no plist".to_string()
    };
    let tunnel_s = state_summary(&tunnel, st_ref);
    let st_last_error = s_field(|s| &s.last_error);
    let st_last_connected = s_field(|s| &s.last_connected_at);
    let central_disp = if central_log_str.is_empty() {
        "disabled"
    } else {
        &central_log_str
    };

    println!("{:<16} {}", "name", ws);
    println!("{:<16} {}", "type", tenv.tunnel_type);
    println!(
        "{:<16} {} (ssh host {})",
        "destination", tenv.dest, tenv.ssh_host
    );
    println!(
        "{:<16} {} via {}",
        "remote", tenv.remote_sock, tenv.remote_rex
    );
    println!("{:<16} {}{}", "agent", agent.state, pid_s);
    println!("{:<16} {}", "tunnel", tunnel_s);
    if !st_last_error.is_empty() {
        println!("{:<16} {}", "last error", st_last_error);
    }
    if !st_last_connected.is_empty() {
        println!("{:<16} {}", "last connected", st_last_connected);
    }
    println!("{:<16} {}", "last log", last_log);
    println!("{:<16} {} ({})", "socket", sock_s, sock_url);
    println!("{:<16} {}", "state file", state_file.display());
    println!("{:<16} {}", "config dir", paths.config_dir.display());
    println!("{:<16} {}", "log level", cfg.log_level_raw);
    println!("{:<16} {}", "central log", central_disp);
    println!(
        "{:<16} {}  modified {}",
        "ssh config",
        ssh_cfg.display(),
        cfg_m
    );
    println!("{:<16} {}", "identity agent", idagent_s);
    println!("{:<16} {}", "forward agent", fwdagent_s);
    println!("{:<16} {}", "plist", plist_s);
    println!(
        "{:<16} {}  modified {}",
        "script",
        script_path.display(),
        script_m
    );
    println!("{:<16} {}", "rex host", host_s);

    Ok(())
}
