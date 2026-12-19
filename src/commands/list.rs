use anyhow::Result;

use crate::config::{Config, TunnelEnv};
use crate::launchd;
use crate::paths::{is_socket, Paths};
use crate::state::{effective_state, read_last_log_line, state_summary, TunnelState};

pub fn run(paths: &Paths) -> Result<()> {
    let cfg = Config::load(paths);
    let names = paths.list_installed_names();

    println!(
        "{:<18} {:<10} {:<10} {:<6} {:<26} DETAIL",
        "NAME", "TYPE", "AGENT", "SOCKET", "STATE"
    );

    if names.is_empty() {
        println!(
            "no tunnels installed — try: rex-tunnel install <workspace>  or  rex-tunnel install --raw <name> <ssh-destination>"
        );
        return Ok(());
    }

    let agents = launchd::query_agents_parallel(paths, &names);

    for ws in &names {
        let agent_st = agents.get(ws).cloned().unwrap_or_default();
        let sock = if is_socket(&paths.sock_file(ws)) {
            "ok"
        } else {
            "no"
        };
        let tenv = TunnelEnv::load(paths, ws, &cfg);
        let state_file = paths.state_file(ws);
        let log_file = paths.log_file(ws);
        let st = TunnelState::load(&state_file);

        let tunnel = effective_state(st.as_ref(), &log_file, &agent_st.state);
        let state_col = state_summary(&tunnel, st.as_ref());

        let mut detail = st
            .as_ref()
            .map(|s| s.last_error.clone())
            .unwrap_or_default();
        if tunnel == "connected" {
            if let Some(since) = st
                .as_ref()
                .map(|s| s.connected_at.as_str())
                .filter(|s| !s.is_empty())
            {
                detail = format!("since {since}");
            }
        }
        if detail.is_empty() {
            detail = read_last_log_line(&log_file);
        }

        println!(
            "{:<18} {:<10} {:<10} {:<6} {:<26} {}",
            ws, tenv.tunnel_type, agent_st.state, sock, state_col, detail
        );
    }

    Ok(())
}
