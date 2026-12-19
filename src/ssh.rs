use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Command;

use anyhow::{bail, Context, Result};
use glob::MatchOptions;

use crate::config::Config;
use crate::paths::{
    expand_tilde, expand_tilde_str, find_in_path, find_in_path_env, is_executable,
    write_file_atomic, Paths,
};

const BUILTIN_WORKSPACE_TMPL: &str = include_str!("../config/ssh-workspace.conf.tmpl");
const BUILTIN_RAW_TMPL: &str = include_str!("../config/ssh-raw.conf.tmpl");
pub const LAUNCHD_PATH: &str = "/usr/bin:/bin:/usr/sbin:/sbin";

/// Run `ssh -G <dest>` and return stdout lines (or error with last stderr/stdout line).
pub fn ssh_g(paths: &Paths, dest: &str) -> Result<Vec<String>> {
    let out = Command::new(&paths.ssh_bin)
        .arg("-G")
        .arg("--")
        .arg(dest)
        .output()
        .with_context(|| format!("failed to run {} -G {dest}", paths.ssh_bin))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        let last = stderr
            .lines()
            .chain(stdout.lines())
            .rfind(|l| !l.trim().is_empty())
            .unwrap_or("unknown error");
        bail!("rex-tunnel: ssh -G {dest} failed: {last}");
    }
    Ok(stdout.lines().map(ToOwned::to_owned).collect())
}

/// Filter `ssh -G` output lines matching a set of lowercase option keys.
pub fn filter_ssh_g_keys(g_lines: &[String], keys: &[&str]) -> Vec<String> {
    g_lines
        .iter()
        .filter(|line| {
            line.split_once(' ')
                .map(|(k, _)| keys.contains(&k))
                .unwrap_or(false)
        })
        .cloned()
        .collect()
}

/// Extract auth/agent/forwarding `ssh_config` lines from `ssh -G` output.
/// Matches `__rex-tunnel-ssh-auth-lines` in `rex-tunnel.fish`.
pub fn ssh_auth_lines(g_lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for line in g_lines {
        if let Some(v) = line.strip_prefix("identitiesonly ") {
            if v != "none" {
                out.push(format!("    IdentitiesOnly {v}"));
            }
        }
    }
    for line in g_lines {
        if let Some(v) = line.strip_prefix("forwardagent ") {
            if v == "none" {
                continue;
            }
            if v == "yes" || v == "no" {
                out.push(format!("    ForwardAgent {v}"));
            } else {
                out.push(format!("    ForwardAgent \"{v}\""));
            }
        }
    }
    for (g_key, cfg_key) in [
        ("identityfile ", "IdentityFile"),
        ("certificatefile ", "CertificateFile"),
    ] {
        for line in g_lines {
            if let Some(v) = line.strip_prefix(g_key) {
                if v != "none" {
                    out.push(format!("    {cfg_key} \"{v}\""));
                }
            }
        }
    }
    for line in g_lines {
        if let Some(v) = line.strip_prefix("identityagent ") {
            if v == "SSH_AUTH_SOCK" {
                continue;
            }
            if v == "none" {
                out.push("    IdentityAgent none".to_string());
            } else {
                out.push(format!("    IdentityAgent \"{v}\""));
            }
        }
    }
    out
}

/// Extract raw connection directives from `ssh -G` output.
pub fn ssh_connection_lines(g_lines: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for (g_key, cfg_key) in [
        ("hostname ", "HostName"),
        ("user ", "User"),
        ("port ", "Port"),
        ("proxyjump ", "ProxyJump"),
        ("proxycommand ", "ProxyCommand"),
        ("hostkeyalias ", "HostKeyAlias"),
    ] {
        for line in g_lines {
            if let Some(v) = line.strip_prefix(g_key) {
                if v != "none" {
                    out.push(format!("    {cfg_key} {v}"));
                }
            }
        }
    }
    out
}

/// Emit `Match originalhost "<ssh_host>" exec <refresh_script>` when `ssh -G` selected
/// `system-agent.sock` and the refresh script is executable.
pub fn system_agent_refresh_line(
    paths: &Paths,
    cfg: &Config,
    ssh_host: &str,
    g_lines: &[String],
) -> Option<String> {
    let refresh_script = &cfg.system_agent_refresh_script;
    let refresh_path = expand_tilde(refresh_script, &paths.home);
    if !is_executable(&refresh_path) {
        return None;
    }
    let sys_sock = paths
        .home
        .join(".ssh/system-agent.sock")
        .to_string_lossy()
        .into_owned();
    for prefix in ["identityagent ", "forwardagent "] {
        for line in g_lines {
            if let Some(v) = line.strip_prefix(prefix) {
                if v == sys_sock || v == "~/.ssh/system-agent.sock" {
                    return Some(format!(
                        "Match originalhost \"{ssh_host}\" exec {refresh_script}"
                    ));
                }
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub fn render_ssh_template(
    paths: &Paths,
    cfg: &Config,
    tmpl_name: &str,
    name: &str,
    dest: &str,
    ssh_host: &str,
    refresh_block: Option<&str>,
    conn_lines: &[String],
    auth_lines: &[String],
) -> String {
    let tmpl_file = paths.template_file(tmpl_name);
    let (raw_template, tmpl_path) = if let Ok(contents) = fs::read_to_string(&tmpl_file) {
        (contents, tmpl_file.to_string_lossy().into_owned())
    } else {
        let builtin = if tmpl_name == "ssh-workspace.conf.tmpl" {
            BUILTIN_WORKSPACE_TMPL
        } else {
            BUILTIN_RAW_TMPL
        };
        (builtin.to_string(), "(built-in)".to_string())
    };

    let mut out = Vec::new();
    for line in raw_template.lines() {
        match line {
            "{{SYSTEM_AGENT_REFRESH}}" => {
                if let Some(rb) = refresh_block {
                    if !rb.is_empty() {
                        for l in rb.lines() {
                            out.push(l.to_string());
                        }
                        out.push(String::new());
                    }
                }
            }
            "{{CONNECTION_LINES}}" => {
                for l in conn_lines {
                    out.push(l.clone());
                }
            }
            "{{AUTH_LINES}}" => {
                for l in auth_lines {
                    out.push(l.clone());
                }
            }
            _ => {
                let r = line
                    .replace("{{NAME}}", name)
                    .replace("{{DEST}}", dest)
                    .replace("{{SSH_HOST}}", ssh_host)
                    .replace("{{TEMPLATE_PATH}}", &tmpl_path)
                    .replace(
                        "{{SSH_USER_KNOWN_HOSTS_FILE}}",
                        &cfg.ssh_user_known_hosts_file,
                    )
                    .replace(
                        "{{SSH_STRICT_HOST_KEY_CHECKING}}",
                        &cfg.ssh_strict_host_key_checking,
                    )
                    .replace("{{SSH_ADDRESS_FAMILY}}", &cfg.ssh_address_family)
                    .replace("{{SSH_LOG_LEVEL}}", &cfg.ssh_log_level)
                    .replace("{{SSH_CONNECT_TIMEOUT}}", &cfg.ssh_connect_timeout)
                    .replace(
                        "{{SSH_SERVER_ALIVE_INTERVAL}}",
                        &cfg.ssh_server_alive_interval,
                    )
                    .replace(
                        "{{SSH_SERVER_ALIVE_COUNT_MAX}}",
                        &cfg.ssh_server_alive_count_max,
                    )
                    .replace(
                        "{{SSH_STREAM_LOCAL_BIND_MASK}}",
                        &cfg.ssh_stream_local_bind_mask,
                    );
                out.push(r);
            }
        }
    }
    let mut rendered = out.join("\n");
    rendered.push('\n');
    rendered
}

/// Parse the leading executable token and remaining arguments of a `ProxyCommand` string.
/// Handles single/double-quoted leading executables and plain unquoted tokens.
/// Returns `None` for shell-builtin / env-assignment prefixes (e.g. `FOO=1 cmd`) that
/// cannot be safely rewritten by token replacement alone.
fn parse_first_command_token(cmd: &str) -> Option<(String, &str)> {
    let trimmed = cmd.trim_start();
    if trimmed.is_empty() {
        return None;
    }
    let first = trimmed.as_bytes()[0];
    if first == b'"' || first == b'\'' {
        let quote = first as char;
        let rest_after_open = &trimmed[1..];
        let close = rest_after_open.find(quote)?;
        let prog = rest_after_open[..close].to_string();
        let tail = &rest_after_open[close + 1..];
        if prog.is_empty() {
            return None;
        }
        return Some((prog, tail));
    }

    let end = trimmed
        .find(|c: char| c.is_whitespace())
        .unwrap_or(trimmed.len());
    let prog = &trimmed[..end];
    if prog.is_empty() || prog.contains('=') {
        return None;
    }
    Some((prog.to_string(), &trimmed[end..]))
}

/// Format an executable path safely for a POSIX shell command line (quoting if needed).
fn shell_quote_prog(path: &str) -> String {
    let safe = path
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '@' | ':'));
    if safe {
        path.to_string()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

/// Pin the executable of a `ProxyCommand` directive if it is outside launchd's minimal `PATH`.
pub fn pin_proxy_command_line(line: &str) -> String {
    let Some(pc_val) = line.strip_prefix("    ProxyCommand ") else {
        return line.to_string();
    };
    if pc_val.trim() == "none" {
        return line.to_string();
    }
    let Some((prog, tail)) = parse_first_command_token(pc_val) else {
        return line.to_string();
    };
    if find_in_path_env(&prog, LAUNCHD_PATH).is_some() {
        return line.to_string();
    }
    if let Some(abs) = find_in_path(&prog) {
        let abs_s = abs.to_string_lossy();
        let quoted = shell_quote_prog(&abs_s);
        eprintln!(
            "note: ProxyCommand '{prog}' pinned to {abs_s} (launchd's PATH doesn't include it)"
        );
        format!("    ProxyCommand {quoted}{tail}")
    } else {
        eprintln!("warning: ProxyCommand '{prog}' is not in launchd's PATH ({LAUNCHD_PATH});");
        eprintln!(
            "         the tunnel will fail under launchd — use an absolute path in ~/.ssh/config."
        );
        line.to_string()
    }
}

/// Render a raw tunnel's `ssh_config` (including `ProxyCommand` pinning and fallback IdentityAgent),
/// without modifying any live file yet.
pub fn build_raw_config(paths: &Paths, cfg: &Config, name: &str, dest: &str) -> Result<String> {
    let g = ssh_g(paths, dest)?;
    let ssh_host = format!("rex-tunnel-{name}");
    let refresh = system_agent_refresh_line(paths, cfg, &ssh_host, &g);
    let conn_lines: Vec<String> = ssh_connection_lines(&g)
        .into_iter()
        .map(|l| pin_proxy_command_line(&l))
        .collect();
    let auth_lines = ssh_auth_lines(&g);

    let mut rendered = render_ssh_template(
        paths,
        cfg,
        "ssh-raw.conf.tmpl",
        name,
        dest,
        &ssh_host,
        refresh.as_deref(),
        &conn_lines,
        &auth_lines,
    );
    append_identity_agent_fallback(paths, cfg, &mut rendered);
    Ok(rendered)
}

/// Render a workspace tunnel's `ssh_config` (including fallback IdentityAgent).
pub fn build_workspace_config(paths: &Paths, cfg: &Config, ws: &str) -> Result<String> {
    let dest = format!("workspace-{ws}");
    let g = ssh_g(paths, &dest)?;
    let refresh = system_agent_refresh_line(paths, cfg, &dest, &g);
    let auth_lines = ssh_auth_lines(&g);

    let mut rendered = render_ssh_template(
        paths,
        cfg,
        "ssh-workspace.conf.tmpl",
        ws,
        &dest,
        &dest,
        refresh.as_deref(),
        &[],
        &auth_lines,
    );
    append_identity_agent_fallback(paths, cfg, &mut rendered);
    Ok(rendered)
}

/// Append fallback `IdentityAgent "<sock>"` if no `    IdentityAgent ` directive is present.
pub fn append_identity_agent_fallback(paths: &Paths, cfg: &Config, rendered: &mut String) {
    if rendered
        .lines()
        .any(|l| l.starts_with("    IdentityAgent "))
    {
        return;
    }
    if let Some(agent_sock) = cfg.resolve_fallback_identity_agent(paths) {
        if !rendered.ends_with('\n') && !rendered.is_empty() {
            rendered.push('\n');
        }
        rendered.push_str(&format!("    IdentityAgent \"{agent_sock}\"\n"));
    }
}

/// Atomically write an ssh_config string to `dest`.
pub fn write_ssh_config_atomic(dest: &Path, rendered: &str) -> Result<()> {
    write_file_atomic(dest, rendered.as_bytes())
        .with_context(|| format!("failed to write {}", dest.display()))
}

/// Read the first `IdentityAgent` and `ForwardAgent` lines from a generated tunnel `ssh_config`.
pub fn parse_ssh_config_agents(ssh_cfg_path: &Path) -> (String, String) {
    let Ok(content) = fs::read_to_string(ssh_cfg_path) else {
        return (String::new(), String::new());
    };
    let mut id_agent = String::new();
    let mut fwd_agent = String::new();
    for line in content.lines() {
        if id_agent.is_empty() {
            if let Some(v) = line.strip_prefix("    IdentityAgent ") {
                id_agent = v.trim_matches('"').to_string();
            }
        }
        if fwd_agent.is_empty() {
            if let Some(v) = line.strip_prefix("    ForwardAgent ") {
                fwd_agent = v.trim_matches('"').to_string();
            }
        }
    }
    (id_agent, fwd_agent)
}

#[derive(Debug)]
pub struct ProbeOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub remote_rex: Option<String>,
    pub remote_sock: Option<String>,
    pub no_rex: bool,
}

/// Probe a raw tunnel remote over SSH to locate `rex` and its server socket.
pub fn raw_probe(
    paths: &Paths,
    ssh_cfg: &Path,
    host: &str,
    opt_remote_rex: &str,
    verbose: bool,
    err_file: &Path,
) -> Result<ProbeOutput> {
    let cands = if opt_remote_rex.is_empty() {
        r#"rex /usr/bin/rex /usr/local/bin/rex "$HOME/.local/bin/rex" /home/linuxbrew/.linuxbrew/bin/rex"#
            .to_string()
    } else {
        format!("\"{opt_remote_rex}\"")
    };
    let probe = format!(
        r#"for r in {cands}; do if command -v "$r" >/dev/null 2>&1; then "$r" server start >/dev/null 2>&1 && echo "REX=$(command -v "$r")" && "$r" server status --json && exit 0; fi; done; echo NO-REX; exit 3"#
    );
    let remote_cmd = format!("sh -c '{probe}'");

    if verbose {
        eprintln!("--- remote check command");
        eprintln!(
            "    {} -F {} -v -T -n {host} \"{remote_cmd}\"",
            paths.ssh_bin,
            ssh_cfg.display()
        );
    }

    let mut cmd = Command::new(&paths.ssh_bin);
    cmd.arg("-F").arg(ssh_cfg);
    if verbose {
        cmd.arg("-v");
    }
    cmd.arg("-T").arg("-n").arg(host).arg(&remote_cmd);

    let output = cmd
        .output()
        .with_context(|| format!("failed to run {} for remote probe", paths.ssh_bin))?;
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let _ = fs::write(err_file, &stderr);

    let mut remote_rex = None;
    let mut no_rex = false;
    for line in stdout.lines() {
        if let Some(r) = line.strip_prefix("REX=") {
            if remote_rex.is_none() && !r.is_empty() {
                remote_rex = Some(r.to_string());
            }
        }
        if line.trim() == "NO-REX" {
            no_rex = true;
        }
    }

    let remote_sock = extract_unix_endpoint(&stdout);
    let exit_code = output.status.code().unwrap_or(1);

    Ok(ProbeOutput {
        exit_code,
        stdout,
        stderr,
        remote_rex,
        remote_sock,
        no_rex,
    })
}

/// Extract `"endpoint": "unix://<path>"` from `rex server status --json` output.
pub fn extract_unix_endpoint(stdout: &str) -> Option<String> {
    if let Some(idx) = stdout.find('{') {
        if let Ok(val) = serde_json::from_str::<serde_json::Value>(&stdout[idx..]) {
            if let Some(ep) = val.get("endpoint").and_then(|v| v.as_str()) {
                if let Some(sock) = ep.strip_prefix("unix://") {
                    if !sock.is_empty() {
                        return Some(sock.to_string());
                    }
                }
            }
        }
    }
    let marker = "\"endpoint\":";
    if let Some(pos) = stdout.find(marker) {
        let rest = stdout[pos + marker.len()..].trim_start();
        if let Some(after_quote) = rest.strip_prefix("\"unix://") {
            if let Some(end) = after_quote.find('"') {
                let sock = &after_quote[..end];
                if !sock.is_empty() {
                    return Some(sock.to_string());
                }
            }
        }
    }
    None
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Single-pass quote-aware tokenizer for SSH config directive values.
/// Strips unquoted `#` comments (when `#` starts a token) while preserving `#` inside quotes.
fn tokenize_ssh_values(val: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut chars = val.chars().peekable();
    while let Some(&c) = chars.peek() {
        if c.is_whitespace() {
            chars.next();
            continue;
        }
        // Unquoted `#` at the start of a token starts an inline comment.
        if c == '#' {
            break;
        }
        if c == '"' || c == '\'' {
            let quote = c;
            chars.next();
            let mut tok = String::new();
            for ch in chars.by_ref() {
                if ch == quote {
                    break;
                }
                tok.push(ch);
            }
            if !tok.is_empty() {
                tokens.push(tok);
            }
        } else {
            let mut tok = String::new();
            while let Some(&ch) = chars.peek() {
                if ch.is_whitespace() {
                    break;
                }
                tok.push(ch);
                chars.next();
            }
            if !tok.is_empty() {
                tokens.push(tok);
            }
        }
    }
    tokens
}

/// Walk `~/.ssh/config` and its `Include` directives (excluding `~/.ssh/workspaces/*`),
/// returning `(host_alias, source_file)` in encounter order with wildcards/negations filtered.
/// Matches `__rex-tunnel-list-ssh-hosts` in `rex-tunnel.fish` (excluding hidden files in globs).
pub fn list_ssh_hosts(paths: &Paths) -> Vec<(String, PathBuf)> {
    let root = paths.ssh_dir.join("config");
    if !root.is_file() {
        return Vec::new();
    }

    let ws_dir_resolved =
        fs::canonicalize(paths.workspaces_dir()).unwrap_or_else(|_| paths.workspaces_dir());
    let glob_opts = MatchOptions {
        case_sensitive: true,
        require_literal_separator: true,
        require_literal_leading_dot: true,
    };

    let mut queue = VecDeque::new();
    queue.push_back(root);
    let mut visited: HashSet<PathBuf> = HashSet::new();
    let mut seen_hosts: HashSet<String> = HashSet::new();
    let mut results = Vec::new();

    while let Some(file) = queue.pop_front() {
        let real = fs::canonicalize(&file).unwrap_or_else(|_| file.clone());
        if !visited.insert(real.clone()) {
            continue;
        }
        if !file.is_file() {
            continue;
        }
        if real.starts_with(&ws_dir_resolved) {
            continue;
        }

        let Ok(content) = fs::read_to_string(&file) else {
            continue;
        };

        let mut pending_includes: Vec<PathBuf> = Vec::new();
        for raw_line in content.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((raw_key, raw_val)) = split_ssh_directive(line) else {
                continue;
            };
            let key = raw_key.to_ascii_lowercase();

            match key.as_str() {
                "include" => {
                    for tok in tokenize_ssh_values(raw_val) {
                        let expanded = expand_tilde_str(&tok, &paths.home);
                        let full = if expanded.starts_with('/') {
                            PathBuf::from(&expanded)
                        } else {
                            paths.ssh_dir.join(&expanded)
                        };
                        let norm = normalize_lexical(&full);
                        let pat = norm.to_string_lossy();
                        if pat.contains('*') || pat.contains('?') || pat.contains('[') {
                            if let Ok(entries) = glob::glob_with(&pat, glob_opts) {
                                let mut matched: Vec<PathBuf> =
                                    entries.flatten().filter(|p| p.is_file()).collect();
                                matched.sort();
                                matched.dedup();
                                pending_includes.extend(matched);
                            }
                        } else if norm.is_file() {
                            pending_includes.push(norm);
                        }
                    }
                }
                "host" => {
                    for h in tokenize_ssh_values(raw_val) {
                        if h.is_empty() || h.contains('*') || h.contains('?') || h.starts_with('!')
                        {
                            continue;
                        }
                        if seen_hosts.insert(h.clone()) {
                            results.push((h, file.clone()));
                        }
                    }
                }
                _ => {}
            }
        }

        for inc in pending_includes.into_iter().rev() {
            queue.push_front(inc);
        }
    }

    results
}

fn split_ssh_directive(line: &str) -> Option<(&str, &str)> {
    let key_end = line
        .find(|c: char| c.is_whitespace() || c == '=')
        .filter(|&i| i > 0)?;
    let key = &line[..key_end];
    if !key.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    let rest = line[key_end..].trim_start();
    let val = rest.strip_prefix('=').unwrap_or(rest).trim_start();
    if val.is_empty() {
        return None;
    }
    Some((key, val))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn auth_and_connection_lines_match_ssh_g() {
        let g = vec![
            "hostname 10.0.0.5".into(),
            "user alice".into(),
            "port 2222".into(),
            "proxyjump none".into(),
            "proxycommand cloudflared access ssh --hostname %h".into(),
            "identitiesonly yes".into(),
            "forwardagent yes".into(),
            "identityfile ~/.ssh/id_ed25519".into(),
            "certificatefile none".into(),
            "identityagent SSH_AUTH_SOCK".into(),
        ];
        let conn = ssh_connection_lines(&g);
        assert_eq!(
            conn,
            vec![
                "    HostName 10.0.0.5",
                "    User alice",
                "    Port 2222",
                "    ProxyCommand cloudflared access ssh --hostname %h",
            ]
        );
        let auth = ssh_auth_lines(&g);
        assert_eq!(
            auth,
            vec![
                "    IdentitiesOnly yes",
                "    ForwardAgent yes",
                "    IdentityFile \"~/.ssh/id_ed25519\"",
            ]
        );
    }

    #[test]
    fn extract_unix_endpoint_parses_json() {
        let out =
            "REX=/usr/bin/rex\n{\"status\":\"running\",\"endpoint\":\"unix:///run/rex.sock\"}\n";
        assert_eq!(extract_unix_endpoint(out).as_deref(), Some("/run/rex.sock"));
    }

    #[test]
    fn quoted_hosts_with_trailing_comments_parse_cleanly() {
        let toks = tokenize_ssh_values("\"my-host\" other # trailing comment");
        assert_eq!(toks, vec!["my-host", "other"]);
    }

    #[test]
    fn shell_quote_prog_quotes_paths_with_spaces() {
        assert_eq!(
            shell_quote_prog("/usr/local/bin/proxy"),
            "/usr/local/bin/proxy"
        );
        assert_eq!(
            shell_quote_prog("/Users/me/My Tools/proxy"),
            "'/Users/me/My Tools/proxy'"
        );
    }

    #[test]
    fn list_ssh_hosts_walks_includes_and_skips_hidden_workspaces_and_wildcards() {
        let dir = tempdir().unwrap();
        let ssh_dir = dir.path().join(".ssh");
        let conf_d = ssh_dir.join("config.d");
        let ws_dir = ssh_dir.join("workspaces");
        fs::create_dir_all(&conf_d).unwrap();
        fs::create_dir_all(&ws_dir).unwrap();

        fs::write(
            ssh_dir.join("config"),
            "Include config.d/*.conf\nInclude workspaces/*.config\n\nHost * !bad\n    ServerAliveInterval 60\n\nHost \"prod-box\" staging # comment\n    User deploy\n",
        )
        .unwrap();
        fs::write(
            conf_d.join("01-home.conf"),
            "Host homejump # comment\n    HostName 192.168.1.10\n",
        )
        .unwrap();
        fs::write(
            conf_d.join(".hidden.conf"),
            "Host hiddenbox\n    HostName 192.168.1.99\n",
        )
        .unwrap();
        fs::write(
            ws_dir.join("myws.config"),
            "Host workspace-myws\n    HostName 10.1.2.3\n",
        )
        .unwrap();

        let paths = Paths {
            home: dir.path().to_path_buf(),
            state_dir: dir.path().join("state"),
            config_dir: dir.path().join("cfg"),
            agents_dir: dir.path().join("agents"),
            ssh_dir,
            ssh_bin: "ssh".into(),
            state_dir_overridden: false,
            config_dir_overridden: false,
            agents_dir_overridden: false,
            ssh_bin_overridden: false,
        };
        let hosts = list_ssh_hosts(&paths);
        let names: Vec<&str> = hosts.iter().map(|(h, _)| h.as_str()).collect();
        assert_eq!(names, vec!["prod-box", "staging", "homejump"]);
    }
}
