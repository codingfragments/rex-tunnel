use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use crate::paths::{expand_tilde, is_socket, Paths};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Error = 1,
    Warn = 2,
    Info = 3,
    Debug = 4,
}

impl LogLevel {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "error" | "err" => Self::Error,
            "warn" | "warning" => Self::Warn,
            "info" => Self::Info,
            "debug" => Self::Debug,
            _ => Self::Info,
        }
    }

    pub fn tag(self) -> &'static str {
        match self {
            Self::Error => "ERROR",
            Self::Warn => "WARN",
            Self::Info => "INFO",
            Self::Debug => "DEBUG",
        }
    }
}

/// Parse a `KEY=VALUE` file (`.env`, `.state`, `config.env`).
///
/// Mirrors the Fish/Bash behavior:
/// - Leading whitespace is trimmed; blank lines and `#` comments are skipped.
/// - Lines without `=` are ignored.
/// - Matching outer `"..."` or `'...'` quotes around the value are stripped.
/// - If a key appears multiple times, the last occurrence wins.
pub fn parse_kv_file(path: &Path) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Ok(content) = fs::read_to_string(path) else {
        return map;
    };
    parse_kv_str(&content, &mut map);
    map
}

pub fn parse_kv_str(content: &str, out: &mut HashMap<String, String>) {
    for raw_line in content.lines() {
        let line = raw_line.trim_start();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v_raw)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        if key.is_empty() {
            continue;
        }
        let val = strip_matching_quotes(v_raw);
        out.insert(key.to_string(), val.to_string());
    }
}

fn strip_matching_quotes(s: &str) -> &str {
    if s.len() >= 2
        && ((s.starts_with('"') && s.ends_with('"')) || (s.starts_with('\'') && s.ends_with('\'')))
    {
        &s[1..s.len() - 1]
    } else {
        s
    }
}

/// Global configuration loaded from `~/.config/codingfragments/rex-tunnel/config.env`
/// with built-in defaults.
#[derive(Debug, Clone)]
pub struct Config {
    pub workspace_remote_sock: String,
    pub workspace_remote_rex: String,

    pub ssh_connect_timeout: String,
    pub ssh_server_alive_interval: String,
    pub ssh_server_alive_count_max: String,
    pub ssh_log_level: String,
    pub ssh_strict_host_key_checking: String,
    pub ssh_user_known_hosts_file: String,
    pub ssh_stream_local_bind_mask: String,
    pub ssh_address_family: String,

    pub default_identity_agent: Option<String>,
    pub launchd_throttle_interval: u64,

    pub retry_initial_delay: u64,
    pub retry_max_delay: u64,
    pub retry_backoff_factor: u64,
    pub retry_transient_max_attempts: u64,
    pub retry_stable_seconds: u64,

    pub retry_auth_initial_delay: u64,
    pub retry_auth_max_delay: u64,
    pub retry_auth_max_attempts: u64,

    pub retry_permanent_initial_delay: u64,
    pub retry_permanent_max_delay: u64,
    pub retry_permanent_max_attempts: u64,

    pub retry_unknown_initial_delay: u64,
    pub retry_unknown_max_delay: u64,
    pub retry_unknown_max_attempts: u64,

    pub retry_jitter_pct: u64,

    pub log_level_raw: String,
    pub log_level: LogLevel,
    /// `None` when `CENTRAL_LOG_FILE=` is explicitly empty (disabled).
    pub central_log_file: Option<PathBuf>,

    pub system_agent_refresh_script: String,
}

impl Config {
    pub fn load(paths: &Paths) -> Self {
        let kv = parse_kv_file(&paths.config_env());
        Self::from_kv(&kv, paths)
    }

    /// Load global `config.env` then apply per-tunnel `<name>.env` overrides
    /// (for retry/backoff, logging, remote defaults).
    pub fn load_with_tunnel_overrides(paths: &Paths, name: &str) -> Self {
        let mut kv = parse_kv_file(&paths.config_env());
        let per_tunnel = parse_kv_file(&paths.env_file(name));
        for (k, v) in per_tunnel {
            // Only apply non-empty overrides except CENTRAL_LOG_FILE which can be explicitly emptied.
            if k == "CENTRAL_LOG_FILE" || !v.is_empty() {
                kv.insert(k, v);
            }
        }
        Self::from_kv(&kv, paths)
    }

    pub fn from_kv(kv: &HashMap<String, String>, paths: &Paths) -> Self {
        let get_str = |k: &str, default: &str| -> String {
            kv.get(k)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| default.to_string())
        };
        let get_u64 = |k: &str, default: u64| -> u64 {
            kv.get(k)
                .and_then(|v| v.trim().parse::<u64>().ok())
                .unwrap_or(default)
        };

        let log_level_raw = get_str("LOG_LEVEL", "info");
        let log_level = LogLevel::parse(&log_level_raw);

        // If CENTRAL_LOG_FILE is absent, default to `<state_dir>/rex-tunnel.log`.
        // If present and empty, central logging is explicitly disabled.
        let central_log_file = match kv.get("CENTRAL_LOG_FILE") {
            Some(v) if v.is_empty() => None,
            Some(v) => Some(expand_tilde(v, &paths.home)),
            None => Some(paths.default_central_log()),
        };

        let default_identity_agent = kv
            .get("DEFAULT_IDENTITY_AGENT")
            .filter(|v| !v.is_empty())
            .cloned();

        Self {
            workspace_remote_sock: get_str(
                "WORKSPACE_REMOTE_SOCK",
                "/home/bits/.local/state/rex/run/server.sock",
            ),
            workspace_remote_rex: get_str("WORKSPACE_REMOTE_REX", "/usr/bin/rex"),
            ssh_connect_timeout: get_str("SSH_CONNECT_TIMEOUT", "5"),
            ssh_server_alive_interval: get_str("SSH_SERVER_ALIVE_INTERVAL", "5"),
            ssh_server_alive_count_max: get_str("SSH_SERVER_ALIVE_COUNT_MAX", "3"),
            ssh_log_level: get_str("SSH_LOG_LEVEL", "ERROR"),
            ssh_strict_host_key_checking: get_str("SSH_STRICT_HOST_KEY_CHECKING", "accept-new"),
            ssh_user_known_hosts_file: get_str("SSH_USER_KNOWN_HOSTS_FILE", "~/.ssh/known_hosts"),
            ssh_stream_local_bind_mask: get_str("SSH_STREAM_LOCAL_BIND_MASK", "0177"),
            ssh_address_family: get_str("SSH_ADDRESS_FAMILY", "inet"),
            default_identity_agent,
            launchd_throttle_interval: get_u64("LAUNCHD_THROTTLE_INTERVAL", 15),
            retry_initial_delay: get_u64("RETRY_INITIAL_DELAY", 20),
            retry_max_delay: get_u64("RETRY_MAX_DELAY", 300),
            retry_backoff_factor: get_u64("RETRY_BACKOFF_FACTOR", 3),
            retry_transient_max_attempts: get_u64("RETRY_TRANSIENT_MAX_ATTEMPTS", 0),
            retry_stable_seconds: get_u64("RETRY_STABLE_SECONDS", 30),
            retry_auth_initial_delay: get_u64("RETRY_AUTH_INITIAL_DELAY", 30),
            retry_auth_max_delay: get_u64("RETRY_AUTH_MAX_DELAY", 300),
            retry_auth_max_attempts: get_u64("RETRY_AUTH_MAX_ATTEMPTS", 4),
            retry_permanent_initial_delay: get_u64("RETRY_PERMANENT_INITIAL_DELAY", 30),
            retry_permanent_max_delay: get_u64("RETRY_PERMANENT_MAX_DELAY", 120),
            retry_permanent_max_attempts: get_u64("RETRY_PERMANENT_MAX_ATTEMPTS", 3),
            retry_unknown_initial_delay: get_u64("RETRY_UNKNOWN_INITIAL_DELAY", 20),
            retry_unknown_max_delay: get_u64("RETRY_UNKNOWN_MAX_DELAY", 300),
            retry_unknown_max_attempts: get_u64("RETRY_UNKNOWN_MAX_ATTEMPTS", 5),
            retry_jitter_pct: get_u64("RETRY_JITTER_PCT", 10),
            log_level_raw,
            log_level,
            central_log_file,
            system_agent_refresh_script: get_str(
                "SYSTEM_AGENT_REFRESH_SCRIPT",
                "~/bin/ssh-refresh-system-agent",
            ),
        }
    }

    /// Resolve a fallback IdentityAgent socket when `~/.ssh/config` didn't pin one.
    ///
    /// Order:
    /// 1. `DEFAULT_IDENTITY_AGENT` in `config.env`
    /// 2. `FLAG_SSH_AGENT_OP` env var (omd feature-flag compat, unless `FLAG_SSH_AGENT_OP_DISABLED` is set)
    /// 3. `$FEATURE_DIR/features/ssh-agent-op` file (omd feature-flag compat, unless `.disabled` exists)
    ///
    /// Returns the expanded path only if it points to an existing Unix socket.
    pub fn resolve_fallback_identity_agent(&self, paths: &Paths) -> Option<String> {
        let mut candidate = self.default_identity_agent.clone();

        if candidate.is_none() && env::var_os("FLAG_SSH_AGENT_OP_DISABLED").is_none() {
            if let Ok(v) = env::var("FLAG_SSH_AGENT_OP") {
                if !v.is_empty() {
                    candidate = Some(v);
                }
            } else if let Ok(fdir) = env::var("FEATURE_DIR") {
                let dir = PathBuf::from(fdir).join("features");
                let disabled = dir.join("ssh-agent-op.disabled");
                let enabled = dir.join("ssh-agent-op");
                if !disabled.exists() && enabled.is_file() {
                    if let Ok(contents) = fs::read_to_string(&enabled) {
                        let trimmed = contents.trim_end_matches('\n').to_string();
                        if !trimmed.is_empty() {
                            candidate = Some(trimmed);
                        }
                    }
                }
            }
        }

        let cand = candidate?;
        let expanded = expand_tilde(&cand, &paths.home);
        if is_socket(&expanded) {
            Some(expanded.to_string_lossy().into_owned())
        } else {
            None
        }
    }
}

/// Check if television bare-command auto-launch is disabled via omd feature flags.
pub fn is_television_flag_disabled() -> bool {
    if env::var_os("FLAG_TELEVISION_DISABLED").is_some() {
        return true;
    }
    if let Ok(fdir) = env::var("FEATURE_DIR") {
        let disabled = PathBuf::from(fdir).join("features/television.disabled");
        if disabled.exists() {
            return true;
        }
    }
    false
}

/// Per-tunnel settings stored in `~/.local/state/rex-tunnels/<name>.env`.
#[derive(Debug, Clone)]
pub struct TunnelEnv {
    pub tunnel_type: String,
    pub dest: String,
    pub ssh_host: String,
    pub remote_sock: String,
    pub remote_rex: String,
    pub opt_remote_socket: String,
    pub opt_remote_rex: String,
}

impl TunnelEnv {
    /// Load `<name>.env`, filling legacy workspace defaults when keys/file are absent.
    pub fn load(paths: &Paths, name: &str, cfg: &Config) -> Self {
        let kv = parse_kv_file(&paths.env_file(name));
        let get = |k: &str, default: &str| -> String {
            kv.get(k)
                .filter(|v| !v.is_empty())
                .cloned()
                .unwrap_or_else(|| default.to_string())
        };
        let default_host = format!("workspace-{name}");
        Self {
            tunnel_type: get("TYPE", "workspace"),
            dest: get("DEST", &default_host),
            ssh_host: get("SSH_HOST", &default_host),
            remote_sock: get("REMOTE_SOCK", &cfg.workspace_remote_sock),
            remote_rex: get("REMOTE_REX", &cfg.workspace_remote_rex),
            opt_remote_socket: kv.get("OPT_REMOTE_SOCKET").cloned().unwrap_or_default(),
            opt_remote_rex: kv.get("OPT_REMOTE_REX").cloned().unwrap_or_default(),
        }
    }

    pub fn format_env_file(&self) -> String {
        if self.tunnel_type == "raw" {
            format!(
                "TYPE=raw\nDEST={}\nSSH_HOST={}\nREMOTE_SOCK={}\nREMOTE_REX={}\nOPT_REMOTE_SOCKET={}\nOPT_REMOTE_REX={}\n",
                self.dest,
                self.ssh_host,
                self.remote_sock,
                self.remote_rex,
                self.opt_remote_socket,
                self.opt_remote_rex
            )
        } else {
            format!(
                "TYPE=workspace\nDEST={}\nSSH_HOST={}\nREMOTE_SOCK={}\nREMOTE_REX={}\n",
                self.dest, self.ssh_host, self.remote_sock, self.remote_rex
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_kv_handles_comments_quotes_and_last_wins() {
        let mut map = HashMap::new();
        parse_kv_str(
            r#"
# comment
  FOO=bar
QUOTED="hello world"
SINGLE='single val'
EMPTY=
FOO=override
NO_EQUALS_LINE
"#,
            &mut map,
        );
        assert_eq!(map.get("FOO").map(String::as_str), Some("override"));
        assert_eq!(map.get("QUOTED").map(String::as_str), Some("hello world"));
        assert_eq!(map.get("SINGLE").map(String::as_str), Some("single val"));
        assert_eq!(map.get("EMPTY").map(String::as_str), Some(""));
        assert!(!map.contains_key("NO_EQUALS_LINE"));
    }

    #[test]
    fn central_log_empty_disables_logging() {
        let paths = Paths {
            home: PathBuf::from("/Users/test"),
            state_dir: PathBuf::from("/Users/test/.local/state/rex-tunnels"),
            config_dir: PathBuf::from("/Users/test/.config/codingfragments/rex-tunnel"),
            agents_dir: PathBuf::from("/Users/test/Library/LaunchAgents"),
            ssh_dir: PathBuf::from("/Users/test/.ssh"),
            ssh_bin: "ssh".to_string(),
        };
        let mut kv = HashMap::new();
        let cfg_default = Config::from_kv(&kv, &paths);
        assert_eq!(
            cfg_default.central_log_file,
            Some(PathBuf::from(
                "/Users/test/.local/state/rex-tunnels/rex-tunnel.log"
            ))
        );

        kv.insert("CENTRAL_LOG_FILE".to_string(), String::new());
        let cfg_disabled = Config::from_kv(&kv, &paths);
        assert_eq!(cfg_disabled.central_log_file, None);
    }
}
