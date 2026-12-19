use std::env;
use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Centralized path layout for rex-tunnel, supporting env-var overrides
/// (useful for both user customization and isolated tests).
#[derive(Debug, Clone)]
pub struct Paths {
    pub home: PathBuf,
    pub state_dir: PathBuf,
    pub config_dir: PathBuf,
    pub agents_dir: PathBuf,
    pub ssh_dir: PathBuf,
    pub ssh_bin: String,
}

impl Paths {
    pub fn from_env() -> Self {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));

        let state_dir = env::var("REX_TUNNEL_STATE_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde(&s, &home))
            .unwrap_or_else(|| home.join(".local/state/rex-tunnels"));

        let config_dir = env::var("REX_TUNNEL_CONFIG_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde(&s, &home))
            .unwrap_or_else(|| home.join(".config/codingfragments/rex-tunnel"));

        let agents_dir = env::var("REX_TUNNEL_AGENTS_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(|s| expand_tilde(&s, &home))
            .unwrap_or_else(|| home.join("Library/LaunchAgents"));

        let ssh_dir = home.join(".ssh");

        let ssh_bin = env::var("REX_TUNNEL_SSH_BIN")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "ssh".to_string());

        Self {
            home,
            state_dir,
            config_dir,
            agents_dir,
            ssh_dir,
            ssh_bin,
        }
    }

    pub fn config_env(&self) -> PathBuf {
        self.config_dir.join("config.env")
    }

    pub fn template_file(&self, tmpl_name: &str) -> PathBuf {
        self.config_dir.join(tmpl_name)
    }

    pub fn workspaces_dir(&self) -> PathBuf {
        self.ssh_dir.join("workspaces")
    }

    pub fn workspace_config(&self, name: &str) -> PathBuf {
        self.workspaces_dir().join(format!("{name}.config"))
    }

    pub fn ssh_config(&self, name: &str) -> PathBuf {
        self.state_dir.join(format!("{name}.ssh_config"))
    }

    pub fn env_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(format!("{name}.env"))
    }

    pub fn state_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(format!("{name}.state"))
    }

    pub fn log_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(format!("{name}.log"))
    }

    pub fn ssh_err_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(format!("{name}.ssh-err"))
    }

    pub fn sock_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(format!("{name}.sock"))
    }

    pub fn sock_url(&self, name: &str) -> String {
        format!("unix://{}", self.sock_file(name).display())
    }

    pub fn plist_label(&self, name: &str) -> String {
        format!("local.rex-tunnel.{name}")
    }

    pub fn plist_file(&self, name: &str) -> PathBuf {
        self.agents_dir
            .join(format!("{}.plist", self.plist_label(name)))
    }

    pub fn default_central_log(&self) -> PathBuf {
        self.state_dir.join("rex-tunnel.log")
    }

    pub fn rex_app_bin(&self) -> PathBuf {
        self.home.join(
            "Library/Application Support/com.superlogical.rex/RexServer/Versions/Current/Rex Server.app/Contents/MacOS/rex",
        )
    }

    pub fn rex_pick_lua(&self) -> PathBuf {
        self.home.join(".config/rex/lib/pick.lua")
    }

    /// Resolve a stable binary path for launchd `ProgramArguments`.
    ///
    /// Order of preference:
    /// 1. `REX_TUNNEL_RUNNER_BIN` env var (for tests / explicit overrides)
    /// 2. If running from a mise install directory:
    ///    - `~/.local/share/mise/shims/rex-tunnel` (execve's directly, respects mise version pins)
    ///    - sibling `latest/rex-tunnel` or `global/rex-tunnel` symlink
    /// 3. `std::env::current_exe()`
    pub fn resolve_runner_program(&self) -> PathBuf {
        if let Ok(override_bin) = env::var("REX_TUNNEL_RUNNER_BIN") {
            if !override_bin.is_empty() {
                return expand_tilde(&override_bin, &self.home);
            }
        }

        let current = env::current_exe().unwrap_or_else(|_| PathBuf::from("rex-tunnel"));
        let mise_installs = self.home.join(".local/share/mise/installs");
        if current.starts_with(&mise_installs) {
            let shim = self.home.join(".local/share/mise/shims/rex-tunnel");
            if is_executable(&shim) {
                return shim;
            }
            // current = .../<tool>/<version>/rex-tunnel -> check .../<tool>/latest/rex-tunnel
            if let Some(tool_dir) = current.parent().and_then(|v| v.parent()) {
                for alias in ["global", "latest"] {
                    let cand = tool_dir.join(alias).join("rex-tunnel");
                    if is_executable(&cand) {
                        return cand;
                    }
                }
            }
        }

        current
    }

    /// List installed tunnel names sorted alphabetically by scanning `LaunchAgents`.
    pub fn list_installed_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        let Ok(entries) = fs::read_dir(&self.agents_dir) else {
            return names;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                if let Some(rest) = fname.strip_prefix("local.rex-tunnel.") {
                    if let Some(name) = rest.strip_suffix(".plist") {
                        if !name.is_empty() {
                            names.push(name.to_string());
                        }
                    }
                }
            }
        }
        names.sort();
        names
    }

    /// List available workspace names from `~/.ssh/workspaces/*.config` (excluding `00-*`).
    pub fn list_workspace_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        let Ok(entries) = fs::read_dir(self.workspaces_dir()) else {
            return names;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            if let Some(fname) = path.file_name().and_then(|s| s.to_str()) {
                if fname.starts_with("00-") {
                    continue;
                }
                if let Some(ws) = fname.strip_suffix(".config") {
                    if !ws.is_empty() {
                        names.push(ws.to_string());
                    }
                }
            }
        }
        names.sort();
        names
    }
}

/// Expand a leading `~/` to `home`.
pub fn expand_tilde(path: &str, home: &Path) -> PathBuf {
    if let Some(rest) = path.strip_prefix("~/") {
        home.join(rest)
    } else if path == "~" {
        home.to_path_buf()
    } else {
        PathBuf::from(path)
    }
}

/// Expand a leading `~/` to `home` and return as String.
pub fn expand_tilde_str(path: &str, home: &Path) -> String {
    expand_tilde(path, home).to_string_lossy().into_owned()
}

/// Validate a tunnel name: `^[A-Za-z0-9][A-Za-z0-9._-]*$`.
pub fn is_valid_tunnel_name(name: &str) -> bool {
    let mut chars = name.chars();
    match chars.next() {
        Some(c) if c.is_ascii_alphanumeric() => {}
        _ => return false,
    }
    chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

/// Check whether `path` exists and has an executable bit set (following symlinks).
pub fn is_executable(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
        .unwrap_or(false)
}

/// Check whether `path` exists and is a Unix domain socket.
pub fn is_socket(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.file_type().is_socket())
        .unwrap_or(false)
}

/// Search `PATH` (or a custom colon-separated `path_env`) for an executable binary.
pub fn find_in_path_env(prog: &str, path_env: &str) -> Option<PathBuf> {
    if prog.is_empty() {
        return None;
    }
    if prog.contains('/') {
        let p = PathBuf::from(prog);
        return if is_executable(&p) { Some(p) } else { None };
    }
    for dir in env::split_paths(path_env) {
        let cand = dir.join(prog);
        if is_executable(&cand) {
            return Some(cand);
        }
    }
    None
}

/// Search the current process's `PATH` for an executable binary.
pub fn find_in_path(prog: &str) -> Option<PathBuf> {
    let path_env = env::var("PATH").unwrap_or_default();
    find_in_path_env(prog, &path_env)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_tunnel_names() {
        assert!(is_valid_tunnel_name("my-ws"));
        assert!(is_valid_tunnel_name("a"));
        assert!(is_valid_tunnel_name("01_host.local"));
        assert!(!is_valid_tunnel_name(""));
        assert!(!is_valid_tunnel_name("-leading-dash"));
        assert!(!is_valid_tunnel_name(".hidden"));
        assert!(!is_valid_tunnel_name("has space"));
        assert!(!is_valid_tunnel_name("a/b"));
    }

    #[test]
    fn expand_tilde_works() {
        let home = Path::new("/Users/tester");
        assert_eq!(
            expand_tilde("~/foo/bar", home),
            PathBuf::from("/Users/tester/foo/bar")
        );
        assert_eq!(expand_tilde("~", home), PathBuf::from("/Users/tester"));
        assert_eq!(expand_tilde("/abs/path", home), PathBuf::from("/abs/path"));
        assert_eq!(expand_tilde("rel/path", home), PathBuf::from("rel/path"));
    }
}
