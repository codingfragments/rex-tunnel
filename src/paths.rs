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
    pub state_dir_overridden: bool,
    pub config_dir_overridden: bool,
    pub agents_dir_overridden: bool,
    pub ssh_bin_overridden: bool,
}

impl Paths {
    pub fn from_env() -> Self {
        let home = env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/"));

        let state_override = env::var("REX_TUNNEL_STATE_DIR")
            .ok()
            .filter(|s| !s.is_empty());
        let state_dir_overridden = state_override.is_some();
        let state_dir = state_override
            .map(|s| absolutize(&expand_tilde(&s, &home)))
            .unwrap_or_else(|| home.join(".local/state/rex-tunnels"));

        let config_override = env::var("REX_TUNNEL_CONFIG_DIR")
            .ok()
            .filter(|s| !s.is_empty());
        let config_dir_overridden = config_override.is_some();
        let config_dir = config_override
            .map(|s| absolutize(&expand_tilde(&s, &home)))
            .unwrap_or_else(|| home.join(".config/codingfragments/rex-tunnel"));

        let agents_override = env::var("REX_TUNNEL_AGENTS_DIR")
            .ok()
            .filter(|s| !s.is_empty());
        let agents_dir_overridden = agents_override.is_some();
        let agents_dir = agents_override
            .map(|s| absolutize(&expand_tilde(&s, &home)))
            .unwrap_or_else(|| home.join("Library/LaunchAgents"));

        let ssh_dir = home.join(".ssh");

        let ssh_override = env::var("REX_TUNNEL_SSH_BIN")
            .ok()
            .filter(|s| !s.is_empty());
        let ssh_bin_overridden = ssh_override.is_some();
        let ssh_bin = ssh_override.unwrap_or_else(|| "ssh".to_string());

        Self {
            home,
            state_dir,
            config_dir,
            agents_dir,
            ssh_dir,
            ssh_bin,
            state_dir_overridden,
            config_dir_overridden,
            agents_dir_overridden,
            ssh_bin_overridden,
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

    pub fn lock_file(&self, name: &str) -> PathBuf {
        self.state_dir.join(format!("{name}.lock"))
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

    /// Resolve the Television cable directory (`REX_TUNNEL_TV_CABLE_DIR`,
    /// else `XDG_CONFIG_HOME/television/cable`, else `~/.config/television/cable`).
    pub fn tv_cable_dir(&self) -> PathBuf {
        if let Ok(d) = env::var("REX_TUNNEL_TV_CABLE_DIR") {
            if !d.is_empty() {
                return absolutize(&expand_tilde(&d, &self.home));
            }
        }
        if let Ok(xdg) = env::var("XDG_CONFIG_HOME") {
            if !xdg.is_empty() {
                return absolutize(&expand_tilde(&xdg, &self.home)).join("television/cable");
            }
        }
        self.home.join(".config/television/cable")
    }

    /// Resolve the mise data directory respecting `MISE_DATA_DIR`, `XDG_DATA_HOME`,
    /// and the default `~/.local/share/mise`.
    pub fn mise_data_dir(&self) -> PathBuf {
        if let Ok(d) = env::var("MISE_DATA_DIR") {
            if !d.is_empty() {
                return expand_tilde(&d, &self.home);
            }
        }
        if let Ok(xdg) = env::var("XDG_DATA_HOME") {
            if !xdg.is_empty() {
                return expand_tilde(&xdg, &self.home).join("mise");
            }
        }
        self.home.join(".local/share/mise")
    }

    /// Resolve a stable binary path for launchd `ProgramArguments`.
    ///
    /// Order of preference:
    /// 1. `REX_TUNNEL_RUNNER_BIN` env var (for tests / explicit overrides)
    /// 2. If running from a mise install directory (supporting `MISE_DATA_DIR`,
    ///    `XDG_DATA_HOME`, and `~/.local/share/mise`, plus nested `bin/` layouts):
    ///    - `<mise_data>/shims/rex-tunnel` (execve's directly, respects mise version pins)
    ///    - sibling `global` or `latest` symlink (`rex-tunnel` or `bin/rex-tunnel`)
    /// 3. `std::env::current_exe()`
    pub fn resolve_runner_program(&self) -> PathBuf {
        if let Ok(override_bin) = env::var("REX_TUNNEL_RUNNER_BIN") {
            if !override_bin.is_empty() {
                return absolutize(&expand_tilde(&override_bin, &self.home));
            }
        }

        let current = env::current_exe().unwrap_or_else(|_| PathBuf::from("rex-tunnel"));
        let current_canon = fs::canonicalize(&current).unwrap_or_else(|_| current.clone());
        let mise_data = self.mise_data_dir();
        let mise_installs = mise_data.join("installs");
        let mise_installs_canon =
            fs::canonicalize(&mise_installs).unwrap_or_else(|_| mise_installs.clone());

        if let Ok(rel) = current_canon.strip_prefix(&mise_installs_canon) {
            let shim = mise_data.join("shims/rex-tunnel");
            if is_executable(&shim) {
                return shim;
            }
            // rel = <tool>/<version>/[bin/]rex-tunnel
            let mut comps = rel.components();
            if let Some(tool_comp) = comps.next() {
                let tool_dir = mise_installs.join(tool_comp.as_os_str());
                for alias in ["global", "latest"] {
                    for sub in ["rex-tunnel", "bin/rex-tunnel"] {
                        let cand = tool_dir.join(alias).join(sub);
                        if is_executable(&cand) {
                            return cand;
                        }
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

    /// List available workspace names from `~/.ssh/workspaces/*.config`
    /// (excluding hidden files and `00-*`).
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
                if fname.starts_with('.') || fname.starts_with("00-") {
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

pub fn absolutize(path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else if let Ok(cwd) = env::current_dir() {
        cwd.join(path)
    } else {
        path.to_path_buf()
    }
}

/// Read an optional file: returns `Ok(None)` strictly on `ErrorKind::NotFound`,
/// propagating any real I/O or permission error.
pub fn read_optional_file(path: &Path) -> std::io::Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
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

/// Atomically write `content` to `dest` via a sibling temporary file + rename.
/// Cleans up the temporary file on error.
pub fn write_file_atomic(dest: &Path, content: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp_name = format!(
        ".{}.tmp.{}",
        dest.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("rex-tunnel"),
        std::process::id()
    );
    let tmp_path = dest.with_file_name(tmp_name);
    if let Err(e) = fs::write(&tmp_path, content) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp_path, dest) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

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

    #[test]
    fn list_workspace_names_skips_hidden_and_00() {
        let dir = tempdir().unwrap();
        let ws_dir = dir.path().join(".ssh/workspaces");
        fs::create_dir_all(&ws_dir).unwrap();
        fs::write(ws_dir.join(".secret.config"), "").unwrap();
        fs::write(ws_dir.join("00-common.config"), "").unwrap();
        fs::write(ws_dir.join("dev.config"), "").unwrap();

        let paths = Paths {
            home: dir.path().to_path_buf(),
            state_dir: dir.path().join("state"),
            config_dir: dir.path().join("cfg"),
            agents_dir: dir.path().join("agents"),
            ssh_dir: dir.path().join(".ssh"),
            ssh_bin: "ssh".into(),
            state_dir_overridden: false,
            config_dir_overridden: false,
            agents_dir_overridden: false,
            ssh_bin_overridden: false,
        };
        assert_eq!(paths.list_workspace_names(), vec!["dev"]);
    }
}
