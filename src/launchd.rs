use std::collections::HashMap;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use serde_json::json;

use crate::config::Config;
use crate::paths::{absolutize, find_in_path, find_in_path_env, Paths};
use crate::ssh::LAUNCHD_PATH;

const MAX_PARALLEL_QUERIES: usize = 8;

#[derive(Debug, Clone)]
pub struct AgentStatus {
    pub state: String,
    pub pid: Option<u32>,
}

impl Default for AgentStatus {
    fn default() -> Self {
        Self {
            state: "stopped".to_string(),
            pid: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BootoutOutcome {
    Stopped,
    NotLoaded,
}

#[derive(Debug, Clone)]
pub enum KeepAliveSetting {
    OnCrash,
    Bool(bool),
    String(String),
    Unknown,
}

impl KeepAliveSetting {
    pub fn display(&self) -> String {
        match self {
            Self::OnCrash => "on-crash".to_string(),
            Self::Bool(b) => b.to_string(),
            Self::String(s) => s.clone(),
            Self::Unknown => String::new(),
        }
    }

    pub fn to_json(&self) -> serde_json::Value {
        match self {
            Self::OnCrash => json!("on-crash"),
            Self::Bool(b) => json!(b),
            Self::String(s) if !s.is_empty() => json!(s),
            _ => serde_json::Value::Null,
        }
    }
}

#[derive(Debug, Clone)]
pub struct PlistMeta {
    pub keepalive: KeepAliveSetting,
    pub run_at_load: Option<bool>,
    pub throttle_interval: Option<u64>,
    pub program: Option<String>,
    /// `Some(args)` only when `ProgramArguments` is a valid array of strings;
    /// `None` if absent or containing any non-string element.
    pub program_args: Option<Vec<String>>,
}

impl PlistMeta {
    /// True when the plist uses the legacy 2-argument Bash runner format (`[<path>, <name>]`).
    pub fn is_legacy_runner(&self, name: &str) -> bool {
        let Some(args) = &self.program_args else {
            return false;
        };
        args.len() == 2 && !args[0].is_empty() && args[1] == name
    }

    /// True when the plist uses the current 3-argument Rust runner format (`[<path>, "run", <name>]`).
    pub fn is_current_runner(&self, name: &str) -> bool {
        let Some(args) = &self.program_args else {
            return false;
        };
        args.len() == 3 && !args[0].is_empty() && args[1] == "run" && args[2] == name
    }
}

pub fn current_uid() -> u32 {
    // SAFETY: `getuid()` is always safe and cannot fail on POSIX systems.
    unsafe { libc::getuid() }
}

pub fn domain_target() -> String {
    format!("gui/{}", current_uid())
}

/// Strictly query launchd for a single agent label, distinguishing confirmed absence
/// (exit 113 / "Could not find service") from unexpected launchctl failures (C5).
pub fn query_agent_checked(label: &str) -> Result<AgentStatus> {
    let target = format!("{}/{label}", domain_target());
    let out = Command::new("launchctl")
        .arg("print")
        .arg(&target)
        .output()
        .context("failed to invoke launchctl print")?;

    if out.status.success() {
        let text = String::from_utf8_lossy(&out.stdout);
        if text.trim().is_empty() {
            bail!("launchctl print succeeded with empty output for {label}");
        }
        return Ok(parse_launchctl_print(&text));
    }

    let code = out.status.code();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stderr_l = stderr.to_ascii_lowercase();
    let confirmed_absent = code == Some(113) || stderr_l.contains("could not find service");
    if confirmed_absent {
        return Ok(AgentStatus::default());
    }

    bail!(
        "launchctl print failed for {label} (exit {:?}): {}",
        code,
        stderr.trim()
    );
}

/// Non-destructive query used for display (`list` / `inspect` / `__list`),
/// falling back to `"stopped"` if `launchctl` is unavailable.
pub fn query_agent(label: &str) -> AgentStatus {
    query_agent_checked(label).unwrap_or_default()
}

/// Parse `launchctl print` output into `AgentStatus`.
pub fn parse_launchctl_print(text: &str) -> AgentStatus {
    if text.trim().is_empty() {
        return AgentStatus::default();
    }
    let mut status = AgentStatus {
        state: "loaded".to_string(),
        pid: None,
    };
    if text.contains("state = running") {
        status.state = "running".to_string();
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("pid = ") {
                if let Ok(pid) = rest.trim().parse::<u32>() {
                    status.pid = Some(pid);
                    break;
                }
            }
        }
    }
    status
}

/// Query launchd in parallel across multiple tunnel names using a bounded worker pool.
pub fn query_agents_parallel(paths: &Paths, names: &[String]) -> HashMap<String, AgentStatus> {
    if names.len() <= 1 {
        let mut map = HashMap::new();
        for name in names {
            map.insert(name.clone(), query_agent(&paths.plist_label(name)));
        }
        return map;
    }

    let worker_count = names.len().min(MAX_PARALLEL_QUERIES);
    let next_idx = AtomicUsize::new(0);
    let results = Mutex::new(HashMap::with_capacity(names.len()));

    thread::scope(|s| {
        for _ in 0..worker_count {
            s.spawn(|| loop {
                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                if idx >= names.len() {
                    break;
                }
                let name = &names[idx];
                let st = query_agent(&paths.plist_label(name));
                if let Ok(mut guard) = results.lock() {
                    guard.insert(name.clone(), st);
                }
            });
        }
    });

    results.into_inner().unwrap_or_default()
}

/// Build the XML plist bytes for `name`, invoking `<runner_bin> run <name>` and
/// persisting any active path/executable overrides and required mise env vars (C8/M8).
pub fn build_plist_xml(
    paths: &Paths,
    cfg: &Config,
    name: &str,
    runner_bin: &Path,
) -> Result<Vec<u8>> {
    let mut keep_alive = Dictionary::new();
    keep_alive.insert("SuccessfulExit".into(), Value::Boolean(false));

    let mut env_vars = Dictionary::new();
    env_vars.insert(
        "HOME".into(),
        Value::String(paths.home.to_string_lossy().into_owned()),
    );
    env_vars.insert("PATH".into(), Value::String(LAUNCHD_PATH.into()));

    if paths.state_dir_overridden {
        env_vars.insert(
            "REX_TUNNEL_STATE_DIR".into(),
            Value::String(paths.state_dir.to_string_lossy().into_owned()),
        );
    }
    if paths.config_dir_overridden {
        env_vars.insert(
            "REX_TUNNEL_CONFIG_DIR".into(),
            Value::String(paths.config_dir.to_string_lossy().into_owned()),
        );
    }
    if paths.agents_dir_overridden {
        env_vars.insert(
            "REX_TUNNEL_AGENTS_DIR".into(),
            Value::String(paths.agents_dir.to_string_lossy().into_owned()),
        );
    }

    // Persist an absolute `REX_TUNNEL_SSH_BIN` whenever explicitly overridden OR when
    // the active `ssh` on PATH differs from what launchd's minimal PATH would select (C8).
    let selected_ssh = find_in_path(&paths.ssh_bin).map(|p| absolutize(&p));
    let launchd_ssh = find_in_path_env("ssh", LAUNCHD_PATH);
    if paths.ssh_bin_overridden || selected_ssh != launchd_ssh {
        let abs_ssh = selected_ssh.unwrap_or_else(|| absolutize(Path::new(&paths.ssh_bin)));
        env_vars.insert(
            "REX_TUNNEL_SSH_BIN".into(),
            Value::String(abs_ssh.to_string_lossy().into_owned()),
        );
    }

    // Forward custom mise env vars when the selected runner lives inside a mise directory (M8).
    let mise_data = paths.mise_data_dir();
    if runner_bin.starts_with(&mise_data) {
        for var in ["MISE_DATA_DIR", "XDG_DATA_HOME", "MISE_CONFIG_DIR"] {
            if let Ok(val) = env::var(var) {
                if !val.is_empty() {
                    env_vars.insert(var.into(), Value::String(val));
                }
            }
        }
    }

    let mut dict = Dictionary::new();
    dict.insert("Label".into(), Value::String(paths.plist_label(name)));
    dict.insert(
        "ProgramArguments".into(),
        Value::Array(vec![
            Value::String(runner_bin.to_string_lossy().into_owned()),
            Value::String("run".into()),
            Value::String(name.into()),
        ]),
    );
    dict.insert("RunAtLoad".into(), Value::Boolean(true));
    dict.insert("KeepAlive".into(), Value::Dictionary(keep_alive));
    dict.insert(
        "ThrottleInterval".into(),
        Value::Integer((cfg.launchd_throttle_interval as i64).into()),
    );
    dict.insert("EnvironmentVariables".into(), Value::Dictionary(env_vars));
    let log_str = paths.log_file(name).to_string_lossy().into_owned();
    dict.insert("StandardOutPath".into(), Value::String(log_str.clone()));
    dict.insert("StandardErrorPath".into(), Value::String(log_str));
    dict.insert("ProcessType".into(), Value::String("Background".into()));

    let value = Value::Dictionary(dict);
    let mut xml_buf = Vec::new();
    value
        .to_writer_xml(&mut xml_buf)
        .context("failed to serialize launchd plist XML")?;
    Ok(xml_buf)
}

/// Atomically write a launchd agent plist for `name`.
#[cfg(test)]
pub fn write_plist(paths: &Paths, cfg: &Config, name: &str, runner_bin: &Path) -> Result<()> {
    let plist_path = paths.plist_file(name);
    let xml = build_plist_xml(paths, cfg, name, runner_bin)?;
    crate::paths::write_file_atomic(&plist_path, &xml)
        .with_context(|| format!("failed to write plist {}", plist_path.display()))
}

/// Read plist settings natively via the `plist` crate (no `plutil` subprocess needed).
pub fn read_plist_meta(plist_path: &Path) -> Option<PlistMeta> {
    let val = Value::from_file(plist_path).ok()?;
    let dict = val.as_dictionary()?;

    let keepalive = match dict.get("KeepAlive") {
        Some(Value::Dictionary(ka_dict)) => {
            if ka_dict.get("SuccessfulExit").and_then(Value::as_boolean) == Some(false) {
                KeepAliveSetting::OnCrash
            } else {
                KeepAliveSetting::Unknown
            }
        }
        Some(Value::Boolean(b)) => KeepAliveSetting::Bool(*b),
        Some(Value::String(s)) if s == "true" => KeepAliveSetting::Bool(true),
        Some(Value::String(s)) if s == "false" => KeepAliveSetting::Bool(false),
        Some(Value::String(s)) => KeepAliveSetting::String(s.clone()),
        _ => KeepAliveSetting::Unknown,
    };

    let run_at_load = dict.get("RunAtLoad").and_then(Value::as_boolean);
    let throttle_interval = dict
        .get("ThrottleInterval")
        .and_then(Value::as_unsigned_integer);
    let program_args: Option<Vec<String>> = dict
        .get("ProgramArguments")
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .map(|v| v.as_string().map(ToOwned::to_owned))
                .collect::<Option<Vec<String>>>()
        });
    let program = program_args.as_ref().and_then(|a| a.first()).cloned();

    Some(PlistMeta {
        keepalive,
        run_at_load,
        throttle_interval,
        program,
        program_args,
    })
}

/// Unload an agent via `launchctl bootout`.
///
/// Distinguishes:
/// - `Ok(BootoutOutcome::Stopped)` — unloaded cleanly
/// - `Ok(BootoutOutcome::NotLoaded)` — confirmed absent from launchd (`launchctl print` returned 113 / not found)
/// - `Err(...)` — `launchctl` failed while agent is still active OR agent status could not be confirmed (C5)
pub fn bootout(label: &str, plist_path: &Path) -> Result<BootoutOutcome> {
    let out = Command::new("launchctl")
        .arg("bootout")
        .arg(domain_target())
        .arg(plist_path)
        .output()
        .context("failed to invoke launchctl bootout")?;

    if out.status.success() {
        return Ok(BootoutOutcome::Stopped);
    }

    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    let agent = query_agent_checked(label).with_context(|| {
        format!(
            "rex-tunnel: launchctl bootout failed for {label} ({}) and agent status could not be verified",
            if stderr.is_empty() {
                format!("exit {:?}", out.status.code())
            } else {
                stderr.clone()
            }
        )
    })?;

    if agent.state == "stopped" {
        return Ok(BootoutOutcome::NotLoaded);
    }

    bail!(
        "rex-tunnel: launchctl bootout failed for {label} (agent still {}): {}",
        agent.state,
        if stderr.is_empty() {
            format!("exit {:?}", out.status.code())
        } else {
            stderr
        }
    );
}

/// Acquire and hold an exclusive per-tunnel lock for destructive lifecycle operations
/// (`stop`, `delete`, `install`, `migrate`). Fails with an error if an active runner
/// still holds the lock after `timeout` (fixes C3/C5).
pub fn acquire_lifecycle_lock(lock_path: &Path, name: &str, timeout: Duration) -> Result<File> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .with_context(|| format!("failed to open lock file {}", lock_path.display()))?;

    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: non-blocking advisory flock on valid file descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(file);
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EWOULDBLOCK) {
            return Err(err).with_context(|| format!("failed to lock {}", lock_path.display()));
        }
        if Instant::now() >= deadline {
            bail!(
                "rex-tunnel: runner for '{name}' is still active (timed out waiting for lock {})",
                lock_path.display()
            );
        }
        thread::sleep(Duration::from_millis(50));
    }
}

/// Load an agent via `launchctl bootstrap`.
pub fn bootstrap(plist_path: &Path) -> Result<()> {
    let out = Command::new("launchctl")
        .arg("bootstrap")
        .arg(domain_target())
        .arg(plist_path)
        .output()
        .context("failed to invoke launchctl bootstrap")?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
        bail!(
            "launchctl bootstrap failed for {}: {}",
            plist_path.display(),
            if stderr.is_empty() {
                format!("exit {:?}", out.status.code())
            } else {
                stderr
            }
        );
    }
    Ok(())
}

/// Kickstart a loaded-but-stopped agent, falling back to bootout + bootstrap.
pub fn kickstart_or_reload(label: &str, plist_path: &Path) -> Result<()> {
    let target = format!("{}/{label}", domain_target());
    let kicked = Command::new("launchctl")
        .arg("kickstart")
        .arg("-k")
        .arg(&target)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if kicked {
        return Ok(());
    }
    bootout(label, plist_path)?;
    bootstrap(plist_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn plist_write_and_read_roundtrip_and_env_persistence() {
        let dir = tempdir().unwrap();
        let paths = Paths {
            home: dir.path().to_path_buf(),
            state_dir: dir.path().join("custom-state"),
            config_dir: dir.path().join("custom-cfg"),
            agents_dir: dir.path().join("agents"),
            ssh_dir: dir.path().join(".ssh"),
            ssh_bin: "/opt/bin/custom-ssh".into(),
            state_dir_overridden: true,
            config_dir_overridden: true,
            agents_dir_overridden: false,
            ssh_bin_overridden: true,
        };
        let cfg = Config::load(&paths);
        let runner = Path::new("/Users/test/.local/share/mise/shims/rex-tunnel");
        write_plist(&paths, &cfg, "devbox", runner).unwrap();

        let plist_path = paths.plist_file("devbox");
        let meta = read_plist_meta(&plist_path).unwrap();
        assert_eq!(meta.keepalive.display(), "on-crash");
        assert_eq!(meta.run_at_load, Some(true));
        assert_eq!(meta.throttle_interval, Some(15));
        assert_eq!(
            meta.program.as_deref(),
            Some("/Users/test/.local/share/mise/shims/rex-tunnel")
        );
        assert!(!meta.is_legacy_runner("devbox"));

        let val = Value::from_file(&plist_path).unwrap();
        let env_dict = val
            .as_dictionary()
            .unwrap()
            .get("EnvironmentVariables")
            .unwrap()
            .as_dictionary()
            .unwrap();
        assert_eq!(
            env_dict
                .get("REX_TUNNEL_STATE_DIR")
                .and_then(Value::as_string),
            Some(paths.state_dir.to_str().unwrap())
        );
        assert_eq!(
            env_dict
                .get("REX_TUNNEL_CONFIG_DIR")
                .and_then(Value::as_string),
            Some(paths.config_dir.to_str().unwrap())
        );
        assert_eq!(
            env_dict
                .get("REX_TUNNEL_SSH_BIN")
                .and_then(Value::as_string),
            Some("/opt/bin/custom-ssh")
        );
    }

    #[test]
    fn legacy_plist_detection_and_string_boolean_keepalive() {
        let dir = tempdir().unwrap();
        let p = dir.path().join("legacy.plist");
        fs::write(
            &p,
            r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>ProgramArguments</key><array><string>/Users/a/.local/bin/rex-tunnel</string><string>ws1</string></array>
  <key>KeepAlive</key><string>true</string>
</dict></plist>"#,
        )
        .unwrap();
        let meta = read_plist_meta(&p).unwrap();
        assert!(meta.is_legacy_runner("ws1"));
        assert_eq!(meta.keepalive.to_json(), json!(true));
    }

    #[test]
    fn parse_launchctl_print_variants() {
        let running = "gui/501/local.rex-tunnel.ws = {\n\tstate = running\n\tpid = 42123\n}\n";
        let st = parse_launchctl_print(running);
        assert_eq!(st.state, "running");
        assert_eq!(st.pid, Some(42123));

        let loaded = "gui/501/local.rex-tunnel.ws = {\n\tstate = waiting\n}\n";
        let st2 = parse_launchctl_print(loaded);
        assert_eq!(st2.state, "loaded");
        assert_eq!(st2.pid, None);

        let empty = parse_launchctl_print("");
        assert_eq!(empty.state, "stopped");
    }
}
