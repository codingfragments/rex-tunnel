use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::process::Command;

use anyhow::{bail, Context, Result};
use plist::{Dictionary, Value};
use serde_json::json;

use crate::config::Config;
use crate::paths::Paths;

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
}

pub fn current_uid() -> u32 {
    // SAFETY: `getuid()` is always safe and cannot fail on POSIX systems.
    unsafe { libc::getuid() }
}

pub fn domain_target() -> String {
    format!("gui/{}", current_uid())
}

/// Query launchd for a single agent label (`local.rex-tunnel.<name>`).
pub fn query_agent(label: &str) -> AgentStatus {
    let target = format!("{}/{label}", domain_target());
    let Ok(out) = Command::new("launchctl").arg("print").arg(&target).output() else {
        return AgentStatus::default();
    };
    if !out.status.success() {
        return AgentStatus::default();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    parse_launchctl_print(&text)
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

/// Query launchd in parallel across multiple tunnel names.
pub fn query_agents_parallel(paths: &Paths, names: &[String]) -> HashMap<String, AgentStatus> {
    if names.len() <= 1 {
        let mut map = HashMap::new();
        for name in names {
            map.insert(name.clone(), query_agent(&paths.plist_label(name)));
        }
        return map;
    }

    let mut results = HashMap::with_capacity(names.len());
    std::thread::scope(|s| {
        let handles: Vec<_> = names
            .iter()
            .map(|name| {
                let label = paths.plist_label(name);
                (name.clone(), s.spawn(move || query_agent(&label)))
            })
            .collect();
        for (name, handle) in handles {
            let status = handle.join().unwrap_or_default();
            results.insert(name, status);
        }
    });
    results
}

/// Write a launchd agent plist for `name`, invoking `<runner_bin> run <name>`.
pub fn write_plist(paths: &Paths, cfg: &Config, name: &str, runner_bin: &Path) -> Result<()> {
    let plist_path = paths.plist_file(name);
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let mut keep_alive = Dictionary::new();
    keep_alive.insert("SuccessfulExit".into(), Value::Boolean(false));

    let mut env_vars = Dictionary::new();
    env_vars.insert(
        "HOME".into(),
        Value::String(paths.home.to_string_lossy().into_owned()),
    );
    env_vars.insert(
        "PATH".into(),
        Value::String("/usr/bin:/bin:/usr/sbin:/sbin".into()),
    );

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
    value
        .to_file_xml(&plist_path)
        .with_context(|| format!("failed to write plist {}", plist_path.display()))?;
    Ok(())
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
        Some(Value::String(s)) => KeepAliveSetting::String(s.clone()),
        _ => KeepAliveSetting::Unknown,
    };

    let run_at_load = dict.get("RunAtLoad").and_then(Value::as_boolean);
    let throttle_interval = dict
        .get("ThrottleInterval")
        .and_then(Value::as_unsigned_integer);
    let program = dict
        .get("ProgramArguments")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(Value::as_string)
        .map(ToOwned::to_owned);

    Some(PlistMeta {
        keepalive,
        run_at_load,
        throttle_interval,
        program,
    })
}

/// Unload an agent via `launchctl bootout`. Returns true if launchctl succeeded.
pub fn bootout(plist_path: &Path) -> bool {
    Command::new("launchctl")
        .arg("bootout")
        .arg(domain_target())
        .arg(plist_path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

/// Load an agent via `launchctl bootstrap`.
pub fn bootstrap(plist_path: &Path) -> Result<()> {
    let status = Command::new("launchctl")
        .arg("bootstrap")
        .arg(domain_target())
        .arg(plist_path)
        .status()
        .context("failed to invoke launchctl bootstrap")?;
    if !status.success() {
        bail!(
            "launchctl bootstrap failed for {} (exit {:?})",
            plist_path.display(),
            status.code()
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
    let _ = bootout(plist_path);
    bootstrap(plist_path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn plist_write_and_read_roundtrip() {
        let dir = tempdir().unwrap();
        let paths = Paths {
            home: dir.path().to_path_buf(),
            state_dir: dir.path().join("state"),
            config_dir: dir.path().join("cfg"),
            agents_dir: dir.path().join("agents"),
            ssh_dir: dir.path().join(".ssh"),
            ssh_bin: "ssh".into(),
        };
        let cfg = Config::load(&paths);
        let runner = Path::new("/Users/test/.local/share/mise/shims/rex-tunnel");
        write_plist(&paths, &cfg, "devbox", runner).unwrap();

        let meta = read_plist_meta(&paths.plist_file("devbox")).unwrap();
        assert_eq!(meta.keepalive.display(), "on-crash");
        assert_eq!(meta.run_at_load, Some(true));
        assert_eq!(meta.throttle_interval, Some(15));
        assert_eq!(
            meta.program.as_deref(),
            Some("/Users/test/.local/share/mise/shims/rex-tunnel")
        );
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
