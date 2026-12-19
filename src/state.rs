use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use crate::config::parse_kv_file;
use crate::logging::now_iso;

const TAIL_READ_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Default)]
pub struct TunnelState {
    pub state: String,
    pub pid: String,
    pub updated_at: String,
    pub connected_at: String,
    pub last_connected_at: String,
    pub error_class: String,
    pub last_error: String,
    pub attempts: String,
    pub class_attempts: String,
    pub max_attempts: String,
    pub backoff_sec: String,
    pub next_retry_at: String,
}

impl TunnelState {
    pub fn load(state_file: &Path) -> Option<Self> {
        if !state_file.is_file() {
            return None;
        }
        let kv = parse_kv_file(state_file);
        let get = |k: &str| kv.get(k).cloned().unwrap_or_default();
        Some(Self {
            state: get("STATE"),
            pid: get("PID"),
            updated_at: get("UPDATED_AT"),
            connected_at: get("CONNECTED_AT"),
            last_connected_at: get("LAST_CONNECTED_AT"),
            error_class: get("ERROR_CLASS"),
            last_error: get("LAST_ERROR"),
            attempts: get("ATTEMPTS"),
            class_attempts: get("CLASS_ATTEMPTS"),
            max_attempts: get("MAX_ATTEMPTS"),
            backoff_sec: get("BACKOFF_SEC"),
            next_retry_at: get("NEXT_RETRY_AT"),
        })
    }

    pub fn write_atomic(&self, state_file: &Path) -> std::io::Result<()> {
        if let Some(parent) = state_file.parent() {
            fs::create_dir_all(parent)?;
        }
        let clean_err = sanitize_single_line(&self.last_error);
        let updated = if self.updated_at.is_empty() {
            now_iso()
        } else {
            self.updated_at.clone()
        };
        let content = format!(
            "STATE={}\nPID={}\nUPDATED_AT={}\nCONNECTED_AT={}\nLAST_CONNECTED_AT={}\nERROR_CLASS={}\nLAST_ERROR={}\nATTEMPTS={}\nCLASS_ATTEMPTS={}\nMAX_ATTEMPTS={}\nBACKOFF_SEC={}\nNEXT_RETRY_AT={}\n",
            self.state,
            self.pid,
            updated,
            self.connected_at,
            self.last_connected_at,
            self.error_class,
            clean_err,
            self.attempts,
            self.class_attempts,
            self.max_attempts,
            self.backoff_sec,
            self.next_retry_at,
        );
        let tmp_name = format!(
            "{}.tmp.{}",
            state_file
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("tunnel.state"),
            std::process::id()
        );
        let tmp_path = state_file.with_file_name(tmp_name);
        if let Err(e) = fs::write(&tmp_path, content) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = fs::rename(&tmp_path, state_file) {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    }

    pub fn attempts_u64(&self) -> Option<u64> {
        self.attempts.parse().ok()
    }

    pub fn class_attempts_u64(&self) -> Option<u64> {
        self.class_attempts.parse().ok()
    }

    pub fn max_attempts_u64(&self) -> Option<u64> {
        self.max_attempts.parse().ok()
    }

    pub fn backoff_sec_u64(&self) -> Option<u64> {
        self.backoff_sec.parse().ok()
    }
}

pub fn sanitize_single_line(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\r' || c == '\n' { ' ' } else { c })
        .collect()
}

pub fn strip_control_chars(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}

pub fn replace_control_chars_with_space(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_string()
}

/// Read up to the last `n` lines of a file using bounded tail I/O (at most 256 KiB).
/// Safe for arbitrarily large log files and invalid UTF-8 bytes.
pub fn read_tail_lines(path: &Path, n: usize) -> Option<String> {
    if n == 0 {
        return Some(String::new());
    }
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let start = len.saturating_sub(TAIL_READ_BYTES);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut buf = Vec::with_capacity((len - start) as usize);
    file.read_to_end(&mut buf).ok()?;

    let mut text = String::from_utf8_lossy(&buf).into_owned();
    // If we started mid-file, drop the potentially partial first line.
    if start > 0 {
        if let Some(pos) = text.find('\n') {
            text = text[pos + 1..].to_string();
        }
    }

    let lines: Vec<&str> = text.lines().collect();
    let slice_start = lines.len().saturating_sub(n);
    let mut out = lines[slice_start..].join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Some(out)
}

/// Read the exact final logical line of a log file (stripped of control characters),
/// matching `tail -n 1` without reading the full file into memory.
pub fn read_last_log_line(log_file: &Path) -> String {
    let Ok(mut file) = File::open(log_file) else {
        return String::new();
    };
    let Ok(meta) = file.metadata() else {
        return String::new();
    };
    let len = meta.len();
    if len == 0 {
        return String::new();
    }
    let start = len.saturating_sub(64 * 1024);
    if file.seek(SeekFrom::Start(start)).is_err() {
        return String::new();
    }
    let mut buf = Vec::with_capacity((len - start) as usize);
    if file.read_to_end(&mut buf).is_err() {
        return String::new();
    }
    // Strip a single trailing newline (matching `tail -n 1`).
    if buf.last() == Some(&b'\n') {
        buf.pop();
    }
    let line_start = buf
        .iter()
        .rposition(|&b| b == b'\n')
        .map(|i| i + 1)
        .unwrap_or(0);
    let raw = String::from_utf8_lossy(&buf[line_start..]);
    strip_control_chars(&raw)
}

/// Check if a Unix process with `pid` currently exists.
pub fn pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    // SAFETY: `kill(pid, 0)` only checks process existence/permission without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Compute effective tunnel state from `.state` file, launchd agent state, and log fallback.
/// Matches `__rex-tunnel-effective-state` in `rex-tunnel.fish`.
pub fn effective_state(state: Option<&TunnelState>, log_file: &Path, agent_state: &str) -> String {
    if let Some(st) = state {
        if !st.state.is_empty() {
            if matches!(st.state.as_str(), "gave_up" | "stopped") {
                return st.state.clone();
            }
            if agent_state != "running" {
                let alive = st.pid.parse::<u32>().map(pid_alive).unwrap_or(false);
                if !alive {
                    return "stopped".to_string();
                }
            }
            return st.state.clone();
        }
    }

    // Fallback for tunnels without a .state file yet.
    if log_file.is_file() {
        let last_log = read_last_log_line(log_file);
        if last_log.contains("gave up") {
            "gave_up".to_string()
        } else if last_log.contains("disconnected") {
            "disconnected".to_string()
        } else if last_log.contains("can't connect") {
            "retrying".to_string()
        } else if last_log.ends_with("connected") {
            "connected".to_string()
        } else {
            "unknown".to_string()
        }
    } else {
        "no-log".to_string()
    }
}

/// Format human-readable suffix for `retrying` and `gave_up` tunnel states.
/// Matches `__rex-tunnel-state-summary` in `rex-tunnel.fish`.
pub fn state_summary(tunnel: &str, state: Option<&TunnelState>) -> String {
    let Some(st) = state else {
        return tunnel.to_string();
    };
    let count_s = if !st.class_attempts.is_empty() {
        if !st.max_attempts.is_empty() && st.max_attempts != "0" {
            format!("{}/{}", st.class_attempts, st.max_attempts)
        } else {
            format!("#{}", st.class_attempts)
        }
    } else {
        String::new()
    };

    match tunnel {
        "retrying" => {
            let mut parts = Vec::new();
            if !st.error_class.is_empty() {
                if count_s.is_empty() {
                    parts.push(st.error_class.clone());
                } else {
                    parts.push(format!("{} {count_s}", st.error_class));
                }
            }
            if !st.backoff_sec.is_empty() && st.backoff_sec != "0" {
                parts.push(format!("backoff {}s", st.backoff_sec));
            }
            if !st.next_retry_at.is_empty() {
                parts.push(format!("next {}", st.next_retry_at));
            }
            if !parts.is_empty() {
                return format!("{tunnel} ({})", parts.join(", "));
            }
        }
        "gave_up" if !st.error_class.is_empty() => {
            if count_s.is_empty() {
                return format!("{tunnel} ({})", st.error_class);
            }
            return format!("{tunnel} ({} {count_s})", st.error_class);
        }
        _ => {}
    }

    tunnel.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn state_atomic_roundtrip_and_summary() {
        let dir = tempdir().unwrap();
        let sf = dir.path().join("demo.state");
        let st = TunnelState {
            state: "retrying".into(),
            pid: "999999".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            connected_at: String::new(),
            last_connected_at: "2025-12-31T23:59:00Z".into(),
            error_class: "transient".into(),
            last_error: "Connection\nrefused".into(),
            attempts: "2".into(),
            class_attempts: "2".into(),
            max_attempts: "0".into(),
            backoff_sec: "60".into(),
            next_retry_at: "2026-01-01T00:01:00Z".into(),
        };
        st.write_atomic(&sf).unwrap();
        let loaded = TunnelState::load(&sf).unwrap();
        assert_eq!(loaded.last_error, "Connection refused");
        assert_eq!(
            state_summary("retrying", Some(&loaded)),
            "retrying (transient #2, backoff 60s, next 2026-01-01T00:01:00Z)"
        );
    }

    #[test]
    fn effective_state_gave_up_and_log_fallback() {
        let dir = tempdir().unwrap();
        let log = dir.path().join("demo.log");
        fs::write(&log, "2026-01-01T00:00:00Z [INFO] connected\n").unwrap();
        assert_eq!(effective_state(None, &log, "running"), "connected");

        // Trailing empty line matches `tail -n 1` -> empty -> unknown.
        fs::write(&log, "2026-01-01T00:00:00Z [INFO] connected\n\n").unwrap();
        assert_eq!(read_last_log_line(&log), "");
        assert_eq!(effective_state(None, &log, "running"), "unknown");

        let st = TunnelState {
            state: "gave_up".into(),
            ..Default::default()
        };
        assert_eq!(effective_state(Some(&st), &log, "stopped"), "gave_up");
    }
}
