use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use chrono::{DateTime, Local, Utc};

use crate::config::{Config, LogLevel};

/// Current UTC timestamp formatted as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn now_iso() -> String {
    Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}

/// Current Unix epoch seconds.
pub fn now_epoch() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Format a Unix epoch second as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn fmt_epoch_iso(epoch_secs: u64) -> String {
    DateTime::<Utc>::from_timestamp(epoch_secs as i64, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// Format a file's mtime in local time as `YYYY-MM-DDTHH:MM:SS` (matches `stat -f %Sm`).
pub fn file_mtime_local(path: &Path) -> String {
    let Ok(meta) = fs::metadata(path) else {
        return String::new();
    };
    let Ok(modified) = meta.modified() else {
        return String::new();
    };
    let dt: DateTime<Local> = modified.into();
    dt.format("%Y-%m-%dT%H:%M:%S").to_string()
}

/// Append a leveled entry to the centralized activity log (if enabled and level <= threshold).
pub fn log_central(cfg: &Config, level: LogLevel, name: &str, msg: &str) {
    if level > cfg.log_level {
        return;
    }
    let Some(central) = &cfg.central_log_file else {
        return;
    };
    if let Some(parent) = central.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(central) {
        let ts = now_iso();
        let _ = writeln!(f, "{} [{}] [{}] {}", ts, level.tag(), name, msg);
    }
}

/// Logger used by the long-running tunnel supervisor: writes to stdout (per-tunnel log)
/// using fallible I/O (never panics on broken pipe) and mirrors to the centralized activity log.
pub struct RunnerLogger<'a> {
    pub name: &'a str,
    pub cfg: &'a Config,
}

impl<'a> RunnerLogger<'a> {
    pub fn log(&self, level: LogLevel, msg: &str) {
        if level > self.cfg.log_level {
            return;
        }
        let ts = now_iso();
        let tag = level.tag();
        let mut out = io::stdout().lock();
        let _ = writeln!(out, "{ts} [{tag}] {msg}");
        let _ = out.flush();
        drop(out);

        if let Some(central) = &self.cfg.central_log_file {
            if let Some(parent) = central.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(central) {
                let _ = writeln!(f, "{ts} [{tag}] [{}] {msg}", self.name);
            }
        }
    }

    pub fn log_stderr(&self, level: LogLevel, msg: &str) {
        if level > self.cfg.log_level {
            return;
        }
        let ts = now_iso();
        let tag = level.tag();
        let mut err = io::stderr().lock();
        let _ = writeln!(err, "{ts} [{tag}] {msg}");
        let _ = err.flush();
        drop(err);

        if let Some(central) = &self.cfg.central_log_file {
            if let Some(parent) = central.parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(central) {
                let _ = writeln!(f, "{ts} [{tag}] [{}] {msg}", self.name);
            }
        }
    }
}
