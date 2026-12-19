use std::os::unix::process::ExitStatusExt;
use std::process::Command;

use anyhow::{bail, Context, Result};

use crate::config::Config;
use crate::paths::Paths;

pub fn run(
    paths: &Paths,
    name: Option<&str>,
    follow: bool,
    lines: Option<u64>,
    all: bool,
) -> Result<()> {
    if all && lines.is_some() {
        bail!("rex-tunnel: --all and --lines cannot be used together");
    }

    let log_file = if let Some(ws) = name {
        let p = paths.log_file(ws);
        if !p.is_file() {
            bail!("rex-tunnel: no log found for '{ws}' ({})", p.display());
        }
        p
    } else {
        let cfg = Config::load(paths);
        let Some(central) = cfg.central_log_file else {
            bail!(
                "rex-tunnel: centralized log is disabled (CENTRAL_LOG_FILE is empty in config.env)"
            );
        };
        if !central.is_file() {
            bail!("rex-tunnel: no centralized log yet ({})", central.display());
        }
        central
    };

    let mut cmd = Command::new("tail");
    if all {
        cmd.arg("-n").arg("+1");
    } else if let Some(n) = lines {
        cmd.arg("-n").arg(n.to_string());
    } else {
        cmd.arg("-n").arg("50");
    }
    if follow {
        cmd.arg("-f");
    }
    cmd.arg(&log_file);

    let status = cmd
        .status()
        .with_context(|| format!("failed to run tail on {}", log_file.display()))?;
    if !status.success() {
        // Only suppress expected user interruption (SIGINT / SIGPIPE / exit 130).
        if let Some(sig) = status.signal() {
            if sig == libc::SIGINT || sig == libc::SIGPIPE {
                return Ok(());
            }
            bail!("tail terminated by signal {sig}");
        }
        if let Some(code) = status.code() {
            if code != 130 {
                bail!("tail exited with status {code}");
            }
        }
    }
    Ok(())
}
