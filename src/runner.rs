use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use anyhow::{Context, Result};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::config::{Config, LogLevel, TunnelEnv};
use crate::logging::{fmt_epoch_iso, now_epoch, now_iso, RunnerLogger};
use crate::paths::Paths;
use crate::state::TunnelState;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorClass {
    Permanent,
    Auth,
    Transient,
    Unknown,
}

impl ErrorClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Permanent => "permanent",
            Self::Auth => "auth",
            Self::Transient => "transient",
            Self::Unknown => "unknown",
        }
    }
}

/// Classify SSH stderr output into permanent / auth / transient / unknown.
/// Mirrors `classify_error` in `~/.local/bin/rex-tunnel` (case-insensitive).
pub fn classify_error(text: &str, was_connected: bool) -> ErrorClass {
    let lower = text.to_ascii_lowercase();

    let is_offending_key = lower.contains("offending ") && lower.contains(" key in");
    if is_offending_key
        || [
            "remote host identification has changed",
            "host key verification failed",
            "bad configuration option",
            "can't open user config file",
            "bad configuration options",
            "rex-tunnel: remote rex not found",
            "command not found",
            "could not request local forwarding",
            "cannot listen to port",
            "port forwarding failed",
        ]
        .iter()
        .any(|pat| lower.contains(pat))
    {
        return ErrorClass::Permanent;
    }

    if [
        "permission denied",
        "authentication failed",
        "too many authentication failures",
        "agent refused operation",
        "sign_and_send_pubkey",
        "no more authentication methods",
        "connection closed by authenticating user",
    ]
    .iter()
    .any(|pat| lower.contains(pat))
    {
        return ErrorClass::Auth;
    }

    if was_connected
        || [
            "could not resolve hostname",
            "nodename nor servname",
            "temporary failure in name resolution",
            "name or service not known",
            "connection timed out",
            "operation timed out",
            "connection refused",
            "no route to host",
            "network is unreachable",
            "host is down",
            "network is down",
            "connection reset",
            "connection closed by",
            "broken pipe",
            "send disconnect",
            "kex_exchange_identification",
            "banner exchange",
            "software caused connection abort",
            "not responding",
        ]
        .iter()
        .any(|pat| lower.contains(pat))
    {
        return ErrorClass::Transient;
    }

    ErrorClass::Unknown
}

/// Exponential backoff with symmetric jitter (0..=50%).
/// Mirrors `calc_delay` in `~/.local/bin/rex-tunnel`.
pub fn calc_delay(attempt: u64, init: u64, cap: u64, factor: u64, jitter_pct: u64) -> u64 {
    let init = init.max(1);
    let cap = cap.max(init);
    let factor = factor.max(1);

    let mut delay = init;
    let mut i = 1u64;
    while i < attempt && delay < cap {
        delay = delay.saturating_mul(factor).min(cap);
        i += 1;
    }

    let j = jitter_pct.min(50);
    if j > 0 {
        let span = delay.saturating_mul(j) / 100;
        if span > 0 {
            let range = 2 * span + 1;
            let r = fastrand::u64(0..range);
            delay = (delay as i128 + r as i128 - span as i128).clamp(1, cap as i128) as u64;
        }
    }

    delay.clamp(1, cap)
}

/// Pick the last meaningful non-empty error line (skipping lines of only spaces/`^`/`~`).
pub fn extract_last_error_line(err_all: &str) -> String {
    let mut last = "";
    for line in err_all.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed
            .chars()
            .all(|c| c.is_whitespace() || c == '^' || c == '~')
        {
            continue;
        }
        last = line;
    }
    if last.is_empty() {
        "ssh exited".to_string()
    } else {
        last.to_string()
    }
}

/// Run the long-lived SSH tunnel supervisor for `<name>` (`rex-tunnel run <name>`).
pub fn run_tunnel(paths: &Paths, name: &str, verbose_arg: bool) -> Result<()> {
    let cfg = Config::load_with_tunnel_overrides(paths, name);
    let env_cfg = TunnelEnv::load(paths, name, &cfg);
    let verbose = verbose_arg || std::env::var("REX_TUNNEL_VERBOSE").as_deref() == Ok("1");

    let ssh_cfg = paths.ssh_config(name);
    let local_sock = paths.sock_file(name);
    let err_file = paths.ssh_err_file(name);
    let state_file = paths.state_file(name);
    let logger = RunnerLogger { name, cfg: &cfg };

    let stopping = Arc::new(AtomicBool::new(false));
    let active_child_pid = Arc::new(AtomicI32::new(0));

    // Dedicated signal watcher thread so SIGTERM/SIGINT immediately terminates the active
    // ssh subprocess and wakes the supervisor cleanly.
    if let Ok(mut signals) = Signals::new([SIGTERM, SIGINT]) {
        let stop_flag = Arc::clone(&stopping);
        let child_pid = Arc::clone(&active_child_pid);
        thread::spawn(move || {
            if signals.forever().next().is_some() {
                stop_flag.store(true, Ordering::SeqCst);
                let pid = child_pid.load(Ordering::SeqCst);
                if pid > 0 {
                    // SAFETY: sending SIGTERM to our own child ssh process.
                    unsafe {
                        libc::kill(pid, libc::SIGTERM);
                    }
                }
            }
        });
    }

    let my_pid = std::process::id().to_string();
    let mut connected_at = String::new();
    let mut last_connected_at = TunnelState::load(&state_file)
        .map(|s| s.last_connected_at)
        .unwrap_or_default();
    let mut attempts: u64 = 0;
    let mut class_attempts: u64 = 0;
    let mut last_class: Option<ErrorClass> = None;
    let mut last_err = String::new();
    let mut last_logged_err = String::new();
    let mut last_logged_class: Option<ErrorClass> = None;
    let mut last_logged_delay: Option<u64> = None;

    let persist_state = |st_name: &str,
                         conn_at: &str,
                         last_conn_at: &str,
                         err_cls: &str,
                         err_msg: &str,
                         att: u64,
                         cls_att: u64,
                         max_att: u64,
                         backoff: u64,
                         next_at: &str| {
        let st = TunnelState {
            state: st_name.to_string(),
            pid: my_pid.clone(),
            updated_at: now_iso(),
            connected_at: conn_at.to_string(),
            last_connected_at: last_conn_at.to_string(),
            error_class: err_cls.to_string(),
            last_error: err_msg.to_string(),
            attempts: att.to_string(),
            class_attempts: cls_att.to_string(),
            max_attempts: max_att.to_string(),
            backoff_sec: backoff.to_string(),
            next_retry_at: next_at.to_string(),
        };
        let _ = st.write_atomic(&state_file);
    };

    let finish_on_signal =
        |last_cls: Option<ErrorClass>, last_conn: &str, last_e: &str, att: u64, cls_att: u64| {
            persist_state(
                "stopped",
                "",
                last_conn,
                last_cls.map(ErrorClass::as_str).unwrap_or(""),
                last_e,
                att,
                cls_att,
                0,
                0,
                "",
            );
            logger.log(LogLevel::Info, "stopped (signal)");
            let _ = fs::remove_file(&local_sock);
        };

    persist_state("connecting", "", &last_connected_at, "", "", 0, 0, 0, 0, "");
    logger.log(
        LogLevel::Debug,
        &format!(
            "starting runner (host={} remote_sock={} remote_rex={} log_level={})",
            env_cfg.ssh_host, env_cfg.remote_sock, env_cfg.remote_rex, cfg.log_level_raw
        ),
    );

    let remote_cmd = format!(
        r#"sh -c 'if [ ! -x "$1" ]; then echo "rex-tunnel: remote rex not found: $1" >&2; exit 127; fi; "$1" server start >/dev/null && echo connected && exec sleep infinity' _ "{}""#,
        env_cfg.remote_rex
    );

    loop {
        if stopping.load(Ordering::SeqCst) {
            finish_on_signal(
                last_class,
                &last_connected_at,
                &last_err,
                attempts,
                class_attempts,
            );
            return Ok(());
        }

        let mut was_connected = false;
        let mut connected_epoch = 0u64;
        if let Some(parent) = err_file.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = File::create(&err_file);
        logger.log(
            LogLevel::Debug,
            &format!("connecting to {}", env_cfg.ssh_host),
        );

        let forward_spec = format!("{}:{}", local_sock.display(), env_cfg.remote_sock);
        if verbose {
            eprintln!(
                "{} [DEBUG] ssh -F {} -v -L {} {} (remote: {})",
                now_iso(),
                ssh_cfg.display(),
                forward_spec,
                env_cfg.ssh_host,
                env_cfg.remote_rex
            );
        }

        let mut cmd = Command::new(&paths.ssh_bin);
        cmd.arg("-F").arg(&ssh_cfg);
        if verbose {
            cmd.arg("-v");
        }
        cmd.arg("-T")
            .arg("-n")
            .arg("-L")
            .arg(&forward_spec)
            .arg(&env_cfg.ssh_host)
            .arg(&remote_cmd)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let spawn_res = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", paths.ssh_bin));

        let err_all = match spawn_res {
            Ok(mut child) => {
                active_child_pid.store(child.id() as i32, Ordering::SeqCst);

                let stderr_pipe = child.stderr.take();
                let err_file_clone = err_file.clone();
                let stderr_handle = thread::spawn(move || -> String {
                    let mut collected = String::new();
                    let mut out_file = File::create(&err_file_clone).ok();
                    if let Some(mut pipe) = stderr_pipe {
                        let mut buf = [0u8; 4096];
                        while let Ok(n) = pipe.read(&mut buf) {
                            if n == 0 {
                                break;
                            }
                            let chunk = &buf[..n];
                            if let Some(ref mut f) = out_file {
                                let _ = f.write_all(chunk);
                            }
                            if verbose {
                                let _ = std::io::stderr().write_all(chunk);
                                let _ = std::io::stderr().flush();
                            }
                            collected.push_str(&String::from_utf8_lossy(chunk));
                        }
                    }
                    collected
                });

                if let Some(stdout_pipe) = child.stdout.take() {
                    let reader = BufReader::new(stdout_pipe);
                    for line in reader.lines().map_while(Result::ok) {
                        if line == "connected" {
                            was_connected = true;
                            connected_epoch = now_epoch();
                            connected_at = now_iso();
                            last_connected_at = connected_at.clone();
                            persist_state(
                                "connected",
                                &connected_at,
                                &last_connected_at,
                                "",
                                "",
                                attempts,
                                class_attempts,
                                0,
                                0,
                                "",
                            );
                            logger.log(LogLevel::Info, "connected");
                        } else {
                            logger.log(LogLevel::Debug, &format!("remote: {line}"));
                        }
                    }
                }

                let _ = child.wait();
                active_child_pid.store(0, Ordering::SeqCst);
                stderr_handle.join().unwrap_or_default()
            }
            Err(e) => {
                let msg = format!("{e}");
                let _ = fs::write(&err_file, format!("{msg}\n"));
                msg
            }
        };

        if stopping.load(Ordering::SeqCst) {
            finish_on_signal(
                last_class,
                &last_connected_at,
                &last_err,
                attempts,
                class_attempts,
            );
            return Ok(());
        }

        let err = extract_last_error_line(&err_all);
        last_err = err.clone();

        if was_connected {
            let uptime = now_epoch().saturating_sub(connected_epoch);
            connected_at.clear();
            if uptime >= cfg.retry_stable_seconds {
                attempts = 0;
                class_attempts = 0;
                last_class = None;
                last_logged_err.clear();
                last_logged_class = None;
                last_logged_delay = None;
                logger.log(
                    LogLevel::Debug,
                    &format!(
                        "session was stable ({uptime}s >= {}s); resetting backoff",
                        cfg.retry_stable_seconds
                    ),
                );
            }
            logger.log(
                LogLevel::Warn,
                &format!("disconnected (up {uptime}s): {err}"),
            );
        }

        let err_class = classify_error(&err_all, was_connected);
        attempts += 1;
        if last_class == Some(err_class) {
            class_attempts += 1;
        } else {
            class_attempts = 1;
            last_class = Some(err_class);
        }

        let (cls_init, cls_cap, cls_max) = match err_class {
            ErrorClass::Transient => (
                cfg.retry_initial_delay,
                cfg.retry_max_delay,
                cfg.retry_transient_max_attempts,
            ),
            ErrorClass::Auth => (
                cfg.retry_auth_initial_delay,
                cfg.retry_auth_max_delay,
                cfg.retry_auth_max_attempts,
            ),
            ErrorClass::Permanent => (
                cfg.retry_permanent_initial_delay,
                cfg.retry_permanent_max_delay,
                cfg.retry_permanent_max_attempts,
            ),
            ErrorClass::Unknown => (
                cfg.retry_unknown_initial_delay,
                cfg.retry_unknown_max_delay,
                cfg.retry_unknown_max_attempts,
            ),
        };

        if cls_max > 0 && class_attempts >= cls_max {
            persist_state(
                "gave_up",
                "",
                &last_connected_at,
                err_class.as_str(),
                &err,
                attempts,
                class_attempts,
                cls_max,
                0,
                "",
            );
            let _ = fs::remove_file(&local_sock);
            logger.log(
                LogLevel::Error,
                &format!(
                    "gave up ({} {class_attempts}/{cls_max}): {err} — fix and run: rex-tunnel start {name}",
                    err_class.as_str()
                ),
            );
            return Ok(());
        }

        let delay = calc_delay(
            class_attempts,
            cls_init,
            cls_cap,
            cfg.retry_backoff_factor,
            cfg.retry_jitter_pct,
        );
        let next_retry = fmt_epoch_iso(now_epoch().saturating_add(delay));
        persist_state(
            "retrying",
            "",
            &last_connected_at,
            err_class.as_str(),
            &err,
            attempts,
            class_attempts,
            cls_max,
            delay,
            &next_retry,
        );

        let att_label = if cls_max > 0 {
            format!("{class_attempts}/{cls_max}")
        } else {
            format!("#{class_attempts}")
        };

        if !was_connected {
            let changed = err != last_logged_err
                || last_logged_class != Some(err_class)
                || last_logged_delay != Some(delay);
            if changed {
                logger.log(
                    LogLevel::Warn,
                    &format!(
                        "can't connect ({} {att_label}, retry in {delay}s): {err}",
                        err_class.as_str()
                    ),
                );
                last_logged_err = err;
                last_logged_class = Some(err_class);
                last_logged_delay = Some(delay);
            } else {
                logger.log(
                    LogLevel::Debug,
                    &format!(
                        "still can't connect ({} {att_label}, retry in {delay}s): {err}",
                        err_class.as_str()
                    ),
                );
            }
        }

        // Interruptible sleep so SIGTERM/SIGINT shuts down within 100ms.
        let total_ms = delay.saturating_mul(1000);
        let mut slept = 0u64;
        while slept < total_ms {
            if stopping.load(Ordering::SeqCst) {
                finish_on_signal(
                    last_class,
                    &last_connected_at,
                    &last_err,
                    attempts,
                    class_attempts,
                );
                return Ok(());
            }
            let step = (total_ms - slept).min(100);
            thread::sleep(Duration::from_millis(step));
            slept += step;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_error_categories() {
        assert_eq!(
            classify_error("REMOTE HOST IDENTIFICATION HAS CHANGED!", false),
            ErrorClass::Permanent
        );
        assert_eq!(
            classify_error("Offending ED25519 key in ~/.ssh/known_hosts:12", false),
            ErrorClass::Permanent
        );
        assert_eq!(
            classify_error("rex-tunnel: remote rex not found: /usr/bin/rex", false),
            ErrorClass::Permanent
        );
        assert_eq!(
            classify_error("Permission denied (publickey).", false),
            ErrorClass::Auth
        );
        assert_eq!(
            classify_error(
                "sign_and_send_pubkey: signing failed: agent refused operation",
                false
            ),
            ErrorClass::Auth
        );
        assert_eq!(
            classify_error("ssh: Could not resolve hostname example.com", false),
            ErrorClass::Transient
        );
        assert_eq!(
            classify_error("some weird error", true),
            ErrorClass::Transient
        );
        assert_eq!(
            classify_error("some weird unknown error", false),
            ErrorClass::Unknown
        );
    }

    #[test]
    fn calc_delay_respects_exponential_growth_cap_and_jitter() {
        assert_eq!(calc_delay(1, 20, 300, 3, 0), 20);
        assert_eq!(calc_delay(2, 20, 300, 3, 0), 60);
        assert_eq!(calc_delay(3, 20, 300, 3, 0), 180);
        assert_eq!(calc_delay(4, 20, 300, 3, 0), 300);
        assert_eq!(calc_delay(10, 20, 300, 3, 0), 300);

        // With 10% jitter around 60s -> [54, 66]
        for _ in 0..100 {
            let d = calc_delay(2, 20, 300, 3, 10);
            assert!((54..=66).contains(&d), "delay {d} outside [54, 66]");
        }
    }

    #[test]
    fn extract_last_error_line_skips_carets_and_blanks() {
        let s = "ssh: connect to host foo: Connection refused\n  ^^^  \n\n";
        assert_eq!(
            extract_last_error_line(s),
            "ssh: connect to host foo: Connection refused"
        );
        assert_eq!(extract_last_error_line("   \n\n"), "ssh exited");
    }
}
