use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use signal_hook::consts::{SIGINT, SIGTERM};
use signal_hook::iterator::Signals;

use crate::config::{Config, LogLevel, TunnelEnv};
use crate::logging::{fmt_epoch_iso, now_epoch, now_iso, RunnerLogger};
use crate::paths::{is_valid_tunnel_name, Paths};
use crate::state::TunnelState;

const STDERR_TAIL_CAP_BYTES: usize = 64 * 1024;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const PIPE_DRAIN_TIMEOUT: Duration = Duration::from_millis(500);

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

/// Incremental bounded stderr accumulator so long-lived connections never grow RAM unboundedly.
#[derive(Default)]
struct BoundedStderr {
    seen_permanent: bool,
    seen_auth: bool,
    seen_transient: bool,
    last_meaningful: String,
    partial_line: String,
}

impl BoundedStderr {
    fn push_bytes(&mut self, bytes: &[u8]) {
        let s = String::from_utf8_lossy(bytes);
        self.partial_line.push_str(&s);
        while let Some(pos) = self.partial_line.find('\n') {
            let line: String = self.partial_line.drain(..=pos).collect();
            let line_trimmed = line.trim_end_matches(&['\r', '\n'][..]);
            self.observe_line(line_trimmed);
        }
        if self.partial_line.len() > STDERR_TAIL_CAP_BYTES {
            let keep_from = self.partial_line.len() - STDERR_TAIL_CAP_BYTES;
            let mut idx = keep_from;
            while idx < self.partial_line.len() && !self.partial_line.is_char_boundary(idx) {
                idx += 1;
            }
            let tail = self.partial_line[idx..].to_string();
            self.observe_line(&tail);
            self.partial_line = tail;
        }
    }

    fn finish(&mut self) {
        if !self.partial_line.is_empty() {
            let rem = std::mem::take(&mut self.partial_line);
            self.observe_line(rem.trim_end_matches(&['\r', '\n'][..]));
        }
    }

    fn observe_line(&mut self, line: &str) {
        match classify_error(line, false) {
            ErrorClass::Permanent => self.seen_permanent = true,
            ErrorClass::Auth => self.seen_auth = true,
            ErrorClass::Transient => self.seen_transient = true,
            ErrorClass::Unknown => {}
        }
        let trimmed = line.trim();
        if !trimmed.is_empty()
            && !trimmed
                .chars()
                .all(|c| c.is_whitespace() || c == '^' || c == '~')
        {
            self.last_meaningful = line.to_string();
        }
    }

    fn error_class(&self, was_connected: bool) -> ErrorClass {
        if self.seen_permanent {
            ErrorClass::Permanent
        } else if self.seen_auth {
            ErrorClass::Auth
        } else if self.seen_transient || was_connected {
            ErrorClass::Transient
        } else {
            ErrorClass::Unknown
        }
    }

    fn last_error(&self) -> String {
        if self.last_meaningful.is_empty() {
            "ssh exited".to_string()
        } else {
            self.last_meaningful.clone()
        }
    }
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
#[cfg(test)]
pub fn extract_last_error_line(err_all: &str) -> String {
    let mut acc = BoundedStderr::default();
    acc.push_bytes(err_all.as_bytes());
    acc.finish();
    acc.last_error()
}

/// Synchronized shutdown & active child process-group tracker.
/// Eliminates the spawn-vs-SIGTERM race (C1).
struct ShutdownControl {
    stopping: bool,
    active_pgid: Option<i32>,
}

impl ShutdownControl {
    fn new() -> Self {
        Self {
            stopping: false,
            active_pgid: None,
        }
    }
}

fn kill_process_group(pgid: i32, sig: i32) {
    if pgid > 0 {
        // SAFETY: sending signal to the dedicated child process group we created with `setpgid(0, 0)`.
        unsafe {
            libc::kill(-pgid, sig);
            libc::kill(pgid, sig);
        }
    }
}

/// Acquire an exclusive non-blocking advisory lock on `<state_dir>/<name>.lock`.
/// Held for the full supervisor lifetime so two runners can never fight over
/// the same socket or `.state` file (C3).
fn acquire_tunnel_lock(lock_path: &Path, name: &str) -> Result<File> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    let mut file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(lock_path)
        .with_context(|| format!("failed to open lock file {}", lock_path.display()))?;

    // SAFETY: valid file descriptor opened above.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            bail!(
                "rex-tunnel: another runner is already active for '{name}' (lock held: {})",
                lock_path.display()
            );
        }
        return Err(err).with_context(|| format!("failed to lock {}", lock_path.display()));
    }

    let _ = file.set_len(0);
    let _ = writeln!(file, "{}", std::process::id());
    let _ = file.flush();
    Ok(file)
}

enum StdoutEvent {
    Connected,
    Line(String),
}

/// Run the long-lived SSH tunnel supervisor for `<name>` (`rex-tunnel run <name>`).
pub fn run_tunnel(paths: &Paths, name: &str, verbose_arg: bool) -> Result<()> {
    if !is_valid_tunnel_name(name) {
        bail!("rex-tunnel: invalid name '{name}' (letters, digits, '.', '_', '-')");
    }

    // Hold exclusive tunnel ownership before touching any state, logs, or socket (C3).
    let _lock_guard = acquire_tunnel_lock(&paths.lock_file(name), name)?;

    let cfg = Config::load_with_tunnel_overrides(paths, name);
    let env_cfg = TunnelEnv::load(paths, name, &cfg);
    let verbose = verbose_arg || std::env::var("REX_TUNNEL_VERBOSE").as_deref() == Ok("1");

    let ssh_cfg = paths.ssh_config(name);
    let local_sock = paths.sock_file(name);
    let err_file = paths.ssh_err_file(name);
    let state_file = paths.state_file(name);
    let logger = RunnerLogger { name, cfg: &cfg };

    let ctrl = Arc::new(Mutex::new(ShutdownControl::new()));

    // Dedicated signal watcher loop (handles repeated signals & escalates on second signal).
    let signals_handle = if let Ok(mut signals) = Signals::new([SIGTERM, SIGINT]) {
        let handle = signals.handle();
        let ctrl_sig = Arc::clone(&ctrl);
        thread::spawn(move || {
            let mut count = 0u32;
            for _ in signals.forever() {
                count = count.saturating_add(1);
                let pgid = {
                    let mut guard = ctrl_sig.lock().unwrap_or_else(|e| e.into_inner());
                    guard.stopping = true;
                    guard.active_pgid
                };
                if let Some(p) = pgid {
                    let sig = if count >= 2 {
                        libc::SIGKILL
                    } else {
                        libc::SIGTERM
                    };
                    kill_process_group(p, sig);
                }
            }
        });
        Some(handle)
    } else {
        None
    };

    let is_stopping = || ctrl.lock().unwrap_or_else(|e| e.into_inner()).stopping;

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
        if let Err(e) = st.write_atomic(&state_file) {
            logger.log(
                LogLevel::Warn,
                &format!("failed to write state file {}: {e}", state_file.display()),
            );
        }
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
            if let Some(ref h) = signals_handle {
                h.close();
            }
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
        if is_stopping() {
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
            logger.log_stderr(
                LogLevel::Debug,
                &format!(
                    "ssh -F {} -v -L {} {} (remote: {})",
                    ssh_cfg.display(),
                    forward_spec,
                    env_cfg.ssh_host,
                    env_cfg.remote_rex
                ),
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

        // Put ssh + any ProxyCommand descendants in their own process group so
        // shutdown cleanly terminates the entire subtree (C2).
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and called immediately before exec.
        unsafe {
            cmd.pre_exec(|| {
                libc::setpgid(0, 0);
                Ok(())
            });
        }

        let spawn_res = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", paths.ssh_bin));

        let stderr_acc = match spawn_res {
            Ok(mut child) => {
                let pgid = child.id() as i32;

                // Synchronized registration: if SIGTERM arrived while spawning, kill immediately (C1).
                let already_stopping = {
                    let mut guard = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                    guard.active_pgid = Some(pgid);
                    guard.stopping
                };
                if already_stopping {
                    kill_process_group(pgid, libc::SIGTERM);
                }

                // Stderr reader thread: bounded in-memory classifier + disk write + optional verbose tee (M3).
                let stderr_pipe = child.stderr.take();
                let err_file_clone = err_file.clone();
                let (stderr_tx, stderr_rx) = mpsc::channel::<BoundedStderr>();
                thread::spawn(move || {
                    let mut acc = BoundedStderr::default();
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
                                let mut se = std::io::stderr().lock();
                                let _ = se.write_all(chunk);
                                let _ = se.flush();
                            }
                            acc.push_bytes(chunk);
                        }
                    }
                    acc.finish();
                    let _ = stderr_tx.send(acc);
                });

                // Byte-safe stdout reader thread so invalid UTF-8 never stops marker processing (M2)
                // and leaked grandchild FDs never block child supervision (C2).
                let stdout_pipe = child.stdout.take();
                let (stdout_tx, stdout_rx) = mpsc::channel::<StdoutEvent>();
                thread::spawn(move || {
                    if let Some(pipe) = stdout_pipe {
                        let mut reader = BufReader::new(pipe);
                        let mut buf = Vec::new();
                        loop {
                            buf.clear();
                            match reader.read_until(b'\n', &mut buf) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {
                                    while matches!(buf.last(), Some(b'\n' | b'\r')) {
                                        buf.pop();
                                    }
                                    if buf == b"connected" {
                                        if stdout_tx.send(StdoutEvent::Connected).is_err() {
                                            break;
                                        }
                                    } else {
                                        let s = String::from_utf8_lossy(&buf).into_owned();
                                        if stdout_tx.send(StdoutEvent::Line(s)).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                    }
                });

                // Main supervision loop: process stdout events + monitor child exit + enforce bounded shutdown.
                let mut term_sent_at: Option<Instant> = if already_stopping {
                    Some(Instant::now())
                } else {
                    None
                };

                loop {
                    while let Ok(ev) = stdout_rx.try_recv() {
                        match ev {
                            StdoutEvent::Connected => {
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
                            }
                            StdoutEvent::Line(line) => {
                                logger.log(LogLevel::Debug, &format!("remote: {line}"));
                            }
                        }
                    }

                    match child.try_wait() {
                        Ok(Some(_status)) => {
                            // Child exited: terminate any lingering process-group grandchildren
                            // holding pipes open (C2) and drain any remaining events briefly.
                            kill_process_group(pgid, libc::SIGTERM);
                            break;
                        }
                        Ok(None) => {
                            if is_stopping() {
                                match term_sent_at {
                                    None => {
                                        kill_process_group(pgid, libc::SIGTERM);
                                        term_sent_at = Some(Instant::now());
                                    }
                                    Some(since) if since.elapsed() >= SHUTDOWN_GRACE => {
                                        kill_process_group(pgid, libc::SIGKILL);
                                        let _ = child.wait();
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            thread::sleep(Duration::from_millis(50));
                        }
                        Err(_) => break,
                    }
                }

                // Clear active pgid under lock.
                {
                    let mut guard = ctrl.lock().unwrap_or_else(|e| e.into_inner());
                    guard.active_pgid = None;
                }

                // Drain stderr with a bounded timeout; if a grandchild still holds stderr open,
                // escalate SIGKILL on the process group and fall back to reading the error file.
                match stderr_rx.recv_timeout(PIPE_DRAIN_TIMEOUT) {
                    Ok(a) => a,
                    Err(_) => {
                        kill_process_group(pgid, libc::SIGKILL);
                        stderr_rx
                            .recv_timeout(Duration::from_millis(200))
                            .unwrap_or_else(|_| {
                                let mut fallback = BoundedStderr::default();
                                if let Ok(bytes) = fs::read(&err_file) {
                                    fallback.push_bytes(&bytes);
                                    fallback.finish();
                                }
                                fallback
                            })
                    }
                }
            }
            Err(e) => {
                let msg = format!("{e}");
                let _ = fs::write(&err_file, format!("{msg}\n"));
                let mut acc = BoundedStderr::default();
                acc.push_bytes(msg.as_bytes());
                acc.finish();
                acc
            }
        };

        if is_stopping() {
            finish_on_signal(
                last_class,
                &last_connected_at,
                &last_err,
                attempts,
                class_attempts,
            );
            return Ok(());
        }

        let err = stderr_acc.last_error();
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

        let err_class = stderr_acc.error_class(was_connected);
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
            if let Some(ref h) = signals_handle {
                h.close();
            }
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
            if is_stopping() {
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

    #[test]
    fn bounded_stderr_tracks_priority_across_chunks() {
        let mut acc = BoundedStderr::default();
        acc.push_bytes(b"Permission denied (publickey).\n");
        acc.push_bytes(b"Connection reset by peer\n");
        acc.push_bytes(b"Host key verification failed.\n");
        acc.finish();
        assert_eq!(acc.error_class(false), ErrorClass::Permanent);
        assert_eq!(acc.last_error(), "Host key verification failed.");
    }
}
