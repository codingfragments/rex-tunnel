use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use signal_hook::consts::{SIGINT, SIGTERM};

use crate::config::{Config, LogLevel, TunnelEnv};
use crate::logging::{fmt_epoch_iso, now_epoch, now_iso, RunnerLogger};
use crate::paths::{is_valid_tunnel_name, Paths};
use crate::state::TunnelState;

const STDERR_TAIL_CAP_BYTES: usize = 64 * 1024;
const STDOUT_LINE_CAP_BYTES: usize = 64 * 1024;
const STDOUT_CHANNEL_CAP: usize = 256;
const MAX_EVENTS_PER_TICK: usize = 64;
const SHUTDOWN_GRACE: Duration = Duration::from_secs(2);
const GROUP_CLEANUP_GRACE: Duration = Duration::from_millis(500);
const POLL_INTERVAL: Duration = Duration::from_millis(25);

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

/// Stream a file into `BoundedStderr` in fixed 4 KiB chunks (never reads whole file into RAM).
fn stream_file_into_stderr(path: &Path) -> BoundedStderr {
    let mut acc = BoundedStderr::default();
    if let Ok(mut f) = File::open(path) {
        let mut buf = [0u8; 4096];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 {
                break;
            }
            acc.push_bytes(&buf[..n]);
        }
    }
    acc.finish();
    acc
}

/// Read one `\n`-delimited line from `reader` with a hard byte cap (`STDOUT_LINE_CAP_BYTES`),
/// discarding any overflow bytes up to the next `\n` without unbounded allocation.
fn read_bounded_line<R: BufRead>(reader: &mut R, out: &mut Vec<u8>) -> std::io::Result<usize> {
    out.clear();
    let mut total = 0usize;
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(total);
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            let take = nl + 1;
            let room = STDOUT_LINE_CAP_BYTES.saturating_sub(out.len());
            out.extend_from_slice(&available[..take.min(room)]);
            reader.consume(take);
            total += take;
            return Ok(total);
        }
        let len = available.len();
        let room = STDOUT_LINE_CAP_BYTES.saturating_sub(out.len());
        if room > 0 {
            out.extend_from_slice(&available[..len.min(room)]);
        }
        reader.consume(len);
        total += len;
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

#[cfg(test)]
pub fn extract_last_error_line(err_all: &str) -> String {
    let mut acc = BoundedStderr::default();
    acc.push_bytes(err_all.as_bytes());
    acc.finish();
    acc.last_error()
}

/// Signal ONLY the dedicated child process group (`-pgid`), never a positive PID
/// (preventing recycled-PID signaling after reaping; P0 #3).
fn signal_process_group(pgid: i32, sig: i32) {
    if pgid > 0 {
        // SAFETY: sending signal strictly to the process group `-pgid` we created with `setpgid(0, 0)`.
        unsafe {
            libc::kill(-pgid, sig);
        }
    }
}

/// True while at least one process remains in process group `-pgid`.
fn process_group_alive(pgid: i32) -> bool {
    if pgid <= 0 {
        return false;
    }
    // SAFETY: `kill(-pgid, 0)` probes process-group existence without sending a signal.
    let rc = unsafe { libc::kill(-pgid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Ensure every remaining descendant in `-pgid` (including TERM-resistant stdout-only
/// grandchildren) is terminated within `GROUP_CLEANUP_GRACE` (P0 #3).
fn ensure_process_group_terminated(pgid: i32) {
    if !process_group_alive(pgid) {
        return;
    }
    signal_process_group(pgid, libc::SIGTERM);
    let deadline = Instant::now() + GROUP_CLEANUP_GRACE;
    while Instant::now() < deadline {
        if !process_group_alive(pgid) {
            return;
        }
        thread::sleep(POLL_INTERVAL);
    }
    if process_group_alive(pgid) {
        signal_process_group(pgid, libc::SIGKILL);
        let kill_deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < kill_deadline && process_group_alive(pgid) {
            thread::sleep(POLL_INTERVAL);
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

    // Ignore SIGPIPE for every supervisor entrypoint (both `run` and `start --foreground`; P0 #5).
    // SAFETY: setting SIGPIPE to SIG_IGN is always safe on POSIX.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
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

    // Race-free atomic stop flag registered directly for SIGTERM + SIGINT;
    // ALL child process-group signaling happens exclusively on the supervisor thread (P0 #3).
    let stopping = Arc::new(AtomicBool::new(false));
    let term_sig_id = signal_hook::flag::register(SIGTERM, Arc::clone(&stopping)).ok();
    let int_sig_id = signal_hook::flag::register(SIGINT, Arc::clone(&stopping)).ok();
    let is_stopping = || stopping.load(Ordering::SeqCst);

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

    let unregister_signals = || {
        if let Some(id) = term_sig_id {
            signal_hook::low_level::unregister(id);
        }
        if let Some(id) = int_sig_id {
            signal_hook::low_level::unregister(id);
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
            unregister_signals();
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

        // Put ssh + any ProxyCommand descendants in their own process group and fail loudly
        // if `setpgid` fails so we never signal the wrong group (P0 #3).
        // SAFETY: `setpgid(0, 0)` is async-signal-safe and called immediately before exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }

        let spawn_res = cmd
            .spawn()
            .with_context(|| format!("failed to spawn {}", paths.ssh_bin));

        let stderr_acc = match spawn_res {
            Ok(mut child) => {
                let pgid = child.id() as i32;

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

                // Bounded byte-safe stdout reader thread (P1 #8 / M2).
                let stdout_pipe = child.stdout.take();
                let (stdout_tx, stdout_rx) = mpsc::sync_channel::<StdoutEvent>(STDOUT_CHANNEL_CAP);
                thread::spawn(move || {
                    if let Some(pipe) = stdout_pipe {
                        let mut reader = BufReader::new(pipe);
                        let mut buf = Vec::new();
                        loop {
                            match read_bounded_line(&mut reader, &mut buf) {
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

                let handle_stdout_event =
                    |ev: StdoutEvent,
                     was_conn: &mut bool,
                     conn_epoch: &mut u64,
                     conn_at: &mut String,
                     last_conn_at: &mut String| {
                        match ev {
                            StdoutEvent::Connected => {
                                *was_conn = true;
                                *conn_epoch = now_epoch();
                                *conn_at = now_iso();
                                *last_conn_at = conn_at.clone();
                                persist_state(
                                    "connected",
                                    conn_at,
                                    last_conn_at,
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
                    };

                // Main supervision loop: bounded stdout drain + child liveness + centralized SIGTERM/SIGKILL.
                let mut term_sent_at: Option<Instant> = None;
                if is_stopping() {
                    signal_process_group(pgid, libc::SIGTERM);
                    term_sent_at = Some(Instant::now());
                }

                loop {
                    for _ in 0..MAX_EVENTS_PER_TICK {
                        match stdout_rx.try_recv() {
                            Ok(ev) => handle_stdout_event(
                                ev,
                                &mut was_connected,
                                &mut connected_epoch,
                                &mut connected_at,
                                &mut last_connected_at,
                            ),
                            Err(_) => break,
                        }
                    }

                    match child.try_wait() {
                        Ok(Some(_status)) => break,
                        Ok(None) => {
                            if is_stopping() {
                                match term_sent_at {
                                    None => {
                                        signal_process_group(pgid, libc::SIGTERM);
                                        term_sent_at = Some(Instant::now());
                                    }
                                    Some(since) if since.elapsed() >= SHUTDOWN_GRACE => {
                                        signal_process_group(pgid, libc::SIGKILL);
                                        let _ = child.wait();
                                        break;
                                    }
                                    _ => {}
                                }
                            }
                            thread::sleep(POLL_INTERVAL);
                        }
                        Err(_) => break,
                    }
                }

                // Terminate ALL remaining descendants in `-pgid` (even TERM-resistant stdout-only ones)
                // using ONLY `-pgid` (never the reaped positive PID; P0 #3).
                ensure_process_group_terminated(pgid);

                // Drain any queued stdout events (e.g. a fast `connected` right before exit; P1 #8).
                let drain_deadline = Instant::now() + Duration::from_millis(200);
                while Instant::now() < drain_deadline {
                    match stdout_rx.recv_timeout(Duration::from_millis(25)) {
                        Ok(ev) => handle_stdout_event(
                            ev,
                            &mut was_connected,
                            &mut connected_epoch,
                            &mut connected_at,
                            &mut last_connected_at,
                        ),
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        Err(mpsc::RecvTimeoutError::Timeout) => break,
                    }
                }

                // Collect stderr summary within a bounded timeout; fallback streams file in 4 KiB chunks.
                match stderr_rx.recv_timeout(GROUP_CLEANUP_GRACE) {
                    Ok(a) => a,
                    Err(_) => stream_file_into_stderr(&err_file),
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
            unregister_signals();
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

        // Interruptible sleep so SIGTERM/SIGINT shuts down within 50ms.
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
            let step = (total_ms - slept).min(50);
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

    #[test]
    fn read_bounded_line_caps_huge_lines() {
        let mut big = vec![b'a'; STDOUT_LINE_CAP_BYTES + 1024];
        big.push(b'\n');
        big.extend_from_slice(b"connected\n");
        let mut reader = BufReader::new(big.as_slice());
        let mut out = Vec::new();
        let n1 = read_bounded_line(&mut reader, &mut out).unwrap();
        assert_eq!(n1, STDOUT_LINE_CAP_BYTES + 1025);
        assert_eq!(out.len(), STDOUT_LINE_CAP_BYTES);
        let n2 = read_bounded_line(&mut reader, &mut out).unwrap();
        assert_eq!(n2, 10);
        assert_eq!(out, b"connected\n");
    }
}
