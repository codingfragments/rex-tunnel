use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rex-tunnel")
}

/// Wait for `child` with a hard enforceable deadline (killing it if it exceeds `timeout`).
fn wait_with_deadline(child: &mut Child, timeout: Duration) -> ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child process did not exit within {timeout:?}");
        }
        thread::sleep(Duration::from_millis(25));
    }
}

fn write_executable(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

struct TestEnv {
    dir: TempDir,
    bin_dir: PathBuf,
}

impl TestEnv {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(dir.path().join(".ssh/workspaces")).unwrap();
        fs::create_dir_all(dir.path().join(".ssh/config.d")).unwrap();
        fs::create_dir_all(dir.path().join(".config/codingfragments/rex-tunnel")).unwrap();
        fs::create_dir_all(dir.path().join(".local/state/rex-tunnels")).unwrap();
        fs::create_dir_all(dir.path().join("Library/LaunchAgents")).unwrap();

        // Fake launchctl: stopped on print, succeeds on bootout/bootstrap/kickstart.
        write_executable(
            &bin_dir.join("launchctl"),
            r#"#!/bin/sh
cmd="$1"
case "$cmd" in
  print)
    exit 113
    ;;
  bootout|bootstrap|kickstart)
    exit 0
    ;;
  *)
    exit 0
    ;;
esac
"#,
        );

        // Stub rex CLI so tests never hit a host-installed rex binary.
        write_executable(
            &bin_dir.join("rex"),
            r#"#!/bin/sh
if [ "$1" = "hosts" ] && [ "$2" = "list" ]; then
  echo "myws unix:///tmp/myws.sock"
  exit 0
fi
exit 0
"#,
        );

        Self { dir, bin_dir }
    }

    /// Build an isolated command detached from caller's `REX_TUNNEL_*` / feature-flag env (C9).
    fn cmd(&self) -> Command {
        let mut c = Command::new(bin());
        let base_path = format!("{}:/usr/bin:/bin:/usr/sbin:/sbin", self.bin_dir.display());
        c.env_clear()
            .env("HOME", self.dir.path())
            .env("PATH", base_path)
            .env("REX_TUNNEL_INSTALL_WAIT_SECS", "0")
            .env("REX_TUNNEL_RUNNER_BIN", "/usr/local/bin/rex-tunnel");
        c
    }
}

#[test]
fn install_workspace_inspect_json_list_stop_delete_and_preserves_custom_env() {
    let env = TestEnv::new();

    write_executable(
        &env.bin_dir.join("ssh"),
        r#"#!/bin/sh
if [ "$1" = "-G" ]; then
  echo "hostname 10.20.30.40"
  echo "user bits"
  echo "port 22"
  echo "identitiesonly yes"
  echo "forwardagent ~/.ssh/system-agent.sock"
  echo "identityfile ~/.ssh/id_ed25519"
  echo "identityagent ~/.ssh/system-agent.sock"
  exit 0
fi
exit 0
"#,
    );

    fs::write(
        env.dir.path().join(".ssh/workspaces/myws.config"),
        "Host workspace-myws\n    HostName 10.20.30.40\n",
    )
    .unwrap();
    write_executable(
        &env.dir.path().join("bin/ssh-refresh-system-agent"),
        "#!/bin/sh\nexit 0\n",
    );

    let out = env.cmd().args(["install", "myws"]).output().unwrap();
    assert!(
        out.status.success(),
        "install failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Add per-tunnel custom override and verify refresh preserves it (M5).
    let env_path = env.dir.path().join(".local/state/rex-tunnels/myws.env");
    let mut existing_env = fs::read_to_string(&env_path).unwrap();
    existing_env.push_str("RETRY_MAX_DELAY=999\nLOG_LEVEL=debug\n");
    fs::write(&env_path, existing_env).unwrap();

    assert!(env
        .cmd()
        .args(["install", "myws"])
        .status()
        .unwrap()
        .success());
    let refreshed_env = fs::read_to_string(&env_path).unwrap();
    assert!(refreshed_env.contains("RETRY_MAX_DELAY=999"));
    assert!(refreshed_env.contains("LOG_LEVEL=debug"));

    // Verify ssh_config + plist.
    let ssh_cfg = fs::read_to_string(
        env.dir
            .path()
            .join(".local/state/rex-tunnels/myws.ssh_config"),
    )
    .unwrap();
    assert!(ssh_cfg.contains("Include ~/.ssh/workspaces/myws.config"));
    assert!(ssh_cfg
        .contains("Match originalhost \"workspace-myws\" exec ~/bin/ssh-refresh-system-agent"));

    let plist_xml = fs::read_to_string(
        env.dir
            .path()
            .join("Library/LaunchAgents/local.rex-tunnel.myws.plist"),
    )
    .unwrap();
    assert!(plist_xml.contains("<string>/usr/local/bin/rex-tunnel</string>"));
    assert!(plist_xml.contains("<string>run</string>"));
    assert!(plist_xml.contains("<string>myws</string>"));

    // Verify `inspect --json` fields.
    let inspect_out = env
        .cmd()
        .args(["inspect", "myws", "--json"])
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let j: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(j["workspace"], "myws");
    assert_eq!(j["type"], "workspace");
    assert_eq!(j["keepalive"], "on-crash");
    assert_eq!(j["run_at_load"], true);
    assert_eq!(j["throttle_interval"], 15);
    assert_eq!(j["host_registered"], true);

    let list_out = env.cmd().arg("list").output().unwrap();
    assert!(list_out.status.success());
    assert!(String::from_utf8_lossy(&list_out.stdout).contains("myws"));

    assert!(env.cmd().args(["stop", "myws"]).status().unwrap().success());
    assert!(env
        .cmd()
        .args(["delete", "myws"])
        .status()
        .unwrap()
        .success());
    assert!(!env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.myws.plist")
        .exists());
}

#[test]
fn install_raw_pins_proxycommand_with_spaces_and_preserves_tunnel_on_failed_refresh() {
    let env = TestEnv::new();

    // Put proxy binary inside a directory containing spaces (M11).
    let spaced_dir = env.dir.path().join("My Proxy Tools");
    let proxy_bin = spaced_dir.join("my-custom-proxy");
    write_executable(&proxy_bin, "#!/bin/sh\nexit 0\n");

    let fail_marker = env.dir.path().join("fail-probe");
    write_executable(
        &env.bin_dir.join("ssh"),
        &format!(
            r#"#!/bin/sh
if [ "$1" = "-G" ]; then
  echo "hostname 192.168.1.50"
  echo "user ops"
  echo "port 2222"
  echo "proxycommand my-custom-proxy --host %h"
  echo "identitiesonly yes"
  echo "forwardagent no"
  echo "identityagent none"
  exit 0
fi
if [ -f "{}" ]; then
  echo "Permission denied (publickey)." >&2
  exit 255
fi
echo "REX=/usr/local/bin/rex"
echo '{{"status":"running","endpoint":"unix:///var/run/rex.sock"}}'
exit 0
"#,
            fail_marker.display()
        ),
    );

    let mut cmd = env.cmd();
    let path_with_spaces = format!(
        "{}:{}:/usr/bin:/bin:/usr/sbin:/sbin",
        env.bin_dir.display(),
        spaced_dir.display()
    );
    cmd.env("PATH", &path_with_spaces)
        .args(["install", "--raw", "homejump", "home.internal"]);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "raw install failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let ssh_cfg_path = env
        .dir
        .path()
        .join(".local/state/rex-tunnels/homejump.ssh_config");
    let ssh_cfg_before = fs::read_to_string(&ssh_cfg_path).unwrap();
    let expected_proxy = format!("    ProxyCommand '{}' --host %h", proxy_bin.display());
    assert!(
        ssh_cfg_before.contains(&expected_proxy),
        "ProxyCommand with spaces was not pinned/quoted:\n{ssh_cfg_before}"
    );

    let env_before =
        fs::read_to_string(env.dir.path().join(".local/state/rex-tunnels/homejump.env")).unwrap();
    let plist_before = fs::read_to_string(
        env.dir
            .path()
            .join("Library/LaunchAgents/local.rex-tunnel.homejump.plist"),
    )
    .unwrap();

    // Now force probe failure and refresh with a different destination: existing files MUST stay untouched (C4).
    fs::write(&fail_marker, "1").unwrap();
    let mut refresh = env.cmd();
    refresh
        .env("PATH", &path_with_spaces)
        .args(["install", "--raw", "homejump", "broken.host"]);
    let refresh_out = refresh.output().unwrap();
    assert!(!refresh_out.status.success());

    assert_eq!(fs::read_to_string(&ssh_cfg_path).unwrap(), ssh_cfg_before);
    assert_eq!(
        fs::read_to_string(env.dir.path().join(".local/state/rex-tunnels/homejump.env")).unwrap(),
        env_before
    );
    assert_eq!(
        fs::read_to_string(
            env.dir
                .path()
                .join("Library/LaunchAgents/local.rex-tunnel.homejump.plist")
        )
        .unwrap(),
        plist_before
    );
}

#[test]
fn delete_does_not_touch_other_tunnel_named_with_state_tmp_prefix() {
    let env = TestEnv::new();
    let state_dir = env.dir.path().join(".local/state/rex-tunnels");
    let agents_dir = env.dir.path().join("Library/LaunchAgents");

    // Tunnel `dev` + leftover temp files
    fs::write(agents_dir.join("local.rex-tunnel.dev.plist"), "<plist/>").unwrap();
    fs::write(state_dir.join("dev.ssh_config"), "Host a\n").unwrap();
    fs::write(state_dir.join("dev.state.tmp"), "old").unwrap();
    fs::write(state_dir.join("dev.state.tmp.4242"), "old").unwrap();

    // Distinct valid tunnel `dev.state.tmp2` (C6)
    fs::write(
        agents_dir.join("local.rex-tunnel.dev.state.tmp2.plist"),
        "<plist/>",
    )
    .unwrap();
    fs::write(state_dir.join("dev.state.tmp2.ssh_config"), "Host b\n").unwrap();
    fs::write(state_dir.join("dev.state.tmp2.env"), "TYPE=workspace\n").unwrap();
    fs::write(state_dir.join("dev.state.tmp2.log"), "keep me\n").unwrap();

    assert!(env
        .cmd()
        .args(["delete", "dev"])
        .status()
        .unwrap()
        .success());

    assert!(!state_dir.join("dev.ssh_config").exists());
    assert!(!state_dir.join("dev.state.tmp").exists());
    assert!(!state_dir.join("dev.state.tmp.4242").exists());

    // Second tunnel must remain completely intact!
    assert!(agents_dir
        .join("local.rex-tunnel.dev.state.tmp2.plist")
        .exists());
    assert!(state_dir.join("dev.state.tmp2.ssh_config").exists());
    assert!(state_dir.join("dev.state.tmp2.env").exists());
    assert!(state_dir.join("dev.state.tmp2.log").exists());
}

#[test]
fn stop_and_delete_fail_when_bootout_fails_and_agent_still_running() {
    let env = TestEnv::new();

    // Fake launchctl where bootout fails AND print confirms agent is still running (C5).
    write_executable(
        &env.bin_dir.join("launchctl"),
        r#"#!/bin/sh
case "$1" in
  print)
    echo "gui/501/local.rex-tunnel.stuck = {"
    echo "  state = running"
    echo "  pid = 12345"
    echo "}"
    exit 0
    ;;
  bootout)
    echo "Boot-out failed: 1: Operation not permitted" >&2
    exit 1
    ;;
esac
exit 0
"#,
    );

    let plist = env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.stuck.plist");
    let state_file = env.dir.path().join(".local/state/rex-tunnels/stuck.state");
    fs::write(&plist, "<plist/>").unwrap();
    fs::write(&state_file, "STATE=connected\n").unwrap();

    let stop_out = env.cmd().args(["stop", "stuck"]).output().unwrap();
    assert!(!stop_out.status.success());
    assert!(fs::read_to_string(&state_file)
        .unwrap()
        .contains("STATE=connected"));

    let del_out = env.cmd().args(["delete", "stuck"]).output().unwrap();
    assert!(!del_out.status.success());
    assert!(plist.exists());
    assert!(state_file.exists());
}

#[test]
fn migrate_rewrites_legacy_two_arg_plist_to_rust_runner() {
    let env = TestEnv::new();
    let plist = env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.legacyws.plist");
    fs::write(
        &plist,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>local.rex-tunnel.legacyws</string>
  <key>ProgramArguments</key><array>
    <string>/Users/test/.local/bin/rex-tunnel</string>
    <string>legacyws</string>
  </array>
</dict></plist>"#,
    )
    .unwrap();

    let out = env.cmd().arg("migrate").output().unwrap();
    assert!(
        out.status.success(),
        "migrate failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let updated = fs::read_to_string(&plist).unwrap();
    assert!(updated.contains("<string>/usr/local/bin/rex-tunnel</string>"));
    assert!(updated.contains("<string>run</string>"));
    assert!(updated.contains("<string>legacyws</string>"));
}

#[test]
fn install_persists_custom_env_overrides_into_plist() {
    let env = TestEnv::new();
    let custom_state = env.dir.path().join("alt-state");
    let custom_cfg = env.dir.path().join("alt-cfg");
    fs::create_dir_all(&custom_state).unwrap();
    fs::create_dir_all(&custom_cfg).unwrap();

    let custom_ssh = env.bin_dir.join("my-ssh");
    write_executable(
        &custom_ssh,
        r#"#!/bin/sh
if [ "$1" = "-G" ]; then
  echo "hostname 10.0.0.9"
  echo "user bits"
  exit 0
fi
exit 0
"#,
    );
    fs::write(
        env.dir.path().join(".ssh/workspaces/custom.config"),
        "Host workspace-custom\n",
    )
    .unwrap();

    let out = env
        .cmd()
        .env("REX_TUNNEL_STATE_DIR", &custom_state)
        .env("REX_TUNNEL_CONFIG_DIR", &custom_cfg)
        .env("REX_TUNNEL_SSH_BIN", &custom_ssh)
        .args(["install", "custom"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let plist = env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.custom.plist");
    let xml = fs::read_to_string(&plist).unwrap();
    assert!(xml.contains("REX_TUNNEL_STATE_DIR"));
    assert!(xml.contains(&custom_state.to_string_lossy().to_string()));
    assert!(xml.contains("REX_TUNNEL_CONFIG_DIR"));
    assert!(xml.contains("REX_TUNNEL_SSH_BIN"));
}

#[test]
fn television_list_and_preview_contract() {
    let env = TestEnv::new();

    fs::write(
        env.dir.path().join(".ssh/workspaces/00-common.config"),
        "Host *\n",
    )
    .unwrap();
    fs::write(
        env.dir.path().join(".ssh/workspaces/.hidden.config"),
        "Host workspace-hidden\n",
    )
    .unwrap();
    fs::write(
        env.dir.path().join(".ssh/workspaces/alpha.config"),
        "Host workspace-alpha\n    HostName 10.0.0.1\n",
    )
    .unwrap();
    fs::write(
        env.dir.path().join(".ssh/workspaces/beta.config"),
        "Host workspace-beta\n    HostName 10.0.0.2\n",
    )
    .unwrap();
    fs::write(
        env.dir.path().join(".ssh/config"),
        "Host jumpbox\n    HostName 1.2.3.4\n",
    )
    .unwrap();

    fs::write(
        env.dir
            .path()
            .join("Library/LaunchAgents/local.rex-tunnel.alpha.plist"),
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict><key>Label</key><string>local.rex-tunnel.alpha</string></dict></plist>"#,
    )
    .unwrap();
    fs::write(
        env.dir.path().join(".local/state/rex-tunnels/alpha.env"),
        "TYPE=workspace\nDEST=workspace-alpha\nSSH_HOST=workspace-alpha\n",
    )
    .unwrap();

    let out_inst = env.cmd().args(["__list", "--installed"]).output().unwrap();
    assert!(out_inst.status.success());
    let s_inst = String::from_utf8_lossy(&out_inst.stdout);
    let lines: Vec<&str> = s_inst.lines().collect();
    assert_eq!(lines.len(), 1);
    assert!(!lines[0].contains('\x1b'));
    let cols: Vec<&str> = lines[0].split('\t').collect();
    assert_eq!(cols.len(), 3);
    assert_eq!(cols[1], "installed::alpha");
    assert_eq!(cols[2], "alpha");

    let out_all = env.cmd().args(["__list", "--all"]).output().unwrap();
    let s_all = String::from_utf8_lossy(&out_all.stdout);
    assert!(s_all.contains("\tinstalled::alpha\talpha"));
    assert!(s_all.contains("\tavailable::beta\tbeta"));
    assert!(!s_all.contains("00-common"));
    assert!(!s_all.contains(".hidden"));

    let out_swap = env
        .cmd()
        .env("REX_TUNNEL_TV_ALL", "1")
        .args(["__list", "--installed"])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out_swap.stdout).contains("\tavailable::beta\tbeta"));

    let out_ssh = env.cmd().args(["__list", "--ssh-hosts"]).output().unwrap();
    assert!(String::from_utf8_lossy(&out_ssh.stdout).contains("\tssh::jumpbox\tjumpbox"));

    let prev = env
        .cmd()
        .args(["__preview", "inspect", "available::beta"])
        .output()
        .unwrap();
    assert!(prev.status.success());
    assert!(String::from_utf8_lossy(&prev.stdout).contains("not installed (available workspace)"));

    // Malformed spec returns "No tunnel selected." (M15).
    let prev_bad = env
        .cmd()
        .args(["__preview", "inspect", "malformed-without-sep"])
        .output()
        .unwrap();
    assert!(prev_bad.status.success());
    assert!(String::from_utf8_lossy(&prev_bad.stdout).contains("No tunnel selected."));
}

#[test]
fn runner_gives_up_after_auth_max_attempts() {
    let env = TestEnv::new();

    fs::write(
        env.dir
            .path()
            .join(".config/codingfragments/rex-tunnel/config.env"),
        "RETRY_AUTH_INITIAL_DELAY=1\nRETRY_AUTH_MAX_DELAY=1\nRETRY_AUTH_MAX_ATTEMPTS=2\nRETRY_JITTER_PCT=0\n",
    )
    .unwrap();

    write_executable(
        &env.bin_dir.join("ssh"),
        r#"#!/bin/sh
echo "Permission denied (publickey)." >&2
exit 255
"#,
    );

    let out = env.cmd().args(["run", "authtest"]).output().unwrap();
    assert!(out.status.success());

    let state = fs::read_to_string(
        env.dir
            .path()
            .join(".local/state/rex-tunnels/authtest.state"),
    )
    .unwrap();
    assert!(state.contains("STATE=gave_up"));
    assert!(state.contains("ERROR_CLASS=auth"));
    assert!(state.contains("CLASS_ATTEMPTS=2"));
    assert!(state.contains("MAX_ATTEMPTS=2"));
}

#[test]
fn runner_connects_prevents_duplicate_runner_and_shuts_down_with_grandchild_pipes() {
    let env = TestEnv::new();

    // Fake ssh that spawns a background grandchild inheriting stdout/stderr FDs (C2),
    // prints connected, and sleeps.
    write_executable(
        &env.bin_dir.join("ssh"),
        r#"#!/bin/sh
sleep 60 &
echo connected
exec sleep 60
"#,
    );

    let child = env
        .cmd()
        .args(["run", "sigtest"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let state_file = env
        .dir
        .path()
        .join(".local/state/rex-tunnels/sigtest.state");

    let mut connected = false;
    for _ in 0..40 {
        if let Ok(s) = fs::read_to_string(&state_file) {
            if s.contains("STATE=connected") {
                connected = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    assert!(connected, "runner never reached STATE=connected");

    // A second concurrent runner for `sigtest` MUST fail immediately without overwriting state (C3).
    let second = env.cmd().args(["run", "sigtest"]).output().unwrap();
    assert!(!second.status.success());
    assert!(String::from_utf8_lossy(&second.stderr).contains("already active"));
    assert!(fs::read_to_string(&state_file)
        .unwrap()
        .contains("STATE=connected"));

    // Send SIGTERM and verify enforceable bounded shutdown even with grandchild holding FDs (C1 + C2).
    let mut child = child;
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = wait_with_deadline(&mut child, Duration::from_secs(5));
    assert!(status.success(), "runner did not exit 0 on SIGTERM");

    let mut stdout = String::new();
    std::io::Read::read_to_string(&mut child.stdout.take().unwrap(), &mut stdout).unwrap();
    assert!(stdout.contains("connected"));
    assert!(stdout.contains("stopped (signal)"));

    let state = fs::read_to_string(&state_file).unwrap();
    assert!(state.contains("STATE=stopped"), "state:\n{state}");
}

#[test]
fn runner_shuts_down_promptly_on_sigterm_during_startup() {
    let env = TestEnv::new();

    // Fake ssh that never prints connected (simulating slow handshake during startup; C1).
    write_executable(
        &env.bin_dir.join("ssh"),
        r#"#!/bin/sh
exec sleep 30
"#,
    );

    let mut child = env
        .cmd()
        .args(["run", "startupsig"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    // Wait until the runner has registered its signal handler and entered `connecting`
    // (before ssh ever prints `connected`), then immediately send SIGTERM.
    let state_file = env
        .dir
        .path()
        .join(".local/state/rex-tunnels/startupsig.state");
    let mut connecting = false;
    for _ in 0..40 {
        if let Ok(s) = fs::read_to_string(&state_file) {
            if s.contains("STATE=connecting") {
                connecting = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(connecting, "runner never entered STATE=connecting");

    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let status = wait_with_deadline(&mut child, Duration::from_secs(5));
    assert!(status.success());

    let state = fs::read_to_string(&state_file).unwrap();
    assert!(state.contains("STATE=stopped"), "state:\n{state}");
}

#[test]
fn stop_and_delete_fail_when_bootout_and_print_both_fail() {
    let env = TestEnv::new();

    // Both bootout AND print fail with non-113 error (uncertain status; P0 #2).
    write_executable(
        &env.bin_dir.join("launchctl"),
        r#"#!/bin/sh
echo "Domain does not support specified action" >&2
exit 125
"#,
    );

    let plist = env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.uncertain.plist");
    let state_file = env
        .dir
        .path()
        .join(".local/state/rex-tunnels/uncertain.state");
    fs::write(&plist, "<plist/>").unwrap();
    fs::write(&state_file, "STATE=connected\n").unwrap();

    assert!(!env
        .cmd()
        .args(["stop", "uncertain"])
        .status()
        .unwrap()
        .success());
    assert!(fs::read_to_string(&state_file)
        .unwrap()
        .contains("STATE=connected"));

    assert!(!env
        .cmd()
        .args(["delete", "uncertain"])
        .status()
        .unwrap()
        .success());
    assert!(plist.exists());
    assert!(state_file.exists());
}

#[test]
fn delete_without_plist_fails_when_foreground_runner_holds_lock() {
    let env = TestEnv::new();
    let ssh_cfg = env
        .dir
        .path()
        .join(".local/state/rex-tunnels/fgonly.ssh_config");
    fs::write(&ssh_cfg, "Host workspace-fgonly\n").unwrap();

    write_executable(
        &env.bin_dir.join("ssh"),
        "#!/bin/sh\necho connected\nexec sleep 30\n",
    );

    let mut runner = env
        .cmd()
        .args(["run", "fgonly"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let state_file = env.dir.path().join(".local/state/rex-tunnels/fgonly.state");
    for _ in 0..40 {
        if fs::read_to_string(&state_file)
            .map(|s| s.contains("STATE=connected"))
            .unwrap_or(false)
        {
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }

    // Delete (with NO plist) must time out acquiring the lock and preserve ssh_config (P0 #1).
    let del_out = env.cmd().args(["delete", "fgonly"]).output().unwrap();
    assert!(!del_out.status.success());
    assert!(String::from_utf8_lossy(&del_out.stderr).contains("still active"));
    assert!(ssh_cfg.exists());

    unsafe {
        libc::kill(runner.id() as libc::pid_t, libc::SIGTERM);
    }
    assert!(wait_with_deadline(&mut runner, Duration::from_secs(5)).success());
}

#[test]
fn install_bootstrap_failure_rolls_back_new_files_cleanly() {
    let env = TestEnv::new();
    write_executable(
        &env.bin_dir.join("ssh"),
        "#!/bin/sh\nif [ \"$1\" = \"-G\" ]; then echo \"hostname 10.0.0.1\"; exit 0; fi\nexit 0\n",
    );
    write_executable(
        &env.bin_dir.join("launchctl"),
        r#"#!/bin/sh
case "$1" in
  print) exit 113 ;;
  bootstrap) echo "Bootstrap failed: 5" >&2; exit 5 ;;
  *) exit 0 ;;
esac
"#,
    );
    fs::write(
        env.dir.path().join(".ssh/workspaces/newfail.config"),
        "Host workspace-newfail\n",
    )
    .unwrap();

    let out = env.cmd().args(["install", "newfail"]).output().unwrap();
    assert!(!out.status.success());

    // First-install rollback must remove all newly created files (P0 #4).
    assert!(!env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.newfail.plist")
        .exists());
    assert!(!env
        .dir
        .path()
        .join(".local/state/rex-tunnels/newfail.ssh_config")
        .exists());
    assert!(!env
        .dir
        .path()
        .join(".local/state/rex-tunnels/newfail.env")
        .exists());
}

#[test]
fn migrate_rolls_back_on_bootstrap_failure_and_exits_nonzero() {
    let env = TestEnv::new();
    let plist = env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.migfail.plist");
    let orig_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>local.rex-tunnel.migfail</string>
  <key>ProgramArguments</key><array>
    <string>/Users/test/.local/bin/rex-tunnel</string>
    <string>migfail</string>
  </array>
</dict></plist>"#;
    fs::write(&plist, orig_xml).unwrap();

    let fail_first_bootstrap = env.dir.path().join("fail-once");
    fs::write(&fail_first_bootstrap, "1").unwrap();
    write_executable(
        &env.bin_dir.join("launchctl"),
        &format!(
            r#"#!/bin/sh
case "$1" in
  print)
    echo "state = running"
    echo "pid = 999"
    exit 0
    ;;
  bootout)
    exit 0
    ;;
  bootstrap)
    if [ -f "{}" ]; then
      rm -f "{}"
      echo "Bootstrap failed" >&2
      exit 5
    fi
    exit 0
    ;;
esac
exit 0
"#,
            fail_first_bootstrap.display(),
            fail_first_bootstrap.display()
        ),
    );

    let out = env.cmd().arg("migrate").output().unwrap();
    assert!(
        !out.status.success(),
        "migrate must fail when bootstrap fails"
    );
    // Original legacy plist must be restored (P1 #6).
    assert_eq!(fs::read_to_string(&plist).unwrap(), orig_xml);
}

#[test]
fn migrate_rejects_malformed_program_arguments() {
    let env = TestEnv::new();
    let plist_missing = env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.badplist.plist");
    fs::write(
        &plist_missing,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>local.rex-tunnel.badplist</string>
</dict></plist>"#,
    )
    .unwrap();

    // Mixed-type ProgramArguments (containing an integer) must also be rejected.
    let plist_mixed = env
        .dir
        .path()
        .join("Library/LaunchAgents/local.rex-tunnel.mixedplist.plist");
    fs::write(
        &plist_mixed,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
  <key>Label</key><string>local.rex-tunnel.mixedplist</string>
  <key>ProgramArguments</key><array>
    <string>/bin/rex-tunnel</string>
    <integer>42</integer>
    <string>run</string>
    <string>mixedplist</string>
  </array>
</dict></plist>"#,
    )
    .unwrap();

    let out = env.cmd().arg("migrate").output().unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("badplist"));
    assert!(stderr.contains("mixedplist"));
    assert!(stderr.contains("unrecognized ProgramArguments"));
}

#[test]
fn runner_kills_term_resistant_stdout_only_grandchild() {
    let env = TestEnv::new();
    let gc_pid_file = env.dir.path().join("grandchild.pid");

    fs::write(
        env.dir
            .path()
            .join(".config/codingfragments/rex-tunnel/config.env"),
        "RETRY_AUTH_INITIAL_DELAY=1\nRETRY_AUTH_MAX_DELAY=1\nRETRY_AUTH_MAX_ATTEMPTS=1\nRETRY_JITTER_PCT=0\n",
    )
    .unwrap();

    // Fake ssh that spawns a SIGTERM-ignoring grandchild holding ONLY stdout open (stderr closed!),
    // then exits immediately with an auth error so runner must escalate SIGKILL on the group (P0 #3).
    write_executable(
        &env.bin_dir.join("ssh"),
        &format!(
            r#"#!/bin/sh
(trap '' TERM; sleep 60 2>/dev/null) &
echo $! > "{}"
echo "Permission denied (publickey)." >&2
exit 255
"#,
            gc_pid_file.display()
        ),
    );

    let mut child = env
        .cmd()
        .args(["run", "termresist"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let status = wait_with_deadline(&mut child, Duration::from_secs(5));
    assert!(status.success());

    // Confirm the SIGTERM-ignoring grandchild is actually dead (not leaked!).
    let gc_pid: i32 = fs::read_to_string(&gc_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    let alive = unsafe { libc::kill(gc_pid, 0) } == 0;
    assert!(
        !alive,
        "TERM-resistant stdout-only grandchild {gc_pid} leaked!"
    );
}

#[test]
fn init_copies_defaults_when_empty_skips_non_empty_and_supports_force() {
    let env = TestEnv::new();
    let cfg_dir = env.dir.path().join(".config/codingfragments/rex-tunnel");
    let tv_dir = env.dir.path().join(".config/television/cable");

    // Pre-populate television cable dir with another unrelated channel.
    fs::create_dir_all(&tv_dir).unwrap();
    fs::write(tv_dir.join("ccm.toml"), "[metadata]\nname = \"ccm\"\n").unwrap();

    // Remove config dir so init exercises missing-directory creation too.
    fs::remove_dir_all(&cfg_dir).unwrap();

    let out = env.cmd().arg("init").output().unwrap();
    assert!(
        out.status.success(),
        "init failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(cfg_dir.join("config.env").is_file());
    assert!(cfg_dir.join("ssh-workspace.conf.tmpl").is_file());
    assert!(cfg_dir.join("ssh-raw.conf.tmpl").is_file());
    assert!(tv_dir.join("rex-tunnel.toml").is_file());
    assert!(fs::read_to_string(tv_dir.join("rex-tunnel.toml"))
        .unwrap()
        .contains("ctrl-g = \"cycle_sources\""));

    // Customize config.env + remove one template: since config_dir is NOT empty,
    // a second `init` without --force must leave config_dir and rex-tunnel.toml untouched.
    fs::write(cfg_dir.join("config.env"), "LOG_LEVEL=debug\n").unwrap();
    fs::remove_file(cfg_dir.join("ssh-raw.conf.tmpl")).unwrap();
    fs::write(tv_dir.join("rex-tunnel.toml"), "# custom tv\n").unwrap();

    let out2 = env.cmd().arg("init").output().unwrap();
    assert!(out2.status.success());
    assert_eq!(
        fs::read_to_string(cfg_dir.join("config.env")).unwrap(),
        "LOG_LEVEL=debug\n"
    );
    assert!(!cfg_dir.join("ssh-raw.conf.tmpl").exists());
    assert_eq!(
        fs::read_to_string(tv_dir.join("rex-tunnel.toml")).unwrap(),
        "# custom tv\n"
    );

    // `--force --no-television` overwrites config_dir defaults while leaving custom tv file alone.
    let out3 = env
        .cmd()
        .args(["init", "--force", "--no-television"])
        .output()
        .unwrap();
    assert!(out3.status.success());
    assert!(fs::read_to_string(cfg_dir.join("config.env"))
        .unwrap()
        .contains("LOG_LEVEL=info"));
    assert!(cfg_dir.join("ssh-raw.conf.tmpl").is_file());
    assert_eq!(
        fs::read_to_string(tv_dir.join("rex-tunnel.toml")).unwrap(),
        "# custom tv\n"
    );
}

#[test]
fn ui_rex_popup_esc_empty_lua_object_does_not_launch_inline_tv() {
    let env = TestEnv::new();
    let tv_called_marker = env.dir.path().join("inline-tv-called");

    // Fake `pick.lua` so popup mode activates.
    let pick_lua = env.dir.path().join(".config/rex/lib/pick.lua");
    fs::create_dir_all(pick_lua.parent().unwrap()).unwrap();
    fs::write(&pick_lua, "-- stub\n").unwrap();

    // Fake `rex` that returns Lua's empty-table JSON `{}` when popup is Esc'd.
    write_executable(&env.bin_dir.join("rex"), "#!/bin/sh\necho '{}'\nexit 0\n");

    // Fake `tv` that records if inline fallback was wrongly invoked.
    write_executable(
        &env.bin_dir.join("tv"),
        &format!(
            "#!/bin/sh\ntouch \"{}\"\nexit 0\n",
            tv_called_marker.display()
        ),
    );

    let out = env
        .cmd()
        .env("REX_SESSION", "1")
        .arg("ui")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ui failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        !tv_called_marker.exists(),
        "inline tv must NOT launch after Rex popup returns empty Lua table {{}} on Esc"
    );
}
