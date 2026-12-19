use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use tempfile::TempDir;

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_rex-tunnel")
}

fn write_executable(path: &Path, content: &str) {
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

        // Fake launchctl that succeeds on bootout/bootstrap/kickstart and reports stopped on print.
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

        Self { dir, bin_dir }
    }

    fn cmd(&self) -> Command {
        let mut c = Command::new(bin());
        let old_path = std::env::var("PATH").unwrap_or_default();
        let path = format!("{}:{old_path}", self.bin_dir.display());
        c.env("HOME", self.dir.path())
            .env("PATH", path)
            .env("REX_TUNNEL_INSTALL_WAIT_SECS", "0")
            .env("REX_TUNNEL_RUNNER_BIN", "/usr/local/bin/rex-tunnel");
        c
    }
}

#[test]
fn install_workspace_inspect_json_list_stop_delete() {
    let env = TestEnv::new();

    // Fake ssh supporting `ssh -G -- workspace-myws`.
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

    // Fake workspace config.
    fs::write(
        env.dir.path().join(".ssh/workspaces/myws.config"),
        "Host workspace-myws\n    HostName 10.20.30.40\n",
    )
    .unwrap();

    // Fake system-agent refresh script.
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

    // Check generated ssh_config has Match exec + auth lines.
    let ssh_cfg = fs::read_to_string(
        env.dir
            .path()
            .join(".local/state/rex-tunnels/myws.ssh_config"),
    )
    .unwrap();
    assert!(ssh_cfg.contains("Include ~/.ssh/workspaces/myws.config"));
    assert!(ssh_cfg
        .contains("Match originalhost \"workspace-myws\" exec ~/bin/ssh-refresh-system-agent"));
    assert!(ssh_cfg.contains("    IdentitiesOnly yes"));
    assert!(ssh_cfg.contains("    IdentityAgent \"~/.ssh/system-agent.sock\""));

    // Check generated plist runs `rex-tunnel run myws`.
    let plist_xml = fs::read_to_string(
        env.dir
            .path()
            .join("Library/LaunchAgents/local.rex-tunnel.myws.plist"),
    )
    .unwrap();
    assert!(plist_xml.contains("<string>/usr/local/bin/rex-tunnel</string>"));
    assert!(plist_xml.contains("<string>run</string>"));
    assert!(plist_xml.contains("<string>myws</string>"));

    // Verify `inspect --json` produces valid JSON with all expected fields.
    let inspect_out = env
        .cmd()
        .args(["inspect", "myws", "--json"])
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let j: serde_json::Value = serde_json::from_slice(&inspect_out.stdout).unwrap();
    assert_eq!(j["workspace"], "myws");
    assert_eq!(j["name"], "myws");
    assert_eq!(j["type"], "workspace");
    assert_eq!(j["destination"], "workspace-myws");
    assert_eq!(j["ssh_host"], "workspace-myws");
    assert_eq!(j["keepalive"], "on-crash");
    assert_eq!(j["run_at_load"], true);
    assert_eq!(j["throttle_interval"], 15);
    assert_eq!(j["script"], "/usr/local/bin/rex-tunnel");

    // Verify `list` includes myws.
    let list_out = env.cmd().arg("list").output().unwrap();
    assert!(list_out.status.success());
    let list_s = String::from_utf8_lossy(&list_out.stdout);
    assert!(list_s.contains("NAME"));
    assert!(list_s.contains("myws"));

    // Verify `stop` and `delete`.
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
fn install_raw_pins_proxycommand_and_probes_remote() {
    let env = TestEnv::new();

    // Fake custom proxy binary in bin_dir (not in launchd PATH).
    write_executable(&env.bin_dir.join("my-custom-proxy"), "#!/bin/sh\nexit 0\n");

    // Fake ssh supporting both `-G` and remote probe.
    write_executable(
        &env.bin_dir.join("ssh"),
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
echo "REX=/usr/local/bin/rex"
echo '{"status":"running","endpoint":"unix:///var/run/rex.sock"}'
exit 0
"#,
    );

    let out = env
        .cmd()
        .args(["install", "--raw", "homejump", "home.internal"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "raw install failed: stderr={}",
        String::from_utf8_lossy(&out.stderr)
    );

    let ssh_cfg = fs::read_to_string(
        env.dir
            .path()
            .join(".local/state/rex-tunnels/homejump.ssh_config"),
    )
    .unwrap();
    let expected_proxy = format!(
        "    ProxyCommand {} --host %h",
        env.bin_dir.join("my-custom-proxy").display()
    );
    assert!(
        ssh_cfg.contains(&expected_proxy),
        "ProxyCommand was not pinned:\n{ssh_cfg}"
    );

    let env_text =
        fs::read_to_string(env.dir.path().join(".local/state/rex-tunnels/homejump.env")).unwrap();
    assert!(env_text.contains("TYPE=raw"));
    assert!(env_text.contains("DEST=home.internal"));
    assert!(env_text.contains("REMOTE_REX=/usr/local/bin/rex"));
    assert!(env_text.contains("REMOTE_SOCK=/var/run/rex.sock"));
}

#[test]
fn television_list_and_preview_contract() {
    let env = TestEnv::new();

    // Workspace configs (00-* must be ignored).
    fs::write(
        env.dir.path().join(".ssh/workspaces/00-common.config"),
        "Host *\n",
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

    // Pre-install alpha plist + env.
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

    // __list --installed -> only alpha (3 tab-separated columns, no ANSI escapes).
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

    // __list --all -> alpha + available::beta.
    let out_all = env.cmd().args(["__list", "--all"]).output().unwrap();
    let s_all = String::from_utf8_lossy(&out_all.stdout);
    assert!(s_all.contains("\tinstalled::alpha\talpha"));
    assert!(s_all.contains("\tavailable::beta\tbeta"));
    assert!(!s_all.contains("00-common"));

    // REX_TUNNEL_TV_ALL=1 swaps --installed and --all.
    let out_swap = env
        .cmd()
        .env("REX_TUNNEL_TV_ALL", "1")
        .args(["__list", "--installed"])
        .output()
        .unwrap();
    let s_swap = String::from_utf8_lossy(&out_swap.stdout);
    assert!(s_swap.contains("\tavailable::beta\tbeta"));

    // __list --ssh-hosts -> ssh::jumpbox.
    let out_ssh = env.cmd().args(["__list", "--ssh-hosts"]).output().unwrap();
    let s_ssh = String::from_utf8_lossy(&out_ssh.stdout);
    assert!(s_ssh.contains("\tssh::jumpbox\tjumpbox"));

    // __preview inspect / config / log / central-log
    let prev = env
        .cmd()
        .args(["__preview", "inspect", "available::beta"])
        .output()
        .unwrap();
    assert!(prev.status.success());
    assert!(String::from_utf8_lossy(&prev.stdout).contains("not installed (available workspace)"));

    let prev_central = env
        .cmd()
        .args(["__preview", "central-log", ""])
        .output()
        .unwrap();
    assert!(prev_central.status.success());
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

    // Fake ssh that fails immediately with Permission denied.
    write_executable(
        &env.bin_dir.join("ssh"),
        r#"#!/bin/sh
echo "Permission denied (publickey)." >&2
exit 255
"#,
    );

    let out = env.cmd().args(["run", "authtest"]).output().unwrap();
    assert!(
        out.status.success(),
        "runner should exit 0 on gave_up so launchd does not restart"
    );

    let state = fs::read_to_string(
        env.dir
            .path()
            .join(".local/state/rex-tunnels/authtest.state"),
    )
    .unwrap();
    assert!(state.contains("STATE=gave_up"), "state:\n{state}");
    assert!(state.contains("ERROR_CLASS=auth"), "state:\n{state}");
    assert!(state.contains("CLASS_ATTEMPTS=2"), "state:\n{state}");
    assert!(state.contains("MAX_ATTEMPTS=2"), "state:\n{state}");
}

#[test]
fn runner_connects_and_handles_sigterm_cleanly() {
    let env = TestEnv::new();

    // Fake ssh that prints `connected` then sleeps until killed.
    write_executable(
        &env.bin_dir.join("ssh"),
        r#"#!/bin/sh
echo connected
exec sleep 30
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

    // Wait up to 3s for STATE=connected.
    let mut connected = false;
    for _ in 0..30 {
        if let Ok(s) = fs::read_to_string(&state_file) {
            if s.contains("STATE=connected") {
                connected = true;
                break;
            }
        }
        thread::sleep(Duration::from_millis(100));
    }
    assert!(connected, "runner never reached STATE=connected");

    // Send SIGTERM to runner.
    unsafe {
        libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "runner did not exit 0 on SIGTERM");

    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("connected"));
    assert!(stdout.contains("stopped (signal)"));

    let state = fs::read_to_string(&state_file).unwrap();
    assert!(state.contains("STATE=stopped"), "state:\n{state}");
}
