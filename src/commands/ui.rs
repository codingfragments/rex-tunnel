use std::env;
use std::process::{Command, Stdio};

use anyhow::{bail, Result};
use serde_json::json;

use crate::commands::{install, logs};
use crate::paths::{find_in_path, Paths};
use crate::tv;

/// Build the `command` argv passed to `~/.config/rex/lib/pick.lua`.
pub(crate) fn build_popup_command_vec(tv_args: &[&str], show_all: bool) -> Vec<String> {
    let shell = find_in_path("fish")
        .or_else(|| env::var("SHELL").ok().map(Into::into))
        .unwrap_or_else(|| "/bin/sh".into());

    let mut cmd_vec: Vec<String> = vec!["env".to_string(), format!("SHELL={}", shell.display())];
    if let Ok(fpath) = env::var("FISH_FUNCTION_PATH") {
        if !fpath.is_empty() {
            cmd_vec.push(format!("FISH_FUNCTION_PATH={fpath}"));
        }
    }
    if let Ok(v) = env::var("CCM_TV_HOSTS") {
        cmd_vec.push(format!("CCM_TV_HOSTS={v}"));
    }
    if show_all {
        cmd_vec.push("REX_TUNNEL_TV_ALL=1".to_string());
    } else if let Ok(v) = env::var("REX_TUNNEL_TV_ALL") {
        cmd_vec.push(format!("REX_TUNNEL_TV_ALL={v}"));
    }
    cmd_vec.push("tv".to_string());
    for a in tv_args {
        cmd_vec.push((*a).to_string());
    }
    cmd_vec
}

/// Parse `rex do pick.lua --json` output into picked lines.
///
/// Lua serializes an empty table `{}` (returned when the user presses Esc) as JSON `{}`
/// rather than `[]`, matching `jq -r '.[]?'` in `_tv_rex_pick.fish`.
pub(crate) fn parse_rex_pick_json(raw: &[u8]) -> Vec<String> {
    let trimmed = std::str::from_utf8(raw).unwrap_or("").trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Array(arr)) => arr
            .into_iter()
            .filter_map(|v| match v {
                serde_json::Value::String(s) => Some(s),
                serde_json::Value::Null => None,
                other => Some(other.to_string()),
            })
            .collect(),
        // Empty Lua table `{}` or `null` -> Esc / cancelled pick.
        Ok(serde_json::Value::Object(map)) if map.is_empty() => Vec::new(),
        Ok(serde_json::Value::Null) => Vec::new(),
        _ => Vec::new(),
    }
}

/// Run `tv rex-tunnel --expect=ctrl-d` either inside a Rex popup (`pick.lua`) or inline.
///
/// Returns `None` ONLY when Rex popup cannot be invoked or `rex do` exits non-zero
/// (signaling fallback to inline `tv`). When `rex do` succeeds, returns `Some(picks)`
/// (empty on Esc) so we never launch a duplicate inline `tv` after closing the popup.
fn pick_via_rex_popup(paths: &Paths, tv_args: &[&str], show_all: bool) -> Option<Vec<String>> {
    find_in_path("rex")?;
    let pick_lua = paths.rex_pick_lua();
    if !pick_lua.is_file() {
        return None;
    }

    let cwd = env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| paths.home.to_string_lossy().into_owned());
    let cmd_vec = build_popup_command_vec(tv_args, show_all);

    let args_json = json!({
        "command": cmd_vec,
        "input": "/dev/null",
        "cwd": cwd,
        "title": "tv pick"
    })
    .to_string();

    let out = Command::new("rex")
        .args(["--timeout", "10m", "do"])
        .arg(&pick_lua)
        .args(["--args", &args_json, "--json"])
        .stderr(Stdio::null())
        .output()
        .ok()?;

    if !out.status.success() {
        return None;
    }
    Some(parse_rex_pick_json(&out.stdout))
}

fn pick_inline(tv_args: &[&str], show_all: bool) -> Result<Option<Vec<String>>> {
    let mut cmd = Command::new("tv");
    cmd.args(tv_args);
    if show_all {
        cmd.env("REX_TUNNEL_TV_ALL", "1");
    }
    cmd.stdin(Stdio::inherit())
        .stderr(Stdio::inherit())
        .stdout(Stdio::piped());

    let out = cmd.output()?;
    if !out.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<String> = text.lines().map(ToOwned::to_owned).collect();
    Ok(Some(lines))
}

pub fn run(paths: &Paths, inline: bool, show_all: bool) -> Result<()> {
    if find_in_path("tv").is_none() {
        bail!("rex-tunnel: television (tv) is not installed (try 'rex-tunnel list')");
    }

    let tv_args = ["rex-tunnel", "--expect=ctrl-d"];
    let in_rex = env::var_os("REX_BLOCK").is_some() || env::var_os("REX_SESSION").is_some();

    let picks = if !inline && in_rex {
        match pick_via_rex_popup(paths, &tv_args, show_all) {
            Some(p) => p,
            None => match pick_inline(&tv_args, show_all)? {
                Some(p) => p,
                None => return Ok(()),
            },
        }
    } else {
        match pick_inline(&tv_args, show_all)? {
            Some(p) => p,
            None => return Ok(()),
        }
    };

    if picks.is_empty() {
        return Ok(());
    }

    let (key, target) = if picks[0] == "ctrl-d" && picks.len() >= 2 {
        ("ctrl-d", picks[1].as_str())
    } else if picks.len() >= 2 && (picks[0].is_empty() || picks[0] == "enter") {
        ("", picks[1].as_str())
    } else {
        ("", picks[0].as_str())
    };

    if target.is_empty() {
        return Ok(());
    }

    let plist = paths.plist_file(target);
    if key == "ctrl-d" {
        if !plist.is_file() {
            bail!("rex-tunnel: '{target}' is not installed yet — run: rex-tunnel install {target}");
        }
        tv::act_debug(paths, target)?;
    } else if plist.is_file() {
        logs::run(paths, Some(target), true, None, false)?;
    } else if paths.workspace_config(target).is_file() {
        install::run(
            paths,
            install::InstallOpts {
                name: target.to_string(),
                verbose: true,
                ..Default::default()
            },
        )?;
    } else {
        tv::act_install_raw(paths, target)?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rex_pick_json_handles_lua_empty_object_and_arrays() {
        assert!(parse_rex_pick_json(b"{}").is_empty());
        assert!(parse_rex_pick_json(b"[]").is_empty());
        assert!(parse_rex_pick_json(b"null").is_empty());
        assert!(parse_rex_pick_json(b"  \n ").is_empty());
        assert_eq!(parse_rex_pick_json(br#"["","myws"]"#), vec!["", "myws"]);
        assert_eq!(
            parse_rex_pick_json(br#"["ctrl-d","myws"]"#),
            vec!["ctrl-d", "myws"]
        );
    }
}
