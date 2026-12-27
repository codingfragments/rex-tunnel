use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

use crate::paths::{write_file_atomic, Paths};

const DEFAULT_CONFIG_ENV: &str = include_str!("../../config/config.env.example");
const DEFAULT_WORKSPACE_TMPL: &str = include_str!("../../config/ssh-workspace.conf.tmpl");
const DEFAULT_RAW_TMPL: &str = include_str!("../../config/ssh-raw.conf.tmpl");
const DEFAULT_TV_CABLE: &str = include_str!("../../config/television-rex-tunnel.toml");

fn is_dir_missing_or_empty(dir: &Path) -> Result<bool> {
    if !dir.exists() {
        return Ok(true);
    }
    let mut entries =
        fs::read_dir(dir).with_context(|| format!("failed to read directory {}", dir.display()))?;
    Ok(entries.next().is_none())
}

fn path_exists_or_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Initialize default configuration files (`config.env` + SSH templates) and the
/// Television channel (`rex-tunnel.toml`).
///
/// - Copies config defaults into `paths.config_dir` when the directory is missing or empty
///   (or always with `force`).
/// - Unless `no_television` is set, writes `<tv_cable_dir>/rex-tunnel.toml` if it does not
///   already exist (or always with `force`).
pub fn run(paths: &Paths, force: bool, no_television: bool) -> Result<()> {
    let config_files: [(&str, &str); 3] = [
        ("config.env", DEFAULT_CONFIG_ENV),
        ("ssh-workspace.conf.tmpl", DEFAULT_WORKSPACE_TMPL),
        ("ssh-raw.conf.tmpl", DEFAULT_RAW_TMPL),
    ];

    let dir_empty = is_dir_missing_or_empty(&paths.config_dir)?;
    if dir_empty || force {
        fs::create_dir_all(&paths.config_dir)
            .with_context(|| format!("failed to create {}", paths.config_dir.display()))?;
        for (fname, content) in config_files {
            let dest = paths.config_dir.join(fname);
            let existed = path_exists_or_symlink(&dest);
            if existed && !force {
                println!("skipped {} (already exists)", dest.display());
                continue;
            }
            write_file_atomic(&dest, content.as_bytes())
                .with_context(|| format!("failed to write {}", dest.display()))?;
            if existed {
                println!("overwrote {}", dest.display());
            } else {
                println!("created {}", dest.display());
            }
        }
    } else {
        println!(
            "skipped {} (directory is not empty; pass --force to overwrite defaults)",
            paths.config_dir.display()
        );
    }

    if !no_television {
        let tv_dir = paths.tv_cable_dir();
        let tv_dest = tv_dir.join("rex-tunnel.toml");
        let existed = path_exists_or_symlink(&tv_dest);
        if !existed || force {
            fs::create_dir_all(&tv_dir)
                .with_context(|| format!("failed to create {}", tv_dir.display()))?;
            write_file_atomic(&tv_dest, DEFAULT_TV_CABLE.as_bytes())
                .with_context(|| format!("failed to write {}", tv_dest.display()))?;
            if existed {
                println!("overwrote {}", tv_dest.display());
            } else {
                println!("created {}", tv_dest.display());
            }
        } else {
            println!(
                "skipped {} (already exists; pass --force to overwrite)",
                tv_dest.display()
            );
        }
    }

    Ok(())
}
