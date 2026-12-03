//! Path validation and overwrite policy.

use std::fs;
use std::path::{Component, Path};

use anyhow::{Context, Result};

use crate::exit;

pub fn refuse_overwrite(path: &Path, force: bool) -> Result<()> {
    if path.exists() && !force {
        return Err(exit::usage(anyhow::anyhow!(
            "refusing to overwrite {} (use --force)",
            path.display()
        )));
    }
    Ok(())
}

pub fn ensure_parent(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .with_context(|| format!("create parent {}", parent.display()))?;
        }
    }
    Ok(())
}

/// Relative paths only; reject `..`, absolute, NUL. Normalize to `/` separators for AAD.
pub fn validate_relative_path(path: &str) -> Result<String> {
    if path.is_empty() {
        return Ok(String::new());
    }
    if path.contains('\0') {
        return Err(exit::usage(anyhow::anyhow!("path contains NUL")));
    }
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(exit::usage(anyhow::anyhow!("absolute paths rejected")));
    }
    for c in p.components() {
        match c {
            Component::ParentDir => {
                return Err(exit::usage(anyhow::anyhow!(
                    "'..' path components rejected"
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(exit::usage(anyhow::anyhow!("absolute paths rejected")));
            }
            Component::CurDir | Component::Normal(_) => {}
        }
    }
    let normalized = path.replace('\\', "/");
    Ok(normalized)
}

pub fn relative_from_root(root: &Path, file: &Path) -> Result<String> {
    let rel = file
        .strip_prefix(root)
        .with_context(|| format!("strip prefix {} from {}", root.display(), file.display()))?;
    let s = rel.to_string_lossy().replace('\\', "/");
    validate_relative_path(&s)
}
