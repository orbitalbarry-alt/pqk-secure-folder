//! Passphrase input (TTY or file).

use std::io::{self, BufRead, IsTerminal};
use std::path::Path;

use anyhow::{Context, Result};
use zeroize::Zeroize;

pub fn read_passphrase(passphrase_file: Option<&Path>) -> Result<Vec<u8>> {
    if let Some(path) = passphrase_file {
        let buf = std::fs::read(path)
            .with_context(|| format!("read passphrase file {}", path.display()))?;
        return normalize(buf);
    }
    if !io::stderr().is_terminal() {
        anyhow::bail!("no TTY for passphrase prompt; pass --passphrase-file");
    }
    eprint!("passphrase: ");
    let mut line = read_tty_secret()?;
    while matches!(line.last().copied(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    if line.is_empty() {
        anyhow::bail!("empty passphrase");
    }
    Ok(line)
}

pub fn read_passphrase_confirmed(passphrase_file: Option<&Path>) -> Result<Vec<u8>> {
    if passphrase_file.is_some() {
        return read_passphrase(passphrase_file);
    }
    let mut a = read_passphrase(None)?;
    eprint!("confirm passphrase: ");
    let mut b = read_tty_secret()?;
    while matches!(b.last().copied(), Some(b'\n' | b'\r')) {
        b.pop();
    }
    if a != b {
        a.zeroize();
        b.zeroize();
        anyhow::bail!("passphrases do not match");
    }
    b.zeroize();
    Ok(a)
}

fn normalize(mut buf: Vec<u8>) -> Result<Vec<u8>> {
    while matches!(buf.last().copied(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    if buf.is_empty() {
        anyhow::bail!("empty passphrase");
    }
    Ok(buf)
}

fn read_tty_secret() -> Result<Vec<u8>> {
    let _ = std::process::Command::new("stty")
        .args(["-echo"])
        .stdin(std::process::Stdio::inherit())
        .status();
    let mut reader = io::BufReader::new(io::stdin());
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .context("read passphrase from TTY")?;
    let _ = std::process::Command::new("stty")
        .args(["echo"])
        .stdin(std::process::Stdio::inherit())
        .status();
    eprintln!();
    Ok(line.into_bytes())
}
