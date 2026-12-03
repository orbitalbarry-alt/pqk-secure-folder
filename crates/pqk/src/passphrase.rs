//! Passphrase input (TTY, FD, or file).

use std::io::{self, BufRead, Read};
use std::path::Path;

use anyhow::{Context, Result};
use zeroize::Zeroize;

use crate::exit;

#[derive(Clone, Copy, Debug)]
pub enum PassphraseSource<'a> {
    Fd(i32),
    File(&'a Path),
}

pub fn read_passphrase(source: Option<PassphraseSource<'_>>) -> Result<Vec<u8>> {
    match source {
        Some(PassphraseSource::Fd(fd)) => return read_from_fd(fd),
        Some(PassphraseSource::File(path)) => return read_from_file(path),
        None => {}
    }
    if !io::stderr().is_terminal() {
        return Err(exit::usage(anyhow::anyhow!(
            "no TTY for passphrase prompt; pass --passphrase-fd or --passphrase-file"
        )));
    }
    eprint!("passphrase: ");
    let mut line = read_tty_secret()?;
    while matches!(line.last().copied(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    if line.is_empty() {
        return Err(exit::usage(anyhow::anyhow!("empty passphrase")));
    }
    Ok(line)
}

pub fn read_passphrase_confirmed(source: Option<PassphraseSource<'_>>) -> Result<Vec<u8>> {
    if source.is_some() {
        return read_passphrase(source);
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
        return Err(exit::usage(anyhow::anyhow!("passphrases do not match")));
    }
    b.zeroize();
    Ok(a)
}

fn normalize_passphrase_bytes(mut buf: Vec<u8>) -> Result<Vec<u8>> {
    while matches!(buf.last().copied(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(exit::usage(anyhow::anyhow!("empty passphrase")));
    }
    Ok(buf)
}

fn read_from_file(path: &Path) -> Result<Vec<u8>> {
    let buf =
        std::fs::read(path).with_context(|| format!("read passphrase file {}", path.display()))?;
    normalize_passphrase_bytes(buf)
}

#[cfg(unix)]
fn read_from_fd(fd: i32) -> Result<Vec<u8>> {
    use std::os::fd::FromRawFd;
    // Safety: caller provides an open FD for passphrase bytes.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).context("read passphrase-fd")?;
    // Avoid closing inherited FDs used by tests/automation.
    std::mem::forget(file);
    normalize_passphrase_bytes(buf)
}

#[cfg(not(unix))]
fn read_from_fd(_fd: i32) -> Result<Vec<u8>> {
    Err(exit::usage(anyhow::anyhow!(
        "--passphrase-fd is only supported on Unix; use --passphrase-file"
    )))
}

fn read_tty_secret() -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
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
    #[cfg(not(unix))]
    {
        let mut reader = io::BufReader::new(io::stdin());
        let mut line = String::new();
        reader.read_line(&mut line).context("read passphrase")?;
        Ok(line.into_bytes())
    }
}

use std::io::IsTerminal;
