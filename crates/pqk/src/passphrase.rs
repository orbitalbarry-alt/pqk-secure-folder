//! Passphrase input (TTY or FD).

use std::io::{self, BufRead, Read};
use std::os::fd::FromRawFd;

use anyhow::{Context, Result};
use zeroize::Zeroize;

use crate::exit;

pub fn read_passphrase(passphrase_fd: Option<i32>) -> Result<Vec<u8>> {
    if let Some(fd) = passphrase_fd {
        return read_from_fd(fd);
    }
    if !io::stderr().is_terminal() {
        return Err(exit::usage(anyhow::anyhow!(
            "no TTY for passphrase prompt; pass --passphrase-fd"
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

pub fn read_passphrase_confirmed(passphrase_fd: Option<i32>) -> Result<Vec<u8>> {
    if passphrase_fd.is_some() {
        return read_passphrase(passphrase_fd);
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

fn read_from_fd(fd: i32) -> Result<Vec<u8>> {
    // Safety: caller provides an open FD for passphrase bytes.
    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).context("read passphrase-fd")?;
    while matches!(buf.last().copied(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    if buf.is_empty() {
        return Err(exit::usage(anyhow::anyhow!("empty passphrase from fd")));
    }
    // Avoid closing inherited FDs used by tests/automation.
    std::mem::forget(file);
    Ok(buf)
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
