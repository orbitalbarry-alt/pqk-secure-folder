//! End-to-end CLI: keygen → encrypt file/tree → decrypt.

use std::fs;
use std::process::Command;

use tempfile::tempdir;

fn pqk_bin() -> std::path::PathBuf {
    env!("CARGO_BIN_EXE_pqk").into()
}

fn run_with_pass_fd(args: &[&str], passphrase: &str) -> std::process::Output {
    // Pass passphrase via a pipe on an inherited FD is awkward in portable tests;
    // write a temp file and open it as fd 3 via bash.
    let dir = tempdir().unwrap();
    let pass_path = dir.path().join("pass");
    fs::write(&pass_path, passphrase).unwrap();
    let mut cmd = String::from(pqk_bin().to_string_lossy());
    for a in args {
        cmd.push(' ');
        cmd.push_str(&shell_escape(a));
    }
    cmd.push_str(&format!(" --passphrase-fd 3 3<{}", pass_path.display()));
    Command::new("bash")
        .arg("-lc")
        .arg(&cmd)
        .output()
        .expect("run pqk")
}

fn shell_escape(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

#[test]
fn keygen_encrypt_decrypt_file_and_tree() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    let plain = dir.path().join("plain.txt");
    let cipher = dir.path().join("plain.txt.pqk");
    let out = dir.path().join("out.txt");
    fs::create_dir_all(&keys).unwrap();
    fs::write(&plain, b"hello pqk secure folder\n").unwrap();

    // Faster Argon2 for tests.
    let out_keygen = run_with_pass_fd(
        &[
            "keygen",
            "--out-dir",
            keys.to_str().unwrap(),
            "--name",
            "id",
            "--argon2-memory-kib",
            "8192",
            "--comment",
            "test",
        ],
        "test-passphrase",
    );
    assert!(
        out_keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out_keygen.stderr)
    );
    assert!(keys.join("id.pqkpub").is_file());
    assert!(keys.join("id.pqkkey").is_file());

    let enc = Command::new(pqk_bin())
        .args([
            "encrypt",
            "--recipient",
            keys.join("id.pqkpub").to_str().unwrap(),
            "--in",
            plain.to_str().unwrap(),
            "--out",
            cipher.to_str().unwrap(),
            "--chunk-size",
            "64",
        ])
        .output()
        .unwrap();
    assert!(
        enc.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );

    let insp = Command::new(pqk_bin())
        .args(["inspect", "--in", cipher.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp_out.contains("cipher file"));

    let dec = run_with_pass_fd(
        &[
            "decrypt",
            "--key",
            keys.join("id.pqkkey").to_str().unwrap(),
            "--in",
            cipher.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
        "test-passphrase",
    );
    assert!(
        dec.status.success(),
        "decrypt failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert_eq!(fs::read(&out).unwrap(), fs::read(&plain).unwrap());

    // Tree mode
    let tree_in = dir.path().join("tree_in");
    let tree_enc = dir.path().join("tree_enc");
    let tree_out = dir.path().join("tree_out");
    fs::create_dir_all(tree_in.join("sub")).unwrap();
    fs::write(tree_in.join("a.txt"), b"aaa").unwrap();
    fs::write(tree_in.join("sub/b.txt"), b"bbb").unwrap();

    let tenc = Command::new(pqk_bin())
        .args([
            "encrypt",
            "--recipient",
            keys.join("id.pqkpub").to_str().unwrap(),
            "--in",
            tree_in.to_str().unwrap(),
            "--out",
            tree_enc.to_str().unwrap(),
            "--chunk-size",
            "1024",
        ])
        .output()
        .unwrap();
    assert!(
        tenc.status.success(),
        "tree encrypt failed: {}",
        String::from_utf8_lossy(&tenc.stderr)
    );
    assert!(tree_enc.join("__pqk_tree__.pqk").is_file());

    let tdec = run_with_pass_fd(
        &[
            "decrypt",
            "--key",
            keys.join("id.pqkkey").to_str().unwrap(),
            "--in",
            tree_enc.to_str().unwrap(),
            "--out",
            tree_out.to_str().unwrap(),
        ],
        "test-passphrase",
    );
    assert!(
        tdec.status.success(),
        "tree decrypt failed: {}",
        String::from_utf8_lossy(&tdec.stderr)
    );
    assert_eq!(fs::read(tree_out.join("a.txt")).unwrap(), b"aaa".to_vec());
    assert_eq!(
        fs::read(tree_out.join("sub/b.txt")).unwrap(),
        b"bbb".to_vec()
    );
}

#[test]
fn large_multichunk_file_roundtrip() {
    let dir = tempdir().unwrap();
    let keys = dir.path().join("keys");
    fs::create_dir_all(&keys).unwrap();

    let out_keygen = run_with_pass_fd(
        &[
            "keygen",
            "--out-dir",
            keys.to_str().unwrap(),
            "--name",
            "id",
            "--argon2-memory-kib",
            "8192",
        ],
        "test-passphrase",
    );
    assert!(
        out_keygen.status.success(),
        "keygen failed: {}",
        String::from_utf8_lossy(&out_keygen.stderr)
    );

    // Three full 64 KiB chunks + a short tail.
    let chunk = 64 * 1024usize;
    let mut plain_bytes = vec![0u8; chunk * 3 + 77];
    for (i, b) in plain_bytes.iter_mut().enumerate() {
        *b = (i % 251) as u8;
    }
    let plain = dir.path().join("big.bin");
    let cipher = dir.path().join("big.bin.pqk");
    let out = dir.path().join("big.out");
    fs::write(&plain, &plain_bytes).unwrap();

    let enc = Command::new(pqk_bin())
        .args([
            "encrypt",
            "--recipient",
            keys.join("id.pqkpub").to_str().unwrap(),
            "--in",
            plain.to_str().unwrap(),
            "--out",
            cipher.to_str().unwrap(),
            "--chunk-size",
            &(chunk.to_string()),
        ])
        .output()
        .unwrap();
    assert!(
        enc.status.success(),
        "encrypt failed: {}",
        String::from_utf8_lossy(&enc.stderr)
    );

    let insp = Command::new(pqk_bin())
        .args(["inspect", "--in", cipher.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let insp_out = String::from_utf8_lossy(&insp.stdout);
    assert!(insp_out.contains(&format!("plaintext_len: {}", plain_bytes.len())));

    let dec = run_with_pass_fd(
        &[
            "decrypt",
            "--key",
            keys.join("id.pqkkey").to_str().unwrap(),
            "--in",
            cipher.to_str().unwrap(),
            "--out",
            out.to_str().unwrap(),
        ],
        "test-passphrase",
    );
    assert!(
        dec.status.success(),
        "decrypt failed: {}",
        String::from_utf8_lossy(&dec.stderr)
    );
    assert_eq!(fs::read(&out).unwrap(), plain_bytes);
}
