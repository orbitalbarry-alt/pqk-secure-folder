# Contributing

## Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
./scripts/check-no-aes.sh
```

## Local fuzzing

Format parsers must not panic on malformed input. Fuzz harnesses decode only (no key unwrap / decrypt):

```bash
rustup install nightly
cargo install cargo-fuzz
# Needs g++ / libstdc++. If rust-lld cannot find -lstdc++:
#   sudo ln -sf /usr/lib/x86_64-linux-gnu/libstdc++.so.6 /usr/lib/x86_64-linux-gnu/libstdc++.so
# Override the repo stable pin — cargo-fuzz requires nightly -Zsanitizer:
export RUSTUP_TOOLCHAIN=nightly
cargo fuzz run parse_cipher_header
cargo fuzz run parse_chunk_frame
cargo fuzz run parse_key_files
cargo fuzz run parse_manifest
```


Do not change the v0 crypto protocol or on-disk format without an explicit design decision.
