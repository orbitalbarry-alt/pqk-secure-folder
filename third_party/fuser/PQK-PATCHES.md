# Vendored fuser patches (PQK)

Based on fuser 0.19.0 / commit 8a6ca4f (FUSE-T INIT + rename fixes).

Additional PQK patches for fuse-t 1.2.x (cberner/fuser#761):

1. **Stream-socket framing** (`src/channel.rs`): detect `SOCK_STREAM`, framed receive (header then body), serialized send/receive with full-write loops.
2. **Rename layout** (`src/ll/request.rs` + `argument.rs::peek`): content-based extended rename detect when FUSE-T advertises rename flags but still sends the 8-byte layout.

Build with `PKG_CONFIG_PATH` including `third_party/fuse-t-pkgconfig` so `pkg-config fuse` resolves to libfuse-t.
