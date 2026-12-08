# Contributing to open-aot5222zy

Contributions that improve reliability, reduce RAM or flash usage, add support for other Zyxel/Airtel variants, or expand safe tooling are welcome.

## Ground Rules

1. **Zero personal data or secrets**: Never commit `.env`, `backups/`, decrypted TR-069 `.xml` configs, SIP credentials, phone numbers, real MAC addresses, or subscriber IPs.
2. **Zero-flash safety**: Changes must not overwrite Secure-Boot-locked NAND partitions (`uboot`, `zboot`, `ubi_k*`, `ubi_r*`) or calibration partitions (`pon_info`, `mrd`).
3. **Keep dependencies minimal**:
   - The Python CLI (`open_aot/`) uses the Python 3 standard library only.
   - The Rust daemon (`rust/open-aot-daemon/`) must remain pure Rust (no C FFI crates) so it cross-compiles cleanly to static `aarch64-unknown-linux-musl` using bundled `rust-lld`.
   - Embedded web UIs (`assets/*.html`) must have zero external CDN, font, or script dependencies so they render offline on a LAN router.

## Local Development & Testing

### Python CLI
```bash
python3 -m unittest discover -s tests -v
```

### Rust Daemon (`rust/open-aot-daemon`)
```bash
cd rust/open-aot-daemon
rustup target add aarch64-unknown-linux-musl
cargo test
cargo build --release --target aarch64-unknown-linux-musl
```

## Pull Request Checklist

- Unit tests pass for both Python (`unittest`) and Rust (`cargo test`).
- Cross-compilation to `aarch64-unknown-linux-musl` succeeds with zero warnings.
- Privacy check confirms no credentials, phone numbers, or real MACs are present in the diff.
- Any new addon or toggle is documented in `README.md` and `AGENTS.md`.
