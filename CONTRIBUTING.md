# Contributing to iced.cloud

Thank you for your interest in contributing to **iced.cloud**!

## Development Setup

### Prerequisites
- Rust `1.100+` with `rustfmt`, `clippy`, and target `wasm32-unknown-unknown`
- `wasm-bindgen-cli` `0.2.130` (for building the WebAssembly crypto module)
- Node.js `26+` and `pnpm` `12+`
- Docker & Docker Compose v2 (optional, for full stack testing)

### Running Checks Locally

```bash
# 1. Rust formatting, lints, and workspace tests
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --exclude iced-crypto-wasm -- -D warnings
cargo test --locked --workspace --exclude iced-crypto-wasm
cargo build --locked --release --target wasm32-unknown-unknown -p iced-crypto-wasm

wasm-bindgen --target web --out-dir apps/web/static/wasm \
  target/wasm32-unknown-unknown/release/iced_crypto_wasm.wasm

# 2. Frontend typecheck, unit tests, and production build
cd apps/web
pnpm install --frozen-lockfile
pnpm run check
pnpm run test
pnpm run build
```

## Security Guidelines
- Never commit `.env`, API keys, private keys, or MaxMind `.mmdb` databases.
- Security-sensitive changes (crypto, SSRF/DNS validation, reputation engine, rate limiting) must include regression tests.
- Report vulnerabilities privately following [SECURITY.md](SECURITY.md).

## License
By submitting a pull request, you agree that your contributions are dual-licensed under `MIT OR Apache-2.0`.
