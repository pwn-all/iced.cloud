#!/bin/sh
# Run from the repository root. Ship a matching JS/WASM pair for each backend.
set -eu
out=${1:-apps/web/static/wasm}
target=${CARGO_TARGET_DIR:-target}
build_crypto() {
  dest=$1
  shift
  cargo build --locked --release --target wasm32-unknown-unknown -p iced-crypto-wasm "$@"
  mkdir -p "$dest"
  wasm-bindgen --target web --out-dir "$dest" \
    "$target/wasm32-unknown-unknown/release/iced_crypto_wasm.wasm"
}
build_crypto "$out"
build_crypto "$out/simd" --config 'target.wasm32-unknown-unknown.rustflags=["-C","target-feature=+simd128"]'
