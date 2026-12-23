#!/usr/bin/env bash
# Run in a local source tree with Rust, Python 3 and Zig on PATH.
set -euo pipefail
cd "$(dirname "$0")"
arch=${1:-arm64}
case "$arch" in
  arm64) target=aarch64-unknown-linux-musl ;;
  armv7) target=armv7-unknown-linux-musleabihf ;;
  *) echo "Use arm64 or armv7" >&2; exit 1 ;;
esac
export "CC_${target//-/_}=$PWD/tools/zig-$arch"
export "AR_${target//-/_}=$PWD/tools/zig-ar"
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTFLAGS="--remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$PWD=/red-bridge"

cargo build --locked --release -p red-bridge --target "$target"
python3 tools/package.py "$arch" "${CARGO_TARGET_DIR:-target}/$target/release/red-bridge" "${OUT_DIR:-dist}"
