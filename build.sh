#!/usr/bin/env bash
# Run in a local source tree with Rust, Python 3 and Zig on PATH.
# android-arm64 needs ANDROID_NDK_HOME instead of Zig.
set -euo pipefail
cd "$(dirname "$0")"
arch=${1:-arm64}
case "$arch" in
  arm64) target=aarch64-unknown-linux-musl ;;
  armv7) target=armv7-unknown-linux-musleabihf ;;
  android-arm64) target=aarch64-linux-android ;;
  *) echo "Use arm64, armv7 or android-arm64" >&2; exit 1 ;;
esac
if [[ "$arch" == android-arm64 ]]; then
  ndk_bin=$(echo "${ANDROID_NDK_HOME:?Android NDK r25 or newer is required}"/toolchains/llvm/prebuilt/*/bin)
  export "CC_${target//-/_}=$ndk_bin/aarch64-linux-android23-clang" "AR_${target//-/_}=$ndk_bin/llvm-ar"
  export "CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=$ndk_bin/aarch64-linux-android23-clang"
else
  export "CC_${target//-/_}=$PWD/tools/zig-$arch"
  export "AR_${target//-/_}=$PWD/tools/zig-ar"
fi
export CARGO_HOME="${CARGO_HOME:-$HOME/.cargo}"
export RUSTFLAGS="--remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$PWD=/red-bridge"

cargo build --locked --release -p red-bridge --target "$target"
python3 tools/package.py "$arch" "${CARGO_TARGET_DIR:-target}/$target/release/red-bridge" "${OUT_DIR:-dist}"
