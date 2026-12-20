#!/usr/bin/env bash
set -euo pipefail
ndk_version=28.2.13676358
toolchain="${ANDROID_HOME:?Set ANDROID_HOME}/ndk/$ndk_version/toolchains/llvm/prebuilt/linux-x86_64/bin"
target=aarch64-linux-android
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$toolchain/aarch64-linux-android28-clang"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_RUSTFLAGS="-C link-arg=-Wl,-z,max-page-size=16384,-z,common-page-size=16384"
destination=app/relict-native/arm64-v8a
mkdir -p "$destination"
cargo test --locked --manifest-path relict-shim/Cargo.toml --features fixture --quiet
cargo build --locked --manifest-path relict-shim/Cargo.toml --features fixture --target "$target" --release
cargo build --manifest-path core-sandbox/Cargo.toml --target "$target" --release
install -m644 "core-sandbox/target/$target/release/libcore_sandbox.so" "$destination/"
flags=(-O2 -Wall -Wextra -Werror -fPIE -pie -Wl,-z,max-page-size=16384,-z,common-page-size=16384)
"$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER" "${flags[@]}" tools/relict-probe.c -o "$destination/librelict_probe.so"
sample=$(mktemp)
trap 'rm -f -- "$sample"' EXIT
bash tools/build-relict-macho.sh "$toolchain/clang" "$sample"
"$CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER" "${flags[@]}" "-DRELICT_MACHO_PATH=\"$sample\"" \
    tools/relict-guest.c tools/relict-guest.S tools/relict-macho.c tools/relict-macho-embed.S \
    "relict-shim/target/$target/release/librelict_shim.a" -ldl -lm -o "$destination/librelict_guest.so"
