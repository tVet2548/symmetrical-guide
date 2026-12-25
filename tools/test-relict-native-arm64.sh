#!/usr/bin/env bash
set -euo pipefail

if [[ "$(uname -s):$(uname -m)" != Linux:aarch64 ]]; then
    echo "This test requires a native ARM64 Linux runner." >&2
    exit 2
fi

cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.."
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT

# Keep Cargo's output scoped to this test; respect an existing build cache.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$scratch/target}"
cargo build --locked --manifest-path relict-shim/Cargo.toml --features fixture --release
bash tools/build-relict-macho.sh "${CLANG:-clang}" "$scratch/hello.macho"
"${CC:-cc}" -O2 -Wall -Wextra -Werror "-DRELICT_MACHO_PATH=\"$scratch/hello.macho\"" \
    tools/relict-guest.c tools/relict-guest.S tools/relict-macho.c tools/relict-macho-embed.S \
    "$CARGO_TARGET_DIR/release/librelict_shim.a" -pthread -ldl -lm -o "$scratch/relict-guest"
python3 -B tools/test-relict-guest.py "$scratch/relict-guest"
