#!/usr/bin/env bash
set -euo pipefail
compiler=${1:-clang}
destination=${2:?Pass the destination Mach-O path}
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
"$compiler" --target=arm64-apple-macos11 -Oz -ffreestanding -fno-unwind-tables \
    -fno-asynchronous-unwind-tables -c tools/relict-static-hello.c -o "$scratch/hello.o"
python3 tools/build-relict-macho.py "$scratch/hello.o" "$destination"
