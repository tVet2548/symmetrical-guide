#!/usr/bin/env bash
# Unified local and GitHub Actions build + test entrypoint for Relict host/ARM64 tooling.
# Usage:
#   bash tools/relict-build-test.sh [--require-cms|--skip-cms] [--with-rust] [--out-dir DIR]
# No firmware, IPSW, or network access is required.
set -euo pipefail

require_cms=0
skip_cms=0
with_rust=0
out_dir=""
cleanup=0

while [ "$#" -gt 0 ]; do
  case "$1" in
    --require-cms) require_cms=1 ;;
    --skip-cms) skip_cms=1 ;;
    --with-rust) with_rust=1 ;;
    --out-dir)
      shift
      [ "$#" -gt 0 ] || { echo "error: --out-dir requires a path" >&2; exit 2; }
      out_dir="$1"
      ;;
    -h|--help)
      sed -n '2,6p' "$0"
      exit 0
      ;;
    *)
      echo "error: unknown option: $1" >&2
      exit 2
      ;;
  esac
  shift
done

if [ -z "$out_dir" ]; then
  out_dir=$(mktemp -d)
  cleanup=1
else
  mkdir -p "$out_dir"
fi
trap '[ "$cleanup" -eq 0 ] || rm -rf -- "$out_dir"' EXIT

cc_bin="${CC:-cc}"
py_bin="${PYTHON:-python3}"
arch=$(uname -m)
cflags=(-std=c11 -Wall -Wextra -Werror -O2)

probe_bin="$out_dir/relict-dyld-probe"
perms_bin="$out_dir/relict-dyld-perms"

echo "==> Relict build & test (arch=$arch, cc=$("$cc_bin" --version | head -n 1))"
"$cc_bin" "${cflags[@]}" tools/relict-dyld-probe.c -o "$probe_bin"
"$cc_bin" "${cflags[@]}" tools/test-relict-dyld-permissions.c -o "$perms_bin"
echo "PASS: compiled relict-dyld-probe and test-relict-dyld-permissions"

if [ "$arch" = "aarch64" ] || [ "$arch" = "arm64" ]; then
  "$probe_bin" --check-filter
else
  echo "SKIP: --check-filter requires Linux AArch64 (host is $arch)"
fi

"$py_bin" -B -m py_compile \
  tools/relict-provenance.py \
  tools/relict_system_volume.py \
  tools/relict-cache-metadata.py \
  tools/relict-cache-integrity.py \
  tools/relict-firmware-preflight.py \
  tools/verify-macho-signature.py \
  tools/check-relict-dyld-trace.py \
  tools/test-relict-dyld-map.py \
  tools/test-relict-apple-cms.py \
  tools/test-relict-cache-integrity.py
echo "PASS: py_compile core Python tools"

"$py_bin" -B tools/test-relict-dyld-map.py "$probe_bin" "$perms_bin"
"$py_bin" -B tools/test-verify-macho-signature.py
"$py_bin" -B tools/test-relict-cache-integrity.py
"$py_bin" -B tools/test-relict-apple-manifest.py
"$py_bin" -B tools/test-relict-firmware-preflight.py
"$py_bin" -B tools/test-check-relict-dyld-trace.py

if [ "$skip_cms" -eq 1 ]; then
  echo "SKIP: tools/test-relict-apple-cms.py (--skip-cms)"
elif "$py_bin" -B -c "import cryptography" >/dev/null 2>&1; then
  "$py_bin" -B tools/test-relict-apple-cms.py
elif [ "$require_cms" -eq 1 ]; then
  echo "ERROR: python3 cryptography package required for --require-cms" >&2
  exit 1
else
  echo "SKIP: tools/test-relict-apple-cms.py (python3 cryptography not installed)"
fi

if [ "$with_rust" -eq 1 ] || command -v cargo >/dev/null 2>&1; then
  if ! command -v cargo >/dev/null 2>&1; then
    echo "ERROR: cargo not found (--with-rust requested)" >&2
    exit 1
  fi
  echo "==> Running Rust relict-shim host tests"
  cargo test --locked --manifest-path relict-shim/Cargo.toml --features fixture --quiet
  echo "PASS: relict-shim host tests"
else
  echo "SKIP: relict-shim Rust tests (cargo not installed)"
fi

echo "==> All requested Relict checks passed ($arch)"
