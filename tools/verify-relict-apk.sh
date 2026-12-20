#!/usr/bin/env bash
set -euo pipefail
sdk="${ANDROID_HOME:?Set ANDROID_HOME}"
bin="$sdk/ndk/28.2.13676358/toolchains/llvm/prebuilt/linux-x86_64/bin"
apk=app/build/outputs/apk/debug/app-debug.apk
out=$(mktemp -d)
trap 'rm -rf -- "$out"' EXIT
"$sdk/build-tools/34.0.0/apksigner" verify "$apk"
unzip -jo "$apk" 'lib/arm64-v8a/*.so' -d "$out" >/dev/null
if test -e "$out/libcore_vm.so" || test -e "$out/lib7zz_exec.so"; then
    echo "Legacy VM or importer packaged in default APK"; exit 1
fi
"$sdk/build-tools/34.0.0/aapt2" dump xmltree "$apk" --file AndroidManifest.xml > "$out/manifest"
grep -q 'extractNativeLibs.*true' "$out/manifest"
if grep -q VmDisplayActivity "$out/manifest"; then exit 1; fi
"$bin/llvm-objdump" -d "$out/librelict_guest.so" > "$out/guest.asm"
test "$(grep -c 'svc.*#0x80' "$out/guest.asm")" = 1
python3 tools/check_native_alignment.py "$bin/llvm-readelf" "$out"
