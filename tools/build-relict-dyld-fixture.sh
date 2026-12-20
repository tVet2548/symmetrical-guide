#!/usr/bin/env bash
# The static sample's minimal Mach-O wrapper has no __LINKEDIT.
# Use the Darwin linker for a main image intended for real dyld.
set -euo pipefail
destination=${1:?Pass the destination Mach-O path}
if (( $# > 2 )) || { (( $# == 2 )) && [[ $2 != --libsystem ]]; }; then
    echo "usage: $0 OUTPUT [--libsystem]" >&2
    exit 2
fi
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
libraries=()
if (( $# == 2 )); then
    # Link metadata only: LC_ID_DYLIB in the D10AP 15G77 shared cache.
    # No imports are needed by the entry breakpoint. dyld must load the
    # actual library and its dependencies from the guest's cache.
    cat > "$scratch/libSystem.tbd" <<'TBD'
--- !tapi-tbd
tbd-version: 4
targets: [ arm64-ios ]
install-name: /usr/lib/libSystem.B.dylib
current-version: 1252.50.4
compatibility-version: 1.0.0
...
TBD
    libraries=(-needed_library "$scratch/libSystem.tbd")
fi
"${CLANG:-clang}" -target arm64-apple-ios11.4.1 -c tools/relict-dyld-main.S -o "$scratch/main.o"
"${LD64_LLD:-ld64.lld}" -arch arm64 -platform_version ios 11.4.1 11.4.1 \
    -e _start -o "$destination" "$scratch/main.o" "${libraries[@]}"
