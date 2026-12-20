#!/usr/bin/env bash
# Host check; requires only a JDK. Set ANDROID_JAR to also compile the Android adapter.
set -euo pipefail

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
out="$(mktemp -d)"
trap 'rm -rf -- "$out"' EXIT
src="$root/app/src/main/java/com/iosvm/u11plus"
javac --release 17 -Xlint:all -Werror -d "$out" "$src/AudioPcmOutput.java" \
    "$root/tools/tests/AudioPcmOutputTest.java"
java -cp "$out" com.iosvm.u11plus.AudioPcmOutputTest
if [[ -n "${ANDROID_JAR:-}" ]]; then
    javac --release 17 -Xlint:all -Werror -cp "$out:$ANDROID_JAR" -d "$out" \
        "$src/AudioTrackOutput.java"
    printf 'PASS: Android PCM adapter compiles against %s\n' "$ANDROID_JAR"
fi
