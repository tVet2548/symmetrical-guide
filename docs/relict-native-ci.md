<!-- coderabbit-ai-generated:v1 -->

# Relict native CI

The **Relict Build & Test (x86_64 + ARM64)** workflow builds the native sources and runs the host suite on both Linux architectures. The x86_64 runner also builds ARM64 Android libraries against API 28 and publishes them as `relict-android-arm64-native`. The ARM64 Linux runner executes Relict's syscall, static Mach-O, and child recovery fixtures. These jobs provide source and runtime regression coverage.

To check original iOS firmware, manually run the same workflow with `audit_stock=true`. The ARM64 audit downloads the pinned Apple iPhone 7 restore archive, validates the digest and System image metadata, and checks embedded signatures. It uploads a text report only. Exit status 2 means the System image matched but signing evidence is incomplete. The audit does not start guest code.

The iDroid reference shows how a guest process model can separate Mach port state from per-process descriptor and thread state. Relict's separate loader, signing, and launch prerequisites remain defined in the [15G77 roadmap](relict-15g77-roadmap.md). ARM64 Linux CI cannot verify an Android 9 device, and successful fixture execution does not establish a stock boot.

On a native ARM64 Linux host with Clang, a C compiler, Python 3, and Rust, run `bash tools/test-relict-native-arm64.sh` to reproduce the execution test. Run `bash tools/relict-build-test.sh --require-cms --with-rust` on either host architecture for the shared suite.
