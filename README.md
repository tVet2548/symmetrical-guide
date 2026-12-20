<!-- coderabbit-ai-generated:v1 -->

# Relict

The default Android APK runs a bundled ARM64 test guest through Relict shim in a child process. **Start** runs the fixture and displays its output. **Run probe** checks SIGSYS on the device. **Test child crash** tests whether the app survives a deliberate fault in the child.

The fixture validates syscall handling; it does not load iOS userland or boot a guest kernel. See the [Phase 4 launch map](docs/relict-shim-phase4.md) and the [legacy VM archive](XNU-Vestige/README.md).

Build the Android APK with the [Build Relict Android APK](.github/workflows/build-apk.yml) workflow. For a local build, use SDK 34, NDK 28.2.13676358, CMake 3.22.1, JDK 17, Gradle 8.7, and Rust with `aarch64-linux-android`. Set `ANDROID_HOME`, prepare SPIRV-Cross as in the workflow, then run `bash tools/build-relict-native.sh` and `gradle assembleDebug`. Verify the package with `bash tools/verify-relict-apk.sh`.
