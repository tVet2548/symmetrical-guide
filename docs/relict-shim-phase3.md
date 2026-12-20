<!-- coderabbit-ai-generated:v1 -->

# Relict Phase 3: private state and in-app probe

The Android caller previously passed its external firmware sandbox as the only root. Native code placed the private restore directory under that root and required app-owned files with no group or other permission bits. Emulated shared storage does not provide those private permissions reliably. The HTC log identifies the failing initialization stage but does not establish the device's exact errno. Android now passes `filesDir/sep-state` for both startup and snapshot restore; firmware and the root filesystem remain in the existing sandbox. The log records the selected path, directory creation, write test, free bytes and errno. Nonempty legacy state is preserved; startup reports that it needs migration instead of provisioning a replacement.

From the app home screen, open **Run probe**, then tap **Run probe**. The app executes the bundled ARM64 program from its installed native library directory, displays its result and up to 15 output lines, and saves the report as `relict-probe.log` in internal files. Use **Copy** to share the result. The probe tests one syscall from a child under app policy. It does not start an iOS guest.
