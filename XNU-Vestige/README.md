<!-- coderabbit-ai-generated:v1 -->

# XNU Vestige

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3ead55c12d81555de3ac5221f9a592e23497d6f1e415d77df9ecf35e2b887ef3 -->

Archived kernel boot implementation: D10AP hardware/CPU emulation, XNU loading, VM JNI, snapshot and restore storage, the VM activities and their layouts, and host VM tests. Files moved here retain Git history. The default APK does not build or load these sources.

**AMFI and KTRR:** References to AMFI or KTRR changes in this archive describe historical experiments. Do not apply those changes to current Relict.

<!-- /coderabbit-ai-generated:v1 -->

The historical native CMake entry point is `XNU-Vestige/native/CMakeLists.txt`. Its native support sources still live under `core-vm`; build the legacy Rust sandbox with the explicit `legacy-macho` feature if testing legacy tooling. The Android sources here are reference material and are not connected to a Gradle variant. No archived build is certified by Phase 4.
