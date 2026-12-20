<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:2aa59b52b30421c7d2062e31f0e999b71526d7829ddd425522ba583c57a7691f -->

# Relict shim Phase 2: crash safety and child process design

## Implemented boundary



The Rust dispatcher uses guest memory slices and synthetic files. It has no syscall forwarding path. For the scoped [Darwin BSD ABI](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/dev/arm/systemcalls.c), an error returns a positive [Darwin errno](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/sys/errno.h) in x0, zero in x1, and sets [PSTATE.C (bit 29)](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/arm/proc_reg.h). Success clears C. Unknown BSD calls return ENOSYS (78); reserved privileged operations in the Phase 2 policy return EPERM (1). Other unsupported operations cannot run either. Negative Mach selectors use Mach results in x0, without BSD carry handling. The fallback KERN_INVALID_ARGUMENT intentionally avoids the EXC_SYSCALL that [XNU raises for invalid traps](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/arm64/bsd_arm64.c), so the guest can continue. The bounded diagnostic table counts repeat occurrences without duplicate rows. Once full, it aggregates new selectors in an overflow counter.


The probe installs a per-thread alternate signal stack, explicitly masks SIGSYS in the handler, checks for duplicate entry, and validates that its local frame is on the alternate stack. Its handler only reads and writes signal context and scalar state. It reports setup/filter errors outside the handler and issues its single controlled SVC only after successful setup. The probe filter is deliberately limited to the test call. It is not eligible to start a guest; there is no native guest launch path yet.

## Child process proposal

Declare a non-exported, isolated Android service hosting the packaged native runtime through JNI. Use a narrow Binder control channel; pass only explicitly approved descriptors. Keep rendering and persistent app state in the parent; treat binder death as guest failure, discard the child session and report it without restarting the app or replaying the call. Confirm a guest SIGSEGV or a filter violation terminates the child alone. A regular separate `android:process` improves crash containment but ordinarily retains the app UID; prefer an [isolated service](https://developer.android.com/guide/topics/manifest/service-element#isolated) for the stronger permission boundary, and verify its actual policy on both targets.

Android 9 is not subject to the Android 10 target-29 app-home exec rule, but OEM SELinux and mount policy still apply. On Android 10+ with target SDK 29+, untrusted apps cannot `execve()` code out of writable app home. Use the packaged native library and the Android service lifecycle on both; do not extract executables to writable storage. [Android 10 execution rules](https://developer.android.com/about/versions/10/behavior-changes-10#execute-permission).

Child startup should advance from setup to filter validation to ready, then explicitly release the guest entry point. A setup or filter failure never reaches ready. The production design needs a complete proof that guest calls cannot reach any allowed host syscall path, even via native control flow or other threads; the single-call probe cannot establish that. Keep Rust, Binder, allocation, and logging outside the signal handler. Test refusal on filter failure and crash propagation on a device before enabling execution.


<!-- /coderabbit-ai-generated:v1 -->