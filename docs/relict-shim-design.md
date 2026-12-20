<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:dcb990a8c60ebaa7009d96dc823a061bd6e86acb777f51dfa85db9484ebfe822 -->

# Relict shim: Phase 0

The ikernel-like approach credits iDroid as its inspiration.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:e28c17c9d93cdcd4b7295ba5b3529a73748b965fe45fc4f1f4973ad6f84e03eb -->

**Scope.** Native arm64 iOS userland on non-root Android 9, without guest-kernel boot, is a proposal. The checkout currently contains a D10AP instruction interpreter and XNU boot path ([machine interface](../XNU-Vestige/native/include/d10ap_machine.h)); native iOS userland has not been demonstrated here.

<!-- /coderabbit-ai-generated:v1 -->

**ABI.** Common Darwin arm64 wrappers issue `svc #0x80`, with a signed selector in `x16`: negative numbers generally select Mach traps, nonnegative numbers BSD calls; special platform selectors exist. Linux arm64 uses `w8`; the SVC immediate does not select Darwin. An unfiltered iOS call can execute an unintended Linux syscall with guest arguments, return `ENOSYS`, or be blocked by Android policy. Translate BSD return/error and carry conventions and Mach return values. [Darwin wrappers](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/mach/arm/syscall_sw.h) · [XNU dispatch](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/arm64/sleh.c#L1173) · [Linux entry](https://github.com/torvalds/linux/blob/v4.9/arch/arm64/kernel/entry.S#L740).

| Method | Non-root feasibility, costs and failures |
| --- | --- |
| **seccomp-BPF + SIGSYS** | Conditional: an app can request another filter with `no_new_privs` if policy allows it. Each trapped call costs a signal/context round trip. Android's existing filter may deny first; added filters cannot loosen it. Seccomp sees Linux `w8`, arguments and instruction pointer, **not** Darwin `x16` or the SVC immediate. Saved signal context permits decoding. Guest/host call separation, thread coverage, recursion and `rt_sigreturn` need proof; Rust allocation, logging and VFS locks are not generally signal-safe. Fail closed if setup or classification fails. [seccomp](https://man7.org/linux/man-pages/man2/seccomp.2.html) · [signal safety](https://man7.org/linux/man-pages/man7/signal-safety.7.html). |
| **ptrace** | Conditional: a cooperating same-app child can request tracing where kernel, dumpability and SELinux allow it. The tracer inspects registers and suppresses guest syscalls. Per-call stops and scheduling are costly; every thread and clone must stay traced. Android filters, OEM policy or tracer failure can prevent operation. [ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html) · [Android sandbox](https://source.android.com/docs/security/app-sandbox). |
| **Rewrite SVC sites** | Conditional: a userspace loader can transform code it may load and execute. Scanning, patching and instruction-cache maintenance cost time. Executable-memory policy can reject it; missed instructions, dynamic code or indirect entry can let calls reach Linux. Rewriting changes code bytes and does not establish that protected or signed binaries can be loaded. Fail closed without complete coverage. |

**Recommendation.** Investigate seccomp + SIGSYS first for potential speed; ptrace is second for simpler handling outside a signal handler. Neither is proven on HTC. Demonstrate complete interception, safe host calls, correct return state and failure behavior under existing Android filters before selection. Interception and a shared address space alone do not provide isolation.

**Prerequisites.** Mach-O loading, dynamic linking, TLS and process/Mach semantics are separate unsolved work. Existing `core-sandbox` path resolution alone does not prove race-free confinement; Phase 1 host tests need an in-memory filesystem, with no handler access to host files. No AMFI, KTRR, signing or Data Protection bypass, and no dummy daemons. No device result is claimed.


<!-- /coderabbit-ai-generated:v1 -->