# Relict iDroid-Inspired Architecture & Execution Plan (iOS 11.4.1 / 15G77)

## 1. Current Milestone (Live `ubuntu-24.04-arm` Evidence)

Verified sealed trace from `.github/workflows/relict-arm64-trace.yml` (`relict-arm64-trace_9e912e89.log`):

1. All 5 `15G77` (`D10AP`, iPhone9,1) artifacts passed `BuildManifest` SHA-384, `CodeDirectory`, and sealed `memfd` checks (`dyld`, `launchd` `LC_MAIN=0x10000e824`, `backboardd`, `SpringBoard`, `dyld_shared_cache_arm64`).
2. **`dyld` handed off execution into `launchd` (`Entered Launchd: pc=0x10000f350 offset=0xf350 lr=0x1800b29f0`), cleared `ioctl(1, FIODTYPE)` and `write_nocancel`, and printed the first real `15G77` guest console line: `Guest console (fd=1): launchd cannot be run directly.`** followed by `exit(78)` (`x16=1`, `x0=0x4e`, `EX_CONFIG`) with `Hardware execution breakpoints: 6`, `excl=1868`, `linear=81264`, `dispatched=59`, `mac=1`, `mach_msg=5`, `vfs=6/2/1/1/0/0/0 (miss=5)`, `ioctl=2`.
3. **Root causes & fixes from `9e912e89.log`:**
   - **Direct-run `isatty(STDOUT_FILENO)` check:** `launchd` immediately called `ioctl(1, FIODTYPE)` (`0x4004667a`) and branched straight to printing `"launchd cannot be run directly.\n"` (with `x4=0x100035c8e`) because `FIODTYPE` returned `D_TTY=3` on implicit `fd=1`. XNU spawns PID 1 without an interactive tty on `fd 0..2`, so `guest_vfs_ioctl()` now returns `ENOTTY=25` for PID 1's implicit stdio (`fd 0..2`) while keeping explicit `open("/dev/console")` fds and non-PID-1 stdio as `D_TTY=3` and keeping `write`/`write_nocancel`/`writev` on `fd 1/2` forwarding boot logs to the host console. Verified `build_stack()` already matches XNU's PID-1 layout (`argc=1`, `argv[0]="/sbin/launchd"`, empty `envp`, `apple[0]="executable_path=/sbin/launchd"`, `apple[1]="stack_guard=0x..."`).
   - **`_RLIMIT_POSIX_FLAG` (`0x1000`):** `getrlimit(0x1008)` (`4104 = _RLIMIT_POSIX_FLAG | RLIMIT_NOFILE`) returned `EINVAL=22`. `guest_rlimit_get()`/`guest_rlimit_set()` now mask off `DARWIN_RLIMIT_POSIX_FLAG (0x1000u)` before bounds checking.
   - **Darwin BSD `exit` (`1`):** `allow_exec` mode now logs `Guest exit: status=%d`, prints the trap summary, and terminates cleanly instead of reporting an unhandled syscall.

## 2. Design Philosophy: Inspired by `tiann/iDroid`, Original to Relict

`tiann/iDroid` proves that native ARM64 iOS userspace can run directly on Linux/Android ARM64 without a guest kernel or CPU emulator. Relict borrows the **conceptual principles** — never code or copycat layouts — and adds five Relict-specific ingredients:

| Dimension | `tiann/iDroid` Approach | Relict Design & Unique Ingredients |
| --- | --- | --- |
| Firmware trust | Offline `fwprep` prepares extracted cache/rootfs | **Sealed-provenance execution:** Every image enters via immutable `memfd` (`F_SEAL_WRITE\|GROW\|SHRINK\|SEAL`) bound to `15G77` `BuildManifest` SHA-384 + `CodeDirectory` hashes. Inspection stays `r--p`; only verified trace/runtime gets `r-xp`. |
| ABI baseline | Multi-version C++20 `ikernel` | **Pinned `xnu-4570.71.2` / `D10AP` ARM64 ABI:** Exact `16 KiB` Darwin page contract, `24 MHz` timebase (`125/3`), explicit `hw.optional.armv8_1_atomics=0` (ARMv8.0 exclusives). |
| Execution & TLS | Static `TPIDRRO_EL0 -> x18` rewrite + in-process `seccomp` `SIGSYS` | **Two-tier engine:** (1) Unpatched sealed `ptrace` tracer with generic A64 exclusive/linear HW-breakpoint coalescing for faithful reference traces; (2) Verified-delta private runtime copy (planned Phase B) for native `seccomp` `SIGSYS` speed without mutating sealed source blobs. |
| Syscall/IPC engine | Monolithic C++20 `ikernel` + shared arena | **Rust-first `relict-shim`:** Memory-safe, host-unit-testable contract handlers promoted from verified ARM64 probe traces, plus capability-gated `core-sandbox` confinement. |
| Verification | Manual device/emulator runs | **Dual local + GH Actions CI parity:** Single `tools/relict-build-test.sh` entrypoint run identically on local dev machines and `ubuntu-24.04` / `ubuntu-24.04-arm`, with deterministic trap summaries and stall hex dumps for zero-guesswork CI debugging. |

## 3. Phased Execution Roadmap

### Phase A — Break `cache+0xb17160` & Harden Unpatched Probe (Implemented Now)
- **Generic A64 exclusive-sequence decoder (`decode_exclusive_sequence()`):**
  - Recognizes any ARMv8.0 `LDXR`/`LDAXR`/`LDXRB`/`LDAXRB`/`LDXRH`/`LDAXRH`/`LDXP`/`LDAXP` .. `STXR`/`STLXR`.. sequence (both self-contained retry loops and single-attempt helpers ending before `RET`/`B`/`BL`/`SVC`/`MRS`).
  - Excludes non-exclusive `LDAR`/`LDAPR`/`STLR` (bit 23 `o2 == 0`).
  - Allows only safe barriers (`NOP`, `CLREX`, `DSB`, `DMB`, `ISB`); rejects `SVC`, `MRS`, `MSR`, `BRK`, indirect calls, and out-of-image targets.
  - Caps hardware breakpoints at `<= 4` exits (`MAX_EXCL_EXITS = 4`) for portability across ARM64 CPUs/runners.
- **Cross-image coalescing:** Runs both `run_exclusive_sequence()` and `run_linear()` across `dyld`, `dyld_shared_cache`, and `SYSTEM_MAIN` (`launchd`/`backboardd`/`SpringBoard`) in `allow_exec` mode.
- **Diagnostics:** Tracks `excl=` and `linear=` in the allow-exec trap summary, flushes `stdout` before `Trace limit:` on `stderr`, and dumps up to 8 instruction words when the same PC repeats across 3 consecutive samples or hits the step limit.
- **Host unit tests:** `tools/test-relict-dyld-permissions.c` validates positive patterns (32/64-bit, byte, `CAS`+`DMB`+`B.NE`, single-attempt `RET`, `TBNZ`) and negative rejections (`LDAR`, `SVC`, `MRS`, `BL`, `>4` exits, out-of-image exit).

### Phase B — Native Execution Speed (Eliminating `PTRACE_SINGLESTEP`)
Once `libSystem_initializer` exposes its next Mach/BSD traps under Phase A, eliminate single-step overhead cleanly while preserving provenance:
1. **Verified-delta runtime overlay:** Verify sealed `memfd` digest first, then map a private anonymous executable copy solely for the child process. Rewrite only `MRS Xt, TPIDRRO_EL0` (`0xd53bd060 | rt`) -> `MOV Xt, x18` (with an accompanying manifest recording exact `(offset, orig_word, new_word)` deltas and SHA-256 of the delta table).
2. **Pre-execution guard:** Confirm `x18` is reserved for guest thread pointer in the child trampoline and never clobbered by host code (in-process `SIGSYS` handler uses a dedicated non-`x18` register convention and restores guest `x18` on return).
3. **Fallback preservation:** Keep the unpatched `ptrace` mode (`--sealed --trace-TARGET`) intact as the ground-truth oracle for verifying the fast path produces identical syscall sequences.

### Phase C — `libSystem_initializer` -> `launchd` (`0x10000e824`) Minimal Contract Surface
Implement handlers strictly on demand from real `ubuntu-24.04-arm` trace stops (never speculative dummy daemons):
1. **Mach IPC / MIG bootstrap subset:**
   - `mach_msg_trap` (`-31`) / `mach_msg_overwrite_trap` (`-32`) with bounded header parsing, port-right table (`MACH_PORT_RIGHT_SEND`/`RECEIVE`/`SEND_ONCE`), and minimal reply dispatch for:
     - `host_info` (`HOST_BASIC_INFO`, `HOST_PRIORITY_INFO`, `HOST_VM_INFO`)
     - `task_info` / `task_get_special_port` (`TASK_BOOTSTRAP_PORT`)
     - `mach_vm_allocate` / `mach_vm_deallocate` / `mach_vm_protect` / `mach_vm_region` (mapped inside a strict guest arena, honoring `16 KiB` alignment)
     - `semaphore_create` / `semaphore_signal` / `semaphore_wait` (backed by Linux `futex`)
2. **Synchronization & threads:**
   - `ulock_wait` (`515`) / `ulock_wake` (`516`) mapped to Linux `futex` (required by `os_unfair_lock` contention paths in iOS 11 `libSystem` / `libdispatch`).
   - `bsdthread_register` (`366`), `bsdthread_create` (`360`), `bsdthread_terminate` (`361`), `bsdthread_ctl` (`478`).
   - `workq_open` (`367`) / `workq_kernreturn` (`368`) minimal pool so `libdispatch` queues advance.
3. **Event loop & I/O:**
   - `kqueue` (`362`) / `kevent` (`363`) / `kevent64` (`369`) / `kevent_id` (`375`) bridged to `epoll` + `eventfd` + `timerfd`.
   - `proc_info` (`336`), `csops_audittoken` (`170`), `getattrlist`, `open_nocancel`/`close_nocancel`/`read_nocancel`/`write_nocancel`/`mmap`/`mprotect`/`munmap`/`fcntl`/`stat64`/`lstat64`/`fstat64` scoped strictly to a read-only verified rootfs overlay + sandboxed writable data directory.
4. **Structured trace diffing (Relict ingredient):**
   - Emit deterministic JSONL/key-value stop summaries from the probe so CI compares `(last_region, offset, last_trap, excl, linear)` across commits and catches regressions immediately.

### Phase D — Promote Verified Contracts into Rust `relict-shim` & Android Runtime
1. Mirror every trace-verified contract from `tools/relict-dyld-probe.c` into typed, fuzz-tested Rust modules inside `relict-shim/src/` (`mach_ipc`, `ulock`, `sysctl`, `vfs_overlay`, `task_vm`).
2. Add replay tests driven by redacted syscall transcripts captured from `ubuntu-24.04-arm` (no Apple binary bytes committed).
3. Integrate with `core-sandbox` (`openat2` / strict descriptor confinement where supported) and validate on Android (`tools/build-relict-native.sh` + `tools/verify-relict-apk.sh`).
4. Target sequence after `launchd` reaches `main`: `launchd` -> `logd`/minimal Mach bootstrap -> `backboardd` -> `SpringBoard` surface bring-up.

### Phase E — Local + GitHub Actions Build Parity
- **Single build/test script:** `tools/relict-build-test.sh` enforces `-std=c11 -Wall -Wextra -Werror -O2`, runs `py_compile`, runs all host Python/C unit tests, runs `--check-filter` on `aarch64`, runs `test-relict-apple-cms.py` when `cryptography` is available (`--require-cms` in CI, `--skip-cms` when reported separately), and runs `cargo test` for `relict-shim` whenever `cargo` is installed.
- **Automatic dual-arch CI (`.github/workflows/relict-ci.yml`):** Runs on `push`/`pull_request` across both `ubuntu-24.04` (`x86_64`) and `ubuntu-24.04-arm` (`aarch64`) with zero firmware needed.
- **On-demand live ARM64 trace (`.github/workflows/relict-arm64-trace.yml`):** Reuses `tools/relict-build-test.sh --skip-cms --out-dir /tmp/relict-build`, downloads/verifies `15G77` System DMG (`c897222b87...`), runs sealed `--trace --target launchd`, and uploads `relict-arm64-trace.log`.

## 4. Immediate Next Verification Step
Push these changes and trigger **Relict ARM64 Launchd Trace** (`workflow_dispatch`) on `ubuntu-24.04-arm`. Inspect:
1. `Guest VM arena: ... (64 MiB rw-p, non-executable)` and `mach_vm_map` (`-15`, `tag=0x49`) returning `kr=0`.
2. `Allow-exec trap summary (... vm=map/alloc/dealloc/protect madvise=... gettimeofday=... excl=... linear=...)`.
3. Whether `libSystem_initializer` reaches `launchd`'s `LC_MAIN` (`0x10000e824`) or surfaces the next Mach IPC / BSD syscall (`mach_msg_trap` `-31`, `ulock_wait` `515`, etc.).
