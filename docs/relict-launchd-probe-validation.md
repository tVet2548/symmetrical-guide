<!-- coderabbit-ai-generated:v1 -->

# Relict launchd probe validation on ARM64 Linux

Use the original iOS 11.4.1 (15G77) System files for iPhone9,1 / D10AP. Prepare the read-only System subset and its 580-byte metadata export as described in [the dyld trace notes](relict-dyld-first-trap.md#real-cache-metadata-and-linked-fixture).

```sh
cc -std=c11 -Wall -Wextra -Werror -O2 tools/relict-dyld-probe.c -o /tmp/relict-dyld-probe
/tmp/relict-dyld-probe "$ROOT" --map-launchd
/tmp/relict-dyld-probe --check-filter
/tmp/relict-dyld-probe "$ROOT" --launchd --console "$METADATA"
```

The last two commands require ARM64 Linux with seccomp and ptrace. The map-only command does not execute guest code. The console diagnosis enters standalone dyld with launchd mapped, uses a fixture process identity and leaves launchd and shared cache text non-executable. Cache rebasing writes to private data mappings. A boundary message describes a selected branch target before the supervisor resumes there. A zero probe exit means the diagnostic ended; check the event and the separate traced child wait status before drawing conclusions about execution.

## Measured results

- The unmodified upload at `662e015` and the guarded probe both mapped the real launchd and found LC_MAIN at `0x10000e824`.
- On QEMU 10.2.1 with ARM64 Linux, the guarded probe passed the two-site SVC filter test. The firmware diagnostic observed `task_self_trap`, `mach_reply_port` and `thread_selfid` resume inside dyld. `csops(0, 0, out, 4)` returned Darwin `EPERM` without writing status. The production cache's `stat64` returned 144 bytes. Dyld continued through clock, PID and region-path queries into export-symbol lookup.
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:d5b4e4b1088b68d064111146bd6ea7f4c6aacae3538a30d4c7c67b455e5c61f7 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:59d0d45bc9975f0ec46ffd532ea1ce936c7948334f4743c8cba210584df2be94 -->

- The earlier 196,608-step budget expired at `dyld+0x12aa4`, inside [`ImageLoader::trieWalk`](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/src/ImageLoader.cpp#L1219-L1300). This was a supervisor limit. The traced child was reaped with wait status `0x9` after supervisor SIGKILL, and the probe reported failure with wait status `0x100`.

<!-- /coderabbit-ai-generated:v1 -->
- A separate synthetic ARM64 Linux test observed branch targets for both non-executable images and confirmed the supervisor stopped the tracees at those boundaries. The Linux permissions regression checks real page protections in both host tests and the native CI fixture job.

<!-- /coderabbit-ai-generated:v1 -->
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:51de9b4503f8c0daa0ed81243de0719191b99a3580de42d66f2065dde25b2ede -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:96be01ac0bae8046867eeeaa5a8437b537b02228f9d5b7919931d99f60999882 -->

- The downloaded archive matched the repository's pinned SHA-256 and its manifest listed 15G77 / D10AP. The cache's 269,036 page hashes matched. Launchd's 79 code pages and sealed slots matched when its embedded `__TEXT,__info_plist` supplied the [Info.plist slot](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/kern/cs_blobs.h#L91-L106). The offline verifier now reads that section directly and rejects conflicting or unsealed metadata. The cache, dyld and launchd have ad hoc directories and no CMS signer. This evidence establishes archive identity and internal consistency. The separate authenticated process and cache trust gate in the [launch plan](relict-launchd-plan.md#critical-path-and-exit-criteria) remains open.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:dd81f5117c00c2017250ef2cae445f080259275c11b3840d10310780c7f32495 -->

## Extended observation

A scratch build changed only the diagnostic budget to 786,432 steps and the probe alarm to 360 seconds. With the same firmware and permissions, it advanced past the default cutoff and exhausted the larger budget at `dyld+0x12b48`, still in export-symbol lookup. The traced child wait status was `0x9`; the probe wait status was `0x100`. Neither run reported a guest fault, an unsupported trap or a cache branch target. The longer trace does not establish when symbol lookup would finish.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:9b425ad9b22a4cdfe352e461aa5507b02ee88c1223d25e8010cd0f3617155379 -->

## Real launchd image: observed libSystem target

The launchd diagnostic now uses a 786,432-step ceiling and a 360-second alarm. For the measured dyld 551 lookup routine, hardware breakpoints stop before return or at either external error handler. An instruction fingerprint selects this optimization; it has no signing authority. A different routine falls back to single stepping.

In ARM64 Linux under QEMU, standalone dyld completed over 1,024 observed lookups. It issued selector 5 at `dyld+0x2e6c4` for `/dev/dtracehelper` with O_RDWR. The isolated diagnostic exposes no DTrace device. Returning ENOENT with carry set left dyld free to handle [optional DOF registration](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/src/dyld.cpp). Dyld resumed and issued thread_self_trap at `dyld+0x2d6fc` before selecting `0x18002ca8c` with LR at `dyld+0xf1a4`. This matches the [libSystem initializer](relict-dyld-first-trap.md#compare-lc_main-startup-with-and-without-libsystem).

Run `python3 tools/test-relict-launchd-trace.py TRACE` on the serial log from a Linux init wrapper invoking `/probe / --launchd --console /cache.bin` and printing its wait status as `QEMU init: / probe wait status=0`. The supervisor stopped the child (0x9) before the first cache instruction. The probe itself exited 0. Runtime cache or launchd entry still requires authenticated firmware and verified process policy. No real launchd instruction, daemon startup or HTC execution was observed.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->
