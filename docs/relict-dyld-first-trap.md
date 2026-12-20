<!-- coderabbit-ai-generated:v1 -->

# First trap in iOS 11.4.1 dyld

`relict-dyld-probe` is a standalone Linux ARM64 test. It maps the main Mach-O, standalone dyld, and shared-cache ranges; builds the Darwin startup stack; and enters dyld in a traced child. The child has no permission to issue host syscalls. Its parent can return only the modeled guest task port from the first `task_self_trap`, then single-step one guest instruction and stop. An unexpected first selector fails without a reply. The cache is mapped read-only and non-executable for this milestone; no shared-region call is handled.

## Inputs and invocation

Use a read-only prepared System root from iOS 11.4.1 (`15G77`, D10AP) containing `usr/lib/dyld` and `System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64`. Keep both files local and unchanged. If the prepared input is a disk image, make its System volume readable separately and pass that directory. The tool takes the root path explicitly.

From the Relict checkout, on Linux ARM64 with a C compiler, Clang and Python:

```sh
scratch=$(mktemp -d)
clang --target=arm64-apple-ios11.4 -c tools/relict-dyld-main.S -o "$scratch/main.o"
python3 tools/build-relict-macho.py --dyld-probe "$scratch/main.o" "$scratch/main.macho"
cc -std=c11 -Wall -Wextra -Werror -O2 tools/relict-dyld-probe.c -o "$scratch/relict-dyld-probe"
"$scratch/relict-dyld-probe" /path/to/15G77-system "$scratch/main.macho"
```

Append `--map-only` to validate and map the images on Linux without executing ARM64 instructions. Execution needs Linux ARM64, including a full-system ARM64 VM, with seccomp and child tracing available. The Android APK continues to use its separate static sample runner.

## Result

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5138ecd66f719a38ff632c5fb2e075c3c6ac3ea968e664b1e7f7fcc188a6e729 -->

With the original D10AP `15G77` files, a Linux ARM64 guest under QEMU TCG mapped three dyld segments, one main segment and three inactive cache ranges. At dyld offset `0x2d708`, its first `svc #0x80` had `x16=-28` and `x8=0`. The parent verified guest port `1` in `x0` and observed a single-step trap after the following `ret`, still in dyld text. The child was stopped before a second syscall. Android device execution was not tested.

## Reply port follow-up

Pass `--reply-port` to continue after the first trap on ARM64 Linux. The probe allocates a fresh guest name for `mach_reply_port`, confirms dyld resumes, and observes the next stop without answering another syscall.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:49cf0cfa3e4d07592713dec6e277b1cd329b3c5a6b2740e5045dedb009b65b82 -->

On the same 15G77 image under QEMU ARM64 Linux, dyld returned from `mach_reply_port` with guest name `2`. Before a third syscall, it faulted at `dyld+0x2d488` while reading address `0xfffffc037`, the kernel page-shift byte in the Darwin commpage. The probe does not map the commpage. No Mach message, shared-cache query or application entry was observed.

## Commpage follow-up

The probe now maps a read-only commpage at `0xfffffc000`. The startup profile sets format version 3, initial spin count 1, and ARM64 user and kernel page shifts to 14 for the 16 KiB target. Runtime-dependent fields are zero and optional timekeeping capabilities are not advertised. See Apple's [field layout](https://github.com/apple-oss-distributions/xnu/blob/925687e1592f2ca08052622e35d1f61df4ad3c85/osfmk/arm/cpu_capabilities.h#L170-L188) and [initialization](https://github.com/apple-oss-distributions/xnu/blob/925687e1592f2ca08052622e35d1f61df4ad3c85/osfmk/arm/commpage/commpage.c#L71-L120).

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:19ac308e720fa56fcc6f5d0fc051cbced458de2c51513bfc7094cb8ad7c76698 -->

With that page in place, `--reply-port` passed the prior memory fault and captured BSD selector 372 at dyld offset `0x2eb50`. Apple's [syscall table](https://github.com/apple-oss-distributions/xnu/blob/925687e1592f2ca08052622e35d1f61df4ad3c85/bsd/kern/syscalls.master#L565) identifies it as `thread_selfid`. The probe stopped without answering it. Verified in QEMU ARM64 Linux only.

## Signing status evidence

The `--thread-pointer` trace reached `csops(0, CS_OPS_STATUS, out, 4)` at `dyld+0x2ec28`. In [XNU 4570](https://github.com/apple-oss-distributions/xnu/blob/925687e1592f2ca08052622e35d1f61df4ad3c85/bsd/kern/kern_proc.c#L1938-L1943), PID zero names the current process. The [status reply](https://github.com/apple-oss-distributions/xnu/blob/925687e1592f2ca08052622e35d1f61df4ad3c85/bsd/kern/kern_proc.c#L1998-L2013) contains a 32-bit process flag word. It does not report the authenticity of the standalone loader file.

Run `python3 tools/verify-macho-signature.py /path/to/dyld` for offline inspection. It checks the thin ARM64 image's embedded SHA-256 CodeDirectory and sealed slots. Where the image includes a CMS signature, `--anchors /path/to/trusted.pem` verifies the signature over the CodeDirectory and its certificate chain with OpenSSL against those caller-selected anchors. This is a cryptographic authentication result, not Apple execution policy or a Darwin process flag word.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:32a728a728ec3c96649bf606adcd5100dea8c600fc33f48d7b3cf75cdc6019ea -->

The original 15G77 dyld's 93 code-page hashes and sealed special slots match. Its CodeDirectory has the ad hoc flag and its CMS wrapper is empty. The probe's main Mach-O has no embedded signature, so no authenticated signing result was found for it either. The trace stops at `csops` without writing to the guest output buffer. Trust-cache validation and third-party execution policy are separate questions.

## Denied status diagnostic

On Linux ARM64 use `--test-csops-denial` with the unsigned entry probe instead of `--thread-pointer`. Relict denies status with Darwin EPERM and carry set, leaving the output untouched. This is a local denial policy, not an authenticated process record. [Apple dyld 551](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/src/dyld.cpp#L4669-L4696) keeps signature checking required on query failure. The diagnostic never grants platform flags.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:d5ba28671e1e714cbb9744b654fe7f12330d30ee6c8604aca48e14991bb9a716 -->

QEMU with the original 15G77 dyld reached [issetugid (327)](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/syscalls.master) at dyld+0x2ecdc after denial. This mode stops before answering. Check the isolated run or the mode=4 serial block with `python3 tools/check-relict-dyld-trace.py --denial TRACE`. This does not execute launchd.

## Credentials and cache location

Run the Linux ARM64 probe with the same unsigned main fixture and either option below. Pass the matching option to `tools/check-relict-dyld-trace.py` and supply the isolated serial block or a log ending with that mode.

- `--credentials` (mode 5) rejects set-ID files. The guest starts fresh and no credential-changing calls preceded this stop, so issetugid returns 0. [XNU](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/kern_prot.c#L673-L686) reads process history. The separate Rust dispatcher tracks this with a sticky flag; hosts must mark successful transitions and inherited taint.
- `--region` (mode 6) continues through [shared_region_check_np](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/vm/vm_unix.c#L1463-L1515). The diagnostic writes the first mapped address to a bounded guest stack slot and reads it back. On 15G77 it was 0x180000000. Mappings remain inactive for execution. The next observed call was stat64 (338) at dyld+0x2ee44. Its path argument pointed to dyld+0x366a5, the cache override marker in [Apple's cache path selection](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/dyld3/SharedCacheRuntime.cpp#L167-L176).

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:2f5a9e219d8593ff30e30cb19f6400cde98e46c901f609a4216741b3f4f55a44 -->

The original APFS volume had the regular cache and neither the marker nor the development cache. A staged subset is insufficient to infer absence.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:22ac0af009c8515d2f5a4e75c66a3e3d0c52544a50458980e53ea0efc688db66 -->

## Compare LC_MAIN startup with and without libSystem

[Apple dyld 551](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/src/dyld.cpp#L6036-L6057) runs initializers before it checks the LC_MAIN exit helper. [The libSystem initializer](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/src/dyldAPIsInLibSystem.cpp#L1692-L1709) registers the helper table. The default fixture has no dependency to do that. Reproduce that failure with `python3 tools/test-relict-console.py control.log`.

For the comparison, use `bash tools/build-relict-dyld-fixture.sh "$scratch/linked.macho" --libsystem` in place of the build command below. The link description supplies only the 15G77 install name and version; the runtime dependency must come from the actual cache. The main entry remains a breakpoint. A cache boundary report means the CPU selected a target in declared executable cache text, **before** executing it. It does not prove helper registration or main entry.

On D10AP 15G77, `python3 tools/test-relict-console.py --libsystem linked.log` checks the observed caller (dyld+0xf1a4 return address) and target (0x18002ca8c). The latter matches the only 8-byte __mod_init_func entry in libSystem.B.dylib at cache file offset 0x2997c140: 0x4018002ca8c with the v2 delta mask removed. Single-step execution uses two hardware stops around the exact table search at dyld+0xf130, before match handling and at loop completion. The cache remains non-executable pending authenticated mapping and trap coverage.

## Real cache metadata and linked fixture

<!-- /coderabbit-ai-generated:v1 -->

Prepare a new inventory from volume 0 of the original System image. The second argument is the APFS **byte offset** in that image, not a sector count. The tool requires libfsapfs.so.1 and libbfio. The four ordered records contain a presence byte and a [Darwin stat64](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/sys/stat.h#L309-L339). Guest device 1 is virtual. BSD flags and inode generation are unavailable and zero. This inventory carries no trust or execution authority.

```sh
python3 tools/relict-cache-metadata.py "$image" "$offset" "$scratch/cache.bin"
python3 tools/test-relict-cache-metadata.py "$scratch/cache.bin" "$root/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64"
bash tools/build-relict-dyld-fixture.sh "$scratch/linked.macho"
"$scratch/relict-dyld-probe" "$root" "$scratch/linked.macho" --console "$scratch/cache.bin"
```

Run the last command under Linux ARM64. Set CLANG and LD64_LLD to select LLVM binaries. The linked fixture has a real __LINKEDIT segment and keeps the deliberate break at its entry. The earlier one-segment fixture is still useful for regression: `--cache-stat METADATA` reproduces its read-only data fault; `--cache-data METADATA` handles the private data writes and reaches fstat64. Use the matching checker switches for those two old fixture traces.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:d46298b4218aaef0a3c80e5443d97e394a428511e6550bb1df668043a60edb51 -->

The diagnostic allows writes only on the declared private RW mapping. At zero slide it still must strip chain deltas from v2 pointers, as in [dyld 551](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/dyld3/SharedCacheRuntime.cpp#L111-L133). This profile accepts single chains with 4 KiB pages, no extras and zero value-add. No cache mapping is executable. `--console` adds bounded stderr capture, console fstat64 and [ARM64 mach_absolute_time](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/arm64/sleh.c#L1195-L1224) at 24 MHz. The real firmware dyld runs with the test main; launchd stays map-only.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:2dc3ece8d3f88027fbc234cf3f944edfd5962c5c8ea65ab16d8b275269ebc544 -->

In console mode the supervisor uses ARM64 hardware breakpoints to let the recognized 32-bit and 64-bit exclusive load/store sequences finish without single-step stops clearing the reservation. The test process has guest PID 2. Both Mach-O images are anonymous copies; only the shared cache is file-backed. For the observed self-query at the dyld header above the cache, [XNU's forward search](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/vm/bsd_vm.c#L1127) finds no guest vnode, so [PROC_PIDREGIONPATHINFO2 returns EINVAL](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/proc_info.c#L1015-L1049). A file-backed dyld would require a real region and vnode record instead. The [thread_self_trap](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/kern/ipc_tt.c#L811-L835) reply names the single guest thread and tracks its send references separately from the task and reply ports. This probe does not implement general Mach IPC.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->
