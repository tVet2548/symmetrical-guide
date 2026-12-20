<!-- coderabbit-ai-generated:v1 -->

# Relict: 15G77 launchd to interactive SpringBoard

Target: iPhone9,1 (D10AP), iOS 11.4.1 on Android 9 ARM64. Keep XNU-Vestige archived. The [reference design](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/docs/architecture.md) separates guest processes, Darwin services and Android devices. Its [firmware target](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/README.md) is different. Use 15G77 structures, actual traces and independent implementations. No vendor firmware in Git or CI.

## Reproduce the first gate on Linux

Use a prepared, read-only local System tree. ROOT is the directory containing sbin, usr and System. IPSW is the matching local restore archive.

```sh
python3 tools/relict-firmware-preflight.py "$ROOT" --ipsw "$IPSW" --imports
cc -std=c11 -Wall -Wextra -Werror -O2 tools/relict-dyld-probe.c -o /tmp/relict-map-launchd
/tmp/relict-map-launchd "$ROOT" --map-launchd
```

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:976df7317f3cf35fd03bbd801ff1aa20c7eddf7290a2bb2438ee172433b609fd -->

Measured: 2/2 launchd and 151/151 SpringBoard direct imports match cache paths. The inventory reads [dyld 551 image records](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/launch-cache/dyld_cache_format.h#L33-L73). Required misses fail this cache-only check; weak misses are reported. Use `--recursive` for transitive checks. The mapper staged three segments each for launchd and dyld and three inactive cache mappings. It builds argv and apple vectors for /sbin/launchd and returns before entering guest code. CI uses artificial parser inputs only for these checks.

With `--recursive`, the inventory translates each unslid address through its cache mapping, checks the embedded ARM64 dylib and install name, and visits each address once. It follows [dyld 551 startup dependency types](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/src/ImageLoaderMachO.cpp#L1465-L1484) by exact cache path. On 15G77, launchd reached 38 distinct cached images (350 edges between cached libraries), and SpringBoard reached 569 (6,830 edges). These counts exclude the executables' own direct edges. This does not expand rpaths, resolve symbols or load libraries at runtime.

The map-only check validated launchd's LC_MAIN entry at 0x10000e824 inside file-backed executable bytes. It did not transfer control there.

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:7f4f7b1256e2fc7d7fc400df117c0d8e024a0a9d68b3760bee876ac77fd11822 -->

## Verify the source of the mapped bytes

On Linux, use Python 3.10+, libfsapfs.so.1 with libbfio, dmg2img, procfs, about 8 GiB of temporary disk space and room for the 1.1 GB cache in memory. Use a trusted local build of the probe. Supply the original, unmodified System DMG extracted from the IPSW:

```sh
cc -std=c11 -O2 -Wall -Wextra -Werror tools/relict-dyld-probe.c -o /tmp/relict-map
python3 -B tools/relict-provenance.py /path/to/048-19711-075.dmg /tmp/relict-map
```

The verifier requires a live HTTPS range from the fixed Apple CDN restore URL. It pins the first 34,096 bytes (the complete BuildManifest ZIP member) and requires D10AP Erase and Update identities to agree. It checks SHA-384 while making a private DMG copy, converts that copy, and reads System volume 0 without mounting it. No local manifest fallback is accepted.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:95184950cfdd7a47cbd530096fe64cae4f9b2255b4025a907e6c46cc7dd247fb -->

It seals the extracted file descriptors against writes and resizing before checking the OS version, job definitions, SpringBoard bundle metadata and CodeDirectory hashes. The loader inherits the same sealed dyld, main image and cache descriptors for each map-only check. All firmware mappings in that mode lack execute permission. The seal alone says nothing about who provided the bytes. The existing prepared-root diagnostics do not inherit this verification.

The [iDroid process model](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/proc.h#L78-L88) holds an executable descriptor as part of the process identity. That is useful for keeping the image tied to the process after a path changes. Its [status handler](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/codesign.cpp#L393-L415) treats system paths as platform binaries. That rule cannot establish the signing and enforcement state required by Relict for the original 15G77 binaries.

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:f8b7ff23f1274f0220f0f0ebeab8d4894ef34d44948eb2e98b5de5adcc8658bf -->

Success establishes transport provenance to Apple's CDN and integrity for this invocation. It does not authenticate an Apple signing ticket, verify every resource listed in CodeResources, establish an XNU process signing blob, or grant execution. The [XNU status operation](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/kern_proc.c#L1998-L2013) depends on process and enforcement state. No process status is inferred from the manifest.

### Audit the embedded signatures without mapping

Run `python3 -B tools/relict-provenance.py /path/to/048-19711-075.dmg --signatures-only --apple-root /path/to/AppleIncRootCertificate.cer` with the System extraction prerequisites above. The loader uses the live Apple manifest and sealed snapshots. For a nonempty CMS payload, install Python `cryptography>=40` and OpenSSL 3 and supply the [Apple Root CA DER](https://www.apple.com/appleca/AppleIncRootCertificate.cer). Its SHA-256 is pinned in the verifier. Run `python3 -B tools/test-relict-apple-cms.py` to exercise the profile with temporary test certificates.

Exit 0 requires all five CMS signatures to verify over their respective primary CodeDirectories. The offline check enforces current certificate validity, a three-certificate chain and the production [iPhone application signing profile](https://github.com/apple-oss-distributions/Security/blob/Security-58286.70.7/OSX/sec/Security/SecPolicy.c#L1745-L1782). It does not check online revocation or decide platform entitlements. Exit 1 indicates a verification or input error; exit 2 reports missing or empty CMS after successful integrity checks.

The stock 15G77 run returned 2: dyld (93 pages), launchd (79), backboardd (191), SpringBoard (2,775) and the cache (269,036) all matched their seals. All five had flags 0x2 and zero CMS payload bytes. The unslid initializer address 0x18002ca8c maps to file offset 0x2ca8c on cache page 44 (zero-based). This checks the enclosing cache page; no guest code runs.

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:227a9067fa7dc4c20c7907f1e298b2e904461b2d3439502a85fb6f06e5792f99 -->

### Inspect the stock D10AP kernel

To extract the unmodified kernel for inspection, use the dedicated command with a new output path. It needs temporary disk space for a private copy of the IPSW.

```sh
python3 -B tools/relict-extract-stock-kernel.py /path/to/15G77.ipsw /tmp/15G77-stock-kernel.raw
```

Both D10AP restore identities select `kernelcache.release.iphone9`. The pinned IPSW and member digest checks passed before decoding its IM4P payload into a 31,539,200 byte ARM64 Mach-O. An exact search of the decoded file found none of the expected 20 byte CDHashes for dyld, launchd, backboardd, SpringBoard or the shared cache. This check does not rule out an unidentified encoded table. It supplies no verified trust membership or authorization for those images.

## Critical path and exit criteria

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:c34c7dbe5238f256405a9c75d3fb1aec3c121064696c582e91b33d4d1d0594f0 -->

1. **Process identity and authentication.** Keep the unsigned trace fixture and real launchd separate. Establish an independently authenticated provenance chain for the System inventory and executable, validate covered pages and sealed metadata, and bind verified image identity to the mapped bytes for the life of the process. Reject replacements, invalid metadata and mismatched builds. Record the actual process signing state, independently of the loader. [XNU status semantics](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/kern_proc.c#L1998-L2013) require separate platform and enforcement evidence. Local manifest matches alone do not supply it. The linked diagnostic fixture receives EPERM for csops and reaches the libSystem initializer boundary. Launchd stays map-only.

   Check the local D10AP cache with `python3 tools/relict-cache-integrity.py "$ROOT/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64"`. Exit 0 means only that the mapped bytes are covered and CodeDirectory hashes match. The measured 15G77 cache has 269,036 sealed 4 KiB pages, an ad hoc signature and no CMS signer. The reported CDHash identifies the directory; it is not an independent trust anchor. [Apple's loader](https://github.com/apple-oss-distributions/dyld/blob/ca18cbd50ff50b10eb6e87bb74885ffddcfdb80c/dyld3/SharedCacheRuntime.cpp#L304-L322) also requires signature registration.

   On Linux ARM64 run the compiled probe with `--check-filter` without firmware. It checks the production child filter intercepts both SVC forms in separate guarded test mappings. The filter covers all syscall sites, but the current decoder accepts only dyld text. Neither this test nor the offline hash check authorizes cache execution.

<!-- /coderabbit-ai-generated:v1 -->
2. **Dyld runtime.** After authorization, create PID 1 with bounded stack, isolated descriptor table, guest memory ranges and signal state. Compare [process startup](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/proc.cpp) and [loader responsibilities](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/loader.cpp). Validate the actual cache slide metadata, permissions and image addresses before activation. Record trap number, PC, arguments and result; prove resume by observing the next instruction or event. Require an observed launchd entry, not just a library path match.
3. **Services.** Move verified operations from the Linux diagnostic harness into relict-shim behind its transport boundary. Model per-task rights, bounded Mach message queues, send-once replies, dead names, timeouts and cancellation. Start with a two-task request/reply and teardown test. Decode only observed 15G77 MIG requests. Compare [IPC](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/ipc.cpp) and [event queues](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/kevent.cpp). Then implement service registration, vnode/descriptor readiness and child lifecycle. Require a real launchd job starting, registering and restarting after a fault; never substitute a placeholder daemon.
4. **Android integration.** Supervise an isolated ARM64 child from the APK, using read-only System and separate writable Data via the sandbox VFS. Require trap coverage for every guest executable range, bounded copies, filter installation before entry, and clean restart after child death. Keep diagnostics separate from normal Start until the same launchd trace passes under app policy.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:e5a336242df06daa71292a62fad461f7b1cc1053855218986b0de8fd9ef34ed8 -->

## Synthetic process contracts

Relict implements these operations in its Rust shim for the process fixture. [iDroid's descriptor operations](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/bsd.cpp#L2989-L3002) and [thread port lifecycle](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/mach.cpp#L130-L145) provide a reference. XNU 4570's [descriptor table](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/kern_descrip.c#L538-L563) and [Mach trap](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/ipc/mach_kernelrpc.c#L190-L203) define the guest behavior.

- `dup` points a new slot at the same open file description. The aliases share offset and access mode. Separate opens have independent offsets, and a close releases only that slot. `open` and `dup` can reuse slots 0–2 after close; the fixture still collects the original stdout and stderr streams even after slot reassignment. Guest descriptors never refer to host descriptors.
- The single fixture thread has a stable numeric ID, distinct from its Mach thread port. Repeated `thread_self_trap` calls retain the same send right. The final deallocation retires its name. The fixture accepts deallocation only in its own namespace; its task identity remains reserved and its reply ports are receive only. There is no general message delivery or real process startup in this test.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:71b13e03a303aaa941a6251a99fa429e969651e1a2327bf1dcc0acd83f6f6711 -->

The [two-task IPC fixture](../relict-shim/src/fixture_ipc.rs) checks request ordering, capacity, one-use reply authorization, and teardown. iDroid's [task-local port entries](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/ipc.cpp#L188-L200), [queue cleanup](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/ipc.cpp#L1151-L1178), and [send-once test](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/tests/guest/sendonce.c#L42-L53) informed those contracts. The fixture reserves each request's slot until its reply is read. This is a test limit, not Darwin's port queue policy.

Run `cargo test --locked --manifest-path relict-shim/Cargo.toml --features fixture --quiet`. This model only runs in Rust tests. It uses authored bytes and has no guest message decoder, host IPC or firmware execution.

<!-- /coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a74b33337d8f3b1b95a2f4fd380a5b39cbed22ddf1b5628de552a7723628d24f -->

## Ordinary Android app: integration order

Design reference: [Weishu's iDroid at 6071077](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/docs/architecture.md). Its process-per-child and private device channels are useful boundaries. Relict uses its own Rust call dispatcher, API 28 activity and D10AP ARM64 data layouts. The newer arm64e cache and guest protocols in the reference are incompatible with this target.

1. **Protect the Android process.** Run the packaged native child under the application UID. Interrupt waits on Activity cancellation, bound output, reap the child after timeout, then test immediate restart. The current Start fixture exercises task and reply ports, thread send-right release, the 24 MHz monotonic counter and BSD carry replies. Verify crash recovery again on the HTC before enabling a firmware child.
2. **Verify the input.** Keep System read-only in app-private storage and keep Data separate. Check each executable's page seals and metadata, including launchd's embedded Info.plist. Require an independently authenticated System inventory bound to immutable mapped bytes and a process trust decision. A hash match alone cannot grant platform entitlements.
3. **Trace startup.** Follow [15G77 diagnostics](relict-launchd-probe-validation.md). Keep the Linux tracing supervisor out of the APK. Before transferring execution, verify the Android trap adapter covers every guest code range, including the cache, and preserves Mach register semantics. Require actual libSystem initialization and launchd entry with clean child teardown.
4. **Connect services.** The synthetic IPC model supports cancelling queued and received requests. Cancellation frees a slot and invalidates an outstanding reply token; committed replies remain readable. Next, implement the observed Mach messages with bounded copies and per-task rights, then require an actual service to register, exit and restart.
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:119fcbdc1b34b7fd9e81f27d4061edf582c8311f44084ce1be7e1f682cd56243 -->

5. **Deliver the session.** Use app-private channels for frames, touch and PCM, bound each queue, and reject stale session IDs. Require a real SpringBoard frame and touch response, network requests and guest audio across cold starts on the HTC. Android runs ARM64 natively; QEMU is only the Linux test harness.

## Parallel device work after host contracts

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

- **Display and touch:** connect an observed IOSurface producer to a bounded queue of owned buffers. Validate dimensions, stride, format and fences before the existing GLES presenter. Test padded BGRA, surface loss, rotation, stale frames and touch coordinates. Measure frame times and memory on HTC before tuning Metal translation. [Reference graphics boundary](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/gpu/README.md).
- **Networking:** add guest socket descriptors, Darwin error mapping and readiness. Exercise loopback TCP/UDP, cancellation, DNS and HTTPS over Android's active network. Test loss, reconnect and VPN changes; Wi-Fi association and interface reporting require separate checks. The archived NIC is not a socket provider. [Reference tests](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/tests/guest/network.c).
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:cd24a0d872c218ae448f4a923affbc2d7114d3c9b018c2ca99891dd312ad5ca3 -->

- **Audio:** Relict has a PCM16 sink and no guest producer. [iDroid's audio relay](https://github.com/tiann/iDroid/blob/60710777dd401b5d7846961d7ba6aebc6b7b0851/kernel/hostlink.cpp#L1228-L1254) negotiates format first and bounds its backlog. For Relict, first test an app-owned PCM16 producer against the Android sink boundary: preserve frame order across partial writes, cap queued frames, and drop old frames on session restart. Identify 15G77 guest PCM format and timing before connecting a real guest producer.

<!-- /coderabbit-ai-generated:v1 -->
- **Release gate:** log each daemon dependency until real SpringBoard displays and responds to touch. Repeat cold start and child recovery, verify DNS/HTTPS and audible guest playback on hardware, and retain APK alignment checks. Keep host, ARM64 Linux and phone results separate.
