<!-- coderabbit-ai-generated:v1 -->

# 15G77 launch jobs and display inputs

Run these checks against a private, read-only System tree. They do not start any daemon. Keep the IPSW, System files and cache metadata outside the repository and APK.

```sh
python3 tools/relict-firmware-preflight.py "$ROOT" --ipsw "$IPSW" --jobs --recursive
bundle="$ROOT/System/Library/CoreServices/SpringBoard.app"
python3 tools/verify-macho-signature.py "$bundle/SpringBoard" \
  --info-plist "$bundle/Info.plist" --code-resources "$bundle/_CodeSignature/CodeResources"
python3 tools/verify-macho-signature.py "$ROOT/usr/libexec/backboardd"
python3 tools/verify-macho-signature.py "$ROOT/sbin/launchd"
```

The inventory checks the two individual files under `System/Library/LaunchDaemons` against iPhone9,1 build 15G77. Both jobs request mobile, RunAtLoad and KeepAlive. A service declaration does not establish a port or prove that the owner checked in.

| Executable | Direct cache imports | MachServices declared | SHA-256 code pages |
| --- | ---: | ---: | ---: |
| launchd | 2/2 | — | 79 |
| backboardd | 32/32 | 20 | 191 |
| SpringBoard | 151/151 | 34 | 2,775 |

All three verifications returned 1 after matching the pages and sealed slots: no CMS signer. The resource slot covers the manifest bytes only. Matching the System DMG against the same archive's BuildManifest also leaves the [independent authentication requirement](relict-launchd-plan.md) open.

## ARM64 Linux diagnostic

Use the [launchd harness](relict-launchd-probe-validation.md) with the additional binaries in the initramfs. In separate children, after the launchd probe exits, invoke:

```sh
/probe /. --map-backboardd
/probe /. --map-springboard
```

Log each raw wait status as `QEMU init: /. probe wait status=%#x`. The distinct root spelling identifies the two mapping runs in the serial log. Run `python3 tools/test-relict-launchd-trace.py --jobs TRACE` on the host. It requires the dyld stop before libSystem, the two LC_MAIN addresses, the argv and apple paths, and both zero wait statuses. Neither mapping command enters dyld. Their address spaces are independent.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:973a94e3e891084c73135888dca609e04f5cb75fcab3acd262d8914c48873f1f -->

## Separate loader diagnostics for the display jobs

Use the same ARM64 Linux initramfs as the launchd diagnostic. With the real cache and both executables present, have init run these as separate children in order, logging each raw wait status as `QEMU init: / probe wait status=%#x`:

```sh
/probe / --backboardd --console /cache.bin
/probe / --springboard --console /cache.bin
```

Use QEMU 10.2 with `-d in_asm -D translations.log` and a CPU with six hardware breakpoints. Keep the translation log private: it includes firmware instructions. For the QEMU build that emits raw OBJD-T records, run:

```sh
python3 tools/test-relict-launchd-trace.py --display serial.log
python3 tools/test-relict-dyld-translations.py serial.log translations.log "$ROOT/usr/lib/dyld"
```

The probe gives the isolated processes diagnostic PIDs 3 and 4. It enters standalone dyld only. For this loader layout, hardware breakpoints bound image scans, binding and weak coalescing. The independent translation check compares translated dyld words with the supplied file and rejects translation of any raw TPIDRRO_EL0 read site. This check requires the complete translation log and does not authenticate the firmware.

The first SpringBoard trace stopped at dyld+0x2ed24 with Darwin [selector 75](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/syscalls.master), madvise(0x100a88000, 0x18000, MADV_FREE). XNU [maps this advice](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/kern_mman.c#L926-L1015) to VM_BEHAVIOR_FREE. Its [shared object handling](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/osfmk/vm/vm_map.c#L16730-L16762) can retain pages. The supervisor accepts that hint only for complete pages of the main executable's read-only __LINKEDIT bytes. It retains the snapshot shared across fork. Other regions and advice types remain unsupported.

The diagnostic stops before the first cache instruction. A zero probe status by itself does not establish startup or even a successful trace: an unhandled call also ends observation. Require both checks above.

In the 15G77 ARM64 Linux rerun both jobs reached the libSystem target at 0x18002ca8c, with LR at dyld+0xf1a4. After the advisory reply, dyld continued to thread_self_trap. The supervisor terminated each child before cache execution (raw status 0x9); each probe exited 0. QEMU translation records matched 8,157 backboardd-run and 7,373 SpringBoard-run dyld instruction locations. No daemon entry was observed.

## Display handoff

<!-- /coderabbit-ai-generated:v1 -->

The GLES presenter accepts completed 750 × 1334 BGRA8 frames. On the EGL thread, begin a stream after initialization and give its token to the producer. Submit only after the producer fence completes, while the source mapping is readable. The mailbox copies rows into owned RGBA storage and replaces any pending frame. Present the latest frame on the EGL thread. Shutdown invalidates the token; join producers before destroying the presenter.

The mailbox tests use synthetic buffers. A real producer still requires authenticated process startup, Mach service registration, surface ownership and synchronization, followed by display and touch testing on the HTC. The current APK does not display SpringBoard.
