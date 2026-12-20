<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:36c15063bc6f3dddf625779e2e9a4a8ec32adf6bb1d413bcd81d5bc665b8c21e -->

# D10AP SEP firmware — iOS 11.4.1 (15G77)

## Phase 1: image identity

Downloaded the default [workflow IPSW](../.github/workflows/prepare-ipsw-cloud.yml). The ZIP's BuildManifest.plist identifies build 15G77 and maps D10AP to `Firmware/all_flash/sep-firmware.d10.RELEASE.im4p`. The member passed ZIP CRC verification (a6196f7d).

- Size: 2,801,807 bytes
- SHA-256: `cb89f835948f1dcb1cec7bd80f64c6d23936fae77ae1549952f2c0ff1f9b3c1e`

Offsets below are relative to the named file or payload.

## Phase 2: decryption

pyimg4 0.8.9 reports an encrypted `sepi` payload at IM4P offset 0x19 (2,801,664 bytes). AES-256-CBC with the supplied SEP pair produced ARM vectors at payload +0 (0xea00000a branches to +0x30, followed by self branches), “Built by legion2” at +0x408 and SEPOS at +0x8d158. All subsequent offsets refer to the decrypted payload.

Nine 32-bit Mach-O headers (ce fa ed fe, CPU type 12) have consistent load command totals: 0x1000, 0x8e000, 0xb3000, 0xdb000, 0xf3000, 0xfc000, 0x153000, 0x17b000 and 0x288000.

## Phase 3: AppleKeyStore service

The application descriptor at 0x8d228 points to 0xfc000, VM base 0x8000, name `sks` at 0x8d248. At 0x14f166 the source path identifies AppleKeyStore-565.70.8/sks.c:330. The SKS Thumb code offsets below equal VA + 0xf4000, with the Thumb bit cleared.

The table at 0x151038 has 0x24-byte entries. These are SKS selectors, **not** a mailbox endpoint array. The [AP trace](sep_0x12.md) associates this protocol with 0x12; the static SEP transport registration remains unresolved. The SKS name words at 0xea244 and 0xea250 alone do not prove the endpoint number.

| Selector | Entry | Struct bytes | Codec | Wrapper | Service target |
|---|---|---|---|---|---|
| 1 (AP create) | 0x15105c | 104 | 0xfe636 | 0xfe7f8 | 0x110100 |
| 3 (load path) | 0x1510a4 | 96 | 0xfeaac | 0xfec42 | 0x11052e |
| 4 (AP state) | 0x1510c8 | 112 | 0xfecca | 0xfeea6 | 0x10f7da |

### Wire fields

Little endian. The context reader (0x120344–0x1203c6) consumes u32 N then N bytes padded to four, rejecting rounding overflow and truncation. It copies at most 72. R = 4 + roundUp4(N). The writer reserves 76 (0x1202c0) and emits N=72 (0x12032c). This resolves the size question in [the AP notes](sep_reply_semantics.md).

- At R: u32 result, zero for the normal request/success paths. Selectors 1 and 4 then encode u64, u32, u32, u32 byte count and padded bytes (0xfe71e/734/74a/766 and 0xfedb2/dc8/dde/dfa). Minimum size R+24. Selector 3 has u64 then counted padded bytes (0xfeb94, 0xfebb0), minimum R+16.
- Successful 1 and 3 replies: u32 at R+4 (0xfe77a, 0xfebc4), total 84. Successful 4: u32 at R+4 and u64 at R+8 (0xfee0e, 0xfee24), total 92. These are logical fields before any context transformation. At 0xfee62 the decoder checks exact consumption.
- Wrappers reject a nonzero result with −13 (0xfe808, 0xfec52, 0xfeeb6). With no external argument, state rejects a zero u64 with −11 (0xfeec4–0xfeecc, 0xfef04). Calls at 0xfe822, 0xfec6c and 0xfeed0 propagate failures from 0x120ae0. The dispatcher below forwards the low byte of these returns.
- The state codec calls context processing at 0xfed32 and 0xfee44. Encoding updates context +0x14/+0x18 (0x1203f4–0x1203fe); bit 0 at +0x1c selects different processing paths (0x12044c–0x120476). Context processing is distinct from persistent key wrapping. See the wrap and state lookup evidence below.

## Phase 4: emulator comparison

The former checkKeyStoreLayout required N=72. That matches the AP writer but differs from SKS framing. The diagnostic now locates R dynamically and retains the zero-result, exact-length and padding checks. For N=72 the original 100/92/100 byte minima still apply. A length-valid frame is not proof of authentication. Only the verified errors described below produce replies.

## Follow-up: endpoint 0x12 dispatch and status

The caller of the table lookup establishes the following transport behavior:

- 0x11f6f8 is the SKS mailbox handler. At 0x11f728–0x11f738 it defaults byte 3 to 0xf3 (−13), sets the reply bit in byte 1, and copies byte 2. At 0x11f746–0x11f74c it selects bits 8–14 and calls 0x10a782. For selectors through 0x49 that lookup computes VA 0x5d038 + 36 × selector (0x10a782–0x10a7a0).
- 0x11f782 and 0x11f89c specify endpoint 0x12 for transfers. 0x11f796–0x11f7d8 splits the upper word into u16 offset and u16 length and checks both against input capacity. The AP normally uses offset zero. This path directly associates SKS with endpoint 0x12; no global endpoint array was identified.
- 0x11f7ea–0x11f80e calls entry +12 (decode), then +16 (wrapper) with null external caller. Decode failure leaves −13. The low byte of the wrapper return becomes byte 3. Only zero enters the encoder at 0x11f810–0x11f828. Success stores length at +6 and zero offset at +4 (0x11f832/838); encode failure restores −13 (0x11f890). Entry +20 cleans up at 0x11f8c4.
- Clear context: 0x1206e4 calls 0x13ff4c, selecting the SHA-256 descriptor at 0x14e934 (initial words at 0x14e914). Updates at 0x12072a/738/746/754/768/774 cover context bytes [16,72) then the body. Context +16 must be 1. At 0x1207b8 the decoder compares 16 digest bytes against the context prefix. Internal −15 on mismatch becomes decode failure. This unkeyed checksum is not a wrapping algorithm.
- 0x120b18–0x120b52 looks up a nonzero context +32 u64 in a session list, returning −16 on a miss. At 0x10f818 the state service calls 0x10efd0, searching records by handle (+0x118) with caller checks (+0x120). A null result branches to 0x10fc86 and returns −3 via 0x10fc9c. Query mode (last u32 = −1, 0x10f828) can return record +0x110 at 0x10fc42. This establishes a handle lookup error, not the absence of a persistent bag.
- Create and selector 3 call the same handle insertion routine at 0x110386 and 0x1105a2. With requested handle −1, 0x1104bc starts at 1 and advances past existing handles. 0x1104f8–0x110522 records caller and handle and links the object. Selector 3 passes its blob to 0x10dae6 at 0x110554 before registration and returns the handle at 0x1105de, consistent with load.

### Host integration

For the [native runner](boot_results.md), add `-DIOSVM_SEP_OPENSSL` to flags and `-lcrypto` after objects on both link lines. This enables clear v1 integrity checking and error replies for a missing caller or an empty handle registry. Protected bodies, nonzero sessions requiring lookup, and successful bag operations remain unsupported. Without OpenSSL only structural failures produce errors. The Android build does not enable this option.

### Key wrap evidence

The create path calls 0x10c270 at 0x1101a6. At 0x10c2c6–0x10c2f4 it supplies the eight 0xa6 bytes at 0x144a98, 32 input bytes, object +0x38 output, +0x60 length and callback VA 0x2a7ad to 0x11d38e. The wrap loop XORs a counter (0x11d658) and runs six passes (0x11d67c). In selector 3, the parser reads WRAP into +0x64 at 0x10d1da–0x10d1f2. For WRAP=1 and nonzero length, 0x10dbb2–0x10dbea passes the same IV, callback and wrapped field to 0x11d7c4. The reverse loop starts at 5 (0x11d972), decrements (0x11daa4) and checks both IV words (0x11daba–0x11dac2).

This matches the [RFC 3394 key wrap structure](https://www.rfc-editor.org/rfc/rfc3394.txt). The callback at 0x11e7ac delegates to 0x11e6d2. The key source, hardware mode, complete bag serialization and other WRAP variants are unresolved. The firmware decryption key is not evidence of a bag wrapping key.

## Phase 5: 15G77 validation

The native suite passed with OpenSSL enabled, including padded context bounds, digest mutation, input offset limits, error envelope and RX IRQ checks. Both boots used the workflow IPSW, SEP overlay and a 120-second outer deadline. Both runners returned zero (CPU running).

- Baseline: MKB_INIT, selector 4, sequence 1, 100 bytes, no reply.
- OpenSSL dispatch: MKB_INIT, selector 4, sequence 1 passed the clear v1 checksum and queued status −3 (0x00000000fd018412). No subsequent create or load appeared. Later unmapped MMIO at 0x600014100–0x600014110 does not establish causation.

No evidence of SpringBoard or completed storage initialization. The next check is whether the AP consumed that exact mailbox reply and which branch it took. A live firmware comparison is still needed for initial handle population, protected sessions and bag persistence.

## Follow-up phase 1: selector 4 on an empty registry

**The miss returns −3 without creating a bag.** This is one branch of a larger state routine, not a retry loop. All addresses here are decrypted payload offsets.

1. Entry 0x1510c8 selects wrapper 0xfeea6. At 0xfeefc it calls 0x10f7da and at 0xfef00–0xfef02 returns directly. The state routine calls lookup at 0x10f818. Lookup loads the list head at 0x10efda, compares handle +0x118 and follows +0x144. Empty or exhausted, 0x10efea–0x10eff0 returns null.
2. 0x10f81c–0x10f822 tests that pointer and branches directly to 0x10fc86, skipping even the query-mode test at 0x10f828. MVN #2 produces −3. 0x10fc8a saves it; 0x10fc98 clears a temporary; 0x10fc9c–0x10fc9e reloads it and jumps to the stack check. 0x10fc72 copies it to r0 and 0x10fc80 returns.
3. 0x11f806–0x11f80e stores 0xfd in byte 3 and branches to 0x11f8c4, skipping encoding. Cleanup at 0xfef0c–0xfef3a clears/frees optional data. Neither creation at 0x110100 nor insertion at 0x11048a is on this miss path. This does not determine which handles were populated before dispatch. An empty registry and an empty disk are different conditions.

## Follow-up phase 2: keybagd timing

15G77 APFS /usr/libexec/keybagd, decompressed SHA-256 `52b9a04c1ff73292f8356b90669623bb368655bf8cf7ae16c2a62a36db10e9a6`. Offsets here are file offsets (add preferred base 0x100000000 before ASLR). The --init string reference is at 0x24980. After printing IN MKB_INIT at 0x24c6c–0x24c7c, main calls 0x2eb70 at 0x24ca0. It invokes IOConnectCallMethod with method 14 at 0x2ebcc–0x2ebe4 and returns its status, not the signed mailbox byte.

There is no sleep or retry edge at 0x24ca4–0x24cb0. Only 0xe00002f0 falls through to load_devicebag; all other returns jump to early boot setup at 0x24e00. The load failure path calls 0x24490, which can reboot/exit at 0x24590/598. The separate sleep at 0x20014 uses one second **before** the query at 0x20068. Nanosleeps at 0x29930, 0x29d48 and 0x2a500 use {0, 5000000} at 0x47790 (5 ms). None establishes a long retry after this initial query. No evidence for a >120 s backoff; the stock runner also stops internally at 115 s. This does not bound kernel or IPC waits.

## Follow-up phase 3: why no create follows

The 15G77 AP driver returns the signed error at 0x6956be0. Using the [unslid convention](sep_0x12.md), 0x695d4b4–0x695d4cc indexes the return table at 0x5e58eb0 with status + 26. Entry 23 (kernelcache.raw file offset 0x96cf0c) maps −3 to **0xe00002f0**, the exact comparison in keybagd.

- The fallthrough logs “Loading System KeyBag” (0x24cb4–0x24cc4; CFString 0x575a8). At 0x24cc8 it calls 0x3fa4, which constructs /private/var/keybags using strings at 0x39a13/18/26 and passes systembag (0x39a2e) to 0x40a4. The format at 0x3a27d is %s/%s.kb. A .writing recovery name is referenced at 0x414c.
- 0x24cd0 branches to failure on null. Otherwise 0x24ce0 retrieves KeyBagKeys (CFString 0x500a8); only a non-null result at 0x24ce8 reaches 0x24d24. The failure label 0x24cec leads to kb_load at 0x24d00 and 0x24490 at 0x24d08. The latter calls reboot(0) at 0x24590 and exit(71) at 0x24598 if reboot returns.
- With data, 0x24d44 invokes deserialization (IOKit method 6 at 0x2e100), then 0x24d58 selects the system bag and 0x24d64 releases the temporary handle. Error branches 0x24d4c and 0x24d68 lead to kb_deserialize and kb_set failures. There is no create branch in this decision.
- The restore layout in core-vm/src/d10ap_machine.cpp:2216 adds a 1 GiB HFS+ volume and seeds only metadata at :2254. The empty seed (core-vm/include/hfs_data_seed.h:1) supplies no systembag.kb. This explains why a restored OS image alone cannot demonstrate successful provisioning.

For a bounded trace add -DIOSVM_TRACE_MKB_INIT and -DIOSVM_TRACE_SEP_READS to the OpenSSL runner above. The first matches the 15G77 BL word 0x940027b4 at page offset 0xca0 after the init banner, tracks the same TTBR0 on that vCPU and reports at most 16 events. A missed match or migration can hide events. SEP_RX records the AP reading the low word of the observed error reply.

## Next blocker: system bag provisioning precedes normal boot

Static analysis of the **restore ramdisk**, not an observed guest execution:

- /usr/local/bin/restored_external (SHA-256 583d2bfa6d2a1245f689c352e5009e880bc3bc74b82732f174c9b61dcee6992c) names create_system_key_bag at file 0x5f47e and calls MKBKeyBagCreateSystem(NULL, path) at 0x1d5a0–0x1d5a8. Zero and −4 are handled at 0x1d5ac–0x1d5c4; string 0x5f505 identifies the latter as already present.
- Ramdisk MobileKeyBag.framework/MobileKeyBag (SHA-256 dba2f3b5799b850cda75ecd66bc5ca41d762f69a4dd3c4dacc3ac745ae672f14) enters at 0x6a84 and branches to 0x68c4. 0x68f8–0x692c builds <path>/keybags/systembag.kb. A successful stat at 0x6938 branches to 0x696c and returns −4 via 0x6984. On the missing-file path with null first argument, 0x694c branches to 0x698c. 0x69a0 calls 0x1b010 → 0x1b020, IOKit method 2 at 0x1b094/0x1b0b0. On success 0x69c0 calls KBSaveSystemBagHandle at 0x1f44, which calls 0x1b4a4 at 0x1fc0 (IOKit method 3, 0x1b51c/0x1b53c). IOKit method numbers are not SKS selectors.
- The emulator attaches the ramdisk but this normal boot has no demonstrated successful restore transaction. The virtual service implements errors only; a working create/save backend, matching persistent key identity, and a verified restore-created test volume are required to exercise normal load. No fabricated bag or success reply was used.

## Follow-up phase 4: live guest trace

Trace build and d10ap_verify passed. timeout 120 d10ap_boot returned 0 (running=1 instructions=5591003136 framebufferWrites=39410434). CPU liveness is not a successful boot. In host log time the AP consumed the reply immediately; 2 ms later method 14 returned the expected error. The load helper was entered, but neither deserialization nor early setup was observed. After 1.334 s from the reply, keybagd reached the reboot call. The four unmapped accesses follow this call, not the original cause of the load failure. The trace cannot distinguish a missing file from an unreadable file or a missing dictionary value.

Last 15 UART lines:

```text
[06:48:37.278] [SEP_CTRL] registered target=0x12 opcode=0x04
[06:48:37.280] [SEP_CTRL] Security mode query: virtual SEP, no hardware capabilities
[06:48:37.281] [SEP_CTRL] registered target=0x12 opcode=0x02
[06:48:37.367] [SEP_CTRL] registered target=0x12 opcode=0x05
[06:48:37.368] [SEP_CTRL] registered target=0x12 opcode=0x03
[06:48:37.370] [SEP_CTRL] KeyStore selector=0x04 sequence=0x01 status=-3
[06:48:37.370] [SEP_RX] AP consumed state reply sequence=1 status=-3
[06:48:37.372] [MKB_INIT] method 14 result=0xe00002f0
[06:48:37.458] [MKB_INIT] keybagd+0x24cc8
[06:48:38.376] [MKB_INIT] keybagd+0x24d08
[06:48:38.704] [MKB_INIT] keybagd+0x24590
[06:48:40.716] [UNMAPPED_MMIO_RD] pa=0x600014110 sz=8 pc=0xfffffff0069c1120
[06:48:40.716] [UNMAPPED_MMIO_RD] pa=0x600014108 sz=8 pc=0xfffffff0069c1130
[06:48:40.716] [UNMAPPED_MMIO_WR] pa=0x600014104 sz=4 val=0x3 pc=0xfffffff0069c0fe0
[06:48:40.716] [UNMAPPED_MMIO_WR] pa=0x600014100 sz=4 val=0x3 pc=0xfffffff0069c0fe4
```

## Restore provisioning phase 1: exact successful sequence

These are 15G77 restore ramdisk file offsets, except for the stated SEPOS and AP mappings. This is static analysis, not a trace of a successful restore.

| Step | Evidence |
|---|---|
| Restore preparation | `restored_external+0x1d4e8` selects `/mnt2`. At `+0x1d500` it calls MKBDeviceObliterateClassDKey; only zero proceeds to creation. This is part of the restore flow, not a normal boot operation. |
| Check for an existing bag | `restored_external+0x1d5a0–0x1d5a8` calls MKBKeyBagCreateSystem(NULL, "/mnt2"). In MobileKeyBag, `0x68f8–0x6938` constructs and stats `/mnt2/keybags/systembag.kb`. A successful stat exits with −4 (0x696c–0x6988); restored_external accepts −4 as already present (0x1d5ac–0x1d5c4). |
| Create with no passcode | MobileKeyBag `0x698c–0x69a0` passes a null passcode, length zero and type/flags argument zero to aks_create_bag. This sends IOKit method 2 at `0x1b094/0x1b0b0`. The AP selects SKS 1 (unslid `0x695d720`, convention in [sep_0x12.md](sep_0x12.md)); SEPOS wrapper `0xfe7f8` invokes `0x110100`. |
| Save the resulting handle | MobileKeyBag `0x69ac–0x69c0` calls KBSaveSystemBagHandle. `0x1fc0` calls aks_save_bag (IOKit method 3 at `0x1b51c/0x1b53c`). The AP save wrapper selects SKS 2 at unslid `0x695d7dc`. SEPOS table entry `0x151080` points to wrapper `0xfea22`, which calls handle lookup and serialization at `0x10f196–0x10f1a6`. MobileKeyBag puts returned bytes in the KeyBagKeys field (`0x1ffc–0x2008`), writes a `.writing` sibling, and renames it to the final bag file (`0x1804–0x1860`). |
| Set, map, release | MobileKeyBag `0x69cc–0x69dc` calls aks_set_system with zero options and a null/zero passcode (method 5 at `0x1be3c/0x1be58`). After success, `0x69e4` calls KBMapDeviceBag for the target volume (mapping is conditional on filesystem data protection, `0x3d14–0x3d20`); `0x69f0` calls aks_unload_bag on the temporary handle (method 4 at `0x1b3bc/0x1b3d8`). |
| Continue restore | `restored_external+0x1d5c4–0x1d5d4` calls the filesystem bootstrap routine for `/mnt2` and checks its return. |

The create call is explicitly passcode free and the successful save produces the bag file expected at normal boot. The helper does not explicitly call an unlock operation and unloads its temporary handle. This sequence does not prove an unlocked or “been unlocked” flag after a cold boot, or promise that normal boot's first state query succeeds before the saved bag is loaded.

## Restore provisioning phase 2: integration prerequisites

The assigned baseline `1812a0c` contains the private virtual key file but no create/save service to invoke. The configured remote branch history did not reveal another implementation. The branch's code distinguishes these pieces:

| Component | What exists |
|---|---|
| Host key | `initSepKey` in `core-vm/src/d10ap_machine.cpp:4362` loads or creates `sep-state/sep-key-v1.bin` using `virtual_sep_key.h`. This is key material, not a system bag or a passed restore check. |
| SKS service | `core-vm/include/d10ap_sep_keystore.h:56` validates framing and returns errors. Zero means unsupported. The VM call site at `core-vm/src/d10ap_machine.cpp:4919` only queues an error; selector 2 has no implemented save path. No bag registry, create/save success handlers or provisioning state file are available to reuse. |
| Guest storage | `core-vm/src/d10ap_machine.cpp:1885` opens the IPSW image read only. The generated data partition starts with the empty seed at `2254`. Writes go to the in-memory block map at `2418–2432`, which stop and storage initialization clear at `788` and `1875`. A host marker would survive a cold start that loses these blocks. |

A one-time hook needs a successful backend create/save path and a durable guest data volume. It must commit completion after the bag file is durable and the matching virtual key identity and required volume mapping have been verified. On restart, an existing bag should be validated and reconciled before attempting creation again; a partial write or mismatched identity cannot be accepted as completion. No completion marker or change to the state reply was added without these prerequisites.

## Restore provisioning phase 3: 180-second baseline

Built the documented native OpenSSL/trace runner with a scratch copy of `core-vm/tests/d10ap_boot.cpp` changing its internal observation window to 175 seconds. Ran `timeout 180 /tmp/sep/d10ap_boot_175 /tmp/sep/guest` with the same 15G77 overlay. Exit 0 (`running=1 instructions=8043061248 framebufferWrites=39493347`) means CPU liveness only. The AP consumed the state error at host +64.129 s. The system bag load still failed before deserialization, and keybagd reached the reboot call 1.385 s after the reply. There was no later UART progress, no create/save/load success and no SpringBoard. This was an unprovisioned baseline; no successful provisioning check was possible. The earlier trace-enabled native suite pass applies because the VM and unit-test sources did not change.

Last 15 UART lines:

```text
[06:55:31.145] [SEP_CTRL] registered target=0x12 opcode=0x04
[06:55:31.146] [SEP_CTRL] Security mode query: virtual SEP, no hardware capabilities
[06:55:31.148] [SEP_CTRL] registered target=0x12 opcode=0x02
[06:55:31.233] [SEP_CTRL] registered target=0x12 opcode=0x05
[06:55:31.234] [SEP_CTRL] registered target=0x12 opcode=0x03
[06:55:31.236] [SEP_CTRL] KeyStore selector=0x04 sequence=0x01 status=-3
[06:55:31.236] [SEP_RX] AP consumed state reply sequence=1 status=-3
[06:55:31.262] [MKB_INIT] method 14 result=0xe00002f0
[06:55:31.347] [MKB_INIT] keybagd+0x24cc8
[06:55:32.303] [MKB_INIT] keybagd+0x24d08
[06:55:32.621] [MKB_INIT] keybagd+0x24590
[06:55:34.641] [UNMAPPED_MMIO_RD] pa=0x600014110 sz=8 pc=0xfffffff0069c1120
[06:55:34.641] [UNMAPPED_MMIO_RD] pa=0x600014108 sz=8 pc=0xfffffff0069c1130
[06:55:34.642] [UNMAPPED_MMIO_WR] pa=0x600014104 sz=4 val=0x3 pc=0xfffffff0069c0fe0
[06:55:34.642] [UNMAPPED_MMIO_WR] pa=0x600014100 sz=4 val=0x3 pc=0xfffffff0069c0fe4
```

## Restore provisioning phase 4: save contract for the backend

The next implementation boundary is SKS selector 2, separate from a boot hook:

- `0x151080`: selector 2, struct size 0x60, codec `0xfe88c`, wrapper `0xfea22`, cleanup `0xfea78` (Thumb bits cleared). With `R = 4 + roundUp4(N)`, the ordinary request has zero u32 at R, caller u64 at R+4, handle u32 at R+12. Codec calls are `0xfe91c`, `0xfe974` and `0xfe98a`. It checks exact consumption at `0xfe9e0–0xfe9e4`.
- The wrapper checks for a caller and runs the context setup before looking up the handle at `0x10f19c`. A lookup miss returns −3 (`0x10f1b4`); serialize failure returns −1 (`0x10f1a6–0x10f1b2`). The success body carries zero result at R, length u32 at R+4, then padded bag bytes at R+8 (`0xfe9a4` counted buffer). Cleanup zeroes and releases the temporary serialization output at `0xfea86–0xfea9e`.
- Independent AP check: codec pointer at kernelcache file offset `0x1b5f3d0` maps to unslid `0x69625d4`. The client handles the request fields at `0x69626fc/0x6962718`, decodes counted reply bytes at `0x6962780`, and checks total consumption at `0x696278c–0x6962794`.

This confirms how a save returns bytes. It does not supply the bag serializer, a verified synthetic persist/load vector, or the durable volume and host key binding. The next integration test must create and save a real virtual bag, cold boot twice from the same volume and host key, and verify normal boot loads that bag without creating it again. The first state query may still legitimately report a missing in-memory handle before deserialization. The milestone is a successful load through MKB_INIT.

## Host implementation: virtual system bag

The OpenSSL build implements the clear v1 no-passcode subset. The guest file is a binary property list: KeyBagKeys (data, MobileKeyBag +0x1ffc/+0x2008) and KeyBagVersion (string "1", CFStrings 0x36fe8/0x37008 at +0x1784–0x1794). keybagd +0x18f98 reads a property list; +0x24ce0 looks up KeyBagKeys. The data itself is opaque to that reader. Our VSB1 encoding uses the VM's persistent key and AES-256-GCM to protect a newly generated 32-byte bag secret, with a random 12-byte nonce and 16-byte tag. It is VM-specific, not a hardware bag or a complete class-key implementation. The no-passcode model has a system handle 0 and temporary handle 1. Only an active bag can answer query mode with zero lock bits; hardware flags and additional operations remain unverified.

## After MKB_INIT: SKS 0x1b (15G77)

After method 14 succeeds, keybagd reaches +0x24e00, then +0x24f20 and the exit(0) call at +0x24f38. The next observed mailbox request on both cold boots is selector 27, sequence 2, 88 bytes.

- Entry 0x151404 (0x151038 + 27 × 36) points to codec 0x10237c and wrapper 0x1024e0. At 0x10244c–0x102466 the codec conditionally transfers the u64 at struct +0x4c, on the request side only. For clear v1 the request is a counted 72-byte context, zero result and caller; the response is context and result (80 bytes).
- 0x1024ea–0x102526 rejects a nonzero result or missing caller, runs context setup and dispatches to 0x114992. That routine calls 0x10f33a with handle −1 (owner comparison at 0x10f35e–0x10f370, cleanup call at 0x10f3ac). It then checks flag 0x80 and a second owner at 0x1149c4–0x1149e0, releases matching auxiliary entries via 0x111748 and returns zero at 0x114a10.
- The VM only has one temporary handle and the global system bag. Track the creating/loading caller, release its temporary handle on cleanup and retain the system bag. No flag-0x80 or auxiliary resources are modeled.

### Limits of the post-cleanup trace

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:6247f3f331e5d77378aebf79a969ab315f2a3aba194086b7bca8a1f408c9c6bb -->

In the first 175-second run with cleanup, selector 4 succeeded again ~44 s after selector 27. The later MMIO reads at PA 0x600014110/108 (unslid kernel PCs 0xfffffff0069c1120/1130) and writes at 0x600014104/100 (PCs 0xfffffff0069c0fe0/0fe4) are ApplePMGR bridge byte counters. The kext Mach-O at kernelcache.raw +0x98aa00 maps __TEXT at 0xfffffff005e76a00. References at +0x69c10b0 and +0x69c0f30 relative to 0xfffffff000000000 resolve to _readBridgeByteCounters and _enableBridgeByteCounters (strings at file +0x993717 and +0x9934ee). These are not evidence of a reset or its cause. Trace the next userland startup service and any actual reboot syscall before changing MMIO behavior.

## SKS 0x2a: set environment (15G77)

This is AppleSEPKeyStore's `set_env` operation (kernelcache file string `0x96c44c`). The kernel routine at unslid `0xfffffff006957a68` reads `cpx-encryption-mode`, zeros the configuration at `0x6957a98`, writes version 1, and calls the AP wrapper at `0x696007c`. Its caller at `0x6955598` is in the AppleSEPKeyStore setup path; the wrapper selects 0x2a at `0x69600cc`. D10AP ADT property at file `0x22824` supplies little endian mode 1. The earlier occurrence after SpringBoard entry does not identify its user process.

The SEPOS descriptor is at payload `0x151620`, with codec `0x1047aa` and wrapper `0x10492a` (Thumb bits cleared). The AP codec at unslid `0xfffffff006967e00` agrees: caller transfer at `0x6967f28`, counted data at `0x6967f48`, both request-only. For the clear 1128-byte request, the counted 72-byte context ends at byte 76; result u32 is at 76, caller u64 at 80, count u32 at 88 and configuration at 92. The configuration is 0x40c bytes. SEPOS wrapper checks zero result and nonzero caller before context setup at `0x104952`. The service at `0x10ef08–0x10ef48` rejects missing data, wrong size or non-v1 with −10, stores the mode (configuration +4), and checks bit 1 at configuration +8 for a separate SARS notification (`0x11e55a`). This service sets volatile configuration without using a bag handle or doing a keybag lookup.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a450859b53ca09eebb09f9495e2575653fbaf3dac8d2a620323cb79909e66d4e -->

For the clear v1/no-session, mode 1, zero auxiliary fields subset, the VM stores the mode in the existing virtual backend and returns an 80-byte response: counted context, refreshed nonce and digest using the existing clear envelope, then zero result at 76. No caller or blob in the reply. The setting is reset with the VM's virtual service. Protected sessions, other modes and the optional SARS path are unmodeled. This operation does not change the persisted bag.

### Live caller and reply (native 15G77 trace)

The guest sent exactly 1128 bytes: context 72, clear/no session, count 1036, version 1, mode 1 and zero flags/tail. Current process from XNU `current_proc` at `0xfffffff007508a98` and `proc_selfname` at `0xfffffff00743dde8` yielded PID 97 and the 16-character prefix `com.apple.datami`. The IPSW contains the matching DataMigration.framework/XPCServices/com.apple.datamigrator.xpc/com.apple.datamigrator executable. SpringBoard's entry ran in a different address space.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a06c2c25ca68ce5ae3fea31756606e94a8800b1d889daf1cfa4f9bd07d5fa46e -->

The AP LR chain (subtract `0xfffffff000000000`) was `0x69600dc → 0x6957b78 → 0x695559c → 0x69553d4 → 0x695a440 → 0x695cc74`. In particular `0x695a43c` calls the routine containing `init_d_key`'s environment setup and `0x6957b74` calls the selector wrapper. The VM queued success for 0x2a at offset +396 s. The guest immediately proceeded, logging that the D-key locker did not exist and that it was initializing the D-key, then sent 88-byte selector 0x0b (sequence 8). Its SEPOS table entry is at `0x1511c4`; wrapper `0x100034` branches to `0x110652`. The request remains unsupported; this trace does not establish its impact on UI readiness.

## SKS 0x0b: create D-key for the locker (15G77)

Kernelcache string offsets 0x96c1c1 and 0x96c218 identify init_d_key and “Initialize d_key.” The latter is printed at AP 0x6957ccc–0x6957cd4 (omit 0xfffffff000000000). The call at 0x6957cf4 passes caller 1 to 0x695e150; 0x695e1b8 selects 11. The caller copies at most 64 bytes at 0x6957d04–18 and calls the locker writer at 0x6957d5c. The earlier 0x6955434 call selects 0x14, not 0x0b.

SEPOS payload slot 0x1511c4 has object size 92, codec 0xffeb6, wrapper 0x100034. At 0xfff86–0xfffb6 the codec selects u64 input or counted output. AP table file offset 0x1b5f600 points to 0x6963a18; see 0x6963b20–40 and 0x6963b90–a8. Clear v1 request: counted 72-byte context, zero result at +76, caller at +80 (88 total). Wrapper 0x10003e–7e enforces zero result, nonzero caller and context validation. Response: refreshed context, zero result, u32 count 40 at +80 and wrapped bytes at +84 (124 total).

At 0x11066e–90 the service clears validity and fills 32 bytes via the random callback (0x10c216). At 0x110696 it calculates (32+15)&~7 = 40, allocates, then calls 0x10dff8 with callback VA 0x2a7ad at 0x1106be. The null-object, non-null callback path at 0x10e070, 0x10e0d0–108 and 0x10e2d0 reaches the wrap routine 0x11d38e described above. It publishes the buffer and length and marks the volatile key valid at 0x1106ca–dc; allocation/wrap failure yields −1 at 0x110700–08.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:d2bf633ee055b015f9f1d85ee2555dfb7261136e611ef8ddd309d2e04dce933d -->

The VM uses OpenSSL AES key wrap and derives a VM-only wrapping key with HMAC-SHA256 from the persistent virtual SEP identity and a D-key-specific label. This models the opaque output, not Apple's hardware key source. The generated D-key lives in the backend until reset or replacement. No system bag rewrite, persistent locker emulation or corresponding unwrap is implied.

### 15G77 effaceable locker dependency

A 480 s native test with the 0x0b handler loaded the original bag after a guest catalog split. SpringBoard entered main at +261 s. At +360 s, PID 95 (com.apple.datami) reached 0x6957cf8 via 0x695e1c8. Selector 11 succeeded. XNU then panicked at AppleKeyStore.cpp:4475 ("Failed to write effaceable."). A normal host runner exit does not imply that the guest survived.

The 0x6957d5c call goes via stub 0x696f9b8 and pointer 0x6f65f90 to 0x657e26c. Nonzero return at 0x6957d60 calls panic at 0x6957d6c. AppleEffaceableStorage checks its formatted flag at 0x657c85c–60, logs the diagnostic at kernelcache file 0x7bb91f and returns 8 at 0x657c930 if unset. The flag is only set after a successful scan (0x657b810–20).

A second boot traced 0x657b698 → NSID 6 read, LBA 0, 4096 bytes → 0x657b69c return 0 → four 0x657b9a0 hits with unit size 0x400 → 0x657b810 → "unable to find content". The previous auxNs_ model zero-filled this sector on first access. The read itself succeeded.

Format evidence in the D10 kernel:

- 0x657c548–74 clears the payload (unit minus 64); 0x657c590 starts generation 1. At 0x657d684–b8 the driver clears the header, copies four little-endian words (0x46616365, 1, 1, 0) from kernelcache file 0x7baf70, stores generation at +56 and CRC at +60.
- 0x657be40–bf00 checksums +0..15, +32..59 and +64 through the end. Callback 0x657e950 → 0x657f5c4 → pointer 0x6ef6518 resolves to XNU _crc32 at 0x72024e8. For that empty record the CRC is 0x9aeaabc4.
- 0x657d728–7b0 fills a per-copy 16-byte mask at +16, XORs the first 16 bytes with it and copies the remainder at +32; 0x657b9ec–ba34 reverses the encoding. Guest validation at 0x657ba50–bb34 checks magic, generation, versions and CRC.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:18cd4b73183e1dab4510d7f51e74729593bea73413716dcfeb07501917996d0d -->

After the write the kernel reads the locker at 0x6957d90, then calls 0x695e250 at 0x6957dc0 (selector 12 at 0x695e2a0). SEPOS slot 0x1511e8 points to codec 0x1000ba and wrapper 0x10023a. The input adds a counted wrap to the caller (0x1001a0–bc), with result only in the response. The wrapper branches to 0x110722 at 0x10027c. A live key returns success at 0x110736–38/0x11077e. Cold load invokes unwrap (0x110774), marks valid only after success and returns −1 on failure (0x110784).

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:44c89f86c88945b14c9948801b751911a14c664df820062fc5a2f94981ab6ef4 -->

The OpenSSL host now creates the formatted sector once under the Data volume's lock, in sep-state/effaceable-v1.bin. Writes replace the whole sector atomically, syncing file and directory before completion. The ready marker prevents silent recreation if that file disappears. Keep the sector, virtual SEP identity, and Data together. Existing sectors are passed through to guest validation. The model provides file persistence, not physical NAND erasure guarantees.

### Post-fix trace and remaining user-client error

The guest recognized generation 1 on both patched starts. In the targeted trace com.apple.datami PID 96 sent 0x2a then 0x0b, followed by 0x0c success 34 ms later. All four NSID 6 units then contained nonempty generation 2 with valid CRCs. The first unit contains tag 0xc46b6579 at +68 (the AP write at 0x6957d50). The prior panic did not recur.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:beadef059a81309376192c658848923e9e170c5a293e1fd39d13fddbafaf43f2 -->

17 ms after 0x0c the guest reported AppleKeyStore operation failure for PID 96, sel: 34 ret: e00002f0. This is a decimal user-client method (format at kernelcache file 0x96c965), not an SKS selector. AP 0x6959410–43c indexes 0x695c9bc by method minus one. Entry 33 targets 0x695a3c0 and calls 0x695537c at 0x695a43c (confirmed in the D-key LR chain). After D-key setup, 0x69553dc–f4 reads 0x536b6579 (Skey). With a zero second argument and failed read, 0x6955408 branches to 0x69554b4 and returns the error without issuing SKS 0x14. Neither plain nor high-bit Skey tag was found in the first unit. This matches the log ordering, but the branch itself was not probed and causality for [the readiness wait](display_path.md) is unresolved.

### System selection and readiness (15G77)

The user client loads the provider from +0xd8. Its wait at AP 0x695baf4–bb10 sleeps via vtable +0xf8 and rechecks provider byte +0x111. Scanning 0x6953000–696fdcc for direct byte stores to that offset found two:

* 0x695608c stores 1 only on zero return from 0x695f3c0 (SKS 0x1e at 0x695f444). Its caller at 0x695c698 **already waits** at 0x695c678–7c.
* Method 5 (table target 0x6959864) normalizes scalar 1 to the special bag index at 0x6959888–98b0/0x695c194. Scalar zero gives index zero. A positive temporary handle is required at 0x695c198–a8. AP 0x695c1e0 calls 0x6956104 with index in x3, preserved as w20. After SKS 0x0d (0x695e348), 0x6956184–8c stores 1 for index zero **irrespective of return status**. The caller retains that status and wakes sleepers via +0x100 at 0x695c1e4–204.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:fae7a1091d6f2a8b60773522f182a9ea970cbb634be9153218cd3d1f07d73fe5 -->

At 4a15179 volume reload authenticates the file but also exposes handle 0. That makes method 14 succeed, skipping keybagd's load/select/release sequence described above. The old trace's zero byte is consistent with this; an Skey read is not a prerequisite at either store.

### Skey is a stash locker

In the restore ramdisk MobileKeyBag symbol table, _aks_stash_load at 0x1a1d4 passes zero flags to __aks_stash_load at 0x1a1e0. The latter builds two scalars (0x1a218–1c) and calls decimal method 34 at 0x1a230–4c. _aks_stash_verify (0x1a2b0) also uses this helper. AP 0x695a418–43c passes a Boolean derived from scalar 1 as w3, saved in w20 at 0x6955398. Thus the zero-flag path propagates the missing locker error at 0x6955408; a present locker goes through 0x6955434 and the zero-flag path can remove it at 0x695546c. Kernel strings at file 0x96c09e and 0x96c0f7 identify init_s_key and save failure.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:8a1e3e44895155c80124460b3b04cadbfc43a186d8bf5e1f28ad6abe2ba219d5 -->

SEPOS slot 0x151308 (SKS 0x14) points to wrapper 0x1015be calling service 0x10bf8c at 0x101606. The AP owns the locker tag; no matching literal Skey string was found in the decrypted firmware. The restore executable imports MKBDeviceObliterateClassDKey, MKBKeyBagCreateSystem and MKBSetLogFunction (0x92ea5–0x92eda). Its 0x1d500 → 0x1d5a8 → 0x1d5d4 sequence above has no observed stash-create step. No basis to provision a stash or infer an escrow format from the tag.

### Cold selection and secure file envelope

The first diagnostic boot with an unselected handle failed before SKS 3: keybagd logged “systembag.kb missing wipeID”, kb_load, and reboot. The 144-byte VM plist described above is the **inner** object. Returning method 14 success previously hid the file validation step.

* Restore MobileKeyBag 0x20b0–c4 supplies 0x42414731 (BAG1) to KBSaveKeyBag. The secure path generates 32 and 16 random bytes at 0x1978–98. 0x19dc–1a04 serializes the dictionary and invokes CCCryptorCreate with encrypt, AES, PKCS7, 32-byte key and IV. 0x1aa8–1b2c creates the outer dictionary. 0x1bb4–1c10 stores 52 bytes: little-endian ID, IV and key, via _loadBlastableBytes' write counterpart (method 6 at 0x1034).
* _validateSecureFile (0x4424) checks _MKBWIPEID, _MKBIV and _MKBPAYLOAD (strings 0x24c9f/0x24cbc/0x24cd1). 0x4500–457c reads the locker (method 5 at 0x1168), compares ID and IV and extracts the key. 0x4208–4220 sets up decryption. The VM stores the 160-byte encrypted inner object in a canonical 271-byte outer plist. The nested VSB1 authentication and virtual identity remain required.
* AppleEffaceableStorage AP 0x657d238–44 builds a 0x4c6b marker, 16-bit length and 32-bit tag. 0x657d370–3a8 serializes the eight-byte header then the value. 0x657cea4–c8 checks marker, tag and length. The four-copy and CRC rules above apply.
<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:26d4cc04e6d5eec4ab643ee23788e028b8cad674b51537d6fbc10a6c021726a6 -->

* SKS 3 slot 0x1510a4 wrapper 0xfec42 returns a temporary handle (AP 0x695d8d4–ec). SKS 13 slot 0x15120c, codec 0x1002bc, wrapper 0x10046a: caller, positive handle, special index, counted bytes (0x1004a0–b2). The service checks the handle and index at 0x10f0cc–de. Only index zero and empty passcode are modeled. Method 4 at AP 0x695985c calls 0x6955090 → SKS 5 at 0x695da74. Slot 0x1510ec, wrapper 0xff0ba passes caller and handle at 0xff0f0–fa. Neither selector returns a handle (codecs 0x10040c–20 and 0xff05c–70). The VM releases only the calling owner's temporary handle.

The special-bag lookup failure at 0x10f120–126 maps to −1 at 0x10f10e. Unload checks handle and caller at 0x10f372–0x10f3a6, skips unrelated entries, and returns zero after traversal (0x10f3b4). A different caller cannot remove the temporary handle.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:e7b45ecd8d790b60e494e89c4b119d772d01edbdbc3334a8959de349d2bf176e -->

**Upgrading a legacy VM:** Stop the VM. Older 144-byte files do not contain a wipe envelope; normal startup rejects these instead of replacing them. Build `g++ -std=c++17 -DIOSVM_SEP_OPENSSL -Icore-vm/include tools/migrate_system_bag.cpp -lcrypto -o /tmp/migrate` and run `/tmp/migrate OLD_SEP_STATE NEW_SEP_STATE` with a new directory on a private filesystem. Only use the new directory as sep-state after exit 0. The tool copies the VM key and Data image, preserves previous locker records and wraps the authenticated inner plist. It requires the VM's known fixed extent, valid CRCs and sufficient free space in every copy. Keep the original as a backup.

### Two cold boots: BAG1, readiness and the next call

Native OpenSSL runner, 475 seconds inside timeout 480, same Data, NS6 and virtual key, reconstructed fixture. First run exercised the selection path before the final wrong-owner error handling adjustment; the second ran a750da9 with additional caller probes. The focused tests cover both nonowner cases. The earlier 144-byte diagnostic fixture was converted separately and authenticated offline. A legacy volume with an existing D-key was not available for conversion testing.

Both runs emitted method 14 not-found, SKS 3 success, “set handle 1 as special bag 0”, SKS 13 success, 0x695618c, SKS 5 success and DONE MKB_INIT. The second loaded the existing bag. SHA-256 of systembag.kb after each shutdown: 930f70ef9b3925a92a4d855bf205985ac1557182d49d4fe9da87758f037fb6d9.

In run 2 current process (AP 0x7508a98 and name +0x268 at 0x743de04) identified keybagd PID 14 at the store (+45 s). At +106 s containermanager PID 64 passed 0x695bb10 → 0x695bb14. Its next call at 0x695bb34 goes to 0x695eeec → 0x695ef68, matching unsupported selector 0x19, sequence 8, 96 bytes in the same millisecond. No 0x695bb38 return before shutdown. MobileKeyBag _aks_get_device_state and _aks_get_extended_device_state select methods 17/35 at 0x1d8bc/0x1d9a4. SEPOS slot 0x1513bc. Both runs logged four timeout strikes 80 s apart. DataMigration PID 94 entered method 34 at 0x695a3c0 → 0x695537c, but neither 0x69553f4 nor 0x695a440 was hit. No method 34 success or observed Skey read completion.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:b9af8d63a78f0f09060dd3ee645a537d6f528ab08280c542ea467ac6481a04bc -->

SpringBoard entry candidates at +137/+133 s (instruction 0xa9bc5ff8 at executable page offset 0x1d48); no backboardd match (0x6db923e9 at +0x33bc). No observed panic or unmapped MMIO. Of 31 RGBA samples per run at 15-second intervals, 12 differed from the early image starting at +300 s, then 14 on the second boot from +270 s. Inspected samples show horizontal bands, not a recognizable UI. Guest FB writes: 1579600 / 2230152. No evidence of a completed compositor swap.

### SKS 0x19: get device state

15G77 endpoint 0x12 slot 0x1513bc: codec 0x101ed4, wrapper 0x102080, service 0x11480e. AP 0x695bb34 calls 0x695eeec. AP 0x695ef3c–74 and SEP 0x101fbc/0x101fd2/0x101fe8 give 96 request bytes: shared context through +75, result at +76, caller at +80, handle +88, mode +92. In a baseline replay Container Manager PID 64 passed 0x695bb14 at 09:59:40.823, then handle 0 mode 1 arrived at 09:59:40.834. The earlier run's four strikes at 09:48:21/09:49:41/09:51:01/09:52:21 followed the request at 09:47:01. The backboardd entry probe did not fire after any strike, nor did the call return at 0x695bb38. These are not four observed launches or four separate requests.

0x1020be–ca passes the handle and mode to the service. The 0x1146f4 lookup returns −3 on miss (0x114806). The VM supports only the active system handle of its no-passcode bag. The helper clears 42 bytes at 0x114700–10. 0x114874–0x114950 uses the following DER UTF8String labels (pointer table 0x151cb0–e0; bytes at 0x1449fa–0x144a3d) with INTEGER values:

| Labels | Source in 0x1146e0 helper |
|---|---|
| ss, sls | State flags (+0x110) with bit 3 if counter ≥5 (0x114780–96, 0xfd326); low bit forces 1, otherwise mode selects the projection of +0x148 (0x1147be–fc). |
| sb, sfa | Timer helper 0xfd350 and counter +0x128 (0xfd2c6; 0x114798–a6). |
| sgs | +0x98 with list comparison bit (0x114720–58). |
| sas, sgpe | Predicates on +0x14c and +0x84/+0x148 (0x11475a–7e). |
| srcd, sr | Optional +0x214/+0x218 pair at 0x1147a8–ba and cleared trailing field. |

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:a96c6c5e1550b78c65cb545f6e29713db1837372f3c5c822e288d9796c9213a7 -->

The VM models the same zero flags as selector 4, unlocked state (0x10f9b0–c2 with bit 1 clear), no counters, timer, list or optional data. Both modes 0 and 1 project this state to zero. These are model inputs, not measurements from an enrolled device. 0x10b4d2–0x10b600 encodes SEQUENCE pairs; 0x10b014 sorts and emits a constructed SET at 0x10b154–5c. The zero-state dictionary is 91 bytes. The reply uses the existing context, zero result, LE32 count at +80 and dictionary at +84 plus one alignment byte (0x102002, 0x1200a2–c6), 176 bytes total. AP 0x695ef7c–90 copies out only on success; 0x695bb38–60 translates status and forwards the counted buffer. MobileKeyBag +0x1d944–5c checks the IOKit result before decoding.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:9c88e0bdb7c857fef5f368368d9b8684d0e55dcefd99425999efe36f0354ea50 -->

Live verification: Container Manager PID 64 reached 0x695bb14 then 0x695bb38 at +85 s and +78 s, about 1 ms apart per run. 28 then 16 successful SKS 25 replies, no timeout strikes before the [CPU halts](display_path.md). No backboardd main signature. This resolves the synchronous device-state wait but does not prove the outstanding sandbox RPC was serviced. In run 2 DataMigration PID 136 reached 0x69553f4 → 0x6955408 → 0x69554b4 and method 34 returned 0xe00002f0 at 0x695a440, then a device-state call returned. The bag SHA-256 remained 930f70ef9b3925a92a4d855bf205985ac1557182d49d4fe9da87758f037fb6d9 before and after both runs.

### Filesystem key requests on 15G77

Re-extracted SKS payload SHA-256 e19696475743a35cd7e4046b0f3a86ad02762c4377e7dc20489ffd95c0fb1f6f. Static offsets below refer to decrypted bytes. The table sizes are internal records, not message lengths. For clear v1, start with the counted 72-byte context and u32 result. Each counted field B is a u32 length followed by bytes rounded up to four (0x12009c–c6, 0x1200ea). Offsets below are record fields, not wire offsets.

| SKS | Entry / size | Codec / wrapper / service | Request after result | Reply after result |
|---|---|---|---|---|
| 0x10 | 0x151278 / 136 | 0x100a24 / 0x100c74 / 0x111776 | u64 caller +4c, u32s +54/+58/+5c, B +60 | B +68/+70/+78, u32s +80/+84 |
| 0x09 | 0x15117c / 124 | 0xffa14 / 0xffc1e / 0x1120e0 | u64 caller +4c, u32s +54/+58, B +5c, u32 +64 | B +68/+70, u32 +78 |

Codec branches: 0x100af8–bf0 and 0xffae8–b9a. Guest kernel low addresses: 0x6954638 saves the requested class, passed at 0x695470c via 0x6955c90/0x6955d20 to the second u32 at 0x695e634. The 12-byte input at 0x6955d14 gives 116 bytes total. The class comes from HFS, not a fixed constant. See 0x695e6d0/0x695dfdc for dispatch. The adjacent [Apple HFS source](https://github.com/apple-oss-distributions/hfs/blob/hfs-407.30.1/core/hfs_cprotect.c#L998) generates missing persistent keys during vnode operations and also on class assignment (703); cp_generate_keys calls cp_new then cp_setxattr (2255, 2275). Guest HFS owns the EA.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:33b361f58dc373358f99b70466d3020b29b91600d751c76466b131104ad958b5 -->

Creation can reach 0x11181e → 0x1119de → 0x111a86 → 0x10dff8 → 0x10e27a/0x10e2d0 → 0x11d38e. Unwrap reaches 0x112142 → 0x111ee6 → 0x111f5c → 0x10e338 → 0x10e404/0x10e4c8 → 0x11d7c4. These share the bag's RFC 3394 routines on those branches. Alternate calls at 0x10e1f4/0x10e22c and 0x10e518/0x10e552 preclude assuming a single universal format. No live protected-volume capture establishes the selected variant or all output meanings.

### Class records and the filesystem key export dependency

The SKS table at decrypted payload 0x144730 (VA 0x50730, stride 16) has a zero row then IDs 1–14. 0x10ed30–3c bounds the class index; 0xfd7de masks the low five bits. 0xfd7f4 groups 6–14 separately. These are not fourteen interchangeable HFS classes. The final table word is one only for ID 2. The class-4 lookup has a separate global path at 0x11099c–ae and 0x1109d8–a04, consistent with the D locker. No complete mapping of keychain names to IDs was verified.

For the type-zero restore case (MobileKeyBag +0x698c above), 0xfd80a compares the low nibble. The create loop starts at 1 (0x110258), skips 4 for this type (0x110286–ac), skips 13/14 (0x110290–9a), and tests table mask 0x100 at 0x11032a–348, excluding 12 for the null passcode. Candidates 1–3 and 5–11 reach class creation 0x110356 and list insertion 0x11035e–66 during provisioning. This does not establish that every candidate is available in every lock state. The lookup checks ID, generation, flags and owner before copying the 68-byte record at 0x110a4c–b10.

Class wrapping: type zero takes 0x10eda4–e4, yielding flags 1 for 8/11 and 3 otherwise. 0x10c8be–906 distinguishes an alternate 32-byte seed plus derived material (type 1) from a symmetric 32-byte key (type 0). The caller passes a 32-byte wrapping input at 0x11034c–356. 0x10c994–9da selects the seed or symmetric bytes. At 0x10ca6e–84 bit 0 requests the 0x11e7ac transform; bit 1 additionally requests RFC 3394 at 0x10ca94–b2 with IV 0x144a98. Thus plain wrapping under the VSB1 secret alone is not demonstrated, even without a passcode.

For ordinary type-0 file keys the AP new-key path sets flags 0 or 2 at 0x6955cd8–ce8. Neither sets bit 2 (alternate block path 0x10e10a → 0x10e1fa) or bit 3 (derived input at 0x10e12c). The direct branch uses the selected record +8 and length 32 at 0x10e14a → 0x10e2ca–d0. The inverse branch uses +8 at 0x10e45c → 0x10e404. Record type 1 instead takes 0x10e0bc–c8 and 0x10e3ba–bc. Do not assume the direct path for class B.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:2e9d99c23ef2b1426152f9f6a694db9e8b799c2fa8d240106be8b64114c02e0d -->

**New internal operation.** After wrapping or unwrapping, classes outside 6–14 require another service (0x111858–7a and 0x111f8a–b0). Both pass 32 bytes and a 64-byte output capacity to 0x11e67e; success sets an output flag to 2. 0x11e12c–140 resolves service tag 0x736b6773 into VA 0x5ed64. 0x11e608–620 sends a 72-byte buffer via 0x142a9a with r1=0x65, r2=0x4e22 and r3=6. The reply length is checked and returned at 0x11e626–640. Create branches to −1 at 0x1119d6 on failure. This is an internal SEPOS message, not a new endpoint 0x12 selector seen on UART. The VM has no verified equivalent for this export. Returning plaintext or assuming a fixed 64-byte result would guess the service contract. No protected boot was attempted.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:93e512163cde3e831e39996a2a42c656b0cb36320a98f370a8967bbd1ce111da -->

### SKGS export: policy and hardware boundary (15G77)

#### Can the persistent VM key reproduce this export?

**No verified construction follows from the firmware and that key alone.** The 15G77 handler specifies a transaction with an engine. It does not compute the two cryptographic results in software. This conclusion concerns the class-D export needed on the [protected boot](../PROGRESS.md#protected-boot--class-d-request-before-container-manager); that boot reached the unsupported selector, not the physical engine.

Static Thumb recheck on the payload identified below, following the 32-byte, zero-flags request through 0xea2fc and operation 5 at 0xba2e8:

1. The driver checks status (+4, bit 1 at 0xba320–0xba32a), clears its result flag and checks object +0x8b8 bit 0 (0xba340–0xba34c). That bit is set at 0xba086–0xba08e. The policy flag at +0x874 is separately checked at 0xba350; diagnostic 0xc7916 concerns a missing policy. These checks do not supply key bytes.
2. The eight input words go to the engine. The driver combines 0x200 and 6 at 0xba50e, issues command 0x206 and waits. Call 0xba54e saves **32 bytes read from the engine** before the policy authentication call at 0xba566. There is no software calculation here from which to identify the cipher mode, IV, or internal key selection.
3. The authentication routine writes those eight saved words back (0xb9946–0xb998a), issues command 8 and waits. The loop at 0xb99b6–0xb9a20 copies four result words from +0x70…+0x7c into +0x40…+0x4c. The next loop (0xb9a22–0xb9a58) clears +0x50, +0x54 and +0x58. It writes policy 0x0001b020 to +0x5c, then issues 0x28 and waits (0xb9a5a–0xb9a86). The final 16 bytes read from +0x70…+0x7c become the tag.
4. Thus the **last register input**, in increasing address order as little-endian words, is the intermediate 16 bytes, twelve zero bytes, then `20 b0 01 00`. The **reply** starts with `20 b0 01 00` and twelve zeros. Neither ordering establishes a standard CMAC message, padding rule or context. In particular, the firmware never establishes that the intermediate words are a plaintext message, chaining state or key.

[Apple Platform Security: Secure Enclave AES Engine](https://support.apple.com/guide/security/the-secure-enclave-sec59b0b31ff/web) describes both software keys and UID/GID-derived hardware keys invisible to sepOS, with lockable diversification bits on A10. The KEY role requests below do not identify an OTP read or prove that any specific root feeds these commands. Three role numbers do not establish three independently provisioned secrets.

A VM-only model with its own identity is conceivable, but a new random secret would leave the command semantics and consuming storage engine unspecified. Neither a mandatory additional fused secret nor sufficiency of the existing key is established. Hardware equivalence requires independent evidence for the engine commands, key selection and end-to-end consumption. Synthetic register results only test reply assembly.

<!-- /coderabbit-ai-generated:v1 -->

Offsets below are in the decrypted payload (SHA-256 `e19696475743a35cd7e4046b0f3a86ad02762c4377e7dc20489ffd95c0fb1f6f`). The 32-byte input is submitted to AES_SEP with a wrapping policy. The response includes both a hardware result and a policy CMAC. Neither the system-bag secret nor the virtual device key is established as a substitute for the hardware keys.

**Registration.** The raw scan found no ASCII `skgs` and one little-endian `sgks` at 0xf1448, including the zero-padded form. Thumb MOVW/MOVT constructions of 0x736b6773 start at 0xc23a6, 0xea0e6, 0xea6c8, 0xec8e2, 0xedef4, 0xee1e4, 0x11e12c, 0x12addc, 0x153d7e, 0x15f660 and 0x17bbd8.

The registration words at 0xf1448 are (tag, 0, 0x170d5, 0x1000). In sepServices (image 0xdb000, text VA 0x8000), clearing the Thumb bit and adding 0xd3000 gives 0xea0d4. This routine constructs the tag at 0xea0e6, calls 0xdc134 at 0xea0ee and supplies table VA 0x1e500 at 0xea1cc–0xea1e8. Row 0xf1500 (0x65, 0x4e22, 0x172c5, 0x1ee90) resolves to **0xea2c4**, the receiver. Source strings: service_skg.c at 0xef84c and sidp_skg.c at 0xefb9d.

**Request and policy.** At 0xea2d8–0xea2e2 the receiver reads 72 bytes with flag 6. At 0xea2e8–0xea2fc it invokes 0xe9ba2 with byte length at +0, flags word at +4, data at +8 and 64 bytes of output space at +8. Failure returns −1 at 0xea302–0xea30a; success writes the actual length byte and sends 72 bytes at 0xea326–0xea336. For the SKS caller at 0x11e67e (32 bytes, zero flags), 0xe9be8 invokes 0xe9ad8. Default 0x418 at 0xe9b04, packing through 0xe9b70, length contribution 0x8000 at 0xe9b80–0xe9b84 and 0x10000 at 0xe9b9a yield **0x1b020**.

**Hardware submission.** 0xe9c10 → 0xe9cd2 → 0xe9ff0 opens cached AESS (0x41455353, 0xea000–0xea012). SEPDrivers (image 0xb3000, text VA 0x8000) binds AESS to AES_SEP at 0xb94de–0xb94f6 (string 0xc75e2). Dispatch at 0xb9fd0–0xb9fdc:

- 0x4259 (0xe9c40–0xe9c4a): 0xba110 → 0xba79e writes eight input words to register offsets +0x40…+0x5c at 0xba7d0–0xba804.
- 0x4260 (0xe9c50–0xe9c5e): 0xba276–0xba282 stores policy at driver object +0x870 and flag at +0x874.
- 0x4258 (0xe9c64–0xe9c7c): low bit clear selects operation 5 (otherwise 0x1b). 0xba0c2 → 0xba2e8; table branch 0xba3be → 0xba3e6 selects 0x200, combined with 6 at 0xba42a → 0xba4c4. The driver writes 0x206 to +8 and 1 to +4 (0xba50e–0xba516, 0xba538–0xba53c; writer 0xbbdec–0xbbdf2), polls via 0xb9aa4, then saves registers +0x60…+0x7c at object +0x850 (0xba54e → 0xb98ca–0xb9908).

**Policy authentication.** 0xba566 calls 0xb9916 (`_cmac_wrapping_policy`, 0xc774c). It resubmits the saved block at 0xb9946–0xb998a, selects opcode 8 for operation 5 at 0xb998c–0xb99ae, then writes the policy to +0x5c and starts opcode 0x28 at 0xb9a5a–0xb9a86. Object flag +0x875 is set at 0xb9a90.

**Reply data relative to message +8.** 0xbad7c–0xbadde calls 0xb9d4a with that flag set. The service reads the returned count at 0xe9c94–0xe9ca8 and checks the region at +16 for a 64-byte result at 0xe9cae–0xe9cc0.

| Bytes | Value on this path | Evidence |
|---|---|---|
| 0–3 | Little-endian policy 20 b0 01 00 | 0xb9d94–0xb9db0 |
| 4–15 | Zero padding | Same 32-byte clear |
| 16–31 | Policy CMAC from registers +0x70…+0x7c | 0xb9db2–0xb9df8; all-zero rejection 0xb9dfa–0xb9e08, diagnostic 0xb9e46 / 0xc77b2 |
| 32–63 | Saved AES_SEP output | Header copy 0xb9e0a–0xb9e18, append 0xbadb2–0xbadc0 |

**Key source and limit.** 0xba932 and 0xbaa64 call 0xb9e52 with modes 1 and 0. It opens KEY at 0xb9e68–0xb9e72 and sends two-word [role, mode] requests via 0x44b7: wrapping (4, 0xb9e86–0xb9e98), authentication (5, 0xb9eaa–0xb9ebc), subkey (6, 0xb9ece–0xb9ee0). Diagnostics: 0xc77d5, 0xc77f1, 0xc7814, 0xc7833. This identifies driver dependencies, not which keys directly feed each opcode. The trace does not establish UID derivation, a provisioned class root, salts, rounds or a software equivalent of 0x206. The VM's S8000Aes block operations (d10ap_machine.cpp:4593,4625) do not implement this KEY/AESS contract.

**Verification and stop.** Isolated Thumb execution in Unicorn 2.1.4 reproduced policy 0x1b020 and a 64-byte driver reply using synthetic register words 0x70, 0x74, 0x78, 0x7c and saved bytes 0…31 with memory helpers stubbed. This checks assembly only. A separate KEY/AES_SEP model and independent known-answer fixtures for export and consumption are needed before enabling SKS 0x10/0x09 and protected Data. No reformat or guest boot was performed.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->