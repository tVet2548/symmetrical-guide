<!-- coderabbit-ai-generated:v1 -->

# 15G77 backboardd launch

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5b226cae3e79e2656dd9f2d5fa394a22419138b32627f56a5c1b92f2f9faddf0 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:9ec1b06f1e88e9399cf6acd3777dbc590b601dffb0c521e8cbfd75260cada46a -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:6efc2f94a7e6bb5e8111c5d6e095bae05fa9afad4db8ddefa2bbd0d21d1b047a -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:f36f1ddc4cb297938465a99279fef1f1ba898580c6842946a830cafff709d6e6 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:f098e1601ad7b74b1b4ffa246b52455493334c909da5e1fb02fa9282b6b93c8f -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:759711758e383acdf2ae665c46716d62e963a9c2eb9a6b02a3f0938bbd7a35f5 -->

## Backboardd staging failure

15G77 containermanagerd baseline at 11:58:13.579: +0x272a0 received com.apple.backboardd, create=1, class 12. The actual system-container dispatch is +0x18cdc (UID 501, class 12), distinct from +0x18c5c. The method list at +0x5adb8 identifies the implementation. The first recorded creation failure is MCMErrorDomain 7 at +0x282e0/+0x282f0 (“Failed to create staging dir”). The subsequent cleanup at +0x277a4 calls _moveItemAtURLToDeathRow:isDir:startDeletionThread:error: and returned false at +0x277a8. The branch at +0x277c4 fell through to “Failed to remove staging dir” at +0x277f4, code 9 at +0x27804. The code getter +0x2784c returned 9 and +0x27854 wrote it to the out parameter. The caller saw nil at +0x18ce4 at 11:58:16.865, then cleared success at +0x18d24. PID 59's Sandbox denial followed at .881. The numeric 9 is an MCM error, not a POSIX errno.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:3d2a5ccd674859382ec7cb86b05b9004b0736438fc1e694c36fcadc23ed41a5b -->

## Restore and database ownership

The 15G77 restore ramdisk's restored_external loads /mnt1/private/var and /mnt2 at +0x1d634/+0x1d63c, calls BOMCopierCopy at +0x1d650 and reports “copy var failed” at +0x1d678 on failure. The VM mounts its own seed over /private/var without that copy. Stock APFS lists mobile (501:501, 0711), root (0:0, 0750), root/Library (0:0, 0700). The old seed has none of them. Before migration, stat of /var/root returned ENOENT at 11:56:19.310; mkdir of /private/var/root returned EPERM at 11:58:45.171.

Container Manager appends Library/MobileContainerManager (+0x1a0f8), and Library/Caches/com.apple.containermanagerd (+0x19f80) to the same base. The latter requests intermediate directories at +0x19fd0 and stagingDirectory appends Staging to cachesDirectory at +0x1a738–754. The database is not shipped by restore. MCMSQLiteDB calls sqlite3_open_v2 with flags 6 (read/write and create) at +0x3897c–988 and supplies CREATE TABLE IF NOT EXISTS statements at +0x389fc. Before migration the database stat and creation of a sibling migration temp directory returned ENOENT. Restore the parents, leaving managed files and staging to the guest.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:4bf97b4e1d9c23d47ed44c8a2721b824ca15bab033fd849456b4c40f506e82c2 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5552aa1c604f4b78d53434a581631d8e5885dec4eb89afe1b9e432c03a1831f1 -->

## HFS protection gate on 15G77

The same 1 GiB data-v1.hfs used for the staging trace has H+ version 4 headers at 0x400 and 0x3ffffc00. Big-endian attributes at header +4 are 0x80002000 and 0x80002100 respectively. Both lack bit 30, kHFSContentProtectionBit (kHFSContentProtectionMask = 0x40000000). This is the synthesized Data disk; the pristine APFS System image cannot establish the attributes of a restored Data disk.

The kernelcache.raw SHA-256 is b2f3df0d485690f23e20bc1bd4e08723ae2c595763d485b886ff4a48e33ad60d. File offset 0xc0beb8 identifies hfs-407.50.6. Apple's matching [formatter](https://github.com/apple-oss-distributions/hfs/blob/hfs-407.50.6/newfs_hfs/makehfs.c#L693) sets the mask with [newfs_hfs -P](https://github.com/apple-oss-distributions/hfs/blob/hfs-407.50.6/newfs_hfs/newfs_hfs.8#L100-L102). That release omits core; see adjacent [definitions](https://github.com/apple-oss-distributions/hfs/blob/hfs-407.30.1/core/hfs_format.h#L602) and [mount logic](https://github.com/apple-oss-distributions/hfs/blob/hfs-407.30.1/core/hfs_vfsutils.c#L963-L1024).

Actual guest addresses below omit 0xfffffff000000000. At 0x6d6c920–944, the driver tests mount flag 0x80 and volume bit 30. It enables MNT_CPROTECT automatically for a marked volume. Explicitly requesting protection without that bit returns EINVAL (22). At 0x6d6c978–9d0 the driver reads the root EA and on ENOATTR creates it (diagnostic file offset 0xc1b410). This initializes a marked volume; it does not convert an unmarked one. No supported in-place conversion found in the examined driver or tools. Plan a protected format and data migration unless a supported converter is identified.

## Migrated Data: protection class failure

<!-- /coderabbit-ai-generated:v1 -->

On the original volume, mkpath_np at +0x7d74 returned 1 (EPERM) at +0x7d78 (11:58:13.803). After restoring the three stock directories, SQLite opened successfully (+0x3898c, 12:02:44.830); the catalog contained containers.sqlite3, its WAL and SHM, and the Staging parent. No database was supplied by the VM.

On the repeat, thread 0x1b5c1bc20 handled class 12 com.apple.backboardd at 12:11:12.772. The parent existed (17); staging mkpath_np returned 0 at +0x7d78, and opendir returned non-null at +0x7dd8. The top-level helper passes class 0 at +0x31fb8. At +0x7dec/+0x7df0 fcntl(dirfd, 64, 0) returned -1 (+0x7df4), errno 45 at +0x7e08. The diagnostic at +0x7e1c names setclass. Compare Apple XNU [F_SETPROTECTIONCLASS](https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-4570.71.2/bsd/sys/fcntl.h) and [ENOTSUP](https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-4570.71.2/bsd/sys/errno.h). MKB_INIT independently logged that /private/var does not support Data Protection.

Both +0x31fcc and +0x27f1c saw false. +0x27f3c takes +0x2829c, resulting in staging error 7, now preserved at +0x27854 and nil at +0x18ce4 (12:11:12.875). Investigate the volume format and guest mount requirements for native protection classes. More pre-created directories cannot implement this operation.

Two native runs with timeout 480 shut down normally at 475 and 210 seconds. Nine named requests and two display opens in the long run; neither run observed backboardd main or swap begin/layer/end. All 31 + 14 samples matched the boot logo. The existing systembag.kb SHA-256 remained d8c94bb4a8c6bcd63af3a7378e4a28a502054f4dfc1c4af6dd9b11a76ed77bb9 before migration and after both boots. This probe did not capture signal delivery.

## Container reply status on 15G77

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

The stock executable's entitlement com.apple.security.system-container is Boolean true. It contains neither a path nor a UUID. Its seatbelt profile is backboardd. Its CodeDirectory identifier and launchd label are com.apple.backboardd; the launch plist runs /usr/libexec/backboardd as mobile.

In the rebuilt repeat fixture at 11:48:04.885, PID 59 (root 0x80e4bb540, matching the earlier named launch; attribution in this repeat relies on that match) returned 0 at 0x6b0b3f4. The first reply item had length 1 (0x6b0b580), type 0 (0x6b0b598), and a 32-bit value of 0 (0x6b0b604). Type 0 dispatches via 0x6b0ba5c to 0x6b0b5b4. The zero status branch at 0x6b0b604 reached the container_manager status log call at 0x6b0b948. Sandbox assigned internal result 8 at 0x6b0b950, observed at 0x6b0b414, then logged “failure in upcall to containermanagerd for a platform app” (file +0xaf620a) and returned 1 at 0x6b0b540. The SBERR trace's err=0 denotes the log variant without an extra error argument. It is not the callback result.

The rejected condition is the service status inside a delivered reply. This branch does not check an on-disk UUID or ACL. No path item was consumed before rejection.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:38537998fa8d6d8caa11e3574084d353d9c65a9768705f54365bbd559d045794 -->

## Resource checks

In containermanagerd the strings at +0x3e994 and +0x3e9a7 distinguish Shared/SystemGroup from Data/System. The selector reference +0x5e5a8 points to +0x51ee1, createOrLookupContainerForUser:identifier:createIfNecessary:containerClass:transient:useLocking:withError:. At +0x18c44 the handler sets createIfNecessary to 1; +0x18c5c calls it. A nil result at +0x18c68 leads to clearing the result flag at +0x18ca8. This is a candidate producer of failure, not proof that this precise call failed for backboardd.

The fresh IPSW has no static containers tree. On the repeat, root 0x80e4bb080 got success from lstat64 of /private/var/containers/Data/System at 11:47:31.278. It got ENOENT on /private/var/mobile and on /private/var/root/Library/MobileContainerManager/containers.sqlite3 (11:47:50.576 and .635). The latter could be an initial creation probe. No backboardd-specific directory lookup was recorded by the selected syscall probes. The old sandbox volume was unavailable. The reconstructed HFS+ catalog after boot 1 showed only the seed entries, unlike the live lookup on boot 2. A catalog listing alone cannot establish the live namespace or ACLs.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:c2e08397a9a3b7db57419a9124d0440f7e51b4292df36e84ab352a0c31c62510 -->

## Provisioning decision

The IPSW private/var/mobile entry (inode 159202) uses 0711 and 501:501. That missing directory is a fixture difference, but the recorded Sandbox failure is a false service status shared by multiple clients. There is no demonstrated backboardd resource path, metadata value, or failed access to that specific directory. No synthetic database, directory, ACL or policy change is justified. Next capture the guest service's error from the create/lookup operation and correlate it to the requesting signing ID. Check journal persistence before equating offline absence with a live lookup failure.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5139d47e7713915f3a7f3b82ec3a3abe1dd81cf470bb5750a0d857108c8c1faa -->

## Reconstructed volume validation

Both native runs finished normally: 475 seconds under timeout 480, then 225 seconds under timeout 240. The full run logged 58 platform upcall failures, three display-open and 15 IOSurface creation signature matches. All 21 status probes on the repeat saw type 0, value 0 and internal result 8. No backboardd main or Begin/Layer/End signature appeared. All 31 + 15 samples matched the boot frame.

The repeat loaded the existing bag. Its SHA-256 at initialization and after both boots was d8c94bb4a8c6bcd63af3a7378e4a28a502054f4dfc1c4af6dd9b11a76ed77bb9. Separately, tools/migrate_data_dirs.py passed on a clean dd41c95 seed. tmp and db/timezone had modes 1777 and 0755, with the legacy bag digest unchanged. This does not extend the tool to arbitrary live or split catalogs.

## Exec policy attribution on 15G77

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

The running kernel reports Darwin 17.7.0, xnu-4570.70.24~3/RELEASE_ARM64_T8010. The exact public source tag was unavailable. Addresses here come from that kernelcache (omit 0xfffffff000000000), with the nearby public source below used only for naming.

PID 59: at 11:21:30.119 the callback at 0x618e314 returned 0. After the container RPC returned 0 at 11:22:56.748, the callback at 0x6b0a544 returned 1 (EPERM) at .761. These addresses lie in AppleMobileFileIntegrity and Sandbox respectively: the embedded Mach-O headers at file offsets 0x69cd40 and 0xaf4400 give __TEXT_EXEC ranges [0x618b000,0x6190b50) and [0x6af9000,0x6b0e8d0). The passive probe read x27 and w0 immediately after the indirect call at 0x75cc908. At 0x742dc78 w8 was 1 when stored to image parameters +0x2d4 (label update result from stack +0xac). At .787 XNU created reason 9/8 and sent SIGKILL. This identifies a Sandbox exec credential label update denial. It does not identify an individual profile rule.

### IPSW signature comparison

From 048-19711-075.dmg, APFS usr/libexec, after decmpfs expansion:

| Property | backboardd | logd |
|---|---:|---:|
| Bytes | 788032 | 172944 |
| LC_CODE_SIGNATURE data offset | 0xbe060 | 0x29bb0 |
| CodeDirectory bytes | 6381 | 1607 |
| 4096-byte code slots | 191 | 42 |
| Entitlements blob bytes / keys | 3230 / 38 | 329 / 2 |

Both contain slots 0, 2, 5 and 0x10000, one CodeDirectory v0x20400 with flags 2 (ad hoc), SHA-256 type 2, and an empty eight-byte CMS wrapper. Neither has task_for_pid-allow. Both name their own seatbelt profile. Only backboardd declares com.apple.security.system-container=true. Recomputed code slots and entitlement slot hashes match for both. This establishes internal consistency, not trust-cache membership or the reason for the denial.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:d1e52265633f5b58c873322f4d00d4babd9b12cb7b070f55b465dc14dea0809d -->

## Storage comparison

The executable is on disk0s1s1 (APFS, inode 173478), not the separate HFS+ Data partition. A fresh UDIF expansion from the IPSW and 7-Zip extraction supplied the reference. The type 4 decmpfs resource fork starts at APFS +0xd7de0000, image +0xe45e5000, guest disk +0xd7de8000. Its 279112 bytes occupy 69 4 KiB pages, crossing 64 KiB boundaries but below the 8 MiB command limit.

During the boot, immediate post-DMA readback saw pages 0–15 and 62–68 only. The 90696 file bytes in these reads matched the reference. Comparing a sparse capture as a whole would give a false mismatch at byte 65537.

A separate native replay built the 4 KiB GPT view over the read-only VM rootfs and read all 69 pages via D10ApMachine::diskReadBytes (512-byte pieces), transferNvmePrpDataLocked and nvmmuTranslateLocked using a test tag and noncontiguous RAM pages. Both directions matched. The full fork compared equal. The separately extracted 16-byte decmpfs metadata matched too. After expansion, cmp found zero differing bytes in 788032; both SHA-256 values were c37f59fb7e75b8b478715600babe68883ac06637dd30b7efe49728cbaacf9b38. This tests the full read path separately from live demand paging, not later guest memory contents.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:4ba12c4303e6a5cd00d4b8f375b5b7032517469d2f0ea71a69ad3a75eeda739c -->

## Repair decision

The guest runs its own XNU policies. The measured failure is a nonzero Sandbox label update, with a successful AMFI callback and matching executable bytes. No missing CodeDirectory parser feature or faulty DMA transfer was demonstrated. There is no basis for a storage or verifier change. The next diagnostic is to compare the guest's system-container metadata and normal service diagnostics with a restored 15G77 fixture. Transport success alone does not validate the returned container data.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:49d8d6ad9e48457068577e2ce106a0793fca4fbbe3a6f671a05d4192c9aae700 -->

## Policy trace boot

The 475 s internal run under timeout 480 exited 0 after 14841233408 instructions. Nine backboardd launches returned zero from AMFI and the container RPC, then 1 from Sandbox, followed by reason 9/8. No backboardd main or Begin/Layer/End calls were observed. MobileGestaltHelper and profiled opened displays; mediaserverd made 11 surface allocations. All 31 framebuffer samples matched the boot image. Data/keybags/systembag.kb SHA-256 was 930f70ef9b3925a92a4d855bf205985ac1557182d49d4fe9da87758f037fb6d9 before and after. The temporary probes made no guest policy changes.

## Container RPC and exit validation

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

The full native boot (480 s timeout, 475 s internal stop) ran 16,089,071,616 instructions. Nine successful RPC returns were followed by nine signal 9 exits. Three display opens and 11 IOSurfaceCreate calls occurred. No backboardd main, SwapBegin, layer submission or SwapEnd was observed. All 31 sampled frames matched the boot image.

The targeted 220 s cold boot recorded the exec reasons above. Its 14 samples matched the same SHA-256 (13ccf0a78b240d0c930ab767c6ca33a0451183af596ec0362aca889ff27c74c2). Sampling cannot exclude changes between observations. Data/keybags/systembag.kb had SHA-256 930f70ef9b3925a92a4d855bf205985ac1557182d49d4fe9da87758f037fb6d9 before and after both boots. The probes were temporary; both runs used the same persistent volume.

## Why the launch exits

<!-- /coderabbit-ai-generated:v1 -->

The repeat captured three /usr/libexec/backboardd attempts (59, 90, 99). All returned x0=0 from the container RPC. For PID 59, the reply send at 11:09:52.267 preceded the return at .272. At .318 XNU created a reason with namespace 9, code 8 and sent SIGKILL. The same reason pointer reached exit at .326 with status 9. This happened during exec, before main. It explains the retries without a missing reply or watchdog timeout.

In the 15G77 kernelcache, 0x7433714 reads the word at x21+0x2d4. The zero branch at 0x7433718 skips reason creation. The observed branch sets arguments 9 and 8 at 0x743371c and 0x7433720, calls 0x74ba3f4 at 0x7433724, then calls 0x7447fdc at 0x743379c. Live return addresses 0x7433728 and 0x74337a0 match both calls. Exit was observed at 0x74349c8.

Apple's nearby public XNU 4570.71.2 [exec source](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/kern/kern_exec.c#L5521-L5533) names the condition as nonzero ip_mac_return. Its [reason definitions](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/bsd/sys/reason.h#L230) identify OS_REASON_EXEC / EXEC_EXIT_REASON_SECURITY_POLICY. The addresses above come from guest 4570.70.24. The particular policy and rejected input remain unknown. No evidence supports changing Mach routing, adding an IOKit service or changing enforcement. Check the guest's policy diagnostics and image metadata for the original error next.

## Follow-up: successful RPC and pre-main SIGKILL

<!-- /coderabbit-ai-generated:v1 -->

In the first follow-up boot the named backboardd launch was requested by xpcproxy PID 59 at +72.3 s. Sandbox called 0x6b0d08c at +75.8 s. A read-only snapshot of the kernel message at 0xffffffe026b4af38 confirmed ID 0x13392fd4 at header+0x1c. The first probe printed zero because it read +0x14, the user Mach header layout. Six messages were observed queued at the destination port while PID 64 transitioned to containermanager. Do not interpret the delay as a lost send.

PID 64 reached the demultiplexer at runtime 0x100da4374 (unslid 0x100018374) at +136.4 s. Each displayed request used the 0x38-byte user layout and reached the audit stage at +0x18574. A selected handler result at +146.52 s was 0, followed by the 0x13393038 send and PID 59 returning at 0x6b0d090 with x0=0 one millisecond later. PID 59 changed comm to backboardd and entered kernel exit at 0x74349c8 at +146.55 s with wait status 0x9. The syscall table at 0x70bea30 has sysent[1]=0x7434994; that wrapper shifts an ordinary exit status left by eight before calling the same exit path. The signal exit here instead came from 0x710f35c and retained the low-byte signal value 9. No main entry was logged. PIDs 90 and 103 reproduced the successful transport return followed by SIGKILL.

PIDs are local to a boot. These results explain the observed attempts in this replay; they do not recover a signal record for the earlier boot's PIDs 94 or 106.

## Launch request

<!-- /coderabbit-ai-generated:v1 -->

The iOS 11.4.1 image's `com.apple.backboardd.plist` has `RunAtLoad=true`, `KeepAlive=true`, `UserName=mobile` and `ProgramArguments=[/usr/libexec/backboardd]`. It advertises CARenderServer and the BackBoard HID/display Mach services. The launchd UART messages about job definition and HighPriorityIO do not establish exec.

The first diagnostic boot at ac91538 logged the literal path `/usr/libexec/backboardd` at xpcproxy's syscall 244 trap (PC 0x18222cfa0, LR 0x1822264c0). It appeared at +76.5 s (TTBR0 root 0x80e4bb540), again at +179.9 s (same root, which can be recycled), and at +222.6 s and +268.8 s (roots 0x80e4bad00 and 0x80e4bae80). These are attempts to hand off to backboardd, not evidence of backboardd main. The ELF host probes used the existing guest execution and framebuffer tracing and did not modify guest policy or devices.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:6f68a45671b2a13cae08d04954d84ee1c6bade12d0d898c17fe9924748b0d508 -->

The initial EL0 attribution attempt printed PID 0. Guest kernel translations must be taken from a live EL1 address space, not from the end of the ERET preparation path. An EL1 syscall dispatcher probe and the thread pmap are used for confirmation in the next diagnostic pass.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:257f336a8a35a96aa57787bfd757a3e298a7b50ce9b40e091da0925ea981edf2 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:b3d9ba95a9771d1de2c5af2d5d9453f76c21f98f34021b80a84ddf220e919fc3 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:dd221ec35b01b60bbb258be1f9acff71bcd266493c73b7fc68a61a535451eb0e -->

## What the container handler checks

Container Manager's startup reads the upcall service name at 0x1000406fe, calls bootstrap_check_in at 0x10000c680 and installs and resumes a dispatch source at 0x10000c6dc–734. Its event block at 0x1000182e0–2f0 calls dispatch_mig_server with demux 0x100018304 and a minimum request size of 0x38. The live demux and kernel return establish usable routing for the tested request, even though startup initially leaves a queue.

The request branch 0x1000183e8–418 checks the ID, complex bit, descriptor count, 0x38-byte size and descriptor type. At 0x100018524–570 the handler copies the audit token from the trailer and extracts the caller identity through audit_token_to_au32. The named handler is server_get_process_containers (cstring +0x3fff2). It looks up the requested code signature, application, app group and system group IDs (+0x40010/+0x4004f/+0x4006e/+0x4008b, referenced at +0x186bc/+0x18710/+0x18758/+0x187c0). Paths through sharedClientConnection at +0x18914 and dataContainerTypeForIdentifier: at +0x18978 resolve container information. These are observed static branches; the trace does not assert that each is taken for every request. No missing IOKit class or earlier failed provisioning job was demonstrated in this exchange.

## Next observation point

<!-- /coderabbit-ai-generated:v1 -->

The receiver is present in the guest binary. At unslid containermanagerd 0x100018374–390, the demultiplexer reads the Mach message ID at header+0x14 and selects the 0x13392fd4/0x13392fd5 pair. It builds a reply with ID +100 at 0x1000183dc before checking the particular message at 0x1000183e8. Sandbox expects 0x13393038 after its RPC returns (0x6b0d0cc–d4). That matches 0x13392fd4 + 100; the request ID is also present at kernelcache file offset 0xaf72e4.

The next diagnostic is to pair one request with entry and return at this demultiplexer, then follow the selected handler or the receive queue if the request never gets there. A static handler and a valid job plist do not show whether this invocation was dequeued or whether its reply was sent.

## Where the named launch waits

<!-- /coderabbit-ai-generated:v1 -->

In the first diagnostic boot, the +309.6 s request for `/usr/libexec/backboardd` had TTBR0 root 0x80e4badc0. A read-only snapshot around +329 s mapped the same root to PID 133, still named xpcproxy. Its saved frame chain contains 0x71186f4 inside `mach_msg_rpc_from_kernel_proper`, Sandbox 0x6b0d090/0x6b0b3f4 and XNU exec policy 0x75cc90c. An earlier attempt at +268.8 s matched PID 132, with the same wait. No backboardd executable was found in the sampled proc tables. These are stall samples during startup; PID reuse and repeated attempts mean the same root alone cannot establish a process lifetime.

Sandbox 0x6b0cfd4–fe0 requests host special port 25. Its strings `HOST_CONTAINERD_PORT` and `container_manager_get_process_containers()` are at kernelcache file offsets 0xaf68cd and 0xaf68fe. At 0x6b0d08c it issues the synchronous RPC and at 0x6b0d090 checks the result. The Container Manager job plist binds `com.apple.containermanagerd.upcall` to HostSpecialPort 25. Its PID 64 returned through the SKS state path 0x695bb38 at +119.0 s; the previous SKS 0x19 timeout is absent from that transaction. The matched xpcproxy still waited minutes later. There is no direct correlation between a particular server thread and the unanswered request.

Evidence places the wait before backboardd image startup. It does not show a missing display interface or authorize changing the Sandbox request, skipping its policy check, or forcing a reply. No behavior patch is justified by this trace.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:2e8158f3028334835e99d3345bd9914bfc50b762f9e9c7cbc006c1acd487dc1b -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:aa8075abbc59e985ca736786020b451d67b60f60ca9efabc9a20f7e3dbdff3bd -->

## Boot validation

The full diagnostic boot used `VM_SECONDS=475 timeout 480 /tmp/bootbb /tmp/guest` and exited normally after 15,854,731,264 instructions. Eight named requests, two display opens and eleven IOSurfaceCreate calls were recorded. There were no decoder halts, backboardd main matches, swap begin/layer/end calls or changed pixels. All 31 samples matched SHA-256 13ccf0a78b240d0c930ab767c6ca33a0451183af596ec0362aca889ff27c74c2.

The shorter repeat used `VM_SECONDS=240 timeout 480 /tmp/bootbb2 /tmp/guest`. It exited normally after 8,311,173,120 instructions. All 16 samples matched the same image. It independently attributed a display open to MobileGestaltHelper (PID 85) and had no IOSurfaceCreate, backboardd entry match or swap in its shorter window. Both boots loaded the existing bag and reached DONE MKB_INIT. The bag SHA-256 was 930f70ef9b3925a92a4d855bf205985ac1557182d49d4fe9da87758f037fb6d9 before and after both boots.

## Repeat with direct process attribution

<!-- /coderabbit-ai-generated:v1 -->

In the 240-second repeat the named exec request at +75.0 s resolved directly to xpcproxy PID 59. Six snapshots from +91.0 to +161.1 s show it sleeping in the same Sandbox RPC. PID 94 made a fresh named request at +166.2 s and was in the same RPC at +175.1 s; PID 106 retried at +207.9 s. At about +226 s all three PIDs were absent from the live proc hash. No backboardd main entry, exit status or terminating signal was captured. A supplementary probe incorrectly treated x0 at 0x7432fd4 as a proc pointer; its implausible PID records are excluded. Direct exec names and the independently checked thread/root evidence establish the wait and retries.

## Display call ownership

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

For the first diagnostic boot, independently read the live guest process/thread tables and matched the probe's TTBR0 root to the thread's map and pmap. XNU loads the active map from thread+0x348 and pmap from map+0x48 (0x71ed958–64). It loads the table base from pmap+8 and inserts the ASID from +0x20 before writing TTBR0 (0x71ec678–8c). Comparing roots without the ASID fixes the earlier PID 0 attribution issue.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:169aa95b10384ee01c97436dcbc390eb05a3e76f85d630588ce227f0c2790c06 -->

All 11 observed IOSurfaceCreate calls, +398.3–414.1 s, used root 0x80e4baf80, mediaserverd PID 25. At unslid 0x183fadb64 CoreVideo calls IOSurfaceCreate (0x181fe0cac); each entry probe recorded link register 0x183fadb68. These are surface allocations from a media process; no swap was seen. The prior 15-call run lacked roots and cannot be attributed call by call retrospectively.

<!-- /coderabbit-ai-generated:v1 -->

The two display opens came from MobileGestaltHelper PID 85 (root 0x80e4ba880) and profiled PID 91 (0x80e4bba40). Their GetMainDisplay return addresses were libMobileGestalt 0x181469bec and 0x18146a36c. Both sites refer to MGIOMFBSupport.c (cstring at 0x1814790ab).

<!-- /coderabbit-ai-generated:v1 -->