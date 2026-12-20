<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:f64027b07d47a330c8ccfc01be4a1e6860d362f9f43b3798f7e758793d3a5c25 -->

# 15G77 logd: tracing the reported SIGTRAP

The earlier pre-migration guest UART reported launchd terminating com.apple.logd with Trace/BPT trap 5, without an address. That line alone cannot locate a fault. The former /tmp data volume and logs were not present in this sandbox. The comparison uses a newly provisioned dd41c95 legacy layout, migrated offline with tools/migrate_data_dirs.py under the state directory lock. It is not the former key identity.

The IPSW APFS usr/libexec/logd is decmpfs type 4. Decompressing its resource fork gives the 0x2a390-byte ARM64 Mach-O (SHA-256 4e708f2957aa9e0ddf83940a87736343a925303233b04f97fb420d24c1d869bf). LC_MAIN entryoff is 0x74e8; the six words there are a9bb6ffc a9015ff8 a90257f6 a9034ff4 a9047bfd 910103fd. SpringBoard.app/SpringBoard entryoff 0x15d48 starts a9bc5ff8 a90157f6 a9024ff4 a9037bfd 9100c3fd aa0103f3.

In a temporary native build at 43508f8, the existing IOSVM_TRACE_MKB_INIT instruction hook matched these six words at the corresponding page offsets in user mode. For logd only it tracked TTBR0 and retained the last 12 PCs for a BRK report. SpringBoard had an entry marker only. A main marker proves execution, not continued liveness. No marker cannot exclude a missed match. The 175-second run (180 s timeout) reached logd main 140 seconds after startup. The second cold boot reached it after 128 seconds.

The extended run matched SpringBoard main at 08:03:02.274, 268 seconds after 07:58:34.124. The prologues alone are not unique. Comparing all positions with matching low 14 address bits across 349 extracted ARM64 Mach-O files (including usr/libexec and System/Library/CoreServices) yielded only the two expected matches at their exact entry offsets. This is strong evidence of process launch, not proof of UI readiness or uniqueness across every mapped image.

Through SpringBoard entry there was no logd BRK report or launchd signal 5 notice. No crash PC to symbolicate. The guest reported ENOENT binding the system logger socket, but this does not prove logd's former trap cause. Do not infer that a directory change fixed it or that logd remained alive.

The entry filter also required PC in [0x100000000, 0x110000000). The 15G77 dyld cache has one matching SpringBoard prologue at the same page offset, but its lowest mapping starts at 0x180000000, outside the filter. The extended trace showed no logd trap through shutdown. After process entry the kernel trace recorded an unsupported KeyStore request at 08:05:10.672, endpoint 0x12, sequence 7, selector 0x2a, 1128 bytes. Caller and UI impact are unknown. Trace this request and verify framebuffer presentation before claiming a usable home screen.

<!-- /coderabbit-ai-generated:v1 -->