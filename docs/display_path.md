<!-- coderabbit-ai-generated:v1 -->

# D10AP display path and verification

The VM has a display path. `D10ApMachine::maybeDetectDisp0SurfaceLocked` accepts a guest RAM address backed by the IOMFB/disp0 register model, updates `fbOffset_`, and logs `[IOMFB_DISP0] Active FB surface updated` to metal2gles.log. It uses a register heuristic. `copyGuestFramebuffer` reads that active surface and converts guest BGRA to RGBA. `nativePresentVmFrame` passes the buffer to `Metal2GlesPresenter::presentLinearFramebuffer`, which uploads the texture and calls `eglSwapBuffers`. These are the implemented memory, scanout selection and Android presentation paths; they do not establish a complete guest GPU model.

The previous 415-second native run hit a SpringBoard entry probe but finished with guestFbWrites=501680, also seen during early boot. No sampled image or presentation count was recorded then. The write count includes early kernel framebuffer activity; it does not count rendered frames. The Android swap count is not applicable to the headless native runner.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0d735ef93e21f88600ebe9d8ad59f93a8bf8951cf6b2b4e56e1c91d996e814cb -->

The diagnostic runner for this phase calls the public framebuffer copy method every 15 seconds and saves 750×1334 RGBA captures. It records guest writes, display sleep and presentation counts. Logs are compared with the SpringBoard entry timestamp. The baseline 120 s image has two colors with 1,000,372 of 1,000,500 pixels black; all samples through 120 s match. This is an early framebuffer baseline, not evidence of a SpringBoard frame.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:d13ddda220d36da6da34112842c431dd256fa89f6a1c495edd69b2d3d7b4f12a -->

On the extended boot of the selector implementation, SpringBoard reached its entry probe at +273 s, and selector 0x2a was answered at +396 s. All 31 captures (15 s through 465 s) had SHA-256 `13ccf0a78b240d0c930ab767c6ca33a0451183af596ec0362aca889ff27c74c2`. Their only nonblack pixels formed an 8×16 white rectangle at (0,0). The guest write counter stayed at 501680 with no disp0 surface change. This confirms no new sampled image, including after the reply. The native verifier's Part R passed its synthetic disp0 surface, stride conversion and vblank test. Android presentation was not exercised.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:0d4c255acef0acca31ccabef6858c88159c161ddf20e5500c9daabced7d4b318 -->

## Indexed FP retest (262b98e)

15G77, 475 s internal stop under timeout 480: VM still running after 18,574,610,432 instructions. At +290.4 s the 0x4f8610a7 probe matched PC 0x1aab9d15c five times (probe capped there), with further IOSurfaceCreate entries 17 ms later. No subsequent CPU halt. Two GetMainDisplay, two Open and 15 Create entries; no Begin, Layer, End or backboardd main match. Eight SpringBoard entry candidates do not prove eight restarts. No PID attribution for display entries. Last guest UART event: AppleH9CamIn user client for mediaserverd PID 25. All 31 samples matched the boot image, 501680 writes. Same bag SHA-256 before and after both this boot and a 60 s restart through DONE MKB_INIT.

## Backboard and display contract (15G77)

<!-- /coderabbit-ai-generated:v1 -->

The guest /usr/libexec/backboardd Mach-O LC_MAIN entry is +0x73bc. The launch plist names that path; the service definition is not execution evidence. The native probe matches the 32 entry bytes (first words 0x6db923e9, 0xa9016ffc) at 16 KiB page offset 0x33bc within the executable VA range. It follows the resulting TTBR0, recording syscall PCs, return addresses and Mach message IDs, without message bodies. A separate SpringBoard LC_MAIN probe is the control.

Dyld cache symbols (before slide): IOSurfaceCreate 0x181fe0cac; IOMobileFramebufferOpen 0x183efe2b0, GetMainDisplay 0x183f01784, SwapBegin 0x183efd33c, SwapSetLayer 0x183efd15c, SwapEnd 0x183efd358. The second boot identified mach_msg_trap at 0x18377bde0 (unslid 0x18095bde0). These are entry probes, not evidence of successful calls. They do not cover private calls in other processes.

The guest logs IOMobileFramebuffer::start, AppleMobileADBE0 and AGXk startup. The host models disp0 MMIO, a 16 ms event source (runNetworkPollLoop, mask 0x1028, status 0x102c, events 0x9) and linear scanout. maybeDetectDisp0SurfaceLocked requires page alignment and contiguous physical backing across a translated IOVA. The GPU Fender register handling in paravirt_stubs.cpp is not an AGX command processor. The host does not directly implement the IOSurface / IOMFB user client API: the guest drivers must translate those operations to supported devices. The JNI callback in jni_bridge.cpp counts host presentations, so zero in a native run is not a guest swap count. No evidence yet warrants a new GPU model.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5b0dec63ea601e1933c7c73716466dce762f366a7a022e1da4e8bd142c25f5bd -->

At +340 s SpringBoard entered main; no backboardd entry matched by +475 s. At +470 s PID 98 com.apple.datami reached SKS 11, followed by AppleEffaceableStorage 0x657c930, then AP 0x6957d60 with w0=0xe00002e5 and the same panic as the first run. Both sets of 31 samples matched the baseline. This is a proven guest halt but not proof it caused the earlier absence of backboardd. See [locker evidence](sep_real_firmware.md).

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:927c37edb2ae68ff7f6b94839ee59e0e1b35e52b510317a6355ef0d28fc2a28b -->

### Live launch wait (second post-fix cold boot)

#### 4461387 writer replay

Temporary probes around the three noteFramebufferWrite call sites sampled every 65,536 stores and the first store after the previous 501,680-write baseline. At 09:58:23.243 XNU 0x71ded40 wrote offset 0x50000000. At 10:02:44.482 (+261 s), count 501680, WirelessRadioMan PID 37 was current at AP 0x6c053b8 (str x24,[x0],#8), offset 0x50028000. At 10:02:44.488 the same context wrote 0x50028068 at 0x6bffe8c (str x12,[x19,#0x60]). Wifivelocityd PID 34 at XNU 0x70d9e58 and notifyd PID 82 at 0x70d9e68 executed paired stores into offsets 0x501fa178 and 0x50232e48. User PCs including 0x183806db4 also wrote within the range. These are sampled current contexts, not evidence that those services requested presentation. The old 40-write disp0 log cap cannot rule out later register writes.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:84ff2e4fb39bf432986d24f302111adb95b1ebed919316da375df99849ed651d -->

The earlier baseline's four strikes (09:48:21, 09:49:41, 09:51:01, 09:52:21) were each followed by no backboardd main signature through the next strike or shutdown. The 0x695bb38 return probe never fired. This establishes a stalled request, not the identity of the thread servicing the xpcproxy RPC.

#### Banding diagnosis

XNU boot arguments give v_baseAddr 0x850000000, 750×1334, depth 32, rowBytes 3000. copyGuestFramebuffer reads 3000 bytes per row at the observed 3000 stride, taking little-endian B,G,R,X to R,G,B,255. All sampled late stores retained offset 0x50000000 and pitch 3000. The first RGB change was the next sample (+270); all five remaining captures through +330 differed. A 16 KiB page spans about 5.46 rows; unrelated page use can show up as horizontal bands. The nominal 4,002,000-byte image lies inside the 1.5 GiB RAM advertised by the loader. No evidence for changing channel order or row pitch.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:bed6c7878a2c9feed3ce450f2edcbcde99460bd591cfc16643ca288e04694f60 -->

The host copies the whole surface without accumulating rectangles. The guest must update its backing pixels; the host has no swap-begin/end transaction. fbMutex_ protects the host copy against teardown, not normal guest stores. Tearing is possible, but cannot account for the unrelated stores. maybeDetectDisp0SurfaceLocked infers aligned addresses and stride from register writes; synthetic vblank does not establish a compositor swap. The bounded repair is to exclude the verbose APFS console from allocatable memory. No GPU or synchronization changes are implied.

#### Console reservation

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:50a568b9fcf8cab39c9589c7435a73187c6f626d9ae0fcb3789ed12320eb32f5 -->

Verbose APFS boots now place the 750×1334 console in the last 4 MiB of the backing allocation, PA 0x85fc00000 for 1.5 GiB. Both boot-argument memory sizes count from physBase, which includes kernelLoadOffset, up to that exclusive limit. The loader rejects overlap with the boot arguments. The synthetic APFS guest reads the video base from x0's boot arguments instead of assuming the previous address. The host still recognizes the former console offset for snapshot watchdog classification. Use a cold boot to get the new memory map.

#### Validation at 55c7792 and 069f230

Both native runs used timeout 480, 475 s internal cutoff, 15-second samples, opt-in scratch PC probes and the same persisted Data volume. Both ended earlier (exit 3). At +319 s the first halted at 0x1aab8f7dc on 0x4ea0d631, FSUB V17.4S,V17.4S,V0.4S. The vector 3-same decoder had add/subtract under opcode 0x1b instead of 0x1a. After correcting dispatch and passing the exact instruction regression, the second stopped at +309 s on 0x4f8610a7 (FMLA V7.4S,V5.4S,V6.S[0]) at 0x1aab9d15c. The indexed FP decoder excludes size 2 via its size >> 1 guard. Neither run establishes UI readiness.

Every sample (21 then 20) matched the early RGB image and original RGBA SHA-256. XNU wrote at 0x85fc00000 with pitch 3000. Both runs held at 501680 writes, no detected base change, including beyond the prior +261 s onset. The last samples counted 18782 and 17763 disp0 writes respectively. User-space probes matched 16 bytes at the page offsets listed above from the actual dyld image. Each run hit GetMainDisplay and Open three times and IOSurfaceCreate four then seven times. No SwapBegin, SwapSetLayer or SwapEnd match. No user-space PID was resolved at these entries. The control and patched runs also differ in SKS support, so the comparison alone does not isolate causality. Direct writer traces establish the old overlap.

Neither backboardd probe fired. The short SpringBoard prologue probe hit multiple times without confirmed launchd exit evidence; do not infer process lifetime. No changed frame to export on either patched run.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

The 15G77 kernel trace shows xpcproxy PID 59 at +102 s issuing syscall 244 for /usr/libexec/backboardd at +109 s. No failed return to its calling PC was seen. The kernel and user ASIDs differ, but the TTBR0 root 0x80e53b540 matches. SpringBoard PID 54 separately reached its main signature at +253 s.

While the VM was running, read-only samples of its simulated RAM resolved the guest proc table using XNU proc_find (0x743d6f0–720: mask at 0x768b3f0, buckets at 0x768b3f8, pid +16 and chain +0xa8), proc_task (0x743e060, +0x18) and proc name +0x268. On this build the task thread queue starts at +0x48, thread links +0x330, owning task +0x340 (checked per thread), kernel stack +0x70. Follow the saved x29 at stack +0x3d90 through increasing aligned frames; do not treat arbitrary stale stack words as return addresses. AP addresses omit 0xfffffff000000000.

* PID 59 still named xpcproxy: saved LRs 0x71186f4 (mach_msg_rpc_from_kernel_proper) ← 0x6b0d090 ← 0x6b0b3f4 ← 0x75cc90c inside exec. Sandbox gets host special port 0x19 at 0x6b0cfd0–fe0 and sends a synchronous RPC at 0x6b0d08c. Kernelcache strings at file 0xaf68cd and 0xaf68fe identify HOST_CONTAINERD_PORT and container_manager_get_process_containers(). This is before backboardd main.
* PID 64 containermanager: saved LRs 0x711dd08 ← 0x75713f4 ← 0x695bb08 ← 0x7573ff4 ← 0x695cc74. This AppleKeyStore path sleeps at 0x695baf4–bb04, testing [ [x23+0xd8] + 0x111 ] at 0x695bb08–10. Saved x23 is at FP−40 in the 0x711dc70 frame (0x711dc74/80/84); the live byte was zero. After that wait, 0x695bb34 would call 0x695eeec (selector 0x19 at 0x695ef68). Candidate setters are 0x695608c after success of 0x1e (0x695f444) and 0x695618c on a zero-argument path after 0x0d (0x695e348). These are static branches, not observed requests or a reason to force the flag.

The concurrent waits are evidence of an upstream service dependency. The stack samples do not establish that this exact Container Manager thread owns PID 59's message, or that the eventual display contract works.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:91736eae1d3287e13f7d606fca327f327cbb85d05ca80e2af2aef887a0f9e864 -->

The same two saved chains and the zero readiness byte were present both before and after the D-key write. No new scanout was detected. Diagnosing the KeyStore readiness transition comes before changing display hardware.

Final native validation at 561cefa (VM_SECONDS=475, timeout 480, temporary instruction probes): the first patched run reached DataMigration too late to exercise the D-key transaction. The targeted repeat completed it at +348 s. PID 59 still had the same RPC stack at +465 s, with PID 64 still in the readiness loop. No panic, reboot, unmapped MMIO, new unsupported SKS request or scanout update was logged on the repeat. Both runs produced 31 identical early frames each (hash above) with 501680 writes. The bag SHA-256 remained 58fefab738a649297e4bfea040a588120f469933404780da03ef13fa82598123 across all four runs. Generation 2 survived shutdown and passed CRC on all four copies; cold guest reload of the populated locker remains untested.

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->

<!-- /coderabbit-ai-generated:v1 -->