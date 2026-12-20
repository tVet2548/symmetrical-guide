<!-- coderabbit-ai-generated:v1 -->

# Headless 15G77 boot

Use an isolated test sandbox. From the checkout root on Linux with GCC 15.2, Rust 1.93 and upstream LZFSE built with make at /tmp/sep/lzfse-master, run the following after preparing a fresh /tmp/sep/guest using tools/prepare_ipsw.py and tools/prepare_sep_overlay.py. The latter projects the verified SEP component into the read-only disk view. The kernel SHA matched [the driver analysis](sep_0x12.md).

```bash
set -e
dir=/tmp/sep
rustc --edition=2021 --crate-type cdylib --crate-name core_sandbox -O -o "$dir/libcore_sandbox.so" core-sandbox/src/lib.rs
flags=(-std=c++17 -O2 -pthread -Icore-vm/include -DHAS_REAL_LZFSE=1 -I/tmp/sep/lzfse-master/src)
objs=()
for src in d10ap_machine xnu_loader paravirt_stubs slirp_net watchdog dual_logger touch_mapper; do
 g++ "${flags[@]}" -c "core-vm/src/$src.cpp" -o "$dir/$src.o"
 objs+=("$dir/$src.o")
done
for target in d10ap_boot d10ap_verify; do
 extra=()
 if [[ $target == d10ap_boot ]]; then extra=(-L/tmp/sep -Wl,-rpath,/tmp/sep -lcore_sandbox); fi
 g++ "${flags[@]}" core-vm/tests/$target.cpp "${objs[@]}" "$dir/lzfse-master/build/bin/liblzfse.a" "${extra[@]}" -o "$dir/$target"
done

timeout 60 /tmp/sep/d10ap_verify >/tmp/sep/native.log 2>&1
timeout 120 /tmp/sep/d10ap_boot /tmp/sep/guest >/tmp/sep/boot.log 2>&1
rg 'BOOT_WRITE|SEP_CTRL|SEP_STATE' /tmp/sep/guest/logs/uart_kernel.log | tail -15
```

The runner disables networking and watchdog auto-abort, waits up to 115 seconds inside the outer deadline and returns zero if the VM is still running. Inspect the UART markers separately: a running CPU or a framebuffer write does not identify SpringBoard (core-vm/src/d10ap_machine.cpp:1385). The marker allowlist is in observeBootWrite at :5751.

Native d10ap_verify and virtual_sep_key_verify passed. Coverage includes snapshot round trip, private key creation/reuse and invalid files, all sequence values and malformed lengths. No SKS wrap round trip or snapshot-to-key binding was exercised.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:77c1b7e5f68626a9c1a1acbbf6fcedcac8c81677e9ba582212ef9f472e045116 -->

## Trace-enabled follow-up

Build as above with -DIOSVM_TRACE_SEP_READS added to flags. Native regression and standalone tests/sep_read_trace_verify.cpp passed (synthetic sequence, clipped reads, event cap, error and reset). Same 120s outer timeout, 115s observation, persisted virtual key. Exit 0, 3,647,455,232 instructions. The unsupported request arrived in the last second. No reply or SEP_READ event, no evidence of completion of MKB_INIT. No service state or wrap tests possible without the contract in [reference requirements](sep_reference.md).

```text
[06:02:16.611] [BOOT_WRITE] QUICKCHECK ONLY; FILESYSTEM CLEAN
[06:02:18.448] [SEP_ROM] BOOT_TZ0: modeled D10 ROM handoff, sepOS not executing
[06:02:18.770] [SEP_ROM] START: modeled control transport only; sepOS not executing
[06:02:19.083] [SEP_ROM] L4 buffer PA=0x80e760000 bytes=131072
[06:02:19.083] [SEP_CTRL] Virtual transfer service active; no sepOS execution
[06:02:19.284] [SEP_CTRL] registered target=0x01 opcode=0x05
[06:02:19.285] [SEP_CTRL] registered target=0x01 opcode=0x03
[06:02:25.349] [BOOT_WRITE] QUICKCHECK ONLY; FILESYSTEM CLEAN
[06:02:41.013] [BOOT_WRITE] IN MKB_INIT
[06:02:41.432] [SEP_CTRL] registered target=0x12 opcode=0x04
[06:02:41.435] [SEP_CTRL] Security mode query: virtual SEP, no hardware capabilities
[06:02:41.436] [SEP_CTRL] registered target=0x12 opcode=0x02
[06:02:41.583] [SEP_CTRL] registered target=0x12 opcode=0x05
[06:02:41.584] [SEP_CTRL] registered target=0x12 opcode=0x03
[06:02:41.585] [SEP_CTRL] unsupported KeyStore #1 endpoint=0x12 sequence=0x01 selector=0x04 inputBytes=100 layout=valid
```

## Observed run

<!-- /coderabbit-ai-generated:v1 -->

Guest UART (relative to start 05:51:29 UTC): lines 288 and 295 reported clean filesystem checks. Lines 289–294 recorded the modeled ROM and transfer control startup. Line 296 entered MKB_INIT. Lines 297–301 registered the EP18 buffers and queried security mode. At +108 seconds the final line, 302, was:

    [SEP_CTRL] unsupported KeyStore #1 endpoint=0x12 sequence=0x01 selector=0x04 inputBytes=100 layout=valid

Exit 0 after the 115-second observation window (3,855,036,416 instructions). Boot objective unmet. The handler at core-vm/src/d10ap_machine.cpp:4883 only diagnoses the request; the mailbox does not queue a response. No subsequent SKS operation observed. Data-volume mount, launchd identity and SpringBoard are unconfirmed.