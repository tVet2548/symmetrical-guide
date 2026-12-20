<!-- coderabbit-ai-generated:v1 -->

# D10AP SEP code map

Paths relative to core-vm unless noted; initial inspection at 2344e24 with the previous turn’s parser patch.

- include/d10ap_sep_rom.h: write/read, command, registerTransfer, decodeKeyStoreHeader. TX 0x4010/14, RX 0x4038/3c. EP0 registers two 16 KiB pages for EP18. Snapshot holds page numbers.
- src/d10ap_machine.cpp:4839 dispatches MMIO under stateMutex_; :4883 checks the unsupported header, then include/d10ap_sep_keystore.h checks the selector 4 layout for bounded diagnostics. No service reply. IRQ sync at :1789.
- src/d10ap_machine.cpp:681 and :4356 load or provision sep-state/sep-key-v1.bin via include/virtual_sep_key.h:33 (urandom, private temporary file, fsync, linkat). Stop clears memory. Snapshot save :1016 and restore :1262 store mailbox state; :1285 reloads the key without creation or identity check.
- tests/d10ap_verify.cpp:6078 and tests/virtual_sep_key_verify.cpp cover mailbox and key storage. Repository tools/prepare_ipsw.py and tools/prepare_sep_overlay.py prepare the disk and optional firmware projection. No tracked full boot runner found. The prior scratch harness is absent in this sandbox.
- See [wire evidence](sep_0x12.md) and [research](sep_research.md).