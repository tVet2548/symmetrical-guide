<!-- coderabbit-ai-generated:v1 -->

# AppleSEPKeyStore reply semantics, 15G77

Use the kernel hash and unslid VA convention in [selector evidence](sep_0x12.md): add 0xfffffff000000000 to addresses below. These are client observations, not SEP-generated test vectors.

- 0x69569fc–6a6c: wait result 1 enters the timeout path. At strike counter 6 or higher, 0x6956a40 calls the panic routine (string at file 0x96bb98); otherwise it logs and checks for a response. Unexpected nonzero wake reason goes to 0x6956b74. This counter is not an SKS result.
- 0x6956a70–6a8c: byte 1 bit 7 clear or byte 2 differing from the transaction sequence returns to wait. Nonzero signed byte 3 returns via 0x6956be0 without decoding any output. With zero status, little-endian offset +4 (u16) and length +6 (u16) must sum to at most the registered capacity (0x6956a90–6ac8). Invalid range or negative codec return gives 0xe00002bc (0x6956bec and 0x6956b08).
- 0x696c76c–7ec: u32 context length N, padded to four bytes, copy at most 72. Let R = 4 + roundUp4(N). After context processing (0x696c7f4), codecs read a u32 result at R; the observed nonzero path rejects decoding (0x6962440–246c, 0x6962888–28b4, 0x6962a90–2abc). With N=72, R=76. **UNVERIFIED** whether the SEP actually returns N=72.
- State 4: zero result expects u32 at R+4 and u64 at R+8, consumed length R+16 (0x6962bb4–2bf8). Wrapper 0x695d9d4–9ec writes optional outputs only on success. 0x6954b90 skips event processing on failure. 0x69599a4 branches on zero to return a sign-extended scalar at 0x695c150, otherwise maps an error. 0x6959d04–0c selects zero or error; 0x695be34 branches on zero to 0x695be90. None of these branches establishes a missing-bag sentinel or directly invokes create.
- Create 1: zero result expects u32 at R+4 and total R+8 (0x6962578–258c). 0x6959708–9740 retries only if the **translated** result equals -1 and budget remains. 0x695bed0–dc copies the handle on zero. Translation at 0x695d4b4 maps raw -1 to 0xe00002bc, so this is not evidence to send -1.
- Selector 3: zero result expects u32 at R+4 and total R+8 (0x6962988–299c). Wrapper 0x695d8e4–8ec copies on zero. Caller 0x6959930–9944 sign extends the scalar slot and retains translated status. No wrapped blob output in these three success decoders. Load semantics and all server-side transitions remain **UNVERIFIED**.

## Host observation

Compile all VM and test translation units with -DIOSVM_TRACE_SEP_READS. The mailbox TX records the bounded output page and sequence. RX low consumption uses the latched high half for split reads. A matching successful transport envelope arms at most 32 offset/length events inside its output range until the next valid request or VM reset. Checked CPU data loads and fast TLB scalar and paired loads are instrumented; DMA, instruction fetch and page-table walks are outside scope. Offsets cannot reveal comparison operands or prove the meaning of a field. No reply means no watch activity.