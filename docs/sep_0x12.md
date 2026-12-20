<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:57093bdc56d52dacbff23ef181e08843b817a2b36c4c46dacde89f99af145440 -->

# SEP endpoint 0x12 evidence (D10AP, iOS 11.4.1 / 15G77)

A headless boot of the official 15G77 restore image, using the repository's opt-in SEP firmware overlay, reproduced the mailbox word `0x0064000000010412`. The guest did not reach SpringBoard in 105 seconds. The bundled kernel archive and the kernel extracted from the restore image both have SHA-256 `b2f3df0d485690f23e20bc1bd4e08723ae2c595763d485b886ff4a48e33ad60d`.

## Request

| Bytes | Meaning | Captured value |
|---|---|---|
| 0 | Endpoint | `0x12` |
| 1, bits 0–6 | SKS operation selector, in the mailbox tag byte | `0x04` |
| 1, bit 7 | Reply flag, clear for requests | 0 |
| 2 | Transaction sequence, in the mailbox opcode byte | `0x01` |
| 3–5 | Cleared by the AP request encoder | 0 |
| 6–7 | Input transfer length, little endian | 100 |

The guest driver at `0xfffffff0069567ac` looks up the codec by selector before constructing this header. The create-keybag path at `0xfffffff006959708` calls the wrapper at `0xfffffff00695d68c`, which selects `0x01` in byte 1. The captured request instead selects the state codec at `0xfffffff0069629e4`; its wrapper is at `0xfffffff00695d938`. For example, the volume keybag mapping path calls this wrapper indirectly and uses its returned flags to notify the guest whether the volume is locked.

The selector `0x04` codec writes a little-endian 32-bit context size of 72, then the context, a zero 32-bit result word, one 64-bit argument, two 32-bit arguments, and a 32-bit byte count followed by the optional data rounded up to a multiple of four bytes. The captured body matched this layout and had no trailing data. The VM logs only the result of structural validation; it does not log the context or any arguments.

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:f29d579716ad9a41e9a9ac743875c257b9c8c6bd1a2c697a5741db81bad68d9c -->

## Reply and remaining evidence

Addresses below subtract 0xfffffff000000000 from unslid VAs in the kernel above. AppleSEPKeyStore ID at file 0x1c6e69d. __PLK_TEXT_EXEC at 0x6130000 maps to file 0xc44000. Dispatch 0x6953c50–80 passes selector and object to 0x69567ac. Lookup 0x696c328 accepts indices below 74; entries at 0x773f340 have stride 64 and codec pointer +16.

- 0x696c724/730 reserve 76 bytes and emit 72 plus context; wrappers initialize result +76 to zero. Helpers 0x696c344/4dc transfer u32/u64; 0x696c394 transfers a u32 count then data padded to four bytes. Reply decoder 0x696c76c–7ec consumes declared padded context and copies at most 72 bytes. Processing at 0x696c7f4–910 remains opaque.
- Create (1): error string file 0x96c653, retry caller 0x69596ac–973c, wrapper 0x695d68c–730, codec 0x6962394. Request +80 u64, +88/+92 u32, +96 counted bytes. After reply context and zero result: u32 (0x6962578), exact consumption check 0x6962588. Caller sign extends handle at 0x695bed0–dc.
- Selector 3 (load candidate, **UNVERIFIED**): 0x695992c–9940 and 0x695d874–8f4. Codec 0x69627dc: +80 u64, +88 counted bytes (0x6962904/2924); u32 on success, exact consumption 0x6962988–299c. Caller sign extends scalar output.
- State (4): 0x6962a78–2b68 and 0x6962bb4–2bf8 give the same request shape as 1, then u32 and u64 on success. Volume path 0x6956428–444 tests bit zero of the u32. No wrapped key output observed here.
- 0x6956be0 returns nonzero signed status; codec failure becomes 0xe00002bc (0x6956b08–b10). Translation 0x695d4b4, table 0x5e58eb0 maps -11 to bad argument and -14 to not ready ([IOReturn.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/iokit/IOKit/IOReturn.h)). Actual SEP status for malformed or unknown requests is **UNVERIFIED**.
- Uninitialized → created → loaded → unlocked is **UNVERIFIED**. The AP does not establish this order, initial flags or key derivation. Prior boot first saw selector 4 with no trailing data. The client wait loop 0x69569d0–6a80 is the expected blocking point, not a sampled guest stack.

<!-- /coderabbit-ai-generated:v1 -->

The AP reply path at `0xfffffff006956a70` checks the reply flag and sequence. Byte 3 is a signed status. For a zero status, the little-endian words at bytes 4–5 and 6–7 select the offset and length in the registered output buffer. Selector `0x04` then decodes a context, a result word, and on success a 32-bit result field and a 64-bit result field. These observations describe what the AP checks; they do not establish what state the SEP must maintain or which values a real SEP returns in each case.

Apple's [XNU AppleKeyStoreInterface.h](https://github.com/apple-oss-distributions/xnu/blob/xnu-4570.71.2/iokit/IOKit/AppleKeyStoreInterface.h) defines kernel-facing structures. [QEMU's SEP protocol header](https://github.com/TrungNguyen1909/qemu-t8030/blob/fd4b0f790903044d90b8a35fcf03758401252063/include/hw/arm/apple_sep_protocol.h) corroborates the endpoint number and mailbox envelope; [the implementation](https://github.com/TrungNguyen1909/qemu-t8030/blob/fd4b0f790903044d90b8a35fcf03758401252063/hw/arm/apple_sep.c) only registers the control service. [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394) specifies key wrapping, with no AppleKeyStore keybag schema.

The emulator still queues no reply for unsupported SKS operations. Implementing storage initialization requires a reference trace or equivalent SEP-side evidence for keybag state, create and load, including success and error cases. The existing virtual key helper alone does not supply those semantics.


<!-- /coderabbit-ai-generated:v1 -->
