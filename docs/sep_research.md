<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated:v1 -->

<!-- coderabbit-ai-generated-section:v1:5f66082c6e4bcf8d20239c7961aa7b9dce160bce27ba8219a01d412dbe79642a -->

# Public evidence for D10AP

## Reply follow-up

Rechecked the linked XNU, Security, ccwrap, RFC, Mandt and QEMU sources. [Security lines 52–60](https://github.com/apple-oss-distributions/Security/blob/db15acbe6a7f257a859ad9a3bb86097bfe0679d9/keychain/securityd/SecKeybagSupport.c#L52) uses 0 as the device keybag handle in one build configuration. This is not evidence that a zero handle signals absence. [Apple’s Canadian guide](https://support.apple.com/en-ca/guide/security/sec6483d5760/web) distinguishes user, backup and escrow bags; no 15G77 status mapping found. Original guide URLs returned 429, Wiki URLs 504 and search service 404 on retry. See [client branches](sep_reply_semantics.md).

<!-- /coderabbit-ai-generated:v1 -->

- [Mandt et al., Black Hat 2016](https://www.blackhat.com/docs/us-16/materials/us-16-Mandt-Demystifying-The-Secure-Enclave-Processor.pdf), slides 42–47 and 54: eight-byte mailbox and out-of-line buffers. Historical architecture only.
- [Apple keybags](https://support.apple.com/en-gb/guide/security/sec6483d5760/web) distinguishes user/device, backup and escrow bags and discusses effaceable storage and replay protection. [Protection classes](https://support.apple.com/guide/security/data-protection-classes-secb010e978a/web) describes class policy. Neither establishes 15G77 initial flags or persistent wire encoding.
- [XNU](https://raw.githubusercontent.com/apple-oss-distributions/xnu/xnu-4570.71.2/iokit/IOKit/AppleKeyStoreInterface.h) lines 36–58 describes kernel volume keys; [Security](https://raw.githubusercontent.com/apple-oss-distributions/Security/db15acbe6a7f257a859ad9a3bb86097bfe0679d9/keychain/securityd/SecKeybagSupport.c) lines 292 and 632–642 calls separate wrap, load and unlock APIs. A handle alone does not prove unlock. [Corecrypto ccwrap](https://raw.githubusercontent.com/apple/corecrypto/main/ccwrap/corecrypto/ccwrap.h) lines 47–94 and [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394.txt) describe AES wrapping. Use by selector 4 or direct wrapping under a virtual device key remains UNVERIFIED.
- [QEMU t8030](https://raw.githubusercontent.com/TrungNguyen1909/qemu-t8030/master/hw/arm/apple_sep.c) line 262 registers control only; [GPL v2](https://raw.githubusercontent.com/TrungNguyen1909/qemu-t8030/master/COPYING). [xnu-qemu-arm64 tree](https://api.github.com/repos/alephsecurity/xnu-qemu-arm64/git/trees/HEAD?recursive=1) had no apple_sep filename. No code imported.
- GitHub repository name searches for [MobileKeyBag](https://api.github.com/search/repositories?q=MobileKeyBag+in:name) and [libaks](https://api.github.com/search/repositories?q=libaks+in:name) found no matching implementation. Web search service returned 404. The iPhone Wiki requests returned HTTP 504: [wiki](https://www.theiphonewiki.com/wiki/Secure_Enclave), [bags](https://www.theiphonewiki.com/wiki/Keybag), [data](https://www.theiphonewiki.com/wiki/Data_Protection), [firmware](https://www.theiphonewiki.com/wiki/Firmware/iPhone/11.x). No conclusions drawn from unavailable sources.
