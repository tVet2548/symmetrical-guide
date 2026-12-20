<!-- coderabbit-ai-generated:v1 -->

# 15G77 display SIMD audit

Arm DDI 0487, A64 instruction descriptions, [FMLA (by element)](https://www.scs.stanford.edu/~zyedidia/arm64/fmla_advsimd_elt.html), [FMLS (by element)](https://www.scs.stanford.edu/~zyedidia/arm64/fmls_advsimd_elt.html), [FMUL (by element)](https://www.scs.stanford.edu/~zyedidia/arm64/fmul_advsimd_elt.html), scalar and vector single/double tables: bits 23:22 are 1:sz. For 0x4f8610a7 Q=1, U=0, size=10, L=H=M=0, opcode=0001: FMLA V7.4S,V5.4S,V6.S[0]. S uses H:L, D uses H and requires L=0 (vector D requires Q=1). M extends Rm. The former scalar test 0x5f4518a0 encoded size 01; D[1] requires 0x5fc518a0.

Scanned Mach-O __text (unslid VA / byte length):

- IOSurface 0x181fdac78 / 0x7054
- IOMobileFramebuffer 0x183efce90 / 0x6e8c
- QuartzCore 0x184f5e704 / 0x1bc08c
- Kernel IOSurface 0xfffffff0061cf000 / 0xf4f8
- Kernel IOMobileFramebuffer 0xfffffff006253000 / 0xec90

Deduplicate aligned words matching (word & 0x0e000000) == 0x0e000000. Disassemble via Capstone AArch64 and invoke stepInstructionSlow on each with a fresh zero CPU. Of 11,040 candidates, 574 were unrecognized by Capstone. After the vector fix, 61 recognized words failed: scalar indexed FMLA (30), FMUL (30), FMLS (1). After correcting the scalar size guard, all 10,466 recognized words dispatched. This tests acceptance, not arithmetic equivalence, reachability, dynamic order or SIMD loads/stores. Native tests exercise lane results separately.