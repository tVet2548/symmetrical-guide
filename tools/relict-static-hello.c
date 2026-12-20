// Freestanding Darwin entry point. x8 is a harmless Linux marker for Relict.
__attribute__((noreturn)) void start(void) {
    __asm__ volatile(
        "mov x0, #1\n"
        "adr x1, 1f\n"
        "mov x2, #(2f - 1f)\n"
        "mov x16, #4\n"
        "mov x8, #172\n"
        "svc #0x80\n"
        "b.cs 3f\n"
        "cmp x0, #(2f - 1f)\n"
        "b.ne 3f\n"
        "mov x0, #0\n"
        "b 4f\n"
        "3: mov x0, #1\n"
        "4: mov x16, #1\n"
        "mov x8, #172\n"
        "svc #0x80\n"
        "brk #0\n"
        "1: .ascii \"Hello from static Darwin ARM64!\\n\"\n"
        "2: .p2align 2\n");
    __builtin_unreachable();
}
