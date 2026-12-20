// Built-in fixture only. x8 is deliberately harmless even if the filter fails;
// the launcher still refuses to enter this code without an installed filter.
.text
.p2align 2
.global relict_guest_entry
.hidden relict_guest_entry
.type relict_guest_entry, %function
relict_guest_entry:
    stp x29, x30, [sp, #-16]!
    // Exercise the same Mach selectors seen during standalone dyld startup.
    // Unlike BSD, Mach preserves x1 and NZCV. Check both carry states.
    mov x1, #42
    cmp xzr, xzr
    mov x16, #-28
    bl relict_guest_svc
    b.ne .Lfailed
    b.cc .Lfailed
    cmp x0, #1
    b.ne .Lfailed
    cmp x1, #42
    b.ne .Lfailed
    cmp xzr, x1
    mov x16, #-26
    bl relict_guest_svc
    b.cs .Lfailed
    cmp x0, #2
    b.ne .Lfailed
    mov x16, #-27
    bl relict_guest_svc
    cmp x0, #2
    b.ls .Lfailed
    cmn w0, #1 // MACH_PORT_DEAD
    b.eq .Lfailed
    mov x1, x0
    mov x0, #1
    mov x16, #-18
    bl relict_guest_svc
    cbnz x0, .Lfailed
    mov x16, #-3
    bl relict_guest_svc
    mov x1, x0
    mov x16, #-3
    bl relict_guest_svc
    cmp x0, x1
    b.lo .Lfailed

    mov x16, #999
    bl relict_guest_svc
    b.cc .Lfailed
    cmp x0, #78
    b.ne .Lfailed

    mov x16, #4
    mov x0, #1
    mov x1, #-1
    mov x2, #1
    bl relict_guest_svc
    b.cc .Lfailed
    cmp x0, #14
    b.ne .Lfailed

    mov x16, #4
    mov x0, #1
    mov x1, #0x10000
    mov x2, #35
    bl relict_guest_svc
    b.cs .Lfailed
    cmp x0, #35
    b.ne .Lfailed

    mov x16, #1
    mov x0, #0
    bl relict_guest_svc
.Lfailed:
    mov x0, #1
    ldp x29, x30, [sp], #16
    ret
.size relict_guest_entry, .-relict_guest_entry

.type relict_guest_svc, %function
relict_guest_svc:
    stp x29, x30, [sp, #-64]!
    mrs x9, nzcv
    str x9, [sp, #48]
    stp x0, x1, [sp, #16]
    stp x2, x16, [sp, #32]
    mov x8, #172 // arm64 Linux getpid
    svc #0x80
.global relict_svc_resume
.hidden relict_svc_resume
relict_svc_resume:
    ldp x1, x2, [sp, #16]
    ldp x3, x0, [sp, #32]
    bl relict_complete_trap
    cmp x1, #4
    b.ne .Lbsd
    ldr x9, [sp, #48]
    ldr x1, [sp, #24]
    msr nzcv, x9
    b .Lresume
.Lbsd:
    cmp x1, #1 // carry set for BSD errno, cleared on success
.Lresume:
    ldp x29, x30, [sp], #64
    ret
.size relict_guest_svc, .-relict_guest_svc

.global relict_guest_crash
.hidden relict_guest_crash
.type relict_guest_crash, %function
relict_guest_crash:
    mov x9, #0
    str xzr, [x9]
    ret
.size relict_guest_crash, .-relict_guest_crash
.section .note.GNU-stack,"",%progbits
