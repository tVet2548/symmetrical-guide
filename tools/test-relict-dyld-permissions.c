// Check actual Linux page protections without executing any guest code.
#define RELICT_PROBE_TEST_HELPERS
#define main relict_dyld_probe_main
#include "relict-dyld-probe.c"
#undef main

static void check_permissions(uintptr_t target, const char *expected) {
    FILE *maps = fopen("/proc/self/maps", "r");
    if (!maps) sysfail("open proc maps");
    char line[512], perms[5];
    uintptr_t start, end;
    while (fgets(line, sizeof(line), maps)) {
        if (sscanf(line, "%" SCNxPTR "-%" SCNxPTR " %4s", &start, &end, perms) != 3 ||
            target < start || target >= end)
            continue;
        fclose(maps);
        if (strcmp(perms, expected)) {
            fprintf(stderr, "FAIL: mapping at %#" PRIxPTR " is %s; expected %s\n",
                    target, perms, expected);
            exit(1);
        }
        return;
    }
    fclose(maps);
    fail("test mapping missing");
}

static void check_darwin_call_and_sysctl(const struct image *dyld,
                                         const struct image *cache,
                                         const struct image *launchd) {
    uint64_t args[8] = {10, 11, 12, 2, 14, 15, 16, 17};
    struct darwin_call c = decode_darwin_call((uint64_t)(int64_t)-28, args);
    if (c.kind != CALL_MACH || c.num != -28 || c.indirect) fail("task_self_trap decode");
    c = decode_darwin_call(UINT64_C(0xffffffe4), args);
    if (c.kind != CALL_MACH || c.num != -28) fail("unsigned 32-bit task_self_trap decode");
    const int32_t mach_traps[] = {-3, -4, -18, -26, -27, -28, -29, -89};
    for (size_t i = 0; i < sizeof(mach_traps) / sizeof(mach_traps[0]); ++i) {
        c = decode_darwin_call((uint64_t)(int64_t)mach_traps[i], args);
        if (c.kind != CALL_MACH || c.num != mach_traps[i]) fail("Mach trap decode");
    }
    c = decode_darwin_call(UINT64_C(0x80000000), args);
    if (c.kind != CALL_PLATFORM || c.num != 2 || c.args[0] != 10)
        fail("platform_syscall set_cthread decode");
    args[3] = 3;
    c = decode_darwin_call(UINT64_C(0x80000000), args);
    if (c.kind != CALL_PLATFORM || c.num != 3) fail("platform_syscall get_cthread decode");
    uint64_t bsd_args[8] = {274, 0x1111, 11, 0x2222, 0x3333, 0, 0, 99};
    c = decode_darwin_call(0, bsd_args);
    if (c.kind != CALL_BSD || !c.indirect || c.num != 274 ||
        c.args[0] != 0x1111 || c.args[1] != 11 || c.args[7] != 0)
        fail("indirect BSD syscall decode");
    c = decode_darwin_call(327, args);
    if (c.kind != CALL_BSD || c.indirect || c.num != 327) fail("direct BSD syscall decode");

    const struct sysctl_entry *e = sysctl_by_name("kern.osversion", 14);
    if (!e || strcmp(e->str_val, "15G77")) fail("kern.osversion lookup");
    e = sysctl_by_name("hw.model\0", 9);
    if (!e || strcmp(e->str_val, "D10AP")) fail("trailing NUL sysctl lookup");
    int oid[2] = {0, 0};
    if (sysctl_encode_oid(e, oid) != 2 || oid[0] != 6 || oid[1] != 2 ||
        sysctl_by_oid(oid, 2) != e)
        fail("classic OID round-trip");
    e = sysctl_by_name("kern.osproductversion", strlen("kern.osproductversion"));
    if (!e || strcmp(e->str_val, "11.4.1")) fail("kern.osproductversion lookup");
    if (sysctl_encode_oid(e, oid) != 1 || sysctl_by_oid(oid, 1) != e)
        fail("synthetic OID round-trip");
    e = sysctl_by_name("hw.pagesize", 11);
    if (!e || e->int_val != DARWIN_PAGE) fail("hw.pagesize lookup");
    e = sysctl_by_name("hw.memsize", 10);
    if (!e || e->int_val != INT64_C(2) * 1024 * 1024 * 1024) fail("hw.memsize lookup");
    if (sysctl_by_name("kern.nonexistent", 16) || sysctl_by_name("", 0))
        fail("unexpected unknown sysctl match");

    struct trace_options opts = {
        .stack_low = 0x7000000000ULL,
        .stack_high = 0x7000100000ULL,
        .cache = cache,
        .system_main = launchd,
    };
    if (!guest_range_ok(&opts, dyld, opts.stack_low, 4, true) ||
        guest_range_ok(&opts, dyld, opts.stack_high - 2, 4, true) ||
        guest_range_ok(&opts, dyld, opts.stack_low, 0, true))
        fail("stack range check");
    if (!guest_range_ok(&opts, dyld, cache->segments[0].va, 4, false) ||
        guest_range_ok(&opts, dyld, cache->segments[0].va, 4, true) ||
        !guest_range_ok(&opts, dyld, cache->segments[1].va, 8, true) ||
        !guest_range_ok(&opts, dyld, cache->segments[2].va, 4, false) ||
        guest_range_ok(&opts, dyld, cache->segments[2].va, 4, true) ||
        guest_range_ok(&opts, dyld, launchd->entry, 4, true) ||
        guest_range_ok(&opts, dyld, 0xdeadbeefULL, 4, false))
        fail("image range permission check");
    puts("PASS: darwin_call decode, sysctl lookup/OID encoding, and guest range guards");
}

static bool has_exit(const struct excl_plan *p, uintptr_t target) {
    for (unsigned i = 0; i < p->count; ++i)
        if (p->exits[i] == target) return true;
    return false;
}

static void check_exclusive_decoder(const struct image *cache) {
    uintptr_t base = cache->segments[0].va + 0x100;
    struct excl_plan plan;

    // 32-bit LDAXR / CBNZ +0x10 / STXR / CBNZ -0x0c
    const uint32_t seq32[] = {0x885ffc09, 0x35000089, 0x88097c08, 0x35ffffa9};
    if (!decode_exclusive_sequence(seq32, 4, base, cache, &plan) ||
        plan.count != 2 || plan.len_insns != 4 || !plan.has_retry ||
        !has_exit(&plan, base + 0x10) || !has_exit(&plan, base + 0x14))
        fail("seq32 exclusive decode");

    // 64-bit LDAXR / CBNZ +0x10 / STLXR / CBNZ -0x0c
    const uint32_t seq64[] = {0xc85fff49, 0xb5000089, 0xc809ff48, 0x35ffffa9};
    if (!decode_exclusive_sequence(seq64, 4, base, cache, &plan) ||
        plan.count != 2 || plan.len_insns != 4 || !plan.has_retry ||
        !has_exit(&plan, base + 0x10) || !has_exit(&plan, base + 0x14))
        fail("seq64 exclusive decode");

    // Release LDXR / STLXR / CBNZ -0x08
    const uint32_t rel[] = {0x885f7c01, 0x8809fc1f, 0x35ffffc9};
    if (!decode_exclusive_sequence(rel, 3, base, cache, &plan) ||
        plan.count != 1 || plan.len_insns != 3 || !plan.has_retry ||
        !has_exit(&plan, base + 0x0c))
        fail("release exclusive decode");

    // Byte LDXRB / STLXRB / CBNZ -0x08
    const uint32_t seqb[] = {0x085f7c09, 0x080afc08, 0x35ffffca};
    if (!decode_exclusive_sequence(seqb, 3, base, cache, &plan) ||
        plan.count != 1 || !has_exit(&plan, base + 0x0c))
        fail("byte exclusive decode");

    // CAS with CMP / B.NE early exit past loop end / DMB / STXR / CBNZ retry
    const uint32_t cas[] = {
        0x885ffc09, // ldaxr w9, [x0]
        0x6b01013f, // cmp w9, w1
        0x540000c1, // b.ne +0x18 (base + 0x20)
        0xd5033bbf, // dmb ish
        0x880a7c02, // stxr w10, w2, [x0]
        0x35ffff6a, // cbnz w10, -0x14 (base)
    };
    if (!decode_exclusive_sequence(cas, 6, base, cache, &plan) ||
        plan.count != 2 || plan.len_insns != 6 || !plan.has_retry ||
        !has_exit(&plan, base + 0x18) || !has_exit(&plan, base + 0x20))
        fail("cas exclusive decode");

    // Single-attempt exclusive helper stopping before RET
    const uint32_t weak[] = {
        0x885ffc09, // ldaxr w9, [x0]
        0x11000529, // add w9, w9, #1
        0x880afc09, // stlxr w10, w9, [x0]
        0x2a0a03e0, // mov w0, w10
        0xd65f03c0, // ret
    };
    if (!decode_exclusive_sequence(weak, 5, base, cache, &plan) ||
        plan.count != 1 || plan.len_insns != 4 || plan.has_retry ||
        !has_exit(&plan, base + 0x10))
        fail("single-attempt exclusive decode");

    // TBNZ early exit (+0x10 -> base + 0x14)
    const uint32_t tb[] = {0x885ffc09, 0x37000089, 0x88097c08, 0x35ffffa9};
    if (!decode_exclusive_sequence(tb, 4, base, cache, &plan) ||
        plan.count != 2 || !has_exit(&plan, base + 0x10) || !has_exit(&plan, base + 0x14))
        fail("tbnz exclusive decode");

    // Negative cases: LDAR, SVC, MRS TPIDRRO_EL0, BL, out-of-range exit, >4 exits
    const uint32_t ldar[] = {0x88dffc09, 0x88097c08, 0x35ffffc9};
    const uint32_t with_svc[] = {0x885ffc09, 0xd4001001, 0x88097c08, 0x35ffffa9};
    const uint32_t with_mrs[] = {0x885ffc09, 0xd53bd060, 0x88097c08, 0x35ffffa9};
    const uint32_t with_bl[] = {0x885ffc09, 0x94000004, 0x88097c08, 0x35ffffa9};
    const uint32_t too_many[] = {
        0x885ffc09, // 0
        0x35000109, // 4 -> +0x24
        0x35000129, // 8 -> +0x2c
        0x35000149, // c -> +0x34
        0x35000169, // 10 -> +0x3c
        0x88097c08, // 14
        0x35ffff49, // 18 -> 0, fallthrough +0x1c (5 total exits)
    };
    if (decode_exclusive_sequence(ldar, 3, base, cache, &plan) ||
        decode_exclusive_sequence(with_svc, 4, base, cache, &plan) ||
        decode_exclusive_sequence(with_mrs, 4, base, cache, &plan) ||
        decode_exclusive_sequence(with_bl, 4, base, cache, &plan) ||
        decode_exclusive_sequence_ex(too_many, 7, base, cache, 4, &plan))
        fail("exclusive decoder accepted unsafe sequence");

    // 5-exit sequence succeeds when >= 5 HW breakpoint slots are available.
    if (!decode_exclusive_sequence_ex(too_many, 7, base, cache, 6, &plan) || plan.count != 5)
        fail("5-exit exclusive sequence rejected with 6 HW breakpoints");

    // Exact live 15G77 cache+0xcd804 sequence (8 dumped words + cbnz w9, -0x20 retry).
    // Note: c85f7c09 is 64-bit ldxr x9, [x0]; b76002e9 is tbnz x9, #44; b7580349 is tbnz x9, #43.
    const uint32_t cd804[] = {
        0xc85f7c09, // +0x00: ldxr x9, [x0]
        0x360002c9, // +0x04: tbz  w9, #0, +0x5c
        0xeb08012a, // +0x08: subs x10, x9, x8
        0x540000e2, // +0x0c: b.hs +0x28 (exit or diamond arm)
        0xb76002e9, // +0x10: tbnz x9, #44, +0x6c
        0xb7580349, // +0x14: tbnz x9, #43, +0x7c
        0xb2550129, // +0x18: orr  x9, x9, #0x80000000000
        0xc8097c09, // +0x1c: stxr w9, x9, [x0]
        0x35ffff09, // +0x20: cbnz w9, -0x20 (retry to +0x00)
    };
    if (decode_exclusive_sequence_ex(cd804, 9, base, cache, 4, &plan))
        fail("cache+0xcd804 5-exit sequence should fail with only 4 HW breakpoints");
    if (!decode_exclusive_sequence_ex(cd804, 9, base, cache, 6, &plan) ||
        plan.count != 5 || plan.len_insns != 9 || !plan.has_retry ||
        !has_exit(&plan, base + 0x5c) || !has_exit(&plan, base + 0x28) ||
        !has_exit(&plan, base + 0x6c) || !has_exit(&plan, base + 0x7c) ||
        !has_exit(&plan, base + 0x24))
        fail("cache+0xcd804 live 5-exit decode failed");

    // Diamond CFG variant: b.hs +0x28 leads to a second STXR + CBNZ retry loop at +0x28.
    // The decoder MUST inline +0x28 (no breakpoint at +0x28) so the exclusive monitor survives!
    const uint32_t cd804_diamond[] = {
        0xc85f7c09, // +0x00: ldxr x9, [x0]
        0x360002c9, // +0x04: tbz  w9, #0, +0x5c
        0xeb08012a, // +0x08: subs x10, x9, x8
        0x540000e2, // +0x0c: b.hs +0x28
        0xb76002e9, // +0x10: tbnz x9, #44, +0x6c
        0xb7580349, // +0x14: tbnz x9, #43, +0x7c
        0xb2550129, // +0x18: orr  x9, x9, #0x80000000000
        0xc8097c09, // +0x1c: stxr w9, x9, [x0]
        0x35ffff09, // +0x20: cbnz w9, -0x20
        0xd65f03c0, // +0x24: ret (exit)
        0xc80a7c0a, // +0x28: stxr w10, x10, [x0]
        0x35fffeaa, // +0x2c: cbnz w10, -0x2c (retry to +0x00)
        0xd65f03c0, // +0x30: ret (exit)
    };
    if (!decode_exclusive_sequence_ex(cd804_diamond, 13, base, cache, 6, &plan) ||
        plan.inlined_arms != 1 || plan.count != 5 ||
        has_exit(&plan, base + 0x28) ||
        !has_exit(&plan, base + 0x5c) || !has_exit(&plan, base + 0x6c) ||
        !has_exit(&plan, base + 0x7c) || !has_exit(&plan, base + 0x24) ||
        !has_exit(&plan, base + 0x30))
        fail("cache+0xcd804 diamond STXR arm was not inlined cleanly");

    // Rejoin CFG variant: b.hs +0x28 computes value and branches back to +0x1c (main STXR).
    const uint32_t cd804_rejoin[] = {
        0xc85f7c09, // +0x00: ldxr x9, [x0]
        0x360002c9, // +0x04: tbz  w9, #0, +0x5c
        0xeb08012a, // +0x08: subs x10, x9, x8
        0x540000e2, // +0x0c: b.hs +0x28
        0xb76002e9, // +0x10: tbnz x9, #44, +0x6c
        0xb7580349, // +0x14: tbnz x9, #43, +0x7c
        0xb2550129, // +0x18: orr  x9, x9, #0x80000000000
        0xc8097c09, // +0x1c: stxr w9, x9, [x0]
        0x35ffff09, // +0x20: cbnz w9, -0x20
        0xd65f03c0, // +0x24: ret
        0xaa0a03e9, // +0x28: mov x9, x10
        0x17fffffc, // +0x2c: b -0x10 (+0x1c main STXR)
    };
    if (!decode_exclusive_sequence_ex(cd804_rejoin, 12, base, cache, 6, &plan) ||
        plan.inlined_arms != 1 || plan.count != 4 ||
        has_exit(&plan, base + 0x28) ||
        !has_exit(&plan, base + 0x5c) || !has_exit(&plan, base + 0x6c) ||
        !has_exit(&plan, base + 0x7c) || !has_exit(&plan, base + 0x24))
        fail("cache+0xcd804 rejoin STXR arm was not inlined cleanly");

    // Exact live 15G77 cache+0x7f30fc..0x7f314c rotated LDXR..STXR loop.
    // Initial entry (+0x00) has a CLREX exit stub (+0x14..+0x18) before the shared
    // STXR (+0x20), and the retry LDXR (+0x28) branches backward to STXR and CLREX.
    const uint32_t f30fc[] = {
        0xc85f7d21, // +0x00 (0x7f30fc): ldxr x1, [x9]
        0x925af42a, // +0x04 (0x7f3100): and  x10, x1, #mask
        0xaa08014a, // +0x08 (0x7f3104): orr  x10, x10, x8
        0xeb0a003f, // +0x0c (0x7f3108): cmp  x1, x10
        0x54000061, // +0x10 (0x7f310c): b.ne +0x1c
        0xd5033f5f, // +0x14 (0x7f3110): clrex
        0x1400000b, // +0x18 (0x7f3114): b    +0x44
        0xaa0a03e1, // +0x1c (0x7f3118): mov  x1, x10
        0xc80a7d21, // +0x20 (0x7f311c): stxr w10, x1, [x9]
        0x3400010a, // +0x24 (0x7f3120): cbz  w10, +0x44
        0xc85f7d2a, // +0x28 (0x7f3124): ldxr x10, [x9]
        0x925af54b, // +0x2c (0x7f3128): and  x11, x10, #mask
        0xaa080161, // +0x30 (0x7f312c): orr  x1, x11, x8
        0xeb01015f, // +0x34 (0x7f3130): cmp  x10, x1
        0x54ffff41, // +0x38 (0x7f3134): b.ne +0x20
        0xaa0a03e1, // +0x3c (0x7f3138): mov  x1, x10
        0x17fffff5, // +0x40 (0x7f313c): b    +0x14
        0xb7280108, // +0x44 (0x7f3140): tbnz x8, #37, +0x64
        0xd53bd068, // +0x48 (0x7f3144): mrs  x8, TPIDRRO_EL0
        0x927df108, // +0x4c (0x7f3148): and  x8, x8, #-8
        0xf9406d08, // +0x50 (0x7f314c): ldr  x8, [x8, #0xd8]
    };
    if (!decode_exclusive_sequence_window(f30fc, sizeof(f30fc) / 4, base, base, cache, 6, &plan) ||
        plan.count != 1 || !plan.has_retry || !has_exit(&plan, base + 0x44))
        fail("cache+0x7f30fc rotated exclusive loop failed from initial entry");
    if (!decode_exclusive_sequence_window(f30fc, sizeof(f30fc) / 4, base, base + 0x28, cache, 6, &plan) ||
        plan.count != 1 || !plan.has_retry || !has_exit(&plan, base + 0x44))
        fail("cache+0x7f3124 rotated exclusive loop failed from retry entry");

    // Unrelated consecutive LDXR..STXR after CLREX exit must NOT merge into the first loop.
    const uint32_t split_two[] = {
        0xc85f7d21, // +0x00: ldxr x1, [x9]
        0xeb0a003f, // +0x04: cmp  x1, x10
        0x54000061, // +0x08: b.ne +0x14
        0xd5033f5f, // +0x0c: clrex
        0x14000004, // +0x10: b    +0x20 (second unrelated LDXR)
        0xc80a7d21, // +0x14: stxr w10, x1, [x9]
        0x3400004a, // +0x18: cbz  w10, +0x20
        0x17fffff9, // +0x1c: b    +0x00
        0xc85f7c02, // +0x20: ldxr x2, [x0]
        0xc80b7c02, // +0x24: stxr w11, x2, [x0]
        0x35ffffcb, // +0x28: cbnz w11, +0x20
        0xd65f03c0, // +0x2c: ret
    };
    if (!decode_exclusive_sequence_window(split_two, sizeof(split_two) / 4, base, base, cache, 6, &plan) ||
        plan.count != 1 || !has_exit(&plan, base + 0x20))
        fail("unrelated second LDXR was merged into first rotated loop");

    // Exact live 15G77 cache+0x7ed660..0x7ed680 split pre-entry LDXR loop:
    // +0x08 jumps over retry LDXR (+0x0c) into body (+0x10); cbnz (+0x1c) retries to +0x0c.
    const uint32_t ed660[] = {
        0xc85f7d09, // +0x00 (0x7ed660): ldxr x9, [x8]
        0xb24603ea, // +0x04 (0x7ed664): orr  x10, xzr, ...
        0x14000002, // +0x08 (0x7ed668): b    +0x10
        0xc85f7d09, // +0x0c (0x7ed66c): ldxr x9, [x8] (retry head)
        0xab0a012b, // +0x10 (0x7ed670): adds x11, x9, x10
        0x540001e2, // +0x14 (0x7ed674): b.hs +0x50 (overflow exit)
        0xc80c7d0b, // +0x18 (0x7ed678): stxr w12, x11, [x8]
        0x35ffff8c, // +0x1c (0x7ed67c): cbnz w12, +0x0c
        0xd65f03c0, // +0x20 (0x7ed680): ret (success exit)
    };
    if (!decode_exclusive_sequence_window(ed660, sizeof(ed660) / 4, base, base, cache, 6, &plan) ||
        plan.count != 2 || !plan.has_retry ||
        !has_exit(&plan, base + 0x20) || !has_exit(&plan, base + 0x50))
        fail("cache+0x7ed660 split pre-entry retry LDXR loop failed");

    // Live 15G77 cache+0x7f2094..0x7f2104 28-insn multi-branch libdispatch loop
    // (real dumped prefix 0x7f2094..0x7f20d0 + diamond STXR tail + real 0x7f2100 cbnz).
    const uint32_t f2094[] = {
        0xc85f7d8e, // +0x00 (0x7f2094): ldxr x14, [x12]
        0x926009cf, // +0x04
        0xeb0d01ff, // +0x08
        0x925df1cf, // +0x0c
        0xaa0d01ef, // +0x10
        0xd341fdf0, // +0x14
        0x925d0210, // +0x18
        0xaa0f020f, // +0x1c
        0x9a8f21c1, // +0x20
        0x9100056f, // +0x24
        0xea0f01df, // +0x28
        0x54000141, // +0x2c (0x7f20c0): b.ne +0x54 (0x7f20e8)
        0xeb09007f, // +0x30
        0x540000a0, // +0x34 (0x7f20c8): b.eq +0x48 (0x7f20dc)
        0x710011df, // +0x38
        0x54000063, // +0x3c (0x7f20d0): b.lo +0x48 (0x7f20dc)
        0xd503201f, // +0x40: nop
        0xd503201f, // +0x44: nop
        0xd503201f, // +0x48 (0x7f20dc): nop (diamond merge, 8 insns before stxr)
        0xd503201f, // +0x4c: nop
        0xd503201f, // +0x50: nop
        0xd503201f, // +0x54 (0x7f20e8): nop (b.ne merge)
        0xd503201f, // +0x58: nop
        0xd503201f, // +0x5c: nop
        0xd503201f, // +0x60: nop
        0xd503201f, // +0x64: nop
        0xc80f7d81, // +0x68 (0x7f20fc): stxr w15, x1, [x12]
        0x35fffcaf, // +0x6c (0x7f2100): cbnz w15, -0x6c (0x7f2094)
        0xca0e0029, // +0x70 (0x7f2104): eor x9, x1, x14 (exit)
    };
    if (!decode_exclusive_sequence_window(f2094, sizeof(f2094) / 4, base, base, cache, 6, &plan) ||
        plan.count != 1 || !plan.has_retry || !has_exit(&plan, base + 0x70))
        fail("cache+0x7f2094 28-insn multi-branch libdispatch loop failed");

    // 40-instruction CFG exclusive loop (exceeds old MAX_EXCL_CFG_INSNS=32).
    uint32_t long_excl[41];
    long_excl[0] = 0xc85f7d8e; // ldxr x14, [x12]
    for (unsigned i = 1; i < 38; ++i) long_excl[i] = 0xd503201f; // nop
    long_excl[38] = 0xc80f7d81; // stxr w15, x1, [x12]
    long_excl[39] = 0x35fffb2f; // cbnz w15, -0x9c (+0x00)
    long_excl[40] = 0xd65f03c0; // ret (exit at +0xa0)
    if (!decode_exclusive_sequence_window(long_excl, 41, base, base, cache, 6, &plan) ||
        plan.count != 1 || !plan.has_retry || !has_exit(&plan, base + 0xa0))
        fail("40-insn exclusive CFG loop failed");

    // Unconditional forward branch skipping over STXR to a tail check that
    // jumps back to STXR (mirrors cache+0x813464..0x8134cc pattern).
    const uint32_t skip_to_tail[] = {
        0xc85f7d4b, // +0x00: ldxr x11, [x10]
        0x14000003, // +0x04: b    +0x10 (tail check)
        0xc80e7d4b, // +0x08: stxr w14, x11, [x10]
        0x35ffffae, // +0x0c: cbnz w14, +0x00 (retry)
        0x3400004b, // +0x10: cbz  w11, +0x18 (exit)
        0x17fffffd, // +0x14: b    +0x08 (back to stxr)
        0xd65f03c0, // +0x18: ret (exit)
    };
    if (!decode_exclusive_sequence_window(skip_to_tail, sizeof(skip_to_tail) / 4, base, base, cache, 6, &plan) ||
        plan.count != 1 || !plan.has_retry || !has_exit(&plan, base + 0x18))
        fail("cache+0x813464 skip-to-tail exclusive loop failed");

    // Window with LDXR + CLREX but NO STXR must be rejected.
    const uint32_t no_stxr_cfg[] = {
        0xc85f7d21, // +0x00: ldxr x1, [x9]
        0xd5033f5f, // +0x04: clrex
        0x14000001, // +0x08: b    +0x0c
        0xd65f03c0, // +0x0c: ret
    };
    if (decode_exclusive_sequence_window(no_stxr_cfg, sizeof(no_stxr_cfg) / 4, base, base, cache, 6, &plan))
        fail("CFG exclusive decoder accepted LDXR..CLREX without STXR");

    const uint32_t oob[] = {0x885ffc09, 0x3507ffa9, 0x88097c08, 0x35ffffa9};
    if (decode_exclusive_sequence(oob, 4, base, cache, &plan))
        fail("exclusive decoder accepted out-of-image exit");

    puts("PASS: exclusive sequence decoder (loops, diamond STXR/rejoin, rotated CFG, cache+0xcd804, cache+0x7f30fc, cache+0x7f2094, cache+0x7ed660, cache+0x813464, CLREX/DMB/TBNZ, rejections)");
}

static bool test_local_zero(void *ctx, uintptr_t addr, size_t len) {
    unsigned *calls = (unsigned *)ctx;
    ++(*calls);
    memset((void *)addr, 0, len);
    return true;
}

static void check_guest_vm(const struct image *dyld) {
    // Verify Mach VM trap selector decoding (signed and unsigned 32-bit).
    uint64_t args[8] = {1, 0, 0x8000, 0, 0x49000001, 3, 0, 0};
    const int32_t vm_traps[] = {-10, -12, -14, -15};
    for (size_t i = 0; i < sizeof(vm_traps) / sizeof(vm_traps[0]); ++i) {
        struct darwin_call c = decode_darwin_call((uint64_t)(int64_t)vm_traps[i], args);
        if (c.kind != CALL_MACH || c.num != vm_traps[i]) fail("VM Mach trap signed decode");
        c = decode_darwin_call((uint32_t)vm_traps[i], args);
        if (c.kind != CALL_MACH || c.num != vm_traps[i]) fail("VM Mach trap unsigned decode");
    }

    // Reserve a real 2 MiB host rw-p test arena (mirrors the 64 MiB runtime arena).
    const size_t arena_size = 2u * 1024u * 1024u;
    void *raw = mmap(NULL, arena_size + DARWIN_PAGE, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (raw == MAP_FAILED) sysfail("reserve test VM arena");
    uintptr_t aligned = ((uintptr_t)raw + DARWIN_PAGE - 1) & ~(uintptr_t)(DARWIN_PAGE - 1);
    struct guest_vm_arena vm;
    guest_vm_init(&vm, aligned, arena_size);
    struct trace_options opts = {.vm = &vm};
    unsigned zero_calls = 0;

    // Replay the exact live 15G77 libSystem mach_vm_map(-15) call parameters.
    uint64_t addr = 0;
    if (guest_vm_map(&vm, &addr, 0x8000, 0, 0x49000001, DARWIN_VM_PROT_DEFAULT,
                     test_local_zero, &zero_calls) != DARWIN_KERN_SUCCESS ||
        addr != vm.base || vm.total_bytes != 0x8000 || vm.count != 1 ||
        vm.regions[0].tag != 0x49 || zero_calls != 0)
        fail("live-replay mach_vm_map(-15) failed");
    if (!guest_range_ok(&opts, dyld, addr, 0x8000, true) ||
        !guest_range_ok(&opts, dyld, addr, 0x8000, false) ||
        guest_range_ok(&opts, dyld, addr + 0x8000, 4, false))
        fail("allocated VM range check mismatch");

    // Non-exec enforcement, zero-size no-op, and bad mask rejection.
    uint64_t bad = 0x12340000;
    if (guest_vm_map(&vm, &bad, 0x4000, 0, DARWIN_VM_FLAGS_ANYWHERE,
                     DARWIN_VM_PROT_READ | DARWIN_VM_PROT_EXECUTE,
                     test_local_zero, &zero_calls) != DARWIN_KERN_PROTECTION_FAILURE ||
        guest_vm_map(&vm, &bad, 0, 0, DARWIN_VM_FLAGS_ANYWHERE,
                     DARWIN_VM_PROT_DEFAULT, test_local_zero, &zero_calls) != DARWIN_KERN_SUCCESS ||
        bad != 0x12340000 ||
        guest_vm_map(&vm, &bad, 0x4000, 0x50000, DARWIN_VM_FLAGS_ANYWHERE,
                     DARWIN_VM_PROT_DEFAULT, test_local_zero, &zero_calls) != DARWIN_KERN_INVALID_ARGUMENT)
        fail("mach_vm_map validation checks failed");

    // Fixed overlapping, fixed out-of-bounds, and cap exhaustion rejections.
    uint64_t fixed = vm.base;
    if (guest_vm_map(&vm, &fixed, 0x4000, 0, DARWIN_VM_FLAGS_FIXED,
                     DARWIN_VM_PROT_DEFAULT, test_local_zero, &zero_calls) != DARWIN_KERN_NO_SPACE)
        fail("fixed overlapping mach_vm_map not rejected with KERN_NO_SPACE");
    fixed = vm.base - DARWIN_PAGE;
    if (guest_vm_map(&vm, &fixed, 0x4000, 0, DARWIN_VM_FLAGS_FIXED,
                     DARWIN_VM_PROT_DEFAULT, test_local_zero, &zero_calls) != DARWIN_KERN_INVALID_ADDRESS)
        fail("fixed out-of-bounds mach_vm_map not rejected with KERN_INVALID_ADDRESS");
    fixed = 0;
    if (guest_vm_map(&vm, &fixed, arena_size, 0, DARWIN_VM_FLAGS_ANYWHERE,
                     DARWIN_VM_PROT_DEFAULT, test_local_zero, &zero_calls) != DARWIN_KERN_NO_SPACE)
        fail("arena-cap mach_vm_map not rejected with KERN_NO_SPACE");

    // Aligned ANYWHERE allocation (1 MiB mask).
    uint64_t aligned_alloc = 0;
    uintptr_t expect_aligned = ((vm.base + 0x8000) + 0xfffffu) & ~(uintptr_t)0xfffffu;
    if (guest_vm_map(&vm, &aligned_alloc, 0x10000, 0xfffff, DARWIN_VM_FLAGS_ANYWHERE,
                     DARWIN_VM_PROT_DEFAULT, test_local_zero, &zero_calls) != DARWIN_KERN_SUCCESS ||
        (aligned_alloc & 0xfffff) != 0 || aligned_alloc != expect_aligned)
        fail("1 MiB aligned mach_vm_map failed");

    // Dirty bytes and verify zero-on-reuse after mach_vm_deallocate(-12).
    memset((void *)addr, 0xAA, 0x8000);
    if (guest_vm_deallocate(&vm, addr, 0x8000) != DARWIN_KERN_SUCCESS ||
        guest_range_ok(&opts, dyld, addr, 4, false))
        fail("full mach_vm_deallocate failed");
    uint64_t reused = 0;
    if (guest_vm_map(&vm, &reused, 0x4000, 0, DARWIN_VM_FLAGS_ANYWHERE,
                     DARWIN_VM_PROT_DEFAULT, test_local_zero, &zero_calls) != DARWIN_KERN_SUCCESS ||
        reused != addr || zero_calls != 1)
        fail("zero-on-reuse reallocation failed");
    for (size_t i = 0; i < 0x4000; ++i)
        if (((const uint8_t *)reused)[i] != 0) fail("reused VM page was not zeroed");

    // Out-of-bounds deallocate rejection.
    if (guest_vm_deallocate(&vm, vm.end, 0x4000) != DARWIN_KERN_INVALID_ADDRESS)
        fail("out-of-bounds mach_vm_deallocate not rejected");

    // Middle-split deallocate (libmalloc alignment trim pattern) + left/right trim.
    if (guest_vm_deallocate(&vm, aligned_alloc + 0x4000, 0x4000) != DARWIN_KERN_SUCCESS ||
        !guest_range_ok(&opts, dyld, aligned_alloc, 0x4000, true) ||
        guest_range_ok(&opts, dyld, aligned_alloc + 0x4000, 4, false) ||
        !guest_range_ok(&opts, dyld, aligned_alloc + 0x8000, 0x8000, true))
        fail("middle-split mach_vm_deallocate failed");
    if (guest_vm_deallocate(&vm, aligned_alloc + 0xc000, 0x4000) != DARWIN_KERN_SUCCESS ||
        guest_range_ok(&opts, dyld, aligned_alloc + 0xc000, 4, false) ||
        !guest_range_ok(&opts, dyld, aligned_alloc + 0x8000, 0x4000, true))
        fail("right-trim mach_vm_deallocate failed");

    // mach_vm_protect(-14): RO downgrade, NONE guard, RW upgrade, EXEC refusal, max_prot lock.
    if (guest_vm_protect(&vm, reused, 0x4000, false, DARWIN_VM_PROT_READ) != DARWIN_KERN_SUCCESS ||
        !guest_range_ok(&opts, dyld, reused, 0x4000, false) ||
        guest_range_ok(&opts, dyld, reused, 4, true))
        fail("mach_vm_protect RO downgrade failed");
    if (guest_vm_protect(&vm, reused, 0x4000, false, DARWIN_VM_PROT_NONE) != DARWIN_KERN_SUCCESS ||
        guest_range_ok(&opts, dyld, reused, 4, false))
        fail("mach_vm_protect NONE guard failed");
    if (guest_vm_protect(&vm, reused, 0x4000, false, DARWIN_VM_PROT_DEFAULT | DARWIN_VM_PROT_COPY) != DARWIN_KERN_SUCCESS ||
        !guest_range_ok(&opts, dyld, reused, 0x4000, true))
        fail("mach_vm_protect RW restore failed");
    if (guest_vm_protect(&vm, reused, 0x4000, false, DARWIN_VM_PROT_READ | DARWIN_VM_PROT_EXECUTE) != DARWIN_KERN_PROTECTION_FAILURE)
        fail("mach_vm_protect EXEC not rejected");
    if (guest_vm_protect(&vm, reused, 0x4000, true, DARWIN_VM_PROT_READ) != DARWIN_KERN_SUCCESS ||
        guest_vm_protect(&vm, reused, 0x4000, false, DARWIN_VM_PROT_DEFAULT) != DARWIN_KERN_PROTECTION_FAILURE)
        fail("mach_vm_protect set_maximum ceiling failed");
    if (guest_vm_protect(&vm, aligned_alloc + 0x4000, 0x4000, false, DARWIN_VM_PROT_READ) != DARWIN_KERN_INVALID_ADDRESS)
        fail("mach_vm_protect on unmapped hole not rejected");

    // Verify new A10/XNU 4570 sysctl entries.
    if (!sysctl_by_name("hw.cputype", strlen("hw.cputype")) ||
        sysctl_by_name("hw.cputype", strlen("hw.cputype"))->int_val != 0x0100000c ||
        !sysctl_by_name("vm.pagesize", strlen("vm.pagesize")) ||
        sysctl_by_name("vm.pagesize", strlen("vm.pagesize"))->int_val != DARWIN_PAGE ||
        !sysctl_by_name("hw.l1dcachesize", strlen("hw.l1dcachesize")) ||
        sysctl_by_name("hw.l1dcachesize", strlen("hw.l1dcachesize"))->int_val != 65536)
        fail("new A10 sysctl entries mismatch");

    munmap(raw, arena_size + DARWIN_PAGE);
    puts("PASS: guest Mach VM arena (map/alloc/dealloc/split/protect/zero-on-reuse/caps/EXEC refusal)");
}

struct test_port_state {
    uint32_t next;
    uint32_t host_port;
    uint32_t reply_port;
};

static uint32_t test_alloc_port(void *ctx) {
    return ((struct test_port_state *)ctx)->next++;
}

static bool test_valid_port(void *ctx, uint32_t name) {
    const struct test_port_state *p = (const struct test_port_state *)ctx;
    return name == TASK_PORT || name == p->reply_port || name == p->host_port ||
           (name > TASK_PORT && name < p->next);
}

static void check_mig_server(void) {
    // Verify fast-path port/msg/semaphore trap selector decoding.
    uint64_t args[8] = {0};
    const int32_t ipc_traps[] = {-16, -17, -19, -21, -24, -31, -32, -36, -37};
    for (size_t i = 0; i < sizeof(ipc_traps) / sizeof(ipc_traps[0]); ++i) {
        struct darwin_call c = decode_darwin_call((uint64_t)(int64_t)ipc_traps[i], args);
        if (c.kind != CALL_MACH || c.num != ipc_traps[i]) fail("IPC Mach trap decode");
    }

    struct guest_vm_arena vm;
    guest_vm_init(&vm, 0x100000000, 64 * 1024 * 1024);
    vm.total_bytes = 2 * DARWIN_PAGE;

    struct test_port_state pstate = {.next = 7, .host_port = 5, .reply_port = 6};
    uint32_t cal_port = 0, sys_port = 0, thread_refs = 2;
    struct guest_mig_state mig_state = {0};
    struct guest_mig_env env = {
        .host_port = 5,
        .thread_port = 3,
        .calendar_clock_port = &cal_port,
        .system_clock_port = &sys_port,
        .thread_send_refs = &thread_refs,
        .state = &mig_state,
        .alloc_port = test_alloc_port,
        .valid_port = test_valid_port,
        .port_ctx = &pstate,
        .vm = &vm,
        .rt_sec = 1700000000,
        .rt_nsec = 123456,
        .mono_sec = 42,
        .mono_nsec = 999,
    };

    uint8_t req[64], rep[DARWIN_MIG_MAX_MSG];
    size_t rep_len = 0;
    uint32_t msgh_id = 0;
    int32_t kr = 0;
    const char *op = NULL;

    // 1. Live trace replay: host_info(HOST_BASIC_INFO), send_size=40, rcv_size=320,
    //    rcv_name=6, msgh_size=0 in header (mirrors libSystem_initializer).
    memset(req, 0, sizeof(req));
    mig_put_header(req, 0x1513, 0, 6, MIG_HOST_INFO);
    mig_put_u32(req + 8, 5); // remote = host_port
    mig_put_ndr(req + 24);
    mig_put_u32(req + 32, DARWIN_HOST_BASIC_INFO);
    mig_put_u32(req + 36, 12);
    if (!dispatch_mig_message(&env, req, 40, 6, rep, 320, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_KERN_SUCCESS || msgh_id != 200 || rep_len != 88 ||
        mig_get_u32(rep + 4) != 88 || mig_get_u32(rep + 12) != 6 ||
        mig_get_u32(rep + 20) != 300 || mig_get_u32(rep + 32) != 0 ||
        mig_get_u32(rep + 36) != 12 || mig_get_u32(rep + 40) != 1 ||
        mig_get_u32(rep + 52) != DARWIN_CPU_TYPE_ARM64 ||
        mig_get_u32(rep + 92) != 8 /* trailer_size */)
        fail("host_info HOST_BASIC_INFO replay failed");

    // 2. HOST_PRIORITY_INFO, HOST_SCHED_INFO, HOST_CAN_HAS_DEBUGGER, HOST_PREFERRED_USER_ARCH.
    mig_put_u32(req + 32, DARWIN_HOST_PRIORITY_INFO);
    mig_put_u32(req + 36, 8);
    if (!dispatch_mig_message(&env, req, 40, 6, rep, 320, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 8 || mig_get_u32(rep + 52) != 31 ||
        mig_get_u32(rep + 68) != 79)
        fail("host_info HOST_PRIORITY_INFO failed");

    mig_put_u32(req + 32, DARWIN_HOST_SCHED_INFO);
    mig_put_u32(req + 36, 2);
    if (!dispatch_mig_message(&env, req, 40, 6, rep, 320, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 40) != 1 || mig_get_u32(rep + 44) != 10)
        fail("host_info HOST_SCHED_INFO failed");

    // Too-small outCnt -> MIG_ARRAY_TOO_LARGE; unknown flavor -> KERN_INVALID_ARGUMENT.
    mig_put_u32(req + 32, DARWIN_HOST_BASIC_INFO);
    mig_put_u32(req + 36, 4);
    if (!dispatch_mig_message(&env, req, 40, 6, rep, 320, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_MIG_ARRAY_TOO_LARGE || mig_get_u32(rep + 32) != (uint32_t)DARWIN_MIG_ARRAY_TOO_LARGE)
        fail("host_info MIG_ARRAY_TOO_LARGE check failed");
    mig_put_u32(req + 32, 999);
    mig_put_u32(req + 36, 12);
    if (!dispatch_mig_message(&env, req, 40, 6, rep, 320, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_KERN_INVALID_ARGUMENT)
        fail("host_info unknown flavor check failed");

    // 3. host_kernel_version (201) & host_page_size (202).
    mig_put_header(req, 0x1513, 32, 6, MIG_HOST_KERNEL_VERSION);
    mig_put_u32(req + 8, 5);
    if (!dispatch_mig_message(&env, req, 32, 6, rep, 600, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || rep_len != 548 || strncmp((const char *)(rep + 36), "Darwin Kernel Version 17.7.0", 28) != 0)
        fail("host_kernel_version failed");

    mig_put_header(req, 0x1513, 32, 6, MIG_HOST_PAGE_SIZE);
    mig_put_u32(req + 8, 5);
    uint64_t ps = 0;
    if (!dispatch_mig_message(&env, req, 32, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || rep_len != 48)
        fail("host_page_size failed");
    memcpy(&ps, rep + 40, sizeof(ps));
    if (ps != DARWIN_PAGE) fail("host_page_size value mismatch");

    // 4. host_get_clock_service (206) for SYSTEM_CLOCK (0) and CALENDAR_CLOCK (1) + clock_get_time (1000).
    mig_put_header(req, 0x1513, 36, 6, MIG_HOST_GET_CLOCK_SERVICE);
    mig_put_u32(req + 8, 5);
    mig_put_u32(req + 32, DARWIN_SYSTEM_CLOCK);
    if (!dispatch_mig_message(&env, req, 36, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || !(mig_get_u32(rep) & DARWIN_MACH_MSGH_BITS_COMPLEX) ||
        mig_get_u32(rep + 24) != 1 || mig_get_u32(rep + 28) != 7 || sys_port != 7 ||
        rep[38] != DARWIN_MACH_MSG_TYPE_MOVE_SEND || rep[39] != DARWIN_MACH_MSG_PORT_DESCRIPTOR)
        fail("host_get_clock_service SYSTEM_CLOCK failed");

    mig_put_u32(req + 32, DARWIN_CALENDAR_CLOCK);
    if (!dispatch_mig_message(&env, req, 36, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || cal_port != 8 || mig_get_u32(rep + 28) != 8)
        fail("host_get_clock_service CALENDAR_CLOCK failed");

    // Verify repeat call reuses cached clock port.
    if (!dispatch_mig_message(&env, req, 36, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        mig_get_u32(rep + 28) != 8 || pstate.next != 9)
        fail("host_get_clock_service did not reuse clock port");

    // Verify clock_get_time returns monotonic for SYSTEM_CLOCK and realtime for CALENDAR_CLOCK.
    mig_put_header(req, 0x1513, 32, 6, MIG_CLOCK_GET_TIME);
    mig_put_u32(req + 8, sys_port);
    if (!dispatch_mig_message(&env, req, 32, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 42 || mig_get_u32(rep + 40) != 999)
        fail("clock_get_time SYSTEM_CLOCK failed");
    mig_put_u32(req + 8, cal_port);
    if (!dispatch_mig_message(&env, req, 32, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 1700000000 || mig_get_u32(rep + 40) != 123456)
        fail("clock_get_time CALENDAR_CLOCK failed");

    // 5. host_statistics64 (219) reflects active VM arena pages.
    mig_put_header(req, 0x1513, 40, 6, MIG_HOST_STATISTICS64);
    mig_put_u32(req + 8, 5);
    mig_put_u32(req + 32, DARWIN_HOST_VM_INFO64);
    mig_put_u32(req + 36, 38);
    uint32_t total_pages = (uint32_t)(DARWIN_D10AP_MEM_BYTES / DARWIN_PAGE);
    if (!dispatch_mig_message(&env, req, 40, 6, rep, 320, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 38 ||
        mig_get_u32(rep + 40) != total_pages - 2 || mig_get_u32(rep + 44) != 2)
        fail("host_statistics64 HOST_VM_INFO64 failed");

    // 6. mach_port_allocate (3204), mach_port_mod_refs (3208), mach_port_deallocate (3206).
    mig_put_header(req, 0x1513, 36, 6, MIG_MACH_PORT_ALLOCATE);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 32, 1); // MACH_PORT_RIGHT_RECEIVE
    if (!dispatch_mig_message(&env, req, 36, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 9)
        fail("mach_port_allocate failed");

    mig_put_header(req, 0x1513, 44, 6, MIG_MACH_PORT_MOD_REFS);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 32, 3); // thread_port
    mig_put_u32(req + 36, 0); // MACH_PORT_RIGHT_SEND
    mig_put_u32(req + 40, 1);
    if (!dispatch_mig_message(&env, req, 44, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || thread_refs != 3)
        fail("mach_port_mod_refs failed");

    mig_put_header(req, 0x1513, 36, 6, MIG_MACH_PORT_DEALLOCATE);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 32, 3);
    if (!dispatch_mig_message(&env, req, 36, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || thread_refs != 2)
        fail("mach_port_deallocate failed");

    mig_put_u32(req + 32, 999);
    if (!dispatch_mig_message(&env, req, 36, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_KERN_INVALID_NAME)
        fail("mach_port_deallocate invalid name check failed");

    // 7. task_get_special_port (3409), task_info (3405), semaphore_create (3418).
    mig_put_header(req, 0x1513, 36, 6, MIG_TASK_GET_SPECIAL_PORT);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 32, DARWIN_TASK_HOST_NAME_PORT);
    if (!dispatch_mig_message(&env, req, 36, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 28) != 5)
        fail("task_get_special_port HOST_NAME_PORT failed");

    mig_put_header(req, 0x1513, 40, 6, MIG_TASK_INFO);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 32, DARWIN_MACH_TASK_BASIC_INFO);
    mig_put_u32(req + 36, 12);
    if (!dispatch_mig_message(&env, req, 40, 6, rep, 128, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 12)
        fail("task_info MACH_TASK_BASIC_INFO failed");

    mig_put_header(req, 0x1513, 40, 6, MIG_SEMAPHORE_CREATE);
    mig_put_u32(req + 8, TASK_PORT);
    if (!dispatch_mig_message(&env, req, 40, 6, rep, 64, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 28) != 10)
        fail("semaphore_create failed");

    // 8. Exact live trace replay (relict-arm64-trace_659de812.log):
    //    host_set_atm_diagnostic_flag (MIG 225, send_size=36, rcv_size=44,
    //    bits=0x1513, remote=5, local=7, payload = NDR + uint32_t(1)).
    {
        static const uint8_t live_payload[12] = {
            0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00
        };
        memset(req, 0, sizeof(req));
        mig_put_header(req, 0x1513, 0, 7, MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG);
        mig_put_u32(req + 8, 5);
        memcpy(req + 24, live_payload, sizeof(live_payload));
        if (!dispatch_mig_message(&env, req, 36, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
            kr != DARWIN_KERN_SUCCESS || msgh_id != 225 || rep_len != 36 ||
            mig_get_u32(rep + 4) != 36 || mig_get_u32(rep + 12) != 7 ||
            mig_get_u32(rep + 20) != 325 || mig_get_u32(rep + 32) != 0 ||
            mig_get_u32(rep + 40) != 8 /* trailer_size */ ||
            mig_state.atm_diagnostic_flag != 1)
            fail("live replay host_set_atm_diagnostic_flag (225) failed");

        // Reject complex header and short send_size for 225.
        mig_put_header(req, DARWIN_MACH_MSGH_BITS_COMPLEX | 0x1513, 36, 7,
                       MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG);
        mig_put_u32(req + 8, 5);
        if (!dispatch_mig_message(&env, req, 36, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
            kr != DARWIN_MIG_TYPE_ERROR)
            fail("host_set_atm_diagnostic_flag complex rejection failed");
        mig_put_header(req, 0x1513, 32, 7, MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG);
        mig_put_u32(req + 8, 5);
        if (!dispatch_mig_message(&env, req, 32, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
            kr != DARWIN_MIG_TYPE_ERROR)
            fail("host_set_atm_diagnostic_flag short send_size rejection failed");

        // host_get_atm_diagnostic_flag (226) returns stored flag (1).
        mig_put_header(req, 0x1513, 24, 7, MIG_HOST_GET_ATM_DIAGNOSTIC_FLAG);
        mig_put_u32(req + 8, 5);
        if (!dispatch_mig_message(&env, req, 24, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
            kr != DARWIN_KERN_SUCCESS || rep_len != 40 || mig_get_u32(rep + 20) != 326 ||
            mig_get_u32(rep + 36) != 1 || mig_get_u32(rep + 44) != 8)
            fail("host_get_atm_diagnostic_flag (226) failed");
    }

    // 9. Multiuser config/mode routines (228, 229, 230).
    mig_put_header(req, 0x1513, 24, 7, MIG_HOST_CHECK_MULTIUSER_MODE);
    mig_put_u32(req + 8, 5);
    if (!dispatch_mig_message(&env, req, 24, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 0)
        fail("host_check_multiuser_mode initial 0 failed");
    mig_put_header(req, 0x1513, 36, 7, MIG_HOST_SET_MULTIUSER_CONFIG_FLAGS);
    mig_put_u32(req + 8, 5);
    mig_put_ndr(req + 24);
    mig_put_u32(req + 32, 0x3);
    if (!dispatch_mig_message(&env, req, 36, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_state.multiuser_config_flags != 0x3)
        fail("host_set_multiuser_config_flags (228) failed");
    mig_put_header(req, 0x1513, 24, 7, MIG_HOST_GET_MULTIUSER_CONFIG_FLAGS);
    mig_put_u32(req + 8, 5);
    if (!dispatch_mig_message(&env, req, 24, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 0x3)
        fail("host_get_multiuser_config_flags (229) failed");
    mig_put_header(req, 0x1513, 24, 7, MIG_HOST_CHECK_MULTIUSER_MODE);
    mig_put_u32(req + 8, 5);
    if (!dispatch_mig_message(&env, req, 24, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 36) != 1)
        fail("host_check_multiuser_mode active failed");

    // 10. host_get_special_port (412) & host_set_special_port (413) round-trip + rejections.
    mig_put_header(req, 0x1513, 40, 7, MIG_HOST_GET_SPECIAL_PORT);
    mig_put_u32(req + 8, 5);
    mig_put_ndr(req + 24);
    mig_put_u32(req + 32, 0); // HOST_LOCAL_NODE
    mig_put_u32(req + 36, DARWIN_HOST_PORT_SPECIAL);
    if (!dispatch_mig_message(&env, req, 40, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || !(mig_get_u32(rep) & DARWIN_MACH_MSGH_BITS_COMPLEX) ||
        mig_get_u32(rep + 20) != 512 || mig_get_u32(rep + 28) != 5)
        fail("host_get_special_port HOST_PORT failed");
    mig_put_u32(req + 36, DARWIN_HOST_PRIV_SPECIAL_PORT);
    if (!dispatch_mig_message(&env, req, 40, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || !(mig_get_u32(rep) & DARWIN_MACH_MSGH_BITS_COMPLEX) ||
        mig_get_u32(rep + 20) != 512 || mig_get_u32(rep + 28) != 5)
        fail("host_get_special_port HOST_PRIV_PORT failed");
    // Unset slot returns MACH_PORT_NULL (0).
    mig_put_u32(req + 36, 4);
    if (!dispatch_mig_message(&env, req, 40, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 28) != 0)
        fail("host_get_special_port unset slot should be 0");
    // Reject non-local node, out-of-range slot, and short send_size.
    mig_put_u32(req + 32, 1);
    if (!dispatch_mig_message(&env, req, 40, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_KERN_INVALID_ARGUMENT)
        fail("host_get_special_port non-local node should fail");
    mig_put_u32(req + 32, 0);
    mig_put_u32(req + 36, DARWIN_HOST_SPECIAL_PORT_COUNT);
    if (!dispatch_mig_message(&env, req, 40, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_KERN_INVALID_ARGUMENT)
        fail("host_get_special_port OOB slot should fail");
    if (!dispatch_mig_message(&env, req, 36, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_MIG_TYPE_ERROR)
        fail("host_get_special_port short send_size should fail");

    // Set slot 4 to semaphore port 10 (complex message, 52 bytes), then read back.
    memset(req, 0, sizeof(req));
    mig_put_header(req, DARWIN_MACH_MSGH_BITS_COMPLEX | 0x1513, 52, 7, MIG_HOST_SET_SPECIAL_PORT);
    mig_put_u32(req + 8, 5);
    mig_put_u32(req + 24, 1); // msgh_descriptor_count
    mig_put_u32(req + 28, 10);
    req[38] = DARWIN_MACH_MSG_TYPE_COPY_SEND;
    req[39] = DARWIN_MACH_MSG_PORT_DESCRIPTOR;
    mig_put_ndr(req + 40);
    mig_put_u32(req + 48, 4);
    if (!dispatch_mig_message(&env, req, 52, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 20) != 513 || mig_state.host_special_ports[4] != 10)
        fail("host_set_special_port (413) failed");
    // Read back slot 4 via 412.
    mig_put_header(req, 0x1513, 40, 7, MIG_HOST_GET_SPECIAL_PORT);
    mig_put_u32(req + 8, 5);
    mig_put_ndr(req + 24);
    mig_put_u32(req + 32, 0);
    mig_put_u32(req + 36, 4);
    if (!dispatch_mig_message(&env, req, 40, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 28) != 10)
        fail("host_get_special_port readback failed");
    // Reject invalid port name and non-complex request for 413.
    memset(req, 0, sizeof(req));
    mig_put_header(req, DARWIN_MACH_MSGH_BITS_COMPLEX | 0x1513, 52, 7, MIG_HOST_SET_SPECIAL_PORT);
    mig_put_u32(req + 8, 5);
    mig_put_u32(req + 24, 1);
    mig_put_u32(req + 28, 999);
    req[39] = DARWIN_MACH_MSG_PORT_DESCRIPTOR;
    mig_put_ndr(req + 40);
    mig_put_u32(req + 48, 4);
    if (!dispatch_mig_message(&env, req, 52, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_KERN_INVALID_NAME)
        fail("host_set_special_port invalid port should fail");
    mig_put_header(req, 0x1513, 52, 7, MIG_HOST_SET_SPECIAL_PORT);
    mig_put_u32(req + 8, 5);
    if (!dispatch_mig_message(&env, req, 52, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_MIG_TYPE_ERROR)
        fail("host_set_special_port non-complex should fail");

    // 11. task_set_special_port (3410) & task_get_special_port (3409) round-trip + clear.
    memset(req, 0, sizeof(req));
    mig_put_header(req, DARWIN_MACH_MSGH_BITS_COMPLEX | 0x1513, 52, 7, MIG_TASK_SET_SPECIAL_PORT);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 24, 1);
    mig_put_u32(req + 28, 10);
    req[39] = DARWIN_MACH_MSG_PORT_DESCRIPTOR;
    mig_put_ndr(req + 40);
    mig_put_u32(req + 48, DARWIN_TASK_BOOTSTRAP_PORT);
    if (!dispatch_mig_message(&env, req, 52, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 20) != 3510)
        fail("task_set_special_port (3410) failed");
    mig_put_header(req, 0x1513, 36, 7, MIG_TASK_GET_SPECIAL_PORT);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 32, DARWIN_TASK_BOOTSTRAP_PORT);
    if (!dispatch_mig_message(&env, req, 36, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 28) != 10)
        fail("task_get_special_port bootstrap readback failed");
    // Clear bootstrap port back to 0.
    memset(req, 0, sizeof(req));
    mig_put_header(req, DARWIN_MACH_MSGH_BITS_COMPLEX | 0x1513, 52, 7, MIG_TASK_SET_SPECIAL_PORT);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 24, 1);
    mig_put_u32(req + 28, 0);
    req[39] = DARWIN_MACH_MSG_PORT_DESCRIPTOR;
    mig_put_ndr(req + 40);
    mig_put_u32(req + 48, DARWIN_TASK_BOOTSTRAP_PORT);
    if (!dispatch_mig_message(&env, req, 52, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0)
        fail("task_set_special_port clear failed");
    mig_put_header(req, 0x1513, 36, 7, MIG_TASK_GET_SPECIAL_PORT);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 32, DARWIN_TASK_BOOTSTRAP_PORT);
    if (!dispatch_mig_message(&env, req, 36, 7, rep, 48, &rep_len, &msgh_id, &kr, &op) ||
        kr != 0 || mig_get_u32(rep + 28) != 0)
        fail("task_get_special_port cleared readback failed");
    // Reject invalid slot for 3410.
    memset(req, 0, sizeof(req));
    mig_put_header(req, DARWIN_MACH_MSGH_BITS_COMPLEX | 0x1513, 52, 7, MIG_TASK_SET_SPECIAL_PORT);
    mig_put_u32(req + 8, TASK_PORT);
    mig_put_u32(req + 24, 1);
    mig_put_u32(req + 28, 10);
    req[39] = DARWIN_MACH_MSG_PORT_DESCRIPTOR;
    mig_put_ndr(req + 40);
    mig_put_u32(req + 48, DARWIN_TASK_SPECIAL_PORT_COUNT);
    if (!dispatch_mig_message(&env, req, 52, 7, rep, 44, &rep_len, &msgh_id, &kr, &op) ||
        kr != DARWIN_KERN_INVALID_ARGUMENT)
        fail("task_set_special_port OOB slot should fail");

    // 12. Unknown MIG ID must return false so the tracer dumps full header+payload.
    mig_put_header(req, 0x1513, 32, 6, 9999);
    mig_put_u32(req + 8, 5);
    if (dispatch_mig_message(&env, req, 32, 6, rep, 320, &rep_len, &msgh_id, &kr, &op))
        fail("unknown MIG message should return false");

    puts("PASS: Mach IPC/MIG server (host_info/stats/version/page_size/clocks/atm/multiuser/special_ports/ports/task/sem)");
}

static void check_pending_step_and_bsd_helpers(void) {
    uint64_t exp_regs[31] = {0}, act_regs[31] = {0};
    for (unsigned i = 0; i < 31; ++i) exp_regs[i] = act_regs[i] = 0x1000u + i;
    struct pending_step_diff d = {0};

    // Identical state and SSBS (bit 12) normalization pass.
    if (!check_pending_step_regs(0x18097f540, 0xff0000, 0x60000000, exp_regs,
                                 0x18097f540, 0xff0000, 0x60000000, act_regs, &d) ||
        d.pc_changed || d.sp_changed || d.pstate_xor || d.pstate_bad_xor || d.regs_mask)
        fail("identical pending step state rejected");
    if (!check_pending_step_regs(0x18097f540, 0xff0000, 0x60000000, exp_regs,
                                 0x18097f540, 0xff0000, 0x60001000, act_regs, &d) ||
        d.pstate_xor != 0x1000 || d.pstate_bad_xor != 0)
        fail("SSBS bit 12 normalization should be accepted");

    // PC, SP, NZCV, non-SSBS PSTATE, and general registers must fail with exact diff.
    if (check_pending_step_regs(0x18097f540, 0xff0000, 0x60000000, exp_regs,
                                0x18097f544, 0xff0000, 0x60000000, act_regs, &d) ||
        !d.pc_changed)
        fail("PC drift not flagged");
    if (check_pending_step_regs(0x18097f540, 0xff0000, 0x60000000, exp_regs,
                                0x18097f540, 0xff0010, 0x60000000, act_regs, &d) ||
        !d.sp_changed)
        fail("SP drift not flagged");
    if (check_pending_step_regs(0x18097f540, 0xff0000, 0x60000000, exp_regs,
                                0x18097f540, 0xff0000, 0x20000000, act_regs, &d) ||
        d.pstate_bad_xor != 0x40000000)
        fail("NZCV drift not flagged");
    if (check_pending_step_regs(0x18097f540, 0xff0000, 0x60000000, exp_regs,
                                0x18097f540, 0xff0000, 0x61000000, act_regs, &d) ||
        d.pstate_bad_xor != 0x01000000)
        fail("DIT/non-SSBS pstate drift not flagged");
    act_regs[0] = 0xdead;
    act_regs[30] = 0xbeef;
    if (check_pending_step_regs(0x18097f540, 0xff0000, 0x60000000, exp_regs,
                                0x18097f540, 0xff0000, 0x60000000, act_regs, &d) ||
        d.regs_mask != ((UINT32_C(1) << 0) | (UINT32_C(1) << 30)))
        fail("x0/x30 drift mask mismatch");

    // XNU sigprocmask semantics: SIGKILL (bit 8) and SIGSTOP (bit 16) cannot be blocked.
    uint32_t mask = 0, old = 0;
    if (guest_sigprocmask_apply(&mask, DARWIN_SIG_BLOCK, true, 0xffffffffu, &old) ||
        old != 0 || (mask & (uint32_t)DARWIN_SIGCANTMASK) != 0 ||
        mask != ~(uint32_t)DARWIN_SIGCANTMASK)
        fail("sigprocmask SIG_BLOCK invariant failed");
    if (guest_sigprocmask_apply(&mask, DARWIN_SIG_UNBLOCK, true, 0x00000001u, &old) ||
        old != ~(uint32_t)DARWIN_SIGCANTMASK || (mask & 1u) != 0)
        fail("sigprocmask SIG_UNBLOCK failed");
    if (guest_sigprocmask_apply(&mask, DARWIN_SIG_SETMASK, false, 0x1234u, &old) ||
        (old & 1u) != 0 || mask != old)
        fail("sigprocmask read-only query failed");
    if (guest_sigprocmask_apply(&mask, 99, true, 0, &old) != DARWIN_EINVAL)
        fail("sigprocmask invalid how not rejected");
    if (guest_sigprocmask_apply(&mask, DARWIN_SIG_SETMASK, true, 0x10101u, &old) ||
        mask != 0x1u)
        fail("sigprocmask SIG_SETMASK failed to strip SIGKILL/SIGSTOP");

    // Mach kern_return_t -> Darwin BSD errno mapping.
    if (guest_vm_errno_from_kr(DARWIN_KERN_SUCCESS) != 0 ||
        guest_vm_errno_from_kr(DARWIN_KERN_PROTECTION_FAILURE) != DARWIN_EACCES ||
        guest_vm_errno_from_kr(DARWIN_KERN_NO_SPACE) != DARWIN_ENOMEM ||
        guest_vm_errno_from_kr(DARWIN_KERN_INVALID_ADDRESS) != DARWIN_EINVAL ||
        guest_vm_errno_from_kr(DARWIN_KERN_INVALID_ARGUMENT) != DARWIN_EINVAL)
        fail("guest_vm_errno_from_kr mapping mismatch");

    // Darwin call decode for newly handled BSD syscalls.
    uint64_t bsd_args[8] = {1, 2, 3, 0x1002, UINT64_C(0xffffffff), 0, 0, 0};
    struct darwin_call c = decode_darwin_call(48, bsd_args);
    if (c.kind != CALL_BSD || c.num != 48) fail("sigprocmask decode");
    c = decode_darwin_call(74, bsd_args);
    if (c.kind != CALL_BSD || c.num != 74) fail("mprotect decode");
    c = decode_darwin_call(197, bsd_args);
    if (c.kind != CALL_BSD || c.num != 197) fail("mmap decode");

    // Live 15G77 bsdthread_register (366) replay and validation.
    uint64_t bsdreg_args[8] = {
        0x180b1bb0cULL, 0x180b1bb04ULL, 0x4000ULL, 0xffbdf510a610ULL,
        0x28ULL, 0xa0ULL, 0x0ULL, 0x0ULL,
    };
    c = decode_darwin_call(366, bsdreg_args);
    if (c.kind != CALL_BSD || c.num != 366 || c.args[0] != 0x180b1bb0cULL ||
        c.args[1] != 0x180b1bb04ULL || c.args[2] != 0x4000ULL ||
        c.args[4] != 0x28ULL || c.args[5] != 0xa0ULL)
        fail("bsdthread_register decode");
    uint8_t reg_buf[0x28] = {0};
    uint64_t ver = 0x28, dq_field = 0xa0, main_qos = 0;
    uint32_t tsd_field = 0x1c0, retk = 0x28, mts = 0x18;
    memcpy(reg_buf + 0x00, &ver, sizeof(ver));
    memcpy(reg_buf + 0x08, &dq_field, sizeof(dq_field));
    memcpy(reg_buf + 0x10, &main_qos, sizeof(main_qos));
    memcpy(reg_buf + 0x18, &tsd_field, sizeof(tsd_field));
    memcpy(reg_buf + 0x1c, &retk, sizeof(retk));
    memcpy(reg_buf + 0x20, &mts, sizeof(mts));
    struct guest_pthread_state pst = {0};
    uint64_t features = UINT64_MAX;
    if (guest_bsdthread_register_apply(&pst, 0, 0x180b1bb04ULL, 0x4000, reg_buf, 0x28,
                                       0xa0, 0, &features) != DARWIN_EINVAL ||
        guest_bsdthread_register_apply(&pst, 0x180b1bb0eULL, 0x180b1bb04ULL, 0x4000, reg_buf, 0x28,
                                       0xa0, 0, &features) != DARWIN_EINVAL ||
        guest_bsdthread_register_apply(&pst, 0x180b1bb0cULL, 0x180b1bb04ULL, 0x4001, reg_buf, 0x28,
                                       0xa0, 0, &features) != DARWIN_EINVAL ||
        guest_bsdthread_register_apply(&pst, 0x180b1bb0cULL, 0x180b1bb04ULL, 0x4000, NULL, 0x28,
                                       0xa0, 0, &features) != DARWIN_EINVAL ||
        guest_bsdthread_register_apply(&pst, 0x180b1bb0cULL, 0x180b1bb04ULL, 0x4000, reg_buf, 4,
                                       0xa0, 0, &features) != DARWIN_EINVAL ||
        guest_bsdthread_register_apply(&pst, 0x180b1bb0cULL, 0x180b1bb04ULL, 0x4000, reg_buf,
                                       DARWIN_PTHREAD_REG_DATA_MAX + 4, 0xa0, 0, &features) != DARWIN_EINVAL ||
        pst.registered)
        fail("bsdthread_register invalid arguments not rejected");
    if (guest_bsdthread_register_apply(&pst, 0x180b1bb0cULL, 0x180b1bb04ULL, 0x4000,
                                       reg_buf, 0x28, 0xa0, 0, &features) != 0 ||
        !pst.registered || features != DARWIN_PTHREAD_SUPPORTED_FEATURES ||
        pst.threadstart != 0x180b1bb0cULL || pst.wqthread != 0x180b1bb04ULL ||
        pst.pthread_size != 0x4000 || pst.dispatchqueue_offset != 0xa0 ||
        pst.tsd_offset != 0 || pst.reg_version != 0x28 ||
        pst.reg_dispatchqueue_offset != 0xa0 || pst.reg_main_qos != 0 ||
        pst.reg_tsd_offset != 0x1c0 || pst.reg_return_to_kernel_offset != 0x28 ||
        pst.reg_mach_thread_self_offset != 0x18)
        fail("bsdthread_register valid 15G77 replay failed");
    if (guest_bsdthread_register_apply(&pst, 0x180b1bb0cULL, 0x180b1bb04ULL, 0x4000,
                                       reg_buf, 0x28, 0xa0, 0, &features) != DARWIN_EINVAL)
        fail("bsdthread_register duplicate registration not rejected");

    puts("PASS: pending_step diff checks, sigprocmask rules, VM errno mapping, and bsdthread_register");
}

static void check_darwin_low_va(const struct image *dyld, const struct image *launchd) {
    // Live 15G77 libobjc fault replay: 0xff37cea00330 masked by FAST_DATA_MASK became 0x7f37cea00330.
    if (darwin_ptr_mask_safe(UINT64_C(0xff37cea00330), 8) ||
        darwin_ptr_mask_safe(UINT64_C(0x7f37cea00330), 8) ||
        darwin_ptr_mask_safe(UINT64_C(0x0000001000000000), 8) ||
        darwin_ptr_mask_safe(DARWIN_ARM64_VM_MAX_ADDR, DARWIN_PAGE) ||
        darwin_ptr_mask_safe(DARWIN_ARM64_VM_MAX_ADDR - DARWIN_PAGE + 1, DARWIN_PAGE) ||
        darwin_ptr_mask_safe(UINT64_C(0x100000000), DARWIN_PAGE) ||
        darwin_ptr_mask_safe(UINT64_C(0x180000000), DARWIN_PAGE) ||
        darwin_ptr_mask_safe(UINT64_C(0x1c0000000), DARWIN_PAGE) ||
        darwin_ptr_mask_safe(DARWIN_ARM64_VM_LOW_MIN, 0))
        fail("darwin_ptr_mask_safe accepted unsafe VA");

    if (!darwin_ptr_mask_safe(DARWIN_ARM64_VM_LOW_MIN, GUEST_VM_ARENA_SIZE) ||
        !darwin_ptr_mask_safe(DARWIN_ARM64_VM_MAX_ADDR - DARWIN_PAGE, DARWIN_PAGE))
        fail("darwin_ptr_mask_safe rejected valid low VA");

    // Verify mapped dyld stays strictly inside Darwin 36-bit low VA.
    if (!darwin_ptr_mask_safe(dyld->base, dyld->high - dyld->low) ||
        !darwin_ptr_mask_safe(dyld->entry, 4))
        fail("mapped dyld outside Darwin low VA");

    // Allocate a real 64 MiB 8 MiB-aligned rw-p guest VM arena via mmap_darwin_low().
    const size_t align = 8u * 1024u * 1024u;
    void *arena = mmap_darwin_low(GUEST_VM_ARENA_SIZE, PROT_READ | PROT_WRITE, align,
                                  "test reserve guest VM arena in Darwin low VA");
    uintptr_t a = (uintptr_t)arena;
    if ((a & (align - 1)) != 0 ||
        !darwin_ptr_mask_safe((uint64_t)a, GUEST_VM_ARENA_SIZE))
        fail("test arena alignment or low-VA check failed");
    check_permissions(a, "rw-p");
    const uint64_t sample_offsets[] = {0, 0x100000, 0x800000, GUEST_VM_ARENA_SIZE - 8};
    for (size_t i = 0; i < sizeof(sample_offsets) / sizeof(sample_offsets[0]); ++i) {
        uint64_t ptr = (uint64_t)a + sample_offsets[i];
        if ((ptr & DARWIN_ARM64_ISA_MASK) != ptr ||
            (ptr & DARWIN_ARM64_FAST_DATA_MASK) != ptr)
            fail("arena pointer truncated by libobjc ISA_MASK or FAST_DATA_MASK");
    }
    ((volatile uint8_t *)arena)[0] = 0x5a;
    ((volatile uint8_t *)arena)[GUEST_VM_ARENA_SIZE - 1] = 0xa5;

    // Concurrent low-VA stack allocation must pick a separate non-overlapping slot.
    struct trace_options stack_opts = {0};
    uintptr_t sp = build_stack(launchd->header, "/sbin/launchd", &stack_opts);
    if (!darwin_ptr_mask_safe((uint64_t)stack_opts.stack_low,
                              stack_opts.stack_high - stack_opts.stack_low) ||
        !darwin_ptr_mask_safe((uint64_t)sp, 8) ||
        (stack_opts.stack_low < a + GUEST_VM_ARENA_SIZE && a < stack_opts.stack_high))
        fail("guest stack placement outside low VA or overlaps arena");
    check_permissions(stack_opts.stack_low, "rw-p");
    check_permissions(stack_opts.stack_low - (uintptr_t)page, "---p");

    munmap((void *)(stack_opts.stack_low - (uintptr_t)page),
           (size_t)page + (stack_opts.stack_high - stack_opts.stack_low));
    munmap(arena, GUEST_VM_ARENA_SIZE);
    puts("PASS: Darwin low-VA placement (ISA_MASK/FAST_DATA_MASK, arena, dyld, stack)");
}

struct mock_vfs_file {
    const char *path;
    uint16_t mode;
    uint64_t ino;
    const char *data;
    const char *target;
};

static const struct mock_vfs_file g_mock_files[] = {
    {"/",                0040755, 2,  NULL,              NULL},
    {"/sbin",            0040755, 10, NULL,              NULL},
    {"/sbin/launchd",    0100755, 11, "MOCK_LAUNCHD_BIN", NULL},
    {"/etc",             0120755, 12, NULL,              "private/etc"},
    {"/private",         0040755, 13, NULL,              NULL},
    {"/private/etc",     0040755, 14, NULL,              NULL},
    {"/private/etc/hosts", 0100644, 15, "127.0.0.1 localhost\n", NULL},
    {"/loopA",           0120755, 16, NULL,              "/loopB"},
    {"/loopB",           0120755, 17, NULL,              "/loopA"},
    {"/escape",          0120755, 18, NULL,              "../../../sbin/launchd"},
    {"/dev/dtracehelper", 0020666, 19, NULL,             NULL},
};

static const struct mock_vfs_file *mock_find(const char *path) {
    for (size_t i = 0; i < sizeof(g_mock_files) / sizeof(g_mock_files[0]); ++i)
        if (!strcmp(g_mock_files[i].path, path)) return &g_mock_files[i];
    return NULL;
}

static int mock_lstat(void *ctx, const char *path, uint8_t out_stat[STAT_BYTES]) {
    (void)ctx;
    const struct mock_vfs_file *f = mock_find(path);
    if (!f) return DARWIN_ENOENT;
    memset(out_stat, 0, STAT_BYTES);
    uint64_t sz = f->data ? strlen(f->data) : (f->target ? strlen(f->target) : 0);
    vfs_put_u32(out_stat + 0, 1u);
    vfs_put_u16(out_stat + 4, f->mode);
    vfs_put_u16(out_stat + 6, (f->mode & 0170000) == 0040000 ? 2u : 1u);
    vfs_put_u64(out_stat + 8, f->ino);
    vfs_put_u64(out_stat + 96, sz);
    vfs_put_u32(out_stat + 112, 4096u);
    return 0;
}

static int mock_readlink(void *ctx, const char *path,
                         char out[DARWIN_VFS_MAX_PATH + 1], size_t *out_len) {
    (void)ctx;
    const struct mock_vfs_file *f = mock_find(path);
    if (!f) return DARWIN_ENOENT;
    if (!f->target) return DARWIN_EINVAL;
    size_t n = strlen(f->target);
    memcpy(out, f->target, n + 1);
    *out_len = n;
    return 0;
}

static int mock_read_at(void *ctx, const char *path, uint64_t offset,
                        uint8_t *buf, size_t req, size_t *out_len) {
    (void)ctx;
    const struct mock_vfs_file *f = mock_find(path);
    if (!f) return DARWIN_ENOENT;
    if (!f->data) return DARWIN_EISDIR;
    size_t total = strlen(f->data);
    if (offset >= total) {
        *out_len = 0;
        return 0;
    }
    size_t n = total - (size_t)offset;
    if (n > req) n = req;
    memcpy(buf, f->data + offset, n);
    *out_len = n;
    return 0;
}

static int mock_readdir(void *ctx, const char *path, uint32_t start_idx,
                        struct guest_vfs_dir_item *items, uint32_t max_items,
                        uint32_t *out_count) {
    (void)ctx;
    *out_count = 0;
    if (strcmp(path, "/sbin") != 0) return 0;
    if (start_idx > 0 || max_items == 0) return 0;
    items[0].ino = 11;
    items[0].d_type = DARWIN_DT_REG;
    strcpy(items[0].name, "launchd");
    *out_count = 1;
    return 0;
}

static const struct guest_vfs_ops g_mock_vfs_ops = {
    .lstat = mock_lstat,
    .readlink = mock_readlink,
    .read_at = mock_read_at,
    .readdir = mock_readdir,
};

static void check_darwin_vfs(void) {
    // 1. launchd gets PID 1 / PPID 0 only in allow_exec; diagnostic mode keeps fixture_pid=2.
    const struct trace_options launchd_exec = {.allow_exec = true, .target = &targets[0]};
    const struct trace_options launchd_diag = {.allow_exec = false, .target = &targets[0]};
    const struct trace_options bb_exec = {.allow_exec = true, .target = &targets[2]};
    if (guest_effective_pid(&launchd_exec) != 1 ||
        guest_effective_ppid(guest_effective_pid(&launchd_exec)) != 0 ||
        guest_effective_pid(&launchd_diag) != 2 ||
        guest_effective_ppid(guest_effective_pid(&launchd_diag)) != 1 ||
        guest_effective_pid(&bb_exec) != targets[2].fixture_pid)
        fail("guest_effective_pid / guest_effective_ppid mismatch");

    // 2. VFS path resolution, symlink handling, loop/escape/backslash guards, synthetic overlay.
    struct guest_vfs vfs;
    guest_vfs_init(&vfs, &g_mock_vfs_ops, NULL);
    char resolved[DARWIN_VFS_MAX_PATH + 1];
    uint8_t st[STAT_BYTES];
    if (guest_vfs_resolve(&vfs, "/sbin/launchd", true, resolved, st) != 0 ||
        strcmp(resolved, "/sbin/launchd") != 0 ||
        vfs_u16(st + 4) != 0100755 ||
        vfs_u64(st + 96) != strlen("MOCK_LAUNCHD_BIN"))
        fail("VFS stat64 /sbin/launchd failed");
    if (guest_vfs_resolve(&vfs, "/etc/hosts", true, resolved, st) != 0 ||
        strcmp(resolved, "/private/etc/hosts") != 0 ||
        vfs_u64(st + 8) != 15)
        fail("VFS symlink resolution /etc/hosts failed");
    if (guest_vfs_resolve(&vfs, "/etc", false, resolved, st) != 0 ||
        (vfs_u16(st + 4) & 0170000) != 0120000)
        fail("VFS lstat64 /etc followed symlink");
    if (guest_vfs_resolve(&vfs, "/etc", true, resolved, st) != 0 ||
        strcmp(resolved, "/private/etc") != 0 ||
        (vfs_u16(st + 4) & 0170000) != 0040000)
        fail("VFS stat64 /etc did not follow symlink");
    if (guest_vfs_resolve(&vfs, "/escape", true, resolved, st) != 0 ||
        strcmp(resolved, "/sbin/launchd") != 0)
        fail("VFS .. clamping failed");
    if (guest_vfs_resolve(&vfs, "/loopA", true, resolved, st) != DARWIN_ELOOP ||
        guest_vfs_resolve(&vfs, "/no/such/file", true, resolved, st) != DARWIN_ENOENT ||
        guest_vfs_resolve(&vfs, "/dev/dtracehelper", true, resolved, st) != DARWIN_ENOENT ||
        guest_vfs_resolve(&vfs, "/sbin\\launchd", true, resolved, st) != DARWIN_EINVAL ||
        guest_vfs_resolve(&vfs, "", true, resolved, st) != DARWIN_ENOENT)
        fail("VFS negative resolution checks failed");
    if (guest_vfs_resolve(&vfs, "/dev/null", true, resolved, st) != 0 ||
        guest_vfs_resolve(&vfs, "/dev/zero", true, resolved, st) != 0 ||
        guest_vfs_resolve(&vfs, "/dev/urandom", true, resolved, st) != 0 ||
        guest_vfs_resolve(&vfs, "/dev/console", true, resolved, st) != 0 ||
        guest_vfs_resolve(&vfs, "/var/run", true, resolved, st) != 0 ||
        strcmp(resolved, "/private/var/run") != 0)
        fail("VFS synthetic overlay resolution failed");

    // 3. open/pread/lseek/fcntl/close/getdirentries64/EROFS checks.
    int fd = -1, dup_fd = -1;
    if (guest_vfs_open(&vfs, "/sbin/launchd", DARWIN_O_WRONLY, &fd) != DARWIN_EROFS ||
        guest_vfs_open(&vfs, "/sbin/launchd", DARWIN_O_RDWR, &fd) != DARWIN_EROFS ||
        guest_vfs_open(&vfs, "/sbin/launchd", DARWIN_O_RDONLY | DARWIN_O_TRUNC, &fd) != DARWIN_EROFS ||
        guest_vfs_open(&vfs, "/newfile", DARWIN_O_RDONLY | DARWIN_O_CREAT, &fd) != DARWIN_EROFS ||
        guest_vfs_open(&vfs, "/sbin/launchd", DARWIN_O_RDONLY | DARWIN_O_CREAT | DARWIN_O_EXCL, &fd) != DARWIN_EEXIST ||
        guest_vfs_open(&vfs, "/etc", DARWIN_O_RDONLY | DARWIN_O_NOFOLLOW, &fd) != DARWIN_ELOOP ||
        guest_vfs_open(&vfs, "/sbin/launchd", DARWIN_O_RDONLY | DARWIN_O_DIRECTORY, &fd) != DARWIN_ENOTDIR)
        fail("VFS read-only/open flag enforcement failed");
    if (guest_vfs_open(&vfs, "/sbin/launchd", DARWIN_O_RDONLY | DARWIN_O_CLOEXEC, &fd) != 0 ||
        fd < DARWIN_VFS_FD_BASE)
        fail("VFS open /sbin/launchd failed");
    uint8_t rbuf[64] = {0};
    size_t got = 0;
    if (guest_vfs_pread(&vfs, guest_vfs_get_fd(&vfs, fd), 5, rbuf, 7, &got) != 0 ||
        got != 7 || memcmp(rbuf, "LAUNCHD", 7) != 0 ||
        guest_vfs_get_fd(&vfs, fd)->offset != 0)
        fail("VFS pread failed or mutated offset");
    int64_t pos = -1;
    if (guest_vfs_lseek(guest_vfs_get_fd(&vfs, fd), 4, 0, &pos) != 0 || pos != 4 ||
        guest_vfs_lseek(guest_vfs_get_fd(&vfs, fd), 1, 1, &pos) != 0 || pos != 5 ||
        guest_vfs_lseek(guest_vfs_get_fd(&vfs, fd), -3, 2, &pos) != 0 ||
        pos != (int64_t)strlen("MOCK_LAUNCHD_BIN") - 3 ||
        guest_vfs_lseek(guest_vfs_get_fd(&vfs, fd), -1, 0, &pos) != DARWIN_EINVAL)
        fail("VFS lseek failed");
    uint64_t fval = 0;
    char fpath[DARWIN_VFS_MAX_PATH + 1] = {0};
    bool is_path = false;
    if (guest_vfs_fcntl(&vfs, fd, DARWIN_F_GETFD, 0, &fval, fpath, &is_path) != 0 ||
        fval != DARWIN_FD_CLOEXEC ||
        guest_vfs_fcntl(&vfs, fd, DARWIN_F_SETFD, 0, &fval, fpath, &is_path) != 0 ||
        guest_vfs_fcntl(&vfs, fd, DARWIN_F_GETFD, 0, &fval, fpath, &is_path) != 0 ||
        fval != 0 ||
        guest_vfs_fcntl(&vfs, fd, DARWIN_F_SETFL, DARWIN_O_NONBLOCK, &fval, fpath, &is_path) != 0 ||
        guest_vfs_fcntl(&vfs, fd, DARWIN_F_GETFL, 0, &fval, fpath, &is_path) != 0 ||
        (fval & DARWIN_O_NONBLOCK) == 0 ||
        guest_vfs_fcntl(&vfs, fd, DARWIN_F_GETPATH, 0, &fval, fpath, &is_path) != 0 ||
        !is_path || strcmp(fpath, "/sbin/launchd") != 0 ||
        guest_vfs_fcntl(&vfs, fd, DARWIN_F_DUPFD_CLOEXEC, fd + 2, &fval, fpath, &is_path) != 0)
        fail("VFS fcntl failed");
    dup_fd = (int)fval;
    if (dup_fd < fd + 2 || guest_vfs_close(&vfs, dup_fd) != 0 ||
        guest_vfs_close(&vfs, fd) != 0 ||
        guest_vfs_close(&vfs, fd) != DARWIN_EBADF)
        fail("VFS dup/close failed");

    // Synthetic devices: /dev/null, /dev/zero, /dev/urandom, ESPIPE on lseek.
    int dev_fd = -1;
    if (guest_vfs_open(&vfs, "/dev/null", DARWIN_O_RDWR, &dev_fd) != 0 ||
        guest_vfs_pread(&vfs, guest_vfs_get_fd(&vfs, dev_fd), 0, rbuf, 8, &got) != 0 || got != 0 ||
        guest_vfs_lseek(guest_vfs_get_fd(&vfs, dev_fd), 0, 0, &pos) != DARWIN_ESPIPE ||
        guest_vfs_close(&vfs, dev_fd) != 0)
        fail("VFS /dev/null checks failed");
    memset(rbuf, 0xff, sizeof(rbuf));
    if (guest_vfs_open(&vfs, "/dev/zero", DARWIN_O_RDONLY, &dev_fd) != 0 ||
        guest_vfs_pread(&vfs, guest_vfs_get_fd(&vfs, dev_fd), 0, rbuf, 16, &got) != 0 || got != 16)
        fail("VFS /dev/zero read failed");
    for (size_t i = 0; i < 16; ++i)
        if (rbuf[i] != 0) fail("VFS /dev/zero returned non-zero byte");
    guest_vfs_close(&vfs, dev_fd);
    if (guest_vfs_open(&vfs, "/dev/urandom", DARWIN_O_WRONLY, &dev_fd) != DARWIN_EROFS ||
        guest_vfs_open(&vfs, "/dev/urandom", DARWIN_O_RDONLY, &dev_fd) != 0 ||
        guest_vfs_pread(&vfs, guest_vfs_get_fd(&vfs, dev_fd), 0, rbuf, 16, &got) != 0 || got != 16)
        fail("VFS /dev/urandom checks failed");
    guest_vfs_close(&vfs, dev_fd);

    // Directory listing via getdirentries64 + join_at relative open.
    int dir_fd = -1;
    if (guest_vfs_open(&vfs, "/sbin", DARWIN_O_RDONLY | DARWIN_O_DIRECTORY, &dir_fd) != 0)
        fail("VFS open /sbin directory failed");
    char joined[DARWIN_VFS_MAX_PATH + 1] = "launchd";
    if (guest_vfs_join_at(&vfs, dir_fd, joined) != 0 || strcmp(joined, "/sbin/launchd") != 0)
        fail("VFS guest_vfs_join_at failed");
    uint8_t dbuf[512] = {0};
    size_t dbytes = 0;
    uint64_t base_off = 99;
    if (guest_vfs_getdirentries64(&vfs, guest_vfs_get_fd(&vfs, dir_fd),
                                  dbuf, sizeof(dbuf), &dbytes, &base_off) != 0 ||
        base_off != 0 || dbytes == 0)
        fail("VFS getdirentries64 failed");
    size_t cursor = 0;
    unsigned seen = 0;
    bool saw_launchd = false;
    while (cursor < dbytes) {
        uint16_t reclen = vfs_u16(dbuf + cursor + 16);
        uint16_t namlen = vfs_u16(dbuf + cursor + 18);
        uint8_t dtype = dbuf[cursor + 20];
        const char *name = (const char *)(dbuf + cursor + 21);
        if (reclen == 0 || (reclen & 7u) != 0 || cursor + reclen > dbytes)
            fail("VFS dirent alignment/bounds invalid");
        if (seen == 0 && (namlen != 1 || strcmp(name, ".") != 0 || dtype != DARWIN_DT_DIR))
            fail("VFS dirent '.' mismatch");
        if (seen == 1 && (namlen != 2 || strcmp(name, "..") != 0 || dtype != DARWIN_DT_DIR))
            fail("VFS dirent '..' mismatch");
        if (seen == 2 && (!strcmp(name, "launchd") && dtype == DARWIN_DT_REG &&
                          vfs_u64(dbuf + cursor) == 11))
            saw_launchd = true;
        cursor += reclen;
        ++seen;
    }
    if (!saw_launchd) fail("VFS getdirentries64 missed 'launchd'");
    guest_vfs_close(&vfs, dir_fd);

    // getattrlist encoding (relative attrreference_t offset + ENOTSUP on unknown bits).
    if (guest_vfs_resolve(&vfs, "/sbin/launchd", true, resolved, st) != 0)
        fail("VFS re-resolve /sbin/launchd failed");
    uint8_t al[24] = {0}, abuf[256] = {0};
    size_t alen = 0;
    vfs_put_u16(al + 0, DARWIN_ATTR_BIT_MAP_COUNT);
    vfs_put_u32(al + 4, UINT32_C(0x80000000) | DARWIN_ATTR_CMN_NAME |
                        DARWIN_ATTR_CMN_OBJTYPE | DARWIN_ATTR_CMN_OBJID);
    if (guest_vfs_pack_attrlist(resolved, st, al, abuf, sizeof(abuf), &alen) != 0)
        fail("VFS pack_attrlist failed");
    if (vfs_u32(abuf) != alen ||
        vfs_u32(abuf + 4) != (DARWIN_ATTR_CMN_NAME | DARWIN_ATTR_CMN_OBJTYPE | DARWIN_ATTR_CMN_OBJID))
        fail("VFS attrlist header mismatch");
    uint32_t name_rel = vfs_u32(abuf + 24);
    uint32_t name_len = vfs_u32(abuf + 28);
    if (name_len != strlen("launchd") + 1 ||
        strcmp((const char *)(abuf + 24 + name_rel), "launchd") != 0 ||
        vfs_u32(abuf + 32) != 1u || vfs_u32(abuf + 36) != 11u)
        fail("VFS attrlist payload mismatch");
    vfs_put_u32(al + 8, 1u); // unsupported volattr
    if (guest_vfs_pack_attrlist(resolved, st, al, abuf, sizeof(abuf), &alen) != DARWIN_ENOTSUP)
        fail("VFS attrlist did not reject unsupported volattr");

    puts("PASS: Darwin read-only VFS (PID 1/PPID 0, stat64/lstat64, symlinks, open/read/pread/lseek/fcntl/dir/attrlist, EROFS)");
}

static void check_launchd_bsd_mac_wave(void) {
    struct guest_proc_state ps;
    guest_proc_init(&ps, 1u, 1700000000ULL, 123456ULL);
    if (ps.umask != 0022u || ps.pgid != 1u || ps.sid != 1u ||
        ps.ngroups != 1u || ps.groups[0] != 0u)
        fail("guest_proc_init defaults mismatch");

    // rlimit defaults, _RLIMIT_POSIX_FLAG (0x1000), validation, and update.
    struct darwin_rlimit lim = {0, 0};
    if (guest_rlimit_get(&ps, DARWIN_RLIMIT_NOFILE, &lim) != 0 ||
        lim.rlim_cur != 10240u || lim.rlim_max != DARWIN_RLIM_INFINITY)
        fail("RLIMIT_NOFILE default mismatch");
    if (guest_rlimit_get(&ps, DARWIN_RLIMIT_POSIX_FLAG | DARWIN_RLIMIT_NOFILE, &lim) != 0 ||
        lim.rlim_cur != 10240u || lim.rlim_max != DARWIN_RLIM_INFINITY)
        fail("RLIMIT_NOFILE with _RLIMIT_POSIX_FLAG (0x1008) failed");
    if (guest_rlimit_get(&ps, DARWIN_RLIM_NLIMITS, &lim) != DARWIN_EINVAL ||
        guest_rlimit_get(&ps, DARWIN_RLIMIT_POSIX_FLAG | DARWIN_RLIM_NLIMITS, &lim) != DARWIN_EINVAL)
        fail("getrlimit OOB should fail");
    struct darwin_rlimit bad = {2000u, 1000u};
    if (guest_rlimit_set(&ps, DARWIN_RLIMIT_NOFILE, &bad) != DARWIN_EINVAL)
        fail("setrlimit cur > max should fail");
    struct darwin_rlimit ok = {4096u, 8192u};
    if (guest_rlimit_set(&ps, DARWIN_RLIMIT_POSIX_FLAG | DARWIN_RLIMIT_NOFILE, &ok) != 0 ||
        guest_rlimit_get(&ps, DARWIN_RLIMIT_NOFILE, &lim) != 0 ||
        lim.rlim_cur != 4096u || lim.rlim_max != 8192u)
        fail("setrlimit/getrlimit round-trip with _RLIMIT_POSIX_FLAG failed");
    if (guest_rlimit_set(&ps, DARWIN_RLIM_NLIMITS, &ok) != DARWIN_EINVAL)
        fail("setrlimit OOB should fail");

    // sigaction SIGKILL/SIGSTOP/OOB rejection, mask stripping, and round-trip.
    uint8_t nsa[24] = {0}, osa[16] = {0};
    proc_put_u64(nsa + 0, 0x100001234ULL);
    proc_put_u64(nsa + 8, 0x180900000ULL);
    proc_put_u32(nsa + 16, 0xffffffffu);
    proc_put_u32(nsa + 20, 0x40u);
    if (guest_sigaction_apply(&ps, 0, true, nsa, false, osa) != DARWIN_EINVAL ||
        guest_sigaction_apply(&ps, DARWIN_NSIG, true, nsa, false, osa) != DARWIN_EINVAL ||
        guest_sigaction_apply(&ps, DARWIN_SIGKILL, true, nsa, false, osa) != DARWIN_EINVAL ||
        guest_sigaction_apply(&ps, DARWIN_SIGSTOP, true, nsa, false, osa) != DARWIN_EINVAL)
        fail("sigaction invalid signum or SIGKILL/SIGSTOP not rejected");
    if (guest_sigaction_apply(&ps, 15, true, nsa, true, osa) != 0 ||
        proc_get_u64(osa + 0) != 0)
        fail("sigaction initial set failed");
    if (guest_sigaction_apply(&ps, 15, false, NULL, true, osa) != 0 ||
        proc_get_u64(osa + 0) != 0x100001234ULL ||
        proc_get_u32(osa + 8) != ~(uint32_t)DARWIN_SIGCANTMASK ||
        proc_get_u32(osa + 12) != 0x40u)
        fail("sigaction readback or SIGCANTMASK strip failed");

    // statfs64 exact 2168-byte Darwin ARM64 layout.
    uint8_t sfs[DARWIN_STATFS64_BYTES];
    guest_vfs_pack_statfs64(sfs);
    if (sizeof(sfs) != 2168 ||
        proc_get_u32(sfs + 0x000) != 4096u ||
        proc_get_u32(sfs + 0x004) != 4096u ||
        proc_get_u32(sfs + 0x040) != (DARWIN_MNT_RDONLY | DARWIN_MNT_LOCAL | DARWIN_MNT_ROOTFS) ||
        strcmp((const char *)(sfs + 0x048), "apfs") != 0 ||
        strcmp((const char *)(sfs + 0x058), "/") != 0 ||
        strcmp((const char *)(sfs + 0x458), "/dev/disk0s1s1") != 0)
        fail("statfs64 layout mismatch");

    // proc_bsdinfo (136B) and proc_taskinfo (96B).
    uint8_t bsd[DARWIN_PROC_BSDINFO_BYTES];
    guest_proc_pack_bsdinfo(&ps, 1u, 0u, "/sbin/launchd", 4u, bsd);
    if (sizeof(bsd) != 136 ||
        proc_get_u32(bsd + 0x00) != DARWIN_PROC_FLAG_LP64 ||
        proc_get_u32(bsd + 0x04) != DARWIN_PROC_SRUN ||
        proc_get_u32(bsd + 0x0c) != 1u ||
        proc_get_u32(bsd + 0x10) != 0u ||
        strcmp((const char *)(bsd + 0x30), "launchd") != 0 ||
        strcmp((const char *)(bsd + 0x40), "launchd") != 0 ||
        proc_get_u32(bsd + 0x60) != 4u ||
        proc_get_u32(bsd + 0x64) != 1u ||
        proc_get_u32(bsd + 0x6c) != DARWIN_NODEV ||
        proc_get_u64(bsd + 0x78) != 1700000000ULL)
        fail("proc_bsdinfo layout mismatch");
    uint8_t tinfo[DARWIN_PROC_TASKINFO_BYTES];
    guest_proc_pack_taskinfo(64u * 1024u * 1024u, 64u * 1024u * 1024u, 5u, 49u, tinfo);
    if (sizeof(tinfo) != 96 ||
        proc_get_u64(tinfo + 0x00) != 64u * 1024u * 1024u ||
        proc_get_u32(tinfo + 0x30) != DARWIN_POLICY_TIMESHARE ||
        proc_get_u32(tinfo + 0x40) != 5u ||
        proc_get_u32(tinfo + 0x4c) != 49u ||
        proc_get_u32(tinfo + 0x54) != 1u)
        fail("proc_taskinfo layout mismatch");

    // kqueue fd lifecycle + open count.
    struct guest_vfs vfs;
    guest_vfs_init(&vfs, NULL, NULL);
    int kq = -1;
    if (guest_vfs_open_count(&vfs) != 3u ||
        guest_vfs_alloc_kqueue(&vfs, &kq) != 0 || kq < DARWIN_VFS_FD_BASE ||
        guest_vfs_open_count(&vfs) != 4u ||
        guest_vfs_get_fd(&vfs, kq)->kind != GFD_KQUEUE ||
        guest_vfs_close(&vfs, kq) != 0 ||
        guest_vfs_open_count(&vfs) != 3u)
        fail("kqueue fd lifecycle failed");

    // __mac_syscall policies, memorystatus SET filter, and new sysctls.
    if (!guest_mac_syscall_policy_known("Sandbox") ||
        !guest_mac_syscall_policy_known("AMFI") ||
        guest_mac_syscall_policy_known("UnknownPolicy") ||
        guest_mac_syscall_policy_known(NULL))
        fail("mac_syscall policy filter mismatch");
    if (!guest_memorystatus_is_set_cmd(2) || !guest_memorystatus_is_set_cmd(5) ||
        !guest_memorystatus_is_set_cmd(6) || !guest_memorystatus_is_set_cmd(9) ||
        !guest_memorystatus_is_set_cmd(10) || !guest_memorystatus_is_set_cmd(11) ||
        !guest_memorystatus_is_set_cmd(16) || guest_memorystatus_is_set_cmd(1) ||
        guest_memorystatus_is_set_cmd(7) || guest_memorystatus_is_set_cmd(99))
        fail("memorystatus SET command filter mismatch");
    const struct sysctl_entry *vmm = sysctl_by_name("kern.hv_vmm_present", 19);
    const struct sysctl_entry *pmem = sysctl_by_name("kern.max_task_pmem", 18);
    if (!vmm || vmm->int_val != 0 || !pmem || pmem->int_val != 0)
        fail("new sysctl entries mismatch");

    // ioctl: PID 1 implicit stdio (fd 1) must return ENOTTY so launchd's
    // isatty(STDOUT_FILENO) check passes; explicit /dev/console and non-PID-1
    // stdio return FIODTYPE -> D_TTY=3, TIOCGETA (72B), TIOCGWINSZ (8B), TIOCGPGRP.
    uint8_t io_out[DARWIN_TERMIOS_BYTES] = {0}, io_in[DARWIN_TERMIOS_BYTES] = {0};
    size_t io_len = 0;
    bool handled = false;
    if (guest_vfs_ioctl(&vfs, &ps, 1, DARWIN_IOCTL_FIODTYPE, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_ENOTTY || !handled ||
        guest_vfs_ioctl(&vfs, &ps, 1, DARWIN_IOCTL_TIOCGETA, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_ENOTTY || !handled ||
        guest_vfs_ioctl(&vfs, &ps, 1, DARWIN_IOCTL_TIOCGWINSZ, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_ENOTTY || !handled ||
        guest_vfs_ioctl(&vfs, &ps, 1, DARWIN_IOCTL_TIOCGPGRP, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_ENOTTY || !handled)
        fail("PID 1 implicit stdio ioctl must return ENOTTY");
    struct guest_proc_state child_ps;
    guest_proc_init(&child_ps, 2u, 1700000000ULL, 0ULL);
    if (guest_vfs_ioctl(&vfs, &child_ps, 1, DARWIN_IOCTL_FIODTYPE, NULL, 0,
                        io_out, &io_len, &handled) != 0 ||
        !handled || io_len != 4 || proc_get_u32(io_out) != DARWIN_D_TTY)
        fail("non-PID-1 ioctl(1, FIODTYPE) did not return D_TTY=3");
    int con_fd = -1;
    if (guest_vfs_dup(&vfs, 1, &con_fd) != 0 || con_fd < DARWIN_VFS_FD_BASE ||
        guest_vfs_get_fd(&vfs, con_fd)->kind != GFD_DEV_CONSOLE)
        fail("explicit /dev/console dup failed");
    if (guest_vfs_ioctl(&vfs, &ps, con_fd, DARWIN_IOCTL_FIODTYPE, NULL, 0,
                        io_out, &io_len, &handled) != 0 ||
        !handled || io_len != 4 || proc_get_u32(io_out) != DARWIN_D_TTY)
        fail("ioctl(/dev/console, FIODTYPE) did not return D_TTY=3");
    if (guest_vfs_ioctl(&vfs, &ps, con_fd, DARWIN_IOCTL_TIOCGETA, NULL, 0,
                        io_out, &io_len, &handled) != 0 ||
        !handled || io_len != 72 ||
        proc_get_u64(io_out + 0x38) != 9600u ||
        proc_get_u64(io_out + 0x40) != 9600u)
        fail("ioctl(/dev/console, TIOCGETA) 72-byte termios layout mismatch");
    if (guest_vfs_ioctl(&vfs, &ps, con_fd, DARWIN_IOCTL_TIOCGWINSZ, NULL, 0,
                        io_out, &io_len, &handled) != 0 ||
        !handled || io_len != 8 ||
        vfs_u16(io_out + 0) != 24u || vfs_u16(io_out + 2) != 80u)
        fail("ioctl(/dev/console, TIOCGWINSZ) layout mismatch");
    if (guest_vfs_ioctl(&vfs, &ps, con_fd, DARWIN_IOCTL_TIOCGPGRP, NULL, 0,
                        io_out, &io_len, &handled) != 0 ||
        !handled || io_len != 4 || proc_get_u32(io_out) != 1u)
        fail("ioctl(/dev/console, TIOCGPGRP) mismatch");
    if (guest_vfs_ioctl(&vfs, &ps, con_fd, DARWIN_IOCTL_TIOCSETA, io_in, 72,
                        io_out, &io_len, &handled) != 0 || !handled)
        fail("ioctl(/dev/console, TIOCSETA) failed");
    guest_vfs_close(&vfs, con_fd);
    // Open a synthetic regular-like fd in slot 0 and verify ENOTTY + FIONREAD/FIOCLEX/FIONBIO.
    struct guest_fd *rf = &vfs.fds[0];
    memset(rf, 0, sizeof(*rf));
    rf->in_use = true;
    rf->kind = GFD_REG;
    rf->size = 572;
    rf->offset = 100;
    int reg_fd = DARWIN_VFS_FD_BASE;
    if (guest_vfs_ioctl(&vfs, &ps, reg_fd, DARWIN_IOCTL_FIODTYPE, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_ENOTTY || !handled ||
        guest_vfs_ioctl(&vfs, &ps, reg_fd, DARWIN_IOCTL_TIOCGETA, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_ENOTTY || !handled ||
        guest_vfs_ioctl(&vfs, &ps, reg_fd, DARWIN_IOCTL_TIOCGWINSZ, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_ENOTTY || !handled ||
        guest_vfs_ioctl(&vfs, &ps, reg_fd, DARWIN_IOCTL_TIOCGPGRP, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_ENOTTY || !handled)
        fail("ioctl on regular file must return ENOTTY (25)");
    if (guest_vfs_ioctl(&vfs, &ps, reg_fd, DARWIN_IOCTL_FIONREAD, NULL, 0,
                        io_out, &io_len, &handled) != 0 ||
        !handled || io_len != 4 || proc_get_u32(io_out) != 472u)
        fail("ioctl FIONREAD remaining bytes mismatch");
    if (guest_vfs_ioctl(&vfs, &ps, reg_fd, DARWIN_IOCTL_FIOCLEX, NULL, 0,
                        io_out, &io_len, &handled) != 0 ||
        !(rf->fd_flags & DARWIN_FD_CLOEXEC) ||
        guest_vfs_ioctl(&vfs, &ps, reg_fd, DARWIN_IOCTL_FIONCLEX, NULL, 0,
                        io_out, &io_len, &handled) != 0 ||
        (rf->fd_flags & DARWIN_FD_CLOEXEC))
        fail("ioctl FIOCLEX/FIONCLEX mismatch");
    proc_put_u32(io_in, 1u);
    if (guest_vfs_ioctl(&vfs, &ps, reg_fd, DARWIN_IOCTL_FIONBIO, io_in, 4,
                        io_out, &io_len, &handled) != 0 ||
        !(rf->open_flags & DARWIN_O_NONBLOCK))
        fail("ioctl FIONBIO mismatch");
    if (guest_vfs_ioctl(&vfs, &ps, 99, DARWIN_IOCTL_FIODTYPE, NULL, 0,
                        io_out, &io_len, &handled) != DARWIN_EBADF || !handled)
        fail("ioctl on invalid fd must return EBADF");
    guest_vfs_ioctl(&vfs, &ps, 1, UINT32_C(0xdeadbeef), NULL, 0, io_out, &io_len, &handled);
    if (handled) fail("unknown ioctl must stay unhandled");
    // dup / dup2 round-trip.
    int dup_fd = -1;
    if (guest_vfs_dup(&vfs, 1, &dup_fd) != 0 || dup_fd < DARWIN_VFS_FD_BASE ||
        guest_vfs_get_fd(&vfs, dup_fd)->kind != GFD_DEV_CONSOLE ||
        guest_vfs_dup2(&vfs, reg_fd, DARWIN_VFS_FD_BASE + 5) != 0 ||
        guest_vfs_get_fd(&vfs, DARWIN_VFS_FD_BASE + 5)->kind != GFD_REG)
        fail("dup/dup2 failed");
    guest_vfs_close(&vfs, reg_fd);
    guest_vfs_close(&vfs, dup_fd);
    guest_vfs_close(&vfs, DARWIN_VFS_FD_BASE + 5);

    puts("PASS: launchd BSD/MAC wave (__mac_syscall/ioctl/dup2/sigaction/rlimit/statfs64/proc_info/kqueue/memorystatus)");
}

static int check_vfs_sock_client(int fd) {
    struct guest_vfs vfs;
    guest_vfs_init(&vfs, &g_vfs_sock_ops, &fd);
    vfs.sock_fd = fd;
    char resolved[DARWIN_VFS_MAX_PATH + 1] = {0};
    uint8_t st[STAT_BYTES] = {0};
    if (guest_vfs_resolve(&vfs, "/etc/hosts", true, resolved, st) != 0 ||
        strcmp(resolved, "/private/etc/hosts") != 0)
        fail("sock VFS symlink resolution failed");
    int gfd = -1;
    if (guest_vfs_open(&vfs, "/etc/hosts", DARWIN_O_RDONLY, &gfd) != 0)
        fail("sock VFS open failed");
    uint8_t buf[64] = {0};
    size_t got = 0;
    if (guest_vfs_pread(&vfs, guest_vfs_get_fd(&vfs, gfd), 0, buf, sizeof(buf), &got) != 0 ||
        got != strlen("127.0.0.1 localhost\n") ||
        memcmp(buf, "127.0.0.1 localhost\n", got) != 0)
        fail("sock VFS pread mismatch");
    guest_vfs_close(&vfs, gfd);
    char target[DARWIN_VFS_MAX_PATH + 1] = {0};
    size_t tlen = 0;
    if (guest_vfs_readlink_raw(&vfs, "/etc", target, &tlen) != 0 ||
        tlen != strlen("private/etc") || strcmp(target, "private/etc") != 0)
        fail("sock VFS readlink mismatch");
    int dfd = -1;
    if (guest_vfs_open(&vfs, "/private/etc", DARWIN_O_RDONLY | DARWIN_O_DIRECTORY, &dfd) != 0)
        fail("sock VFS open dir failed");
    uint8_t dbuf[256] = {0};
    size_t dbytes = 0;
    uint64_t base_off = 0;
    if (guest_vfs_getdirentries64(&vfs, guest_vfs_get_fd(&vfs, dfd),
                                  dbuf, sizeof(dbuf), &dbytes, &base_off) != 0 || dbytes == 0)
        fail("sock VFS readdir failed");
    bool saw_hosts = false;
    for (size_t off = 0; off < dbytes; ) {
        uint16_t reclen = vfs_u16(dbuf + off + 16);
        if (!strcmp((const char *)(dbuf + off + 21), "hosts")) saw_hosts = true;
        off += reclen;
    }
    if (!saw_hosts) fail("sock VFS readdir missed hosts");
    guest_vfs_close(&vfs, dfd);
    if (guest_vfs_resolve(&vfs, "/missing", true, resolved, st) != DARWIN_ENOENT ||
        guest_vfs_resolve(&vfs, "/dev/dtracehelper", true, resolved, st) != DARWIN_ENOENT)
        fail("sock VFS ENOENT check failed");
    puts("PASS: C <-> Python VfsSocketServer SOCK_SEQPACKET round-trip");
    return 0;
}

static void check_linear_region_and_vfs_log(void) {
    // Allocate a writable code buffer representing a verified executable segment
    // (never executed on host; decoded directly by decode_linear_region).
    uint32_t *code = mmap(NULL, (size_t)page, PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (code == MAP_FAILED) sysfail("mmap test linear region buffer");
    uintptr_t base = (uintptr_t)code;
    struct image img = {0};
    img.count = 1;
    img.base = base;
    img.low = base;
    img.high = base + (uint64_t)page;
    img.exec_mapped = true;
    img.segments[0] = (struct segment){
        .va = base,
        .size = (uint64_t)page,
        .off = 0,
        .bytes = (uint64_t)page,
        .prot = PROT_READ | PROT_EXEC,
    };
    struct excl_plan plan;

    // 1. Straight-line 4 insns stopping strictly before RET.
    const uint32_t sl4[] = {
        0xd503201f, // +0x00: nop
        0x91000400, // +0x04: add x0, x0, #1
        0x91000821, // +0x08: add x1, x1, #2
        0xd5033bbf, // +0x0c: dmb ish
        0xd65f03c0, // +0x10: ret (exit)
    };
    memcpy(code, sl4, sizeof(sl4));
    if (!decode_linear_region(&img, base, 6, &plan) ||
        plan.count != 1 || plan.len_insns != 4 || plan.has_retry ||
        !has_exit(&plan, base + 0x10))
        fail("linear region straight-line 4-insn decode failed");

    // 2. Straight-line 2 insns below minimum threshold (4) must return false.
    const uint32_t sl2[] = {
        0xd503201f, // +0x00: nop
        0x91000400, // +0x04: add x0, x0, #1
        0xd65f03c0, // +0x08: ret
    };
    memcpy(code, sl2, sizeof(sl2));
    if (decode_linear_region(&img, base, 6, &plan))
        fail("linear region accepted straight-line sequence shorter than 4 insns");

    // 3. Tight loop with back-edge to start_pc (while (*p) p++;).
    const uint32_t loop[] = {
        0x39400008, // +0x00: ldrb w8, [x0]
        0x34000068, // +0x04: cbz  w8, +0x10 (exit)
        0x91000400, // +0x08: add  x0, x0, #1
        0x17fffffd, // +0x0c: b    -0x0c (+0x00)
        0xd65f03c0, // +0x10: ret (exit)
    };
    memcpy(code, loop, sizeof(loop));
    if (!decode_linear_region(&img, base, 6, &plan) ||
        plan.count != 1 || !plan.has_retry || !has_exit(&plan, base + 0x10))
        fail("linear region tight loop decode failed");

    // 4. Diamond if/else joining before RET.
    const uint32_t diamond[] = {
        0x34000060, // +0x00: cbz  w0, +0x0c
        0x11000400, // +0x04: add  w0, w0, #1
        0x14000002, // +0x08: b    +0x10
        0x11000800, // +0x0c: add  w0, w0, #2
        0xd65f03c0, // +0x10: ret (exit)
    };
    memcpy(code, diamond, sizeof(diamond));
    if (!decode_linear_region(&img, base, 6, &plan) ||
        plan.count != 1 || plan.has_retry || !has_exit(&plan, base + 0x10))
        fail("linear region diamond CFG decode failed");

    // 5. Unsafe instructions (BL, RET, BR, SVC, MRS TPIDRRO_EL0, LDXR, STXR)
    //    must fail at start_pc and stop strictly AT the unsafe PC after a prefix.
    const uint32_t unsafe_ops[] = {
        0x94000004, // bl +0x10
        0xd65f03c0, // ret
        0xd61f0000, // br x0
        0xd4001001, // svc #0x80
        0xd53bd060, // mrs x0, TPIDRRO_EL0
        0xc85f7c09, // ldxr x9, [x0]
        0xc8097c08, // stxr w9, x8, [x0]
    };
    for (size_t i = 0; i < sizeof(unsafe_ops) / sizeof(unsafe_ops[0]); ++i) {
        code[0] = unsafe_ops[i];
        if (decode_linear_region(&img, base, 6, &plan))
            fail("linear region failed to reject unsafe instruction at start_pc");
        code[0] = 0xd503201f; // nop
        code[1] = 0x91000400; // add x0, x0, #1
        code[2] = 0x91000821; // add x1, x1, #2
        code[3] = 0x91000c42; // add x2, x2, #3
        code[4] = unsafe_ops[i];
        if (!decode_linear_region(&img, base, 6, &plan) ||
            plan.count != 1 || !has_exit(&plan, base + 0x10))
            fail("linear region did not stop strictly at unsafe instruction");
    }

    // 6. Out-of-window branch (b +0x400 > MAX_LINEAR_WINDOW=512) exits AT the branch.
    const uint32_t oow[] = {
        0xd503201f, // +0x00: nop
        0x91000400, // +0x04: add x0, x0, #1
        0x91000821, // +0x08: add x1, x1, #2
        0x91000c42, // +0x0c: add x2, x2, #3
        0x14000100, // +0x10: b +0x400 (out of window)
    };
    memcpy(code, oow, sizeof(oow));
    if (!decode_linear_region(&img, base, 6, &plan) ||
        plan.count != 1 || !has_exit(&plan, base + 0x10))
        fail("linear region out-of-window branch should exit at branch PC");

    // 7. Infinite self-loop (b .) must return false (zero exits).
    code[0] = 0x14000000;
    if (decode_linear_region(&img, base, 6, &plan))
        fail("linear region accepted infinite self-loop");

    // 8. Too many distinct exits (> max_exits) must return false.
    const uint32_t many_exits[] = {
        0x34000100, // +0x00: cbz w0, +0x20 (exit 1)
        0x34000121, // +0x04: cbz w1, +0x28 (exit 2)
        0x34000142, // +0x08: cbz w2, +0x30 (exit 3)
        0x34000163, // +0x0c: cbz w3, +0x38 (exit 4)
        0xd65f03c0, // +0x10: ret (exit 5)
    };
    memcpy(code, many_exits, sizeof(many_exits));
    // Place RETs at the exit targets so they remain inside the executable window.
    code[0x20 / 4] = 0xd65f03c0;
    code[0x28 / 4] = 0xd65f03c0;
    code[0x30 / 4] = 0xd65f03c0;
    code[0x38 / 4] = 0xd65f03c0;
    if (decode_linear_region(&img, base, 4, &plan))
        fail("linear region accepted region exceeding max_exits");
    if (!decode_linear_region(&img, base, 5, &plan) || plan.count != 5)
        fail("linear region rejected 5-exit region when max_exits=5");

    munmap(code, (size_t)page);

    // 9. VFS path log deduplication, bytes_read accumulation, and overflow cap.
    struct vfs_path_log vlog = {0};
    const char *plist = "/System/Library/LaunchDaemons/com.apple.jetsamproperties.D10.plist";
    vfs_path_log_record(&vlog, "open", plist, 0);
    vfs_path_log_record(&vlog, "fstat64", plist, 0);
    vfs_path_log_add_read(&vlog, plist, 4096);
    vfs_path_log_add_read(&vlog, plist, 37198);
    if (vlog.count != 1 || vlog.dropped != 0 ||
        strcmp(vlog.entries[0].path, plist) != 0 ||
        strcmp(vlog.entries[0].last_op, "fstat64") != 0 ||
        vlog.entries[0].last_err != 0 || vlog.entries[0].hits != 2 ||
        vlog.entries[0].bytes_read != 41294)
        fail("vfs_path_log deduplication or bytes_read mismatch");
    vfs_path_log_add_read(&vlog, "/unseen/file", 512);
    if (vlog.count != 2 || strcmp(vlog.entries[1].last_op, "read") != 0 ||
        vlog.entries[1].bytes_read != 512 || vlog.entries[1].hits != 1)
        fail("vfs_path_log unseen read entry mismatch");
    for (unsigned i = 2; i < MAX_VFS_LOG_PATHS + 3; ++i) {
        char p[64];
        snprintf(p, sizeof(p), "/tmp/path_%u", i);
        vfs_path_log_record(&vlog, "stat64", p, 2);
    }
    if (vlog.count != MAX_VFS_LOG_PATHS || vlog.dropped != 3)
        fail("vfs_path_log cap/dropped tracking mismatch");

    // 10. ARM64 FP-chain validator and guest ASCII crash-message preview.
    if (!arm64_fp_next_valid(UINT64_C(0x208100c00), UINT64_C(0x208100d00)) ||
        arm64_fp_next_valid(UINT64_C(0x208100c00), 0) ||
        arm64_fp_next_valid(UINT64_C(0x208100c00), UINT64_C(0x208100c00)) ||
        arm64_fp_next_valid(UINT64_C(0x208100c00), UINT64_C(0x208100b00)) ||
        arm64_fp_next_valid(UINT64_C(0x208100c00), UINT64_C(0x208100d04)) ||
        arm64_fp_next_valid(UINT64_C(0x208100c00), UINT64_C(0x20a100c00)))
        fail("arm64_fp_next_valid validation mismatch");
    char preview[65] = {0};
    const uint8_t msg[] = "os_assumes_failed\nline=1\0junk";
    const uint8_t raw_long[] = "_dispatch_bug_client";
    const uint8_t short_nul[] = "ok\0";
    const uint8_t bin_buf[] = {0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00};
    if (!guest_ascii_preview(msg, sizeof(msg), preview, sizeof(preview)) ||
        strcmp(preview, "os_assumes_failed line=1") != 0 ||
        !guest_ascii_preview(raw_long, sizeof(raw_long) - 1, preview, sizeof(preview)) ||
        strcmp(preview, "_dispatch_bug_client") != 0 ||
        guest_ascii_preview(short_nul, sizeof(short_nul), preview, sizeof(preview)) ||
        guest_ascii_preview(bin_buf, sizeof(bin_buf), preview, sizeof(preview)))
        fail("guest_ascii_preview mismatch");

    // 11. ADRP+ADD crash-string decoder (live 15G77 0x180b2729c..0x180b272a8 encodings).
    const uint32_t crash_win[] = {
        0x90194fe8u, // 0x180b27288: adrp x8, #0x1b3523000
        0xb94ae500u, // 0x180b2728c: ldr  w0, [x8, #0xae4]  (must NOT emit)
        0xf0000014u, // 0x180b27290 (test pc): adrp x20, +0x3000
        0xd0188795u, // adrp x21, #0x1b1c19000 (gCRAnnotations)
        0x91327e94u, // add x20, x20, #0xc9f
        0x911422b5u, // add x21, x21, #0x508
    };
    uint64_t decoded_addrs[4] = {0};
    unsigned decoded_regs[4] = {0};
    size_t n_dec = a64_decode_adrp_add(crash_win, 6, UINT64_C(0x180b27288),
                                       decoded_addrs, decoded_regs, 4);
    if (n_dec != 2 || decoded_regs[0] != 20 || decoded_addrs[0] != UINT64_C(0x180b2ac9f) ||
        decoded_regs[1] != 21 || decoded_addrs[1] != UINT64_C(0x1b1c19508))
        fail("a64_decode_adrp_add mismatch on 15G77 crash window");
    const uint32_t exact_pair[] = {0xf0000014u, 0x91327e94u};
    n_dec = a64_decode_adrp_add(exact_pair, 2, UINT64_C(0x180b2729c),
                                decoded_addrs, decoded_regs, 4);
    if (n_dec != 1 || decoded_regs[0] != 20 || decoded_addrs[0] != UINT64_C(0x180b2ac9f))
        fail("a64_decode_adrp_add exact 0x180b2729c pair mismatch");

    puts("PASS: linear region CFG decoder and VFS path/bytes_read log");
}

int main(int argc, char **argv) {
    if (argc == 3 && !strcmp(argv[1], "--test-vfs-sock")) {
        char *end = NULL;
        long fd = strtol(argv[2], &end, 10);
        if (end == argv[2] || *end || fd < 3 || fd > INT32_MAX)
            fail("invalid --test-vfs-sock fd");
        return check_vfs_sock_client((int)fd);
    }
    if (argc != 4) fail("expected launchd, dyld and cache fixture paths");
    page = sysconf(_SC_PAGESIZE);
    struct image launchd = map_macho(argv[1], SYSTEM_MAIN, false, false);
    struct image dyld = map_macho(argv[2], DYLINKER, false, false);
    size_t size;
    struct image cache = map_cache(argv[3], &size, true, false);
    // The diagnostic may enter dyld; map-only may not make even dyld executable.
    check_permissions(dyld.entry, "r-xp");
    struct image inspected_dyld = map_macho(argv[2], DYLINKER, true, false);
    check_permissions(inspected_dyld.entry, "r--p");
    if (inspected_dyld.exec_mapped || launchd.exec_mapped || cache.exec_mapped)
        fail("unexpected exec_mapped flag without allow_exec");
    puts("PASS: dyld text is non-executable during map-only inspection");
    check_permissions(cache.segments[0].va, "r--p");
    check_permissions(cache.segments[1].va, "rw-p");
    check_permissions(cache.segments[2].va, "r--p");
    check_permissions(launchd.entry, "r--p");
    uintptr_t start = launchd.header + DARWIN_PAGE;
    check_permissions(start, "r--p");
    if (!linkedit_advice(&launchd, start, DARWIN_PAGE) ||
        linkedit_advice(&launchd, launchd.header, DARWIN_PAGE) ||
        linkedit_advice(&launchd, start + 1, DARWIN_PAGE) ||
        linkedit_advice(&launchd, start, DARWIN_PAGE - 1) ||
        linkedit_advice(&launchd, start, 2 * DARWIN_PAGE) ||
        linkedit_advice(&launchd, start, 0) ||
        linkedit_advice(&launchd, start + DARWIN_PAGE, UINT64_MAX - DARWIN_PAGE + 1))
        fail("unexpected __LINKEDIT advice range");
    puts("PASS: MADV_FREE accepts only complete read-only __LINKEDIT pages");
    puts("PASS: launchd and cache text are non-executable without allow_exec");

    // Verify allow_exec grants PROT_EXEC strictly to executable text segments
    // while keeping cache data RW (non-exec) and __LINKEDIT / cache RO read-only.
    munmap((void *)launchd.base, launchd.high - launchd.low);
    munmap((void *)cache.base, cache.high - cache.low);
    struct image exec_launchd = map_macho(argv[1], SYSTEM_MAIN, false, true);
    struct image exec_cache = map_cache(argv[3], &size, true, true);
    if (!exec_launchd.exec_mapped || !exec_cache.exec_mapped)
        fail("allow_exec did not set exec_mapped");
    check_permissions(exec_launchd.entry, "r-xp");
    check_permissions(exec_launchd.header + DARWIN_PAGE, "r--p");
    check_permissions(exec_cache.segments[0].va, "r-xp");
    check_permissions(exec_cache.segments[1].va, "rw-p");
    check_permissions(exec_cache.segments[2].va, "r--p");
    check_darwin_call_and_sysctl(&dyld, &exec_cache, &exec_launchd);
    check_exclusive_decoder(&exec_cache);
    check_guest_vm(&dyld);
    check_mig_server();
    check_pending_step_and_bsd_helpers();
    check_darwin_low_va(&dyld, &exec_launchd);
    check_darwin_vfs();
    check_launchd_bsd_mac_wave();
    check_linear_region_and_vfs_log();
    // Inspection mode must still strip PROT_EXEC even if allow_exec is passed.
    munmap((void *)exec_launchd.base, exec_launchd.high - exec_launchd.low);
    struct image inspected_exec = map_macho(argv[1], SYSTEM_MAIN, true, true);
    check_permissions(inspected_exec.entry, "r--p");
    if (inspected_exec.exec_mapped)
        fail("inspect_only must never map executable pages");
    puts("PASS: allow_exec enables r-xp only on verified text segments; inspect_only stays r--p");
}
