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
        decode_exclusive_sequence(too_many, 7, base, cache, &plan))
        fail("exclusive decoder accepted unsafe sequence");

    const uint32_t oob[] = {0x885ffc09, 0x3507ffa9, 0x88097c08, 0x35ffffa9};
    if (decode_exclusive_sequence(oob, 4, base, cache, &plan))
        fail("exclusive decoder accepted out-of-image exit");

    puts("PASS: exclusive sequence decoder (loops, single-attempt, CLREX/DMB/TBNZ, rejections)");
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
    struct guest_mig_env env = {
        .host_port = 5,
        .thread_port = 3,
        .calendar_clock_port = &cal_port,
        .system_clock_port = &sys_port,
        .thread_send_refs = &thread_refs,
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

    // 8. Unknown MIG ID must return false so the tracer dumps full header+payload.
    mig_put_header(req, 0x1513, 32, 6, 9999);
    mig_put_u32(req + 8, 5);
    if (dispatch_mig_message(&env, req, 32, 6, rep, 320, &rep_len, &msgh_id, &kr, &op))
        fail("unknown MIG message should return false");

    puts("PASS: Mach IPC/MIG server (host_info/stats/version/page_size/clocks/ports/task/sem)");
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
        !pst.registered || features != 0 ||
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

int main(int argc, char **argv) {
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
    // Inspection mode must still strip PROT_EXEC even if allow_exec is passed.
    munmap((void *)exec_launchd.base, exec_launchd.high - exec_launchd.low);
    struct image inspected_exec = map_macho(argv[1], SYSTEM_MAIN, true, true);
    check_permissions(inspected_exec.entry, "r--p");
    if (inspected_exec.exec_mapped)
        fail("inspect_only must never map executable pages");
    puts("PASS: allow_exec enables r-xp only on verified text segments; inspect_only stays r--p");
}
