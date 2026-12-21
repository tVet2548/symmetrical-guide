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
    // Inspection mode must still strip PROT_EXEC even if allow_exec is passed.
    munmap((void *)exec_launchd.base, exec_launchd.high - exec_launchd.low);
    struct image inspected_exec = map_macho(argv[1], SYSTEM_MAIN, true, true);
    check_permissions(inspected_exec.entry, "r--p");
    if (inspected_exec.exec_mapped)
        fail("inspect_only must never map executable pages");
    puts("PASS: allow_exec enables r-xp only on verified text segments; inspect_only stays r--p");
}
