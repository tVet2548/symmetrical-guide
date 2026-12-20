// Check actual Linux page protections without executing any guest code.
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

int main(int argc, char **argv) {
    if (argc != 4) fail("expected launchd, dyld and cache fixture paths");
    page = sysconf(_SC_PAGESIZE);
    struct image launchd = map_macho(argv[1], SYSTEM_MAIN, false);
    struct image dyld = map_macho(argv[2], DYLINKER, false);
    size_t size;
    struct image cache = map_cache(argv[3], &size, true);
    // The diagnostic may enter dyld; map-only may not make even dyld executable.
    check_permissions(dyld.entry, "r-xp");
    struct image inspected_dyld = map_macho(argv[2], DYLINKER, true);
    check_permissions(inspected_dyld.entry, "r--p");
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
    puts("PASS: launchd and cache text are non-executable");
}
