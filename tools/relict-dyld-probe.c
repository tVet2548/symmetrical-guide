// Linux/AArch64 milestone harness. The traced child cannot make host syscalls.
#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#include <time.h>

enum { MAX_SEGMENTS = 64, DARWIN_PAGE = 16384, TASK_PORT = 1 };
struct file { const uint8_t *data; size_t size; int fd; };
struct segment { uint64_t va, size, off, bytes; int prot; };
struct image {
    struct segment segments[MAX_SEGMENTS];
    size_t count;
    uint64_t low, high, entry;
    uintptr_t base, header;
    bool relative_entry, exec_mapped;
    uint64_t linkedit_va, linkedit_bytes;
};
static long page;

static void fail(const char *message) {
    fflush(stdout);
    fprintf(stderr, "FAIL: %s\n", message);
    exit(1);
}
static void sysfail(const char *message) {
    fflush(stdout);
    perror(message);
    exit(1);
}
static uint32_t u32(const uint8_t *p) {
    uint32_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}
static uint64_t u64(const uint8_t *p) {
    uint64_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}
static bool fits(uint64_t off, uint64_t n, uint64_t size) {
    return off <= size && n <= size - off;
}
static bool valid_protections(uint32_t maximum, uint32_t initial) {
    // The supported profile uses Darwin's R/W/X bits. Initial permissions
    // cannot grant more than the image declares as its maximum.
    return !(maximum & ~7u) && !(initial & ~maximum);
}
static struct file open_image(const char *path) {
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) sysfail(path);
    struct stat st;
    if (fstat(fd, &st) < 0) sysfail(path);
    if (!S_ISREG(st.st_mode) || st.st_size < 32 || st.st_size > INT64_C(4)*1024*1024*1024)
        fail("expected a regular Mach-O/cache file with a supported size");
    void *p = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
    if (p == MAP_FAILED) sysfail(path);
    return (struct file){p, (size_t)st.st_size, fd};
}
static void close_image(struct file file) {
    munmap((void *)file.data, file.size);
    close(file.fd);
}
static void add_segment(struct image *im, struct segment s, struct file file) {
    if (im->count == MAX_SEGMENTS || !s.size || s.va % page || s.off % page ||
        s.size > UINT64_MAX - (page - 1) || s.bytes > s.size ||
        !fits(s.off, s.bytes, file.size) || (s.prot & ~7) ||
        ((s.prot & 6) == 6))
        fail("invalid segment range, page alignment or permissions");
    s.size = (s.size + page - 1) & ~(uint64_t)(page - 1);
    if (!fits(s.va, s.size, UINTPTR_MAX))
        fail("segment address overflow");
    for (size_t i = 0; i < im->count; ++i) {
        struct segment t = im->segments[i];
        if (s.va < t.va + t.size && t.va < s.va + s.size)
            fail("overlapping mapped segments");
    }
    im->segments[im->count++] = s;
    if (s.va < im->low) im->low = s.va;
    if (s.va + s.size > im->high) im->high = s.va + s.size;
}
static void *reserve_at(uint64_t va, size_t size) {
    if (!va) fail("refusing a fixed mapping at address zero");
    // A hint, not MAP_FIXED: never replace unrelated host mappings.
    void *p = mmap((void *)(uintptr_t)va, size, PROT_NONE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) sysfail("reserve fixed guest window");
    if ((uintptr_t)p != va) {
        munmap(p, size);
        fail("requested guest window unavailable");
    }
    return p;
}
// iOS 11 ARM64 (xnu-4570 / objc4) user VA limits:
// - MACH_VM_MAX_ADDRESS = 0x0000000fc0000000 (63 GiB, below commpage at 0xfffffc000)
// - ISA_MASK            = 0x0000000ffffffff8 (36-bit non-pointer isa class mask)
// - FAST_DATA_MASK      = 0x00007ffffffffff8 (47-bit class_data_bits_t mask; strips bit 47+)
// Start above launchd (0x100000000), dyld_shared_cache (0x180000000..), and
// libmalloc's nano probe window (0x1c0000000..0x1e0000000).
#define DARWIN_ARM64_VM_LOW_MIN     UINT64_C(0x0000000200000000)
#define DARWIN_ARM64_VM_MAX_ADDR    UINT64_C(0x0000000fc0000000)
#define DARWIN_ARM64_ISA_MASK       UINT64_C(0x0000000ffffffff8)
#define DARWIN_ARM64_FAST_DATA_MASK UINT64_C(0x00007ffffffffff8)
#define DARWIN_ARM64_VM_SLOT_STEP   UINT64_C(0x0000000008000000) // 128 MiB step

static bool darwin_ptr_mask_safe(uint64_t addr, size_t len) {
    if (!len || addr < DARWIN_ARM64_VM_LOW_MIN || addr >= DARWIN_ARM64_VM_MAX_ADDR)
        return false;
    if (len > DARWIN_ARM64_VM_MAX_ADDR - addr)
        return false;
    uint64_t last_aligned = (addr + (uint64_t)(len - 1)) & ~UINT64_C(7);
    return (last_aligned & DARWIN_ARM64_ISA_MASK) == last_aligned &&
           (last_aligned & DARWIN_ARM64_FAST_DATA_MASK) == last_aligned;
}

static void *mmap_darwin_low(size_t len, int prot, size_t align, const char *label) {
    if (!len || !align || (align & (align - 1)) != 0 ||
        align > DARWIN_ARM64_VM_SLOT_STEP ||
        len > DARWIN_ARM64_VM_MAX_ADDR - DARWIN_ARM64_VM_LOW_MIN)
        fail(label);
    uint64_t max_start = DARWIN_ARM64_VM_MAX_ADDR - (uint64_t)len;
    for (uint64_t cand = DARWIN_ARM64_VM_LOW_MIN; cand <= max_start; cand += DARWIN_ARM64_VM_SLOT_STEP) {
        if (cand & (align - 1)) continue;
#ifdef MAP_FIXED_NOREPLACE
        void *p = mmap((void *)(uintptr_t)cand, len, prot,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (p == MAP_FAILED) {
            if (errno == EEXIST) continue;
            sysfail(label);
        }
        if ((uintptr_t)p != cand || !darwin_ptr_mask_safe((uint64_t)(uintptr_t)p, len)) {
            munmap(p, len);
            fail(label);
        }
        return p;
#else
        // Hint only (never MAP_FIXED): reject out-of-window or misaligned placements.
        void *p = mmap((void *)(uintptr_t)cand, len, prot,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (p == MAP_FAILED) sysfail(label);
        uintptr_t got = (uintptr_t)p;
        if (darwin_ptr_mask_safe((uint64_t)got, len) && (got & (align - 1)) == 0)
            return p;
        munmap(p, len);
#endif
    }
    fail(label);
    return NULL;
}
static void map_darwin_commpage(void) {
    // XNU 4570 osfmk/arm/cpu_capabilities.h and arm/commpage/commpage.c.
    // Advertise the Darwin AArch64 16 KiB profile, not Linux's host page size.
    const uint64_t base = UINT64_C(0xfffffc000);
    uint8_t *p = reserve_at(base, DARWIN_PAGE);
    if (mprotect(p, DARWIN_PAGE, PROT_READ | PROT_WRITE) < 0)
        sysfail("initialize Darwin commpage");
    const uint16_t version = 3;
    const uint32_t spin_count = 1;
    const uint64_t mem_size = UINT64_C(2) * 1024 * 1024 * 1024;
    memcpy(p + 0x01e, &version, sizeof(version));
    p[0x022] = 1;   // _COMM_PAGE_NCPUS
    p[0x025] = 14;  // _COMM_PAGE_USER_PAGE_SHIFT_64
    memcpy(p + 0x02c, &spin_count, sizeof(spin_count));
    p[0x034] = 1;   // _COMM_PAGE_ACTIVE_CPUS
    p[0x035] = 1;   // _COMM_PAGE_PHYSICAL_CPUS
    p[0x036] = 1;   // _COMM_PAGE_LOGICAL_CPUS
    p[0x037] = 14;  // _COMM_PAGE_KERNEL_PAGE_SHIFT
    memcpy(p + 0x038, &mem_size, sizeof(mem_size)); // _COMM_PAGE_MEMORY_SIZE
    // Leave clock/feature fields unadvertised so time traps go through XNU trap -3.
    if (mprotect(p, DARWIN_PAGE, PROT_READ) < 0)
        sysfail("protect Darwin commpage");
    printf("Commpage: %#" PRIx64 " read-only, version %u, ARM64/kernel page shift %u/%u\n",
           base, (unsigned)p[0x01e], (unsigned)p[0x025], (unsigned)p[0x037]);
}
static bool exec_contains(struct image im, uintptr_t pc, size_t n) {
    for (size_t i = 0; i < im.count; ++i) {
        struct segment s = im.segments[i];
        uintptr_t base = im.base + (s.va - im.low);
        if ((s.prot & PROT_EXEC) && pc >= base && fits(pc - base, n, s.bytes))
            return true;
    }
    return false;
}
enum image_role { DYLINKER, FIXTURE, SYSTEM_MAIN, FRESH_FIXTURE };

// The system executable is mapped at zero slide. Only accept complete
// guest pages within the immutable, file-supplied part of __LINKEDIT.
static inline bool linkedit_advice(const struct image *im, uint64_t addr, uint64_t len) {
    return im && addr && len && !(addr % DARWIN_PAGE) && !(len % DARWIN_PAGE) &&
           addr >= im->linkedit_va && fits(addr - im->linkedit_va, len, im->linkedit_bytes);
}

static struct image map_macho(const char *path, enum image_role role,
                              bool inspect_only, bool allow_exec) {
    bool dylinker = role == DYLINKER;
    bool relative_entry = false;
    struct file file = open_image(path);
    if (role == FRESH_FIXTURE || role == SYSTEM_MAIN) {
        struct stat st;
        if (fstat(file.fd, &st)) sysfail("fixture credentials");
        if (st.st_mode & (S_ISUID | S_ISGID)) fail("set-ID fixture unsupported");
    }
    const uint8_t *p = file.data;
    uint32_t n = u32(p + 16), cmds = u32(p + 20), type = u32(p + 12);
    if (u32(p) != 0xfeedfacf || u32(p + 4) != 0x0100000c ||
        (u32(p + 8) & 0xffffff) > 1 || type != (dylinker ? 7u : 2u) ||
        !fits(32, cmds, file.size) || n > cmds / 8)
        fail("unsupported thin ARM64 Mach-O header");
    struct image im = {.low = UINT64_MAX};
    bool has_dyld_path = false, has_entry = false;
    uint64_t off = 32;
    for (uint32_t i = 0; i < n; ++i) {
        if (!fits(off, 8, 32u + (uint64_t)cmds))
            fail("truncated Mach-O command");
        const uint8_t *cmd = p + off;
        uint32_t kind = u32(cmd), length = u32(cmd + 4);
        if (length < 8 || length % 8 || !fits(off, length, 32u + (uint64_t)cmds))
            fail("bad Mach-O command length");
        if (kind == 0x19) {  // LC_SEGMENT_64
            if (length < 72 || u32(cmd + 64) > (length - 72) / 80)
                fail("truncated Mach-O segment");
            if (!valid_protections(u32(cmd + 56), u32(cmd + 60)))
                fail("invalid Mach-O segment protection limits");
            struct segment s = {u64(cmd + 24), u64(cmd + 32), u64(cmd + 40),
                                u64(cmd + 48), (int)u32(cmd + 60)};
            if (!s.size && s.bytes) fail("file bytes without virtual segment");
            if (s.size && (s.prot || s.bytes)) add_segment(&im, s, file);
            if (role == SYSTEM_MAIN && !memcmp(cmd + 8, "__LINKEDIT\0\0\0\0\0", 16)) {
                if (im.linkedit_bytes || !s.bytes || s.prot != PROT_READ)
                    fail("invalid read-only __LINKEDIT");
                im.linkedit_va = s.va;
                im.linkedit_bytes = s.bytes;
            }
        } else if ((dylinker || role == SYSTEM_MAIN) && kind == 5) {  // LC_UNIXTHREAD
            if (has_entry || length != 288 || u32(cmd + 8) != 6 || u32(cmd + 12) != 68)
                fail("unsupported ARM64 thread state");
            has_entry = true;
            im.entry = u64(cmd + 272);
        } else if (role == SYSTEM_MAIN && kind == 0x80000028) {  // LC_MAIN
            if (length != 24 || has_entry) fail("invalid system executable entry command");
            has_entry = relative_entry = true;
            im.entry = u64(cmd + 8);
        } else if (!dylinker && kind == 0xe) {  // LC_LOAD_DYLINKER
            static const char expected[] = "/usr/lib/dyld";
            if (length < 12) fail("truncated dylinker path");
            uint32_t pathoff = u32(cmd + 8);
            if (has_dyld_path || pathoff < 12 || !fits(pathoff, sizeof(expected), length) ||
                memcmp(cmd + pathoff, expected, sizeof(expected)))
                fail("unsupported dylinker path");
            has_dyld_path = true;
        }
        off += length;
    }
    if (off != 32u + (uint64_t)cmds || !im.count ||
        im.high - im.low > UINT64_C(128)*1024*1024 ||
        (dylinker ? (!has_entry || im.entry % 4 || im.entry < im.low || im.entry >= im.high)
                  : !has_dyld_path))
        fail("missing or unsupported Mach-O load layout");
    size_t span = im.high - im.low;
    if (dylinker) {
        void *p = mmap_darwin_low(span, PROT_NONE, DARWIN_PAGE,
                                  "reserve dyld in Darwin low VA");
        im.base = (uintptr_t)p;
    } else {
        im.base = (uintptr_t)reserve_at(im.low, span);
    }
    for (size_t i = 0; i < im.count; ++i) {
        struct segment s = im.segments[i];
        uint8_t *p = (uint8_t *)(im.base + (s.va - im.low));
        if (mprotect(p, s.size, PROT_READ | PROT_WRITE) < 0) sysfail("stage segment");
        memcpy(p, file.data + s.off, s.bytes);
        // Map executable text with PROT_EXEC only outside map-only inspection;
        // SYSTEM_MAIN additionally requires verified sealed execution mode.
        int prot = (inspect_only || (role == SYSTEM_MAIN && !allow_exec))
                       ? (s.prot & ~PROT_EXEC)
                       : s.prot;
        if (prot & PROT_EXEC) {
            __builtin___clear_cache((char *)p, (char *)p + s.bytes);
            im.exec_mapped = true;
        }
        if (mprotect(p, s.size, prot) < 0) sysfail("protect Mach-O segment");
        if (!s.off && s.bytes >= 32u + (uint64_t)cmds && (s.prot & PROT_READ)) {
            if (im.header) fail("ambiguous Mach-O header mapping");
            im.header = (uintptr_t)p;
        }
    }
    if (!im.header) fail("Mach-O header is not readable in guest");
    if (dylinker) {
        im.entry = im.base + (im.entry - im.low);
        if (!exec_contains(im, im.entry, 4)) fail("dyld entry outside executable segment");
    } else if (role == SYSTEM_MAIN) {
        // dyld 551 getThreadPC uses the mapped header; getMain uses an
        // ARM_THREAD_STATE64 PC. The main image here has zero slide.
        if (!has_entry) fail("missing system executable entry");
        if (relative_entry) {
            if (im.entry > UINTPTR_MAX - im.header) fail("system executable entry overflow");
            im.entry += im.header;
        }
        if (im.entry % 4 || !exec_contains(im, im.entry, 4) ||
            (im.entry >= im.header && im.entry - im.header < 32ULL + cmds))
            fail("invalid system executable entry address");
        im.relative_entry = relative_entry;
    }
    close_image(file);
    return im;
}
// dyld 551 SharedCacheRuntime.cpp: even at zero slide, v2 rebasing
// removes the next-link bits from each pointer in private cache data.
// Only accept the single-chain, zero-value-add layout measured on 15G77.
static void rebase_cache_data(struct file file, struct segment data) {
    if (file.size < 72) fail("missing slide fields");
    uint64_t off = u64(file.data + 56), length = u64(file.data + 64);
    if (length < 40 || !fits(off, length, file.size)) fail("invalid slide range");
    const uint8_t *info = file.data + off;
    uint32_t starts = u32(info + 8), count = u32(info + 12);
    const uint64_t mask = UINT64_C(0x00ffff0000000000);
    if (u32(info) != 2 || u32(info + 4) != 4096 || starts < 40 ||
        (uint64_t)count * 4096 != data.size || !fits(starts, (uint64_t)count * 2, length) ||
        u32(info + 20) || u64(info + 24) != mask || u64(info + 32))
        fail("unsupported cache slide layout");
    size_t links = 0;
    for (uint32_t i = 0; i < count; ++i) {
        uint16_t start;
        memcpy(&start, info + starts + 2 * i, sizeof(start));
        if (start == 0x4000) continue;
        uint8_t *page_data = (uint8_t *)(uintptr_t)data.va + (size_t)i * 4096;
        for (uint32_t pos = start * 4;;) {
            if (pos > 4096 - 8) fail("cache chain outside page");
            uint64_t raw = u64(page_data + pos);
            uint32_t delta = (uint32_t)((raw & mask) >> 38);
            uint64_t value = raw & ~mask;
            memcpy(page_data + pos, &value, sizeof(value));
            ++links;
            if (!delta) break;
            if (delta < 8) fail("overlapping cache chain");
            pos += delta;
        }
    }
    printf("Cache data: v2 pages=%u links=%zu (private, non-executable)\n", count, links);
}

static struct image map_cache(const char *path, size_t *size,
                              bool private_data, bool allow_exec) {
    struct file file = open_image(path);
    const uint8_t *p = file.data;
    *size = file.size;
    size_t arch = 7;
    while (arch < 16 && p[arch] == ' ') ++arch;
    uint32_t off = u32(p + 16), count = u32(p + 20);
    if (memcmp(p, "dyld_v1", 7) || arch > 10 || memcmp(p + arch, "arm64", 5) ||
        (p[arch + 5] != 0 && p[arch + 5] != ' ') || off < 32 ||
        !count || count > MAX_SEGMENTS || !fits(off, (uint64_t)count * 32, file.size))
        fail("unsupported 15G77 shared-cache mapping table");
    struct image im = {.low = UINT64_MAX};
    for (size_t i = 0; i < count; ++i) {
        const uint8_t *m = p + off + i * 32;
        if (!valid_protections(u32(m + 24), u32(m + 28)))
            fail("invalid shared-cache protection limits");
        uint64_t sz = u64(m + 8);
        if (sz % page) fail("unaligned shared-cache range");
        add_segment(&im, (struct segment){u64(m), sz, u64(m + 16), sz,
                                        (int)u32(m + 28)}, file);
    }
    if (im.high - im.low > UINT64_C(4)*1024*1024*1024)
        fail("cache window exceeds the milestone limit");
    im.base = (uintptr_t)reserve_at(im.low, im.high - im.low);
    for (size_t i = 0; i < im.count; ++i) {
        struct segment s = im.segments[i];
        // dyld 551 SharedCacheRuntime.cpp: honor declared permissions.
        // Only the zero-slide 15G77 RW mapping gets private writes; text gets
        // PROT_EXEC solely in verified sealed execution mode.
        int prot = s.prot & PROT_READ;
        if (private_data) {
            static const int expected[] = {PROT_READ | PROT_EXEC, PROT_READ | PROT_WRITE, PROT_READ};
            if (im.count != 3 || s.prot != expected[i]) fail("unexpected cache layout");
            if (i == 0 && allow_exec) prot |= PROT_EXEC;
            if (i == 1) prot |= PROT_WRITE;
        }
        if (mmap((void *)(uintptr_t)s.va, s.size, prot,
                 MAP_PRIVATE | MAP_FIXED, file.fd, s.off) == MAP_FAILED)
            sysfail("map cache segment");
        if (prot & PROT_EXEC) im.exec_mapped = true;
    }
    if (private_data) rebase_cache_data(file, im.segments[1]);
    close_image(file);
    return im;
}

enum { STAT_BYTES = 144, CACHE_FILES = 4 };
struct cache_record { uint8_t present, stat[STAT_BYTES]; };

// These are isolated diagnostic identities, never real launchd jobs or PID 1.
struct system_target {
    const char *option, *path, *label;
    unsigned fixture_pid;
    bool large_job;
};

static const struct system_target targets[] = {
    {"launchd", "/sbin/launchd", "Launchd", 2, false},
    {"backboardd", "/usr/libexec/backboardd", "backboardd", 3, true},
    {"springboard", "/System/Library/CoreServices/SpringBoard.app/SpringBoard", "SpringBoard", 4, true},
};

struct guest_vm_arena;
struct guest_vfs;

struct trace_options {
    const struct cache_record *records;
    bool denial, credentials, region, diagnostic, allow_exec;
    uint64_t max_steps;
    uintptr_t stack_low, stack_high;
    uint64_t cache_base, cache_end;
    const struct image *cache, *system_main;
    struct guest_vm_arena *vm;
    struct guest_vfs *vfs;
    const struct system_target *target;
};

static uintptr_t build_stack(uintptr_t header, const char *path, struct trace_options *opts) {
    const char prefix[] = "executable_path=";
    size_t path_bytes = strlen(path) + 1;
    if (path_bytes > 1024) fail("startup path too long");
    const size_t stack_size = 1024 * 1024;
    size_t stack_align = (size_t)page > (size_t)DARWIN_PAGE ? (size_t)page : (size_t)DARWIN_PAGE;
    unsigned char *guard = mmap_darwin_low((size_t)page + stack_size, PROT_NONE,
                                           stack_align,
                                           "reserve guest stack in Darwin low VA");
    unsigned char *bottom = guard + page;
    if (mprotect(bottom, stack_size, PROT_READ | PROT_WRITE) < 0) sysfail("protect guest stack");
    uint64_t random;
    if (getrandom(&random, sizeof(random), 0) != sizeof(random)) sysfail("getrandom");
    char canary[40];
    snprintf(canary, sizeof(canary), "stack_guard=0x%016" PRIx64, random & ~UINT64_C(0xff));
    unsigned char *top = bottom + stack_size;
    opts->stack_low = (uintptr_t)bottom;
    opts->stack_high = (uintptr_t)top;
    top -= path_bytes;
    memcpy(top, path, path_bytes);
    uintptr_t argv0 = (uintptr_t)top;
    top -= path_bytes;
    memcpy(top, path, path_bytes);
    top -= sizeof(prefix) - 1;
    memcpy(top, prefix, sizeof(prefix) - 1);
    uintptr_t apple0 = (uintptr_t)top;
    top -= strlen(canary) + 1;
    memcpy(top, canary, strlen(canary) + 1);
    // xnu enters dyld with the main Mach header, argc, then NULL-terminated
    // argv, envp and apple vectors. The hardware stack pointer is 16-byte aligned.
    uint64_t words[] = {header, 1, argv0, 0, 0, apple0, (uintptr_t)top, 0};
    uintptr_t sp = ((uintptr_t)top - sizeof(words)) & ~(uintptr_t)15;
    memcpy((void *)sp, words, sizeof(words));
    return sp;
}

// XNU 4570 osfmk/kern/cs_blobs.h, sys/codesign.h, sys/errno.h, sys/sysctl.h.
enum {
    CS_OPS_STATUS = 0,
    CS_VALID = 0x00000001u,
    CS_PLATFORM_BINARY = 0x04000000u,
    CS_SIGNED = 0x20000000u,
    DARWIN_EPERM = 1,
    DARWIN_ENOENT = 2,
    DARWIN_ESRCH = 3,
    DARWIN_EIO = 5,
    DARWIN_EBADF = 9,
    DARWIN_ENOMEM = 12,
    DARWIN_EACCES = 13,
    DARWIN_EFAULT = 14,
    DARWIN_EEXIST = 17,
    DARWIN_ENOTDIR = 20,
    DARWIN_EISDIR = 21,
    DARWIN_EINVAL = 22,
    DARWIN_EMFILE = 24,
    DARWIN_ENOTTY = 25,
    DARWIN_ESPIPE = 29,
    DARWIN_EROFS = 30,
    DARWIN_ENOTSUP = 45,
    DARWIN_ELOOP = 62,
    DARWIN_ENAMETOOLONG = 63,
    DARWIN_ENOSYS = 78,
    DARWIN_O_ACCMODE = 0x0003,
    DARWIN_O_RDONLY = 0x0000,
    DARWIN_O_WRONLY = 0x0001,
    DARWIN_O_RDWR = 0x0002,
    DARWIN_O_NONBLOCK = 0x0004,
    DARWIN_O_APPEND = 0x0008,
    DARWIN_O_NOFOLLOW = 0x0100,
    DARWIN_O_CREAT = 0x0200,
    DARWIN_O_TRUNC = 0x0400,
    DARWIN_O_EXCL = 0x0800,
    DARWIN_O_DIRECTORY = 0x100000,
    DARWIN_O_CLOEXEC = 0x1000000,
    DARWIN_AT_FDCWD = -2,
    DARWIN_AT_EACCESS = 0x0010,
    DARWIN_AT_SYMLINK_NOFOLLOW = 0x0020,
    DARWIN_F_DUPFD = 0,
    DARWIN_F_GETFD = 1,
    DARWIN_F_SETFD = 2,
    DARWIN_F_GETFL = 3,
    DARWIN_F_SETFL = 4,
    DARWIN_F_GETPATH = 50,
    DARWIN_F_DUPFD_CLOEXEC = 67,
    DARWIN_FD_CLOEXEC = 1,
    DARWIN_DT_UNKNOWN = 0,
    DARWIN_DT_FIFO = 1,
    DARWIN_DT_CHR = 2,
    DARWIN_DT_DIR = 4,
    DARWIN_DT_BLK = 6,
    DARWIN_DT_REG = 8,
    DARWIN_DT_LNK = 10,
    DARWIN_DT_SOCK = 12,
    DARWIN_VFS_PROTO_VERSION = 1,
    DARWIN_VFS_OP_LSTAT = 1,
    DARWIN_VFS_OP_READLINK = 2,
    DARWIN_VFS_OP_READ_AT = 3,
    DARWIN_VFS_OP_READDIR = 4,
    DARWIN_VFS_MAX_PATH = 1023,
    DARWIN_VFS_MAX_READ = 65536,
    DARWIN_VFS_MAX_SYMLINKS = 16,
    DARWIN_VFS_FD_BASE = 10,
    DARWIN_VFS_FD_MAX = 64,
    DARWIN_ATTR_BIT_MAP_COUNT = 5,
    DARWIN_FSOPT_NOFOLLOW = 0x1,
    DARWIN_ATTR_CMN_NAME = 0x00000001u,
    DARWIN_ATTR_CMN_OBJTYPE = 0x00000008u,
    DARWIN_ATTR_CMN_OBJID = 0x00000020u,
    DARWIN_KERN_SUCCESS = 0,
    DARWIN_KERN_INVALID_ADDRESS = 1,
    DARWIN_KERN_PROTECTION_FAILURE = 2,
    DARWIN_KERN_NO_SPACE = 3,
    DARWIN_KERN_INVALID_ARGUMENT = 4,
    DARWIN_KERN_FAILURE = 5,
    DARWIN_KERN_INVALID_TASK = 16,
    DARWIN_VM_PROT_NONE = 0,
    DARWIN_VM_PROT_READ = 1,
    DARWIN_VM_PROT_WRITE = 2,
    DARWIN_VM_PROT_EXECUTE = 4,
    DARWIN_VM_PROT_DEFAULT = 3,
    DARWIN_VM_PROT_ALL = 7,
    DARWIN_VM_PROT_COPY = 0x10,
    DARWIN_VM_FLAGS_FIXED = 0x0,
    DARWIN_VM_FLAGS_ANYWHERE = 0x1,
    DARWIN_VM_FLAGS_OVERWRITE = 0x4000,
    DARWIN_MAP_SHARED = 0x0001,
    DARWIN_MAP_PRIVATE = 0x0002,
    DARWIN_MAP_FIXED = 0x0010,
    DARWIN_MAP_ANON = 0x1000,
    DARWIN_SIG_BLOCK = 1,
    DARWIN_SIG_UNBLOCK = 2,
    DARWIN_SIG_SETMASK = 3,
    DARWIN_NSIG = 32,
    DARWIN_SIGKILL = 9,
    DARWIN_SIGSTOP = 17,
    DARWIN_SIGCANTMASK = (1u << 8) | (1u << 16), // SIGKILL (9), SIGSTOP (17)
    DARWIN_RLIMIT_CPU = 0,
    DARWIN_RLIMIT_FSIZE = 1,
    DARWIN_RLIMIT_DATA = 2,
    DARWIN_RLIMIT_STACK = 3,
    DARWIN_RLIMIT_CORE = 4,
    DARWIN_RLIMIT_AS = 5,
    DARWIN_RLIMIT_MEMLOCK = 6,
    DARWIN_RLIMIT_NPROC = 7,
    DARWIN_RLIMIT_NOFILE = 8,
    DARWIN_RLIM_NLIMITS = 9,
    DARWIN_RUSAGE_SELF = 0,
    DARWIN_RUSAGE_CHILDREN = -1,
    DARWIN_RUSAGE_BYTES = 144,
    DARWIN_STATFS64_BYTES = 2168,
    DARWIN_MNT_RDONLY = 0x00000001u,
    DARWIN_MNT_LOCAL = 0x00001000u,
    DARWIN_MNT_ROOTFS = 0x00004000u,
    DARWIN_PROC_INFO_CALL_PIDINFO = 2,
    DARWIN_PROC_PIDTBSDINFO = 3,
    DARWIN_PROC_PIDTASKINFO = 4,
    DARWIN_PROC_PIDPATHINFO = 11,
    DARWIN_PROC_PIDREGIONPATHINFO2 = 22,
    DARWIN_PROC_BSDINFO_BYTES = 136,
    DARWIN_PROC_TASKINFO_BYTES = 96,
    DARWIN_PROC_FLAG_LP64 = 0x4u,
    DARWIN_PROC_SRUN = 2u,
    DARWIN_POLICY_TIMESHARE = 1,
    DARWIN_MAX_GROUPS = 16,
    DARWIN_KAS_INFO_KERNEL_TEXT_SLIDE = 0,
    DARWIN_PTHREAD_SIZE_MAX = 1024u * 1024u,
    DARWIN_PTHREAD_REG_DATA_MAX = 256u,
    DARWIN_PTHREAD_OFFSET_MAX = 1024u * 1024u,
    GUEST_VM_ARENA_SIZE = 64 * 1024 * 1024,
    GUEST_VM_MAX_REGIONS = 256,
    DARWIN_MAX_BOOTSTRAP_REPLY_PORTS = 256,
    SYSCTL_SYNTHETIC_BASE = 0x1000,
    SYSCTL_CTL_MAXNAME = 12,
    SYSCTL_MAX_NAME_LEN = 128,
    D10AP_TIMEBASE_NUMER = 125,
    D10AP_TIMEBASE_DENOM = 3,
    D10AP_TIMEBASE_HZ = 24000000,
    DARWIN_MACH_SEND_MSG = 0x1,
    DARWIN_MACH_RCV_MSG = 0x2,
    DARWIN_MACH_MSG_TYPE_MOVE_SEND = 17,
    DARWIN_MACH_MSG_TYPE_MOVE_SEND_ONCE = 18,
    DARWIN_MACH_MSG_TYPE_COPY_SEND = 19,
    DARWIN_MACH_MSG_PORT_DESCRIPTOR = 0,
    DARWIN_MACH_MSG_SUCCESS = 0,
    DARWIN_MACH_SEND_INVALID_DEST = 0x10000003,
    DARWIN_MACH_RCV_TOO_LARGE = 0x10004004,
    DARWIN_KERN_NAME_EXISTS = 13,
    DARWIN_KERN_INVALID_NAME = 15,
    DARWIN_KERN_INVALID_RIGHT = 17,
    DARWIN_MIG_TYPE_ERROR = -300,
    DARWIN_MIG_BAD_ID = -303,
    DARWIN_MIG_ARRAY_TOO_LARGE = -307,
    DARWIN_HOST_BASIC_INFO = 1,
    DARWIN_HOST_SCHED_INFO = 3,
    DARWIN_HOST_PRIORITY_INFO = 5,
    DARWIN_HOST_CAN_HAS_DEBUGGER = 11,
    DARWIN_HOST_PREFERRED_USER_ARCH = 12,
    DARWIN_HOST_LOAD_INFO = 1,
    DARWIN_HOST_VM_INFO = 2,
    DARWIN_HOST_CPU_LOAD_INFO = 3,
    DARWIN_HOST_VM_INFO64 = 4,
    DARWIN_TASK_THREAD_TIMES_INFO = 3,
    DARWIN_TASK_BASIC_INFO_64 = 5,
    DARWIN_MACH_TASK_BASIC_INFO = 20,
    DARWIN_TASK_KERNEL_PORT = 1,
    DARWIN_TASK_HOST_NAME_PORT = 2,
    DARWIN_TASK_BOOTSTRAP_PORT = 4,
    DARWIN_HOST_LOCAL_NODE = 0,
    DARWIN_HOST_PORT_SPECIAL = 1,
    DARWIN_HOST_PRIV_SPECIAL_PORT = 2,
    DARWIN_HOST_IO_MASTER_SPECIAL_PORT = 3,
    DARWIN_HOST_SPECIAL_PORT_COUNT = 32,
    DARWIN_TASK_SPECIAL_PORT_COUNT = 16,
    DARWIN_SYSTEM_CLOCK = 0,
    DARWIN_CALENDAR_CLOCK = 1,
    DARWIN_CLOCK_GET_TIME_RES = 1,
    DARWIN_CPU_TYPE_ARM64 = 0x0100000c,
    DARWIN_CPU_SUBTYPE_ARM64_ALL = 0,
    DARWIN_KERN_VERSION_MAX = 512,
    DARWIN_MIG_MAX_MSG = 1024,
    MIG_HOST_INFO = 200,
    MIG_HOST_KERNEL_VERSION = 201,
    MIG_HOST_PAGE_SIZE = 202,
    MIG_HOST_GET_CLOCK_SERVICE = 206,
    MIG_HOST_STATISTICS = 216,
    MIG_HOST_STATISTICS64 = 219,
    MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG = 225,
    MIG_HOST_GET_ATM_DIAGNOSTIC_FLAG = 226,
    MIG_HOST_SET_MULTIUSER_CONFIG_FLAGS = 228,
    MIG_HOST_GET_MULTIUSER_CONFIG_FLAGS = 229,
    MIG_HOST_CHECK_MULTIUSER_MODE = 230,
    MIG_HOST_GET_SPECIAL_PORT = 412,
    MIG_HOST_SET_SPECIAL_PORT = 413,
    MIG_CLOCK_GET_TIME = 1000,
    MIG_CLOCK_GET_ATTRIBUTES = 1001,
    MIG_MACH_PORT_ALLOCATE = 3204,
    MIG_MACH_PORT_DESTROY = 3205,
    MIG_MACH_PORT_DEALLOCATE = 3206,
    MIG_MACH_PORT_MOD_REFS = 3208,
    MIG_MACH_PORT_INSERT_RIGHT = 3214,
    MIG_TASK_INFO = 3405,
    MIG_TASK_GET_SPECIAL_PORT = 3409,
    MIG_TASK_SET_SPECIAL_PORT = 3410,
    MIG_SEMAPHORE_CREATE = 3418,
};

#define DARWIN_MACH_MSGH_BITS_COMPLEX UINT32_C(0x80000000)
#define DARWIN_D10AP_MEM_BYTES UINT32_C(0x80000000)

#if defined(__aarch64__) || defined(RELICT_PROBE_TEST_HELPERS)
struct guest_vm_region {
    uintptr_t start;
    size_t size;
    int cur_prot;
    int max_prot;
    uint8_t tag;
};

struct guest_vm_arena {
    uintptr_t base;
    uintptr_t end;
    uintptr_t high_water;
    size_t total_bytes;
    unsigned count;
    struct guest_vm_region regions[GUEST_VM_MAX_REGIONS];
};

typedef bool (*guest_vm_zero_fn)(void *ctx, uintptr_t addr, size_t len);

static void guest_vm_init(struct guest_vm_arena *vm, uintptr_t base, size_t size) {
    memset(vm, 0, sizeof(*vm));
    vm->base = base;
    vm->end = base + size;
    vm->high_water = base;
}

static bool guest_vm_range_ok(const struct guest_vm_arena *vm, uint64_t addr,
                              size_t len, bool write) {
    if (!vm || !vm->base || !len || addr < vm->base || addr > vm->end || len > vm->end - addr)
        return false;
    int need = write ? DARWIN_VM_PROT_WRITE : DARWIN_VM_PROT_READ;
    uintptr_t cur = (uintptr_t)addr;
    uintptr_t end = cur + len;
    for (unsigned i = 0; i < vm->count && cur < end; ++i) {
        const struct guest_vm_region *reg = &vm->regions[i];
        uintptr_t r_end = reg->start + reg->size;
        if (r_end <= cur) continue;
        if (reg->start > cur || (reg->cur_prot & need) != need) return false;
        cur = r_end < end ? r_end : end;
    }
    return cur == end;
}

static bool guest_vm_align_up(uintptr_t val, uint64_t mask, uintptr_t *out) {
    uint64_t eff = mask | (uint64_t)(DARWIN_PAGE - 1);
    if (eff == UINT64_MAX || (eff & (eff + 1)) != 0) return false;
    if (val > UINTPTR_MAX - eff) return false;
    *out = (uintptr_t)((val + eff) & ~eff);
    return true;
}

static bool guest_vm_find_gap(const struct guest_vm_arena *vm, uintptr_t min_start,
                              size_t size, uint64_t mask, uintptr_t *out) {
    uintptr_t cursor = min_start < vm->base ? vm->base : min_start;
    if (!guest_vm_align_up(cursor, mask, &cursor)) return false;
    for (unsigned i = 0; i <= vm->count; ++i) {
        uintptr_t limit = (i < vm->count) ? vm->regions[i].start : vm->end;
        if (cursor < limit && size <= limit - cursor) {
            *out = cursor;
            return true;
        }
        if (i < vm->count) {
            uintptr_t r_end = vm->regions[i].start + vm->regions[i].size;
            if (r_end > cursor) {
                if (!guest_vm_align_up(r_end, mask, &cursor)) return false;
            }
        }
    }
    return false;
}

static bool guest_vm_round_range(uint64_t addr, uint64_t req_size,
                                 uintptr_t *out_start, uintptr_t *out_end) {
    uint64_t page_mask = (uint64_t)(DARWIN_PAGE - 1);
    uintptr_t start = (uintptr_t)(addr & ~page_mask);
    if (addr > UINT64_MAX - req_size) return false;
    uint64_t raw_end = addr + req_size;
    if (raw_end > UINT64_MAX - page_mask) return false;
    uint64_t end = (raw_end + page_mask) & ~page_mask;
    if (end > UINTPTR_MAX || end < start) return false;
    *out_start = start;
    *out_end = (uintptr_t)end;
    return true;
}

static int guest_vm_map(struct guest_vm_arena *vm, uint64_t *in_out_addr,
                        uint64_t req_size, uint64_t mask, uint32_t flags,
                        int cur_prot, guest_vm_zero_fn zero_fn, void *zero_ctx) {
    if (!vm || !vm->base || !in_out_addr) return DARWIN_KERN_INVALID_ARGUMENT;
    if (cur_prot & ~DARWIN_VM_PROT_ALL) return DARWIN_KERN_INVALID_ARGUMENT;
    if (cur_prot & DARWIN_VM_PROT_EXECUTE) return DARWIN_KERN_PROTECTION_FAILURE;
    if (!req_size) return DARWIN_KERN_SUCCESS;
    uint64_t page_mask = (uint64_t)(DARWIN_PAGE - 1);
    if (req_size > UINT64_MAX - page_mask) return DARWIN_KERN_NO_SPACE;
    uint64_t sz64 = (req_size + page_mask) & ~page_mask;
    size_t arena_cap = vm->end - vm->base;
    if (!sz64 || sz64 > arena_cap || sz64 > arena_cap - vm->total_bytes)
        return DARWIN_KERN_NO_SPACE;
    if (vm->count >= GUEST_VM_MAX_REGIONS) return DARWIN_KERN_NO_SPACE;
    uint64_t eff_mask = mask | page_mask;
    if (eff_mask == UINT64_MAX || (eff_mask & (eff_mask + 1)) != 0)
        return DARWIN_KERN_INVALID_ARGUMENT;
    size_t size = (size_t)sz64;
    uintptr_t start = 0;

    if (flags & DARWIN_VM_FLAGS_ANYWHERE) {
        uintptr_t hint = (*in_out_addr >= vm->base && *in_out_addr < vm->end)
                             ? (uintptr_t)*in_out_addr : vm->base;
        if (!guest_vm_find_gap(vm, hint, size, mask, &start) &&
            (hint == vm->base || !guest_vm_find_gap(vm, vm->base, size, mask, &start)))
            return DARWIN_KERN_NO_SPACE;
    } else {
        start = (uintptr_t)(*in_out_addr & ~page_mask);
        if (start < vm->base || start > vm->end || size > vm->end - start)
            return DARWIN_KERN_INVALID_ADDRESS;
        uintptr_t end = start + size;
        for (unsigned i = 0; i < vm->count; ++i) {
            uintptr_t r_start = vm->regions[i].start;
            uintptr_t r_end = r_start + vm->regions[i].size;
            if (start < r_end && r_start < end) return DARWIN_KERN_NO_SPACE;
        }
    }

    if (start < vm->high_water) {
        uintptr_t dirty_end = start + size < vm->high_water ? start + size : vm->high_water;
        if (zero_fn && !zero_fn(zero_ctx, start, dirty_end - start))
            return DARWIN_KERN_FAILURE;
    }

    unsigned pos = 0;
    while (pos < vm->count && vm->regions[pos].start < start) ++pos;
    if (pos < vm->count)
        memmove(&vm->regions[pos + 1], &vm->regions[pos],
                (vm->count - pos) * sizeof(vm->regions[0]));
    vm->regions[pos] = (struct guest_vm_region){
        .start = start,
        .size = size,
        .cur_prot = cur_prot,
        .max_prot = DARWIN_VM_PROT_DEFAULT,
        .tag = (uint8_t)(flags >> 24),
    };
    ++vm->count;
    vm->total_bytes += size;
    if (start + size > vm->high_water) vm->high_water = start + size;
    *in_out_addr = start;
    return DARWIN_KERN_SUCCESS;
}

static int guest_vm_deallocate(struct guest_vm_arena *vm, uint64_t addr, uint64_t req_size) {
    if (!vm || !vm->base) return DARWIN_KERN_INVALID_ARGUMENT;
    if (!req_size) return DARWIN_KERN_SUCCESS;
    uintptr_t start = 0, end = 0;
    if (!guest_vm_round_range(addr, req_size, &start, &end))
        return DARWIN_KERN_INVALID_ADDRESS;
    if (start < vm->base || end > vm->end) return DARWIN_KERN_INVALID_ADDRESS;

    for (unsigned i = 0; i < vm->count;) {
        struct guest_vm_region *reg = &vm->regions[i];
        uintptr_t r_start = reg->start;
        uintptr_t r_end = r_start + reg->size;
        if (r_end <= start) { ++i; continue; }
        if (r_start >= end) break;
        if (start <= r_start && end >= r_end) {
            vm->total_bytes -= reg->size;
            if (i + 1 < vm->count)
                memmove(&vm->regions[i], &vm->regions[i + 1],
                        (vm->count - i - 1) * sizeof(vm->regions[0]));
            --vm->count;
            continue;
        }
        if (start <= r_start && end < r_end) {
            vm->total_bytes -= (end - r_start);
            reg->start = end;
            reg->size = r_end - end;
            break;
        }
        if (start > r_start && end >= r_end) {
            vm->total_bytes -= (r_end - start);
            reg->size = start - r_start;
            ++i;
            continue;
        }
        // Middle split: [r_start, start) and [end, r_end).
        if (vm->count >= GUEST_VM_MAX_REGIONS) return DARWIN_KERN_NO_SPACE;
        struct guest_vm_region tail = *reg;
        tail.start = end;
        tail.size = r_end - end;
        reg->size = start - r_start;
        if (i + 1 < vm->count)
            memmove(&vm->regions[i + 2], &vm->regions[i + 1],
                    (vm->count - i - 1) * sizeof(vm->regions[0]));
        vm->regions[i + 1] = tail;
        ++vm->count;
        vm->total_bytes -= (end - start);
        break;
    }
    return DARWIN_KERN_SUCCESS;
}

static int guest_vm_protect(struct guest_vm_arena *vm, uint64_t addr, uint64_t req_size,
                            bool set_maximum, int new_prot) {
    if (!vm || !vm->base) return DARWIN_KERN_INVALID_ARGUMENT;
    if (!req_size) return DARWIN_KERN_SUCCESS;
    int eff_prot = new_prot & ~DARWIN_VM_PROT_COPY;
    if (eff_prot & ~DARWIN_VM_PROT_ALL) return DARWIN_KERN_INVALID_ARGUMENT;
    if (eff_prot & DARWIN_VM_PROT_EXECUTE) return DARWIN_KERN_PROTECTION_FAILURE;
    uintptr_t start = 0, end = 0;
    if (!guest_vm_round_range(addr, req_size, &start, &end))
        return DARWIN_KERN_INVALID_ADDRESS;
    if (start < vm->base || end > vm->end) return DARWIN_KERN_INVALID_ADDRESS;

    // Validate full coverage and protection ceiling before mutating regions.
    uintptr_t cur = start;
    unsigned extra = 0;
    for (unsigned i = 0; i < vm->count && cur < end; ++i) {
        const struct guest_vm_region *reg = &vm->regions[i];
        uintptr_t r_start = reg->start;
        uintptr_t r_end = r_start + reg->size;
        if (r_end <= cur) continue;
        if (r_start > cur) return DARWIN_KERN_INVALID_ADDRESS;
        if (!set_maximum && (eff_prot & ~reg->max_prot))
            return DARWIN_KERN_PROTECTION_FAILURE;
        if (start > r_start && end < r_end) extra += 2;
        else if (start > r_start || end < r_end) extra += 1;
        cur = r_end < end ? r_end : end;
    }
    if (cur != end) return DARWIN_KERN_INVALID_ADDRESS;
    if (vm->count + extra > GUEST_VM_MAX_REGIONS) return DARWIN_KERN_NO_SPACE;

    for (unsigned i = 0; i < vm->count; ++i) {
        struct guest_vm_region *reg = &vm->regions[i];
        uintptr_t r_start = reg->start;
        uintptr_t r_end = r_start + reg->size;
        if (r_end <= start) continue;
        if (r_start >= end) break;
        if (start <= r_start && end >= r_end) {
            if (set_maximum) {
                reg->max_prot = eff_prot;
                reg->cur_prot &= eff_prot;
            } else {
                reg->cur_prot = eff_prot;
            }
            continue;
        }
        if (start <= r_start && end < r_end) {
            struct guest_vm_region tail = *reg;
            tail.start = end;
            tail.size = r_end - end;
            reg->size = end - r_start;
            if (set_maximum) { reg->max_prot = eff_prot; reg->cur_prot &= eff_prot; }
            else reg->cur_prot = eff_prot;
            memmove(&vm->regions[i + 2], &vm->regions[i + 1],
                    (vm->count - i - 1) * sizeof(vm->regions[0]));
            vm->regions[i + 1] = tail;
            ++vm->count;
            break;
        }
        if (start > r_start && end >= r_end) {
            struct guest_vm_region mid = *reg;
            mid.start = start;
            mid.size = r_end - start;
            if (set_maximum) { mid.max_prot = eff_prot; mid.cur_prot &= eff_prot; }
            else mid.cur_prot = eff_prot;
            reg->size = start - r_start;
            memmove(&vm->regions[i + 2], &vm->regions[i + 1],
                    (vm->count - i - 1) * sizeof(vm->regions[0]));
            vm->regions[i + 1] = mid;
            ++vm->count;
            ++i;
            continue;
        }
        // Middle split into 3 regions: [r_start, start), [start, end), [end, r_end).
        struct guest_vm_region mid = *reg, tail = *reg;
        mid.start = start;
        mid.size = end - start;
        if (set_maximum) { mid.max_prot = eff_prot; mid.cur_prot &= eff_prot; }
        else mid.cur_prot = eff_prot;
        tail.start = end;
        tail.size = r_end - end;
        reg->size = start - r_start;
        memmove(&vm->regions[i + 3], &vm->regions[i + 1],
                (vm->count - i - 1) * sizeof(vm->regions[0]));
        vm->regions[i + 1] = mid;
        vm->regions[i + 2] = tail;
        vm->count += 2;
        break;
    }
    return DARWIN_KERN_SUCCESS;
}

struct pending_step_diff {
    bool pc_changed;
    bool sp_changed;
    uint64_t pstate_xor;
    uint64_t pstate_bad_xor;
    uint32_t regs_mask;
};

// Linux arm64 can normalize SSBS (bit 12) across ptrace stops.
// All other PSTATE bits, PC, SP, and x0..x30 must remain unchanged.
static bool check_pending_step_regs(uint64_t exp_pc, uint64_t exp_sp, uint64_t exp_pstate,
                                    const uint64_t exp_regs[31],
                                    uint64_t act_pc, uint64_t act_sp, uint64_t act_pstate,
                                    const uint64_t act_regs[31],
                                    struct pending_step_diff *out) {
    struct pending_step_diff d = {
        .pc_changed = act_pc != exp_pc,
        .sp_changed = act_sp != exp_sp,
        .pstate_xor = act_pstate ^ exp_pstate,
        .pstate_bad_xor = (act_pstate ^ exp_pstate) & ~UINT64_C(0x1000),
        .regs_mask = 0,
    };
    for (unsigned i = 0; i < 31; ++i) {
        if (act_regs[i] != exp_regs[i]) d.regs_mask |= UINT32_C(1) << i;
    }
    if (out) *out = d;
    return !d.pc_changed && !d.sp_changed && !d.pstate_bad_xor && !d.regs_mask;
}

static int guest_vm_errno_from_kr(int kr) {
    switch (kr) {
    case DARWIN_KERN_SUCCESS: return 0;
    case DARWIN_KERN_PROTECTION_FAILURE: return DARWIN_EACCES;
    case DARWIN_KERN_NO_SPACE: return DARWIN_ENOMEM;
    case DARWIN_KERN_INVALID_ADDRESS:
    case DARWIN_KERN_INVALID_ARGUMENT:
    default: return DARWIN_EINVAL;
    }
}

static int guest_sigprocmask_apply(uint32_t *cur_mask, int how, bool has_new,
                                   uint32_t new_mask, uint32_t *out_old) {
    if (!cur_mask) return DARWIN_EINVAL;
    if (out_old) *out_old = *cur_mask;
    if (!has_new) return 0;
    uint32_t masked = new_mask & ~DARWIN_SIGCANTMASK;
    switch (how) {
    case DARWIN_SIG_BLOCK:
        *cur_mask |= masked;
        return 0;
    case DARWIN_SIG_UNBLOCK:
        *cur_mask &= ~masked;
        return 0;
    case DARWIN_SIG_SETMASK:
        *cur_mask = masked;
        return 0;
    default:
        return DARWIN_EINVAL;
    }
}

#define DARWIN_RLIM_INFINITY UINT64_C(0x7fffffffffffffff)
#define DARWIN_RLIMIT_POSIX_FLAG UINT32_C(0x1000)
#define DARWIN_NODEV UINT32_C(0xffffffff)

// XNU 4570.71.2 bsd/sys/conf.h, sys/filio.h, sys/ttycom.h.
// Kept as #define outside the anonymous enum so GCC 13 aarch64 never promotes
// unrelated enumerators to 64-bit long int.
#define DARWIN_D_TAPE        1
#define DARWIN_D_DISK        2
#define DARWIN_D_TTY         3
#define DARWIN_TERMIOS_BYTES 72
#define DARWIN_WINSIZE_BYTES 8
#define DARWIN_IOCTL_FIOCLEX    UINT32_C(0x20006601)
#define DARWIN_IOCTL_FIONCLEX   UINT32_C(0x20006602)
#define DARWIN_IOCTL_FIODTYPE   UINT32_C(0x4004667a)
#define DARWIN_IOCTL_FIONBIO    UINT32_C(0x8004667e)
#define DARWIN_IOCTL_FIONREAD   UINT32_C(0x4004667f)
#define DARWIN_IOCTL_TIOCGETA   UINT32_C(0x40487413)
#define DARWIN_IOCTL_TIOCSETA   UINT32_C(0x80487414)
#define DARWIN_IOCTL_TIOCSETAW  UINT32_C(0x80487415)
#define DARWIN_IOCTL_TIOCSETAF  UINT32_C(0x80487416)
#define DARWIN_IOCTL_TIOCGWINSZ UINT32_C(0x40087468)
#define DARWIN_IOCTL_TIOCSPGRP  UINT32_C(0x80047476)
#define DARWIN_IOCTL_TIOCGPGRP  UINT32_C(0x40047477)

struct darwin_rlimit {
    uint64_t rlim_cur;
    uint64_t rlim_max;
};

struct darwin_sigaction {
    uint64_t handler;
    uint64_t tramp;
    uint32_t mask;
    uint32_t flags;
};

struct guest_proc_state {
    uint32_t pid;
    uint32_t umask;
    uint32_t pgid;
    uint32_t sid;
    uint32_t ngroups;
    uint32_t groups[DARWIN_MAX_GROUPS];
    struct darwin_rlimit rlimits[DARWIN_RLIM_NLIMITS];
    struct darwin_sigaction sigactions[DARWIN_NSIG];
    bool workq_opened;
    uint32_t audit_session_port;
    uint64_t start_sec;
    uint64_t start_usec;
};

static void proc_put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, sizeof(v)); }
static void proc_put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, sizeof(v)); }
static uint32_t proc_get_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static uint64_t proc_get_u64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static void guest_proc_init(struct guest_proc_state *ps, unsigned pid,
                            uint64_t start_sec, uint64_t start_usec) {
    memset(ps, 0, sizeof(*ps));
    ps->pid = pid;
    ps->umask = 0022u;
    ps->pgid = pid;
    ps->sid = pid;
    ps->ngroups = 1;
    ps->groups[0] = 0; // wheel/root
    ps->start_sec = start_sec;
    ps->start_usec = start_usec;
    for (unsigned i = 0; i < DARWIN_RLIM_NLIMITS; ++i) {
        ps->rlimits[i].rlim_cur = DARWIN_RLIM_INFINITY;
        ps->rlimits[i].rlim_max = DARWIN_RLIM_INFINITY;
    }
    ps->rlimits[DARWIN_RLIMIT_STACK].rlim_cur = UINT64_C(8) * 1024 * 1024;
    ps->rlimits[DARWIN_RLIMIT_STACK].rlim_max = UINT64_C(64) * 1024 * 1024;
    ps->rlimits[DARWIN_RLIMIT_NPROC].rlim_cur = 709;
    ps->rlimits[DARWIN_RLIMIT_NPROC].rlim_max = 1000;
    ps->rlimits[DARWIN_RLIMIT_NOFILE].rlim_cur = 10240;
    ps->rlimits[DARWIN_RLIMIT_NOFILE].rlim_max = DARWIN_RLIM_INFINITY;
}

static int guest_sigaction_apply(struct guest_proc_state *ps, int signum,
                                 bool has_new, const uint8_t nsa[24],
                                 bool want_old, uint8_t osa[16]) {
    if (!ps || signum <= 0 || signum >= DARWIN_NSIG) return DARWIN_EINVAL;
    if (has_new && (signum == DARWIN_SIGKILL || signum == DARWIN_SIGSTOP))
        return DARWIN_EINVAL;
    if (want_old) {
        memset(osa, 0, 16);
        proc_put_u64(osa + 0, ps->sigactions[signum].handler);
        proc_put_u32(osa + 8, ps->sigactions[signum].mask);
        proc_put_u32(osa + 12, ps->sigactions[signum].flags);
    }
    if (has_new) {
        ps->sigactions[signum].handler = proc_get_u64(nsa + 0);
        ps->sigactions[signum].tramp = proc_get_u64(nsa + 8);
        ps->sigactions[signum].mask = proc_get_u32(nsa + 16) & ~DARWIN_SIGCANTMASK;
        ps->sigactions[signum].flags = proc_get_u32(nsa + 20);
    }
    return 0;
}

static int guest_rlimit_get(const struct guest_proc_state *ps, uint32_t which,
                            struct darwin_rlimit *out) {
    // XNU 4570 bsd/sys/resource.h: _RLIMIT_POSIX_FLAG (0x1000) modifies limit
    // validation semantics without changing the underlying resource index.
    uint32_t idx = which & ~DARWIN_RLIMIT_POSIX_FLAG;
    if (!ps || !out || idx >= DARWIN_RLIM_NLIMITS) return DARWIN_EINVAL;
    *out = ps->rlimits[idx];
    return 0;
}

static int guest_rlimit_set(struct guest_proc_state *ps, uint32_t which,
                            const struct darwin_rlimit *in) {
    uint32_t idx = which & ~DARWIN_RLIMIT_POSIX_FLAG;
    if (!ps || !in || idx >= DARWIN_RLIM_NLIMITS) return DARWIN_EINVAL;
    uint64_t cur = in->rlim_cur > DARWIN_RLIM_INFINITY ? DARWIN_RLIM_INFINITY : in->rlim_cur;
    uint64_t max = in->rlim_max > DARWIN_RLIM_INFINITY ? DARWIN_RLIM_INFINITY : in->rlim_max;
    if (cur > max) return DARWIN_EINVAL;
    ps->rlimits[idx].rlim_cur = cur;
    ps->rlimits[idx].rlim_max = max;
    return 0;
}

static bool guest_mac_syscall_policy_known(const char *policy) {
    if (!policy) return false;
    return !strcmp(policy, "Sandbox") || !strcmp(policy, "AMFI") ||
           !strcmp(policy, "Quarantine") || !strcmp(policy, "MAC");
}

static bool guest_memorystatus_is_set_cmd(uint32_t cmd) {
    // XNU 4570.71.2 bsd/sys/kern_memorystatus.h:
    //   2  = MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES
    //   5  = MEMORYSTATUS_CMD_SET_JETSAM_HIGH_WATER_MARK
    //   6  = MEMORYSTATUS_CMD_SET_JETSAM_TASK_LIMIT (active+inactive fatal MB limit)
    //   9  = MEMORYSTATUS_CMD_PRIVILEGED_LISTENER_ENABLE
    //   10 = MEMORYSTATUS_CMD_SET_PRIORITY_PROPERTIES_MULTIPLE
    //   11 = MEMORYSTATUS_CMD_SET_PROCESS_IS_FREEZABLE
    //   16 = MEMORYSTATUS_CMD_SET_PROCESS_IS_MANAGED
    return cmd == 2 || cmd == 5 || cmd == 6 || cmd == 9 ||
           cmd == 10 || cmd == 11 || cmd == 16;
}

static void guest_vfs_pack_statfs64(uint8_t out[DARWIN_STATFS64_BYTES]) {
    memset(out, 0, DARWIN_STATFS64_BYTES);
    proc_put_u32(out + 0x000, 4096u); // f_bsize
    proc_put_u32(out + 0x004, 4096u); // f_iosize
    proc_put_u64(out + 0x008, UINT64_C(2097152)); // f_blocks (8 GiB / 4 KiB)
    proc_put_u64(out + 0x010, 0); // f_bfree (read-only rootfs)
    proc_put_u64(out + 0x018, 0); // f_bavail
    proc_put_u64(out + 0x020, UINT64_C(262144)); // f_files
    proc_put_u64(out + 0x028, 0); // f_ffree
    proc_put_u32(out + 0x030, 1u); // f_fsid[0]
    proc_put_u32(out + 0x034, 0x18u); // f_fsid[1]
    proc_put_u32(out + 0x038, 0u); // f_owner (root)
    proc_put_u32(out + 0x03c, 0x18u); // f_type (APFS)
    proc_put_u32(out + 0x040, DARWIN_MNT_RDONLY | DARWIN_MNT_LOCAL | DARWIN_MNT_ROOTFS);
    proc_put_u32(out + 0x044, 0u); // f_fssubtype
    memcpy(out + 0x048, "apfs", 4);
    memcpy(out + 0x058, "/", 1);
    memcpy(out + 0x458, "/dev/disk0s1s1", 14);
}

static void guest_proc_pack_bsdinfo(const struct guest_proc_state *ps,
                                    unsigned pid, unsigned ppid,
                                    const char *exec_path, unsigned open_fds,
                                    uint8_t out[DARWIN_PROC_BSDINFO_BYTES]) {
    memset(out, 0, DARWIN_PROC_BSDINFO_BYTES);
    const char *base = exec_path ? strrchr(exec_path, '/') : NULL;
    const char *name = base ? base + 1 : (exec_path ? exec_path : "launchd");
    size_t nlen = strlen(name);
    proc_put_u32(out + 0x00, DARWIN_PROC_FLAG_LP64);
    proc_put_u32(out + 0x04, DARWIN_PROC_SRUN);
    proc_put_u32(out + 0x0c, pid);
    proc_put_u32(out + 0x10, ppid);
    if (nlen > 15) nlen = 15;
    memcpy(out + 0x30, name, nlen);
    size_t full_nlen = strlen(name);
    if (full_nlen > 31) full_nlen = 31;
    memcpy(out + 0x40, name, full_nlen);
    proc_put_u32(out + 0x60, open_fds);
    proc_put_u32(out + 0x64, ps ? ps->pgid : pid);
    proc_put_u32(out + 0x6c, DARWIN_NODEV);
    proc_put_u64(out + 0x78, ps ? ps->start_sec : 0);
    proc_put_u64(out + 0x80, ps ? ps->start_usec : 0);
}

static void guest_proc_pack_taskinfo(uint64_t vsize, uint64_t rsize,
                                     uint32_t msgs_sent, uint32_t total_traps,
                                     uint8_t out[DARWIN_PROC_TASKINFO_BYTES]) {
    memset(out, 0, DARWIN_PROC_TASKINFO_BYTES);
    proc_put_u64(out + 0x00, vsize);
    proc_put_u64(out + 0x08, rsize);
    proc_put_u32(out + 0x30, DARWIN_POLICY_TIMESHARE);
    proc_put_u32(out + 0x40, msgs_sent);
    proc_put_u32(out + 0x44, msgs_sent);
    proc_put_u32(out + 0x4c, total_traps);
    proc_put_u32(out + 0x54, 1u); // pti_threadnum
    proc_put_u32(out + 0x58, 1u); // pti_numrunning
    proc_put_u32(out + 0x5c, 31u); // pti_priority
}

static const uint8_t g_darwin_host_uuid[16] = {
    0x15, 0x67, 0x70, 0x00, 0x00, 0x00, 0x40, 0x00,
    0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
};

struct guest_pthread_state {
    bool registered;
    uint64_t threadstart;
    uint64_t wqthread;
    uint32_t pthread_size;
    uint32_t dispatchqueue_offset;
    uint32_t tsd_offset;
    uint64_t reg_version;
    uint64_t reg_dispatchqueue_offset;
    uint64_t reg_main_qos;
    uint32_t reg_tsd_offset;
    uint32_t reg_return_to_kernel_offset;
    uint32_t reg_mach_thread_self_offset;
};

static uint32_t reg_get_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

static uint64_t reg_get_u64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}

// XNU 4570.71.2 / darwin-libpthread bsdthread_register (syscall 366) feature bits.
// libpthread stores rv in __pthread_supported_features only when rv > 0; leaving
// it 0 makes _pthread_workqueue_supported() trap with brk #1.
#define DARWIN_PTHREAD_FEATURE_DISPATCHFUNC    0x01u
#define DARWIN_PTHREAD_FEATURE_FINEPRIO        0x02u
#define DARWIN_PTHREAD_FEATURE_BSDTHREADCTL    0x04u
#define DARWIN_PTHREAD_FEATURE_SETSELF         0x08u
#define DARWIN_PTHREAD_FEATURE_QOS_MAINTENANCE 0x10u
#define DARWIN_PTHREAD_FEATURE_QOS_DEFAULT     0x40000000u
#define DARWIN_PTHREAD_SUPPORTED_FEATURES \
    (DARWIN_PTHREAD_FEATURE_DISPATCHFUNC | DARWIN_PTHREAD_FEATURE_FINEPRIO | \
     DARWIN_PTHREAD_FEATURE_BSDTHREADCTL | DARWIN_PTHREAD_FEATURE_SETSELF | \
     DARWIN_PTHREAD_FEATURE_QOS_MAINTENANCE | DARWIN_PTHREAD_FEATURE_QOS_DEFAULT)

// XNU 4570.71.2 bsdthread_register (syscall 366):
//   (threadstart, wqthread, pthsize, data, data_size, dispatchqueue_offset, tsd_offset)
// Enforces once-per-process registration, ARM64 instruction alignment, and bounded
// offsets/data_size. Returns the positive PTHREAD_FEATURE_* bitmask required by
// libpthread's _pthread_bsdthread_init() so __pthread_supported_features is populated,
// while leaving data->main_qos untouched (THREAD_QOS_UNSPECIFIED).
static int guest_bsdthread_register_apply(struct guest_pthread_state *st,
                                          uint64_t threadstart, uint64_t wqthread,
                                          uint32_t pthsize, const uint8_t *reg_data,
                                          uint64_t data_size, uint32_t dispatchqueue_offset,
                                          uint32_t tsd_offset, uint64_t *out_features) {
    if (!st) return DARWIN_EINVAL;
    if (out_features) *out_features = 0;
    if (st->registered) return DARWIN_EINVAL;
    if (!threadstart || !wqthread || ((threadstart | wqthread) & 3u)) return DARWIN_EINVAL;
    if (!pthsize || (pthsize & 15u) || pthsize > DARWIN_PTHREAD_SIZE_MAX) return DARWIN_EINVAL;
    if (dispatchqueue_offset > DARWIN_PTHREAD_OFFSET_MAX ||
        tsd_offset > DARWIN_PTHREAD_OFFSET_MAX)
        return DARWIN_EINVAL;
    if (!reg_data) {
        if (data_size) return DARWIN_EINVAL;
    } else if (data_size < 8 || data_size > DARWIN_PTHREAD_REG_DATA_MAX || (data_size & 3u)) {
        return DARWIN_EINVAL;
    }
    struct guest_pthread_state next = {
        .registered = true,
        .threadstart = threadstart,
        .wqthread = wqthread,
        .pthread_size = pthsize,
        .dispatchqueue_offset = dispatchqueue_offset,
        .tsd_offset = tsd_offset,
    };
    if (reg_data) {
        if (data_size >= 8)  next.reg_version = reg_get_u64(reg_data + 0x00);
        if (data_size >= 16) next.reg_dispatchqueue_offset = reg_get_u64(reg_data + 0x08);
        if (data_size >= 24) next.reg_main_qos = reg_get_u64(reg_data + 0x10);
        if (data_size >= 28) next.reg_tsd_offset = reg_get_u32(reg_data + 0x18);
        if (data_size >= 32) next.reg_return_to_kernel_offset = reg_get_u32(reg_data + 0x1c);
        if (data_size >= 36) next.reg_mach_thread_self_offset = reg_get_u32(reg_data + 0x20);
    }
    *st = next;
    if (out_features) *out_features = DARWIN_PTHREAD_SUPPORTED_FEATURES;
    return 0;
}

static unsigned guest_effective_pid(const struct trace_options *opts) {
    if (opts && opts->allow_exec && opts->target &&
        !strcmp(opts->target->option, "launchd"))
        return 1u;
    return (opts && opts->target) ? opts->target->fixture_pid : 2u;
}

static unsigned guest_effective_ppid(unsigned guest_pid) {
    return guest_pid == 1u ? 0u : 1u;
}

// Read-only Darwin VFS core (host-testable via guest_vfs_ops).
struct guest_vfs_dir_item {
    uint64_t ino;
    uint8_t d_type;
    char name[256];
};

struct guest_vfs_ops {
    int (*lstat)(void *ctx, const char *path, uint8_t out_stat[STAT_BYTES]);
    int (*readlink)(void *ctx, const char *path, char out[DARWIN_VFS_MAX_PATH + 1], size_t *out_len);
    int (*read_at)(void *ctx, const char *path, uint64_t offset, uint8_t *buf, size_t req, size_t *out_len);
    int (*readdir)(void *ctx, const char *path, uint32_t start_idx,
                   struct guest_vfs_dir_item *items, uint32_t max_items, uint32_t *out_count);
};

enum guest_fd_kind {
    GFD_NONE = 0,
    GFD_REG,
    GFD_DIR,
    GFD_DEV_NULL,
    GFD_DEV_ZERO,
    GFD_DEV_RANDOM,
    GFD_DEV_CONSOLE,
    GFD_KQUEUE,
};

struct guest_fd {
    bool in_use;
    enum guest_fd_kind kind;
    char path[DARWIN_VFS_MAX_PATH + 1];
    int open_flags;
    int fd_flags;
    int64_t offset;
    uint64_t size;
    uint32_t dir_index;
    uint8_t stat[STAT_BYTES];
};

struct guest_vfs {
    const struct guest_vfs_ops *ops;
    void *ctx;
    int sock_fd;
    char cwd[DARWIN_VFS_MAX_PATH + 1];
    struct guest_fd fds[DARWIN_VFS_FD_MAX];
};

static uint16_t vfs_u16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static uint32_t vfs_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static uint64_t vfs_u64(const uint8_t *p) {
    uint64_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static void vfs_put_u16(uint8_t *p, uint16_t v) { memcpy(p, &v, sizeof(v)); }
static void vfs_put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, sizeof(v)); }
static void vfs_put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, sizeof(v)); }

static void guest_vfs_init(struct guest_vfs *vfs, const struct guest_vfs_ops *ops, void *ctx) {
    memset(vfs, 0, sizeof(*vfs));
    vfs->ops = ops;
    vfs->ctx = ctx;
    vfs->sock_fd = -1;
    vfs->cwd[0] = '/';
    vfs->cwd[1] = '\0';
}

struct synth_vfs_entry {
    const char *path;
    uint16_t mode;
    uint16_t links;
    uint64_t ino;
    int32_t rdev;
    const char *link_target;
};

static const struct synth_vfs_entry g_synth_entries[] = {
    {"/",                         0040755, 2, 0x7ffff001ULL, 0,          NULL},
    {"/dev",                      0040755, 2, 0x7ffff002ULL, 0,          NULL},
    {"/dev/null",                 0020666, 1, 0x7ffff003ULL, 0x03000002, NULL},
    {"/dev/zero",                 0020666, 1, 0x7ffff004ULL, 0x03000003, NULL},
    {"/dev/random",               0020666, 1, 0x7ffff005ULL, 0x0e000000, NULL},
    {"/dev/urandom",              0020666, 1, 0x7ffff006ULL, 0x0e000001, NULL},
    {"/dev/console",              0020600, 1, 0x7ffff007ULL, 0x00000000, NULL},
    {"/var",                      0120755, 1, 0x7ffff008ULL, 0,          "/private/var"},
    {"/tmp",                      0120755, 1, 0x7ffff009ULL, 0,          "/private/var/tmp"},
    {"/private",                  0040755, 2, 0x7ffff00aULL, 0,          NULL},
    {"/private/var",              0040755, 2, 0x7ffff00bULL, 0,          NULL},
    {"/private/var/run",          0040755, 2, 0x7ffff00cULL, 0,          NULL},
    {"/private/var/tmp",          0041777, 2, 0x7ffff00dULL, 0,          NULL},
    {"/private/var/log",          0040755, 2, 0x7ffff00eULL, 0,          NULL},
    {"/private/var/db",           0040755, 2, 0x7ffff00fULL, 0,          NULL},
    {"/private/var/mobile",       0040755, 2, 0x7ffff010ULL, 0,          NULL},
    {"/private/var/containers",   0040755, 2, 0x7ffff011ULL, 0,          NULL},
};

static const struct synth_vfs_entry *guest_vfs_find_synth(const char *path) {
    for (size_t i = 0; i < sizeof(g_synth_entries) / sizeof(g_synth_entries[0]); ++i) {
        if (!strcmp(g_synth_entries[i].path, path))
            return &g_synth_entries[i];
    }
    return NULL;
}

static void guest_vfs_pack_synth_stat(const struct synth_vfs_entry *e, uint8_t out[STAT_BYTES]) {
    memset(out, 0, STAT_BYTES);
    uint32_t dev = (e->mode & 0170000) == 0020000 ? 2u : 1u;
    uint64_t size = e->link_target ? strlen(e->link_target) : 0;
    uint32_t blksize = 4096u;
    vfs_put_u32(out + 0, dev);
    vfs_put_u16(out + 4, e->mode);
    vfs_put_u16(out + 6, e->links);
    vfs_put_u64(out + 8, e->ino);
    vfs_put_u32(out + 16, 0); // uid root
    vfs_put_u32(out + 20, 0); // gid wheel
    vfs_put_u32(out + 24, (uint32_t)e->rdev);
    vfs_put_u64(out + 96, size);
    vfs_put_u32(out + 112, blksize);
}

static int guest_vfs_lstat_raw(const struct guest_vfs *vfs, const char *path,
                               uint8_t out_stat[STAT_BYTES]) {
    if (!strcmp(path, "/dev/dtracehelper")) return DARWIN_ENOENT;
    if (vfs && vfs->ops && vfs->ops->lstat) {
        int err = vfs->ops->lstat(vfs->ctx, path, out_stat);
        if (err != DARWIN_ENOENT) return err;
    }
    const struct synth_vfs_entry *s = guest_vfs_find_synth(path);
    if (s) {
        guest_vfs_pack_synth_stat(s, out_stat);
        return 0;
    }
    return DARWIN_ENOENT;
}

static int guest_vfs_readlink_raw(const struct guest_vfs *vfs, const char *path,
                                  char out[DARWIN_VFS_MAX_PATH + 1], size_t *out_len) {
    if (!strcmp(path, "/dev/dtracehelper")) return DARWIN_ENOENT;
    if (vfs && vfs->ops && vfs->ops->readlink) {
        int err = vfs->ops->readlink(vfs->ctx, path, out, out_len);
        if (err != DARWIN_ENOENT) return err;
    }
    const struct synth_vfs_entry *s = guest_vfs_find_synth(path);
    if (s) {
        if (!s->link_target) return DARWIN_EINVAL;
        size_t n = strlen(s->link_target);
        if (n > DARWIN_VFS_MAX_PATH) return DARWIN_ENAMETOOLONG;
        memcpy(out, s->link_target, n);
        out[n] = '\0';
        *out_len = n;
        return 0;
    }
    return DARWIN_ENOENT;
}

static bool guest_vfs_pop_component(char path[DARWIN_VFS_MAX_PATH + 1]) {
    size_t n = strlen(path);
    if (n <= 1) {
        path[0] = '/';
        path[1] = '\0';
        return true;
    }
    while (n > 1 && path[n - 1] != '/') --n;
    if (n > 1) --n;
    path[n] = '\0';
    return true;
}

static bool guest_vfs_push_component(char path[DARWIN_VFS_MAX_PATH + 1],
                                     const char *comp, size_t clen) {
    size_t cur = strlen(path);
    bool need_slash = !(cur == 1 && path[0] == '/');
    size_t add = (need_slash ? 1u : 0u) + clen;
    if (cur > DARWIN_VFS_MAX_PATH || add > DARWIN_VFS_MAX_PATH - cur)
        return false;
    if (need_slash) path[cur++] = '/';
    memcpy(path + cur, comp, clen);
    path[cur + clen] = '\0';
    return true;
}

static int guest_vfs_resolve(const struct guest_vfs *vfs, const char *in_path,
                             bool follow_last, char out_path[DARWIN_VFS_MAX_PATH + 1],
                             uint8_t out_stat[STAT_BYTES]) {
    if (!vfs || !in_path) return DARWIN_EFAULT;
    if (!in_path[0]) return DARWIN_ENOENT;
    size_t in_len = strnlen(in_path, DARWIN_VFS_MAX_PATH + 1);
    if (in_len > DARWIN_VFS_MAX_PATH) return DARWIN_ENAMETOOLONG;
    if (memchr(in_path, '\\', in_len)) return DARWIN_EINVAL;

    char work[DARWIN_VFS_MAX_PATH + 1];
    char resolved[DARWIN_VFS_MAX_PATH + 1];
    if (in_path[0] == '/') {
        memcpy(work, in_path, in_len + 1);
    } else {
        size_t clen = strlen(vfs->cwd);
        bool need_slash = !(clen == 1 && vfs->cwd[0] == '/');
        if (clen + (need_slash ? 1u : 0u) + in_len > DARWIN_VFS_MAX_PATH)
            return DARWIN_ENAMETOOLONG;
        memcpy(work, vfs->cwd, clen);
        size_t pos = clen;
        if (need_slash) work[pos++] = '/';
        memcpy(work + pos, in_path, in_len + 1);
    }
    resolved[0] = '/';
    resolved[1] = '\0';

    unsigned symlinks = 0;
    const char *cursor = work;
    for (;;) {
        while (*cursor == '/') ++cursor;
        if (!*cursor) {
            int err = guest_vfs_lstat_raw(vfs, resolved, out_stat);
            if (err) return err;
            memcpy(out_path, resolved, strlen(resolved) + 1);
            return 0;
        }
        const char *seg = cursor;
        while (*cursor && *cursor != '/') ++cursor;
        size_t slen = (size_t)(cursor - seg);
        const char *rest = cursor;
        while (*rest == '/') ++rest;
        bool is_last = (*rest == '\0');
        bool trailing_slash = (*cursor == '/');

        if (slen == 1 && seg[0] == '.') {
            if (is_last) {
                int err = guest_vfs_lstat_raw(vfs, resolved, out_stat);
                if (err) return err;
                if ((vfs_u16(out_stat + 4) & 0170000) != 0040000)
                    return DARWIN_ENOTDIR;
                memcpy(out_path, resolved, strlen(resolved) + 1);
                return 0;
            }
            continue;
        }
        if (slen == 2 && seg[0] == '.' && seg[1] == '.') {
            guest_vfs_pop_component(resolved);
            if (is_last) {
                int err = guest_vfs_lstat_raw(vfs, resolved, out_stat);
                if (err) return err;
                memcpy(out_path, resolved, strlen(resolved) + 1);
                return 0;
            }
            continue;
        }

        char candidate[DARWIN_VFS_MAX_PATH + 1];
        memcpy(candidate, resolved, strlen(resolved) + 1);
        if (!guest_vfs_push_component(candidate, seg, slen))
            return DARWIN_ENAMETOOLONG;
        uint8_t st[STAT_BYTES];
        int err = guest_vfs_lstat_raw(vfs, candidate, st);
        if (err) return err;
        uint16_t mode = vfs_u16(st + 4);
        uint16_t ftype = mode & 0170000;

        if (ftype == 0120000 && (!is_last || follow_last || trailing_slash)) {
            if (++symlinks > DARWIN_VFS_MAX_SYMLINKS) return DARWIN_ELOOP;
            char target[DARWIN_VFS_MAX_PATH + 1];
            size_t tlen = 0;
            err = guest_vfs_readlink_raw(vfs, candidate, target, &tlen);
            if (err) return err;
            if (memchr(target, '\\', tlen) || !tlen) return DARWIN_EINVAL;
            size_t rlen = strlen(rest);
            char next_work[DARWIN_VFS_MAX_PATH + 1];
            if (tlen + (rlen ? 1u + rlen : 0u) > DARWIN_VFS_MAX_PATH)
                return DARWIN_ENAMETOOLONG;
            memcpy(next_work, target, tlen);
            if (rlen) {
                next_work[tlen] = '/';
                memcpy(next_work + tlen + 1, rest, rlen + 1);
            } else {
                next_work[tlen] = '\0';
            }
            memcpy(work, next_work, strlen(next_work) + 1);
            cursor = work;
            if (target[0] == '/') {
                resolved[0] = '/';
                resolved[1] = '\0';
            }
            continue;
        }
        if (is_last) {
            if (trailing_slash && ftype != 0040000) return DARWIN_ENOTDIR;
            memcpy(out_path, candidate, strlen(candidate) + 1);
            memcpy(out_stat, st, STAT_BYTES);
            return 0;
        }
        if (ftype != 0040000) return DARWIN_ENOTDIR;
        memcpy(resolved, candidate, strlen(candidate) + 1);
    }
}

static struct guest_fd *guest_vfs_get_fd(struct guest_vfs *vfs, int fd) {
    if (!vfs || fd < DARWIN_VFS_FD_BASE || fd >= DARWIN_VFS_FD_BASE + DARWIN_VFS_FD_MAX)
        return NULL;
    struct guest_fd *g = &vfs->fds[fd - DARWIN_VFS_FD_BASE];
    return g->in_use ? g : NULL;
}

static int guest_vfs_alloc_fd(struct guest_vfs *vfs, int min_fd) {
    int start = min_fd < DARWIN_VFS_FD_BASE ? DARWIN_VFS_FD_BASE : min_fd;
    for (int fd = start; fd < DARWIN_VFS_FD_BASE + DARWIN_VFS_FD_MAX; ++fd) {
        if (!vfs->fds[fd - DARWIN_VFS_FD_BASE].in_use) return fd;
    }
    return -1;
}

static enum guest_fd_kind guest_vfs_dev_kind(const char *path) {
    if (!strcmp(path, "/dev/null")) return GFD_DEV_NULL;
    if (!strcmp(path, "/dev/zero")) return GFD_DEV_ZERO;
    if (!strcmp(path, "/dev/random") || !strcmp(path, "/dev/urandom")) return GFD_DEV_RANDOM;
    if (!strcmp(path, "/dev/console")) return GFD_DEV_CONSOLE;
    return GFD_NONE;
}

static int guest_vfs_join_at(struct guest_vfs *vfs, int dirfd,
                             char path[DARWIN_VFS_MAX_PATH + 1]) {
    if (dirfd == DARWIN_AT_FDCWD || path[0] == '/') return 0;
    struct guest_fd *dg = guest_vfs_get_fd(vfs, dirfd);
    if (!dg) return DARWIN_EBADF;
    if (dg->kind != GFD_DIR) return DARWIN_ENOTDIR;
    char joined[DARWIN_VFS_MAX_PATH + 1];
    size_t dl = strlen(dg->path), pl = strlen(path);
    bool need_slash = !(dl == 1 && dg->path[0] == '/');
    if (dl + (need_slash ? 1u : 0u) + pl > DARWIN_VFS_MAX_PATH)
        return DARWIN_ENAMETOOLONG;
    memcpy(joined, dg->path, dl);
    size_t pos = dl;
    if (need_slash) joined[pos++] = '/';
    memcpy(joined + pos, path, pl + 1);
    memcpy(path, joined, pos + pl + 1);
    return 0;
}

static int guest_vfs_open(struct guest_vfs *vfs, const char *path, int oflags, int *out_fd) {
    if (!vfs || !path || !out_fd) return DARWIN_EINVAL;
    bool nofollow = (oflags & DARWIN_O_NOFOLLOW) != 0;
    int acc = oflags & DARWIN_O_ACCMODE;
    bool want_write = (acc == DARWIN_O_WRONLY || acc == DARWIN_O_RDWR ||
                       (oflags & DARWIN_O_TRUNC) != 0);
    bool want_creat = (oflags & DARWIN_O_CREAT) != 0;
    bool want_excl = (oflags & DARWIN_O_EXCL) != 0;

    char resolved[DARWIN_VFS_MAX_PATH + 1];
    uint8_t st[STAT_BYTES];
    int err = guest_vfs_resolve(vfs, path, !nofollow, resolved, st);
    if (err) {
        if (err == DARWIN_ENOENT && (want_creat || want_write)) return DARWIN_EROFS;
        return err;
    }
    if (want_creat && want_excl) return DARWIN_EEXIST;

    uint16_t ftype = vfs_u16(st + 4) & 0170000;
    if (nofollow && ftype == 0120000) return DARWIN_ELOOP;
    if ((oflags & DARWIN_O_DIRECTORY) && ftype != 0040000) return DARWIN_ENOTDIR;
    if (ftype == 0040000 && want_write) return DARWIN_EISDIR;

    enum guest_fd_kind kind = GFD_NONE;
    if (ftype == 0020000) {
        kind = guest_vfs_dev_kind(resolved);
        if (kind == GFD_NONE) return DARWIN_ENOENT;
        if (kind == GFD_DEV_RANDOM && want_write) return DARWIN_EROFS;
    } else if (ftype == 0040000) {
        kind = GFD_DIR;
    } else if (ftype == 0100000) {
        if (want_write) return DARWIN_EROFS;
        kind = GFD_REG;
    } else {
        return DARWIN_EACCES;
    }

    int fd = guest_vfs_alloc_fd(vfs, DARWIN_VFS_FD_BASE);
    if (fd < 0) return DARWIN_EMFILE;
    struct guest_fd *g = &vfs->fds[fd - DARWIN_VFS_FD_BASE];
    memset(g, 0, sizeof(*g));
    g->in_use = true;
    g->kind = kind;
    memcpy(g->path, resolved, strlen(resolved) + 1);
    g->open_flags = oflags & (DARWIN_O_ACCMODE | DARWIN_O_NONBLOCK | DARWIN_O_APPEND);
    g->fd_flags = (oflags & DARWIN_O_CLOEXEC) ? DARWIN_FD_CLOEXEC : 0;
    g->size = vfs_u64(st + 96);
    memcpy(g->stat, st, STAT_BYTES);
    *out_fd = fd;
    return 0;
}

static int guest_vfs_alloc_kqueue(struct guest_vfs *vfs, int *out_fd) {
    if (!vfs || !out_fd) return DARWIN_EINVAL;
    int fd = guest_vfs_alloc_fd(vfs, DARWIN_VFS_FD_BASE);
    if (fd < 0) return DARWIN_EMFILE;
    struct guest_fd *g = &vfs->fds[fd - DARWIN_VFS_FD_BASE];
    memset(g, 0, sizeof(*g));
    g->in_use = true;
    g->kind = GFD_KQUEUE;
    g->fd_flags = DARWIN_FD_CLOEXEC;
    g->open_flags = DARWIN_O_RDWR;
    memcpy(g->path, "kqueue", 7);
    vfs_put_u16(g->stat + 4, 0010600);
    vfs_put_u16(g->stat + 6, 1);
    vfs_put_u32(g->stat + 112, 4096u);
    *out_fd = fd;
    return 0;
}

static unsigned guest_vfs_open_count(const struct guest_vfs *vfs) {
    unsigned n = 3; // stdin/stdout/stderr
    if (!vfs) return n;
    for (unsigned i = 0; i < DARWIN_VFS_FD_MAX; ++i)
        if (vfs->fds[i].in_use) ++n;
    return n;
}

static int guest_vfs_close(struct guest_vfs *vfs, int fd) {
    struct guest_fd *g = guest_vfs_get_fd(vfs, fd);
    if (!g) return DARWIN_EBADF;
    memset(g, 0, sizeof(*g));
    return 0;
}

static void guest_pack_darwin_termios(uint8_t out[DARWIN_TERMIOS_BYTES]) {
    memset(out, 0, DARWIN_TERMIOS_BYTES);
    // Standard Darwin 64-bit console termios defaults (LP64 tcflag_t/speed_t = 8B, NCCS = 20).
    proc_put_u64(out + 0x00, UINT64_C(0x00002b02)); // c_iflag: BRKINT|ICRNL|IXON|IXANY|IMAXBEL|IUTF8
    proc_put_u64(out + 0x08, UINT64_C(0x00000003)); // c_oflag: OPOST|ONLCR
    proc_put_u64(out + 0x10, UINT64_C(0x00004b00)); // c_cflag: CS8|CREAD|HUPCL
    proc_put_u64(out + 0x18, UINT64_C(0x200005cb)); // c_lflag: ECHO*|ICANON|ISIG|IEXTEN|PENDIN
    out[0x20 + 0] = 4;    // VEOF = ^D
    out[0x20 + 3] = 0x7f; // VERASE = DEL
    out[0x20 + 8] = 3;    // VINTR = ^C
    out[0x20 + 9] = 0x1c; // VQUIT = ^\ (FS)
    out[0x20 + 16] = 1;   // VMIN
    out[0x20 + 17] = 0;   // VTIME
    proc_put_u64(out + 0x38, UINT64_C(9600));       // c_ispeed
    proc_put_u64(out + 0x40, UINT64_C(9600));       // c_ospeed
}

static void guest_pack_darwin_winsize(uint8_t out[DARWIN_WINSIZE_BYTES],
                                      uint16_t rows, uint16_t cols) {
    memset(out, 0, DARWIN_WINSIZE_BYTES);
    memcpy(out + 0, &rows, sizeof(rows));
    memcpy(out + 2, &cols, sizeof(cols));
}

static int guest_vfs_ioctl(struct guest_vfs *vfs, const struct guest_proc_state *proc,
                           int fd, uint32_t req, const uint8_t *in_data, size_t in_len,
                           uint8_t out_data[DARWIN_TERMIOS_BYTES], size_t *out_len,
                           bool *handled) {
    *out_len = 0;
    *handled = false;
    struct guest_fd *g = vfs ? guest_vfs_get_fd(vfs, fd) : NULL;
    bool is_stdio = (fd >= 0 && fd <= 2 && !g);
    if (!is_stdio && !g) {
        if (req == DARWIN_IOCTL_FIODTYPE || req == DARWIN_IOCTL_FIOCLEX ||
            req == DARWIN_IOCTL_FIONCLEX || req == DARWIN_IOCTL_FIONBIO ||
            req == DARWIN_IOCTL_FIONREAD || req == DARWIN_IOCTL_TIOCGETA ||
            req == DARWIN_IOCTL_TIOCSETA || req == DARWIN_IOCTL_TIOCSETAW ||
            req == DARWIN_IOCTL_TIOCSETAF || req == DARWIN_IOCTL_TIOCGWINSZ ||
            req == DARWIN_IOCTL_TIOCGPGRP || req == DARWIN_IOCTL_TIOCSPGRP) {
            *handled = true;
            return DARWIN_EBADF;
        }
        return 0;
    }
    // XNU spawns PID 1 (launchd) without an interactive terminal on fd 0..2;
    // launchd checks isatty(STDOUT_FILENO) via FIODTYPE and exits EX_CONFIG (78)
    // with "launchd cannot be run directly." if it sees D_TTY. Explicit
    // open("/dev/console") fds still report D_TTY=3, and write/write_nocancel
    // on fd 1/2 continue to forward boot output to the host console.
    bool is_pid1 = (proc && proc->pid == 1u);
    bool is_tty = (g && g->kind == GFD_DEV_CONSOLE) || (is_stdio && !is_pid1);
    bool is_char_nontty = (g && (g->kind == GFD_DEV_NULL || g->kind == GFD_DEV_ZERO ||
                                 g->kind == GFD_DEV_RANDOM));
    switch (req) {
    case DARWIN_IOCTL_FIODTYPE:
        *handled = true;
        if (is_tty) {
            proc_put_u32(out_data, DARWIN_D_TTY);
            *out_len = 4;
            return 0;
        }
        if (is_char_nontty) {
            proc_put_u32(out_data, 0u);
            *out_len = 4;
            return 0;
        }
        return DARWIN_ENOTTY;
    case DARWIN_IOCTL_TIOCGETA:
        *handled = true;
        if (!is_tty) return DARWIN_ENOTTY;
        guest_pack_darwin_termios(out_data);
        *out_len = DARWIN_TERMIOS_BYTES;
        return 0;
    case DARWIN_IOCTL_TIOCGWINSZ:
        *handled = true;
        if (!is_tty) return DARWIN_ENOTTY;
        guest_pack_darwin_winsize(out_data, 24u, 80u);
        *out_len = DARWIN_WINSIZE_BYTES;
        return 0;
    case DARWIN_IOCTL_TIOCGPGRP:
        *handled = true;
        if (!is_tty) return DARWIN_ENOTTY;
        proc_put_u32(out_data, proc ? proc->pgid : 1u);
        *out_len = 4;
        return 0;
    case DARWIN_IOCTL_TIOCSETA:
    case DARWIN_IOCTL_TIOCSETAW:
    case DARWIN_IOCTL_TIOCSETAF:
    case DARWIN_IOCTL_TIOCSPGRP:
        *handled = true;
        return is_tty ? 0 : DARWIN_ENOTTY;
    case DARWIN_IOCTL_FIOCLEX:
        *handled = true;
        if (g) g->fd_flags |= DARWIN_FD_CLOEXEC;
        return 0;
    case DARWIN_IOCTL_FIONCLEX:
        *handled = true;
        if (g) g->fd_flags &= ~DARWIN_FD_CLOEXEC;
        return 0;
    case DARWIN_IOCTL_FIONBIO:
        *handled = true;
        if (!in_data || in_len < 4) return DARWIN_EINVAL;
        if (g) {
            if (proc_get_u32(in_data)) g->open_flags |= DARWIN_O_NONBLOCK;
            else g->open_flags &= ~DARWIN_O_NONBLOCK;
        }
        return 0;
    case DARWIN_IOCTL_FIONREAD: {
        *handled = true;
        uint32_t avail = 0;
        if (g && g->kind == GFD_REG && g->offset >= 0 && (uint64_t)g->offset < g->size) {
            uint64_t rem = g->size - (uint64_t)g->offset;
            avail = rem > INT32_MAX ? (uint32_t)INT32_MAX : (uint32_t)rem;
        }
        proc_put_u32(out_data, avail);
        *out_len = 4;
        return 0;
    }
    default:
        return 0;
    }
}

static int guest_vfs_dup(struct guest_vfs *vfs, int oldfd, int *out_fd) {
    if (!vfs || !out_fd) return DARWIN_EINVAL;
    struct guest_fd *g = guest_vfs_get_fd(vfs, oldfd);
    if (!g) {
        if (oldfd >= 0 && oldfd <= 2) {
            int fd = guest_vfs_alloc_fd(vfs, DARWIN_VFS_FD_BASE);
            if (fd < 0) return DARWIN_EMFILE;
            struct guest_fd *dst = &vfs->fds[fd - DARWIN_VFS_FD_BASE];
            memset(dst, 0, sizeof(*dst));
            dst->in_use = true;
            dst->kind = GFD_DEV_CONSOLE;
            dst->open_flags = DARWIN_O_RDWR;
            memcpy(dst->path, "/dev/console", 13);
            const struct synth_vfs_entry *c = guest_vfs_find_synth("/dev/console");
            if (c) guest_vfs_pack_synth_stat(c, dst->stat);
            *out_fd = fd;
            return 0;
        }
        return DARWIN_EBADF;
    }
    int fd = guest_vfs_alloc_fd(vfs, DARWIN_VFS_FD_BASE);
    if (fd < 0) return DARWIN_EMFILE;
    vfs->fds[fd - DARWIN_VFS_FD_BASE] = *g;
    vfs->fds[fd - DARWIN_VFS_FD_BASE].fd_flags = 0;
    *out_fd = fd;
    return 0;
}

static int guest_vfs_dup2(struct guest_vfs *vfs, int oldfd, int newfd) {
    if (!vfs) return DARWIN_EINVAL;
    if (newfd < 0 || newfd >= DARWIN_VFS_FD_BASE + DARWIN_VFS_FD_MAX)
        return DARWIN_EBADF;
    struct guest_fd *g = guest_vfs_get_fd(vfs, oldfd);
    bool old_stdio = (oldfd >= 0 && oldfd <= 2 && !g);
    if (!g && !old_stdio) return DARWIN_EBADF;
    if (oldfd == newfd) return 0;
    if (newfd < DARWIN_VFS_FD_BASE) {
        // stdio slots (0..2) remain virtual console streams in this probe.
        return 0;
    }
    struct guest_fd *dst = &vfs->fds[newfd - DARWIN_VFS_FD_BASE];
    if (old_stdio) {
        memset(dst, 0, sizeof(*dst));
        dst->in_use = true;
        dst->kind = GFD_DEV_CONSOLE;
        dst->open_flags = DARWIN_O_RDWR;
        memcpy(dst->path, "/dev/console", 13);
        const struct synth_vfs_entry *c = guest_vfs_find_synth("/dev/console");
        if (c) guest_vfs_pack_synth_stat(c, dst->stat);
    } else {
        *dst = *g;
        dst->fd_flags = 0;
    }
    return 0;
}

static int guest_vfs_pread(struct guest_vfs *vfs, struct guest_fd *g,
                           int64_t offset, uint8_t *buf, size_t req, size_t *out_len) {
    *out_len = 0;
    if (!g) return DARWIN_EBADF;
    if (offset < 0) return DARWIN_EINVAL;
    if (req > DARWIN_VFS_MAX_READ) req = DARWIN_VFS_MAX_READ;
    if (g->kind == GFD_DIR) return DARWIN_EISDIR;
    if (g->kind == GFD_DEV_NULL || g->kind == GFD_DEV_CONSOLE) return 0;
    if (g->kind == GFD_DEV_ZERO) {
        memset(buf, 0, req);
        *out_len = req;
        return 0;
    }
    if (g->kind == GFD_DEV_RANDOM) {
        if (!req) return 0;
        ssize_t n = getrandom(buf, req, 0);
        if (n < 0) return DARWIN_EIO;
        *out_len = (size_t)n;
        return 0;
    }
    if (g->kind != GFD_REG) return DARWIN_EINVAL;
    if ((uint64_t)offset >= g->size || !req) return 0;
    if (!vfs->ops || !vfs->ops->read_at) return DARWIN_EIO;
    return vfs->ops->read_at(vfs->ctx, g->path, (uint64_t)offset, buf, req, out_len);
}

static int guest_vfs_lseek(struct guest_fd *g, int64_t off, int whence, int64_t *out_pos) {
    if (!g) return DARWIN_EBADF;
    if (g->kind != GFD_REG && g->kind != GFD_DIR) return DARWIN_ESPIPE;
    int64_t base = 0;
    if (whence == 0) base = 0;
    else if (whence == 1) base = g->offset;
    else if (whence == 2) base = (g->kind == GFD_REG) ? (int64_t)g->size : 0;
    else return DARWIN_EINVAL;
    if ((off > 0 && base > INT64_MAX - off) || (off < 0 && base < -off))
        return DARWIN_EINVAL;
    int64_t next = base + off;
    if (next < 0) return DARWIN_EINVAL;
    g->offset = next;
    *out_pos = next;
    return 0;
}

static int guest_vfs_fcntl(struct guest_vfs *vfs, int fd, int cmd, uint64_t arg,
                           uint64_t *out_val, char out_path[DARWIN_VFS_MAX_PATH + 1], bool *is_path) {
    *out_val = 0;
    *is_path = false;
    struct guest_fd *g = guest_vfs_get_fd(vfs, fd);
    if (!g) {
        if (fd >= 0 && fd <= 2) {
            if (cmd == DARWIN_F_GETFD) { *out_val = 0; return 0; }
            if (cmd == DARWIN_F_SETFD) { return 0; }
            if (cmd == DARWIN_F_GETFL) { *out_val = DARWIN_O_RDWR; return 0; }
            if (cmd == DARWIN_F_SETFL) { return 0; }
            if (cmd == DARWIN_F_GETPATH) {
                memcpy(out_path, "/dev/console", 13);
                *is_path = true;
                return 0;
            }
        }
        return DARWIN_EBADF;
    }
    switch (cmd) {
    case DARWIN_F_DUPFD:
    case DARWIN_F_DUPFD_CLOEXEC: {
        int new_fd = guest_vfs_alloc_fd(vfs, (int)(int32_t)arg);
        if (new_fd < 0) return DARWIN_EMFILE;
        vfs->fds[new_fd - DARWIN_VFS_FD_BASE] = *g;
        vfs->fds[new_fd - DARWIN_VFS_FD_BASE].fd_flags =
            (cmd == DARWIN_F_DUPFD_CLOEXEC) ? DARWIN_FD_CLOEXEC : 0;
        *out_val = (uint64_t)new_fd;
        return 0;
    }
    case DARWIN_F_GETFD:
        *out_val = (uint64_t)g->fd_flags;
        return 0;
    case DARWIN_F_SETFD:
        g->fd_flags = (int)(arg & DARWIN_FD_CLOEXEC);
        return 0;
    case DARWIN_F_GETFL:
        *out_val = (uint64_t)g->open_flags;
        return 0;
    case DARWIN_F_SETFL:
        g->open_flags = (g->open_flags & DARWIN_O_ACCMODE) |
                        ((int)arg & (DARWIN_O_NONBLOCK | DARWIN_O_APPEND));
        return 0;
    case DARWIN_F_GETPATH:
        memcpy(out_path, g->path, strlen(g->path) + 1);
        *is_path = true;
        return 0;
    default:
        return DARWIN_EINVAL;
    }
}

static size_t guest_vfs_pack_dirent(uint8_t *dst, size_t cap, uint64_t ino,
                                    uint64_t seekoff, uint8_t d_type, const char *name) {
    size_t nlen = strlen(name);
    if (nlen > 255) return 0;
    size_t reclen = (21u + nlen + 1u + 7u) & ~(size_t)7u;
    if (reclen > cap) return 0;
    memset(dst, 0, reclen);
    vfs_put_u64(dst + 0, ino);
    vfs_put_u64(dst + 8, seekoff);
    vfs_put_u16(dst + 16, (uint16_t)reclen);
    vfs_put_u16(dst + 18, (uint16_t)nlen);
    dst[20] = d_type;
    memcpy(dst + 21, name, nlen);
    return reclen;
}

static int guest_vfs_getdirentries64(struct guest_vfs *vfs, struct guest_fd *g,
                                     uint8_t *buf, size_t cap, size_t *out_bytes,
                                     uint64_t *out_base) {
    *out_bytes = 0;
    if (!g) return DARWIN_EBADF;
    if (g->kind != GFD_DIR) return DARWIN_ENOTDIR;
    *out_base = g->dir_index;
    size_t pos = 0;
    uint32_t idx = g->dir_index;

    while (idx < 2 && pos < cap) {
        const char *dot = (idx == 0) ? "." : "..";
        size_t w = guest_vfs_pack_dirent(buf + pos, cap - pos, vfs_u64(g->stat + 8),
                                         idx + 1, DARWIN_DT_DIR, dot);
        if (!w) break;
        pos += w;
        ++idx;
    }

    if (idx >= 2 && pos < cap && vfs->ops && vfs->ops->readdir) {
        struct guest_vfs_dir_item items[32];
        uint32_t count = 0;
        int err = vfs->ops->readdir(vfs->ctx, g->path, idx - 2, items, 32, &count);
        if (err) {
            if (!pos) return err;
            g->dir_index = idx;
            return 0;
        }
        for (uint32_t i = 0; i < count; ++i) {
            size_t w = guest_vfs_pack_dirent(buf + pos, cap - pos, items[i].ino,
                                             idx + 1, items[i].d_type, items[i].name);
            if (!w) break;
            pos += w;
            ++idx;
        }
    }
    g->dir_index = idx;
    *out_bytes = pos;
    return 0;
}

static uint32_t guest_vfs_vtype(uint16_t mode) {
    switch (mode & 0170000) {
    case 0100000: return 1; // VREG
    case 0040000: return 2; // VDIR
    case 0060000: return 3; // VBLK
    case 0020000: return 4; // VCHR
    case 0120000: return 5; // VLNK
    case 0140000: return 6; // VSOCK
    case 0010000: return 7; // VFIFO
    default: return 0;
    }
}

static int guest_vfs_pack_attrlist(const char *resolved, const uint8_t st[STAT_BYTES],
                                   const uint8_t req_hdr[24], uint8_t *out,
                                   size_t out_cap, size_t *out_len) {
    uint16_t bitmapcount = vfs_u16(req_hdr + 0);
    uint32_t common = vfs_u32(req_hdr + 4);
    uint32_t vol = vfs_u32(req_hdr + 8);
    uint32_t dir = vfs_u32(req_hdr + 12);
    uint32_t file = vfs_u32(req_hdr + 16);
    uint32_t fork = vfs_u32(req_hdr + 20);
    if (bitmapcount != DARWIN_ATTR_BIT_MAP_COUNT) return DARWIN_EINVAL;
    const uint32_t supported_cmn = UINT32_C(0x80000000) | DARWIN_ATTR_CMN_NAME |
                                   DARWIN_ATTR_CMN_OBJTYPE | DARWIN_ATTR_CMN_OBJID;
    if ((common & ~supported_cmn) || vol || dir || file || fork)
        return DARWIN_ENOTSUP;
    if (out_cap < 4) return DARWIN_EINVAL;

    const char *base = strrchr(resolved, '/');
    const char *name = (base && base[1]) ? base + 1 : "/";
    size_t name_bytes = strlen(name) + 1;
    size_t name_padded = (name_bytes + 3u) & ~(size_t)3u;

    size_t fixed = 4;
    if (common & UINT32_C(0x80000000)) fixed += 20;
    if (common & DARWIN_ATTR_CMN_NAME) fixed += 8;
    if (common & DARWIN_ATTR_CMN_OBJTYPE) fixed += 4;
    if (common & DARWIN_ATTR_CMN_OBJID) fixed += 8;
    size_t total = fixed + ((common & DARWIN_ATTR_CMN_NAME) ? name_padded : 0);
    if (total > out_cap) return DARWIN_EINVAL;

    memset(out, 0, total);
    vfs_put_u32(out, (uint32_t)total);
    size_t cur = 4;
    if (common & UINT32_C(0x80000000)) {
        vfs_put_u32(out + cur, common & ~UINT32_C(0x80000000));
        cur += 20;
    }
    size_t var_off = fixed;
    if (common & DARWIN_ATTR_CMN_NAME) {
        vfs_put_u32(out + cur, (uint32_t)(var_off - cur));
        vfs_put_u32(out + cur + 4, (uint32_t)name_bytes);
        memcpy(out + var_off, name, name_bytes);
        cur += 8;
    }
    if (common & DARWIN_ATTR_CMN_OBJTYPE) {
        vfs_put_u32(out + cur, guest_vfs_vtype(vfs_u16(st + 4)));
        cur += 4;
    }
    if (common & DARWIN_ATTR_CMN_OBJID) {
        uint64_t ino = vfs_u64(st + 8);
        vfs_put_u32(out + cur, (uint32_t)ino);
        vfs_put_u32(out + cur + 4, 0);
    }
    *out_len = total;
    return 0;
}

// SOCK_SEQPACKET client talking to relict_system_volume.VfsSocketServer.
static int vfs_sock_rpc(int fd, uint8_t op, const uint8_t *req_body, size_t req_len,
                        uint8_t *resp_body, size_t resp_cap, size_t *out_len) {
    *out_len = 0;
    if (fd < 0 || req_len > 1536) return DARWIN_EIO;
    uint8_t req[8 + 1536];
    req[0] = DARWIN_VFS_PROTO_VERSION;
    req[1] = op;
    req[2] = 0;
    req[3] = 0;
    vfs_put_u32(req + 4, (uint32_t)req_len);
    if (req_len) memcpy(req + 8, req_body, req_len);
    if (send(fd, req, 8 + req_len, MSG_NOSIGNAL) != (ssize_t)(8 + req_len))
        return DARWIN_EIO;
    uint8_t resp[8 + DARWIN_VFS_MAX_READ + 256];
    ssize_t got = recv(fd, resp, sizeof(resp), 0);
    if (got < 8 || resp[0] != DARWIN_VFS_PROTO_VERSION) return DARWIN_EIO;
    int status = resp[1];
    uint32_t payload_len = vfs_u32(resp + 4);
    if ((size_t)got != 8u + payload_len) return DARWIN_EIO;
    if (status) return status;
    if (payload_len > resp_cap) return DARWIN_EIO;
    if (payload_len) memcpy(resp_body, resp + 8, payload_len);
    *out_len = payload_len;
    return 0;
}

static int vfs_sock_lstat(void *ctx, const char *path, uint8_t out_stat[STAT_BYTES]) {
    int fd = *(const int *)ctx;
    size_t plen = strlen(path), rlen = 0;
    int err = vfs_sock_rpc(fd, DARWIN_VFS_OP_LSTAT, (const uint8_t *)path, plen,
                           out_stat, STAT_BYTES, &rlen);
    if (err) return err;
    return rlen == STAT_BYTES ? 0 : DARWIN_EIO;
}

static int vfs_sock_readlink(void *ctx, const char *path,
                             char out[DARWIN_VFS_MAX_PATH + 1], size_t *out_len) {
    int fd = *(const int *)ctx;
    size_t plen = strlen(path), rlen = 0;
    int err = vfs_sock_rpc(fd, DARWIN_VFS_OP_READLINK, (const uint8_t *)path, plen,
                           (uint8_t *)out, DARWIN_VFS_MAX_PATH, &rlen);
    if (err) return err;
    out[rlen] = '\0';
    *out_len = rlen;
    return 0;
}

static int vfs_sock_read_at(void *ctx, const char *path, uint64_t offset,
                            uint8_t *buf, size_t req, size_t *out_len) {
    int fd = *(const int *)ctx;
    size_t plen = strlen(path);
    if (12 + plen > 1536 || req > DARWIN_VFS_MAX_READ) return DARWIN_EINVAL;
    uint8_t body[12 + DARWIN_VFS_MAX_PATH];
    vfs_put_u64(body + 0, offset);
    vfs_put_u32(body + 8, (uint32_t)req);
    memcpy(body + 12, path, plen);
    return vfs_sock_rpc(fd, DARWIN_VFS_OP_READ_AT, body, 12 + plen, buf, req, out_len);
}

static int vfs_sock_readdir(void *ctx, const char *path, uint32_t start_idx,
                            struct guest_vfs_dir_item *items, uint32_t max_items,
                            uint32_t *out_count) {
    *out_count = 0;
    int fd = *(const int *)ctx;
    size_t plen = strlen(path);
    if (8 + plen > 1536) return DARWIN_EINVAL;
    uint8_t body[8 + DARWIN_VFS_MAX_PATH];
    vfs_put_u32(body + 0, start_idx);
    vfs_put_u32(body + 4, max_items);
    memcpy(body + 8, path, plen);
    uint8_t raw[60000];
    size_t rlen = 0;
    int err = vfs_sock_rpc(fd, DARWIN_VFS_OP_READDIR, body, 8 + plen, raw, sizeof(raw), &rlen);
    if (err) return err;
    size_t off = 0;
    uint32_t count = 0;
    while (off + 11 <= rlen && count < max_items) {
        uint64_t ino = vfs_u64(raw + off);
        uint8_t dtype = raw[off + 8];
        uint16_t nlen = vfs_u16(raw + off + 9);
        off += 11;
        if (!nlen || nlen > 255 || off + nlen > rlen) break;
        items[count].ino = ino;
        items[count].d_type = dtype;
        memcpy(items[count].name, raw + off, nlen);
        items[count].name[nlen] = '\0';
        off += nlen;
        ++count;
    }
    *out_count = count;
    return 0;
}

static const struct guest_vfs_ops g_vfs_sock_ops = {
    .lstat = vfs_sock_lstat,
    .readlink = vfs_sock_readlink,
    .read_at = vfs_sock_read_at,
    .readdir = vfs_sock_readdir,
};

static uint32_t mig_get_u32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, sizeof(v));
    return v;
}
static void mig_put_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, sizeof(v)); }
static void mig_put_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, sizeof(v)); }

static void mig_put_ndr(uint8_t *p) {
    static const uint8_t ndr[8] = {0, 0, 0, 0, 1, 0, 0, 0}; // NDR_INT_LITTLE_ENDIAN
    memcpy(p, ndr, sizeof(ndr));
}

static void mig_put_header(uint8_t *reply, uint32_t bits, uint32_t size,
                           uint32_t local_port, uint32_t id) {
    mig_put_u32(reply + 0, bits);
    mig_put_u32(reply + 4, size);
    mig_put_u32(reply + 8, 0);          // msgh_remote_port
    mig_put_u32(reply + 12, local_port);
    mig_put_u32(reply + 16, 0);         // msgh_voucher_port
    mig_put_u32(reply + 20, id);
}

static uint32_t mig_simple_reply_bits(void) {
    return (uint32_t)DARWIN_MACH_MSG_TYPE_MOVE_SEND_ONCE << 8;
}

static void mig_format_error(uint8_t *reply, uint32_t local_port, uint32_t reply_id,
                             int32_t kr, size_t *out_len) {
    memset(reply, 0, 36);
    mig_put_header(reply, mig_simple_reply_bits(), 36, local_port, reply_id);
    mig_put_ndr(reply + 24);
    mig_put_u32(reply + 32, (uint32_t)kr);
    *out_len = 36;
}

static void mig_format_port_reply(uint8_t *reply, uint32_t local_port, uint32_t reply_id,
                                  uint32_t port_name, uint8_t disp, size_t *out_len) {
    memset(reply, 0, 40);
    mig_put_header(reply, (uint32_t)DARWIN_MACH_MSGH_BITS_COMPLEX | mig_simple_reply_bits(),
                   40, local_port, reply_id);
    mig_put_u32(reply + 24, 1); // msgh_descriptor_count
    mig_put_u32(reply + 28, port_name);
    reply[38] = disp;
    reply[39] = DARWIN_MACH_MSG_PORT_DESCRIPTOR;
    *out_len = 40;
}

static const char DARWIN_KERNEL_VERSION_STR[] =
    "Darwin Kernel Version 17.7.0: Mon Jun 18 20:49:10 PDT 2018; "
    "root:xnu-4570.71.2~1/RELEASE_ARM64_T8010";

static void mig_format_u32_reply(uint8_t *reply, uint32_t local_port, uint32_t reply_id,
                                 uint32_t value, size_t *out_len) {
    memset(reply, 0, 40);
    mig_put_header(reply, mig_simple_reply_bits(), 40, local_port, reply_id);
    mig_put_ndr(reply + 24);
    mig_put_u32(reply + 32, DARWIN_KERN_SUCCESS);
    mig_put_u32(reply + 36, value);
    *out_len = 40;
}

struct guest_mig_state {
    uint32_t atm_diagnostic_flag;
    uint32_t multiuser_config_flags;
    uint32_t host_special_ports[DARWIN_HOST_SPECIAL_PORT_COUNT];
    uint32_t task_special_ports[DARWIN_TASK_SPECIAL_PORT_COUNT];
};

struct guest_mig_env {
    uint32_t host_port;
    uint32_t thread_port;
    uint32_t *calendar_clock_port;
    uint32_t *system_clock_port;
    uint32_t *thread_send_refs;
    struct guest_mig_state *state;
    uint32_t (*alloc_port)(void *ctx);
    bool (*valid_port)(void *ctx, uint32_t name);
    void *port_ctx;
    const struct guest_vm_arena *vm;
    int64_t rt_sec;
    int32_t rt_nsec;
    int64_t mono_sec;
    int32_t mono_nsec;
};

static bool mig_write_array_reply(uint8_t *reply, size_t rcv_size, uint32_t local_port,
                                  uint32_t reply_id, uint32_t req_cnt, uint32_t out_cnt,
                                  const void *data, size_t data_bytes, size_t *out_len,
                                  int32_t *out_kr) {
    if (req_cnt < out_cnt) {
        *out_kr = DARWIN_MIG_ARRAY_TOO_LARGE;
        mig_format_error(reply, local_port, reply_id, *out_kr, out_len);
        return true;
    }
    size_t total = 40 + data_bytes;
    if (total > DARWIN_MIG_MAX_MSG || total > rcv_size) return false;
    memset(reply, 0, total);
    mig_put_header(reply, mig_simple_reply_bits(), (uint32_t)total, local_port, reply_id);
    mig_put_ndr(reply + 24);
    mig_put_u32(reply + 32, DARWIN_KERN_SUCCESS);
    mig_put_u32(reply + 36, out_cnt);
    if (data_bytes) memcpy(reply + 40, data, data_bytes);
    *out_len = total;
    *out_kr = DARWIN_KERN_SUCCESS;
    return true;
}

static bool mig_append_trailer(uint8_t *reply, size_t rcv_size, size_t *len) {
    if (*len > rcv_size) return false;
    if (rcv_size >= *len + 8 && *len + 8 <= DARWIN_MIG_MAX_MSG) {
        memset(reply + *len, 0, 8);
        mig_put_u32(reply + *len + 4, 8); // msgh_trailer_size
    }
    return true;
}

static int32_t mig_fill_host_info(uint32_t flavor, uint8_t *buf, uint32_t *out_cnt,
                                  size_t *out_bytes) {
    switch (flavor) {
    case DARWIN_HOST_BASIC_INFO: {
        memset(buf, 0, 48);
        mig_put_u32(buf + 0, 1);                             // max_cpus
        mig_put_u32(buf + 4, 1);                             // avail_cpus
        mig_put_u32(buf + 8, DARWIN_D10AP_MEM_BYTES);        // memory_size (2 GiB)
        mig_put_u32(buf + 12, DARWIN_CPU_TYPE_ARM64);        // cpu_type
        mig_put_u32(buf + 16, DARWIN_CPU_SUBTYPE_ARM64_ALL); // cpu_subtype
        mig_put_u32(buf + 20, 0);                            // cpu_threadtype
        mig_put_u32(buf + 24, 1);                            // physical_cpu
        mig_put_u32(buf + 28, 1);                            // physical_cpu_max
        mig_put_u32(buf + 32, 1);                            // logical_cpu
        mig_put_u32(buf + 36, 1);                            // logical_cpu_max
        mig_put_u64(buf + 40, (uint64_t)DARWIN_D10AP_MEM_BYTES); // max_mem
        *out_cnt = 12;
        *out_bytes = 48;
        return DARWIN_KERN_SUCCESS;
    }
    case DARWIN_HOST_SCHED_INFO:
        memset(buf, 0, 8);
        mig_put_u32(buf + 0, 1);  // min_timeout (ms)
        mig_put_u32(buf + 4, 10); // min_quantum (ms)
        *out_cnt = 2;
        *out_bytes = 8;
        return DARWIN_KERN_SUCCESS;
    case DARWIN_HOST_PRIORITY_INFO:
        memset(buf, 0, 32);
        mig_put_u32(buf + 0, 81);  // kernel_priority (BASEPRI_KERNEL)
        mig_put_u32(buf + 4, 80);  // system_priority (MINPRI_KERNEL)
        mig_put_u32(buf + 8, 79);  // server_priority (MAXPRI_RESERVED)
        mig_put_u32(buf + 12, 31); // user_priority (BASEPRI_DEFAULT)
        mig_put_u32(buf + 16, 0);  // depress_priority
        mig_put_u32(buf + 20, 0);  // idle_priority
        mig_put_u32(buf + 24, 0);  // minimum_priority
        mig_put_u32(buf + 28, 79); // maximum_priority
        *out_cnt = 8;
        *out_bytes = 32;
        return DARWIN_KERN_SUCCESS;
    case DARWIN_HOST_CAN_HAS_DEBUGGER:
        mig_put_u32(buf, 0);
        *out_cnt = 1;
        *out_bytes = 4;
        return DARWIN_KERN_SUCCESS;
    case DARWIN_HOST_PREFERRED_USER_ARCH:
        mig_put_u32(buf + 0, DARWIN_CPU_TYPE_ARM64);
        mig_put_u32(buf + 4, DARWIN_CPU_SUBTYPE_ARM64_ALL);
        *out_cnt = 2;
        *out_bytes = 8;
        return DARWIN_KERN_SUCCESS;
    default:
        return DARWIN_KERN_INVALID_ARGUMENT;
    }
}

static int32_t mig_fill_host_stats(const struct guest_mig_env *env, uint32_t flavor,
                                   bool is64, uint8_t *buf, uint32_t *out_cnt,
                                   size_t *out_bytes) {
    uint32_t total_pages = (uint32_t)(DARWIN_D10AP_MEM_BYTES / DARWIN_PAGE);
    uint32_t used_pages = env->vm ? (uint32_t)(env->vm->total_bytes / DARWIN_PAGE) : 0;
    if (used_pages > total_pages) used_pages = total_pages;
    uint32_t free_pages = total_pages - used_pages;
    if (is64) {
        if (flavor != DARWIN_HOST_VM_INFO64) return DARWIN_KERN_INVALID_ARGUMENT;
        memset(buf, 0, 152);
        mig_put_u32(buf + 0, free_pages); // free_count
        mig_put_u32(buf + 4, used_pages); // active_count
        *out_cnt = 38;
        *out_bytes = 152;
        return DARWIN_KERN_SUCCESS;
    }
    switch (flavor) {
    case DARWIN_HOST_LOAD_INFO:
        memset(buf, 0, 24);
        *out_cnt = 6;
        *out_bytes = 24;
        return DARWIN_KERN_SUCCESS;
    case DARWIN_HOST_VM_INFO:
        memset(buf, 0, 60);
        mig_put_u32(buf + 0, free_pages);
        mig_put_u32(buf + 4, used_pages);
        *out_cnt = 15;
        *out_bytes = 60;
        return DARWIN_KERN_SUCCESS;
    case DARWIN_HOST_CPU_LOAD_INFO:
        memset(buf, 0, 16);
        mig_put_u32(buf + 8, 1); // CPU_STATE_IDLE
        *out_cnt = 4;
        *out_bytes = 16;
        return DARWIN_KERN_SUCCESS;
    default:
        return DARWIN_KERN_INVALID_ARGUMENT;
    }
}

static bool dispatch_mig_message(const struct guest_mig_env *env,
                                 const uint8_t *req, size_t send_size,
                                 uint32_t rcv_name,
                                 uint8_t *reply, size_t rcv_size,
                                 size_t *out_reply_len,
                                 uint32_t *out_msgh_id,
                                 int32_t *out_kr,
                                 const char **out_op) {
    if (!env || !req || !reply || send_size < 24 || !out_reply_len || !out_kr || !out_op)
        return false;
    uint32_t remote = mig_get_u32(req + 8);
    uint32_t local = mig_get_u32(req + 12);
    uint32_t msgh_id = mig_get_u32(req + 20);
    uint32_t reply_port = rcv_name ? rcv_name : local;
    uint32_t reply_id = msgh_id + 100;
    if (out_msgh_id) *out_msgh_id = msgh_id;
    *out_reply_len = 0;
    *out_kr = DARWIN_KERN_SUCCESS;
    uint8_t scratch[160];

    if (env->host_port && remote == env->host_port) {
        switch (msgh_id) {
        case MIG_HOST_INFO: {
            if (send_size < 40) { *out_kr = DARWIN_MIG_TYPE_ERROR; mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len); *out_op = "host_info"; return mig_append_trailer(reply, rcv_size, out_reply_len); }
            uint32_t flavor = mig_get_u32(req + 32), req_cnt = mig_get_u32(req + 36);
            uint32_t out_cnt = 0; size_t out_bytes = 0;
            int32_t kr = mig_fill_host_info(flavor, scratch, &out_cnt, &out_bytes);
            *out_op = "host_info";
            if (kr != DARWIN_KERN_SUCCESS) {
                *out_kr = kr;
                mig_format_error(reply, reply_port, reply_id, kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            return mig_write_array_reply(reply, rcv_size, reply_port, reply_id, req_cnt,
                                         out_cnt, scratch, out_bytes, out_reply_len, out_kr) &&
                   mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_HOST_KERNEL_VERSION: {
            size_t total = 36 + DARWIN_KERN_VERSION_MAX;
            if (rcv_size < total || total > DARWIN_MIG_MAX_MSG) return false;
            memset(reply, 0, total);
            mig_put_header(reply, mig_simple_reply_bits(), (uint32_t)total, reply_port, reply_id);
            mig_put_ndr(reply + 24);
            mig_put_u32(reply + 32, DARWIN_KERN_SUCCESS);
            memcpy(reply + 36, DARWIN_KERNEL_VERSION_STR, sizeof(DARWIN_KERNEL_VERSION_STR));
            *out_reply_len = total;
            *out_op = "host_kernel_version";
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_HOST_PAGE_SIZE: {
            const size_t total = 48;
            if (rcv_size < total) return false;
            memset(reply, 0, total);
            mig_put_header(reply, mig_simple_reply_bits(), (uint32_t)total, reply_port, reply_id);
            mig_put_ndr(reply + 24);
            mig_put_u32(reply + 32, DARWIN_KERN_SUCCESS);
            mig_put_u64(reply + 40, (uint64_t)DARWIN_PAGE);
            *out_reply_len = total;
            *out_op = "host_page_size";
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_HOST_GET_CLOCK_SERVICE: {
            if (send_size < 36 || !env->alloc_port) return false;
            uint32_t clock_id = mig_get_u32(req + 32);
            *out_op = "host_get_clock_service";
            uint32_t *slot = clock_id == DARWIN_CALENDAR_CLOCK ? env->calendar_clock_port :
                             clock_id == DARWIN_SYSTEM_CLOCK ? env->system_clock_port : NULL;
            if (!slot) {
                *out_kr = DARWIN_KERN_INVALID_ARGUMENT;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            if (!*slot) *slot = env->alloc_port(env->port_ctx);
            if (rcv_size < 40) return false;
            mig_format_port_reply(reply, reply_port, reply_id, *slot,
                                  DARWIN_MACH_MSG_TYPE_MOVE_SEND, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_HOST_STATISTICS:
        case MIG_HOST_STATISTICS64: {
            bool is64 = msgh_id == MIG_HOST_STATISTICS64;
            if (send_size < 40) return false;
            uint32_t flavor = mig_get_u32(req + 32), req_cnt = mig_get_u32(req + 36);
            uint32_t out_cnt = 0; size_t out_bytes = 0;
            int32_t kr = mig_fill_host_stats(env, flavor, is64, scratch, &out_cnt, &out_bytes);
            *out_op = is64 ? "host_statistics64" : "host_statistics";
            if (kr != DARWIN_KERN_SUCCESS) {
                *out_kr = kr;
                mig_format_error(reply, reply_port, reply_id, kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            return mig_write_array_reply(reply, rcv_size, reply_port, reply_id, req_cnt,
                                         out_cnt, scratch, out_bytes, out_reply_len, out_kr) &&
                   mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG:
        case MIG_HOST_SET_MULTIUSER_CONFIG_FLAGS: {
            bool is_atm = msgh_id == MIG_HOST_SET_ATM_DIAGNOSTIC_FLAG;
            uint32_t bits = mig_get_u32(req + 0);
            *out_op = is_atm ? "host_set_atm_diagnostic_flag" : "host_set_multiuser_config_flags";
            if (rcv_size < 36) return false;
            if ((bits & DARWIN_MACH_MSGH_BITS_COMPLEX) || send_size < 36) {
                *out_kr = DARWIN_MIG_TYPE_ERROR;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            uint32_t flag = mig_get_u32(req + 32);
            if (env->state) {
                if (is_atm) env->state->atm_diagnostic_flag = flag;
                else env->state->multiuser_config_flags = flag;
            }
            mig_format_error(reply, reply_port, reply_id, DARWIN_KERN_SUCCESS, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_HOST_GET_ATM_DIAGNOSTIC_FLAG:
        case MIG_HOST_GET_MULTIUSER_CONFIG_FLAGS:
        case MIG_HOST_CHECK_MULTIUSER_MODE: {
            uint32_t bits = mig_get_u32(req + 0);
            *out_op = msgh_id == MIG_HOST_GET_ATM_DIAGNOSTIC_FLAG ? "host_get_atm_diagnostic_flag" :
                      msgh_id == MIG_HOST_GET_MULTIUSER_CONFIG_FLAGS ? "host_get_multiuser_config_flags" :
                                                                       "host_check_multiuser_mode";
            if (rcv_size < 36) return false;
            if (bits & DARWIN_MACH_MSGH_BITS_COMPLEX) {
                *out_kr = DARWIN_MIG_TYPE_ERROR;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            if (rcv_size < 40) return false;
            uint32_t val = 0;
            if (env->state) {
                if (msgh_id == MIG_HOST_GET_ATM_DIAGNOSTIC_FLAG)
                    val = env->state->atm_diagnostic_flag;
                else if (msgh_id == MIG_HOST_GET_MULTIUSER_CONFIG_FLAGS)
                    val = env->state->multiuser_config_flags;
                else
                    val = env->state->multiuser_config_flags ? 1u : 0u;
            }
            mig_format_u32_reply(reply, reply_port, reply_id, val, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_HOST_GET_SPECIAL_PORT: {
            uint32_t bits = mig_get_u32(req + 0);
            *out_op = "host_get_special_port";
            if (rcv_size < 36) return false;
            if ((bits & DARWIN_MACH_MSGH_BITS_COMPLEX) || send_size < 40) {
                *out_kr = DARWIN_MIG_TYPE_ERROR;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            int32_t node = (int32_t)mig_get_u32(req + 32);
            int32_t which = (int32_t)mig_get_u32(req + 36);
            if (node != DARWIN_HOST_LOCAL_NODE || which < 1 ||
                which >= DARWIN_HOST_SPECIAL_PORT_COUNT) {
                *out_kr = DARWIN_KERN_INVALID_ARGUMENT;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            if (rcv_size < 40) return false;
            uint32_t port = 0;
            if (env->state && env->state->host_special_ports[which])
                port = env->state->host_special_ports[which];
            else if (which == DARWIN_HOST_PORT_SPECIAL ||
                     which == DARWIN_HOST_PRIV_SPECIAL_PORT)
                port = env->host_port;
            mig_format_port_reply(reply, reply_port, reply_id, port,
                                  DARWIN_MACH_MSG_TYPE_MOVE_SEND, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_HOST_SET_SPECIAL_PORT: {
            uint32_t bits = mig_get_u32(req + 0);
            *out_op = "host_set_special_port";
            if (rcv_size < 36) return false;
            if (!(bits & DARWIN_MACH_MSGH_BITS_COMPLEX) || send_size < 52 ||
                mig_get_u32(req + 24) != 1 || req[39] != DARWIN_MACH_MSG_PORT_DESCRIPTOR) {
                *out_kr = DARWIN_MIG_TYPE_ERROR;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            uint32_t port = mig_get_u32(req + 28);
            int32_t which = (int32_t)mig_get_u32(req + 48);
            if (which < 1 || which >= DARWIN_HOST_SPECIAL_PORT_COUNT) {
                *out_kr = DARWIN_KERN_INVALID_ARGUMENT;
            } else if (port && env->valid_port && !env->valid_port(env->port_ctx, port)) {
                *out_kr = DARWIN_KERN_INVALID_NAME;
            } else if (env->state) {
                env->state->host_special_ports[which] = port;
            }
            mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        default:
            return false;
        }
    }

    if ((env->calendar_clock_port && *env->calendar_clock_port &&
         remote == *env->calendar_clock_port) ||
        (env->system_clock_port && *env->system_clock_port &&
         remote == *env->system_clock_port)) {
        bool is_cal = env->calendar_clock_port && remote == *env->calendar_clock_port;
        switch (msgh_id) {
        case MIG_CLOCK_GET_TIME: {
            const size_t total = 44;
            if (rcv_size < total) return false;
            memset(reply, 0, total);
            mig_put_header(reply, mig_simple_reply_bits(), (uint32_t)total, reply_port, reply_id);
            mig_put_ndr(reply + 24);
            mig_put_u32(reply + 32, DARWIN_KERN_SUCCESS);
            mig_put_u32(reply + 36, (uint32_t)(is_cal ? env->rt_sec : env->mono_sec));
            mig_put_u32(reply + 40, (uint32_t)(is_cal ? env->rt_nsec : env->mono_nsec));
            *out_reply_len = total;
            *out_op = "clock_get_time";
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_CLOCK_GET_ATTRIBUTES: {
            if (send_size < 40) return false;
            uint32_t flavor = mig_get_u32(req + 32), req_cnt = mig_get_u32(req + 36);
            *out_op = "clock_get_attributes";
            if (flavor != DARWIN_CLOCK_GET_TIME_RES) {
                *out_kr = DARWIN_KERN_INVALID_ARGUMENT;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            mig_put_u32(scratch, 1000); // 1 microsecond resolution
            return mig_write_array_reply(reply, rcv_size, reply_port, reply_id, req_cnt,
                                         1, scratch, 4, out_reply_len, out_kr) &&
                   mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        default:
            return false;
        }
    }

    if (remote == TASK_PORT) {
        switch (msgh_id) {
        case MIG_MACH_PORT_ALLOCATE: {
            if (send_size < 36 || rcv_size < 40 || !env->alloc_port) return false;
            uint32_t name = env->alloc_port(env->port_ctx);
            memset(reply, 0, 40);
            mig_put_header(reply, mig_simple_reply_bits(), 40, reply_port, reply_id);
            mig_put_ndr(reply + 24);
            mig_put_u32(reply + 32, DARWIN_KERN_SUCCESS);
            mig_put_u32(reply + 36, name);
            *out_reply_len = 40;
            *out_op = "mach_port_allocate";
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_MACH_PORT_DESTROY:
        case MIG_MACH_PORT_DEALLOCATE: {
            if (send_size < 36 || rcv_size < 36) return false;
            uint32_t name = mig_get_u32(req + 32);
            bool is_dealloc = msgh_id == MIG_MACH_PORT_DEALLOCATE;
            *out_op = is_dealloc ? "mach_port_deallocate" : "mach_port_destroy";
            if (is_dealloc && env->thread_port && name == env->thread_port &&
                env->thread_send_refs && *env->thread_send_refs) {
                --(*env->thread_send_refs);
            } else if (!name || (env->valid_port && !env->valid_port(env->port_ctx, name))) {
                *out_kr = DARWIN_KERN_INVALID_NAME;
            }
            mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_MACH_PORT_MOD_REFS: {
            if (send_size < 44 || rcv_size < 36) return false;
            uint32_t name = mig_get_u32(req + 32);
            uint32_t right = mig_get_u32(req + 36);
            int32_t delta = (int32_t)mig_get_u32(req + 40);
            *out_op = "mach_port_mod_refs";
            if (!name || (env->valid_port && !env->valid_port(env->port_ctx, name))) {
                *out_kr = DARWIN_KERN_INVALID_NAME;
            } else if (env->thread_port && name == env->thread_port && right == 0 &&
                       env->thread_send_refs) {
                int64_t next = (int64_t)*env->thread_send_refs + delta;
                if (next < 0 || next > UINT16_MAX) *out_kr = DARWIN_KERN_INVALID_RIGHT;
                else *env->thread_send_refs = (uint32_t)next;
            }
            mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_MACH_PORT_INSERT_RIGHT: {
            if (send_size < 52 || rcv_size < 36) return false;
            uint32_t name = mig_get_u32(req + 48);
            *out_op = "mach_port_insert_right";
            if (!name || (env->valid_port && !env->valid_port(env->port_ctx, name)))
                *out_kr = DARWIN_KERN_INVALID_NAME;
            mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_TASK_INFO: {
            if (send_size < 40) return false;
            uint32_t flavor = mig_get_u32(req + 32), req_cnt = mig_get_u32(req + 36);
            uint32_t out_cnt = 0; size_t out_bytes = 0;
            uint64_t rss = env->vm ? (uint64_t)env->vm->total_bytes : 0;
            uint64_t vsize = env->vm ? (uint64_t)(env->vm->end - env->vm->base) : 0;
            *out_op = "task_info";
            if (flavor == DARWIN_MACH_TASK_BASIC_INFO) {
                memset(scratch, 0, 48);
                mig_put_u64(scratch + 0, vsize);
                mig_put_u64(scratch + 8, rss);
                mig_put_u64(scratch + 16, rss);
                mig_put_u32(scratch + 40, 1); // THREAD_POLICY_TIMESHARE
                out_cnt = 12; out_bytes = 48;
            } else if (flavor == DARWIN_TASK_BASIC_INFO_64) {
                memset(scratch, 0, 40);
                mig_put_u64(scratch + 4, vsize);
                mig_put_u64(scratch + 12, rss);
                mig_put_u32(scratch + 36, 1);
                out_cnt = 10; out_bytes = 40;
            } else if (flavor == DARWIN_TASK_THREAD_TIMES_INFO) {
                memset(scratch, 0, 16);
                out_cnt = 4; out_bytes = 16;
            } else {
                *out_kr = DARWIN_KERN_INVALID_ARGUMENT;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            return mig_write_array_reply(reply, rcv_size, reply_port, reply_id, req_cnt,
                                         out_cnt, scratch, out_bytes, out_reply_len, out_kr) &&
                   mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_TASK_GET_SPECIAL_PORT: {
            if (send_size < 36 || rcv_size < 36) return false;
            int32_t which = (int32_t)mig_get_u32(req + 32);
            uint32_t port = 0;
            *out_op = "task_get_special_port";
            if (which < 1 || which >= DARWIN_TASK_SPECIAL_PORT_COUNT) {
                *out_kr = DARWIN_KERN_INVALID_ARGUMENT;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            if (env->state && env->state->task_special_ports[which])
                port = env->state->task_special_ports[which];
            else if (which == DARWIN_TASK_KERNEL_PORT) port = TASK_PORT;
            else if (which == DARWIN_TASK_HOST_NAME_PORT) port = env->host_port;
            else if (which == DARWIN_TASK_BOOTSTRAP_PORT) port = 0;
            else {
                *out_kr = DARWIN_KERN_INVALID_ARGUMENT;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            if (rcv_size < 40) return false;
            mig_format_port_reply(reply, reply_port, reply_id, port,
                                  DARWIN_MACH_MSG_TYPE_MOVE_SEND, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_TASK_SET_SPECIAL_PORT: {
            uint32_t bits = mig_get_u32(req + 0);
            *out_op = "task_set_special_port";
            if (rcv_size < 36) return false;
            if (!(bits & DARWIN_MACH_MSGH_BITS_COMPLEX) || send_size < 52 ||
                mig_get_u32(req + 24) != 1 || req[39] != DARWIN_MACH_MSG_PORT_DESCRIPTOR) {
                *out_kr = DARWIN_MIG_TYPE_ERROR;
                mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
                return mig_append_trailer(reply, rcv_size, out_reply_len);
            }
            uint32_t port = mig_get_u32(req + 28);
            int32_t which = (int32_t)mig_get_u32(req + 48);
            if (which < 1 || which >= DARWIN_TASK_SPECIAL_PORT_COUNT) {
                *out_kr = DARWIN_KERN_INVALID_ARGUMENT;
            } else if (port && env->valid_port && !env->valid_port(env->port_ctx, port)) {
                *out_kr = DARWIN_KERN_INVALID_NAME;
            } else if (env->state) {
                env->state->task_special_ports[which] = port;
            }
            mig_format_error(reply, reply_port, reply_id, *out_kr, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        case MIG_SEMAPHORE_CREATE: {
            if (send_size < 40 || rcv_size < 40 || !env->alloc_port) return false;
            uint32_t sem_port = env->alloc_port(env->port_ctx);
            *out_op = "semaphore_create";
            mig_format_port_reply(reply, reply_port, reply_id, sem_port,
                                  DARWIN_MACH_MSG_TYPE_MOVE_SEND, out_reply_len);
            return mig_append_trailer(reply, rcv_size, out_reply_len);
        }
        default:
            return false;
        }
    }
    return false;
}

static bool image_range_ok(const struct image *im, uint64_t addr, size_t len, bool write) {
    if (!im || !len) return false;
    for (size_t i = 0; i < im->count; ++i) {
        struct segment s = im->segments[i];
        if (write ? !(s.prot & PROT_WRITE) : !(s.prot & PROT_READ)) continue;
        uintptr_t base = im->base + (s.va - im->low);
        uint64_t limit = (s.prot & PROT_WRITE) ? s.size : (s.bytes > s.size ? s.size : s.bytes);
        if (addr >= base && fits(addr - base, len, limit)) return true;
    }
    return false;
}

static bool guest_range_ok(const struct trace_options *opts, const struct image *dyld,
                           uint64_t addr, size_t len, bool write) {
    if (!opts || !len) return false;
    if (addr >= opts->stack_low && addr <= opts->stack_high && len <= opts->stack_high - addr)
        return true;
    if (image_range_ok(dyld, addr, len, write)) return true;
    if (image_range_ok(opts->cache, addr, len, write)) return true;
    if (image_range_ok(opts->system_main, addr, len, write)) return true;
    if (guest_vm_range_ok(opts->vm, addr, len, write)) return true;
    return false;
}

enum sysctl_kind { SYSCTL_STR, SYSCTL_I32, SYSCTL_I64, SYSCTL_BOOTTIME, SYSCTL_USRSTACK64 };
struct sysctl_entry {
    const char *name;
    int oid0, oid1;
    enum sysctl_kind kind;
    const char *str_val;
    int64_t int_val;
};

// Stateless read-only 15G77 / D10AP (iPhone9,1, XNU 4570.71.2) sysctl values.
static const struct sysctl_entry sysctl_entries[] = {
    {"kern.ostype", 1, 1, SYSCTL_STR, "Darwin", 0},
    {"kern.osrelease", 1, 2, SYSCTL_STR, "17.7.0", 0},
    {"kern.osrevision", 1, 3, SYSCTL_I32, NULL, 199506},
    {"kern.version", 1, 4, SYSCTL_STR,
     "Darwin Kernel Version 17.7.0: Mon Jun 18 20:49:10 PDT 2018; "
     "root:xnu-4570.71.2~1/RELEASE_ARM64_T8010", 0},
    {"kern.maxvnodes", 1, 5, SYSCTL_I32, NULL, 10240},
    {"kern.maxproc", 1, 6, SYSCTL_I32, NULL, 1000},
    {"kern.maxfiles", 1, 7, SYSCTL_I32, NULL, 10240},
    {"kern.argmax", 1, 8, SYSCTL_I32, NULL, 262144},
    {"kern.securelevel", 1, 9, SYSCTL_I32, NULL, 0},
    {"kern.hostname", 1, 10, SYSCTL_STR, "iPhone", 0},
    {"kern.hostid", 1, 11, SYSCTL_I32, NULL, 0},
    {"kern.boottime", 1, 21, SYSCTL_BOOTTIME, NULL, 0},
    {"kern.maxfilesperproc", 1, 29, SYSCTL_I32, NULL, 10240},
    {"kern.maxprocperuid", 1, 30, SYSCTL_I32, NULL, 709},
    {"kern.usrstack64", 1, 59, SYSCTL_USRSTACK64, NULL, 0},
    {"kern.osversion", 1, 65, SYSCTL_STR, "15G77", 0},
    {"kern.osproductversion", 0, 0, SYSCTL_STR, "11.4.1", 0},
    {"kern.osreleasetype", 0, 0, SYSCTL_STR, "User", 0},
    {"kern.bootargs", 0, 0, SYSCTL_STR, "", 0},
    {"kern.development", 0, 0, SYSCTL_I32, NULL, 0},
    {"kern.secure_kernel", 0, 0, SYSCTL_I32, NULL, 1},
    {"kern.willshutdown", 0, 0, SYSCTL_I32, NULL, 0},
    {"kern.bootsessionuuid", 0, 0, SYSCTL_STR, "15677000-0000-4000-8000-000000000001", 0},
    {"hw.machine", 6, 1, SYSCTL_STR, "iPhone9,1", 0},
    {"hw.model", 6, 2, SYSCTL_STR, "D10AP", 0},
    {"hw.ncpu", 6, 3, SYSCTL_I32, NULL, 1},
    {"hw.byteorder", 6, 4, SYSCTL_I32, NULL, 1234},
    {"hw.physmem", 6, 5, SYSCTL_I32, NULL, 0x7fffffff},
    {"hw.usermem", 6, 6, SYSCTL_I32, NULL, 0x7fffffff},
    {"hw.pagesize", 6, 7, SYSCTL_I32, NULL, DARWIN_PAGE},
    {"hw.memsize", 6, 24, SYSCTL_I64, NULL, INT64_C(2) * 1024 * 1024 * 1024},
    {"hw.availcpu", 6, 25, SYSCTL_I32, NULL, 1},
    {"hw.activecpu", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.physicalcpu", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.physicalcpu_max", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.logicalcpu", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.logicalcpu_max", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.tbfrequency", 0, 0, SYSCTL_I64, NULL, D10AP_TIMEBASE_HZ},
    {"hw.pagesize32", 0, 0, SYSCTL_I32, NULL, DARWIN_PAGE},
    {"hw.cachelinesize", 0, 0, SYSCTL_I64, NULL, 64},
    {"hw.targettype", 0, 0, SYSCTL_STR, "D10", 0},
    {"hw.target", 0, 0, SYSCTL_STR, "D10AP", 0},
    {"hw.product", 0, 0, SYSCTL_STR, "iPhone9,1", 0},
    {"hw.optional.floatingpoint", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.optional.neon", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.optional.arm64", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.optional.armv8_crc32", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.optional.armv8_1_atomics", 0, 0, SYSCTL_I32, NULL, 0},
    {"hw.cputype", 0, 0, SYSCTL_I32, NULL, 0x0100000c},
    {"hw.cpusubtype", 0, 0, SYSCTL_I32, NULL, 0},
    {"hw.cpu64bit_capable", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.vectorunit", 0, 0, SYSCTL_I32, NULL, 1},
    {"hw.l1icachesize", 0, 0, SYSCTL_I64, NULL, 65536},
    {"hw.l1dcachesize", 0, 0, SYSCTL_I64, NULL, 65536},
    {"hw.l2cachesize", 0, 0, SYSCTL_I64, NULL, 3145728},
    {"hw.memsize_usable", 0, 0, SYSCTL_I64, NULL, INT64_C(2) * 1024 * 1024 * 1024},
    {"vm.pagesize", 0, 0, SYSCTL_I32, NULL, DARWIN_PAGE},
    {"kern.safeboot", 0, 0, SYSCTL_I32, NULL, 0},
    {"kern.singleuser", 0, 0, SYSCTL_I32, NULL, 0},
    {"kern.ngroups", 0, 0, SYSCTL_I32, NULL, 16},
    {"kern.saved_ids", 0, 0, SYSCTL_I32, NULL, 1},
    {"kern.posix1version", 0, 0, SYSCTL_I32, NULL, 200112},
    {"kern.hv_vmm_present", 0, 0, SYSCTL_I32, NULL, 0},
    {"kern.max_task_pmem", 0, 0, SYSCTL_I32, NULL, 0},
};

static const struct sysctl_entry *sysctl_by_name(const char *name, size_t len) {
    while (len && name[len - 1] == '\0') --len;
    for (size_t i = 0; i < sizeof(sysctl_entries) / sizeof(sysctl_entries[0]); ++i) {
        if (strlen(sysctl_entries[i].name) == len &&
            !memcmp(sysctl_entries[i].name, name, len))
            return &sysctl_entries[i];
    }
    return NULL;
}

static const struct sysctl_entry *sysctl_by_oid(const int *oid, unsigned count) {
    const size_t total = sizeof(sysctl_entries) / sizeof(sysctl_entries[0]);
    if (count == 1 && oid[0] >= SYSCTL_SYNTHETIC_BASE &&
        (size_t)(oid[0] - SYSCTL_SYNTHETIC_BASE) < total)
        return &sysctl_entries[oid[0] - SYSCTL_SYNTHETIC_BASE];
    if (count == 2 && oid[0] != 0) {
        for (size_t i = 0; i < total; ++i) {
            if (sysctl_entries[i].oid0 == oid[0] && sysctl_entries[i].oid1 == oid[1])
                return &sysctl_entries[i];
        }
    }
    return NULL;
}

static unsigned sysctl_encode_oid(const struct sysctl_entry *entry, int out[2]) {
    if (entry->oid0) {
        out[0] = entry->oid0;
        out[1] = entry->oid1;
        return 2;
    }
    out[0] = SYSCTL_SYNTHETIC_BASE + (int)(entry - sysctl_entries);
    return 1;
}

enum darwin_call_kind {
    CALL_PLATFORM,
    CALL_MACH,
    CALL_BSD,
};

struct darwin_call {
    enum darwin_call_kind kind;
    int32_t num;
    bool indirect;
    uint64_t args[8];
};

static struct darwin_call decode_darwin_call(uint64_t x16, const uint64_t regs[8]) {
    struct darwin_call call = {.kind = CALL_BSD};
    if (x16 == UINT64_C(0x80000000)) {
        call.kind = CALL_PLATFORM;
        call.num = (int32_t)regs[3];
        memcpy(call.args, regs, sizeof(call.args));
        return call;
    }
    int32_t w16 = (int32_t)x16;
    if (w16 == -3 || w16 == -4 || (int64_t)x16 < 0 ||
        ((x16 >> 32) == 0 && w16 < 0)) {
        call.kind = CALL_MACH;
        call.num = w16;
        memcpy(call.args, regs, sizeof(call.args));
        return call;
    }
    if (x16 == 0) {
        call.indirect = true;
        call.num = (int32_t)regs[0];
        for (unsigned i = 0; i < 7; ++i) call.args[i] = regs[i + 1];
        call.args[7] = 0;
        return call;
    }
    call.num = w16;
    memcpy(call.args, regs, sizeof(call.args));
    return call;
}

#define MAX_EXCL_EXITS 8
#define MAX_EXCL_INSNS 32
#define MAX_EXCL_SPAN 128
#define MAX_EXCL_BACK 32
#define MAX_EXCL_ARM_INSNS 24
#define MAX_EXCL_CFG_INSNS 64

struct excl_plan {
    uintptr_t exits[MAX_EXCL_EXITS];
    unsigned count;
    unsigned len_insns;
    unsigned inlined_arms;
    bool has_retry;
};

static int64_t a64_sign_ext(uint32_t val, unsigned bits) {
    uint32_t sign = UINT32_C(1) << (bits - 1);
    return (int64_t)(int32_t)((val ^ sign) - sign);
}

static bool a64_add_exit_cap(struct excl_plan *plan, uintptr_t base_pc,
                             uintptr_t target, unsigned max_exits) {
    if (target == base_pc || (target & 3)) return false;
    for (unsigned i = 0; i < plan->count; ++i) {
        if (plan->exits[i] == target) return true;
    }
    if (plan->count >= max_exits || plan->count >= MAX_EXCL_EXITS) return false;
    plan->exits[plan->count++] = target;
    return true;
}

static bool a64_is_ldxr(uint32_t op) {
    // Bit 23 (o2) == 0 excludes non-exclusive LDAR/LDAPR.
    return (op & UINT32_C(0x3fc00000)) == UINT32_C(0x08400000);
}

static bool a64_is_stxr(uint32_t op) {
    // Bit 23 (o2) == 0 excludes non-exclusive STLR.
    return (op & UINT32_C(0x3fc00000)) == UINT32_C(0x08000000);
}

static bool a64_insn_at(const uint32_t *insns, size_t avail,
                        uintptr_t base_pc, uintptr_t pc, uint32_t *op) {
    if ((pc & 3) || pc < base_pc) return false;
    size_t idx = (pc - base_pc) / 4;
    if (idx >= avail) return false;
    *op = insns[idx];
    return true;
}

static bool a64_decode_branch(uint32_t op, uintptr_t pc, uintptr_t *target, bool *conditional) {
    int64_t off = 0;
    if ((op & UINT32_C(0xfc000000)) == UINT32_C(0x14000000)) {
        off = a64_sign_ext(op & UINT32_C(0x03ffffff), 26) * 4;
        *conditional = false;
    } else if ((op & UINT32_C(0xff000010)) == UINT32_C(0x54000000)) {
        off = a64_sign_ext((op >> 5) & UINT32_C(0x7ffff), 19) * 4;
        *conditional = true;
    } else if ((op & UINT32_C(0x7e000000)) == UINT32_C(0x34000000)) {
        off = a64_sign_ext((op >> 5) & UINT32_C(0x7ffff), 19) * 4;
        *conditional = true;
    } else if ((op & UINT32_C(0x7e000000)) == UINT32_C(0x36000000)) {
        off = a64_sign_ext((op >> 5) & UINT32_C(0x3fff), 14) * 4;
        *conditional = true;
    } else {
        return false;
    }
    if (off < 0) {
        uint64_t mag = (uint64_t)(-off);
        if (mag > pc) return false;
        *target = pc - (uintptr_t)mag;
    } else {
        uint64_t mag = (uint64_t)off;
        if (mag > UINTPTR_MAX - pc) return false;
        *target = pc + (uintptr_t)mag;
    }
    return true;
}

static bool a64_safe_excl_sys(uint32_t op) {
    return op == UINT32_C(0xd503201f) ||                  // NOP
           (op & UINT32_C(0xfffff0ff)) == UINT32_C(0xd503305f) || // CLREX
           (op & UINT32_C(0xfffff0ff)) == UINT32_C(0xd503309f) || // DSB
           (op & UINT32_C(0xfffff0ff)) == UINT32_C(0xd50330bf) || // DMB
           (op & UINT32_C(0xfffff0ff)) == UINT32_C(0xd50330df);   // ISB
}

struct excl_pending {
    uintptr_t from_pc;
    uintptr_t target;
    bool is_branch;
};

// Check whether a forward conditional target inside the fetch window is an
// internal store-exclusive arm (either running its own STXR + retry/exit or
// rejoining the main block between the branch and main_stxr_pc). Keeping that
// arm inside the atomic HW-breakpoint window preserves the CPU's exclusive
// monitor across diamond LDXR..B.cond..STXR..CBNZ sequences.
static bool a64_try_trace_arm(const uint32_t *insns, size_t avail,
                              uintptr_t base_pc, uintptr_t from_pc,
                              uintptr_t arm_pc, uintptr_t main_stxr_pc,
                              uintptr_t *extra_exits, unsigned extra_cap,
                              unsigned *extra_count, bool *arm_has_retry) {
    if (arm_pc <= base_pc || (arm_pc & 3)) return false;
    bool local_stxr = false;
    unsigned local_n = 0;
    uintptr_t local_exits[MAX_EXCL_EXITS * 2];

    for (unsigned step = 0; step < MAX_EXCL_ARM_INSNS; ++step) {
        uintptr_t cur_pc = arm_pc + (uintptr_t)step * 4;
        uint32_t op = 0;
        if (!a64_insn_at(insns, avail, base_pc, cur_pc, &op)) return false;
        if (a64_is_ldxr(op)) return false; // nested exclusive: do not merge
        if (a64_is_stxr(op)) {
            local_stxr = true;
            continue;
        }
        uintptr_t target = 0;
        bool conditional = false;
        if (a64_decode_branch(op, cur_pc, &target, &conditional)) {
            if (target == base_pc) {
                if (!local_stxr) return false;
                *arm_has_retry = true;
                if (conditional) {
                    if (local_n >= MAX_EXCL_EXITS * 2) return false;
                    local_exits[local_n++] = cur_pc + 4;
                }
                if (*extra_count + local_n > extra_cap) return false;
                for (unsigned i = 0; i < local_n; ++i)
                    extra_exits[(*extra_count)++] = local_exits[i];
                return true;
            }
            // Rejoin main block strictly forward toward main_stxr_pc.
            if (!conditional && target > from_pc && target <= main_stxr_pc) {
                if (*extra_count + local_n > extra_cap) return false;
                for (unsigned i = 0; i < local_n; ++i)
                    extra_exits[(*extra_count)++] = local_exits[i];
                return true;
            }
            if (target < cur_pc) return false; // unknown backward branch
            if (!conditional) {
                if (!local_stxr) return false;
                if (local_n >= MAX_EXCL_EXITS * 2) return false;
                local_exits[local_n++] = target;
                if (*extra_count + local_n > extra_cap) return false;
                for (unsigned i = 0; i < local_n; ++i)
                    extra_exits[(*extra_count)++] = local_exits[i];
                return true;
            }
            if (local_n >= MAX_EXCL_EXITS * 2) return false;
            local_exits[local_n++] = target;
            continue;
        }
        if ((op & UINT32_C(0x1c000000)) == UINT32_C(0x14000000)) {
            if (a64_safe_excl_sys(op)) continue;
            if (!local_stxr) return false;
            if (local_n >= MAX_EXCL_EXITS * 2) return false;
            local_exits[local_n++] = cur_pc;
            if (*extra_count + local_n > extra_cap) return false;
            for (unsigned i = 0; i < local_n; ++i)
                extra_exits[(*extra_count)++] = local_exits[i];
            return true;
        }
    }
    return false;
}

// Decode a bounded A64 load-exclusive/store-exclusive block (either a
// self-contained LDXR..STXR..retry loop, a diamond LDXR..B.cond..STXR..retry
// sequence, or a single-attempt LDXR..STXR ending before the next branch,
// call, return, or system op) without modifying guest text.
static bool decode_exclusive_sequence_ex(const uint32_t *insns, size_t avail,
                                         uintptr_t base_pc, const struct image *image,
                                         unsigned max_exits, struct excl_plan *out) {
    if (!insns || !avail || !image || !out || (base_pc & 3) || !max_exits) return false;
    if (max_exits > MAX_EXCL_EXITS) max_exits = MAX_EXCL_EXITS;
    if (!a64_is_ldxr(insns[0])) return false;

    size_t limit = avail < MAX_EXCL_INSNS ? avail : MAX_EXCL_INSNS;
    struct excl_pending pending[MAX_EXCL_EXITS * 4];
    unsigned n_pending = 0;
    bool saw_stxr = false, finished = false, has_retry = false;
    uintptr_t end_pc = 0, main_stxr_pc = 0;

    for (size_t i = 0; i < limit; ++i) {
        uint32_t op = insns[i];
        uintptr_t cur_pc = base_pc + i * 4;
        if (a64_is_stxr(op)) {
            saw_stxr = true;
            main_stxr_pc = cur_pc;
            continue;
        }
        if (a64_is_ldxr(op)) {
            if (saw_stxr) {
                end_pc = cur_pc;
                if (n_pending >= MAX_EXCL_EXITS * 4) return false;
                pending[n_pending++] = (struct excl_pending){cur_pc, end_pc, false};
                finished = true;
                break;
            }
            continue;
        }
        uintptr_t target = 0;
        bool conditional = false;
        if (a64_decode_branch(op, cur_pc, &target, &conditional)) {
            if (target >= base_pc && target <= cur_pc) {
                if (saw_stxr && target == base_pc) {
                    has_retry = true;
                    end_pc = cur_pc + 4;
                    if (conditional) {
                        if (n_pending >= MAX_EXCL_EXITS * 4) return false;
                        pending[n_pending++] = (struct excl_pending){cur_pc, end_pc, false};
                    }
                    finished = true;
                    break;
                }
                return false;
            }
            if (saw_stxr && !conditional) {
                if (n_pending >= MAX_EXCL_EXITS * 4) return false;
                pending[n_pending++] = (struct excl_pending){cur_pc, target, true};
                end_pc = cur_pc + 4;
                finished = true;
                break;
            }
            if (!conditional || n_pending >= MAX_EXCL_EXITS * 4) return false;
            pending[n_pending++] = (struct excl_pending){cur_pc, target, true};
            continue;
        }
        if ((op & UINT32_C(0x1c000000)) == UINT32_C(0x14000000)) {
            if (a64_safe_excl_sys(op)) continue;
            if (saw_stxr) {
                end_pc = cur_pc;
                if (n_pending >= MAX_EXCL_EXITS * 4) return false;
                pending[n_pending++] = (struct excl_pending){cur_pc, end_pc, false};
                finished = true;
                break;
            }
            return false;
        }
    }
    if (!saw_stxr || !finished || end_pc <= base_pc) return false;

    struct excl_plan plan = {0};
    plan.len_insns = (unsigned)((end_pc - base_pc) / 4);
    plan.has_retry = has_retry;

    uintptr_t extra[MAX_EXCL_EXITS * 4];
    unsigned n_extra = 0;

    for (unsigned i = 0; i < n_pending; ++i) {
        uintptr_t t = pending[i].target;
        if (t > base_pc && t < end_pc) continue;
        // Inline forward branch arms that run STXR + retry or rejoin main_stxr_pc.
        if (pending[i].is_branch && t >= end_pc && t < base_pc + MAX_EXCL_SPAN * 4) {
            bool arm_retry = false;
            if (a64_try_trace_arm(insns, avail, base_pc, pending[i].from_pc, t,
                                  main_stxr_pc, extra, MAX_EXCL_EXITS * 4,
                                  &n_extra, &arm_retry)) {
                ++plan.inlined_arms;
                if (arm_retry) plan.has_retry = true;
                continue;
            }
        }
        if (!exec_contains(*image, t, 4)) return false;
        if (!a64_add_exit_cap(&plan, base_pc, t, max_exits)) return false;
    }
    for (unsigned i = 0; i < n_extra; ++i) {
        uintptr_t t = extra[i];
        if (t > base_pc && t < end_pc) continue;
        if (!exec_contains(*image, t, 4)) return false;
        if (!a64_add_exit_cap(&plan, base_pc, t, max_exits)) return false;
    }
    if (!plan.count) return false;
    *out = plan;
    return true;
}

static bool a64_is_clrex(uint32_t op) {
    return (op & UINT32_C(0xfffff0ff)) == UINT32_C(0xd503305f);
}

static bool a64_cfg_idx(uintptr_t win_base, size_t win_count, uintptr_t pc, unsigned *idx) {
    if ((pc & 3) || pc < win_base) return false;
    size_t i = (pc - win_base) / 4;
    if (i >= win_count || i >= MAX_EXCL_SPAN) return false;
    *idx = (unsigned)i;
    return true;
}

// Bounded CFG reachability check over pure-ALU, safe barrier, and direct-branch
// instructions inside the fetch window. Returns true if target can reach STXR,
// CLREX, or (when allow_visited) an already-vetted node of the same atomic loop.
static bool a64_scan_to_excl_op(const uint32_t *win, size_t win_count,
                                uintptr_t win_base, uintptr_t target,
                                const uint8_t *visited, bool allow_visited) {
    uint8_t seen[MAX_EXCL_SPAN] = {0};
    uintptr_t stack[MAX_EXCL_CFG_INSNS];
    unsigned sp = 0, explored = 0;
    unsigned start_idx = 0;
    if (!a64_cfg_idx(win_base, win_count, target, &start_idx)) return false;
    stack[sp++] = target;
    seen[start_idx] = 1;
    while (sp && explored < MAX_EXCL_CFG_INSNS) {
        uintptr_t pc = stack[--sp];
        unsigned idx = 0;
        if (!a64_cfg_idx(win_base, win_count, pc, &idx)) continue;
        ++explored;
        if (allow_visited && visited[idx]) return true;
        uint32_t op = win[idx];
        if (a64_is_stxr(op) || a64_is_clrex(op)) return true;
        if (a64_is_ldxr(op)) continue;
        uintptr_t bt = 0;
        bool bcond = false;
        if (a64_decode_branch(op, pc, &bt, &bcond)) {
            unsigned bidx = 0;
            if (a64_cfg_idx(win_base, win_count, bt, &bidx)) {
                if (allow_visited && visited[bidx]) return true;
                if (!seen[bidx] && sp < MAX_EXCL_CFG_INSNS) {
                    seen[bidx] = 1;
                    stack[sp++] = bt;
                }
            }
            if (bcond) {
                uintptr_t next_pc = pc + 4;
                unsigned nidx = 0;
                if (a64_cfg_idx(win_base, win_count, next_pc, &nidx) &&
                    !seen[nidx] && sp < MAX_EXCL_CFG_INSNS) {
                    seen[nidx] = 1;
                    stack[sp++] = next_pc;
                }
            }
            continue;
        }
        if ((op & UINT32_C(0x1c000000)) == UINT32_C(0x14000000)) {
            if (!a64_safe_excl_sys(op)) continue;
        } else if ((op & UINT32_C(0x0a000000)) == UINT32_C(0x08000000)) {
            // Do not follow non-exclusive loads/stores during speculative lookahead.
            continue;
        }
        uintptr_t next_pc = pc + 4;
        unsigned nidx = 0;
        if (a64_cfg_idx(win_base, win_count, next_pc, &nidx) &&
            !seen[nidx] && sp < MAX_EXCL_CFG_INSNS) {
            seen[nidx] = 1;
            stack[sp++] = next_pc;
        }
    }
    return false;
}

// Determine whether a secondary LDXR reached after STXR is the retry head of
// the same rotated/split loop (e.g. cache+0x7f3124 branching back to STXR at
// cache+0x7f311c, or cache+0x7ed66c falling through into visited cache+0x7ed670)
// rather than an unrelated atomic.
static bool a64_is_retry_ldxr(const uint32_t *win, size_t win_count,
                              uintptr_t win_base, uintptr_t ldxr_pc,
                              const uint8_t *visited) {
    bool hits_visited_stxr = false;
    for (unsigned step = 1; step < 16; ++step) {
        uintptr_t pc = ldxr_pc + (uintptr_t)step * 4;
        unsigned idx = 0;
        if (!a64_cfg_idx(win_base, win_count, pc, &idx)) return false;
        if (visited[idx] && a64_scan_to_excl_op(win, win_count, win_base, pc, visited, false))
            return true;
        uint32_t op = win[idx];
        if (a64_is_ldxr(op) || a64_is_stxr(op)) return false;
        if (a64_is_clrex(op)) return hits_visited_stxr;
        uintptr_t bt = 0;
        bool bcond = false;
        if (a64_decode_branch(op, pc, &bt, &bcond)) {
            unsigned bidx = 0;
            bool bt_in_win = a64_cfg_idx(win_base, win_count, bt, &bidx);
            bool bt_visited = bt_in_win && visited[bidx];
            if (bt_visited && a64_scan_to_excl_op(win, win_count, win_base, bt, visited, false)) {
                hits_visited_stxr = true;
                if (!bcond) return true;
                continue;
            }
            if (!bcond) {
                if (bt_in_win && a64_is_clrex(win[bidx])) return hits_visited_stxr;
                return hits_visited_stxr;
            }
            return false;
        }
        if ((op & UINT32_C(0x1c000000)) == UINT32_C(0x14000000)) {
            if (a64_safe_excl_sys(op)) continue;
            return false;
        }
        if ((op & UINT32_C(0x0a000000)) == UINT32_C(0x08000000)) return false;
    }
    return false;
}

// Bounded CFG exit-frontier decoder for rotated/split/multi-branch A64 LDXR..STXR
// loops (such as cache+0x7f30fc, cache+0x7f2094, cache+0x813464, and cache+0x7ed660).
static bool decode_cfg_exclusive_sequence(const uint32_t *win, size_t win_count,
                                          uintptr_t win_base, uintptr_t entry_pc,
                                          const struct image *image,
                                          unsigned max_exits, struct excl_plan *out) {
    if (!win || !win_count || win_count > MAX_EXCL_SPAN || !image || !out || !max_exits)
        return false;
    if (max_exits > MAX_EXCL_EXITS) max_exits = MAX_EXCL_EXITS;
    unsigned entry_idx = 0;
    if (!a64_cfg_idx(win_base, win_count, entry_pc, &entry_idx)) return false;
    if (!a64_is_ldxr(win[entry_idx])) return false;

    uint8_t visited[MAX_EXCL_SPAN] = {0};
    uint8_t after_clrex[MAX_EXCL_SPAN] = {0};
    uint8_t stxr_mask[MAX_EXCL_SPAN] = {0};
    visited[entry_idx] = 1;
    uintptr_t work[MAX_EXCL_SPAN];
    unsigned head = 0, tail = 0, visited_count = 1, internal_branches = 0;
    uintptr_t raw_exits[MAX_EXCL_EXITS * 4];
    unsigned n_raw = 0;
    bool saw_stxr = false, has_retry = false;

    work[tail++] = entry_pc;
    while (head < tail) {
        uintptr_t cur_pc = work[head++];
        unsigned cur_idx = 0;
        if (!a64_cfg_idx(win_base, win_count, cur_pc, &cur_idx)) return false;
        uint32_t op = win[cur_idx];
        bool post_clrex = after_clrex[cur_idx] != 0;

        if (post_clrex) {
            uintptr_t bt = 0;
            bool bcond = false;
            if (a64_decode_branch(op, cur_pc, &bt, &bcond) && !bcond) {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = bt;
                continue;
            }
            if ((op & UINT32_C(0x1c000000)) == UINT32_C(0x14000000) &&
                !a64_safe_excl_sys(op)) {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = cur_pc;
                continue;
            }
            if (a64_is_ldxr(op) || a64_is_stxr(op)) {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = cur_pc;
                continue;
            }
            uintptr_t next_pc = cur_pc + 4;
            unsigned nidx = 0;
            if (!a64_cfg_idx(win_base, win_count, next_pc, &nidx)) {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = next_pc;
                continue;
            }
            if (!visited[nidx]) {
                if (visited_count >= MAX_EXCL_CFG_INSNS) return false;
                visited[nidx] = 1;
                after_clrex[nidx] = 1;
                ++visited_count;
                work[tail++] = next_pc;
            }
            continue;
        }

        if (a64_is_stxr(op)) {
            saw_stxr = true;
            stxr_mask[cur_idx] = 1;
        } else if (a64_is_clrex(op)) {
            uintptr_t next_pc = cur_pc + 4;
            unsigned nidx = 0;
            if (!a64_cfg_idx(win_base, win_count, next_pc, &nidx)) {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = next_pc;
                continue;
            }
            after_clrex[nidx] = 1;
            if (!visited[nidx]) {
                if (visited_count >= MAX_EXCL_CFG_INSNS) return false;
                visited[nidx] = 1;
                ++visited_count;
                work[tail++] = next_pc;
            }
            continue;
        } else if (cur_pc != entry_pc && a64_is_ldxr(op)) {
            // Already vetted when enqueued; continue falling through.
        } else if ((op & UINT32_C(0x1c000000)) == UINT32_C(0x14000000) &&
                   !a64_safe_excl_sys(op)) {
            uintptr_t bt = 0;
            bool bcond = false;
            if (!a64_decode_branch(op, cur_pc, &bt, &bcond)) {
                // Call, return, indirect branch, SVC, BRK, or unsafe system op.
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = cur_pc;
                visited[cur_idx] = 0;
                --visited_count;
                continue;
            }
        }

        uintptr_t bt = 0;
        bool bcond = false;
        if (a64_decode_branch(op, cur_pc, &bt, &bcond)) {
            unsigned bidx = 0;
            bool bt_in_win = a64_cfg_idx(win_base, win_count, bt, &bidx);
            bool bt_visited = bt_in_win && visited[bidx];
            bool bt_retry_ldxr = bt_in_win && !bt_visited && saw_stxr &&
                                 a64_is_ldxr(win[bidx]) &&
                                 a64_is_retry_ldxr(win, win_count, win_base, bt, visited);
            bool bt_internal = bt_visited || bt_retry_ldxr ||
                               (bt_in_win && a64_scan_to_excl_op(win, win_count, win_base,
                                                                 bt, visited, true));
            if (bt_internal) {
                ++internal_branches;
                if (bt <= cur_pc) has_retry = true;
                if (!bt_visited) {
                    if (visited_count >= MAX_EXCL_CFG_INSNS) return false;
                    visited[bidx] = 1;
                    ++visited_count;
                    work[tail++] = bt;
                }
            } else {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = bt;
            }
            if (!bcond) continue;

            // Conditional branch fallthrough.
            uintptr_t next_pc = cur_pc + 4;
            unsigned nidx = 0;
            bool prev_stxr = cur_idx > 0 && stxr_mask[cur_idx - 1];
            bool next_in_win = a64_cfg_idx(win_base, win_count, next_pc, &nidx);
            if (prev_stxr && bt_internal) {
                // Retry branch immediately after STXR: fallthrough is success exit.
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = next_pc;
                continue;
            }
            if (!next_in_win) {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = next_pc;
                continue;
            }
            if (visited[nidx]) continue;
            if (a64_is_ldxr(win[nidx])) {
                if (!saw_stxr || !a64_is_retry_ldxr(win, win_count, win_base, next_pc, visited)) {
                    if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                    raw_exits[n_raw++] = next_pc;
                    continue;
                }
                ++internal_branches;
            } else if (prev_stxr && !a64_is_clrex(win[nidx]) &&
                       !a64_scan_to_excl_op(win, win_count, win_base, next_pc, visited, true)) {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = next_pc;
                continue;
            }
            if (visited_count >= MAX_EXCL_CFG_INSNS) return false;
            visited[nidx] = 1;
            ++visited_count;
            work[tail++] = next_pc;
            continue;
        }

        // Non-branch fallthrough.
        uintptr_t next_pc = cur_pc + 4;
        unsigned nidx = 0;
        if (!a64_cfg_idx(win_base, win_count, next_pc, &nidx)) {
            if (n_raw >= MAX_EXCL_EXITS * 4) return false;
            raw_exits[n_raw++] = next_pc;
            continue;
        }
        if (visited[nidx]) continue;
        if (a64_is_ldxr(win[nidx])) {
            if (!saw_stxr || !a64_is_retry_ldxr(win, win_count, win_base, next_pc, visited)) {
                if (n_raw >= MAX_EXCL_EXITS * 4) return false;
                raw_exits[n_raw++] = next_pc;
                continue;
            }
            ++internal_branches;
        }
        if (visited_count >= MAX_EXCL_CFG_INSNS) return false;
        visited[nidx] = 1;
        ++visited_count;
        work[tail++] = next_pc;
    }

    if (!saw_stxr || !n_raw) return false;
    struct excl_plan plan = {0};
    plan.len_insns = visited_count;
    plan.inlined_arms = internal_branches;
    plan.has_retry = has_retry;
    for (unsigned i = 0; i < n_raw; ++i) {
        uintptr_t t = raw_exits[i];
        unsigned tidx = 0;
        if (a64_cfg_idx(win_base, win_count, t, &tidx) && visited[tidx])
            continue;
        if (!exec_contains(*image, t, 4)) return false;
        if (!a64_add_exit_cap(&plan, entry_pc, t, max_exits)) return false;
    }
    if (!plan.count) return false;
    *out = plan;
    return true;
}

static bool decode_exclusive_sequence_window(const uint32_t *win, size_t win_count,
                                             uintptr_t win_base, uintptr_t entry_pc,
                                             const struct image *image,
                                             unsigned max_exits, struct excl_plan *out) {
    unsigned entry_idx = 0;
    if (!a64_cfg_idx(win_base, win_count, entry_pc, &entry_idx)) return false;
    if (decode_exclusive_sequence_ex(win + entry_idx, win_count - entry_idx,
                                     entry_pc, image, max_exits, out))
        return true;
    return decode_cfg_exclusive_sequence(win, win_count, win_base, entry_pc,
                                         image, max_exits, out);
}

#define MAX_LINEAR_CFG_INSNS 64
#define MAX_LINEAR_WINDOW 512

// Bounded intraprocedural branch/loop coalescer for unpatched sealed tracing.
// Follows straight-line instructions, safe barriers, and direct branches
// (B, B.cond, CBZ/CBNZ, TBZ/TBNZ) inside [start_pc - 512, start_pc + 512].
// Stops strictly BEFORE any BL, BLR, BR, RET, SVC, MRS (including TPIDRRO_EL0),
// MSR, BRK, LDXR/STXR, or out-of-window/out-of-image edge so the hardware CPU
// can run hot utility/parser loops natively without rewriting sealed guest text.
static bool decode_linear_region(const struct image *image, uintptr_t start_pc,
                                 unsigned max_exits, struct excl_plan *out) {
    if (!image || !out || (start_pc & 3) || !exec_contains(*image, start_pc, 4))
        return false;
    if (max_exits < 1u) return false;
    if (max_exits > MAX_EXCL_EXITS) max_exits = MAX_EXCL_EXITS;

    struct excl_plan plan = {0};
    uintptr_t stack[MAX_LINEAR_CFG_INSNS];
    uintptr_t visited[MAX_LINEAR_CFG_INSNS];
    unsigned sp = 0, n_visited = 0;
    bool has_branch = false, has_back_edge = false;

    uintptr_t win_lo = start_pc > MAX_LINEAR_WINDOW ? start_pc - MAX_LINEAR_WINDOW : 0;
    uintptr_t win_hi = start_pc <= UINTPTR_MAX - MAX_LINEAR_WINDOW
                           ? start_pc + MAX_LINEAR_WINDOW : UINTPTR_MAX;

    stack[sp++] = start_pc;
    while (sp) {
        uintptr_t pc = stack[--sp];
        bool seen = false;
        for (unsigned i = 0; i < n_visited; ++i) {
            if (visited[i] == pc) { seen = true; break; }
        }
        if (seen) continue;
        if (!exec_contains(*image, pc, 4) || n_visited >= MAX_LINEAR_CFG_INSNS) {
            if (pc == start_pc || !a64_add_exit_cap(&plan, start_pc, pc, max_exits))
                return false;
            continue;
        }
        uint32_t op = u32((const uint8_t *)pc);
        if (a64_is_ldxr(op) || a64_is_stxr(op)) {
            if (pc == start_pc || !a64_add_exit_cap(&plan, start_pc, pc, max_exits))
                return false;
            continue;
        }
        if ((op & UINT32_C(0x1c000000)) == UINT32_C(0x14000000)) {
            uintptr_t target = 0;
            bool cond = false;
            if (a64_decode_branch(op, pc, &target, &cond)) {
                bool in_win = (target >= win_lo && target <= win_hi &&
                               !(target & 3) && exec_contains(*image, target, 4));
                if (!in_win) {
                    if (pc == start_pc || !a64_add_exit_cap(&plan, start_pc, pc, max_exits))
                        return false;
                    continue;
                }
                visited[n_visited++] = pc;
                has_branch = true;
                if (target <= pc) has_back_edge = true;
                if (sp >= MAX_LINEAR_CFG_INSNS) {
                    if (!a64_add_exit_cap(&plan, start_pc, target, max_exits))
                        return false;
                } else {
                    stack[sp++] = target;
                }
                if (cond) {
                    uintptr_t fall = pc + 4;
                    if (fall > win_hi || !exec_contains(*image, fall, 4) ||
                        sp >= MAX_LINEAR_CFG_INSNS) {
                        if (!a64_add_exit_cap(&plan, start_pc, fall, max_exits))
                            return false;
                    } else {
                        stack[sp++] = fall;
                    }
                }
                continue;
            }
            if (!a64_safe_excl_sys(op)) {
                // Stop before SVC, BRK, MRS (incl. TPIDRRO_EL0), MSR, BL, BLR, BR, RET.
                if (pc == start_pc || !a64_add_exit_cap(&plan, start_pc, pc, max_exits))
                    return false;
                continue;
            }
        }
        visited[n_visited++] = pc;
        uintptr_t next = pc + 4;
        if (next > win_hi || !exec_contains(*image, next, 4) ||
            sp >= MAX_LINEAR_CFG_INSNS) {
            if (!a64_add_exit_cap(&plan, start_pc, next, max_exits))
                return false;
        } else {
            stack[sp++] = next;
        }
    }
    if (!plan.count) return false;
    if (!has_branch && n_visited < 4) return false;
    if (has_branch && n_visited < 2) return false;
    plan.len_insns = n_visited;
    plan.has_retry = has_back_edge;
    *out = plan;
    return true;
}

#define MAX_VFS_LOG_PATHS 64
#define MAX_VFS_LOG_PATH_LEN 160

struct vfs_path_entry {
    char path[MAX_VFS_LOG_PATH_LEN];
    char last_op[12];
    int last_err;
    unsigned hits;
    uint64_t bytes_read;
};

struct vfs_path_log {
    struct vfs_path_entry entries[MAX_VFS_LOG_PATHS];
    unsigned count;
    unsigned dropped;
};

static void vfs_path_log_record(struct vfs_path_log *log, const char *op,
                                const char *path, int err) {
    if (!log || !op || !path || !path[0]) return;
    for (unsigned i = 0; i < log->count; ++i) {
        if (!strncmp(log->entries[i].path, path, MAX_VFS_LOG_PATH_LEN - 1)) {
            ++log->entries[i].hits;
            log->entries[i].last_err = err;
            snprintf(log->entries[i].last_op, sizeof(log->entries[i].last_op), "%s", op);
            return;
        }
    }
    if (log->count >= MAX_VFS_LOG_PATHS) {
        ++log->dropped;
        return;
    }
    struct vfs_path_entry *e = &log->entries[log->count++];
    memset(e, 0, sizeof(*e));
    snprintf(e->path, sizeof(e->path), "%s", path);
    snprintf(e->last_op, sizeof(e->last_op), "%s", op);
    e->last_err = err;
    e->hits = 1;
}

static void vfs_path_log_add_read(struct vfs_path_log *log, const char *path, uint64_t bytes) {
    if (!log || !path || !path[0] || !bytes) return;
    for (unsigned i = 0; i < log->count; ++i) {
        if (!strncmp(log->entries[i].path, path, MAX_VFS_LOG_PATH_LEN - 1)) {
            log->entries[i].bytes_read += bytes;
            return;
        }
    }
    vfs_path_log_record(log, "read", path, 0);
    if (log->count && !strncmp(log->entries[log->count - 1].path, path, MAX_VFS_LOG_PATH_LEN - 1))
        log->entries[log->count - 1].bytes_read += bytes;
}

static bool arm64_fp_next_valid(uint64_t cur_fp, uint64_t next_fp) {
    if (!next_fp || (next_fp & 7u) != 0 || next_fp <= cur_fp) return false;
    return (next_fp - cur_fp) <= UINT64_C(16 * 1024 * 1024);
}

static bool guest_ascii_preview(const uint8_t *buf, size_t len, char *out, size_t out_cap) {
    if (!buf || !len || !out || out_cap < 2) return false;
    size_t max_copy = out_cap - 1;
    if (len < max_copy) max_copy = len;
    size_t n = 0;
    bool nul_terminated = false;
    for (size_t i = 0; i < max_copy; ++i) {
        uint8_t c = buf[i];
        if (c == 0) {
            nul_terminated = true;
            break;
        }
        if (c == '\n' || c == '\r' || c == '\t') {
            out[n++] = ' ';
        } else if (c >= 0x20 && c <= 0x7e) {
            out[n++] = (char)c;
        } else {
            return false;
        }
    }
    if (n < 3 || (!nul_terminated && n < 8)) return false;
    out[n] = '\0';
    return true;
}

// Decode ADRP Rd, #page + ADD (64-bit imm) Rd, Rd, #imm pairs in a short window
// (for example, crash-annotation sequences before brk #1 setting gCRAnnotations.message).
static size_t a64_decode_adrp_add(const uint32_t *insns, size_t count,
                                  uint64_t start_pc, uint64_t *out_addrs,
                                  unsigned *out_regs, size_t max_out) {
    if (!insns || !count || !out_addrs || !out_regs || !max_out) return 0;
    bool have_page[32] = {0};
    uint64_t page[32] = {0};
    size_t found = 0;
    for (size_t i = 0; i < count && found < max_out; ++i) {
        uint32_t op = insns[i];
        uint64_t pc = start_pc + (uint64_t)i * 4u;
        if ((op & 0x9f000000u) == 0x90000000u) {
            unsigned rd = op & 0x1fu;
            if (rd < 31u) {
                uint64_t immlo = (uint64_t)((op >> 29) & 0x3u);
                uint64_t immhi = (uint64_t)((op >> 5) & 0x7ffffu);
                int64_t imm = (int64_t)((immhi << 2) | immlo);
                if (imm & (INT64_C(1) << 20)) imm -= (INT64_C(1) << 21);
                page[rd] = (pc & ~UINT64_C(0xfff)) + (uint64_t)(imm * 4096);
                have_page[rd] = true;
            }
        } else if ((op & 0xff800000u) == 0x91000000u) {
            unsigned rd = op & 0x1fu;
            unsigned rn = (op >> 5) & 0x1fu;
            if (rd == rn && rd < 31u && have_page[rd]) {
                uint64_t imm12 = (uint64_t)((op >> 10) & 0xfffu);
                uint64_t sh = (uint64_t)((op >> 22) & 0x1u);
                out_addrs[found] = page[rd] + (imm12 << (sh ? 12u : 0u));
                out_regs[found] = rd;
                ++found;
                have_page[rd] = false;
            }
        }
    }
    return found;
}

#ifdef RELICT_PROBE_TEST_HELPERS
static bool decode_exclusive_sequence(const uint32_t *insns, size_t avail,
                                      uintptr_t base_pc, const struct image *image,
                                      struct excl_plan *out) {
    return decode_exclusive_sequence_window(insns, avail, base_pc, base_pc,
                                            image, MAX_EXCL_EXITS, out);
}
#endif
#endif

#ifdef __aarch64__
#include <asm/ptrace.h>
#include <linux/audit.h>
#include <sys/syscall.h>

extern const char relict_dyld_entry_stop[];

static int wait_child(pid_t child) {
    int status;
    while (waitpid(child, &status, 0) < 0) {
        if (errno != EINTR) sysfail("wait for probe");
    }
    return status;
}
static siginfo_t stop_info(pid_t child) {
    siginfo_t si;
    if (ptrace(PTRACE_GETSIGINFO, child, 0, &si) < 0) sysfail("get stop reason");
    return si;
}
static siginfo_t stopped(pid_t child, int expected) {
    int status = wait_child(child);
    if (!WIFSTOPPED(status) || WSTOPSIG(status) != expected) {
        fprintf(stderr, "FAIL: expected stop %d; wait status %#x\n", expected, status);
        exit(1);
    }
    return stop_info(child);
}
static struct user_pt_regs read_regs(pid_t child) {
    struct user_pt_regs r = {0};
    struct iovec iov = {&r, sizeof(r)};
    if (ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov) < 0) sysfail("read guest registers");
    if (iov.iov_len != sizeof(r)) fail("short register reply");
    return r;
}
static void write_regs(pid_t child, struct user_pt_regs *r) {
    struct iovec iov = {r, sizeof(*r)};
    if (ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iov) < 0) sysfail("set guest registers");
}

static int g_vfs_sock_fd = -1;

static void run_child(void) {
    if (g_vfs_sock_fd >= 0) {
        close(g_vfs_sock_fd);
        g_vfs_sock_fd = -1;
    }
    if (prctl(PR_SET_PDEATHSIG, SIGKILL) < 0 || ptrace(PTRACE_TRACEME, 0, 0, 0) < 0 ||
        raise(SIGSTOP)) _exit(125);
    // After this filter is installed, the process has no permitted syscalls.
    // The controller replies to modeled traps without granting any host syscall.
    struct sock_filter insn[] = {BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP)};
    struct sock_fprog filter = {1, insn};
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
        prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &filter) < 0) _exit(126);
    __asm__ volatile(".global relict_dyld_entry_stop\n"
                     "relict_dyld_entry_stop:\n"
                     "brk #0x456");
    __builtin_unreachable();
}

// Names are never recycled. The issued names form the
// contiguous interval [TASK_PORT + 1, next). Never wrap into reserved names.
struct port_space { uint32_t next; };

static uint32_t allocate_port(struct port_space *ports) {
    if (ports->next == UINT32_MAX) fail("guest port namespace exhausted");
    return ports->next++;
}


static const char *exec_region_name(uintptr_t pc, size_t n,
                                    const struct image *dyld,
                                    const struct image *cache,
                                    const struct image *system_main,
                                    const struct system_target *target,
                                    uintptr_t *region_base) {
    if (dyld && exec_contains(*dyld, pc, n)) {
        if (region_base) *region_base = dyld->base;
        return "dyld";
    }
    if (cache && exec_contains(*cache, pc, n)) {
        if (region_base) *region_base = cache->base;
        return "cache";
    }
    if (system_main && exec_contains(*system_main, pc, n)) {
        if (region_base) *region_base = system_main->base;
        return target ? target->label : "main";
    }
    return NULL;
}

static void copy_csops_status(pid_t child, const struct trace_options *opts,
                              uint64_t address, uint32_t flags) {
    if (address < opts->stack_low || address > opts->stack_high - sizeof(flags))
        fail("csops output outside guest stack");
    uint32_t word = flags;
    struct iovec local = {&word, sizeof(word)};
    struct iovec remote = {(void *)(uintptr_t)address, sizeof(word)};
    if (process_vm_writev(child, &local, 1, &remote, 1, 0) != sizeof(word))
        fail("csops status copyout failed");
    word = 0;
    if (process_vm_readv(child, &local, 1, &remote, 1, 0) != sizeof(word) ||
        word != flags)
        fail("csops status readback mismatch");
}

static bool decode_stop(pid_t child, const struct image *dyld,
                        const struct image *cache, const struct image *system_main,
                        const struct system_target *target, const char *label,
                        int status, struct user_pt_regs *regs) {
    if (!WIFSTOPPED(status)) {
        fprintf(stderr, "%s trap: child wait status %#x\n", label, status);
        fail("child exited before the expected trap");
    }
    siginfo_t si = stop_info(child);
    struct user_pt_regs r = read_regs(child);
    uintptr_t region_base = 0;
    if (WSTOPSIG(status) != SIGSYS) {
        fprintf(stderr, "%s trap: stopped with signal %d (code %d) at pc=%#" PRIx64 "\n",
                label, WSTOPSIG(status), si.si_code, (uint64_t)r.pc);
        if (WSTOPSIG(status) == SIGSEGV || WSTOPSIG(status) == SIGBUS)
            fprintf(stderr, "Fault address: %p\n", si.si_addr);
        const char *region = exec_region_name(r.pc, 4, dyld, cache, system_main, target, &region_base);
        if (region)
            fprintf(stderr, "%s+%#" PRIx64 " instruction=%08" PRIx32 "\n",
                    region, (uint64_t)(r.pc - region_base),
                    u32((const uint8_t *)(uintptr_t)r.pc));
        *regs = r;
        return false;
    }
    if (si.si_code != 1 || si.si_arch != AUDIT_ARCH_AARCH64 || r.pc < 4)
        fail("syscall stop is not a Darwin SVC in a mapped executable image");
    const char *region = exec_region_name(r.pc - 4, 4, dyld, cache, system_main, target, &region_base);
    if (!region || u32((const uint8_t *)(uintptr_t)(r.pc - 4)) != 0xd4001001u)
        fail(cache || system_main
                 ? "syscall stop is not a Darwin SVC in a mapped executable image"
                 : "syscall stop is not a Darwin SVC in dyld");
    printf("%s trap: x16=%" PRId64 " (%" PRId32 ") x8=%" PRIu64 " %s+%#" PRIx64,
           label, (int64_t)r.regs[16], (int32_t)r.regs[16], (uint64_t)r.regs[8],
           region, (uint64_t)(r.pc - 4 - region_base));
    printf(" pc=%#" PRIx64, (uint64_t)(r.pc - 4));
    for (unsigned i = 0; i < 8; ++i)
        printf(" x%u=0x%" PRIx64, i, (uint64_t)r.regs[i]);
    putchar('\n');
    *regs = r;
    return true;
}

static struct user_pt_regs capture_trap(pid_t child, const struct image *dyld, const char *label) {
    struct user_pt_regs r;
    if (!decode_stop(child, dyld, NULL, NULL, NULL, label, wait_child(child), &r))
        fail("child stopped before the expected Darwin syscall");
    return r;
}

static bool mach_selector(struct user_pt_regs r, int32_t selector) {
    return r.regs[16] == (uint64_t)(int64_t)selector || r.regs[16] == (uint32_t)selector;
}

static void reply_and_step(pid_t child, struct image dyld, struct user_pt_regs r,
                           uint64_t value, const char *trap_name, bool bsd) {
    uintptr_t resumed_at = r.pc;
    if (!exec_contains(dyld, resumed_at, 4) ||
        (u32((const uint8_t *)resumed_at) & 0xffe0001fu) == 0xd4000001u)
        fail("cannot prove resume without taking another SVC");
    // XNU's arm64 _SYSCALL_RET_UINT64_T path writes x0, zeros x1,
    // and clears CPSR.C on entry (bsd/dev/arm/systemcalls.c).
    const uint64_t carry = UINT64_C(1) << 29;
    r.regs[0] = value;
    if (bsd) {
        r.regs[1] = 0;
        r.pstate &= ~carry;
    }
    write_regs(child, &r);
    struct user_pt_regs returned = read_regs(child);
    if (returned.regs[0] != value ||
        (bsd && (returned.regs[1] != 0 || returned.pstate & carry)))
        fail("guest syscall writeback mismatch");
    if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) sysfail("resume one guest instruction");
    siginfo_t si = stopped(child, SIGTRAP);
    r = read_regs(child);
    if (si.si_code != TRAP_TRACE || r.pc == resumed_at || !exec_contains(dyld, r.pc, 4))
        fail("dyld resume did not produce a single-step stop in its text");
    printf("PASS: %s returned guest %s %" PRIu64 "; dyld executed its next instruction",
           trap_name, bsd ? "thread ID" : "port", value);
    printf(" result=0x%" PRIx64, (uint64_t)returned.regs[0]);
    if (bsd) printf(" x1=0x%" PRIx64 " carry=%u", (uint64_t)returned.regs[1],
                    (unsigned)!!(returned.pstate & carry));
    putchar('\n');
}

static void describe_next_message(pid_t child, struct user_pt_regs r, uint32_t reply_port) {
    if (!mach_selector(r, -31) && !mach_selector(r, -32)) return;
    printf("Mach message: options=%#" PRIx64 " send_size=%" PRIu64
           " receive_size=%" PRIu64 " receive_name=%" PRIu64 "\n", (uint64_t)r.regs[1],
           (uint64_t)r.regs[2], (uint64_t)r.regs[3], (uint64_t)r.regs[4]);
    if ((r.regs[1] & 2) && r.regs[4] == reply_port)
        puts("Mach message receives on the allocated reply port");
    // Inspect the Darwin message header and first 64 payload bytes without
    // requiring msgh_size != 0 (XNU's mach_msg_send uses send_size in x2).
    uint8_t msg[88];
    if (!(r.regs[1] & DARWIN_MACH_SEND_MSG) || r.regs[2] < 24) return;
    size_t want = r.regs[2] < sizeof(msg) ? (size_t)r.regs[2] : sizeof(msg);
    struct iovec local = {msg, want};
    struct iovec remote = {(void *)(uintptr_t)r.regs[0], want};
    ssize_t got = process_vm_readv(child, &local, 1, &remote, 1, 0);
    if (got < 24) return;
    uint32_t bits = mig_get_u32(msg + 0);
    uint32_t msize = mig_get_u32(msg + 4);
    uint32_t rport = mig_get_u32(msg + 8);
    uint32_t lport = mig_get_u32(msg + 12);
    uint32_t vport = mig_get_u32(msg + 16);
    uint32_t mid = mig_get_u32(msg + 20);
    printf("Mach message header: bits=%#" PRIx32 " size=%" PRIu32 " remote=%" PRIu32
           " local=%" PRIu32 " voucher=%" PRIu32 " id=%" PRIu32 "%s\n",
           bits, msize, rport, lport, vport, mid,
           lport == reply_port ? " (allocated reply port)" : "");
    if (got > 24) {
        printf("Mach message payload (%zd bytes):", got - 24);
        for (ssize_t i = 24; i < got; ++i) printf(" %02x", msg[i]);
        putchar('\n');
    }
}

struct guest_thread {
    uint64_t tpidrro;
    uint32_t port, send_refs, sigmask;
    struct guest_pthread_state pthread;
};

static void set_thread_pointer(struct guest_thread *thread, struct user_pt_regs r) {
    // XNU platform_syscall() takes the subcode from w3 and the base from x0.
    // Its current-thread PCB setter reserves the low three bits for a CPU
    // number. This one-thread probe exposes virtual CPU 0. XNU's setter does
    // not modify the saved general registers or condition flags.
    if (r.regs[16] != UINT64_C(0x80000000) || (uint32_t)r.regs[3] != 2)
        fail("fourth trap is not set cthread self; no reply was written");
    if (r.regs[0] & 7) fail("unaligned cthread base; no reply was written");
    thread->tpidrro = r.regs[0];
}

static bool emulate_thread_pointer_read(struct user_pt_regs *r, uint32_t instruction,
                                        struct guest_thread thread) {
    // MRS Xt, TPIDRRO_EL0. Linux's NT_ARM_TLS would instead expose
    // TPIDR_EL0 to a native 64-bit process, so do not change host TLS.
    if ((instruction & UINT32_C(0xffffffe0)) != UINT32_C(0xd53bd060)) return false;
    unsigned dst = instruction & 31;
    if (dst != 31) r->regs[dst] = thread.tpidrro;
    r->pc += 4;
    return true;
}

// XNU bsd/vm/vm_unix.c: shared_region_check_np copies out one mach_vm_offset_t.
// Only the fixture stack is eligible for this diagnostic's copyout.
static void copy_cache_base(pid_t child, const struct trace_options *opts, uint64_t address) {
    if (address < opts->stack_low || address > opts->stack_high - sizeof(uint64_t))
        fail("cache result outside guest stack");
    uint64_t word = opts->cache_base;
    struct iovec local = {&word, sizeof(word)};
    struct iovec remote = {(void *)(uintptr_t)address, sizeof(word)};
    if (process_vm_writev(child, &local, 1, &remote, 1, 0) != sizeof(word))
        fail("cache base copyout failed");
    word = 0;
    if (process_vm_readv(child, &local, 1, &remote, 1, 0) != sizeof(word) ||
        word != opts->cache_base)
        fail("cache base readback mismatch");
}

static void copy_stat(pid_t child, uintptr_t dst, const uint8_t *data) {
    uint8_t bytes[STAT_BYTES];
    memcpy(bytes, data, sizeof(bytes));
    struct iovec local = {bytes, sizeof(bytes)}, remote = {(void *)dst, sizeof(bytes)};
    if (process_vm_writev(child, &local, 1, &remote, 1, 0) != STAT_BYTES ||
        process_vm_readv(child, &local, 1, &remote, 1, 0) != STAT_BYTES ||
        memcmp(bytes, data, sizeof(bytes))) fail("stat64 copyout mismatch");
}

// Only the probe's inherited Linux console is exposed as guest stderr.
static void console_stat(pid_t child, const struct trace_options *opts, uintptr_t dst) {
    struct stat st;
    if (fstat(STDERR_FILENO, &st) || !S_ISCHR(st.st_mode))
        fail("diagnostic requires a console");
    if (dst < opts->stack_low || dst > opts->stack_high - STAT_BYTES)
        fail("console stat outside stack");
    uint8_t data[STAT_BYTES] = {0};
    // Darwin user64_stat64: guest console device numbers and host file metadata.
    uint32_t dev = 2, block = st.st_blksize;
    uint16_t mode = st.st_mode, links = st.st_nlink;
    memcpy(data, &dev, 4);
    memcpy(data + 4, &mode, 2);
    memcpy(data + 6, &links, 2);
    memcpy(data + 8, &st.st_ino, 8);
    memcpy(data + 16, &st.st_uid, 4);
    memcpy(data + 20, &st.st_gid, 4);
    memcpy(data + 24, &dev, 4);
    memcpy(data + 32, &st.st_atim, 16);
    memcpy(data + 48, &st.st_mtim, 16);
    memcpy(data + 64, &st.st_ctim, 16);
    memcpy(data + 112, &block, 4);
    copy_stat(child, dst, data);
}

// Only inspect bounded strings in dyld text or on the guest stack. The
// controller never resolves guest-provided paths on the host.
static bool cache_stat(pid_t child, const struct trace_options *opts,
                       const struct image *dyld, struct user_pt_regs *r) {
    static const char *const paths[CACHE_FILES] = {
        "/System/Library/Caches/com.apple.dyld/enable-dylibs-to-override-cache",
        "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64.development",
        "/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64",
        "/System/Library/Caches/com.apple.dyld/no-dyld2-accelerator-tables",
    };
    char path[128];
    uintptr_t src = r->regs[0], dst = r->regs[1];
    if (!exec_contains(*dyld, src, sizeof(path)) &&
        (src < opts->stack_low || src > opts->stack_high - sizeof(path)))
        return false;
    struct iovec local = {path, sizeof(path)}, remote = {(void *)src, sizeof(path)};
    if (process_vm_readv(child, &local, 1, &remote, 1, 0) != sizeof(path) ||
        !memchr(path, 0, sizeof(path))) return false;
    unsigned i = 0;
    while (i < CACHE_FILES && strcmp(paths[i], path)) ++i;
    if (i == CACHE_FILES) return false;
    const struct cache_record *record = &opts->records[i];
    unsigned error = 2; // Darwin ENOENT, only for confirmed absence
    if (record->present) {
        error = 14; // EFAULT
        if (dst >= opts->stack_low && dst <= opts->stack_high - STAT_BYTES) {
            copy_stat(child, dst, record->stat);
            error = 0;
        }
    }
    const uint64_t carry = UINT64_C(1) << 29;
    r->regs[0] = error;
    r->regs[1] = 0;
    r->pstate = error ? r->pstate | carry : r->pstate & ~carry;
    write_regs(child, r);
    *r = read_regs(child);
    if (r->regs[0] != error || r->regs[1] || !!(r->pstate & carry) != !!error)
        fail("stat64 register mismatch");
    printf("stat64: %s x0=%u carry=%u bytes=%u\n", path, error, !!error, error ? 0 : STAT_BYTES);
    return true;
}

// Identify the observed 15G77 trieWalk and read_uleb128 instruction layout.
// This fingerprint selects a tracing optimization only. It never authorizes
// execution or changes page permissions, signing policy or the syscall filter.
static bool known_lookup(struct image dyld) {
    const size_t size = 0x12c34 - 0x129d0;
    uintptr_t start = dyld.base + 0x129d0;
    if (!exec_contains(dyld, start, size) ||
        !exec_contains(dyld, dyld.base + 0x1944, 4) ||
        !exec_contains(dyld, dyld.base + 0x16a8, 4)) return false;
    const uint8_t *bytes = (const uint8_t *)start;
    uint64_t fingerprint = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < size; ++i)
        fingerprint = (fingerprint ^ bytes[i]) * UINT64_C(1099511628211);
    return fingerprint == UINT64_C(0x7f0ed47775203eff);
}

static unsigned get_hw_bp_count(pid_t child) {
    struct user_hwdebug_state state = {0};
    struct iovec io = {&state, sizeof(state)};
    if (ptrace(PTRACE_GETREGSET, child, NT_ARM_HW_BREAK, &io) < 0)
        return 4u;
    unsigned count = state.dbg_info & 0xffu;
    if (count < 1u) count = 4u;
    if (count > MAX_EXCL_EXITS) count = MAX_EXCL_EXITS;
    return count;
}

static void run_to_exits(pid_t child, struct user_pt_regs *r,
                         const uintptr_t *exits, unsigned stops) {
    if (!stops || stops > MAX_EXCL_EXITS) fail("invalid hardware breakpoint count");
    struct user_hwdebug_state state = {0};
    struct iovec io = {&state, 8 + stops * sizeof(state.dbg_regs[0])};
    // Linux arm64 encode_ctrl_reg: four bytes, execute, EL0, enabled.
    for (unsigned i = 0; i < stops; ++i) {
        state.dbg_regs[i].addr = exits[i];
        state.dbg_regs[i].ctrl = (15u << 5) | (2u << 1) | 1u;
    }
    if (ptrace(PTRACE_SETREGSET, child, NT_ARM_HW_BREAK, &io)) sysfail("arm sequence exit stops");
    if (ptrace(PTRACE_CONT, child, 0, 0)) sysfail("run guest sequence");
    siginfo_t si = stopped(child, SIGTRAP);
    *r = read_regs(child);
    bool matched = false;
    for (unsigned i = 0; i < stops; ++i) {
        if (r->pc == state.dbg_regs[i].addr) matched = true;
        state.dbg_regs[i].ctrl = 0;
    }
    if (si.si_code != TRAP_HWBKPT || !matched) fail("unexpected sequence stop");
    if (ptrace(PTRACE_SETREGSET, child, NT_ARM_HW_BREAK, &io)) sysfail("clear sequence stops");
}

// Trace only the observed 15G77 loader layout. This fingerprint is a
// diagnostic selector, never a signature or a process identity.
static bool known_phases(const struct image *dyld) {
    if (!exec_contains(*dyld, dyld->base, 0x30000)) return false;
    const uint8_t *text = (const uint8_t *)dyld->base;
    uint64_t hash = UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < 0x30000; ++i)
        hash = (hash ^ text[i]) * UINT64_C(1099511628211);
    return hash == UINT64_C(0xc7f3068c5df883e5);
}

static bool trace_binding(pid_t child, const struct image *dyld, struct user_pt_regs *r) {
    uintptr_t base = dyld->base;
    uintptr_t start = r->pc - base;
    uintptr_t end;
    if (start == 0x10fe4) end = 0x11080; // weak coalescing loop
    else if (start == 0x19f8c) end = 0x1a118; // bind opcode walk
    else return false;
    const uintptr_t exits[] = {base + end, base + 0x1944, base + 0x16a8,
                               base + 0x2a4b8, base + 0x2a500, base + 0x2a5f8};
    run_to_exits(child, r, exits, 6);
    printf("Binding stop: dyld+%#" PRIx64 " -> dyld+%#" PRIx64 "\n",
           (uint64_t)start, (uint64_t)(r->pc - base));
    return true;
}

// 15G77 dyld+0xee24: scan image states until the next match or the end.
// The nonmatching edge only increments w23 and compares it with w8. Stop
// before the first state write, call, or epilogue. Neither block uses TLS.
static bool scan_image_states(pid_t child, const struct image *dyld, struct user_pt_regs *r) {
    static const uint32_t test[] = {
        0xf9404e89, 0x78775935, 0xf9405e89, 0x3875692a, 0x7100055f, 0x54000221
    };
    static const uint32_t advance[] = {0x110006f7, 0x6b0802ff, 0x54fffd03};
    uintptr_t pc = r->pc;
    uint32_t index = r->regs[23], count = r->regs[8];
    if (pc != dyld->base + 0xee24 || index >= count || count > 65536 ||
        !exec_contains(*dyld, pc, 0x68) ||
        memcmp((void *)pc, test, sizeof(test)) ||
        memcmp((void *)(pc + 0x58), advance, sizeof(advance))) return false;
    const uintptr_t exits[] = {pc + sizeof(test), pc + 0x64};
    run_to_exits(child, r, exits, 2);
    return true;
}

// Coalesce straight-line A64 instructions in the two larger jobs only.
// Stop before the branches/exception/system group (including SVC and MRS),
// exclusive accesses, or any address outside the file-backed text.
static bool run_linear(pid_t child, const struct image *dyld, struct user_pt_regs *r) {
    uintptr_t end = r->pc;
    while (end - r->pc < 256 && exec_contains(*dyld, end, 8)) {
        uint32_t op = u32((const uint8_t *)end);
        if ((op & 0x1c000000) == 0x14000000 || (op & 0x3f000000) == 0x08000000)
            break;
        end += 4;
    }
    if (end - r->pc < 16) return false;
    run_to_exits(child, r, &end, 1);
    return true;
}

// PTRACE_SINGLESTEP loses the exclusive reservation before STXR. Let the
// guest CPU run the observed LDAXR/CBNZ/STXR/CBNZ loop as one unit. Stop
// at either exit without changing the guest instructions or the lock.
static bool run_bounded_sequence(pid_t child, struct image dyld, struct user_pt_regs *r,
                                 bool lookup) {
    static const uint32_t sequence[] = {0x885ffc09, 0x35000089, 0x88097c08, 0x35ffffa9};
    static const uint32_t sequence64[] = {0xc85fff49, 0xb5000089, 0xc809ff48, 0x35ffffa9};
    static const uint32_t release[] = {0x885f7c01, 0x8809fc1f, 0x35ffffc9};
    uintptr_t pc = r->pc;
    if (!exec_contains(dyld, pc, sizeof(sequence) + 8)) return false;
    // 15G77 dyld+0xf130: a linear table search. The mismatch edge jumps
    // directly to the increment and unsigned bounds check at +0x98. Execute
    // only these two exact blocks, stopping before match handling or fallthrough.
    static const uint32_t compare[] = {0xb9400789, 0x6b13013f, 0x54000481};
    static const uint32_t advance[] = {0x9100239c, 0xeb17039f, 0x54fffb03};
    bool scan = pc == dyld.base + 0xf130 && exec_contains(dyld, pc, 0xa8) &&
        !memcmp((const void *)pc, compare, sizeof(compare)) &&
        !memcmp((const void *)(pc + 0x98), advance, sizeof(advance)) &&
        r->regs[23] >= r->regs[28] && r->regs[23] - r->regs[28] <= 1024 * 1024 &&
        !(r->regs[23] & 7) && !(r->regs[28] & 7);
    bool unlock = !memcmp((const void *)pc, release, sizeof(release));
    if (!lookup && !scan && !unlock && memcmp((const void *)pc, sequence, sizeof(sequence)) &&
        memcmp((const void *)pc, sequence64, sizeof(sequence64))) return false;
    // The lookup calls only its local ULEB reader on the normal path.
    // Stop before its RET or at either external error handler's entry.
    static const uintptr_t lookup_exits[] = {0x12bb0, 0x1944, 0x16a8};
    unsigned stops = lookup ? 3 : unlock ? 1 : 2;
    uintptr_t exits[3];
    for (unsigned i = 0; i < stops; ++i)
        exits[i] = lookup ? dyld.base + lookup_exits[i] :
                   scan ? pc + (i ? 0xa4 : 0x0c) :
                   pc + (unlock ? sizeof(release) : sizeof(sequence)) + i * 4;
    run_to_exits(child, r, exits, stops);
    if (!lookup && !scan) printf("Guest lock exit dyld+%#" PRIx64 "\n", (uint64_t)(r->pc - dyld.base));
    return true;
}

struct trap_counts {
    unsigned task_self, reply_port, host_self, thread_self, port_dealloc;
    unsigned port_alloc, port_mod, sem_signal, mach_msg;
    unsigned vm_map, vm_alloc, vm_dealloc, vm_protect, mmap_anon, mprotect_anon, madvise, gettimeofday;
    unsigned abs_time, cont_time, timebase, platform_set, platform_get;
    unsigned getpid, getppid, getuid, geteuid, getgid, getegid, sigprocmask;
    unsigned issetugid, bsdthread_register, thread_selfid, csops, sysctl, sysctl_miss, getentropy;
    unsigned vfs_stat, vfs_open, vfs_read, vfs_close, vfs_fcntl, vfs_dir, vfs_attr, vfs_miss;
    unsigned mac_syscall, sigaction, rlimit, statfs, kqueue, proc_info, ioctl, misc_bsd;
    unsigned shared_region, reply_ports_issued, excl_runs, linear_blocks, loop_regions, single_steps, total;
    struct vfs_path_log vfs_log;
};

struct guest_port_ctx {
    struct port_space *ports;
    uint32_t reply_port;
    uint32_t host_port;
    uint32_t thread_port;
    uint32_t calendar_clock_port;
    uint32_t system_clock_port;
};

static uint32_t guest_alloc_port_cb(void *ctx) {
    struct guest_port_ctx *p = (struct guest_port_ctx *)ctx;
    return allocate_port(p->ports);
}

static bool guest_valid_port_cb(void *ctx, uint32_t name) {
    const struct guest_port_ctx *p = (const struct guest_port_ctx *)ctx;
    return name == TASK_PORT || name == p->reply_port ||
           (p->host_port && name == p->host_port) ||
           (name > TASK_PORT && name < p->ports->next);
}

static bool guest_zero_child(void *ctx, uintptr_t addr, size_t len) {
    pid_t child = *(const pid_t *)ctx;
    static const uint8_t zeros[65536] = {0};
    while (len) {
        size_t chunk = len < sizeof(zeros) ? len : sizeof(zeros);
        struct iovec local = {(void *)zeros, chunk};
        struct iovec remote = {(void *)addr, chunk};
        if (process_vm_writev(child, &local, 1, &remote, 1, 0) != (ssize_t)chunk)
            return false;
        addr += chunk;
        len -= chunk;
    }
    return true;
}

static void reserve_guest_vm_arena(struct guest_vm_arena *vm) {
    size_t span = (size_t)GUEST_VM_ARENA_SIZE;
    const size_t align = 8u * 1024u * 1024u; // 8 MiB (matches libmalloc small-zone mask)
    void *aligned = mmap_darwin_low(span, PROT_READ | PROT_WRITE, align,
                                    "reserve guest VM arena in Darwin low VA");
    guest_vm_init(vm, (uintptr_t)aligned, span);
    printf("Guest VM arena: %#" PRIxPTR "-%#" PRIxPTR " (%u MiB rw-p, non-executable)\n",
           vm->base, vm->end, (unsigned)(span / (1024u * 1024u)));
}

static unsigned g_hw_bp_slots = 0;
static uintptr_t g_declined_ldxr[8] = {0};
static unsigned g_declined_ldxr_count = 0;

static void log_declined_ldxr(const struct image *image, const char *region,
                              uintptr_t region_base, uintptr_t pc,
                              const uint32_t *insns, size_t avail) {
    (void)image;
    for (unsigned i = 0; i < g_declined_ldxr_count; ++i)
        if (g_declined_ldxr[i] == pc) return;
    if (g_declined_ldxr_count >= 8) return;
    g_declined_ldxr[g_declined_ldxr_count++] = pc;
    printf("Declined exclusive at %s+%#" PRIx64 " (hw_bp=%u avail=%zu):",
           region, (uint64_t)(pc - region_base), g_hw_bp_slots, avail);
    for (size_t i = 0; i < avail && i < 32; ++i)
        printf(" %08" PRIx32, insns[i]);
    putchar('\n');
}

static bool run_exclusive_sequence(pid_t child, const struct image *image,
                                   const char *region, uintptr_t region_base,
                                   struct user_pt_regs *r, struct trap_counts *counts) {
    uintptr_t pc = r->pc;
    if (!image || (pc & 3) || !exec_contains(*image, pc, 8)) return false;
    uint32_t first = u32((const uint8_t *)pc);
    if (!a64_is_ldxr(first)) return false;
    if (!g_hw_bp_slots) {
        g_hw_bp_slots = get_hw_bp_count(child);
        printf("Hardware execution breakpoints: %u\n", g_hw_bp_slots);
    }
    uintptr_t win_base = pc;
    size_t back = 0;
    while (back < MAX_EXCL_BACK && win_base >= 4 &&
           exec_contains(*image, win_base - 4, 4)) {
        win_base -= 4;
        ++back;
    }
    uint32_t insns[MAX_EXCL_SPAN];
    size_t avail = 0;
    while (avail < MAX_EXCL_SPAN && exec_contains(*image, win_base + avail * 4, 4)) {
        insns[avail] = u32((const uint8_t *)(win_base + avail * 4));
        ++avail;
    }
    struct excl_plan plan;
    if (!decode_exclusive_sequence_window(insns, avail, win_base, pc,
                                          image, g_hw_bp_slots, &plan)) {
        log_declined_ldxr(image, region, region_base, pc, insns + back, avail - back);
        return false;
    }
    uintptr_t from_off = pc - region_base;
    run_to_exits(child, r, plan.exits, plan.count);
    ++counts->excl_runs;
    if (counts->excl_runs <= 16)
        printf("Exclusive exit: %s+%#" PRIx64 " -> %s+%#" PRIx64 " (insns=%u exits=%u%s arms=%u)\n",
               region, (uint64_t)from_off, region, (uint64_t)(r->pc - region_base),
               plan.len_insns, plan.count, plan.has_retry ? " retry" : "", plan.inlined_arms);
    else if (counts->excl_runs == 17)
        printf("Exclusive exit: %s+%#" PRIx64 " (further repeats silenced)\n",
               region, (uint64_t)from_off);
    return true;
}

static bool run_linear_region(pid_t child, const struct image *image,
                              struct user_pt_regs *r, struct trap_counts *counts) {
    if (!image || (r->pc & 3) || !exec_contains(*image, r->pc, 4)) return false;
    if (!g_hw_bp_slots) {
        g_hw_bp_slots = get_hw_bp_count(child);
        printf("Hardware execution breakpoints: %u\n", g_hw_bp_slots);
    }
    struct excl_plan plan;
    if (!decode_linear_region(image, r->pc, g_hw_bp_slots, &plan))
        return run_linear(child, image, r);
    run_to_exits(child, r, plan.exits, plan.count);
    if (plan.has_retry) ++counts->loop_regions;
    return true;
}

static void dump_stall_insns(FILE *out, const struct image *image, const char *region,
                             uintptr_t region_base, uintptr_t pc) {
    if (!image || !region || (pc & 3) || !exec_contains(*image, pc, 4)) return;
    fprintf(out, "Stall instructions at %s+%#" PRIx64 " (pc=%#" PRIx64 "):",
            region, (uint64_t)(pc - region_base), (uint64_t)pc);
    for (unsigned i = 0; i < 16 && exec_contains(*image, pc + i * 4, 4); ++i)
        fprintf(out, " %08" PRIx32, u32((const uint8_t *)(pc + i * 4)));
    fputc('\n', out);
}

static bool guest_copyin(pid_t child, const struct trace_options *opts,
                         const struct image *dyld, uint64_t addr, void *buf, size_t len) {
    if (!guest_range_ok(opts, dyld, addr, len, false)) return false;
    struct iovec local = {buf, len}, remote = {(void *)(uintptr_t)addr, len};
    return process_vm_readv(child, &local, 1, &remote, 1, 0) == (ssize_t)len;
}

static bool guest_copyout(pid_t child, const struct trace_options *opts,
                          const struct image *dyld, uint64_t addr, const void *buf, size_t len) {
    if (!guest_range_ok(opts, dyld, addr, len, true)) return false;
    uint8_t verify[256];
    struct iovec local = {(void *)buf, len}, remote = {(void *)(uintptr_t)addr, len};
    if (process_vm_writev(child, &local, 1, &remote, 1, 0) != (ssize_t)len) return false;
    if (len <= sizeof(verify)) {
        struct iovec check = {verify, len};
        if (process_vm_readv(child, &check, 1, &remote, 1, 0) != (ssize_t)len ||
            memcmp(verify, buf, len))
            return false;
    }
    return true;
}

static int guest_copy_cstr(pid_t child, const struct trace_options *opts,
                         const struct image *dyld, uint64_t addr,
                         char *buf, size_t cap) {
    if (!cap) return DARWIN_EINVAL;
    size_t pos = 0;
    while (pos < cap) {
        size_t chunk = cap - pos;
        if (chunk > 64) chunk = 64;
        // Shrink chunk if near the end of a mapped guest segment/page.
        while (chunk > 1 && !guest_range_ok(opts, dyld, addr + pos, chunk, false))
            chunk /= 2;
        if (!guest_range_ok(opts, dyld, addr + pos, chunk, false))
            return pos ? DARWIN_EFAULT : DARWIN_EFAULT;
        struct iovec local = {buf + pos, chunk};
        struct iovec remote = {(void *)(uintptr_t)(addr + pos), chunk};
        if (process_vm_readv(child, &local, 1, &remote, 1, 0) != (ssize_t)chunk)
            return DARWIN_EFAULT;
        if (memchr(buf + pos, '\0', chunk)) return 0;
        pos += chunk;
    }
    return DARWIN_ENAMETOOLONG;
}

static void reply_mach(pid_t child, struct user_pt_regs *r, uint64_t kr) {
    r->regs[0] = kr;
    write_regs(child, r);
    struct user_pt_regs back = read_regs(child);
    if (back.regs[0] != kr) fail("Mach trap writeback mismatch");
    *r = back;
}

static void reply_bsd(pid_t child, struct user_pt_regs *r, int err, uint64_t v0, uint64_t v1) {
    const uint64_t carry = UINT64_C(1) << 29;
    if (err) {
        r->regs[0] = (uint64_t)(unsigned)err;
        r->regs[1] = 0;
        r->pstate |= carry;
    } else {
        r->regs[0] = v0;
        r->regs[1] = v1;
        r->pstate &= ~carry;
    }
    write_regs(child, r);
    struct user_pt_regs back = read_regs(child);
    if (back.regs[0] != r->regs[0] || back.regs[1] != r->regs[1] ||
        !!(back.pstate & carry) != !!err)
        fail("BSD syscall writeback mismatch");
    *r = back;
}

static int sysctl_write_bytes(pid_t child, const struct trace_options *opts,
                              const struct image *dyld, uint64_t oldp, uint64_t oldlenp,
                              const void *data, size_t size) {
    if (!oldlenp) return oldp ? DARWIN_EFAULT : 0;
    uint64_t cap = 0, out_size = size;
    if (oldp && !guest_copyin(child, opts, dyld, oldlenp, &cap, sizeof(cap)))
        return DARWIN_EFAULT;
    if (!guest_copyout(child, opts, dyld, oldlenp, &out_size, sizeof(out_size)))
        return DARWIN_EFAULT;
    if (!oldp) return 0;
    if (cap < size) return DARWIN_ENOMEM;
    return guest_copyout(child, opts, dyld, oldp, data, size) ? 0 : DARWIN_EFAULT;
}

static int sysctl_reply_entry(pid_t child, const struct trace_options *opts,
                              const struct image *dyld, const struct sysctl_entry *entry,
                              uint64_t oldp, uint64_t oldlenp, uint64_t newp) {
    if (newp) return DARWIN_EPERM;
    switch (entry->kind) {
    case SYSCTL_STR:
        return sysctl_write_bytes(child, opts, dyld, oldp, oldlenp,
                                  entry->str_val, strlen(entry->str_val) + 1);
    case SYSCTL_I32: {
        int32_t v = (int32_t)entry->int_val;
        return sysctl_write_bytes(child, opts, dyld, oldp, oldlenp, &v, sizeof(v));
    }
    case SYSCTL_I64: {
        int64_t v = entry->int_val;
        return sysctl_write_bytes(child, opts, dyld, oldp, oldlenp, &v, sizeof(v));
    }
    case SYSCTL_USRSTACK64: {
        uint64_t v = opts->stack_high;
        return sysctl_write_bytes(child, opts, dyld, oldp, oldlenp, &v, sizeof(v));
    }
    case SYSCTL_BOOTTIME: {
        struct timespec now;
        if (clock_gettime(CLOCK_REALTIME, &now)) return DARWIN_EIO;
        struct { int64_t sec; int32_t usec; int32_t pad; } tv = {
            .sec = (int64_t)now.tv_sec - 60,
            .usec = (int32_t)(now.tv_nsec / 1000),
            .pad = 0,
        };
        return sysctl_write_bytes(child, opts, dyld, oldp, oldlenp, &tv, sizeof(tv));
    }
    }
    return DARWIN_ENOENT;
}

static uint64_t darwin_monotonic_ticks(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now)) sysfail("guest clock");
    return (uint64_t)now.tv_sec * D10AP_TIMEBASE_HZ + (uint64_t)now.tv_nsec * 24 / 1000;
}

static void guest_console_emit(int fd, const uint8_t *buf, size_t len) {
    printf("Guest console (fd=%d): ", fd);
    for (size_t i = 0; i < len; ++i) {
        uint8_t ch = buf[i];
        if (ch == '\n' && i + 1 == len) continue;
        putchar(ch == '\n' || ch == '\t' || (ch >= 32 && ch < 127) ? (int)ch : '.');
    }
    putchar('\n');
    fflush(stdout);
}

static void log_trap_action(unsigned count, const char *region, uint64_t off, const char *fmt,
                            const char *detail) {
    if (count <= 16)
        printf("%s+%#" PRIx64 ": %s %s\n", region, off, fmt, detail);
    else if (count == 17)
        printf("%s+%#" PRIx64 ": %s (further repeats silenced)\n", region, off, fmt);
}

static void print_trap_summary(const struct trap_counts *c) {
    printf("Allow-exec trap summary (dispatched=%u): task_self=%u reply_port=%u host_self=%u "
           "thread_self=%u port_alloc=%u port_mod=%u port_dealloc=%u mach_msg=%u sem=%u "
           "vm=%u/%u/%u/%u mmap=%u mprotect=%u madvise=%u gettimeofday=%u "
           "abs_time=%u cont_time=%u timebase=%u platform=%u/%u "
           "pid=%u/%u uid=%u/%u gid=%u/%u sigprocmask=%u issetugid=%u bsdthread_reg=%u thread_selfid=%u csops=%u "
           "sysctl=%u (miss=%u) getentropy=%u shared_region=%u "
           "vfs=%u/%u/%u/%u/%u/%u/%u (miss=%u) "
           "mac=%u sigact=%u rlim=%u statfs=%u kq=%u pinfo=%u ioctl=%u misc=%u "
           "excl=%u linear=%u loops=%u sstep=%u\n",
           c->total, c->task_self, c->reply_port, c->host_self, c->thread_self,
           c->port_alloc, c->port_mod, c->port_dealloc, c->mach_msg, c->sem_signal,
           c->vm_map, c->vm_alloc, c->vm_dealloc, c->vm_protect, c->mmap_anon,
           c->mprotect_anon, c->madvise, c->gettimeofday,
           c->abs_time, c->cont_time, c->timebase, c->platform_set, c->platform_get,
           c->getpid, c->getppid, c->getuid, c->geteuid, c->getgid, c->getegid,
           c->sigprocmask, c->issetugid, c->bsdthread_register, c->thread_selfid,
           c->csops, c->sysctl, c->sysctl_miss,
           c->getentropy, c->shared_region,
           c->vfs_stat, c->vfs_open, c->vfs_read, c->vfs_close, c->vfs_fcntl,
           c->vfs_dir, c->vfs_attr, c->vfs_miss,
           c->mac_syscall, c->sigaction, c->rlimit, c->statfs, c->kqueue,
           c->proc_info, c->ioctl, c->misc_bsd,
           c->excl_runs, c->linear_blocks, c->loop_regions, c->single_steps);
    if (c->vfs_log.count) {
        printf("VFS paths touched (%u unique%s):\n",
               c->vfs_log.count, c->vfs_log.dropped ? ", truncated" : "");
        for (unsigned i = 0; i < c->vfs_log.count; ++i) {
            const struct vfs_path_entry *e = &c->vfs_log.entries[i];
            if (e->bytes_read)
                printf("  [%s err=%d hits=%u read=%" PRIu64 "] %s\n",
                       e->last_op, e->last_err, e->hits, e->bytes_read, e->path);
            else
                printf("  [%s err=%d hits=%u] %s\n",
                       e->last_op, e->last_err, e->hits, e->path);
        }
    }
}

static void dump_exec_addr_label(FILE *out, uint64_t addr,
                                 const struct image *dyld,
                                 const struct image *cache,
                                 const struct image *system_main,
                                 const struct system_target *target) {
    uintptr_t base = 0;
    const char *region = (addr <= UINTPTR_MAX && !(addr & 3u))
                             ? exec_region_name((uintptr_t)addr, 4, dyld, cache,
                                                system_main, target, &base)
                             : NULL;
    if (region)
        fprintf(out, "%#" PRIx64 " (%s+%#" PRIx64 ")",
                addr, region, (uint64_t)(addr - base));
    else
        fprintf(out, "%#" PRIx64, addr);
}

static void dump_guest_mem_peek(FILE *out, pid_t child,
                                const struct trace_options *opts,
                                const struct image *dyld,
                                const char *label, uint64_t addr) {
    if (!addr) return;
    static const size_t try_sizes[] = {128, 64, 32, 16};
    uint8_t mem[128] = {0};
    size_t got = 0;
    for (size_t i = 0; i < sizeof(try_sizes) / sizeof(try_sizes[0]); ++i) {
        if (guest_copyin(child, opts, dyld, addr, mem, try_sizes[i])) {
            got = try_sizes[i];
            break;
        }
    }
    if (!got) return;
    size_t hex_len = got > 64 ? 64 : got;
    fprintf(out, "  [%s=%#" PRIx64 "]:", label, addr);
    for (size_t off = 0; off < hex_len; off += 8) {
        uint64_t w = 0;
        memcpy(&w, mem + off, sizeof(w));
        fprintf(out, " %016" PRIx64, w);
    }
    fputc('\n', out);
    char preview[129] = {0};
    if (guest_ascii_preview(mem, got, preview, sizeof(preview)))
        fprintf(out, "  [%s ascii]: \"%s\"\n", label, preview);
}

static void dump_signal_crash_context(FILE *out, pid_t child,
                                      const struct trace_options *opts,
                                      const struct image *dyld,
                                      const struct image *exec_cache,
                                      const struct image *exec_main,
                                      const struct user_pt_regs *r,
                                      int sig, int si_code,
                                      const struct trap_counts *counts) {
    if (!out || !opts || !r) return;
    fprintf(out, "Crash context: sig=%d code=%d traps=%u steps_sstep=%u excl=%u linear=%u\n",
            sig, si_code, counts ? counts->total : 0u,
            counts ? counts->single_steps : 0u,
            counts ? counts->excl_runs : 0u,
            counts ? counts->linear_blocks : 0u);
    fprintf(out, "  x0=%#" PRIx64 " x1=%#" PRIx64 " x2=%#" PRIx64 " x3=%#" PRIx64
            " x4=%#" PRIx64 " x5=%#" PRIx64 " x6=%#" PRIx64 " x7=%#" PRIx64 "\n",
            (uint64_t)r->regs[0], (uint64_t)r->regs[1],
            (uint64_t)r->regs[2], (uint64_t)r->regs[3],
            (uint64_t)r->regs[4], (uint64_t)r->regs[5],
            (uint64_t)r->regs[6], (uint64_t)r->regs[7]);
    fprintf(out, "  x8=%#" PRIx64 " x9=%#" PRIx64 " x10=%#" PRIx64 " x11=%#" PRIx64
            " x12=%#" PRIx64 " x13=%#" PRIx64 " x14=%#" PRIx64 " x15=%#" PRIx64 "\n",
            (uint64_t)r->regs[8], (uint64_t)r->regs[9],
            (uint64_t)r->regs[10], (uint64_t)r->regs[11],
            (uint64_t)r->regs[12], (uint64_t)r->regs[13],
            (uint64_t)r->regs[14], (uint64_t)r->regs[15]);
    fprintf(out, "  x16=%#" PRIx64 " x17=%#" PRIx64 " x18=%#" PRIx64 " x19=%#" PRIx64
            " x20=%#" PRIx64 " x21=%#" PRIx64 " x22=%#" PRIx64 " x23=%#" PRIx64 "\n",
            (uint64_t)r->regs[16], (uint64_t)r->regs[17],
            (uint64_t)r->regs[18], (uint64_t)r->regs[19],
            (uint64_t)r->regs[20], (uint64_t)r->regs[21],
            (uint64_t)r->regs[22], (uint64_t)r->regs[23]);
    fprintf(out, "  x24=%#" PRIx64 " x25=%#" PRIx64 " x26=%#" PRIx64 " x27=%#" PRIx64
            " x28=%#" PRIx64 " pstate=%#" PRIx64 "\n",
            (uint64_t)r->regs[24], (uint64_t)r->regs[25],
            (uint64_t)r->regs[26], (uint64_t)r->regs[27],
            (uint64_t)r->regs[28], (uint64_t)r->pstate);
    fputs("  pc=", out);
    dump_exec_addr_label(out, (uint64_t)r->pc, dyld, exec_cache, exec_main, opts->target);
    fputs(" lr=", out);
    dump_exec_addr_label(out, (uint64_t)r->regs[30], dyld, exec_cache, exec_main, opts->target);
    fprintf(out, " fp=%#" PRIx64 " sp=%#" PRIx64 "\n",
            (uint64_t)r->regs[29], (uint64_t)r->sp);

    uintptr_t pc_base = 0;
    const char *pc_region = !(r->pc & 3u)
                                ? exec_region_name(r->pc, 4, dyld, exec_cache,
                                                   exec_main, opts->target, &pc_base)
                                : NULL;
    const struct image *pc_img =
        !pc_region ? NULL :
        (pc_base == dyld->base && !strcmp(pc_region, "dyld")) ? dyld :
        (exec_cache && pc_base == exec_cache->base) ? exec_cache : exec_main;
    if (pc_img && pc_region) {
        fprintf(out, "Instructions around %s+%#" PRIx64 " (16 before .. 15 after):\n",
                pc_region, (uint64_t)(r->pc - pc_base));
        for (int i = -16; i < 16; ++i) {
            uint64_t insn_pc = 0;
            if (i < 0) {
                uint64_t delta = (uint64_t)(-i) * 4u;
                if (r->pc >= delta) insn_pc = (uint64_t)r->pc - delta;
            } else {
                uint64_t delta = (uint64_t)i * 4u;
                if (r->pc <= UINTPTR_MAX - delta) insn_pc = (uint64_t)r->pc + delta;
            }
            if (!insn_pc || !exec_contains(*pc_img, (uintptr_t)insn_pc, 4)) continue;
            uint32_t op = u32((const uint8_t *)(uintptr_t)insn_pc);
            fprintf(out, "  %s %s+%#" PRIx64 " (%#" PRIx64 "): %08" PRIx32 "\n",
                    i == 0 ? "=>" : "  ", pc_region,
                    (uint64_t)(insn_pc - pc_base), insn_pc, op);
        }
    }

    fputs("Backtrace (FP chain):\n", out);
    fputs("  #0 ", out);
    dump_exec_addr_label(out, (uint64_t)r->pc, dyld, exec_cache, exec_main, opts->target);
    fputc('\n', out);
    if (r->regs[30]) {
        fputs("  #lr ", out);
        dump_exec_addr_label(out, (uint64_t)r->regs[30], dyld, exec_cache, exec_main, opts->target);
        if (r->regs[30] >= 4) {
            fputs(" [call=", out);
            dump_exec_addr_label(out, (uint64_t)r->regs[30] - 4u, dyld, exec_cache, exec_main, opts->target);
            fputc(']', out);
        }
        fputc('\n', out);
    }
    uint64_t fp = (uint64_t)r->regs[29];
    for (unsigned frame = 1; frame <= 12 && fp && (fp & 7u) == 0; ++frame) {
        uint64_t rec[2] = {0, 0};
        if (!guest_copyin(child, opts, dyld, fp, rec, sizeof(rec))) break;
        uint64_t next_fp = rec[0];
        uint64_t saved_lr = rec[1];
        fprintf(out, "  #%u fp=%#" PRIx64 " lr=", frame, fp);
        dump_exec_addr_label(out, saved_lr, dyld, exec_cache, exec_main, opts->target);
        if (saved_lr >= 4) {
            fputs(" [call=", out);
            dump_exec_addr_label(out, saved_lr - 4u, dyld, exec_cache, exec_main, opts->target);
            fputc(']', out);
        }
        fputc('\n', out);
        if (!arm64_fp_next_valid(fp, next_fp)) break;
        fp = next_fp;
    }

    dump_guest_mem_peek(out, child, opts, dyld, "x0", (uint64_t)r->regs[0]);
    dump_guest_mem_peek(out, child, opts, dyld, "x1", (uint64_t)r->regs[1]);
    dump_guest_mem_peek(out, child, opts, dyld, "x2", (uint64_t)r->regs[2]);
    dump_guest_mem_peek(out, child, opts, dyld, "sp", (uint64_t)r->sp);

    if (pc_img && pc_region && r->pc >= 4) {
        uint32_t win[16] = {0};
        size_t wcount = 0;
        uint64_t win_start_pc = 0;
        for (int i = -12; i < 0; ++i) {
            uint64_t delta = (uint64_t)(-i) * 4u;
            if (r->pc < delta) continue;
            uint64_t insn_pc = (uint64_t)r->pc - delta;
            if (!exec_contains(*pc_img, (uintptr_t)insn_pc, 4)) continue;
            if (!wcount) win_start_pc = insn_pc;
            win[wcount++] = u32((const uint8_t *)(uintptr_t)insn_pc);
        }
        uint64_t addrs[8] = {0};
        unsigned regs[8] = {0};
        size_t n_pairs = a64_decode_adrp_add(win, wcount, win_start_pc, addrs, regs, 8);
        for (size_t i = 0; i < n_pairs; ++i) {
            char label[32];
            snprintf(label, sizeof(label), "adrp+add x%u", regs[i]);
            dump_guest_mem_peek(out, child, opts, dyld, label, addrs[i]);
        }
    }
}

// Linux arm64 defines user_pt_regs.regs as __u64 (unsigned long long), which
// is distinct from uint64_t (unsigned long) under LP64 glibc. Copy cleanly.
static bool check_pt_regs_step(uint64_t exp_pc, const struct user_pt_regs *exp,
                               const struct user_pt_regs *act,
                               struct pending_step_diff *out) {
    uint64_t exp_regs[31], act_regs[31];
    for (unsigned i = 0; i < 31; ++i) {
        exp_regs[i] = exp->regs[i];
        act_regs[i] = act->regs[i];
    }
    return check_pending_step_regs(exp_pc, exp->sp, exp->pstate, exp_regs,
                                   act->pc, act->sp, act->pstate, act_regs, out);
}

static void print_reg_diff(const char *label, const struct user_pt_regs *exp,
                           uint64_t exp_pc, const struct user_pt_regs *act,
                           const struct pending_step_diff *d) {
    fflush(stdout);
    fprintf(stderr, "%s: pc=%#" PRIx64 " (want %#" PRIx64 ") "
            "sp=%#" PRIx64 " (want %#" PRIx64 ") "
            "pstate=%#" PRIx64 " (want %#" PRIx64 " xor=%#" PRIx64 ")\n",
            label, (uint64_t)act->pc, exp_pc,
            (uint64_t)act->sp, (uint64_t)exp->sp,
            (uint64_t)act->pstate, (uint64_t)exp->pstate, d->pstate_xor);
    for (unsigned i = 0; i < 31; ++i) {
        if (d->regs_mask & (UINT32_C(1) << i))
            fprintf(stderr, "  x%u: %#" PRIx64 " -> %#" PRIx64 "\n",
                    i, (uint64_t)exp->regs[i], (uint64_t)act->regs[i]);
    }
}

static bool dispatch_allow_exec_trap(pid_t child, const struct image *dyld,
                                     const struct trace_options *opts,
                                     struct user_pt_regs *r, struct guest_thread *thread,
                                     struct guest_proc_state *proc,
                                     uint32_t reply_port, uint32_t *host_port,
                                     uint32_t *calendar_clock_port, uint32_t *system_clock_port,
                                     struct guest_mig_state *mig_state,
                                     struct port_space *ports, struct trap_counts *counts,
                                     unsigned fixture_pid) {
    uintptr_t trap_base = 0;
    const char *region = exec_region_name(r->pc - 4, 4, dyld, opts->cache,
                                          opts->system_main, opts->target, &trap_base);
    if (!region) return false;
    uint64_t off = (uint64_t)(r->pc - 4 - trap_base);
    uint64_t orig_args[8];
    for (unsigned i = 0; i < 8; ++i) orig_args[i] = r->regs[i];
    struct darwin_call call = decode_darwin_call(r->regs[16], orig_args);
    char detail[320] = {0};

    if (call.kind == CALL_PLATFORM) {
        if ((uint32_t)call.num == 2) {
            if (call.args[0] & 7) fail("unaligned cthread base; no reply was written");
            thread->tpidrro = call.args[0];
            write_regs(child, r);
            struct user_pt_regs back = read_regs(child);
            struct pending_step_diff d = {0};
            check_pt_regs_step(r->pc, r, &back, &d);
            if (d.pc_changed || d.sp_changed || d.regs_mask ||
                (d.pstate_xor & UINT64_C(0xf0000000))) {
                print_reg_diff("set_cthread_self writeback mismatch", r, r->pc, &back, &d);
                fail("set_cthread_self writeback mismatch");
            }
            if (d.pstate_xor) {
                printf("set_cthread_self pstate normalized: %#" PRIx64 " -> %#" PRIx64
                       " (xor=%#" PRIx64 ")\n",
                       (uint64_t)r->pstate, (uint64_t)back.pstate, d.pstate_xor);
            }
            *r = back;
            ++counts->platform_set;
            snprintf(detail, sizeof(detail), "tpidrro=%#" PRIx64, thread->tpidrro);
            log_trap_action(counts->platform_set, region, off, "set_cthread_self", detail);
            return true;
        }
        if ((uint32_t)call.num == 3) {
            r->regs[0] = thread->tpidrro;
            write_regs(child, r);
            struct user_pt_regs back = read_regs(child);
            if (back.regs[0] != thread->tpidrro) fail("get_cthread_self writeback mismatch");
            *r = back;
            ++counts->platform_get;
            snprintf(detail, sizeof(detail), "tpidrro=%#" PRIx64, thread->tpidrro);
            log_trap_action(counts->platform_get, region, off, "get_cthread_self", detail);
            return true;
        }
        return false;
    }

    if (call.kind == CALL_MACH) {
        switch (call.num) {
        case -3: {
            uint64_t ticks = darwin_monotonic_ticks();
            reply_mach(child, r, ticks);
            ++counts->abs_time;
            snprintf(detail, sizeof(detail), "ticks=%" PRIu64 " hz=%u",
                     ticks, (unsigned)D10AP_TIMEBASE_HZ);
            log_trap_action(counts->abs_time, region, off, "mach_absolute_time", detail);
            return true;
        }
        case -4: {
            uint64_t ticks = darwin_monotonic_ticks();
            reply_mach(child, r, ticks);
            ++counts->cont_time;
            snprintf(detail, sizeof(detail), "ticks=%" PRIu64 " hz=%u",
                     ticks, (unsigned)D10AP_TIMEBASE_HZ);
            log_trap_action(counts->cont_time, region, off, "mach_continuous_time", detail);
            return true;
        }
        case -10:
        case -15: {
            bool is_map = call.num == -15;
            uint32_t target = (uint32_t)call.args[0];
            uint64_t addr_ptr = call.args[1];
            uint64_t req_size = call.args[2];
            uint64_t mask = is_map ? call.args[3] : 0;
            uint32_t flags = (uint32_t)(is_map ? call.args[4] : call.args[3]);
            int cur_prot = is_map ? (int)call.args[5] : DARWIN_VM_PROT_DEFAULT;
            int kr = DARWIN_KERN_INVALID_TASK;
            uint64_t addr = 0;
            if (target == TASK_PORT) {
                if (!opts->vm || !opts->vm->base) {
                    kr = DARWIN_KERN_NO_SPACE;
                } else if (!guest_range_ok(opts, dyld, addr_ptr, sizeof(addr), true) ||
                           !guest_copyin(child, opts, dyld, addr_ptr, &addr, sizeof(addr))) {
                    kr = DARWIN_KERN_INVALID_ADDRESS;
                } else {
                    kr = guest_vm_map(opts->vm, &addr, req_size, mask, flags, cur_prot,
                                      guest_zero_child, &child);
                    if (kr == DARWIN_KERN_SUCCESS && req_size &&
                        !guest_copyout(child, opts, dyld, addr_ptr, &addr, sizeof(addr)))
                        fail("mach_vm address copyout mismatch");
                }
            }
            reply_mach(child, r, (uint64_t)(unsigned)kr);
            unsigned *ctr = is_map ? &counts->vm_map : &counts->vm_alloc;
            ++(*ctr);
            snprintf(detail, sizeof(detail),
                     "addr=%#" PRIx64 " size=%#" PRIx64 " mask=%#" PRIx64
                     " flags=%#x tag=%#x prot=%#x kr=%d used=%zu/%u",
                     addr, req_size, mask, flags, (unsigned)(flags >> 24),
                     cur_prot, kr, opts->vm ? opts->vm->total_bytes : 0,
                     (unsigned)GUEST_VM_ARENA_SIZE);
            log_trap_action(*ctr, region, off,
                            is_map ? "mach_vm_map" : "mach_vm_allocate", detail);
            return true;
        }
        case -12: {
            uint32_t target = (uint32_t)call.args[0];
            uint64_t addr = call.args[1];
            uint64_t req_size = call.args[2];
            int kr = (target != TASK_PORT) ? DARWIN_KERN_INVALID_TASK :
                     guest_vm_deallocate(opts->vm, addr, req_size);
            reply_mach(child, r, (uint64_t)(unsigned)kr);
            ++counts->vm_dealloc;
            snprintf(detail, sizeof(detail), "addr=%#" PRIx64 " size=%#" PRIx64 " kr=%d used=%zu",
                     addr, req_size, kr, opts->vm ? opts->vm->total_bytes : 0);
            log_trap_action(counts->vm_dealloc, region, off, "mach_vm_deallocate", detail);
            return true;
        }
        case -14: {
            uint32_t target = (uint32_t)call.args[0];
            uint64_t addr = call.args[1];
            uint64_t req_size = call.args[2];
            bool set_max = call.args[3] != 0;
            int new_prot = (int)call.args[4];
            int kr = (target != TASK_PORT) ? DARWIN_KERN_INVALID_TASK :
                     guest_vm_protect(opts->vm, addr, req_size, set_max, new_prot);
            reply_mach(child, r, (uint64_t)(unsigned)kr);
            ++counts->vm_protect;
            snprintf(detail, sizeof(detail),
                     "addr=%#" PRIx64 " size=%#" PRIx64 " set_max=%u prot=%#x kr=%d",
                     addr, req_size, (unsigned)set_max, new_prot, kr);
            log_trap_action(counts->vm_protect, region, off, "mach_vm_protect", detail);
            return true;
        }
        case -18: {
            uint32_t task = (uint32_t)call.args[0], name = (uint32_t)call.args[1];
            if (task != TASK_PORT) return false;
            if (name == thread->port && thread->send_refs) {
                --thread->send_refs;
                reply_mach(child, r, DARWIN_KERN_SUCCESS);
                ++counts->port_dealloc;
                snprintf(detail, sizeof(detail), "port=%u send_refs=%u kr=0", name, thread->send_refs);
                log_trap_action(counts->port_dealloc, region, off, "mach_port_deallocate", detail);
                return true;
            }
            if (!name || name == TASK_PORT || name == reply_port ||
                (*host_port && name == *host_port) ||
                (name > TASK_PORT && name < ports->next && name != thread->port)) {
                reply_mach(child, r, DARWIN_KERN_SUCCESS);
                ++counts->port_dealloc;
                snprintf(detail, sizeof(detail), "port=%u kr=0", name);
                log_trap_action(counts->port_dealloc, region, off, "mach_port_deallocate", detail);
                return true;
            }
            return false;
        }
        case -26: {
            if (counts->reply_ports_issued >= DARWIN_MAX_BOOTSTRAP_REPLY_PORTS)
                fail("bootstrap reply port limit reached");
            uint32_t p = allocate_port(ports);
            ++counts->reply_ports_issued;
            ++counts->reply_port;
            reply_mach(child, r, p);
            snprintf(detail, sizeof(detail), "port=%u", p);
            log_trap_action(counts->reply_port, region, off, "mach_reply_port", detail);
            return true;
        }
        case -27: {
            if (!thread->send_refs) thread->port = allocate_port(ports);
            if (thread->send_refs == UINT16_MAX) fail("thread send reference limit");
            ++thread->send_refs;
            ++counts->thread_self;
            reply_mach(child, r, thread->port);
            snprintf(detail, sizeof(detail), "port=%u send_refs=%u", thread->port, thread->send_refs);
            log_trap_action(counts->thread_self, region, off, "thread_self_trap", detail);
            return true;
        }
        case -28: {
            ++counts->task_self;
            reply_mach(child, r, TASK_PORT);
            snprintf(detail, sizeof(detail), "port=%u", TASK_PORT);
            log_trap_action(counts->task_self, region, off, "task_self_trap", detail);
            return true;
        }
        case -29: {
            if (!*host_port) *host_port = allocate_port(ports);
            ++counts->host_self;
            reply_mach(child, r, *host_port);
            snprintf(detail, sizeof(detail), "port=%u", *host_port);
            log_trap_action(counts->host_self, region, off, "host_self_trap", detail);
            return true;
        }
        case -16:
        case -24: {
            bool is_construct = call.num == -24;
            uint32_t target = (uint32_t)call.args[0];
            uint64_t name_ptr = is_construct ? call.args[3] : call.args[2];
            int kr = DARWIN_KERN_INVALID_TASK;
            uint32_t name = 0;
            if (target == TASK_PORT) {
                name = allocate_port(ports);
                kr = guest_copyout(child, opts, dyld, name_ptr, &name, sizeof(name))
                         ? DARWIN_KERN_SUCCESS : DARWIN_KERN_INVALID_ADDRESS;
            }
            reply_mach(child, r, (uint64_t)(unsigned)kr);
            ++counts->port_alloc;
            snprintf(detail, sizeof(detail), "port=%u kr=%d", name, kr);
            log_trap_action(counts->port_alloc, region, off,
                            is_construct ? "mach_port_construct" : "mach_port_allocate", detail);
            return true;
        }
        case -17: {
            uint32_t task = (uint32_t)call.args[0], name = (uint32_t)call.args[1];
            if (task != TASK_PORT) return false;
            struct guest_port_ctx pctx = {ports, reply_port, *host_port, thread->port,
                                          *calendar_clock_port, *system_clock_port};
            int kr = guest_valid_port_cb(&pctx, name) ? DARWIN_KERN_SUCCESS : DARWIN_KERN_INVALID_NAME;
            reply_mach(child, r, (uint64_t)(unsigned)kr);
            ++counts->port_mod;
            snprintf(detail, sizeof(detail), "port=%u kr=%d", name, kr);
            log_trap_action(counts->port_mod, region, off, "mach_port_destroy", detail);
            return true;
        }
        case -19: {
            uint32_t task = (uint32_t)call.args[0], name = (uint32_t)call.args[1];
            uint32_t right = (uint32_t)call.args[2];
            int32_t delta = (int32_t)call.args[3];
            if (task != TASK_PORT) return false;
            struct guest_port_ctx pctx = {ports, reply_port, *host_port, thread->port,
                                          *calendar_clock_port, *system_clock_port};
            int kr = DARWIN_KERN_SUCCESS;
            if (!guest_valid_port_cb(&pctx, name)) {
                kr = DARWIN_KERN_INVALID_NAME;
            } else if (thread->port && name == thread->port && right == 0) {
                int64_t next = (int64_t)thread->send_refs + delta;
                if (next < 0 || next > UINT16_MAX) kr = DARWIN_KERN_INVALID_RIGHT;
                else thread->send_refs = (uint32_t)next;
            }
            reply_mach(child, r, (uint64_t)(unsigned)kr);
            ++counts->port_mod;
            snprintf(detail, sizeof(detail), "port=%u right=%u delta=%d kr=%d",
                     name, right, delta, kr);
            log_trap_action(counts->port_mod, region, off, "mach_port_mod_refs", detail);
            return true;
        }
        case -21: {
            uint32_t task = (uint32_t)call.args[0], name = (uint32_t)call.args[1];
            if (task != TASK_PORT) return false;
            struct guest_port_ctx pctx = {ports, reply_port, *host_port, thread->port,
                                          *calendar_clock_port, *system_clock_port};
            int kr = guest_valid_port_cb(&pctx, name) ? DARWIN_KERN_SUCCESS : DARWIN_KERN_INVALID_NAME;
            reply_mach(child, r, (uint64_t)(unsigned)kr);
            ++counts->port_mod;
            snprintf(detail, sizeof(detail), "port=%u kr=%d", name, kr);
            log_trap_action(counts->port_mod, region, off, "mach_port_insert_right", detail);
            return true;
        }
        case -31:
        case -32: {
            uint64_t msg_addr = call.args[0];
            uint32_t options = (uint32_t)call.args[1];
            uint32_t send_size = (uint32_t)call.args[2];
            uint32_t rcv_size = (uint32_t)call.args[3];
            uint32_t rcv_name = (uint32_t)call.args[4];
            uint64_t rcv_addr = (call.num == -32 && call.args[7]) ? call.args[7] : msg_addr;
            if (!(options & DARWIN_MACH_SEND_MSG) || send_size < 24 || send_size > DARWIN_MIG_MAX_MSG)
                return false;
            if (rcv_size > DARWIN_MIG_MAX_MSG) rcv_size = DARWIN_MIG_MAX_MSG;
            uint8_t req_buf[DARWIN_MIG_MAX_MSG], rep_buf[DARWIN_MIG_MAX_MSG];
            if (!guest_copyin(child, opts, dyld, msg_addr, req_buf, send_size)) return false;
            struct timespec rt = {0}, mono = {0};
            clock_gettime(CLOCK_REALTIME, &rt);
            clock_gettime(CLOCK_MONOTONIC, &mono);
            struct guest_port_ctx pctx = {ports, reply_port, *host_port, thread->port,
                                          *calendar_clock_port, *system_clock_port};
            struct guest_mig_env env = {
                .host_port = *host_port,
                .thread_port = thread->port,
                .calendar_clock_port = calendar_clock_port,
                .system_clock_port = system_clock_port,
                .thread_send_refs = &thread->send_refs,
                .state = mig_state,
                .alloc_port = guest_alloc_port_cb,
                .valid_port = guest_valid_port_cb,
                .port_ctx = &pctx,
                .vm = opts->vm,
                .rt_sec = (int64_t)rt.tv_sec,
                .rt_nsec = (int32_t)rt.tv_nsec,
                .mono_sec = (int64_t)mono.tv_sec,
                .mono_nsec = (int32_t)mono.tv_nsec,
            };
            size_t rep_len = 0;
            uint32_t msgh_id = 0;
            int32_t mig_kr = 0;
            const char *op = "mig";
            if (!dispatch_mig_message(&env, req_buf, send_size, rcv_name,
                                      rep_buf, rcv_size, &rep_len, &msgh_id, &mig_kr, &op))
                return false;
            uint64_t mr = DARWIN_MACH_MSG_SUCCESS;
            if (options & DARWIN_MACH_RCV_MSG) {
                size_t copy_len = (rcv_size >= rep_len + 8 && rep_len + 8 <= DARWIN_MIG_MAX_MSG)
                                      ? rep_len + 8 : rep_len;
                if (!guest_copyout(child, opts, dyld, rcv_addr, rep_buf, copy_len))
                    return false;
            }
            reply_mach(child, r, mr);
            ++counts->mach_msg;
            snprintf(detail, sizeof(detail), "id=%u op=%s remote=%u rep=%zu kr=%d",
                     msgh_id, op, mig_get_u32(req_buf + 8), rep_len, mig_kr);
            log_trap_action(counts->mach_msg, region, off, "mach_msg", detail);
            return true;
        }
        case -36:
        case -37: {
            reply_mach(child, r, DARWIN_KERN_SUCCESS);
            ++counts->sem_signal;
            snprintf(detail, sizeof(detail), "sem=%u", (unsigned)call.args[0]);
            log_trap_action(counts->sem_signal, region, off,
                            call.num == -36 ? "semaphore_signal" : "semaphore_signal_all", detail);
            return true;
        }
        case -89: {
            uint32_t info[2] = {D10AP_TIMEBASE_NUMER, D10AP_TIMEBASE_DENOM};
            bool ok = guest_copyout(child, opts, dyld, call.args[0], info, sizeof(info));
            uint64_t kr = ok ? DARWIN_KERN_SUCCESS : DARWIN_KERN_INVALID_ADDRESS;
            reply_mach(child, r, kr);
            ++counts->timebase;
            snprintf(detail, sizeof(detail), "numer=%u denom=%u kr=%" PRIu64, info[0], info[1], kr);
            log_trap_action(counts->timebase, region, off, "mach_timebase_info_trap", detail);
            return true;
        }
        default:
            return false;
        }
    }

    switch (call.num) {
    case 3:
    case 396:
    case 153:
    case 414: {
        if (!opts->vfs) return false;
        int fd = (int)(int32_t)call.args[0];
        uint64_t dst = call.args[1], nbyte = call.args[2];
        bool is_pread = (call.num == 153 || call.num == 414);
        int64_t off_arg = is_pread ? (int64_t)call.args[3] : 0;
        struct guest_fd *g = guest_vfs_get_fd(opts->vfs, fd);
        if (!g) {
            reply_bsd(child, r, DARWIN_EBADF, 0, 0);
            ++counts->vfs_read;
            return true;
        }
        size_t req = nbyte > DARWIN_VFS_MAX_READ ? DARWIN_VFS_MAX_READ : (size_t)nbyte;
        uint8_t buf[DARWIN_VFS_MAX_READ];
        size_t got = 0;
        int err = guest_vfs_pread(opts->vfs, g, is_pread ? off_arg : g->offset, buf, req, &got);
        if (!err && got && !guest_copyout(child, opts, dyld, dst, buf, got))
            err = DARWIN_EFAULT;
        if (!err && !is_pread && g->kind == GFD_REG)
            g->offset += (int64_t)got;
        if (!err && got && g->path[0])
            vfs_path_log_add_read(&counts->vfs_log, g->path, (uint64_t)got);
        reply_bsd(child, r, err, err ? 0 : (uint64_t)got, 0);
        ++counts->vfs_read;
        snprintf(detail, sizeof(detail), "%s fd=%d req=%zu got=%zu err=%d",
                 is_pread ? "pread" : "read", fd, req, got, err);
        log_trap_action(counts->vfs_read, region, off, "vfs_read", detail);
        return true;
    }
    case 4:
    case 397: {
        int fd = (int)(int32_t)call.args[0];
        uint64_t src = call.args[1], len = call.args[2];
        struct guest_fd *g = opts->vfs ? guest_vfs_get_fd(opts->vfs, fd) : NULL;
        bool is_console = (g && g->kind == GFD_DEV_CONSOLE) || (!g && (fd == 1 || fd == 2));
        if (!g && !is_console) {
            if (!opts->vfs) return false;
            reply_bsd(child, r, DARWIN_EBADF, 0, 0);
            return true;
        }
        if (g && (g->kind == GFD_DEV_NULL || g->kind == GFD_DEV_ZERO)) {
            reply_bsd(child, r, 0, len, 0);
            return true;
        }
        if (is_console) {
            if (len > 4096) {
                reply_bsd(child, r, DARWIN_EINVAL, 0, 0);
                return true;
            }
            uint8_t buf[1024] = {0};
            size_t shown = len < sizeof(buf) ? (size_t)len : sizeof(buf);
            if (shown && !guest_copyin(child, opts, dyld, src, buf, shown)) {
                reply_bsd(child, r, DARWIN_EFAULT, 0, 0);
                return true;
            }
            if (shown) guest_console_emit(fd, buf, shown);
            if (len > shown) {
                printf("  ... (+%" PRIu64 " console bytes)\n", len - shown);
                fflush(stdout);
            }
            reply_bsd(child, r, 0, len, 0);
            return true;
        }
        reply_bsd(child, r, DARWIN_EROFS, 0, 0);
        return true;
    }
    case 12: {
        if (!opts->vfs) return false;
        uint64_t path_ptr = call.args[0];
        char path[DARWIN_VFS_MAX_PATH + 1] = {0}, resolved[DARWIN_VFS_MAX_PATH + 1] = {0};
        uint8_t st[STAT_BYTES] = {0};
        int err = guest_copy_cstr(child, opts, dyld, path_ptr, path, sizeof(path));
        if (!err) err = guest_vfs_resolve(opts->vfs, path, true, resolved, st);
        if (!err && (vfs_u16(st + 4) & 0170000) != 0040000) err = DARWIN_ENOTDIR;
        if (!err) memcpy(opts->vfs->cwd, resolved, strlen(resolved) + 1);
        ++counts->misc_bsd;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "\"%.120s\" err=%d",
                 err == DARWIN_EFAULT ? "<efault>" : path, err);
        log_trap_action(counts->misc_bsd, region, off, "chdir", detail);
        return true;
    }
    case 13: {
        if (!opts->vfs) return false;
        int fd = (int)(int32_t)call.args[0];
        struct guest_fd *g = guest_vfs_get_fd(opts->vfs, fd);
        int err = !g ? DARWIN_EBADF : (g->kind != GFD_DIR ? DARWIN_ENOTDIR : 0);
        if (!err) memcpy(opts->vfs->cwd, g->path, strlen(g->path) + 1);
        ++counts->misc_bsd;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "fd=%d err=%d", fd, err);
        log_trap_action(counts->misc_bsd, region, off, "fchdir", detail);
        return true;
    }
    case 41: {
        if (!opts->vfs) return false;
        int oldfd = (int)(int32_t)call.args[0];
        int new_fd = -1;
        int err = guest_vfs_dup(opts->vfs, oldfd, &new_fd);
        ++counts->vfs_fcntl;
        reply_bsd(child, r, err, err ? 0 : (uint64_t)new_fd, 0);
        snprintf(detail, sizeof(detail), "old=%d new=%d err=%d", oldfd, new_fd, err);
        log_trap_action(counts->vfs_fcntl, region, off, "dup", detail);
        return true;
    }
    case 54: {
        int fd = (int)(int32_t)call.args[0];
        uint32_t req = (uint32_t)call.args[1];
        uint64_t arg = call.args[2];
        uint8_t in_buf[DARWIN_TERMIOS_BYTES] = {0};
        uint8_t out_buf[DARWIN_TERMIOS_BYTES] = {0};
        size_t in_len = 0, out_len = 0;
        if (req == DARWIN_IOCTL_FIONBIO || req == DARWIN_IOCTL_TIOCSPGRP) {
            if (!guest_copyin(child, opts, dyld, arg, in_buf, 4)) {
                ++counts->ioctl;
                reply_bsd(child, r, DARWIN_EFAULT, 0, 0);
                snprintf(detail, sizeof(detail), "fd=%d req=%#x EFAULT", fd, req);
                log_trap_action(counts->ioctl, region, off, "ioctl", detail);
                return true;
            }
            in_len = 4;
        } else if (req == DARWIN_IOCTL_TIOCSETA || req == DARWIN_IOCTL_TIOCSETAW ||
                   req == DARWIN_IOCTL_TIOCSETAF) {
            if (!guest_copyin(child, opts, dyld, arg, in_buf, DARWIN_TERMIOS_BYTES)) {
                ++counts->ioctl;
                reply_bsd(child, r, DARWIN_EFAULT, 0, 0);
                snprintf(detail, sizeof(detail), "fd=%d req=%#x EFAULT", fd, req);
                log_trap_action(counts->ioctl, region, off, "ioctl", detail);
                return true;
            }
            in_len = DARWIN_TERMIOS_BYTES;
        }
        bool handled = false;
        int err = guest_vfs_ioctl(opts->vfs, proc, fd, req, in_buf, in_len,
                                  out_buf, &out_len, &handled);
        if (!handled) return false;
        if (!err && out_len && !guest_copyout(child, opts, dyld, arg, out_buf, out_len))
            err = DARWIN_EFAULT;
        ++counts->ioctl;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "fd=%d req=%#x out=%zu err=%d", fd, req, out_len, err);
        log_trap_action(counts->ioctl, region, off, "ioctl", detail);
        return true;
    }
    case 5:
    case 398:
    case 463:
    case 464: {
        if (!opts->vfs) return false;
        bool is_at = (call.num == 463 || call.num == 464);
        int dirfd = is_at ? (int)(int32_t)call.args[0] : DARWIN_AT_FDCWD;
        uint64_t path_ptr = is_at ? call.args[1] : call.args[0];
        int oflags = (int)(uint32_t)(is_at ? call.args[2] : call.args[1]);
        char path[DARWIN_VFS_MAX_PATH + 1] = {0};
        int new_fd = -1;
        int err = guest_copy_cstr(child, opts, dyld, path_ptr, path, sizeof(path));
        if (!err && is_at) err = guest_vfs_join_at(opts->vfs, dirfd, path);
        if (!err) err = guest_vfs_open(opts->vfs, path, oflags, &new_fd);
        if (err == DARWIN_ENOENT) ++counts->vfs_miss;
        ++counts->vfs_open;
        if (err != DARWIN_EFAULT)
            vfs_path_log_record(&counts->vfs_log, "open", path, err);
        reply_bsd(child, r, err, err ? 0 : (uint64_t)new_fd, 0);
        snprintf(detail, sizeof(detail), "\"%.160s\" flags=%#x fd=%d err=%d",
                 err == DARWIN_EFAULT ? "<efault>" : path, oflags, new_fd, err);
        log_trap_action(counts->vfs_open, region, off, "open", detail);
        if (err == DARWIN_ENOENT && counts->vfs_open > 16 && counts->vfs_miss <= 32)
            printf("%s+%#" PRIx64 ": vfs miss open %s\n", region, off, detail);
        return true;
    }
    case 6:
    case 399: {
        if (!opts->vfs) return false;
        int fd = (int)(int32_t)call.args[0];
        int err = (fd >= 0 && fd <= 2) ? 0 : guest_vfs_close(opts->vfs, fd);
        ++counts->vfs_close;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "fd=%d err=%d", fd, err);
        log_trap_action(counts->vfs_close, region, off, "close", detail);
        return true;
    }
    case 20:
        ++counts->getpid;
        reply_bsd(child, r, 0, fixture_pid, 0);
        snprintf(detail, sizeof(detail), "pid=%u", fixture_pid);
        log_trap_action(counts->getpid, region, off, "getpid", detail);
        return true;
    case 24:
        ++counts->getuid;
        reply_bsd(child, r, 0, 0, 0);
        log_trap_action(counts->getuid, region, off, "getuid", "uid=0");
        return true;
    case 25:
        ++counts->geteuid;
        reply_bsd(child, r, 0, 0, 0);
        log_trap_action(counts->geteuid, region, off, "geteuid", "euid=0");
        return true;
    case 33:
    case 466: {
        if (!opts->vfs) return false;
        bool is_at = (call.num == 466);
        int dirfd = is_at ? (int)(int32_t)call.args[0] : DARWIN_AT_FDCWD;
        uint64_t path_ptr = is_at ? call.args[1] : call.args[0];
        int amode = (int)(uint32_t)(is_at ? call.args[2] : call.args[1]);
        char path[DARWIN_VFS_MAX_PATH + 1] = {0}, resolved[DARWIN_VFS_MAX_PATH + 1] = {0};
        uint8_t st[STAT_BYTES] = {0};
        int err = guest_copy_cstr(child, opts, dyld, path_ptr, path, sizeof(path));
        if (!err && is_at) err = guest_vfs_join_at(opts->vfs, dirfd, path);
        if (!err) err = guest_vfs_resolve(opts->vfs, path, true, resolved, st);
        if (!err && (amode & 2)) {
            enum guest_fd_kind dk = guest_vfs_dev_kind(resolved);
            if (dk != GFD_DEV_NULL && dk != GFD_DEV_ZERO && dk != GFD_DEV_CONSOLE)
                err = DARWIN_EROFS;
        }
        if (!err && (amode & 1)) {
            uint16_t mode = vfs_u16(st + 4);
            if ((mode & 0170000) != 0040000 && !(mode & 0111))
                err = DARWIN_EACCES;
        }
        if (err == DARWIN_ENOENT) ++counts->vfs_miss;
        ++counts->vfs_stat;
        if (err != DARWIN_EFAULT)
            vfs_path_log_record(&counts->vfs_log, "access", path, err);
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "\"%.160s\" mode=%#x err=%d",
                 err == DARWIN_EFAULT ? "<efault>" : path, amode, err);
        log_trap_action(counts->vfs_stat, region, off, "access", detail);
        if (err == DARWIN_ENOENT && counts->vfs_stat > 16 && counts->vfs_miss <= 32)
            printf("%s+%#" PRIx64 ": vfs miss access %s\n", region, off, detail);
        return true;
    }
    case 39: {
        unsigned ppid = guest_effective_ppid(fixture_pid);
        ++counts->getppid;
        reply_bsd(child, r, 0, ppid, 0);
        snprintf(detail, sizeof(detail), "ppid=%u", ppid);
        log_trap_action(counts->getppid, region, off, "getppid", detail);
        return true;
    }
    case 43:
        ++counts->getegid;
        reply_bsd(child, r, 0, 0, 0);
        log_trap_action(counts->getegid, region, off, "getegid", "egid=0");
        return true;
    case 46: {
        int signum = (int)(int32_t)call.args[0];
        uint64_t nsa_ptr = call.args[1], osa_ptr = call.args[2];
        uint8_t nsa[24] = {0}, osa[16] = {0};
        int err = 0;
        if (nsa_ptr && !guest_copyin(child, opts, dyld, nsa_ptr, nsa, sizeof(nsa)))
            err = DARWIN_EFAULT;
        if (!err)
            err = guest_sigaction_apply(proc, signum, nsa_ptr != 0, nsa, osa_ptr != 0, osa);
        if (!err && osa_ptr && !guest_copyout(child, opts, dyld, osa_ptr, osa, sizeof(osa)))
            err = DARWIN_EFAULT;
        ++counts->sigaction;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "sig=%d has_new=%d err=%d",
                 signum, nsa_ptr != 0, err);
        log_trap_action(counts->sigaction, region, off, "sigaction", detail);
        return true;
    }
    case 47:
        ++counts->getgid;
        reply_bsd(child, r, 0, 0, 0);
        log_trap_action(counts->getgid, region, off, "getgid", "gid=0");
        return true;
    case 60: {
        uint32_t old_mask = proc->umask;
        proc->umask = (uint32_t)call.args[0] & 0777u;
        ++counts->misc_bsd;
        reply_bsd(child, r, 0, old_mask, 0);
        snprintf(detail, sizeof(detail), "old=%#o new=%#o", old_mask, proc->umask);
        log_trap_action(counts->misc_bsd, region, off, "umask", detail);
        return true;
    }
    case 79: {
        uint32_t sz = (uint32_t)call.args[0];
        uint64_t dst = call.args[1];
        int err = 0;
        if (sz) {
            if (sz < proc->ngroups)
                err = DARWIN_EINVAL;
            else if (!guest_copyout(child, opts, dyld, dst, proc->groups,
                                    proc->ngroups * sizeof(uint32_t)))
                err = DARWIN_EFAULT;
        }
        ++counts->misc_bsd;
        reply_bsd(child, r, err, err ? 0 : proc->ngroups, 0);
        snprintf(detail, sizeof(detail), "size=%u ngroups=%u err=%d", sz, proc->ngroups, err);
        log_trap_action(counts->misc_bsd, region, off, "getgroups", detail);
        return true;
    }
    case 80: {
        uint32_t sz = (uint32_t)call.args[0];
        uint64_t src = call.args[1];
        int err = 0;
        if (sz > DARWIN_MAX_GROUPS) {
            err = DARWIN_EINVAL;
        } else if (sz) {
            uint32_t tmp[DARWIN_MAX_GROUPS] = {0};
            if (!guest_copyin(child, opts, dyld, src, tmp, sz * sizeof(uint32_t)))
                err = DARWIN_EFAULT;
            else {
                memcpy(proc->groups, tmp, sz * sizeof(uint32_t));
                proc->ngroups = sz;
            }
        } else {
            proc->ngroups = 0;
        }
        ++counts->misc_bsd;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "size=%u err=%d", sz, err);
        log_trap_action(counts->misc_bsd, region, off, "setgroups", detail);
        return true;
    }
    case 82: {
        uint32_t pid = (uint32_t)call.args[0];
        uint32_t pgid = (uint32_t)call.args[1];
        int err = 0;
        if (pid != 0 && pid != fixture_pid)
            err = DARWIN_ESRCH;
        else
            proc->pgid = pgid ? pgid : fixture_pid;
        ++counts->misc_bsd;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "pid=%u pgid=%u err=%d", pid, proc->pgid, err);
        log_trap_action(counts->misc_bsd, region, off, "setpgid", detail);
        return true;
    }
    case 89: {
        uint64_t lim = proc->rlimits[DARWIN_RLIMIT_NOFILE].rlim_cur;
        if (lim > INT32_MAX) lim = INT32_MAX;
        ++counts->rlimit;
        reply_bsd(child, r, 0, lim, 0);
        snprintf(detail, sizeof(detail), "dtablesize=%" PRIu64, lim);
        log_trap_action(counts->rlimit, region, off, "getdtablesize", detail);
        return true;
    }
    case 90: {
        if (!opts->vfs) return false;
        int oldfd = (int)(int32_t)call.args[0];
        int newfd = (int)(int32_t)call.args[1];
        int err = guest_vfs_dup2(opts->vfs, oldfd, newfd);
        ++counts->vfs_fcntl;
        reply_bsd(child, r, err, err ? 0 : (uint64_t)newfd, 0);
        snprintf(detail, sizeof(detail), "old=%d new=%d err=%d", oldfd, newfd, err);
        log_trap_action(counts->vfs_fcntl, region, off, "dup2", detail);
        return true;
    }
    case 121:
    case 412: {
        int fd = (int)(int32_t)call.args[0];
        uint64_t iov_ptr = call.args[1];
        int32_t iovcnt = (int32_t)call.args[2];
        if (iovcnt < 0 || iovcnt > 16) {
            reply_bsd(child, r, DARWIN_EINVAL, 0, 0);
            return true;
        }
        struct guest_fd *g = opts->vfs ? guest_vfs_get_fd(opts->vfs, fd) : NULL;
        bool is_console = (g && g->kind == GFD_DEV_CONSOLE) || (!g && (fd == 1 || fd == 2));
        bool is_sink = (g && (g->kind == GFD_DEV_NULL || g->kind == GFD_DEV_ZERO));
        if (!is_console && !is_sink) {
            reply_bsd(child, r, g ? DARWIN_EROFS : DARWIN_EBADF, 0, 0);
            return true;
        }
        uint8_t combined[1024] = {0};
        size_t combined_len = 0;
        uint64_t total = 0;
        int err = 0;
        for (int32_t i = 0; i < iovcnt; ++i) {
            uint8_t iov[16] = {0};
            if (!guest_copyin(child, opts, dyld, iov_ptr + (uint64_t)i * 16u, iov, sizeof(iov))) {
                err = DARWIN_EFAULT;
                break;
            }
            uint64_t base = proc_get_u64(iov + 0);
            uint64_t len = proc_get_u64(iov + 8);
            if (len > 4096 || total + len > 4096) {
                err = DARWIN_EINVAL;
                break;
            }
            if (is_console && len && combined_len < sizeof(combined)) {
                size_t take = len < sizeof(combined) - combined_len
                                  ? (size_t)len : sizeof(combined) - combined_len;
                if (!guest_copyin(child, opts, dyld, base, combined + combined_len, take)) {
                    err = DARWIN_EFAULT;
                    break;
                }
                combined_len += take;
            }
            total += len;
        }
        if (!err && is_console && combined_len) {
            guest_console_emit(fd, combined, combined_len);
            if (total > combined_len) {
                printf("  ... (+%" PRIu64 " console bytes)\n", total - combined_len);
                fflush(stdout);
            }
        }
        reply_bsd(child, r, err, err ? 0 : total, 0);
        return true;
    }
    case 117: {
        int32_t who = (int32_t)call.args[0];
        uint64_t dst = call.args[1];
        int err = 0;
        if (who != DARWIN_RUSAGE_SELF && who != DARWIN_RUSAGE_CHILDREN) {
            err = DARWIN_EINVAL;
        } else {
            uint8_t ru[DARWIN_RUSAGE_BYTES] = {0};
            if (!guest_copyout(child, opts, dyld, dst, ru, sizeof(ru)))
                err = DARWIN_EFAULT;
        }
        ++counts->misc_bsd;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "who=%d err=%d", who, err);
        log_trap_action(counts->misc_bsd, region, off, "getrusage", detail);
        return true;
    }
    case 142: {
        uint64_t dst = call.args[0];
        int err = guest_copyout(child, opts, dyld, dst, g_darwin_host_uuid,
                                sizeof(g_darwin_host_uuid)) ? 0 : DARWIN_EFAULT;
        ++counts->misc_bsd;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "err=%d", err);
        log_trap_action(counts->misc_bsd, region, off, "gethostuuid", detail);
        return true;
    }
    case 147:
        proc->pgid = fixture_pid;
        proc->sid = fixture_pid;
        ++counts->misc_bsd;
        reply_bsd(child, r, 0, proc->sid, 0);
        snprintf(detail, sizeof(detail), "sid=%u", proc->sid);
        log_trap_action(counts->misc_bsd, region, off, "setsid", detail);
        return true;
    case 194: {
        uint32_t which = (uint32_t)call.args[0];
        uint64_t dst = call.args[1];
        struct darwin_rlimit lim = {0, 0};
        int err = guest_rlimit_get(proc, which, &lim);
        if (!err && !guest_copyout(child, opts, dyld, dst, &lim, sizeof(lim)))
            err = DARWIN_EFAULT;
        ++counts->rlimit;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "which=%#x cur=%" PRIu64 " max=%" PRIu64 " err=%d",
                 which, lim.rlim_cur, lim.rlim_max, err);
        log_trap_action(counts->rlimit, region, off, "getrlimit", detail);
        return true;
    }
    case 195: {
        uint32_t which = (uint32_t)call.args[0];
        uint64_t src = call.args[1];
        struct darwin_rlimit lim = {0, 0};
        int err = guest_copyin(child, opts, dyld, src, &lim, sizeof(lim))
                      ? guest_rlimit_set(proc, which, &lim)
                      : DARWIN_EFAULT;
        ++counts->rlimit;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "which=%#x cur=%" PRIu64 " max=%" PRIu64 " err=%d",
                 which, lim.rlim_cur, lim.rlim_max, err);
        log_trap_action(counts->rlimit, region, off, "setrlimit", detail);
        return true;
    }
    case 310: {
        uint32_t pid = (uint32_t)call.args[0];
        int err = (pid == 0 || pid == fixture_pid) ? 0 : DARWIN_ESRCH;
        ++counts->misc_bsd;
        reply_bsd(child, r, err, err ? 0 : proc->sid, 0);
        snprintf(detail, sizeof(detail), "pid=%u sid=%u err=%d", pid, proc->sid, err);
        log_trap_action(counts->misc_bsd, region, off, "getsid", detail);
        return true;
    }
    case 336: {
        int32_t callnum = (int32_t)call.args[0];
        uint32_t pid = (uint32_t)call.args[1];
        int32_t flavor = (int32_t)call.args[2];
        uint64_t buf_ptr = call.args[4];
        uint32_t buf_size = (uint32_t)call.args[5];
        if (callnum != DARWIN_PROC_INFO_CALL_PIDINFO) return false;
        if (pid != 0 && pid != fixture_pid) {
            ++counts->proc_info;
            reply_bsd(child, r, DARWIN_ESRCH, 0, 0);
            snprintf(detail, sizeof(detail), "pid=%u flavor=%d ESRCH", pid, flavor);
            log_trap_action(counts->proc_info, region, off, "proc_info", detail);
            return true;
        }
        const char *exec_path = (opts->target && opts->target->path)
                                    ? opts->target->path : "/sbin/launchd";
        int err = 0;
        uint64_t rv = 0;
        if (flavor == DARWIN_PROC_PIDTBSDINFO) {
            if (buf_size < DARWIN_PROC_BSDINFO_BYTES) {
                err = DARWIN_ENOMEM;
            } else {
                uint8_t info[DARWIN_PROC_BSDINFO_BYTES];
                guest_proc_pack_bsdinfo(proc, fixture_pid, guest_effective_ppid(fixture_pid),
                                        exec_path, guest_vfs_open_count(opts->vfs), info);
                if (!guest_copyout(child, opts, dyld, buf_ptr, info, sizeof(info)))
                    err = DARWIN_EFAULT;
                else
                    rv = sizeof(info);
            }
        } else if (flavor == DARWIN_PROC_PIDTASKINFO) {
            if (buf_size < DARWIN_PROC_TASKINFO_BYTES) {
                err = DARWIN_ENOMEM;
            } else {
                uint8_t info[DARWIN_PROC_TASKINFO_BYTES];
                uint64_t vm_sz = opts->vm ? (uint64_t)(opts->vm->end - opts->vm->base) : 0;
                guest_proc_pack_taskinfo(vm_sz, vm_sz, counts->mach_msg, counts->total, info);
                if (!guest_copyout(child, opts, dyld, buf_ptr, info, sizeof(info)))
                    err = DARWIN_EFAULT;
                else
                    rv = sizeof(info);
            }
        } else if (flavor == DARWIN_PROC_PIDPATHINFO) {
            size_t plen = strlen(exec_path);
            if (buf_size < plen + 1)
                err = DARWIN_ENOMEM;
            else if (!guest_copyout(child, opts, dyld, buf_ptr, exec_path, plen + 1))
                err = DARWIN_EFAULT;
            else
                rv = (uint64_t)plen;
        } else if (flavor == DARWIN_PROC_PIDREGIONPATHINFO2) {
            err = DARWIN_EINVAL;
        } else {
            return false;
        }
        ++counts->proc_info;
        reply_bsd(child, r, err, rv, 0);
        snprintf(detail, sizeof(detail), "pid=%u flavor=%d rv=%" PRIu64 " err=%d",
                 fixture_pid, flavor, rv, err);
        log_trap_action(counts->proc_info, region, off, "proc_info", detail);
        return true;
    }
    case 58: {
        if (!opts->vfs) return false;
        uint64_t path_ptr = call.args[0], buf_ptr = call.args[1], bufsiz = call.args[2];
        char path[DARWIN_VFS_MAX_PATH + 1] = {0}, resolved[DARWIN_VFS_MAX_PATH + 1] = {0};
        char target[DARWIN_VFS_MAX_PATH + 1] = {0};
        uint8_t st[STAT_BYTES] = {0};
        size_t tlen = 0, copy_n = 0;
        int err = guest_copy_cstr(child, opts, dyld, path_ptr, path, sizeof(path));
        if (!err) err = guest_vfs_resolve(opts->vfs, path, false, resolved, st);
        if (!err && (vfs_u16(st + 4) & 0170000) != 0120000) err = DARWIN_EINVAL;
        if (!err) err = guest_vfs_readlink_raw(opts->vfs, resolved, target, &tlen);
        if (!err) {
            copy_n = tlen < (size_t)bufsiz ? tlen : (size_t)bufsiz;
            if (copy_n && !guest_copyout(child, opts, dyld, buf_ptr, target, copy_n))
                err = DARWIN_EFAULT;
        }
        if (err == DARWIN_ENOENT) ++counts->vfs_miss;
        ++counts->vfs_stat;
        if (err != DARWIN_EFAULT)
            vfs_path_log_record(&counts->vfs_log, "readlink", path, err);
        reply_bsd(child, r, err, err ? 0 : (uint64_t)copy_n, 0);
        snprintf(detail, sizeof(detail), "\"%.160s\" len=%zu err=%d",
                 err == DARWIN_EFAULT ? "<efault>" : path, copy_n, err);
        log_trap_action(counts->vfs_stat, region, off, "readlink", detail);
        return true;
    }
    case 92:
    case 406: {
        if (!opts->vfs) return false;
        int fd = (int)(int32_t)call.args[0];
        int cmd = (int)(int32_t)call.args[1];
        uint64_t arg = call.args[2];
        uint64_t rv = 0;
        char path_out[DARWIN_VFS_MAX_PATH + 1];
        bool is_path = false;
        int err = guest_vfs_fcntl(opts->vfs, fd, cmd, arg, &rv, path_out, &is_path);
        if (!err && is_path) {
            if (!guest_copyout(child, opts, dyld, arg, path_out, strlen(path_out) + 1))
                err = DARWIN_EFAULT;
        }
        ++counts->vfs_fcntl;
        reply_bsd(child, r, err, err ? 0 : rv, 0);
        snprintf(detail, sizeof(detail), "fd=%d cmd=%d rv=%" PRIu64 " err=%d", fd, cmd, rv, err);
        log_trap_action(counts->vfs_fcntl, region, off, "fcntl", detail);
        return true;
    }
    case 199: {
        if (!opts->vfs) return false;
        int fd = (int)(int32_t)call.args[0];
        int64_t seek_off = (int64_t)call.args[1];
        int whence = (int)(int32_t)call.args[2];
        int64_t next = 0;
        int err = guest_vfs_lseek(guest_vfs_get_fd(opts->vfs, fd), seek_off, whence, &next);
        ++counts->vfs_read;
        reply_bsd(child, r, err, err ? 0 : (uint64_t)next, 0);
        snprintf(detail, sizeof(detail), "fd=%d off=%" PRId64 " whence=%d pos=%" PRId64 " err=%d",
                 fd, seek_off, whence, next, err);
        log_trap_action(counts->vfs_read, region, off, "lseek", detail);
        return true;
    }
    case 220: {
        if (!opts->vfs) return false;
        uint64_t path_ptr = call.args[0], al_ptr = call.args[1];
        uint64_t buf_ptr = call.args[2], buf_size = call.args[3];
        uint64_t options = call.args[4];
        char path[DARWIN_VFS_MAX_PATH + 1] = {0}, resolved[DARWIN_VFS_MAX_PATH + 1] = {0};
        uint8_t st[STAT_BYTES] = {0}, al[24] = {0}, abuf[2048] = {0};
        size_t alen = 0;
        int err = guest_copy_cstr(child, opts, dyld, path_ptr, path, sizeof(path));
        if (!err && !guest_copyin(child, opts, dyld, al_ptr, al, sizeof(al)))
            err = DARWIN_EFAULT;
        if (!err)
            err = guest_vfs_resolve(opts->vfs, path, !(options & DARWIN_FSOPT_NOFOLLOW), resolved, st);
        if (!err) {
            size_t cap = buf_size < sizeof(abuf) ? (size_t)buf_size : sizeof(abuf);
            err = guest_vfs_pack_attrlist(resolved, st, al, abuf, cap, &alen);
        }
        if (!err && alen && !guest_copyout(child, opts, dyld, buf_ptr, abuf, alen))
            err = DARWIN_EFAULT;
        if (err == DARWIN_ENOENT) ++counts->vfs_miss;
        ++counts->vfs_attr;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "\"%.120s\" cmn=%#x vol=%#x dir=%#x file=%#x err=%d",
                 err == DARWIN_EFAULT ? "<efault>" : path,
                 vfs_u32(al + 4), vfs_u32(al + 8), vfs_u32(al + 12), vfs_u32(al + 16), err);
        log_trap_action(counts->vfs_attr, region, off, "getattrlist", detail);
        return true;
    }
    case 338:
    case 340:
    case 469: {
        if (!opts->vfs) return false;
        bool is_at = (call.num == 469);
        bool follow = (call.num == 338);
        int dirfd = is_at ? (int)(int32_t)call.args[0] : DARWIN_AT_FDCWD;
        uint64_t path_ptr = is_at ? call.args[1] : call.args[0];
        uint64_t dst = is_at ? call.args[2] : call.args[1];
        if (is_at) follow = !(call.args[3] & DARWIN_AT_SYMLINK_NOFOLLOW);
        char path[DARWIN_VFS_MAX_PATH + 1] = {0}, resolved[DARWIN_VFS_MAX_PATH + 1] = {0};
        uint8_t st[STAT_BYTES] = {0};
        int err = guest_copy_cstr(child, opts, dyld, path_ptr, path, sizeof(path));
        if (!err && is_at) err = guest_vfs_join_at(opts->vfs, dirfd, path);
        if (!err) err = guest_vfs_resolve(opts->vfs, path, follow, resolved, st);
        if (!err && !guest_copyout(child, opts, dyld, dst, st, STAT_BYTES))
            err = DARWIN_EFAULT;
        if (err == DARWIN_ENOENT) ++counts->vfs_miss;
        ++counts->vfs_stat;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "\"%.160s\" mode=%#o err=%d",
                 err == DARWIN_EFAULT ? "<efault>" : path,
                 err ? 0u : (unsigned)vfs_u16(st + 4), err);
        const char *sname = call.num == 340 ? "lstat64" : (is_at ? "fstatat64" : "stat64");
        if (err != DARWIN_EFAULT)
            vfs_path_log_record(&counts->vfs_log, sname, path, err);
        log_trap_action(counts->vfs_stat, region, off, sname, detail);
        if (err == DARWIN_ENOENT && counts->vfs_stat > 16 && counts->vfs_miss <= 32)
            printf("%s+%#" PRIx64 ": vfs miss %s %s\n", region, off, sname, detail);
        return true;
    }
    case 339: {
        if (!opts->vfs) return false;
        int fd = (int)(int32_t)call.args[0];
        uint64_t dst = call.args[1];
        uint8_t st[STAT_BYTES];
        int err = 0;
        if (fd >= 0 && fd <= 2) {
            const struct synth_vfs_entry *c = guest_vfs_find_synth("/dev/console");
            guest_vfs_pack_synth_stat(c, st);
        } else {
            struct guest_fd *g = guest_vfs_get_fd(opts->vfs, fd);
            if (!g) err = DARWIN_EBADF;
            else memcpy(st, g->stat, STAT_BYTES);
        }
        if (!err && !guest_copyout(child, opts, dyld, dst, st, STAT_BYTES))
            err = DARWIN_EFAULT;
        ++counts->vfs_stat;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "fd=%d err=%d", fd, err);
        log_trap_action(counts->vfs_stat, region, off, "fstat64", detail);
        return true;
    }
    case 344: {
        if (!opts->vfs) return false;
        int fd = (int)(int32_t)call.args[0];
        uint64_t dst = call.args[1], nbytes = call.args[2], basep = call.args[3];
        struct guest_fd *g = guest_vfs_get_fd(opts->vfs, fd);
        uint8_t dbuf[8192];
        size_t cap = nbytes < sizeof(dbuf) ? (size_t)nbytes : sizeof(dbuf);
        size_t out_bytes = 0;
        uint64_t base_val = 0;
        int err = guest_vfs_getdirentries64(opts->vfs, g, dbuf, cap, &out_bytes, &base_val);
        if (!err && out_bytes && !guest_copyout(child, opts, dyld, dst, dbuf, out_bytes))
            err = DARWIN_EFAULT;
        if (!err && basep && !guest_copyout(child, opts, dyld, basep, &base_val, sizeof(base_val)))
            err = DARWIN_EFAULT;
        ++counts->vfs_dir;
        reply_bsd(child, r, err, err ? 0 : (uint64_t)out_bytes, 0);
        snprintf(detail, sizeof(detail), "fd=%d bytes=%zu err=%d", fd, out_bytes, err);
        log_trap_action(counts->vfs_dir, region, off, "getdirentries64", detail);
        return true;
    }
    case 345: {
        if (!opts->vfs) return false;
        uint64_t path_ptr = call.args[0], dst = call.args[1];
        char path[DARWIN_VFS_MAX_PATH + 1] = {0}, resolved[DARWIN_VFS_MAX_PATH + 1] = {0};
        uint8_t st[STAT_BYTES] = {0};
        int err = guest_copy_cstr(child, opts, dyld, path_ptr, path, sizeof(path));
        if (!err) err = guest_vfs_resolve(opts->vfs, path, true, resolved, st);
        if (!err) {
            uint8_t sfs[DARWIN_STATFS64_BYTES];
            guest_vfs_pack_statfs64(sfs);
            if (!guest_copyout(child, opts, dyld, dst, sfs, sizeof(sfs)))
                err = DARWIN_EFAULT;
        }
        if (err == DARWIN_ENOENT) ++counts->vfs_miss;
        ++counts->statfs;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "\"%.160s\" err=%d",
                 err == DARWIN_EFAULT ? "<efault>" : path, err);
        log_trap_action(counts->statfs, region, off, "statfs64", detail);
        return true;
    }
    case 346: {
        if (!opts->vfs) return false;
        int fd = (int)(int32_t)call.args[0];
        uint64_t dst = call.args[1];
        int err = ((fd >= 0 && fd <= 2) || guest_vfs_get_fd(opts->vfs, fd)) ? 0 : DARWIN_EBADF;
        if (!err) {
            uint8_t sfs[DARWIN_STATFS64_BYTES];
            guest_vfs_pack_statfs64(sfs);
            if (!guest_copyout(child, opts, dyld, dst, sfs, sizeof(sfs)))
                err = DARWIN_EFAULT;
        }
        ++counts->statfs;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "fd=%d err=%d", fd, err);
        log_trap_action(counts->statfs, region, off, "fstatfs64", detail);
        return true;
    }
    case 347: {
        uint64_t dst = call.args[0];
        int32_t bufsize = (int32_t)call.args[1];
        int err = 0;
        uint64_t rv = 1;
        if (dst) {
            if (bufsize < 0) {
                err = DARWIN_EINVAL;
            } else if ((uint32_t)bufsize < DARWIN_STATFS64_BYTES) {
                rv = 0;
            } else {
                uint8_t sfs[DARWIN_STATFS64_BYTES];
                guest_vfs_pack_statfs64(sfs);
                if (!guest_copyout(child, opts, dyld, dst, sfs, sizeof(sfs)))
                    err = DARWIN_EFAULT;
            }
        }
        ++counts->statfs;
        reply_bsd(child, r, err, err ? 0 : rv, 0);
        snprintf(detail, sizeof(detail), "bufsize=%d rv=%" PRIu64 " err=%d", bufsize, rv, err);
        log_trap_action(counts->statfs, region, off, "getfsstat64", detail);
        return true;
    }
    case 362:
    case 443: {
        if (!opts->vfs) return false;
        int kq_fd = -1;
        int err = guest_vfs_alloc_kqueue(opts->vfs, &kq_fd);
        ++counts->kqueue;
        reply_bsd(child, r, err, err ? 0 : (uint64_t)kq_fd, 0);
        snprintf(detail, sizeof(detail), "%s fd=%d err=%d",
                 call.num == 443 ? "guarded_kqueue_np" : "kqueue", kq_fd, err);
        log_trap_action(counts->kqueue, region, off, "kqueue", detail);
        return true;
    }
    case 367:
        proc->workq_opened = true;
        ++counts->misc_bsd;
        reply_bsd(child, r, 0, 0, 0);
        log_trap_action(counts->misc_bsd, region, off, "workq_open", "opened=1");
        return true;
    case 381: {
        uint64_t policy_ptr = call.args[0];
        int32_t op = (int32_t)call.args[1];
        uint64_t arg_ptr = call.args[2];
        char policy[64] = {0};
        int err = guest_copy_cstr(child, opts, dyld, policy_ptr, policy, sizeof(policy));
        uint8_t arg_peek[32] = {0};
        bool peek_ok = !err && arg_ptr &&
                       guest_copyin(child, opts, dyld, arg_ptr, arg_peek, sizeof(arg_peek));
        if (!err && !guest_mac_syscall_policy_known(policy))
            err = DARWIN_ENOSYS;
        ++counts->mac_syscall;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "policy=\"%.40s\" call=%d arg=%#" PRIx64 " err=%d",
                 err == DARWIN_EFAULT ? "<efault>" : policy, op, arg_ptr, err);
        log_trap_action(counts->mac_syscall, region, off, "__mac_syscall", detail);
        if (peek_ok && counts->mac_syscall <= 16) {
            printf("  __mac_syscall arg[0..31]:");
            for (unsigned i = 0; i < sizeof(arg_peek); ++i)
                printf(" %02x", arg_peek[i]);
            putchar('\n');
        }
        return true;
    }
    case 428:
        if (!proc->audit_session_port)
            proc->audit_session_port = allocate_port(ports);
        ++counts->misc_bsd;
        reply_bsd(child, r, 0, proc->audit_session_port, 0);
        snprintf(detail, sizeof(detail), "port=%u", proc->audit_session_port);
        log_trap_action(counts->misc_bsd, region, off, "audit_session_self", detail);
        return true;
    case 439: {
        int32_t selector = (int32_t)call.args[0];
        uint64_t val_ptr = call.args[1], sz_ptr = call.args[2];
        int err = 0;
        uint64_t sz = 0;
        if (selector != DARWIN_KAS_INFO_KERNEL_TEXT_SLIDE) {
            err = DARWIN_ENOTSUP;
        } else if (!guest_copyin(child, opts, dyld, sz_ptr, &sz, sizeof(sz))) {
            err = DARWIN_EFAULT;
        } else if (sz < sizeof(uint64_t)) {
            err = DARWIN_EINVAL;
        } else {
            uint64_t slide = 0, out_sz = sizeof(uint64_t);
            if (!guest_copyout(child, opts, dyld, val_ptr, &slide, sizeof(slide)) ||
                !guest_copyout(child, opts, dyld, sz_ptr, &out_sz, sizeof(out_sz)))
                err = DARWIN_EFAULT;
        }
        ++counts->misc_bsd;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "sel=%d slide=0 err=%d", selector, err);
        log_trap_action(counts->misc_bsd, region, off, "kas_info", detail);
        return true;
    }
    case 440: {
        uint32_t cmd = (uint32_t)call.args[0];
        uint32_t pid = (uint32_t)call.args[1];
        uint32_t flags = (uint32_t)call.args[2];
        int err = 0;
        if (!guest_memorystatus_is_set_cmd(cmd))
            err = DARWIN_ENOTSUP;
        else if (pid != 0 && pid != fixture_pid)
            err = DARWIN_ESRCH;
        ++counts->misc_bsd;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "cmd=%u pid=%u flags=%#x err=%d",
                 cmd, pid, flags, err);
        log_trap_action(counts->misc_bsd, region, off, "memorystatus_control", detail);
        return true;
    }
    case 48: {
        int how = (int)(uint32_t)call.args[0];
        uint64_t mask_ptr = call.args[1], omask_ptr = call.args[2];
        uint32_t new_mask = 0, old_mask = 0;
        int err = 0;
        if (mask_ptr && !guest_copyin(child, opts, dyld, mask_ptr, &new_mask, sizeof(new_mask)))
            err = DARWIN_EFAULT;
        if (!err)
            err = guest_sigprocmask_apply(&thread->sigmask, how, mask_ptr != 0,
                                          new_mask, &old_mask);
        if (!err && omask_ptr &&
            !guest_copyout(child, opts, dyld, omask_ptr, &old_mask, sizeof(old_mask)))
            err = DARWIN_EFAULT;
        reply_bsd(child, r, err, 0, 0);
        ++counts->sigprocmask;
        snprintf(detail, sizeof(detail), "how=%d old=%#x new=%#x err=%d",
                 how, old_mask, thread->sigmask, err);
        log_trap_action(counts->sigprocmask, region, off, "sigprocmask", detail);
        return true;
    }
    case 73: {
        uint64_t addr = call.args[0], len = call.args[1];
        if (!opts->vm || !opts->vm->base) return false;
        int kr = guest_vm_deallocate(opts->vm, addr, len);
        int err = guest_vm_errno_from_kr(kr);
        reply_bsd(child, r, err, 0, 0);
        ++counts->vm_dealloc;
        snprintf(detail, sizeof(detail), "addr=%#" PRIx64 " len=%#" PRIx64 " err=%d",
                 addr, len, err);
        log_trap_action(counts->vm_dealloc, region, off, "munmap", detail);
        return true;
    }
    case 74: {
        uint64_t addr = call.args[0], len = call.args[1];
        int prot = (int)(uint32_t)call.args[2];
        if (!opts->vm || !opts->vm->base) return false;
        int kr = guest_vm_protect(opts->vm, addr, len, false, prot);
        int err = guest_vm_errno_from_kr(kr);
        reply_bsd(child, r, err, 0, 0);
        ++counts->mprotect_anon;
        snprintf(detail, sizeof(detail), "addr=%#" PRIx64 " len=%#" PRIx64 " prot=%#x err=%d",
                 addr, len, prot, err);
        log_trap_action(counts->mprotect_anon, region, off, "mprotect", detail);
        return true;
    }
    case 75: {
        uint64_t addr = call.args[0], len = call.args[1];
        uint32_t advice = (uint32_t)call.args[2];
        if (advice <= 9 && opts->vm && guest_vm_range_ok(opts->vm, addr, (size_t)len, false)) {
            reply_bsd(child, r, 0, 0, 0);
            ++counts->madvise;
            snprintf(detail, sizeof(detail), "addr=%#" PRIx64 " len=%#" PRIx64 " advice=%u",
                     addr, len, advice);
            log_trap_action(counts->madvise, region, off, "madvise", detail);
            return true;
        }
        return false;
    }
    case 197: {
        uint64_t addr = call.args[0], len = call.args[1];
        int prot = (int)(uint32_t)call.args[2];
        uint32_t flags = (uint32_t)call.args[3];
        int32_t fd = (int32_t)(uint32_t)call.args[4];
        uint64_t pos = call.args[5];
        if (!(flags & DARWIN_MAP_ANON) || !(flags & DARWIN_MAP_PRIVATE) ||
            (flags & DARWIN_MAP_SHARED) || pos != 0)
            return false;
        if (!opts->vm || !opts->vm->base) return false;
        uint32_t vm_flags = (flags & DARWIN_MAP_FIXED) ? DARWIN_VM_FLAGS_FIXED
                                                       : DARWIN_VM_FLAGS_ANYWHERE;
        if (fd != -1) {
            if ((uint32_t)fd & UINT32_C(0x00ffffff)) return false;
            vm_flags |= (uint32_t)fd & UINT32_C(0xff000000);
        }
        int err = 0;
        if (!len) {
            err = DARWIN_EINVAL;
        } else {
            int kr = guest_vm_map(opts->vm, &addr, len, 0, vm_flags, prot,
                                  guest_zero_child, &child);
            err = guest_vm_errno_from_kr(kr);
        }
        reply_bsd(child, r, err, err ? 0 : addr, 0);
        ++counts->mmap_anon;
        snprintf(detail, sizeof(detail),
                 "addr=%#" PRIx64 " len=%#" PRIx64 " prot=%#x flags=%#x fd=%d err=%d",
                 addr, len, prot, flags, fd, err);
        log_trap_action(counts->mmap_anon, region, off, "mmap", detail);
        return true;
    }
    case 116: {
        uint64_t tp = call.args[0], tzp = call.args[1];
        struct timespec now;
        int err = clock_gettime(CLOCK_REALTIME, &now) ? DARWIN_EIO : 0;
        if (!err && tp) {
            struct { int64_t sec; int32_t usec; int32_t pad; } tv = {
                .sec = (int64_t)now.tv_sec,
                .usec = (int32_t)(now.tv_nsec / 1000),
                .pad = 0,
            };
            if (!guest_copyout(child, opts, dyld, tp, &tv, sizeof(tv))) err = DARWIN_EFAULT;
        }
        if (!err && tzp) {
            int32_t tz[2] = {0, 0};
            if (!guest_copyout(child, opts, dyld, tzp, tz, sizeof(tz))) err = DARWIN_EFAULT;
        }
        reply_bsd(child, r, err, 0, 0);
        ++counts->gettimeofday;
        snprintf(detail, sizeof(detail), "err=%d", err);
        log_trap_action(counts->gettimeofday, region, off, "gettimeofday", detail);
        return true;
    }
    case 169:
    case 170: {
        int32_t pid = (int32_t)call.args[0];
        uint32_t ops = (uint32_t)call.args[1];
        uint64_t dst = call.args[2], size = call.args[3];
        if ((pid == 0 || pid == (int32_t)fixture_pid) && ops == CS_OPS_STATUS && size == 4) {
            uint32_t flags = CS_VALID | CS_SIGNED | CS_PLATFORM_BINARY;
            int err = guest_copyout(child, opts, dyld, dst, &flags, sizeof(flags))
                          ? 0 : DARWIN_EFAULT;
            reply_bsd(child, r, err, 0, 0);
            ++counts->csops;
            snprintf(detail, sizeof(detail), "%s CS_OPS_STATUS flags=%#x err=%d",
                     call.num == 170 ? "csops_audittoken" : "csops", flags, err);
            log_trap_action(counts->csops, region, off, "csops", detail);
            return true;
        }
        return false;
    }
    case 202: {
        uint64_t name_ptr = call.args[0], namelen_u64 = call.args[1];
        uint64_t oldp = call.args[2], oldlenp = call.args[3];
        uint64_t newp = call.args[4], newlen = call.args[5];
        int oid[SYSCTL_CTL_MAXNAME] = {0};
        if (!namelen_u64 || namelen_u64 > SYSCTL_CTL_MAXNAME) {
            reply_bsd(child, r, DARWIN_EINVAL, 0, 0);
            ++counts->sysctl;
            return true;
        }
        unsigned n = (unsigned)namelen_u64;
        if (!guest_copyin(child, opts, dyld, name_ptr, oid, n * sizeof(int))) {
            reply_bsd(child, r, DARWIN_EFAULT, 0, 0);
            ++counts->sysctl;
            return true;
        }
        int err = DARWIN_ENOENT;
        if (n >= 2 && oid[0] == 0 && oid[1] == 3) {
            char name[SYSCTL_MAX_NAME_LEN + 1] = {0};
            if (!newlen) {
                err = DARWIN_ENOENT;
                ++counts->sysctl_miss;
                snprintf(detail, sizeof(detail), "name2oid(\"\") ENOENT");
            } else if (newlen > SYSCTL_MAX_NAME_LEN ||
                       !guest_copyin(child, opts, dyld, newp, name, (size_t)newlen)) {
                err = DARWIN_EFAULT;
                snprintf(detail, sizeof(detail), "name2oid EFAULT");
            } else {
                const struct sysctl_entry *entry = sysctl_by_name(name, (size_t)newlen);
                if (entry) {
                    int out_oid[2] = {0, 0};
                    unsigned on = sysctl_encode_oid(entry, out_oid);
                    err = sysctl_write_bytes(child, opts, dyld, oldp, oldlenp,
                                             out_oid, on * sizeof(int));
                } else {
                    ++counts->sysctl_miss;
                }
                snprintf(detail, sizeof(detail), "name2oid(\"%.*s\") err=%d",
                         (int)newlen, name, err);
            }
        } else {
            const struct sysctl_entry *entry = sysctl_by_oid(oid, n);
            if (entry) {
                err = sysctl_reply_entry(child, opts, dyld, entry, oldp, oldlenp, newp);
                snprintf(detail, sizeof(detail), "oid=%d.%d (%s) err=%d",
                         oid[0], n > 1 ? oid[1] : 0, entry->name, err);
            } else {
                ++counts->sysctl_miss;
                snprintf(detail, sizeof(detail), "oid=%d.%d (n=%u) ENOENT",
                         oid[0], n > 1 ? oid[1] : 0, n);
            }
        }
        ++counts->sysctl;
        reply_bsd(child, r, err, 0, 0);
        log_trap_action(counts->sysctl, region, off, "sysctl", detail);
        return true;
    }
    case 274: {
        uint64_t name_ptr = call.args[0], namelen_u64 = call.args[1];
        uint64_t oldp = call.args[2], oldlenp = call.args[3], newp = call.args[4];
        char name[SYSCTL_MAX_NAME_LEN + 1] = {0};
        if (!namelen_u64) {
            ++counts->sysctl;
            ++counts->sysctl_miss;
            reply_bsd(child, r, DARWIN_ENOENT, 0, 0);
            log_trap_action(counts->sysctl, region, off, "sysctlbyname", "\"\" ENOENT");
            return true;
        }
        if (namelen_u64 > SYSCTL_MAX_NAME_LEN) {
            reply_bsd(child, r, DARWIN_EINVAL, 0, 0);
            ++counts->sysctl;
            return true;
        }
        if (!guest_copyin(child, opts, dyld, name_ptr, name, (size_t)namelen_u64)) {
            reply_bsd(child, r, DARWIN_EFAULT, 0, 0);
            ++counts->sysctl;
            return true;
        }
        const struct sysctl_entry *entry = sysctl_by_name(name, (size_t)namelen_u64);
        int err = entry ? sysctl_reply_entry(child, opts, dyld, entry, oldp, oldlenp, newp)
                        : DARWIN_ENOENT;
        if (!entry) ++counts->sysctl_miss;
        ++counts->sysctl;
        reply_bsd(child, r, err, 0, 0);
        snprintf(detail, sizeof(detail), "\"%.*s\" err=%d", (int)namelen_u64, name, err);
        log_trap_action(counts->sysctl, region, off, "sysctlbyname", detail);
        if (!entry && counts->sysctl > 16 && counts->sysctl_miss <= 32)
            printf("%s+%#" PRIx64 ": sysctl miss %s\n", region, off, detail);
        return true;
    }
    case 294: {
        uint64_t dst = call.args[0], word = opts->cache_base;
        int err = guest_copyout(child, opts, dyld, dst, &word, sizeof(word)) ? 0 : DARWIN_EFAULT;
        reply_bsd(child, r, err, 0, 0);
        ++counts->shared_region;
        snprintf(detail, sizeof(detail), "base=%#" PRIx64 " err=%d", opts->cache_base, err);
        log_trap_action(counts->shared_region, region, off, "shared_region_check_np", detail);
        return true;
    }
    case 327:
        ++counts->issetugid;
        reply_bsd(child, r, 0, 0, 0);
        log_trap_action(counts->issetugid, region, off, "issetugid", "sugid=0");
        return true;
    case 366: {
        uint64_t threadstart = call.args[0], wqthread = call.args[1];
        uint32_t pthsize = (uint32_t)call.args[2];
        uint64_t data_ptr = call.args[3], data_size = call.args[4];
        uint32_t dq_off = (uint32_t)call.args[5], tsd_off = (uint32_t)call.args[6];
        uint8_t reg_data[DARWIN_PTHREAD_REG_DATA_MAX] = {0};
        uint64_t features = 0;
        int err = 0;
        if (!exec_region_name(threadstart, 4, dyld, opts->cache, opts->system_main,
                              opts->target, NULL) ||
            !exec_region_name(wqthread, 4, dyld, opts->cache, opts->system_main,
                              opts->target, NULL)) {
            err = DARWIN_EINVAL;
        } else if (data_ptr) {
            if (data_size > sizeof(reg_data))
                err = DARWIN_EINVAL;
            else if (data_size && !guest_copyin(child, opts, dyld, data_ptr,
                                                reg_data, (size_t)data_size))
                err = DARWIN_EFAULT;
        }
        if (!err && data_ptr && data_size) {
            printf("bsdthread_register data (%" PRIu64 " bytes):", data_size);
            for (uint64_t i = 0; i < data_size; ++i) printf(" %02x", reg_data[i]);
            putchar('\n');
        }
        if (!err)
            err = guest_bsdthread_register_apply(&thread->pthread, threadstart, wqthread,
                                                 pthsize, data_ptr ? reg_data : NULL,
                                                 data_size, dq_off, tsd_off, &features);
        reply_bsd(child, r, err, features, 0);
        ++counts->bsdthread_register;
        snprintf(detail, sizeof(detail),
                 "start=%#" PRIx64 " wq=%#" PRIx64 " size=%#x dq=%#x tsd=%#x "
                 "data=%#" PRIx64 "/%" PRIu64 " ver=%#" PRIx64 " retk=%#x mts=%#x rv=%#" PRIx64 " err=%d",
                 threadstart, wqthread, pthsize, dq_off, tsd_off, data_ptr, data_size,
                 thread->pthread.reg_version, thread->pthread.reg_return_to_kernel_offset,
                 thread->pthread.reg_mach_thread_self_offset, features, err);
        log_trap_action(counts->bsdthread_register, region, off, "bsdthread_register", detail);
        return true;
    }
    case 372:
        ++counts->thread_selfid;
        reply_bsd(child, r, 0, 1, 0);
        log_trap_action(counts->thread_selfid, region, off, "thread_selfid", "tid=1");
        return true;
    case 500: {
        uint64_t dst = call.args[0], len = call.args[1];
        if (len > 256) {
            reply_bsd(child, r, DARWIN_EINVAL, 0, 0);
            ++counts->getentropy;
            return true;
        }
        int err = 0;
        if (len) {
            uint8_t buf[256];
            if (getrandom(buf, (size_t)len, 0) != (ssize_t)len)
                err = DARWIN_EIO;
            else if (!guest_copyout(child, opts, dyld, dst, buf, (size_t)len))
                err = DARWIN_EFAULT;
        }
        reply_bsd(child, r, err, 0, 0);
        ++counts->getentropy;
        snprintf(detail, sizeof(detail), "len=%" PRIu64 " err=%d", len, err);
        log_trap_action(counts->getentropy, region, off, "getentropy", detail);
        return true;
    }
    default:
        return false;
    }
}

static bool trace_after_set_cthread(pid_t child, const struct image *dyld,
                                    struct user_pt_regs r, uint32_t reply_port, struct port_space *ports,
                                    const struct trace_options *opts) {
    bool queried_region = false;
    const unsigned fixture_pid = guest_effective_pid(opts);
    unsigned stats = 0, writes = 0, clocks = 0, pid_queries = 0;
    uint32_t host_port = 0, calendar_clock_port = 0, system_clock_port = 0;
    struct guest_mig_state mig_state = {0};
    struct guest_proc_state proc;
    struct timespec start_ts = {0, 0};
    clock_gettime(CLOCK_REALTIME, &start_ts);
    guest_proc_init(&proc, fixture_pid, (uint64_t)start_ts.tv_sec,
                    (uint64_t)(start_ts.tv_nsec / 1000));
    struct trap_counts counts = {0};
    enum { STATUS, CREDENTIALS, REGION, NEXT } event = STATUS;
    const char *labels[] = {"Fifth", "Sixth", "Seventh", "Eighth", "Ninth", "Tenth", "Eleventh", "Twelfth", "Thirteenth"};
    bool pending_step = false;
    struct guest_thread thread = {0};
    set_thread_pointer(&thread, r);
    uintptr_t return_pc = r.pc;
    if (!exec_contains(*dyld, return_pc, 4) ||
        u32((const uint8_t *)return_pc) != UINT32_C(0xd65f03c0)) // ret
        fail("expected the original platform syscall's ret instruction");
    const uint64_t nzcv = UINT64_C(0xf0000000);
    uint64_t x0 = r.regs[0], flags = r.pstate & nzcv;
    // Explicitly write the original state back at the Linux syscall stop:
    // the platform syscall has no Darwin return-register changes.
    write_regs(child, &r);
    if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) sysfail("resume after setting cthread");
    siginfo_t si = stopped(child, SIGTRAP);
    r = read_regs(child);
    if (si.si_code != TRAP_TRACE || r.pc == return_pc ||
        !exec_contains(*dyld, r.pc, 4) ||
        r.regs[0] != x0 || (r.pstate & nzcv) != flags)
        fail("set cthread did not resume with unchanged return registers");
    printf("PASS: set cthread self recorded guest TPIDRRO_EL0=%#" PRIx64
           "; dyld returned with unchanged x0 and condition flags\n", thread.tpidrro);

    // Observe at most one more actual guest trap or fault. Single-step so we
    // can supply Darwin's read-only register value whenever dyld reads it,
    // without patching firmware text or touching Linux's TLS registers.
    unsigned reads = 0;
    const bool fast_lookup = opts->system_main && known_lookup(*dyld);
    unsigned lookups = 0, scans = 0, blocks = 0;
    const bool large_job = opts->target && opts->target->large_job;
    const bool phases = large_job && known_phases(dyld);
    bool entered_cache = false, entered_main = false;
    uintptr_t last_sample_pc = 0;
    unsigned same_sample_count = 0;
    uintptr_t stall_pc = 0;
    uint64_t stall_sp = 0, stall_x0 = 0, stall_x1 = 0, stall_x2 = 0, stall_lr = 0;
    unsigned stall_last_total = 0, same_pc_hits = 0, same_state_hits = 0;
    const unsigned max_same_state_stall = 4096u;
    const unsigned max_same_pc_stall = 65536u;
    const uint64_t budget = opts->max_steps ? opts->max_steps :
                            opts->allow_exec ? UINT64_C(67108864) :
                            opts->system_main ? UINT64_C(786432) :
                            opts->diagnostic ? UINT64_C(196608) : UINT64_C(65536);
    const struct image *exec_cache = opts->allow_exec ? opts->cache : NULL;
    const struct image *exec_main = opts->allow_exec ? opts->system_main : NULL;
    for (uint64_t step = 0; ; ++step) {
        // Record selection of cache or main-image targets. Stop before the first
        // instruction unless verified sealed execution mode explicitly allows PROT_EXEC.
        if (opts->diagnostic && !(r.pc & 3)) {
            const char *boundary = NULL;
            const struct image *image = opts->cache;
            if (exec_contains(*image, r.pc, 4)) {
                boundary = "Cache";
            } else if (opts->system_main && exec_contains(*opts->system_main, r.pc, 4)) {
                image = opts->system_main;
                boundary = opts->target->label;
            }
            if (boundary) {
                if (!opts->allow_exec) {
                    if (large_job) printf("Completed image scans=%u linear blocks=%u\n", scans, blocks);
                    printf("%s boundary: pc=%#" PRIx64 " offset=%#" PRIx64
                           " lr=%#" PRIx64 " (stopped before execution)\n",
                           boundary, (uint64_t)r.pc, (uint64_t)(r.pc - image->base),
                           (uint64_t)r.regs[30]);
                    return true;
                }
                if (image == opts->cache && !entered_cache) {
                    entered_cache = true;
                    if (large_job) printf("Completed image scans=%u linear blocks=%u\n", scans, blocks);
                    printf("Entered shared cache: pc=%#" PRIx64 " offset=%#" PRIx64
                           " lr=%#" PRIx64 "\n",
                           (uint64_t)r.pc, (uint64_t)(r.pc - image->base),
                           (uint64_t)r.regs[30]);
                } else if (image == opts->system_main && !entered_main) {
                    entered_main = true;
                    printf("Entered %s: pc=%#" PRIx64 " offset=%#" PRIx64
                           " lr=%#" PRIx64 "\n",
                           boundary, (uint64_t)r.pc, (uint64_t)(r.pc - image->base),
                           (uint64_t)r.regs[30]);
                }
            }
        }
        if (step == budget) break;
        uintptr_t pc_base = 0;
        const char *pc_region = exec_region_name(r.pc, 4, dyld, exec_cache, exec_main,
                                                 opts->target, &pc_base);
        if (!pc_region) {
            fprintf(stderr, "Unexpected guest PC=%#" PRIx64 " lr=%#" PRIx64 "\n",
                    (uint64_t)r.pc, (uint64_t)r.regs[30]);
            fail(opts->allow_exec
                     ? "execution left mapped executable text"
                     : "execution left dyld text before the observation boundary");
        }
        bool in_dyld = pc_base == dyld->base && !strcmp(pc_region, "dyld");
        const struct image *pc_image =
            in_dyld ? dyld :
            (exec_cache && pc_base == exec_cache->base) ? exec_cache : exec_main;
        if (opts->allow_exec) {
            if (counts.total != stall_last_total) {
                stall_last_total = counts.total;
                stall_pc = r.pc;
                stall_sp = r.sp;
                stall_x0 = r.regs[0];
                stall_x1 = r.regs[1];
                stall_x2 = r.regs[2];
                stall_lr = r.regs[30];
                same_pc_hits = 1;
                same_state_hits = 1;
            } else if (r.pc == stall_pc) {
                ++same_pc_hits;
                if (r.sp == stall_sp && r.regs[0] == stall_x0 &&
                    r.regs[1] == stall_x1 && r.regs[2] == stall_x2 &&
                    r.regs[30] == stall_lr) {
                    ++same_state_hits;
                } else {
                    stall_sp = r.sp;
                    stall_x0 = r.regs[0];
                    stall_x1 = r.regs[1];
                    stall_x2 = r.regs[2];
                    stall_lr = r.regs[30];
                    same_state_hits = 1;
                }
                if (same_state_hits >= max_same_state_stall ||
                    same_pc_hits >= max_same_pc_stall) {
                    printf("Tight-loop stall detected: step=%" PRIu64 " %s+%#" PRIx64
                           " (pc=%#" PRIx64 ") same_state=%u same_pc=%u traps=%u\n",
                           step, pc_region, (uint64_t)(r.pc - pc_base), (uint64_t)r.pc,
                           same_state_hits, same_pc_hits, counts.total);
                    printf("Stall regs: x0=%#" PRIx64 " x1=%#" PRIx64 " x2=%#" PRIx64
                           " x3=%#" PRIx64 " x8=%#" PRIx64 " x9=%#" PRIx64
                           " x12=%#" PRIx64 " x14=%#" PRIx64 " x15=%#" PRIx64
                           " sp=%#" PRIx64 " lr=%#" PRIx64 "\n",
                           (uint64_t)r.regs[0], (uint64_t)r.regs[1], (uint64_t)r.regs[2],
                           (uint64_t)r.regs[3], (uint64_t)r.regs[8], (uint64_t)r.regs[9],
                           (uint64_t)r.regs[12], (uint64_t)r.regs[14], (uint64_t)r.regs[15],
                           (uint64_t)r.sp, (uint64_t)r.regs[30]);
                    dump_stall_insns(stdout, pc_image, pc_region, pc_base, r.pc);
                    uint8_t x0_mem[64] = {0};
                    if (guest_copyin(child, opts, dyld, r.regs[0], x0_mem, sizeof(x0_mem))) {
                        printf("Stall memory at [x0=%#" PRIx64 "]:", (uint64_t)r.regs[0]);
                        for (size_t off = 0; off < sizeof(x0_mem); off += 8) {
                            uint64_t w = 0;
                            memcpy(&w, x0_mem + off, sizeof(w));
                            printf(" %016" PRIx64, w);
                        }
                        putchar('\n');
                    }
                    print_trap_summary(&counts);
                    fflush(stdout);
                    return false;
                }
            } else {
                stall_pc = r.pc;
                stall_sp = r.sp;
                stall_x0 = r.regs[0];
                stall_x1 = r.regs[1];
                stall_x2 = r.regs[2];
                stall_lr = r.regs[30];
                same_pc_hits = 1;
                same_state_hits = 1;
            }
        }
        if (opts->diagnostic && step && step % 32768 == 0) {
            printf("Trace step=%" PRIu64 " %s+%#" PRIx64 " x0=%#" PRIx64 " x1=%#" PRIx64 "\n",
                   step, pc_region, (uint64_t)(r.pc - pc_base),
                   (uint64_t)r.regs[0], (uint64_t)r.regs[1]);
            if (r.pc == last_sample_pc) {
                if (++same_sample_count == 3)
                    dump_stall_insns(stdout, pc_image, pc_region, pc_base, r.pc);
            } else {
                last_sample_pc = r.pc;
                same_sample_count = 1;
            }
        }
        if (in_dyld) {
            if (phases && !pending_step && trace_binding(child, dyld, &r)) continue;
            if (large_job && !pending_step && scan_image_states(child, dyld, &r)) {
                ++scans;
                continue;
            }
            bool lookup = fast_lookup && r.pc == dyld->base + 0x129d0;
            if (opts->diagnostic && run_bounded_sequence(child, *dyld, &r, lookup)) {
                if (lookup && (++lookups == 1 || lookups % 128 == 0))
                    printf("Symbol lookups: %u stop=dyld+%#" PRIx64 " step=%" PRIu64 "\n",
                           lookups, (uint64_t)(r.pc - dyld->base), step);
                continue;
            }
        }
        if ((opts->allow_exec || (opts->diagnostic && in_dyld)) && !pending_step &&
            run_exclusive_sequence(child, pc_image, pc_region, pc_base, &r, &counts)) {
            continue;
        }
        if ((large_job || opts->allow_exec) && !pending_step &&
            (opts->allow_exec ? run_linear_region(child, pc_image, &r, &counts)
                              : run_linear(child, pc_image, &r))) {
            ++counts.linear_blocks;
            if (in_dyld) ++blocks;
            continue;
        }
        if (emulate_thread_pointer_read(&r, u32((const uint8_t *)(uintptr_t)r.pc), thread)) {
            write_regs(child, &r);
            ++reads;
            continue;
        }
        ++counts.single_steps;
        if (ptrace(PTRACE_SINGLESTEP, child, 0, 0) < 0) sysfail("step to next trap");
        uintptr_t previous_pc = r.pc;
        int status = wait_child(child);
        // A stepped SVC may deliver a pending SIGTRAP after SIGSYS.
        // Consume at most one, only before the return instruction runs.
        if (pending_step) {
            pending_step = false;
            if (WIFSTOPPED(status) && WSTOPSIG(status) == SIGTRAP &&
                stop_info(child).si_code == SI_USER) {
                struct user_pt_regs pending = read_regs(child);
                struct pending_step_diff d = {0};
                if (!check_pt_regs_step(previous_pc, &r, &pending, &d)) {
                    print_reg_diff("Pending step mismatch", &r, previous_pc, &pending, &d);
                    fail("unexpected register change during pending syscall step");
                }
                r = pending;
                puts("Pending step stop at unchanged PC after SIGSYS");
                continue;
            }
        }
        if (!WIFSTOPPED(status) || WSTOPSIG(status) != SIGTRAP ||
            stop_info(child).si_code != TRAP_TRACE) {
            if (!opts->allow_exec || counts.total < 16)
                printf("Emulated TPIDRRO_EL0 reads after set cthread: %u\n", reads);
            const char *trap_label =
                entered_main ? opts->target->label :
                entered_cache ? "Cache" :
                writes ? "After stderr" :
                thread.port ? "After thread self" :
                queried_region ? "After region path" :
                pid_queries ? "After getpid" :
                clocks ? "After time" :
                labels[event + stats < 9 ? event + stats : 8];
            if (decode_stop(child, dyld, exec_cache, exec_main, opts->target, trap_label, status, &r)) {
                if (r.regs[16] == 169)
                    printf("csops operands: pid=%" PRId32 " op=%" PRIu32 " output=%#" PRIx64
                           " size=%" PRIu64 "\n", (int32_t)r.regs[0], (uint32_t)r.regs[1],
                           (uint64_t)r.regs[2], (uint64_t)r.regs[3]);
                const uint64_t carry = UINT64_C(1) << 29;
                if (opts->denial && event == STATUS) {
                    if (r.regs[16] != 169 || r.regs[0] || r.regs[1] != CS_OPS_STATUS || r.regs[3] != 4)
                        fail("unexpected status request; no reply written");
                    if (opts->allow_exec) {
                        uint32_t status_flags = CS_VALID | CS_SIGNED | CS_PLATFORM_BINARY;
                        copy_csops_status(child, opts, r.regs[2], status_flags);
                        r.regs[0] = 0;
                        r.regs[1] = 0;
                        r.pstate &= ~carry;
                        write_regs(child, &r);
                        r = read_regs(child);
                        if (r.regs[0] || r.regs[1] || (r.pstate & carry))
                            fail("csops status writeback mismatch");
                        printf("csops CS_OPS_STATUS: flags=%#x (CS_VALID|CS_SIGNED|CS_PLATFORM_BINARY) "
                               "x0=0 x1=0 carry=0\n", status_flags);
                        event = CREDENTIALS;
                        pending_step = true;
                        continue;
                    }
                    // No authenticated process state. Deny the request without
                    // touching the output pointer or returning any signing flags.
                    r.regs[0] = 1;  // Darwin EPERM
                    r.regs[1] = 0;
                    r.pstate |= carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] != 1 || r.regs[1] || !(r.pstate & carry))
                        fail("csops denial writeback mismatch");
                    puts("csops denied: EPERM x0=1 x1=0 carry=1; no status written");
                    event = CREDENTIALS;
                    pending_step = true;
                    continue;
                }
                if (opts->credentials && event == CREDENTIALS && r.regs[16] == 327) {
                    // This fresh, non-set-ID guest has had no credential-changing
                    // calls. XNU issetugid reports P_SUGID, independent of csops.
                    r.regs[0] = 0;
                    r.regs[1] = 0;
                    r.pstate &= ~carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] || r.regs[1] || (r.pstate & carry))
                        fail("issetugid reply mismatch");
                    puts("issetugid: fresh guest x0=0 x1=0 carry=0");
                    event = REGION;
                    pending_step = true;
                    continue;
                }
                if (opts->region && event == REGION && r.regs[16] == 294) {
                    copy_cache_base(child, opts, r.regs[0]);
                    r.regs[0] = r.regs[1] = 0;
                    r.pstate &= ~carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] || r.regs[1] || (r.pstate & carry))
                        fail("shared region reply mismatch");
                    printf("shared_region_check_np: base=%#" PRIx64 " readback OK x0=0 x1=0 carry=0\n",
                           opts->cache_base);
                    event = NEXT;
                    pending_step = true;
                    continue;
                }
                if (opts->records && event == NEXT && stats < CACHE_FILES &&
                    r.regs[16] == 338 && cache_stat(child, opts, dyld, &r)) {
                    ++stats;
                    pending_step = true;
                    continue;
                }
                // XNU 4570 vm_map_msync permits retaining shared pages for
                // VM_SYNC_KILLPAGES. We share these read-only snapshot pages
                // with the supervisor after fork. Never zero the anonymous
                // copy: it has no file pager to restore the original bytes.
                if (queried_region && r.regs[16] == 75 && r.regs[2] == 5 &&
                    linkedit_advice(opts->system_main, r.regs[0], r.regs[1])) {
                    uint64_t addr = r.regs[0], len = r.regs[1];
                    r.regs[0] = r.regs[1] = 0;
                    r.pstate &= ~carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] || r.regs[1] || (r.pstate & carry))
                        fail("madvise reply mismatch");
                    printf("madvise: MADV_FREE __LINKEDIT addr=%#" PRIx64 " len=%#" PRIx64
                           " retained shared pages x0=0 x1=0 carry=0\n", addr, len);
                    pending_step = true;
                    continue;
                }
                // The diagnostic guest has no DTrace device in its /dev.
                // dyld 551 registers DOF sections only if this open succeeds.
                static const char helper[] = "/dev/dtracehelper";
                if (opts->system_main && queried_region && r.regs[16] == 5 &&
                    r.regs[1] == 2 && exec_contains(*dyld, r.regs[0], sizeof(helper)) &&
                    !memcmp((const void *)(uintptr_t)r.regs[0], helper, sizeof(helper))) {
                    r.regs[0] = 2; // Darwin ENOENT
                    r.regs[1] = 0;
                    r.pstate |= carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] != 2 || r.regs[1] || !(r.pstate & carry))
                        fail("open register mismatch");
                    puts("open: /dev/dtracehelper O_RDWR ENOENT x0=2 x1=0 carry=1");
                    pending_step = true;
                    continue;
                }
                // mach_kernelrpc.c: deallocate a name in the caller's own task.
                // Only the thread send right has a modeled lifetime here.
                if (opts->diagnostic && mach_selector(r, -18) && thread.send_refs &&
                    r.regs[0] == TASK_PORT && r.regs[1] == thread.port) {
                    --thread.send_refs;
                    r.regs[0] = 0;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0]) fail("deallocate register mismatch");
                    printf("mach_port_deallocate: port=%u send_refs=%u x0=0\n",
                           thread.port, thread.send_refs);
                    pending_step = true;
                    continue;
                }
                if (opts->diagnostic && queried_region && mach_selector(r, -27)) {
                    // ipc_tt.c: thread_self_trap copies out a send right to
                    // the same thread port on each request, not a new reply port.
                    if (!thread.send_refs) thread.port = allocate_port(ports);
                    if (thread.send_refs == UINT16_MAX) fail("thread send reference limit");
                    ++thread.send_refs;
                    r.regs[0] = thread.port;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] != thread.port) fail("thread port register mismatch");
                    printf("thread_self_trap: port=%u send_refs=%u\n", thread.port, thread.send_refs);
                    pending_step = true;
                    continue;
                }
                // XNU proc_pidregionpathinfo2 searches forward for a mapped vnode.
                // Only the cache has file mappings here; both Mach-O images are
                // anonymous copies. Never expose Linux supervisor mappings.
                if (opts->diagnostic && pid_queries && !queried_region &&
                    r.regs[16] == 336 && r.regs[0] == 2 && r.regs[1] == fixture_pid &&
                    r.regs[2] == 22 && r.regs[3] == dyld->header &&
                    r.regs[3] >= opts->cache_end && r.regs[5] == 1272) {
                    r.regs[0] = 22; // Darwin EINVAL: no mapped vnode at or above address
                    r.regs[1] = 0;
                    r.pstate |= carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] != 22 || r.regs[1] || !(r.pstate & carry))
                        fail("proc_info register mismatch");
                    puts("PROC_PIDREGIONPATHINFO2: no mapped vnode; EINVAL carry=1");
                    queried_region = true;
                    pending_step = true;
                    continue;
                }
                if (opts->diagnostic && clocks && pid_queries < 8 && r.regs[16] == 20) {
                    // The isolated fixture has its own PID namespace. Reserve 1 for launchd.
                    r.regs[0] = fixture_pid;
                    r.regs[1] = 0;
                    r.pstate &= ~carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] != fixture_pid || r.regs[1] || (r.pstate & carry))
                        fail("getpid register mismatch");
                    printf("getpid: guest pid=%u x1=0 carry=0\n", fixture_pid);
                    ++pid_queries;
                    pending_step = true;
                    continue;
                }
                if (opts->diagnostic && stats >= CACHE_FILES && clocks < 1024 &&
                    mach_selector(r, -3)) {
                    // XNU arm64/sleh.c handles -3 before the generic Mach table.
                    // D10AP uses 24 MHz. CLOCK_MONOTONIC excludes suspended time.
                    struct timespec now;
                    if (clock_gettime(CLOCK_MONOTONIC, &now)) sysfail("guest clock");
                    uint64_t ticks = (uint64_t)now.tv_sec * 24000000 +
                                     (uint64_t)now.tv_nsec * 24 / 1000;
                    r.regs[0] = ticks;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] != ticks) fail("mach_absolute_time reply mismatch");
                    printf("mach_absolute_time: ticks=%" PRIu64 " hz=24000000\n", ticks);
                    ++clocks;
                    pending_step = true;
                    continue;
                }
                if (opts->diagnostic && stats == CACHE_FILES && r.regs[16] == 339 && r.regs[0] == 2) {
                    console_stat(child, opts, r.regs[1]);
                    r.regs[0] = r.regs[1] = 0;
                    r.pstate &= ~carry;
                    write_regs(child, &r);
                    r = read_regs(child);
                    if (r.regs[0] || r.regs[1] || (r.pstate & carry))
                        fail("fstat64 register mismatch");
                    puts("fstat64: console fd=2 bytes=144 x0=0 carry=0");
                    ++stats;
                    pending_step = true;
                    continue;
                }
                if (opts->diagnostic && stats == CACHE_FILES + 1 && writes < 32 &&
                    r.regs[16] == 4 && r.regs[0] == 2 && r.regs[2] && r.regs[2] <= 512) {
                    unsigned char buf[512];
                    size_t n = r.regs[2];
                    uintptr_t src = r.regs[1];
                    if (src >= opts->stack_low && src <= opts->stack_high - n) {
                        struct iovec local = {buf, n}, remote = {(void *)src, n};
                        if (process_vm_readv(child, &local, 1, &remote, 1, 0) == (ssize_t)n) {
                            printf("Guest stderr: ");
                            for (size_t i = 0; i < n; ++i)
                                putchar(buf[i] >= 32 && buf[i] < 127 ? buf[i] : '.');
                            putchar('\n');
                            if (fflush(stdout)) fail("console output failed");
                            r.regs[0] = n;
                            r.regs[1] = 0;
                            r.pstate &= ~carry;
                            write_regs(child, &r);
                            r = read_regs(child);
                            if (r.regs[0] != n || r.regs[1] || (r.pstate & carry))
                                fail("console write reply mismatch");
                            ++writes;
                            pending_step = true;
                            continue;
                        }
                    }
                }
                if (opts->allow_exec && (int32_t)r.regs[16] == 1) {
                    int exit_status = (int)(int32_t)r.regs[0];
                    uintptr_t exit_base = 0;
                    const char *exit_region = exec_region_name(r.pc - 4, 4, dyld, exec_cache,
                                                               exec_main, opts->target, &exit_base);
                    printf("%s+%#" PRIx64 ": exit(%d)\n",
                           exit_region ? exit_region : "unknown",
                           (uint64_t)(exit_region ? (r.pc - 4 - exit_base) : 0),
                           exit_status);
                    printf("Guest exit: status=%d\n", exit_status);
                    ++counts.misc_bsd;
                    ++counts.total;
                    print_trap_summary(&counts);
                    fflush(stdout);
                    return true;
                }
                if (opts->allow_exec &&
                    dispatch_allow_exec_trap(child, dyld, opts, &r, &thread, &proc, reply_port,
                                             &host_port, &calendar_clock_port, &system_clock_port,
                                             &mig_state, ports, &counts, fixture_pid)) {
                    ++counts.total;
                    pending_step = true;
                    continue;
                }
                if (opts->allow_exec && counts.total >= 16)
                    printf("Emulated TPIDRRO_EL0 reads after set cthread: %u\n", reads);
                describe_next_message(child, r, reply_port);
                int32_t trap_num = (int32_t)r.regs[16];
                const char *trap_kind =
                    r.regs[16] == UINT64_C(0x80000000) ? "Darwin platform syscall" :
                    trap_num < 0 ? "Mach trap" : "Darwin BSD syscall";
                uintptr_t trap_base = 0;
                const char *trap_region = exec_region_name(r.pc - 4, 4, dyld, exec_cache,
                                                           exec_main, opts->target, &trap_base);
                printf("Next unhandled %s: x16=%" PRId64 " (%" PRId32 ") at pc=%#" PRIx64
                       " (%s+%#" PRIx64 ")\n",
                       trap_kind, (int64_t)r.regs[16], trap_num, (uint64_t)(r.pc - 4),
                       trap_region ? trap_region : "unknown",
                       (uint64_t)(trap_region ? (r.pc - 4 - trap_base) : 0));
                if (opts->allow_exec) print_trap_summary(&counts);
            } else if (WIFSTOPPED(status) && WSTOPSIG(status) != SIGSYS) {
                siginfo_t crash_si = stop_info(child);
                dump_signal_crash_context(stderr, child, opts, dyld, exec_cache,
                                          exec_main, &r, WSTOPSIG(status),
                                          crash_si.si_code, &counts);
                if (opts->allow_exec) print_trap_summary(&counts);
                fflush(stdout);
                fflush(stderr);
            }
            puts("Stopped at the next guest event without a reply");
            return true;
        }
        r = read_regs(child);
    }
    if (opts->allow_exec) print_trap_summary(&counts);
    fflush(stdout);
    uintptr_t stall_base = 0;
    const char *stall_region = exec_region_name(r.pc, 4, dyld, exec_cache, exec_main,
                                                opts->target, &stall_base);
    const struct image *stall_img =
        !stall_region ? NULL :
        stall_base == dyld->base && !strcmp(stall_region, "dyld") ? dyld :
        (exec_cache && stall_base == exec_cache->base) ? exec_cache : exec_main;
    dump_stall_insns(stderr, stall_img, stall_region, stall_base, r.pc);
    fprintf(stderr, "Trace limit: steps=%" PRIu64 " pc=%#" PRIx64 " lr=%#" PRIx64 "\n",
            budget, (uint64_t)r.pc, (uint64_t)r.regs[30]);
    return false;
}

static pid_t filtered_child(void) {
    pid_t child = fork();
    if (child < 0) sysfail("fork probe");
    if (!child) run_child();
    stopped(child, SIGSTOP);
    if (ptrace(PTRACE_SETOPTIONS, child, 0, PTRACE_O_EXITKILL) < 0 ||
        ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("start isolated child");
    siginfo_t si = stopped(child, SIGTRAP);
    struct user_pt_regs r = read_regs(child);
    if (si.si_code != TRAP_BRKPT || r.pc != (uintptr_t)relict_dyld_entry_stop)
        fail("child did not reach its post-filter entry stop");
    return child;
}

// Exercise the production filter independently of firmware trust. Use two
// separate RX pages with an inaccessible guard between them. Linux getpid
// is harmless if trapping regresses; the trailing BRK makes that a failure.
static void check_filter(void) {
    alarm(10);
    size_t size = (size_t)sysconf(_SC_PAGESIZE);
    if (!size || size > 65536) fail("invalid page size");
    uint8_t *base = mmap(NULL, 3 * size, PROT_NONE, MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
    if (base == MAP_FAILED) sysfail("reserve filter test");
    for (unsigned i = 0; i < 2; ++i) {
        uint8_t *p = base + i * 2 * size;
        if (mprotect(p, size, PROT_READ | PROT_WRITE)) sysfail("prepare filter test");
        const uint32_t code[] = {i ? 0xd4000001u : 0xd4001001u, 0xd4200000u};
        memcpy(p, code, sizeof(code));
        __builtin___clear_cache((char *)p, (char *)p + sizeof(code));
        if (mprotect(p, size, PROT_READ | PROT_EXEC)) sysfail("seal filter test");
    }
    pid_t child = filtered_child();
    for (unsigned i = 0; i < 2; ++i) {
        uintptr_t site = (uintptr_t)base + i * 2 * size;
        struct user_pt_regs r = read_regs(child);
        r.pc = site;
        r.regs[8] = SYS_getpid;
        r.regs[16] = 20;
        write_regs(child, &r);
        if (ptrace(PTRACE_CONT, child, 0, 0)) sysfail("resume filter test");
        siginfo_t si = stopped(child, SIGSYS);
        r = read_regs(child);
        if (si.si_code != 1 || si.si_arch != AUDIT_ARCH_AARCH64 ||
            si.si_syscall != SYS_getpid || r.pc != site + 4 || r.regs[16] != 20)
            fail("unexpected filter test stop");
    }
    if (kill(child, SIGKILL)) sysfail("terminate filter test");
    int status = wait_child(child);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) fail("filter test cleanup");
    munmap(base, 3 * size);
    alarm(0);
    puts("PASS: SIGSYS intercepted Darwin and Linux SVC in separate mappings");
}

static int probe(struct image dyld, uintptr_t sp, bool trace_reply_port, bool trace_thread_id,
                  bool trace_thread_pointer, const struct trace_options *opts) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    fflush(stdout);
    alarm(opts->allow_exec ? 900 : opts->system_main ? 360 : opts->diagnostic ? 150 : 20);
    pid_t child = filtered_child();
    bool observed = true;
    struct user_pt_regs r = read_regs(child);
    // Preserve only the host's user-mode PSTATE. Darwin gets a clean register
    // file and the exact entry stack, with neither a host return address nor TLS register.
    r = (struct user_pt_regs){.pc = dyld.entry, .sp = sp, .pstate = r.pstate};
    write_regs(child, &r);
    if (ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("enter dyld");
    r = capture_trap(child, &dyld, "First");
    if (!mach_selector(r, -28)) fail("first trap is not task_self_trap; no reply was written");
    reply_and_step(child, dyld, r, TASK_PORT, "task_self_trap", false);
    if (trace_reply_port) {
        if (ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("continue to second trap");
        r = capture_trap(child, &dyld, "Second");
        if (!mach_selector(r, -26)) fail("second trap is not mach_reply_port; no reply was written");
        struct port_space ports = {.next = TASK_PORT + 1};
        uint32_t reply_port = allocate_port(&ports);
        reply_and_step(child, dyld, r, reply_port, "mach_reply_port", false);
        if (ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("continue to third trap");
        r = capture_trap(child, &dyld, "Third");
        describe_next_message(child, r, reply_port);
        if (trace_thread_id) {
            // This child has exactly one guest thread; its ID never changes.
            const uint64_t main_thread_id = 1;
            if (r.regs[16] != 372) fail("third trap is not thread_selfid; no reply was written");
            reply_and_step(child, dyld, r, main_thread_id, "thread_selfid", true);
            if (ptrace(PTRACE_CONT, child, 0, 0) < 0) sysfail("continue to fourth trap");
            r = capture_trap(child, &dyld, "Fourth");
            if (trace_thread_pointer)
                observed = trace_after_set_cthread(child, &dyld, r, reply_port, &ports, opts);
            else
                puts("Stopped at fourth trap without a reply");
        } else {
            puts("Stopped at third trap without a reply");
        }
    }
    if (kill(child, SIGKILL)) sysfail("terminate traced child");
    int status = wait_child(child);
    if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL)
        fail("unexpected traced child status during cleanup");
    alarm(0);
    printf("Traced child wait status: %#x (supervisor stopped the child)\n", status);
    if (!observed) {
        fflush(stdout);
        fail("instruction budget exhausted before the next dyld event");
    }
    return 0;
}
#endif

// Inherit the verifier's immutable snapshots, never re-open the source
// tree. Map-only keeps all segments non-executable; --trace-TARGET requires
// sealed descriptors for every image and cache metadata blob.
static char *sealed_path(const char *arg) {
    char *end, *path;
    errno = 0;
    long fd = strtol(arg, &end, 10);
    if (errno || end == arg || *end || fd < 3 || fd > INT32_MAX)
        fail("invalid snapshot descriptor");
    int required = F_SEAL_WRITE | F_SEAL_GROW | F_SEAL_SHRINK | F_SEAL_SEAL;
    int seals = fcntl((int)fd, F_GET_SEALS);
    if (seals < 0 || (seals & required) != required)
        fail("expected immutable snapshot descriptor");
    if (asprintf(&path, "/proc/self/fd/%ld", fd) < 0) sysfail("snapshot path");
    return path;
}

int main(int argc, char **argv) {
#ifdef __aarch64__
    if (argc == 2 && !strcmp(argv[1], "--check-filter")) {
        check_filter();
        return 0;
    }
#endif
    bool sealed = argc > 1 && !strcmp(argv[1], "--sealed");
    int vfs_fd = -1;
    uint64_t max_steps = 0;
    bool sealed_trace = sealed && argc >= 7 && !strncmp(argv[2], "--trace-", 8);
    if (sealed && !sealed_trace && argc != 6) return 2;
    if (sealed_trace) {
        for (int i = 7; i < argc; i += 2) {
            if (i + 1 >= argc) return 2;
            if (!strcmp(argv[i], "--vfs-fd")) {
                char *end = NULL;
                errno = 0;
                long parsed = strtol(argv[i + 1], &end, 10);
                if (errno || end == argv[i + 1] || *end || parsed < 3 || parsed > INT32_MAX)
                    fail("invalid VFS socket descriptor");
                int so_type = 0;
                socklen_t so_len = sizeof(so_type);
                if (getsockopt((int)parsed, SOL_SOCKET, SO_TYPE, &so_type, &so_len) < 0 ||
                    so_type != SOCK_SEQPACKET)
                    fail("expected AF_UNIX SOCK_SEQPACKET VFS descriptor");
                if (fcntl((int)parsed, F_SETFD, FD_CLOEXEC) < 0)
                    sysfail("set CLOEXEC on VFS descriptor");
                vfs_fd = (int)parsed;
            } else if (!strcmp(argv[i], "--max-steps")) {
                char *end = NULL;
                errno = 0;
                unsigned long long parsed = strtoull(argv[i + 1], &end, 10);
                if (errno || end == argv[i + 1] || *end ||
                    parsed < 1000ULL || parsed > 536870912ULL)
                    fail("invalid --max-steps (expected 1000..536870912)");
                max_steps = (uint64_t)parsed;
            } else {
                return 2;
            }
        }
    }
    bool diagnostic = sealed_trace || (argc == 5 && !strcmp(argv[3], "--console"));
    const struct system_target *target = NULL;
    const char *prefix = sealed_trace ? "--trace-" : diagnostic ? "--" : "--map-";
    if ((argc == 3 || diagnostic || sealed) && !strncmp(argv[2], prefix, strlen(prefix))) {
        const char *name = argv[2] + strlen(prefix);
        for (size_t i = 0; i < sizeof(targets) / sizeof(targets[0]); ++i) {
            if (!strcmp(name, targets[i].option)) {
                target = &targets[i];
                break;
            }
        }
    }
    const char *system_path = target ? target->path : NULL;
    bool map_only = argc == 4 && !strcmp(argv[3], "--map-only");
    bool trace_reply_port = argc == 4 && !strcmp(argv[3], "--reply-port");
    bool trace_thread_id = argc == 4 && !strcmp(argv[3], "--thread-id");
    bool private_data = diagnostic || (argc == 5 && !strcmp(argv[3], "--cache-data"));
    bool trace_stat = private_data || (argc == 5 && !strcmp(argv[3], "--cache-stat"));
    bool region = trace_stat || (argc == 4 && !strcmp(argv[3], "--region"));
    bool credentials = region || (argc == 4 && !strcmp(argv[3], "--credentials"));
    bool test_denial = credentials || (argc == 4 && !strcmp(argv[3], "--test-csops-denial"));
    bool trace_thread_pointer = test_denial || (argc == 4 && !strcmp(argv[3], "--thread-pointer"));
    bool fixture_mode = map_only || trace_reply_port || trace_thread_id || trace_thread_pointer;
    if (!system_path && (!fixture_mode || !strncmp(argv[2], "--", 2))) {
        fprintf(stderr, "usage: %s --sealed --map-TARGET DYLD_FD MAIN_FD CACHE_FD\n", argv[0]);
        fprintf(stderr, "usage: %s --sealed --trace-TARGET DYLD_FD MAIN_FD CACHE_FD METADATA_FD [--vfs-fd FD] [--max-steps N]\n", argv[0]);
        fprintf(stderr, "usage: %s PREPARED_ROOT --map-launchd | --map-springboard | --map-backboardd | "
                        "(--launchd|--backboardd|--springboard) --console METADATA | IOS_MAIN_MACHO "
                        "[--map-only|--reply-port|--thread-id|--thread-pointer|--test-csops-denial|--credentials|--region|--cache-stat METADATA|--cache-data METADATA|--console METADATA]\n", argv[0]);
        return 2;
    }
    bool allow_exec = sealed_trace && target != NULL;
    page = sysconf(_SC_PAGESIZE);
    if (page < 4096 || page > DARWIN_PAGE || (page & (page - 1)))
        fail("unsupported host page size");
    char *dyld_path, *cache_path, *main_path = NULL, *metadata_path = NULL;
    if (sealed) {
        dyld_path = sealed_path(argv[3]);
        main_path = sealed_path(argv[4]);
        cache_path = sealed_path(argv[5]);
        if (sealed_trace) metadata_path = sealed_path(argv[6]);
    } else {
        if (asprintf(&dyld_path, "%s/usr/lib/dyld", argv[1]) < 0 ||
            asprintf(&cache_path, "%s/System/Library/Caches/com.apple.dyld/dyld_shared_cache_arm64", argv[1]) < 0)
            sysfail("construct firmware paths");
        if (system_path && asprintf(&main_path, "%s%s", argv[1], system_path) < 0)
            sysfail("construct system executable path");
    }
    bool inspect_only = map_only || (target && !diagnostic);
    struct image dyld = map_macho(dyld_path, DYLINKER, inspect_only, allow_exec);
    struct image main = map_macho(system_path ? main_path : argv[2],
                                  system_path ? SYSTEM_MAIN : credentials ? FRESH_FIXTURE : FIXTURE,
                                  inspect_only, allow_exec);
    if (target)
        printf("%s %s entry=%#" PRIx64 " (%s)\n", target->label,
               main.relative_entry ? "LC_MAIN" : "LC_UNIXTHREAD", main.entry,
               allow_exec ? "sealed exec" : "map only");
    free(main_path);
    size_t cache_size;
    struct image cache = map_cache(cache_path, &cache_size, private_data, allow_exec);
    map_darwin_commpage();
    free(dyld_path);
    free(cache_path);
    struct trace_options opts = {
        .diagnostic = diagnostic, .allow_exec = allow_exec, .denial = test_denial,
        .credentials = credentials, .region = region, .max_steps = max_steps,
        .cache_base = cache.base, .cache_end = cache.high, .cache = &cache,
        .system_main = target && diagnostic ? &main : NULL, .target = target
    };
    struct cache_record records[CACHE_FILES];
    if (trace_stat) {
        struct file metadata = open_image(sealed_trace ? metadata_path : argv[4]);
        free(metadata_path);
        metadata_path = NULL;
        if (metadata.size != sizeof(records)) fail("invalid cache metadata size");
        memcpy(records, metadata.data, sizeof(records));
        close_image(metadata);
        for (unsigned i = 0; i < CACHE_FILES; ++i)
            if (records[i].present > 1 || (!records[i].present &&
                memcmp(records[i].stat, (uint8_t[STAT_BYTES]){0}, STAT_BYTES))) fail("invalid cache metadata presence");
        if (!records[2].present || u64(records[2].stat + 96) != cache_size)
            fail("cache metadata does not match mapped file size");
        opts.records = records;
    }
    free(metadata_path);
    if (region && (cache.segments[0].va != cache.base || cache.segments[0].off ||
                   !(cache.segments[0].prot & PROT_READ)))
        fail("cache header is not the first readable mapping");
    uintptr_t sp = build_stack(main.header, system_path ? system_path : "/relict/entry-probe", &opts);
#ifdef __aarch64__
    struct guest_vm_arena vm_arena = {0};
    struct guest_vfs vfs_state;
    if (allow_exec) {
        reserve_guest_vm_arena(&vm_arena);
        opts.vm = &vm_arena;
        if (vfs_fd >= 0) {
            guest_vfs_init(&vfs_state, &g_vfs_sock_ops, &vfs_fd);
            vfs_state.sock_fd = vfs_fd;
            g_vfs_sock_fd = vfs_fd;
            printf("VFS: verified read-only APFS rootfs socket attached (fd=%d)\n", vfs_fd);
        } else {
            guest_vfs_init(&vfs_state, NULL, NULL);
        }
        opts.vfs = &vfs_state;
    }
#else
    if (vfs_fd >= 0) {
        printf("VFS: verified read-only APFS rootfs socket validated (fd=%d)\n", vfs_fd);
    }
#endif
    printf("Mapped: dyld=%zu main=%zu cache=%zu (%s) entry=%#" PRIx64 " stack=%#" PRIxPTR "\n",
           dyld.count, main.count, cache.count,
           allow_exec ? "sealed-exec" : "inactive", dyld.entry, sp);
    if (system_path && !diagnostic) {
        const uint64_t *words = (const uint64_t *)sp;
        printf("Map only: argv[0]=%s apple[0]=%s\n",
               (const char *)(uintptr_t)words[2], (const char *)(uintptr_t)words[5]);
        return 0;
    }
    if (target) {
        printf("Entering dyld for a mapped %s (%s entry=%#" PRIx64 ")\n",
               system_path, strrchr(system_path, '/') + 1, main.entry);
    }
    if (map_only) return 0;
#ifdef __aarch64__
    return probe(dyld, sp, trace_reply_port || trace_thread_id || trace_thread_pointer,
                 trace_thread_id || trace_thread_pointer, trace_thread_pointer, &opts);
#else
    fail("dyld execution requires Linux AArch64");
#endif
    return 0;
}
