#define _GNU_SOURCE
#include "relict-macho.h"
#include <errno.h>
#include <stddef.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

extern const unsigned char relict_macho_begin[], relict_macho_end[];

static uint32_t u32(const unsigned char *p) {
    uint32_t n;
    memcpy(&n, p, sizeof(n));
    return n;  // ARM64 Android/Linux are little endian.
}

static uint64_t u64(const unsigned char *p) {
    uint64_t n;
    memcpy(&n, p, sizeof(n));
    return n;
}

bool relict_load_macho(struct relict_macho *guest) {
    const unsigned char *p = relict_macho_begin;
    size_t size = (uintptr_t)relict_macho_end - (uintptr_t)p;
    // One __TEXT segment with __text and one LC_UNIXTHREAD (ARM_THREAD_STATE64).
    // Reject all dynamic commands and all layouts outside this bounded profile.
    errno = ENOEXEC;
    if (size < 472 || size > 32768 || u32(p) != 0xfeedfacf ||
        u32(p + 4) != 0x0100000c || u32(p + 8) != 0 || u32(p + 12) != 2 ||
        u32(p + 16) != 2 || u32(p + 20) != 440) return false;
    const unsigned char *seg = p + 32;
    const unsigned char *section = seg + 72;
    const unsigned char *thread = seg + 152;
    if (u32(seg) != 0x19 || u32(seg + 4) != 152 ||
        memcmp(seg + 8, "__TEXT\0\0\0\0\0\0\0\0\0", 16) != 0 ||
        u64(seg + 40) != 0 || u64(seg + 48) != size ||
        u32(seg + 56) != 5 || u32(seg + 60) != 5 || u32(seg + 64) != 1 ||
        memcmp(section, "__text\0\0\0\0\0\0\0\0\0", 16) != 0 ||
        u32(section + 56) != 0 || u32(thread) != 5 ||
        u32(thread + 4) != 288 || u32(thread + 8) != 6 ||
        u32(thread + 12) != 68) return false;

    uint64_t vmaddr = u64(seg + 24), vmsize = u64(seg + 32);
    uint64_t offset = u32(section + 48), length = u64(section + 40);
    uint64_t pc = u64(thread + 272);
    if (vmsize < size || vmsize > 32768 || vmaddr > UINT64_MAX - vmsize ||
        offset < 472 || offset > size || length > size - offset || length < 4 ||
        (offset | length | pc) % 4 != 0 ||
        u64(section + 32) != vmaddr + offset ||
        pc < vmaddr + offset || pc >= vmaddr + offset + length) return false;
    size_t sites[2], count = 0;
    for (size_t i = offset; i < offset + length; i += 4) {
        uint32_t word = u32(p + i);
        if ((word & 0xffe0001f) != 0xd4000001) continue;
        if (word != 0xd4001001 || count == 2 || i + 4 >= offset + length) return false;
        sites[count++] = i + 4;
    }
    if (count != 2) return false;

    unsigned char *mapped = mmap(NULL, vmsize, PROT_READ | PROT_WRITE,
                                 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (mapped == MAP_FAILED) return false;
    memcpy(mapped, p, size);
    __builtin___clear_cache((char *)mapped, (char *)mapped + size);
    if (mprotect(mapped, vmsize, PROT_READ | PROT_EXEC) != 0) {
        int saved = errno;
        munmap(mapped, vmsize);
        errno = saved;
        return false;
    }
    uintptr_t base = (uintptr_t)mapped;
    *guest = (struct relict_macho){
        .code = base + offset, .end = base + offset + length,
        .entry = base + (pc - vmaddr), .sites = {base + sites[0], base + sites[1]},
    };
    return true;
}
