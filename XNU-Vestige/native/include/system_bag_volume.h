#pragma once
#ifdef IOSVM_SEP_OPENSSL
#include "virtual_system_bag.h"
#include "restore_volume.h"
#include "system_bag_envelope.h"

namespace iosvm::bag_volume {
// Offline initialization of the exact, single-leaf HFS+ seed only.
// Never modify the catalog of an existing or mounted volume.
constexpr off_t catalog = 14346 * 4096;
constexpr uint32_t block = 25610;
constexpr size_t node = 8192;

inline uint32_t get(const uint8_t* p, unsigned n = 4) {
    uint32_t x = 0;
    while (n--) x = (x << 8) | *p++;
    return x;
}
inline void put(uint8_t* p, uint32_t x, unsigned n = 4) {
    while (n) { p[--n] = static_cast<uint8_t>(x); x >>= 8; }
}
inline size_t name(uint8_t* p, const char* text) {
    const size_t n = strlen(text);
    put(p, n, 2);
    for (size_t i = 0; i < n; ++i) put(p+2+2*i, text[i], 2);
    return 2+2*n;
}

template<size_t N>
inline bool install(int fd, const std::array<uint8_t,N>& plist) {
    uint8_t leaf[node]{};
    if (pread(fd, leaf, node, catalog+node) != node || get(leaf+10,2) != 6 ||
        get(leaf+node-10,2) != 710 || get(leaf+node-14,2) != 800) return false;
    // Preserve journal threads (CNIDs 16 and 17) while inserting root
    // children in HFS+ sort order. Only initialize a pristine seed.
    uint8_t journal[90];
    memcpy(journal, leaf+710, sizeof(journal));
    memset(leaf+710, 0, sizeof(journal));
    constexpr unsigned records = 22;
    put(leaf+34, 7); // two journal files, db, keybags, mobile, root, tmp
    put(leaf+10, records, 2);
    auto offset = [&](size_t i, size_t value) { put(leaf+node-2*(i+1), value, 2); };
    auto entry = [&](size_t pos, uint32_t parent, const char* text, uint32_t id, unsigned mode, unsigned children = 0, unsigned owner = 0) {
        const bool file = (mode & 0170000) == 0100000;
        auto* k = leaf+pos;
        put(k+2, parent);
        size_t key = 6+name(k+6, text);
        put(k, key-2, 2);
        auto* r = k+key;
        put(r, file ? 2 : 1, 2);
        if (file) put(r+2, 2, 2);
        else put(r+4, children);
        put(r+8, id);
        memcpy(r+12, leaf+42, 8);
        put(r+32, owner);
        put(r+36, owner);
        put(r+42, mode, 2);
        if (file) {
            put(r+44, 1);
            put(r+92, plist.size());
            put(r+100, 1);
            put(r+104, block);
            put(r+108, 1);
        }
        return pos + key + (file ? 248 : 88);
    };
    auto thread = [&](size_t pos, uint32_t id, uint32_t parent, const char* text, bool file) {
        auto* k = leaf+pos;
        put(k, 6, 2);
        put(k+2, id);
        put(k+8, file ? 4 : 3, 2);
        put(k+12, parent);
        return pos+16+name(k+16, text);
    };
    // restored_external +0x1d650 copies /private/var. See docs/backboardd_launch.md.
    size_t pos = 710;
    unsigned index = 5;
    auto append = [&](size_t end) { pos = end; offset(index++, pos); };
    append(entry(pos, 2, "db", 20, 0040755, 1));
    append(entry(pos, 2, "keybags", 18, 0040700, 1));
    append(entry(pos, 2, "mobile", 23, 0040711, 0, 501));
    append(entry(pos, 2, "root", 24, 0040750, 1));
    append(entry(pos, 2, "tmp", 21, 0041777));
    memcpy(leaf+pos, journal, sizeof(journal));
    offset(index++, pos+34);
    append(pos+sizeof(journal));
    append(thread(pos, 18, 2, "keybags", false));
    append(entry(pos, 18, "systembag.kb", 19, 0100600));
    append(thread(pos, 19, 18, "systembag.kb", true));
    append(thread(pos, 20, 2, "db", false));
    append(entry(pos, 20, "timezone", 22, 0040755));
    append(thread(pos, 21, 2, "tmp", false));
    append(thread(pos, 22, 20, "timezone", false));
    append(thread(pos, 23, 2, "mobile", false));
    append(thread(pos, 24, 2, "root", false));
    append(entry(pos, 24, "Library", 25, 0040700));
    append(thread(pos, 25, 24, "Library", false));
    if (index != records+1) return false;

    for (off_t at : {off_t(1024), off_t(RestoreVolume::size-1024)}) {
        uint8_t h[512];
        if (pread(fd,h,sizeof(h),at) != sizeof(h) || get(h) != 0x482b0004 ||
            get(h+52) != block || get(h+64) != 18 || get(h+288) != 14346) return false;
        put(h+32,3);
        put(h+36,7);
        put(h+48,get(h+48)-1);
        put(h+52,block+1);
        put(h+64,26);
        if (pwrite(fd,h,sizeof(h),at) != sizeof(h)) return false;
    }
    uint8_t bit = 0;
    const off_t map = 4096+block/8;
    if (pread(fd,&bit,1,map) != 1 || bit != 0) return false;
    bit = 0x80 >> (block%8);
    uint8_t count[4];
    put(count,records);
    return pwrite(fd,&bit,1,map) == 1 && pwrite(fd,count,4,catalog+20) == 4 &&
           pwrite(fd,leaf,node,catalog+node) == node &&
           pwrite(fd,plist.data(),plist.size(),block*4096) == ssize_t(plist.size());
}
// Resolve the file record again on cold boot. Fail closed if a catalog
// split, relocation or replacement makes the seed layout unrecognizable.
inline bool reload(int fd, VirtualSystemBag& bag, const VirtualSepKey& key, const std::vector<uint8_t>* sector = nullptr,
                   off_t* legacySizeOffset = nullptr) {
    // The guest can split the seed catalog. Walk its live leaf chain,
    // bounded by the original contiguous catalog extent (no overflow extents).
    uint8_t header[40];
    uint8_t extent[8];
    if (pread(fd,extent,sizeof(extent),1024+288) != sizeof(extent) ||
        get(extent) != catalog/4096 || get(extent+4) != 1024 ||
        pread(fd,header,sizeof(header),catalog) != sizeof(header) ||
        header[8] != 1 || get(header+32,2) != node) return false;
    const auto nodes = get(header+36);
    if (!nodes || nodes > 1024*4096/node) return false;
    auto index = get(header+24);
    uint32_t prev = 0;
    uint8_t leaf[node];
    uint8_t target[32]{};
    put(target,30,2);
    put(target+2,18);
    name(target+6,"systembag.kb");
    for (uint32_t visited = 0; index && visited < nodes; ++visited) {
        if (index >= nodes || pread(fd,leaf,node,catalog+index*node) != node ||
            leaf[8] != 0xff || get(leaf+4) != prev) return false;
        const unsigned count = get(leaf+10,2);
        if (count >= node/2) return false;
        for (unsigned i=0; i<count; ++i) {
            unsigned pos = get(leaf+node-2*(i+1),2);
            if (pos > node-280 || memcmp(leaf+pos,target,sizeof(target))) continue;
            auto* record = leaf+pos+32;
            VirtualSystemBag::Plist plist{};
            if (get(record,2)!=2 || get(record+8)!=19 || get(record+88)!=0 ||
                get(record+104)!=block ||
                get(record+108)!=1) return false;
            if (sector) {
                Envelope envelope{};
                WipeInfo info{};
                return get(record+92)==envelope.size() &&
                    pread(fd,envelope.data(),envelope.size(),block*4096)==ssize_t(envelope.size()) &&
                    findWipeInfo(*sector,info) && unseal(info,envelope,plist) && bag.restore(key,plist);
            }
            if (legacySizeOffset)
                *legacySizeOffset = catalog + index*node + pos + 32 + 92;
            return get(record+92)==plist.size() && pread(fd,plist.data(),plist.size(),block*4096)==ssize_t(plist.size()) &&
                   bag.restore(key,plist);
        }
        prev = index;
        index = get(leaf);
    }
    return false;
}
} // namespace iosvm::bag_volume
#endif
