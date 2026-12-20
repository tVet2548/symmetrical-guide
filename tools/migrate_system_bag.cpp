// Offline conversion: write a new state directory. Never edit the source catalog.
#include "system_bag_volume.h"
#include <filesystem>
#include <iostream>

using namespace iosvm;
namespace fs = std::filesystem;

// Preserve existing records, including a previously provisioned D-key.
static bool prependBag(std::vector<uint8_t>& sector, bag_volume::WipeInfo& info) {
    std::vector<uint8_t> seed(4096);
    if (!bag_volume::seedWipeInfo(seed, info)) return false;
    for (size_t i = 0; i < sector.size(); i += 1024) {
        auto p = sector.data()+i;
        auto crc = bag_volume::lockerCrc(p);
        if (memcmp(p+60, &crc, 4)) return false;
        size_t off = 64;
        while (off+8 <= 1024 && p[off] == 0x6b && p[off+1] == 0x4c) {
            if (!memcmp(p+off+4, bag_volume::bagTag, 4)) return false;
            off += 8 + (p[off+2] | (p[off+3]<<8));
        }
        if (off > 964) return false;
        for (size_t j = off; j < 1024; ++j)
            if (p[j]) return false;
        memmove(p+124, p+64, off-64);
        memcpy(p+64, seed.data()+64, 60);
        crc = bag_volume::lockerCrc(p);
        memcpy(p+60, &crc, 4);
    }
    return true;
}

static bool migrate(const fs::path& src, const fs::path& dst) {
    RestoreVolume volume;
    VirtualSepKey key{};
    VirtualSystemBag bag;
    off_t offset = 0;
    auto noInit = [](int) { return false; };
    auto readOld = [&](int fd) {
        return loadOrCreateVirtualSepKey(src, key, "sep-key-v1.bin", false) &&
               bag_volume::reload(fd, bag, key, nullptr, &offset);
    };
    std::vector<uint8_t> sector;
    bag_volume::WipeInfo info{};
    VirtualSystemBag::Blob blob{};
    bag_volume::Envelope envelope{};
    if (!volume.open(src, false, noInit, readOld) || !volume.loadLocker(sector, false) ||
        !prependBag(sector, info) || !bag.save(VirtualSystemBag::system, blob) ||
        !bag_volume::seal(info, VirtualSystemBag::encode(blob), envelope)) return false;

    if (mkdir(dst.c_str(), 0700)) return false;
    for (const char* name : {"data-v1.hfs", "sep-key-v1.bin"})
        if (!fs::copy_file(src/name, dst/name)) return false;
    RestoreVolume copy;
    auto writeCopy = [&](int fd) {
        uint8_t length[4];
        bag_volume::put(length, envelope.size());
        return pwrite(fd, length, sizeof(length), offset) == sizeof(length) &&
               pwrite(fd, envelope.data(), envelope.size(), bag_volume::block*4096) == ssize_t(envelope.size()) &&
               copy.saveLocker(sector.data(), sector.size()) && copy.loadLocker(sector, false) &&
               bag_volume::reload(fd, bag, key, &sector);
    };
    return copy.open(dst, false, noInit, writeCopy) && copy.close();
}

int main(int argc, char** argv) {
    if (argc == 3 && migrate(argv[1], argv[2])) return 0;
    std::cerr << "Use: migrate_system_bag OLD_STATE NEW_STATE. Conversion failed; do not use partial output.\n";
    return 1;
}
