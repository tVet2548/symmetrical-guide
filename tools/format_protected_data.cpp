// Offline experiment: build a fresh protected Data volume from an intact
// state directory. Only the system bag and SEP state are carried forward.
#include "system_bag_volume.h"
#include <filesystem>
#include <iostream>

using namespace iosvm;
namespace fs = std::filesystem;

static bool format(const fs::path& source, const fs::path& destination) {
    RestoreVolume original, fresh;
    VirtualSepKey key{};
    VirtualSystemBag bag;
    bag_volume::Envelope envelope{};
    std::vector<uint8_t> locker;
    auto reject = [](int) { return false; };
    // Opening a legacy state can publish missing readiness markers. Require
    // both markers up front so this offline conversion leaves the source alone.
    for (const char* name : {"data-v1.ready", "effaceable-v1.ready"}) {
        struct stat st{};
        if (lstat((source / name).c_str(), &st) != 0 || !S_ISREG(st.st_mode)) return false;
    }
    if (!original.open(source, false, reject, [&](int fd) {
        return loadOrCreateVirtualSepKey(source, key, "sep-key-v1.bin", false) &&
            original.loadLocker(locker, false) && bag_volume::reload(fd, bag, key, &locker) &&
            pread(fd, envelope.data(), envelope.size(), bag_volume::block * 4096) ==
                ssize_t(envelope.size());
    })) return false;

    if (mkdir(destination.c_str(), 0700)) return false;
    // Use the already validated key bytes rather than reopening the source key.
    int keyFd = ::open((destination / "sep-key-v1.bin").c_str(),
                       O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (keyFd < 0) return false;
    const bool keyWritten = write(keyFd, key.data(), key.size()) == ssize_t(key.size()) &&
        fsync(keyFd) == 0;
    if (::close(keyFd) != 0 || !keyWritten) return false;

    auto initialize = [&](int fd) {
        constexpr uint32_t contentProtectionMask = 0x40000000;
        for (const off_t header : {off_t{1024}, off_t{RestoreVolume::size - 1024}}) {
            uint8_t attrs[4];
            if (pread(fd, attrs, sizeof(attrs), header + 4) != sizeof(attrs)) return false;
            bag_volume::put(attrs, bag_volume::get(attrs) | contentProtectionMask);
            if (pwrite(fd, attrs, sizeof(attrs), header + 4) != sizeof(attrs)) return false;
        }
        VirtualSystemBag restored;
        std::vector<uint8_t> persisted;
        return bag_volume::install(fd, envelope) &&
            fresh.saveLocker(locker.data(), locker.size()) &&
            fresh.loadLocker(persisted, false) && persisted == locker &&
            bag_volume::reload(fd, restored, key, &persisted);
    };
    return fresh.open(destination, true, initialize, reject) && fresh.close();
}

int main(int argc, char** argv) {
    if (argc == 3 && format(argv[1], argv[2])) return 0;
    std::cerr << "Use: format_protected_data OLD_STATE NEW_STATE. "
                 "Use an offline VM and a nonexistent destination; discard any partial output.\n";
    return 1;
}
