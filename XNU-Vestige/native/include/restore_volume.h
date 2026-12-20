#pragma once
#include "hfs_data_seed.h"
#include <cerrno>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include <string>
#ifdef IOSVM_SEP_OPENSSL
#include <cstring>
#include <vector>
#include <openssl/rand.h>
#endif

namespace iosvm {

// The synthesized second GPT partition only. Never open a device node or
// replace an existing image on failure. The directory lock spans the VM run.
class RestoreVolume {
    int dir_ = -1, fd_ = -1;
    static constexpr char name[] = "data-v1.hfs";
    // A missing disk after a successful publication is not a fresh restore.
    static constexpr char marker[] = "data-v1.ready";
    bool markReady(const char* file = marker) const {
        int fd = openat(dir_, file, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd < 0) return errno == EEXIST;
        const bool ok = fsync(fd) == 0;
        return ::close(fd) == 0 && ok && fsync(dir_) == 0;
    }
public:
    static constexpr uint64_t size = 1ULL << 30;
    RestoreVolume() = default;
    RestoreVolume(const RestoreVolume&) = delete;
    ~RestoreVolume() { close(); }

    bool close() {
        bool ok = sync();
        if (fd_ >= 0 && ::close(fd_) != 0) ok = false;
        if (dir_ >= 0) ::close(dir_);
        fd_ = dir_ = -1;
        return ok;
    }

    bool sync() const { return fd_ < 0 || ::fsync(fd_) == 0; }

    template<class Initialize, class Reload>
    bool open(const std::string& path, bool allowCreate, Initialize initialize, Reload reload) {
        if (!close()) return false;
        dir_ = ::open(path.c_str(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
        struct stat st{};
        if (dir_ < 0 || fstat(dir_, &st) || st.st_uid != geteuid() || (st.st_mode & 077) ||
            flock(dir_, LOCK_EX | LOCK_NB)) return false;
        if (fstatat(dir_, name, &st, AT_SYMLINK_NOFOLLOW) == 0) {
            if (!S_ISREG(st.st_mode) || st.st_uid != geteuid() || st.st_nlink != 1 ||
                (st.st_mode & 077) || st.st_size != size) return false;
            fd_ = openat(dir_, name, O_RDWR | O_NOFOLLOW | O_CLOEXEC);
            return fd_ >= 0 && reload(fd_) && markReady();
        }
        if (!allowCreate || errno != ENOENT ||
            fstatat(dir_, marker, &st, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT) return false;
        constexpr char tmp[] = "data-v1.staging";
        if (unlinkat(dir_, tmp, 0) && errno != ENOENT) return false;
        fd_ = openat(dir_, tmp, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd_ < 0 || ftruncate(fd_, size)) return false;
        for (const auto& word : kHfsDataSeed) {
            uint32_t be = __builtin_bswap32(word.value);
            if (pwrite(fd_, &be, sizeof(be), word.offset) != sizeof(be)) return false;
        }
        return initialize(fd_) && sync() && renameat(dir_, tmp, dir_, name) == 0 && fsync(dir_) == 0 && markReady();
    }

#ifdef IOSVM_SEP_OPENSSL
    // D10AP NSID 6 is a single 4 KiB sector. Use the same private, locked
    // state directory as Data, publishing a full sector before acknowledging.
    static constexpr size_t lockerSize = 4096;
    bool saveLocker(const uint8_t* sector, size_t bytes) const {
        if (fd_ < 0 || bytes != lockerSize) return false;
        constexpr char tmp[] = "effaceable-v1.staging";
        if (unlinkat(dir_, tmp, 0) && errno != ENOENT) return false;
        int out = openat(dir_, tmp, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (out < 0) return false;
        bool ok = pwrite(out,sector,bytes,0) == ssize_t(bytes) && fsync(out) == 0;
        return ::close(out) == 0 && ok &&
               renameat(dir_,tmp,dir_,"effaceable-v1.bin") == 0 && fsync(dir_) == 0;
    }

    bool loadLocker(std::vector<uint8_t>& sector, bool allowCreate) const {
        if (fd_ < 0) return false;
        constexpr char ready[] = "effaceable-v1.ready";
        std::vector<uint8_t> data(lockerSize, 0);
        struct stat st{};
        int in = openat(dir_, "effaceable-v1.bin", O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (in >= 0) {
            const bool ok = !fstat(in,&st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
                st.st_nlink == 1 && !(st.st_mode & 077) && st.st_size == lockerSize &&
                pread(in,data.data(),lockerSize,0) == ssize_t(lockerSize);
            if (::close(in) || !ok) return false;
        } else {
            if (!allowCreate || errno != ENOENT ||
                !fstatat(dir_,ready,&st,AT_SYMLINK_NOFOLLOW) || errno != ENOENT) return false;
            // 15G77 AppleEffaceableStorage format (0x657c4e4, 0x657d644).
            // Four masked copies of a generation-one, empty 960-byte locker.
            constexpr uint8_t header[16] = {0x65,0x63,0x61,0x46,1,0,0,0,1};
            for (size_t i=0; i<lockerSize; i+=1024) {
                if (RAND_bytes(data.data()+i+16,16) != 1) return false;
                for (size_t j=0; j<16; ++j) data[i+j] = header[j] ^ data[i+j+16];
                data[i+56] = 1;
                // CRC32(header || zero[24] || LE32(1) || zero[960]).
                constexpr uint8_t crc[] = {0xc4,0xab,0xea,0x9a};
                std::memcpy(data.data()+i+60,crc,sizeof(crc));
            }
            if (!saveLocker(data.data(),data.size())) return false;
        }
        if (!markReady(ready)) return false;
        sector.swap(data);
        return true;
    }
#endif

    bool read(uint64_t off, uint8_t* dst, size_t len) const {
        return off <= size && len <= size-off && pread(fd_, dst, len, off) == ssize_t(len);
    }

    bool write(uint64_t off, const uint8_t* src, size_t len) const {
        return off <= size && len <= size-off && pwrite(fd_, src, len, off) == ssize_t(len);
    }
};
} // namespace iosvm
