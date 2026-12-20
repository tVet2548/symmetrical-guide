#pragma once

#include <array>
#include <cerrno>
#include <cstdint>
#include <fcntl.h>
#include <string>
#include <sys/stat.h>
#include <unistd.h>

namespace iosvm {

using VirtualSepKey = std::array<uint8_t, 32>;

namespace sep_key_detail {

inline bool transfer(int fd, VirtualSepKey& bytes, bool writing) {
    size_t done = 0;
    while (done < bytes.size()) {
        const auto n = writing ? ::write(fd, bytes.data() + done, bytes.size() - done)
                               : ::read(fd, bytes.data() + done, bytes.size() - done);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        done += static_cast<size_t>(n);
    }
    return true;
}

} // namespace sep_key_detail

// stateDir must be a caller-owned private directory, outside guest storage and
// snapshots. Provision only when enabling the real virtual keystore backend.
inline bool loadOrCreateVirtualSepKey(const std::string& stateDir, VirtualSepKey& key,
                                     const std::string& stateFile = "sep-key-v1.bin",
                                     bool allowCreate = true) {
    // Do not retain a previous key if a reload fails.
    key.fill(0);
    // Only accept a single file name under the already validated directory.
    if (stateDir.empty() || stateFile.empty() || stateFile == "." || stateFile == ".." ||
        stateFile.find('/') != std::string::npos || stateFile.find('\0') != std::string::npos)
        return false;
    const int dir = ::open(stateDir.c_str(), O_DIRECTORY | O_NOFOLLOW | O_RDONLY | O_CLOEXEC);
    if (dir < 0) return false;
    struct stat st{};
    if (::fstat(dir, &st) != 0 || st.st_uid != ::geteuid() || (st.st_mode & 0077) != 0) {
        ::close(dir);
        return false;
    }

    auto readKey = [&]() {
        const int fd = ::openat(dir, stateFile.c_str(), O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) return errno == ENOENT ? 0 : -1;
        struct stat file{};
        const bool valid = ::fstat(fd, &file) == 0 && S_ISREG(file.st_mode) &&
                           file.st_uid == ::geteuid() && (file.st_mode & 0077) == 0 &&
                           file.st_size == static_cast<off_t>(key.size()) &&
                           sep_key_detail::transfer(fd, key, false);
        ::close(fd);
        return valid ? 1 : -1;
    };

    const int readResult = readKey();
    bool ok = readResult == 1;
    if (readResult == 0 && allowCreate) {
        const int random = ::open("/dev/urandom", O_RDONLY | O_CLOEXEC);
        if (random >= 0) {
            VirtualSepKey nonce{};
            const bool generated = sep_key_detail::transfer(random, key, false) &&
                                   sep_key_detail::transfer(random, nonce, false);
            ::close(random);
            if (generated) {
                // Publish the complete file atomically without overwriting a key
                // created by another instance. All operations use the opened
                // directory so a path rename cannot redirect the temporary file.
                constexpr char hex[] = "0123456789abcdef";
                std::string temp = ".sep-key-";
                for (size_t i = 0; i < 16; ++i) {
                    temp += hex[nonce[i] >> 4];
                    temp += hex[nonce[i] & 0xf];
                }
                const int fd = ::openat(dir, temp.c_str(),
                                        O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
                if (fd >= 0) {
                    const bool saved = sep_key_detail::transfer(fd, key, true) && ::fsync(fd) == 0;
                    const bool closed = ::close(fd) == 0;
                    if (saved && closed) {
                        if (::linkat(dir, temp.c_str(), dir, stateFile.c_str(), 0) == 0) {
                            ok = ::fsync(dir) == 0;
                        } else if (errno == EEXIST) {
                            ok = readKey() == 1 && ::fsync(dir) == 0;
                        }
                    }
                    ::unlinkat(dir, temp.c_str(), 0);
                }
            }
        }
    }
    ::close(dir);
    if (!ok) key.fill(0);
    return ok;
}

} // namespace iosvm
