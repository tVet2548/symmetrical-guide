#pragma once

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <unistd.h>

namespace iosvm {

struct PrivateStateCheck {
    bool existed = false;
    const char* creation = "not-attempted";
    bool writable = false;
    int error = 0;
    int spaceError = 0;
    unsigned long long freeBytes = 0;
    std::string path;
};

inline PrivateStateCheck checkPrivateStateDirectory(const std::string& path,
                                                    const std::string& legacy,
                                                    bool allowCreate) {
    PrivateStateCheck result;
    result.path = path;
    struct statvfs space{};
    if (::statvfs(std::filesystem::path(path).parent_path().c_str(), &space) == 0) {
        result.freeBytes = static_cast<unsigned long long>(space.f_bavail) * space.f_frsize;
    } else {
        result.spaceError = errno;
    }
    struct stat st{};
    result.existed = ::lstat(path.c_str(), &st) == 0;
    if (!result.existed) {
        result.error = errno;
        if (result.error != ENOENT || !allowCreate) return result;
        if (legacy != path) {
            struct stat old{};
            if (::lstat(legacy.c_str(), &old) == 0) {
                std::error_code ec;
                if (!S_ISDIR(old.st_mode) || !std::filesystem::is_empty(legacy, ec)) {
                    result.path = legacy;
                    result.creation = "existing-state-needs-migration";
                    result.error = ec ? ec.value() : EEXIST;
                    return result;
                }
            } else if (errno != ENOENT) {
                result.path = legacy;
                result.error = errno;
                return result;
            }
        }
        if (::mkdir(path.c_str(), 0700) != 0) {
            result.creation = "failed";
            result.error = errno;
            return result;
        }
        result.creation = "created";
        if (::lstat(path.c_str(), &st) != 0) {
            result.error = errno;
            return result;
        }
    } else {
        result.creation = "not-needed";
    }
    if (!S_ISDIR(st.st_mode) || st.st_uid != ::geteuid() || (st.st_mode & 077)) {
        result.error = S_ISDIR(st.st_mode) ? EACCES : ENOTDIR;
        return result;
    }
    std::string probe = path + "/.write-check-XXXXXX";
    const int fd = ::mkstemp(probe.data());
    if (fd < 0) {
        result.error = errno;
        return result;
    }
    const bool wrote = ::write(fd, "x", 1) == 1;
    const int writeError = wrote ? 0 : errno;
    const int closeError = ::close(fd) == 0 ? 0 : errno;
    const int unlinkError = ::unlink(probe.c_str()) == 0 ? 0 : errno;
    result.writable = wrote;
    result.error = writeError ? writeError : closeError ? closeError : unlinkError;
    return result;
}

} // namespace iosvm
