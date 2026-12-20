#include "virtual_sep_key.h"

#include <cassert>
#include <filesystem>
#include <fstream>
#include <iostream>

using iosvm::VirtualSepKey;
using iosvm::loadOrCreateVirtualSepKey;

int main() {
    namespace fs = std::filesystem;
    char fixture[] = "/tmp/virtual-sep-key-test-XXXXXX";
    assert(::mkdtemp(fixture) != nullptr);
    const fs::path first(fixture);
    const auto second = first / "second";
    assert(::mkdir(second.c_str(), 0700) == 0);

    VirtualSepKey key{}, reloaded{}, other{};
    assert(!loadOrCreateVirtualSepKey(first, reloaded, "sep-key-v1.bin", false));
    assert(reloaded == VirtualSepKey{} && !fs::exists(first / "sep-key-v1.bin"));
    assert(loadOrCreateVirtualSepKey(first, key));
    assert(key != VirtualSepKey{});
    assert(loadOrCreateVirtualSepKey(first, reloaded, "sep-key-v1.bin", false) && key == reloaded);
    assert(loadOrCreateVirtualSepKey(second, other) && key != other);

    const auto file = first / "sep-key-v1.bin";
    struct stat st{};
    assert(::stat(file.c_str(), &st) == 0 && (st.st_mode & 0777) == 0600);
    assert(::chmod(file.c_str(), 0644) == 0);
    assert(!loadOrCreateVirtualSepKey(first, reloaded) && reloaded == VirtualSepKey{});
    assert(::chmod(file.c_str(), 0600) == 0);
    fs::resize_file(file, 1);
    assert(!loadOrCreateVirtualSepKey(first, reloaded) && fs::file_size(file) == 1);

    assert(fs::remove(file));
    fs::create_symlink(second / file.filename(), file);
    assert(!loadOrCreateVirtualSepKey(first, reloaded));
    assert(loadOrCreateVirtualSepKey(second, reloaded) && reloaded == other);
    assert(fs::remove_all(first) > 0);
    std::cout << "virtual SEP key persistence and invalid-state tests passed\n";
}
