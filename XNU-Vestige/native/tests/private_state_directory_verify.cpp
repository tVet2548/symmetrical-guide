#include "private_state_directory.h"

#include <cassert>
#include <fstream>
#include <iostream>

int main() {
    namespace fs = std::filesystem;
    char temp[] = "/tmp/relict-state-XXXXXX";
    assert(::mkdtemp(temp));
    const fs::path base(temp);
    const auto legacy = (base / "legacy").string();
    const auto state = (base / "private").string();
    fs::create_directory(legacy);
    auto check = iosvm::checkPrivateStateDirectory(state, legacy, false);
    assert(check.error == ENOENT && !fs::exists(state));
    std::ofstream(fs::path(legacy) / "existing") << "keep";
    check = iosvm::checkPrivateStateDirectory(state, legacy, true);
    assert(check.error == EEXIST && check.path == legacy && !fs::exists(state));
    assert(fs::exists(fs::path(legacy) / "existing"));
    fs::remove(fs::path(legacy) / "existing");
    check = iosvm::checkPrivateStateDirectory(state, legacy, true);
    assert(check.error == 0 && check.writable && !check.existed);
    assert(fs::is_empty(state));
    check = iosvm::checkPrivateStateDirectory(state, legacy, false);
    assert(check.error == 0 && check.writable && check.existed);
    assert(::chmod(state.c_str(), 0755) == 0);
    check = iosvm::checkPrivateStateDirectory(state, legacy, true);
    assert(check.error == EACCES && !check.writable);
    fs::remove(state);
    fs::create_directory_symlink(legacy, state);
    assert(iosvm::checkPrivateStateDirectory(state, legacy, true).error == ENOTDIR);
    fs::remove_all(base);
    std::cout << "Private state directory checks passed\n";
}
