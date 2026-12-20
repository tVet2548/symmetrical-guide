#include "restore_volume.h"
#include <cassert>
#include <filesystem>
using namespace iosvm;
int main() {
    char path[] = "/tmp/restore-XXXXXX";
    assert(mkdtemp(path));
    RestoreVolume a,b;
    int created = 0;
    auto init = [&](int) { ++created; return true; };
    auto accept = [](int) { return true; };
    assert(!a.open(path, false, init, accept));
    assert(a.open(path, true, init, accept));
    uint8_t src[] = {1,2,3}, dst[3]{};
    assert(!b.open(path, true, init, accept));
    assert(a.write(40959, src, 3));
    assert(!a.write(a.size-2, src, 3));
    assert(a.close());
    assert(b.open(path, true, init, accept));
    assert(b.read(40959, dst, 3) && dst[0]==1 && dst[1]==2 && dst[2]==3);
    assert(b.close());
    std::filesystem::resize_file(std::string(path)+"/data-v1.hfs", 12);
    assert(!b.open(path, true, init, accept));
    std::filesystem::remove(std::string(path)+"/data-v1.hfs");
    assert(!b.open(path, true, init, accept));
    assert(created == 1);
    std::filesystem::remove_all(path);
}
