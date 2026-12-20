#include "sep_read_trace.h"
#include <cassert>

int main() {
    // Synthetic transport metadata only. No guest memory or keybag response.
    iosvm::SepReadTrace watch;
    unsigned count = 0;
    auto emit = [&](unsigned offset, unsigned length) {
        assert(offset == 0 && length == 2);
        ++count;
    };
    constexpr uint64_t rx = (uint64_t{4} << 48) | (uint64_t{8} << 32) | 0x018412;
    watch.request(1, 0x4000);
    watch.reply(rx ^ 0x10000); // wrong sequence
    watch.read(0x4008, 2, emit);
    assert(count == 0);
    watch.reply(rx);
    watch.read(0x400c, 4, emit);
    assert(count == 0);
    for (unsigned i = 0; i < 40; ++i) watch.read(0x4006, 4, emit);
    assert(count == 32);
    watch.request(1, 0x4000);
    watch.reply(rx | 0xff000000);
    watch.read(0x4008, 2, emit);
    assert(count == 32);
    watch.request(1, 0x4000);
    watch.reply(rx);
    watch.reset();
    watch.read(0x4008, 2, emit);
    assert(count == 32);
}
