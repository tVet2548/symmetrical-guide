#pragma once

#include <atomic>
#include <cstdint>
#include <algorithm>

namespace iosvm {

// Host diagnostic only. See docs/sep_reply_semantics.md for the RX fields.
// The mailbox mutex serializes request/reply; CPU reads can run concurrently.
class SepReadTrace {
public:
    void reset() {
        active_.store(0);
        pending_ = false;
    }

    void request(uint8_t sequence, uint32_t outputOffset) {
        reset();
        sequence_ = sequence;
        output_ = outputOffset;
        pending_ = true;
    }

    void reply(uint64_t word) {
        if (!pending_ || (word & 0x80ff) != 0x8012 ||
            static_cast<uint8_t>(word >> 16) != sequence_) return;
        pending_ = false;
        const uint32_t start = (word >> 32) & 0xffff;
        const uint32_t size = word >> 48;
        if (static_cast<uint8_t>(word >> 24) || !size || start + size > 0x4000) return;
        // Low 32 bits: RAM offset. Next 16: length. High 16: remaining events.
        active_.store((uint64_t{32} << 48) | (uint64_t{size} << 32) | (output_ + start));
    }

    template<class Emit>
    void read(uint32_t offset, uint32_t bytes, Emit emit) {
        auto range = active_.load(std::memory_order_relaxed);
        while (range) {
            const uint32_t start = range;
            const uint32_t end = start + ((range >> 32) & 0xffff);
            const uint32_t lo = std::max(start, offset);
            const uint32_t hi = std::min(end, offset + bytes);
            if (lo >= hi) return;
            const uint64_t next = (range >> 48) == 1 ? 0 : range - (uint64_t{1} << 48);
            if (active_.compare_exchange_weak(range, next)) {
                emit(lo - start, hi - lo);
                return;
            }
        }
    }

private:
    std::atomic<uint64_t> active_{0};
    uint32_t output_ = 0;
    uint8_t sequence_ = 0;
    bool pending_ = false;
};

} // namespace iosvm
