#pragma once

#include <array>
#include <cstdint>

namespace iosvm {

// Fixed-width state is stored in native snapshots. Append a new version if
// changing its layout.
struct S8000AesState {
    struct Key {
        std::array<uint8_t, 32> bytes{};
        uint32_t length = 0;
        uint32_t mode = 0;
        uint32_t encrypt = 0;
    };
    std::array<Key, 2> keys{};
    std::array<std::array<uint8_t, 16>, 4> iv{};
    std::array<uint32_t, 32> fifo{};
    uint32_t fifoUsed = 0;
    uint32_t running = 0;
    uint32_t irqStatus = 0;
    uint32_t irqEnable = 0;
    uint32_t flag = 0;
    uint32_t watermark = 0;
};

} // namespace iosvm
