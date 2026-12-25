#pragma once

#include "vm_config.h"

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <new>

namespace iosvm {

// Top-down BGRA8. The caller must hold a readable mapping covering byteCount
// and wait for the producer fence before submitting. No guest pointers persist.
struct ReadyBgraFrame {
    const uint8_t* pixels;
    size_t byteCount;
    size_t strideBytes;
    uint32_t width;
    uint32_t height;
    uint64_t sequence;
};

// One pending frame, one frame being presented. submit() and captureLatest()
// may run off the render thread. Join producers and capture readers before
// destroying the mailbox.
class FrameMailbox {
public:
    static constexpr size_t kPackedRgbaBytes = size_t{kGuestFbWidth} * kGuestFbHeight * 4U;

    // Give the returned token to the producer for this surface/stream only.
    // Zero is invalid. A replacement producer can restart its sequence at 0.
    uint64_t begin() {
        std::lock_guard<std::mutex> guard(mutex_);
        pending_ = seen_ = false;
        active_ = generation_ != UINT64_MAX;
        return active_ ? ++generation_ : 0;
    }

    void stop() {
        std::lock_guard<std::mutex> guard(mutex_);
        pending_ = active_ = false;
        front_.reset();
        back_.reset();
    }

    bool submit(uint64_t generation, const ReadyBgraFrame& frame) {
        constexpr size_t row = kGuestFbWidth * 4U;
        // Last row need not include padding. Bound stride before multiplying.
        if (!frame.pixels || frame.width != kGuestFbWidth || frame.height != kGuestFbHeight ||
            frame.strideBytes < row || frame.byteCount < row ||
            frame.strideBytes > (frame.byteCount - row) / (kGuestFbHeight - 1U)) {
            return false;
        }
        std::lock_guard<std::mutex> guard(mutex_);
        if (!active_ || generation != generation_ || (seen_ && frame.sequence <= last_)) {
            return false;
        }
        if (!back_) {
            back_.reset(new (std::nothrow) uint8_t[kPackedRgbaBytes]);
            if (!back_) return false;
        }
        for (size_t y = 0; y < kGuestFbHeight; ++y) {
            const auto* src = frame.pixels + y * frame.strideBytes;
            auto* dst = back_.get() + y * row;
            for (size_t x = 0; x < row; x += 4) {
                dst[x] = src[x + 2];
                dst[x + 1] = src[x + 1];
                dst[x + 2] = src[x];
                dst[x + 3] = src[x + 3];
            }
        }
        last_ = frame.sequence;
        seen_ = pending_ = true;
        return true;
    }

    // Packed RGBA remains valid through concurrent submits, until the next
    // successful take or stop. Never hold the producer lock during an EGL swap.
    const uint8_t* takeLatest() {
        std::lock_guard<std::mutex> guard(mutex_);
        if (!pending_) return nullptr;
        front_.swap(back_);
        pending_ = false;
        return front_.get();
    }

    // Copy the latest accepted frame (pending or taken) into caller-owned
    // storage without advancing presentation. The sequence and pixels belong
    // to the same frame. Leave both outputs untouched on failure.
    bool captureLatest(uint64_t generation, uint8_t* rgba, size_t byteCount, uint64_t& sequence) {
        if (!rgba || byteCount < kPackedRgbaBytes) return false;
        std::lock_guard<std::mutex> guard(mutex_);
        if (!active_ || generation != generation_ || !seen_) return false;
        std::memcpy(rgba, (pending_ ? back_ : front_).get(), kPackedRgbaBytes);
        sequence = last_;
        return true;
    }

private:
    std::mutex mutex_;
    std::unique_ptr<uint8_t[]> front_, back_;
    uint64_t generation_ = 0;
    uint64_t last_ = 0;
    bool active_ = false;
    bool seen_ = false;
    bool pending_ = false;
};

} // namespace iosvm
