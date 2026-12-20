#include "frame_mailbox.h"

#include <cassert>
#include <thread>
#include <vector>

using namespace iosvm;

int main() {
    constexpr size_t row = kGuestFbWidth * 4U;
    constexpr size_t stride = row + 72;
    constexpr size_t bytes = (kGuestFbHeight - 1U) * stride + row;
    std::vector<uint8_t> pixels(bytes, 0xee);
    pixels[0] = 1;
    pixels[1] = 2;
    pixels[2] = 3;
    pixels[3] = 4;
    pixels[stride] = 5;
    pixels[bytes - 4] = 6;
    pixels.back() = 7;

    FrameMailbox box;
    ReadyBgraFrame frame{pixels.data(), bytes, stride, kGuestFbWidth, kGuestFbHeight, 0};
    assert(!box.submit(0, frame));
    auto token = box.begin();
    assert(token != 0);
    auto bad = frame;
    bad.pixels = nullptr;
    assert(!box.submit(token, bad));
    bad = frame;
    bad.height--;
    assert(!box.submit(token, bad));
    bad = frame;
    bad.width++;
    assert(!box.submit(token, bad));
    bad = frame;
    bad.byteCount--;
    assert(!box.submit(token, bad));
    bad.byteCount = 0;
    assert(!box.submit(token, bad));
    bad = frame;
    bad.strideBytes = row - 1;
    assert(!box.submit(token, bad));
    bad.strideBytes = SIZE_MAX;
    assert(!box.submit(token, bad));
    assert(!box.takeLatest());

    assert(box.submit(token, frame));
    pixels[0] = 0xff;
    const auto* rgba = box.takeLatest();
    assert(rgba && rgba[0] == 3 && rgba[1] == 2 && rgba[2] == 1 && rgba[3] == 4);
    assert(rgba[row + 2] == 5);
    assert(rgba[row * kGuestFbHeight - 2] == 6 && rgba[row * kGuestFbHeight - 1] == 7);
    assert(!box.submit(token, frame));
    assert(!box.takeLatest());

    // Simulate a busy render thread: a producer must not mutate its front buffer.
    std::thread producer([&] {
        for (uint64_t i = 1; i <= 8; ++i) {
            frame.sequence = i;
            pixels[0] = static_cast<uint8_t>(i);
            assert(box.submit(token, frame));
        }
        frame.sequence = 7;
        assert(!box.submit(token, frame));
    });
    producer.join();
    assert(rgba[2] == 1);
    rgba = box.takeLatest();
    assert(rgba && rgba[2] == 8);
    assert(!box.takeLatest());

    frame.sequence = 9;
    assert(box.submit(token, frame));
    box.stop();
    assert(!box.takeLatest());
    frame.sequence = 10;
    assert(!box.submit(token, frame));
    auto next = box.begin();
    assert(!box.submit(token, frame));
    frame.sequence = 0;
    assert(box.submit(next, frame));
    auto replacement = box.begin();
    assert(!box.takeLatest());
    assert(!box.submit(next, frame));
    assert(box.submit(replacement, frame));
    assert(box.takeLatest());
}
