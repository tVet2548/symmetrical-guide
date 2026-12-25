#include "frame_mailbox.h"

#include <cassert>
#include <fstream>
#include <thread>
#include <vector>

using namespace iosvm;

int main(int argc, char** argv) {
    if (argc > 2) return 2;
    constexpr size_t row = kGuestFbWidth * 4U;
    constexpr size_t stride = row + 72;
    constexpr size_t bytes = (kGuestFbHeight - 1U) * stride + row;
    std::vector<uint8_t> pixels(bytes, 0xee);
    // Distinct quadrants make an upside-down or mis-swizzled capture obvious.
    for (size_t y = 0; y < kGuestFbHeight; ++y) {
        for (size_t x = 0; x < kGuestFbWidth; ++x) {
            auto* bgra = pixels.data() + y * stride + x * 4;
            bgra[0] = x < kGuestFbWidth / 2 ? 32 : 224;
            bgra[1] = y < kGuestFbHeight / 2 ? 48 : 192;
            bgra[2] = x < kGuestFbWidth / 2 ? 208 : 64;
            bgra[3] = 255;
        }
    }
    pixels[0] = 1;
    pixels[1] = 2;
    pixels[2] = 3;
    pixels[3] = 4;
    pixels[stride] = 5;
    pixels[bytes - 4] = 6;
    pixels.back() = 7;

    FrameMailbox box;
    std::vector<uint8_t> snapshot(FrameMailbox::kPackedRgbaBytes, 0xab);
    uint64_t capturedSequence = UINT64_MAX;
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
    assert(!box.captureLatest(token, snapshot.data(), snapshot.size(), capturedSequence));

    assert(box.submit(token, frame));
    pixels[0] = 0xff;
    assert(!box.captureLatest(token, nullptr, snapshot.size(), capturedSequence));
    assert(!box.captureLatest(token, snapshot.data(), snapshot.size() - 1, capturedSequence));
    assert(snapshot[0] == 0xab && capturedSequence == UINT64_MAX);
    assert(box.captureLatest(token, snapshot.data(), snapshot.size(), capturedSequence));
    assert(capturedSequence == 0);
    const auto* rgba = box.takeLatest();
    assert(rgba && rgba[0] == 3 && rgba[1] == 2 && rgba[2] == 1 && rgba[3] == 4);
    assert(rgba[row + 2] == 5);
    assert(rgba[row * kGuestFbHeight - 2] == 6 && rgba[row * kGuestFbHeight - 1] == 7);
    assert(std::memcmp(snapshot.data(), rgba, snapshot.size()) == 0);
    if (argc == 2) {
        std::ofstream capture(argv[1], std::ios::binary);
        capture << "P6\n" << kGuestFbWidth << ' ' << kGuestFbHeight << "\n255\n";
        std::vector<char> rgb(kGuestFbWidth * 3U);
        for (size_t y = 0; y < kGuestFbHeight; ++y) {
            for (size_t x = 0; x < kGuestFbWidth; ++x) {
                const auto* pixel = snapshot.data() + y * row + x * 4U;
                for (size_t c = 0; c < 3; ++c) rgb[x * 3U + c] = static_cast<char>(pixel[c]);
            }
            capture.write(rgb.data(), rgb.size());
        }
        capture.close();
        if (!capture) return 1;
    }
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
    assert(snapshot[2] == 1 && capturedSequence == 0);
    rgba = box.takeLatest();
    assert(rgba && rgba[2] == 8);
    assert(!box.takeLatest());

    std::thread reader([&] {
        assert(box.captureLatest(token, snapshot.data(), snapshot.size(), capturedSequence));
    });
    reader.join();
    assert(snapshot[2] == 8 && capturedSequence == 8);
    assert(!box.takeLatest());

    frame.sequence = 9;
    assert(box.submit(token, frame));
    box.stop();
    assert(!box.takeLatest());
    assert(!box.captureLatest(token, snapshot.data(), snapshot.size(), capturedSequence));
    assert(snapshot[2] == 8 && capturedSequence == 8);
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
    assert(!box.captureLatest(next, snapshot.data(), snapshot.size(), capturedSequence));
    assert(box.captureLatest(replacement, snapshot.data(), snapshot.size(), capturedSequence));
    assert(capturedSequence == 0);
    assert(box.takeLatest());
}
