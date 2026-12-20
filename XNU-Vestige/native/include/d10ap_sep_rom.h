#pragma once

#include "vm_config.h"

#include <array>
#include <cstdint>
#include <cstddef>
#include <cstring>

namespace iosvm {

// Models the AP-facing ROM and mailbox transport only. The
// firmware, protected execution environment and keystore are separate.
struct D10ApSepRom {
    static constexpr uint32_t kTransferBytes = 0x4000;
    static constexpr uint32_t kMaskSet = 0x4000;
    static constexpr uint32_t kMaskClear = 0x4004;
    static constexpr uint32_t kTxControl = 0x4008;
    static constexpr uint32_t kTxLow = 0x4010;
    static constexpr uint32_t kTxHigh = 0x4014;
    static constexpr uint32_t kRxControl = 0x4020;
    static constexpr uint32_t kRxLow = 0x4038;
    static constexpr uint32_t kRxHigh = 0x403c;

    static constexpr uint32_t kEnabled = 1U;
    static constexpr uint32_t kEmpty = 1U << 17;
    static constexpr uint32_t kRxNonEmptyMask = 1U << 12;
    static constexpr uint8_t kRomEndpoint = 0xff;
    static constexpr uint8_t kPing = 1;
    static constexpr uint8_t kGetStatus = 2;
    static constexpr uint8_t kBootTz0 = 5;
    static constexpr uint8_t kStart = 6;
    static constexpr uint8_t kL4Info = 0xfe;
    static constexpr uint8_t kSecurityMode = 0x14;
    static constexpr uint8_t kSetBuffer = 0x20;
    static constexpr uint32_t kSharedBytes = 128 * 1024;
    static constexpr uint8_t kAck = 101;
    static constexpr uint8_t kAckStatus = 102;
    static constexpr uint8_t kAcceptTz0 = 105;
    static constexpr uint8_t kAcceptImg4 = 106;
    static constexpr uint32_t kWaitingInRom = 1;
    static constexpr uint32_t kTz0Ready = 2;

    static bool handles(uint64_t offset, uint8_t bytes) {
        if (bytes == 8) return offset == kTxLow || offset == kRxLow;
        if (bytes != 4) return false;
        switch (offset) {
            case kMaskSet: case kMaskClear: case kTxControl:
            case kTxLow: case kTxHigh: case kRxControl: case kRxLow: case kRxHigh:
                return true;
        }
        return false;
    }

    enum class WriteResult { Register, RomReply, BufferMapped, ControlReply, ModeReply, Unsupported, QueueFull };

    WriteResult write(uint64_t offset, uint64_t value, uint8_t bytes) {
        if (!handles(offset, bytes)) return WriteResult::Register;
        switch (offset) {
            case kMaskSet: interruptMask |= static_cast<uint32_t>(value); break;
            case kMaskClear: interruptMask &= ~static_cast<uint32_t>(value); break;
            case kTxControl: txControl = static_cast<uint32_t>(value) & kEnabled; break;
            case kRxControl: rxControl = static_cast<uint32_t>(value) & kEnabled; break;
            case kTxLow:
                if (bytes == 8) return command(value);
                txLow = static_cast<uint32_t>(value);
                break;
            case kTxHigh:
                return command((value << 32U) | txLow);
        }
        return WriteResult::Register;
    }

    uint64_t read(uint64_t offset, uint8_t bytes) {
        if (!handles(offset, bytes)) return 0;
        switch (offset) {
            case kTxControl: return txControl | kEmpty; // ROM commands consumed synchronously
            case kRxControl: return rxControl | (queued == 0 ? kEmpty : 0U);
            case kRxLow:
                if (queued == 0) return 0;
                rxLatch = replies[head];
                head = (head + 1U) % replies.size();
                --queued;
                return bytes == 4 ? static_cast<uint32_t>(rxLatch) : rxLatch;
            case kRxHigh: return rxLatch >> 32U;
        }
        return 0;
    }

    bool irqAsserted() const {
        return queued != 0 && (interruptMask & kRxNonEmptyMask) == 0;
    }

    // Firmware staging must be checked by the machine before acknowledging TZ0.
    WriteResult acceptStagedTz0() {
        if (endpoint(lastCommand_) != kRomEndpoint || opcode(lastCommand_) != kBootTz0 ||
            (lastCommand_ >> 24U) != 0 || !stageOffset || tz0Accepted)
            return WriteResult::Unsupported;
        if (queued == replies.size()) return WriteResult::QueueFull;
        enqueue((lastCommand_ & 0xffffU) | (uint64_t{kAcceptTz0} << 16U));
        tz0Accepted = 1;
        return WriteResult::RomReply;
    }

    void setStageOffset(uint32_t offset) { stageOffset = offset; }
    uint32_t stagingOffset() const { return stageOffset; }
    bool accepted() const { return tz0Accepted == 1; }

    bool started() const { return transportStarted == 1; }
    uint64_t sharedAddress() const { return uint64_t{sharedPage} << 12; }

    // D10 15G77: six little-endian directory records, including the
    // terminator. Check only metadata, never channel contents.
    static bool hasD10Channels(const uint8_t* data, size_t length) {
        if (!data || length != kSharedBytes) return false;
        struct Channel { const char* tag; uint32_t bytes; };
        constexpr Channel layout[] = {
            {"CINP", 0x8000}, {"SNOC", 0x4000}, {"GUBD", 0x4000},
            {"EROC", 0x4000}, {"CART", 0x8000}, {"llun", 0}
        };
        auto word = [](const uint8_t* p) {
            return uint32_t{p[0]} | (uint32_t{p[1]} << 8) |
                   (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
        };
        uint32_t offset = 0x4000;
        for (const auto& channel : layout) {
            if (std::memcmp(data, channel.tag, 4) != 0 || word(data + 4) != channel.bytes ||
                word(data + 8) != (channel.bytes ? offset : 0U) || word(data + 12) != 0)
                return false;
            offset += channel.bytes;
            data += 16;
        }
        return offset == kSharedBytes;
    }

    // Start only the virtual control service. No keystore is attached.
    bool startControl(const uint8_t* data, size_t length) {
        if (!sharedPage || controlActive || queued == replies.size() ||
            !hasD10Channels(data, length)) return false;
        controlActive = 1;
        enqueue(0x0d0000ULL); // EP0 NotifyOSActiveAsync
        return true;
    }

    bool keyStoreBuffersReady() const {
        return controlActive && transfers[1] > kAwaitingPage && transfers[2] > kAwaitingPage;
    }

    bool valid() const {
        if (controlActive > 1 || (controlActive && !sharedPage)) return false;
        for (size_t i = 0; i < transfers.size(); ++i) {
            const auto page = transfers[i];
            if (page && (!controlActive || (page != kAwaitingPage && !transferFits(i, page))))
                return false;
        }
        if (transportStarted > 1 || (started() && !accepted()) ||
            (sharedPage && (!started() || !bufferFits(sharedAddress())))) return false;
        return tz0Accepted <= 1 && (!tz0Accepted || stageOffset) &&
               head < replies.size() && queued <= replies.size() &&
               (txControl & ~kEnabled) == 0 && (rxControl & ~kEnabled) == 0;
    }

    static uint8_t endpoint(uint64_t message) { return static_cast<uint8_t>(message); }
    static uint8_t opcode(uint64_t message) { return static_cast<uint8_t>(message >> 16U); }
    // AppleSEPKeyStore 15G77 uses the low seven tag bits as the request
    // selector and an independent sequence counter in the opcode byte.
    struct KeyStoreHeader {
        uint8_t sequence;
        uint8_t selector;
        unsigned inputBytes;
        size_t inputOffset;
        size_t outputOffset;
    };

    bool decodeKeyStoreHeader(size_t guestRamBytes, KeyStoreHeader& header) const {
        // SKS +0x11f796 splits the high word into a byte offset and length.
        constexpr uint64_t reserved = 0x00000000ff008000ULL;
        if (!keyStoreBuffersReady() || endpoint(lastCommand_) != 0x12 ||
            (lastCommand_ & reserved)) return false;
        const auto offset = static_cast<uint16_t>(lastCommand_ >> 32U);
        const auto bytes = unsigned(lastCommand_ >> 48U);
        const uint64_t input = (uint64_t{transfers[1]} << 12) - kGuestDramBase;
        const uint64_t output = (uint64_t{transfers[2]} << 12) - kGuestDramBase;
        if (offset > kTransferBytes || bytes > kTransferBytes - offset || guestRamBytes < kTransferBytes ||
            input > guestRamBytes - kTransferBytes || output > guestRamBytes - kTransferBytes)
            return false;
        header = {opcode(lastCommand_), static_cast<uint8_t>(lastCommand_ >> 8U), bytes,
                  static_cast<size_t>(input + offset), static_cast<size_t>(output)};
        return true;
    }

    // Decrypted payload +0x11f728: a failed decode leaves status -13.
    // No output bytes are published on this path.
    bool canReplyKeyStore() const { return queued < replies.size() && keyStoreBuffersReady() &&
        endpoint(lastCommand_) == 0x12 && !(lastCommand_ & 0x8000); }

    bool replyKeyStoreData(size_t bytes) {
        if (!canReplyKeyStore() || !bytes || bytes > kTransferBytes) return false;
        enqueue((lastCommand_ & 0xffffffULL) | 0x8000ULL | (uint64_t{bytes} << 48));
        return true;
    }

    bool replyKeyStoreError(int status) {
        if (status >= 0 || status < -128 || queued == replies.size() ||
            !keyStoreBuffersReady() || endpoint(lastCommand_) != 0x12 || (lastCommand_ & 0x8000))
            return false;
        enqueue((lastCommand_ & 0xffffffULL) | 0x8000ULL |
                (uint64_t{static_cast<uint8_t>(status)} << 24));
        return true;
    }

    uint64_t lastCommand() const { return lastCommand_; }

private:
    bool bufferFits(uint64_t pa) const {
        const uint64_t stage = kGuestDramBase + stageOffset;
        // AppleSEPSharedMemoryBuffer::createWithChannels (15G77) requires
        // the first and last byte to be in the same 2 MiB window.
        constexpr uint64_t window = 1ULL << 21;
        return pa % window <= window - kSharedBytes &&
               pa >= kGuestDramBase && pa <= kGuestDramBase + kVmMaxGuestRamBytes - kSharedBytes &&
               (pa + kSharedBytes <= stage || pa >= stage + 0x900000ULL);
    }

    void enqueue(uint64_t reply) {
        replies[(head + queued) % replies.size()] = reply;
        ++queued;
    }

    static constexpr uint32_t kAwaitingPage = 1; // below the first guest DRAM page

    bool transferFits(size_t slot, uint32_t page) const {
        const uint64_t pa = uint64_t{page} << 12;
        const uint64_t stage = kGuestDramBase + stageOffset;
        if ((pa % kTransferBytes) || pa < kGuestDramBase ||
            pa > kGuestDramBase + kVmMaxGuestRamBytes - kTransferBytes ||
            (pa < stage + 0x900000ULL && pa + kTransferBytes > stage) ||
            (pa < sharedAddress() + kSharedBytes && pa + kTransferBytes > sharedAddress()))
            return false;
        for (size_t i = 0; i < transfers.size(); ++i)
            if (slot != i && page == transfers[i]) return false;
        return true;
    }

    WriteResult registerTransfer(uint8_t op, uint8_t target, uint32_t value, uint64_t tag) {
        // 15G77 sets the out-of-line size in bytes, then the 4 KiB page.
        constexpr uint8_t inAddr = 2, outAddr = 3, inSize = 4, outSize = 5;
        if (op < inAddr || op > outSize) return WriteResult::Unsupported;
        const bool output = op == outAddr || op == outSize;
        if (target != 0x12 && !(target == 1 && output)) return WriteResult::Unsupported;
        const size_t slot = target == 1 ? 0 : (output ? 2 : 1);
        auto& page = transfers[slot];
        const bool sizeRequest = op == inSize || op == outSize;
        if (sizeRequest ? (value != kTransferBytes || page != 0)
                        : (page != kAwaitingPage || !transferFits(slot, value)))
            return WriteResult::Unsupported;
        if (queued == replies.size()) return WriteResult::QueueFull;
        page = sizeRequest ? kAwaitingPage : value;
        enqueue(tag); // EP0, same tag, zero status
        return WriteResult::ControlReply;
    }

    WriteResult command(uint64_t message) {
        lastCommand_ = message;
        const auto op = opcode(message);
        // The D10 driver supplies physical 4 KiB page numbers on the wire,
        // even though its XNU virtual memory page size is 16 KiB.
        const auto page = static_cast<uint32_t>(message >> 32);
        const auto param = static_cast<uint8_t>(message >> 24);
        const uint64_t address = uint64_t{page} << 12;
        if (controlActive && endpoint(message) == 0) {
            const auto tag = message & 0xff00U;
            if (op == kSecurityMode) {
                // EP0 query has no arguments. The virtual SEP advertises
                // no hardware security features, independently of AP flags.
                if (param || page) return WriteResult::Unsupported;
                if (queued == replies.size()) return WriteResult::QueueFull;
                enqueue(tag);
                return WriteResult::ModeReply;
            }
            return registerTransfer(op, param, page, tag);
        }
        if (endpoint(message) == kRomEndpoint && op == kStart) {
            if (!accepted() || started() || param || address != kGuestDramBase + stageOffset)
                return WriteResult::Unsupported;
            if (queued == replies.size()) return WriteResult::QueueFull;
            // 15G77 distinguishes image receipt from a ping. This models
            // the ROM reply only; it does not indicate sepOS is running.
            enqueue((message & 0xffffU) | (uint64_t{kAcceptImg4} << 16));
            transportStarted = 1;
            return WriteResult::RomReply;
        }
        if (endpoint(message) == kL4Info && op == kSetBuffer) {
            if (!started() || param || !bufferFits(address) || (sharedPage && page != sharedPage))
                return WriteResult::Unsupported;
            sharedPage = page;
            return WriteResult::BufferMapped;
        }
        if (endpoint(message) != kRomEndpoint || (op != kPing && op != kGetStatus)) {
            return WriteResult::Unsupported;
        }
        if (queued == replies.size()) return WriteResult::QueueFull;
        const uint64_t kind = op == kPing ? kAck : kAckStatus;
        const uint64_t data = op == kPing ? 0U : (accepted() ? kTz0Ready : kWaitingInRom);
        enqueue((message & 0xffffU) | (kind << 16U) | (data << 32U));
        return WriteResult::RomReply;
    }

    uint64_t lastCommand_ = 0;
    std::array<uint64_t, 16> replies{};
    uint64_t rxLatch = 0;
    uint32_t interruptMask = 0;
    uint32_t txControl = 0;
    uint32_t rxControl = 0;
    uint32_t txLow = 0;
    uint32_t head = 0;
    uint32_t queued = 0;
    // Snapshot v8 adds these two words after the complete v7 mailbox.
    uint32_t stageOffset = 0;
    uint32_t tz0Accepted = 0;
    // v9: page numbers, never host pointers.
    uint32_t transportStarted = 0;
    uint32_t sharedPage = 0;
    // v10: EP1 output, EP18 input, EP18 output. Zero means unregistered.
    uint32_t controlActive = 0;
    std::array<uint32_t, 3> transfers{};
};

} // namespace iosvm
