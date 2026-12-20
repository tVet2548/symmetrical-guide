#pragma once

#include <cstddef>
#include <cstdint>
#ifdef IOSVM_SEP_OPENSSL
#include "virtual_system_bag.h"
#include <openssl/crypto.h>
#include <openssl/sha.h>
#endif

namespace iosvm {

// 15G77 AppleSEPKeyStore codec table: see docs/sep_0x12.md.
// Selector 3 has a verified wire shape but unverified service semantics.
enum class KeyStoreLayout { Unknown, Invalid, Valid };

// Validate only request framing, without retaining any context or blob bytes.
// A well-formed request says nothing about the existence or state of a keybag.
inline KeyStoreLayout checkKeyStoreLayout(uint8_t selector, const uint8_t* data, size_t size) {
    size_t fieldsBeforeLength;
    switch (selector) {
        case 1: // create (0x6962394)
        case 0x0d: // select special bag
        case 4: // state (0x69629e4)
            fieldsBeforeLength = 20; // result, u64, two u32
            break;
        case 0x19: // device state: result, caller, handle, mode
            fieldsBeforeLength = 16;
            break;
        case 0x0b: // new D-key (0x6963a18)
        case 0x1b: // caller cleanup: result and u64 only
            fieldsBeforeLength = 8;
            break;
        case 5: // unload temporary handle
        case 2: // save: fixed-width handle instead of a counted blob
        case 0x0c: // load D-key: result, caller, counted wrap
        case 0x2a: // set_env (0x6967e00): result, u64, counted environment
        case 3: // 0x69627dc
            fieldsBeforeLength = 12; // result, u64
            break;
        default:
            return KeyStoreLayout::Unknown;
    }
    auto le32 = [](const uint8_t* p) {
        return uint32_t{p[0]} | (uint32_t{p[1]} << 8) |
               (uint32_t{p[2]} << 16) | (uint32_t{p[3]} << 24);
    };
    // SKS advances over the entire padded context even when it copies only
    // the first 72 bytes (docs/sep_real_firmware.md, payload +0x120344).
    const size_t fixedBytes = 4 + fieldsBeforeLength + 4;
    if (!data || size < fixedBytes || size % 4 != 0) return KeyStoreLayout::Invalid;
    const uint32_t contextBytes = le32(data);
    if (contextBytes > UINT32_MAX - 3 || contextBytes > size - fixedBytes)
        return KeyStoreLayout::Invalid;
    const size_t resultOffset = size_t{4} + ((contextBytes + 3u) & ~3u);
    // The protected context path transforms the body before field decoding.
    if (contextBytes > 0x1c && (data[4 + 0x1c] & 1)) return KeyStoreLayout::Unknown;
    if (le32(data + resultOffset) != 0) return KeyStoreLayout::Invalid;
    if (selector == 0x0b || selector == 0x1b) return size == resultOffset + 12 ? KeyStoreLayout::Valid : KeyStoreLayout::Invalid;
    if (selector == 0x19) return size == resultOffset + 20 ? KeyStoreLayout::Valid : KeyStoreLayout::Invalid;
    if (selector == 2 || selector == 5) return size == resultOffset + 16 ? KeyStoreLayout::Valid : KeyStoreLayout::Invalid;
    const size_t blobLengthOffset = resultOffset + fieldsBeforeLength;
    const size_t blobOffset = blobLengthOffset + 4;
    const size_t available = size - blobOffset;
    const size_t blobBytes = le32(data + blobLengthOffset);
    return blobBytes <= available && available - blobBytes < 4
        ? KeyStoreLayout::Valid : KeyStoreLayout::Invalid;
}

// Zero with no reply bytes means unsupported.
inline int keyStoreRequestError(uint8_t selector, const uint8_t* data, size_t size
#ifdef IOSVM_SEP_OPENSSL
                                , VirtualSystemBag* bag = nullptr, const VirtualSepKey* key = nullptr,
                                uint8_t* reply = nullptr, size_t* length = nullptr,
                                size_t capacity = 148
#endif
                                ) {
    const auto layout = checkKeyStoreLayout(selector, data, size);
    if (layout == KeyStoreLayout::Invalid) return -13;
#ifdef IOSVM_SEP_OPENSSL
    if (layout != KeyStoreLayout::Valid || size < 88 || data[0] != 72 || data[1] || data[2] || data[3])
        return 0;
    const auto* context = data + 4;
    if (context[16] != 1 || context[17] || context[18] || context[19]) return -13;
    // Clear v1: the last 56 context bytes and body are contiguous. The
    // truncated digest checks integrity, not the identity of a caller.
    unsigned char digest[SHA256_DIGEST_LENGTH];
    if (!SHA256(context + 16, size - 20, digest)) return 0;
    if (CRYPTO_memcmp(digest, context, 16) != 0) return -13;
    bool hasCaller = false;
    for (size_t i = 80; i < 88; ++i) hasCaller |= data[i] != 0;
    if (!hasCaller) return -11;
    // A nonzero session ID requires a separate session lookup.
    for (size_t i = 32; i < 40; ++i)
        if (context[i]) return 0;
    if (!bag || !key || !reply || !length) return selector == 4 ? -3 : 0;
    auto word = [](const uint8_t* p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    };
    const uint64_t caller = word(data + 80) | (uint64_t{word(data + 84)} << 32);
    const auto handle = size >= 92 ? word(data + 88) : 0;
    uint8_t response[176]{};
    std::memcpy(response, data, 76);
    size_t bytes = 84;
    if (selector == 0x19) {
        if (!bag->hasHandle(handle, caller)) return -3;
        if (handle != VirtualSystemBag::system || word(data+92) > 1) return 0;

        // 15G77 SEPOS 0x11480e: DER SET of UTF8String/INTEGER pairs.
        // The selected VM bag has zero lock flags (as for selector 4),
        // no passcode, retries, delay, generation changes or recovery state.
        // Both query modes project this unlocked state identically.
        auto* out = response + 84;
        out[0] = 0x31;
        size_t pos = 2;
        for (const char* name : {"sb","sr","ss","sas","sfa","sgs","sls","sgpe","srcd"}) {
            const size_t n = std::strlen(name);
            out[pos++] = 0x30;
            out[pos++] = uint8_t(n + 5);
            out[pos++] = 0x0c;
            out[pos++] = uint8_t(n);
            std::memcpy(out + pos, name, n);
            pos += n;
            out[pos++] = 2;
            out[pos++] = 1;
            out[pos++] = 0;
        }
        out[1] = uint8_t(pos - 2);
        response[80] = uint8_t(pos);
        bytes += (pos + 3) & ~size_t{3};
    } else if (selector == 0x0b) {
        // 0xfffa2: counted response following the result, no caller echo.
        VirtualSystemBag::WrappedDKey wrapped{};
        if (!bag->createDKey(*key, wrapped)) return -1;
        response[80] = wrapped.size();
        std::memcpy(response+84, wrapped.data(), wrapped.size());
        bytes = 84 + wrapped.size();
    } else if (selector == 0x0c) {
        VirtualSystemBag::WrappedDKey wrapped{};
        if (handle != wrapped.size()) return -1;
        std::memcpy(wrapped.data(), data+92, wrapped.size());
        if (!bag->loadDKey(*key, wrapped)) return -1;
        bytes = 80;
    } else if (selector == 0x2a) {
        // SKS stores a runtime setting. This operation does not open,
        // provision, wrap, or change the persisted system bag.
        if (handle != 0x40c || word(data+92) != 1) return -10;
        const uint32_t mode = word(data+96);
        // The D10 AP path supplies the mode and no auxiliary environment
        // fields. Requests needing the optional SARS service stay unsupported.
        for (size_t i = 100; i < size; ++i)
            if (data[i]) return 0;
        if (!bag->setEnvironment(mode)) return 0;
        bytes = 80;
    } else if (selector == 0x0d) {
        // Only the passcode-free system selection (SEPOS 0x1004a0).
        if (size != 100 || word(data+92) != VirtualSystemBag::system) return 0;
        if (!bag->selectSystem(handle, caller)) return -1; // 0x10f126 -> 0x10f10e
        bytes = 80;
    } else if (selector == 5) {
        if (handle != VirtualSystemBag::temporary) return 0;
        // SEPOS 0x10f372–b4: no matching owner is a no-op.
        if (bag->hasHandle(handle, caller)) bag->releaseCaller(caller);
        bytes = 80;
    } else if (selector == 0x1b) {
        bag->releaseCaller(caller);
        bytes = 80; // context and result, no caller in reply
    } else if (selector == 1) {
        if (size != 100 || handle != 0 || word(data+92) != UINT32_MAX) return 0;
        if (!bag->create(*key, caller)) return -1;
        response[80] = VirtualSystemBag::temporary;
    } else if (selector == 2) {
        VirtualSystemBag::Blob saved{};
        if (!bag->hasHandle(handle, caller) || !bag->save(handle, saved)) return -3;
        response[80] = saved.size();
        std::memcpy(response+84, saved.data(), saved.size());
        bytes += saved.size();
    } else if (selector == 3) {
        VirtualSystemBag::Blob saved{};
        if (handle != saved.size()) return -1;
        std::memcpy(saved.data(), data+92, saved.size());
        if (!bag->load(*key, saved, caller)) return -1;
        response[80] = VirtualSystemBag::temporary;
    } else {
        if (!bag->hasHandle(handle, caller)) return -3;
        if (word(data+92) != UINT32_MAX || size != 100) return 0;
        bytes = 92;
    }
    if (bytes > capacity) return -1;
    if (!RAND_bytes(response+24, 8) || !SHA256(response+20, bytes-20, digest)) return -1;
    std::memcpy(response+4, digest, 16);
    std::memcpy(reply, response, bytes);
    *length = bytes;
    return 0;
#endif
    return 0;
}

} // namespace iosvm
