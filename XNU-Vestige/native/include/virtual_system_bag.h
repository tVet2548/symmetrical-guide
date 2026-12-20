#pragma once

#ifdef IOSVM_SEP_OPENSSL
#include "virtual_sep_key.h"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/hmac.h>
#include <cstring>

namespace iosvm {

// VM-private KeyBagKeys encoding. Only the guest plist and SKS framing
// are shared with 15G77. No passcode or protected-session support.
class VirtualSystemBag {
public:
    using Blob = std::array<uint8_t, 64>;
    using Plist = std::array<uint8_t, 144>;
    static constexpr uint32_t temporary = 1;
    static constexpr uint32_t system = 0;

    bool active() const { return active_; }
    ~VirtualSystemBag() { OPENSSL_cleanse(dKey_.data(), dKey_.size()); }
    void reset() {
        OPENSSL_cleanse(dKey_.data(), dKey_.size());
        dKeyLoaded_ = false;
        active_ = selected_ = false; owner_ = 0; blob_ = {}; environmentMode_ = 0;
    }

    // SKS 0x110652: generate a new volatile D-key, export only its wrap.
    // The wrapping key is VM-specific, separated from the bag encryption key.
    using WrappedDKey = std::array<uint8_t, 40>;
    bool createDKey(const VirtualSepKey& key, WrappedDKey& out) {
        VirtualSepKey candidate{};
        const bool ok = RAND_priv_bytes(candidate.data(), candidate.size()) == 1 &&
            processDKey(key, true, candidate, out);
        OPENSSL_cleanse(candidate.data(), candidate.size());
        return ok;
    }

    bool loadDKey(const VirtualSepKey& key, WrappedDKey& wrapped) {
        // 0x110736: SKS reuses its live D-key after creation. A cold
        // start must authenticate the stored wrap with the same VM key.
        if (dKeyLoaded_) return true;
        VirtualSepKey candidate{};
        const bool ok = processDKey(key, false, candidate, wrapped);
        OPENSSL_cleanse(candidate.data(), candidate.size());
        return ok;
    }

    bool setEnvironment(uint32_t mode) {
        // Only the observed D10 CPX mode is modeled. No hardware key
        // derivation modes are supported by this VM-private bag format.
        if (mode != 1) return false;
        environmentMode_ = mode;
        return true;
    }
    uint32_t environmentMode() const { return environmentMode_; }

    bool hasHandle(uint32_t handle, uint64_t caller) const {
        return active_ && ((handle == system && selected_) ||
            (handle == temporary && caller != 0 && caller == owner_));
    }
    bool selectSystem(uint32_t handle, uint64_t caller) {
        if (handle != temporary || !hasHandle(handle, caller)) return false;
        selected_ = true;
        return true;
    }
    void releaseCaller(uint64_t caller) {
        if (owner_ == caller) owner_ = 0;
    }

    // VSB1 | 96-bit nonce | encrypted 256-bit bag secret | GCM tag.
    bool create(const VirtualSepKey& key, uint64_t caller = 0) {
        if (active_) return false;
        Blob candidate{'V','S','B','1'};
        std::array<uint8_t, 32> secret{};
        bool ok = RAND_bytes(secret.data(), secret.size()) == 1 &&
                  RAND_bytes(candidate.data()+4, 12) == 1 &&
                  crypt(true, key, candidate, secret.data());
        OPENSSL_cleanse(secret.data(), secret.size());
        if (!ok) return false;
        blob_ = candidate;
        owner_ = caller;
        active_ = selected_ = true;
        return true;
    }

    bool save(uint32_t handle, Blob& out) const {
        if (!active_ || (handle != temporary && handle != system)) return false;
        out = blob_;
        return true;
    }

    bool load(const VirtualSepKey& key, Blob candidate, uint64_t caller = 0) {
        if (std::memcmp(candidate.data(), "VSB1", 4) != 0 ||
            (active_ && candidate != blob_) || (owner_ && owner_ != caller)) return false;
        std::array<uint8_t, 32> secret{};
        bool ok = crypt(false, key, candidate, secret.data());
        OPENSSL_cleanse(secret.data(), secret.size());
        if (!ok) return false;
        blob_ = candidate;
        owner_ = caller;
        active_ = true;
        return true;
    }

    // Binary plist: dictionary, two keys, 64-byte data, string "1",
    // five one-byte object offsets and the 32-byte trailer.
    static Plist encode(const Blob& blob) {
        Plist p{};
        constexpr char prefix[] = "bplist00\xd2\x01\x02\x03\x04\x5aKeyBagKeys\x5dKeyBagVersion\x4f\x10\x40";
        static_assert(sizeof(prefix)-1 == 41);
        std::memcpy(p.data(), prefix, 41);
        std::memcpy(p.data()+41, blob.data(), blob.size());
        std::memcpy(p.data()+105, "Q1\x08\x0d\x18\x26\x69", 7);
        p[118] = p[119] = 1;
        p[127] = 5;
        p[143] = 107;
        return p;
    }

    bool restore(const VirtualSepKey& key, const Plist& p) {
        Blob candidate{};
        std::memcpy(candidate.data(), p.data()+41, candidate.size());
        return encode(candidate) == p && load(key, candidate);
    }

private:
    uint64_t owner_ = 0;
    bool dKeyLoaded_ = false;
    VirtualSepKey dKey_{};

    bool processDKey(const VirtualSepKey& key, bool create, VirtualSepKey& plain, WrappedDKey& wrapped) {
        static constexpr unsigned char label[] = "iosvm/D-key/locker/v1";
        VirtualSepKey kek{};
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return false;
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        auto* dst = create ? wrapped.data() : plain.data();
        const auto* src = create ? plain.data() : wrapped.data();
        int n = 0, tail = 0;
        unsigned char finalBlock[EVP_MAX_BLOCK_LENGTH];
        const bool ok = HMAC(EVP_sha256(), key.data(), key.size(), label, sizeof(label)-1,
                             kek.data(), nullptr) &&
            EVP_CipherInit_ex(ctx, EVP_aes_256_wrap(), nullptr, kek.data(), nullptr, create) == 1 &&
            EVP_CipherUpdate(ctx, dst, &n, src, create ? plain.size() : wrapped.size()) == 1 &&
            n == int(create ? wrapped.size() : plain.size()) &&
            EVP_CipherFinal_ex(ctx, finalBlock, &tail) == 1 && tail == 0;
        EVP_CIPHER_CTX_free(ctx);
        if (ok) {
            dKey_ = plain;
            dKeyLoaded_ = true;
        }
        OPENSSL_cleanse(kek.data(), kek.size());
        return ok;
    }

    uint32_t environmentMode_ = 0;
    bool active_ = false;
    bool selected_ = false;
    Blob blob_{};

    static bool crypt(bool encrypt, const VirtualSepKey& key, Blob& b, uint8_t* secret) {
        auto* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return false;
        int n = 0;
        uint8_t tail[EVP_MAX_BLOCK_LENGTH]{};
        bool ok = EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), nullptr, key.data(), b.data()+4, encrypt) == 1 &&
                  EVP_CipherUpdate(ctx, nullptr, &n, b.data(), 4) == 1 &&
                  EVP_CipherUpdate(ctx, encrypt ? b.data()+16 : secret, &n,
                                   encrypt ? secret : b.data()+16, 32) == 1 && n == 32 &&
                  (encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, b.data()+48) == 1) &&
                  EVP_CipherFinal_ex(ctx, tail, &n) == 1 && n == 0 &&
                  (!encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, b.data()+48) == 1);
        EVP_CIPHER_CTX_free(ctx);
        return ok;
    }
};

} // namespace iosvm
#endif
