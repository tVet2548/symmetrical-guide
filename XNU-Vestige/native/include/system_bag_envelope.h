#pragma once
#ifdef IOSVM_SEP_OPENSSL
#include "virtual_system_bag.h"
#include <vector>

namespace iosvm::bag_volume {
// MobileKeyBag +0x20b0: BAG1. See docs/sep_real_firmware.md.
using Envelope = std::array<uint8_t, 271>;
using WipeInfo = std::array<uint8_t, 52>;
constexpr uint8_t bagTag[] = {'1','G','A','B'};

inline uint32_t lockerCrc(const uint8_t* unit) {
    uint32_t crc = ~0u;
    for (unsigned i=0; i<1024; ++i) {
        if ((i>=16 && i<32) || (i>=60 && i<64)) continue;
        crc ^= i<16 ? unit[i]^unit[i+16] : unit[i];
        for (unsigned bit=0; bit<8; ++bit)
            crc = (crc>>1) ^ ((crc&1) ? 0xedb88320u : 0u);
    }
    return ~crc;
}

inline bool findWipeInfo(const std::vector<uint8_t>& sector, WipeInfo& info) {
    if (sector.size()!=4096) return false;
    for (size_t base=0; base<4096; base+=1024) {
        auto p = sector.data()+base;
        auto crc = lockerCrc(p);
        if (memcmp(p+60,&crc,4)) continue;
        for (size_t off=64; off+8<=1024 && p[off]==0x6b && p[off+1]==0x4c;) {
            size_t size = p[off+2] | (p[off+3]<<8);
            if (size>1024-off-8) break;
            if (!memcmp(p+off+4,bagTag,4) && size==info.size() &&
                !memcmp(p+off+8,bagTag,4)) {
                memcpy(info.data(),p+off+8,size);
                return true;
            }
            off+=8+size;
        }
    }
    return false;
}

// Only for a pristine formatted sector, before publication of Data.
inline bool seedWipeInfo(std::vector<uint8_t>& sector, WipeInfo& info) {
    if (sector.size()!=4096) return false;
    for (size_t i=0; i<4096; i+=1024)
        for (size_t j=64; j<1024; ++j)
            if (sector[i+j]) return false;
    memcpy(info.data(),bagTag,4);
    if (RAND_bytes(info.data()+4,48)!=1) return false;
    for (size_t i=0; i<4096; i+=1024) {
        auto p = sector.data()+i;
        const uint8_t header[] = {0x6b,0x4c,52,0,'1','G','A','B'};
        memcpy(p+64,header,8);
        memcpy(p+72,info.data(),info.size());
        auto crc = lockerCrc(p);
        memcpy(p+60,&crc,4);
    }
    return true;
}

// Canonical binary plist: IV (16), numeric wipe ID, padded payload (160).
inline Envelope envelopeHeader(const WipeInfo& info) {
    Envelope out{};
    constexpr char prefix[] = "bplist00\xd3\1\2\3\4\5\6V_MKBIVZ_MKBWIPEID[_MKBPAYLOADO\x10\x10";
    static_assert(sizeof(prefix)-1==48);
    memcpy(out.data(),prefix,48);
    memcpy(out.data()+48,info.data()+4,16);
    memcpy(out.data()+64,"\x12" "BAG1O\x10\xa0",8);
    memcpy(out.data()+232,"\x08\x0f\x16!-@E",7);
    out[245]=out[246]=1;
    out[254]=7;
    out[270]=232;
    return out;
}

inline bool seal(const WipeInfo& info, const VirtualSystemBag::Plist& inner, Envelope& out) {
    out = envelopeHeader(info);
    auto ctx = EVP_CIPHER_CTX_new();
    int n=0, end=0;
    bool ok = ctx && EVP_EncryptInit_ex(ctx,EVP_aes_256_cbc(),nullptr,info.data()+20,info.data()+4)==1 &&
        EVP_EncryptUpdate(ctx,out.data()+72,&n,inner.data(),inner.size())==1 &&
        EVP_EncryptFinal_ex(ctx,out.data()+72+n,&end)==1 && n+end==160;
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}

inline bool unseal(const WipeInfo& info, const Envelope& in, VirtualSystemBag::Plist& inner) {
    auto header = envelopeHeader(info);
    if (memcmp(in.data(),header.data(),72) || memcmp(in.data()+232,header.data()+232,39)) return false;
    auto ctx = EVP_CIPHER_CTX_new();
    uint8_t plain[176];
    int n=0, end=0;
    bool ok = ctx && EVP_DecryptInit_ex(ctx,EVP_aes_256_cbc(),nullptr,info.data()+20,info.data()+4)==1 &&
        EVP_DecryptUpdate(ctx,plain,&n,in.data()+72,160)==1 &&
        EVP_DecryptFinal_ex(ctx,plain+n,&end)==1 && n+end==int(inner.size());
    EVP_CIPHER_CTX_free(ctx);
    if (ok) memcpy(inner.data(),plain,inner.size());
    OPENSSL_cleanse(plain,sizeof(plain));
    return ok;
}
}
#endif
