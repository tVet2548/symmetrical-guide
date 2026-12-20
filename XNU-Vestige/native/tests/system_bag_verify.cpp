#include <openssl/asn1.h>
#include "d10ap_sep_keystore.h"
#include "system_bag_volume.h"
#include <cassert>
#include <filesystem>

int main() {
    using namespace iosvm;
    VirtualSepKey key{};
    key[0] = 1;
    VirtualSystemBag bag, loaded;
    uint8_t packet[1128]{72}, reply[176]{};
    packet[20] = packet[80] = 1;
    size_t length = 0;
    auto call = [&](int op, size_t size) {
        unsigned char digest[32];
        SHA256(packet+20, size-20, digest);
        std::memcpy(packet+4, digest, 16);
        length = 0;
        return keyStoreRequestError(op, packet, size, &bag, &key, reply, &length, sizeof(reply));
    };
    std::memset(packet+92, 255, 4);
    assert(call(1,100) == 0 && length == 84 && reply[80] == 1);
    assert(call(1,100) != 0);
    packet[88] = 1;
    assert(call(2,92) == 0 && length == 148 && reply[80] == 64);
    VirtualSystemBag::Blob blob{};
    std::memcpy(blob.data(), reply+84, blob.size());
    packet[80] = 2;
    assert(call(0x1b, 88) == 0 && length == 80);
    assert(call(2, 92) == -3);
    packet[80] = 1;
    assert(call(2, 92) == 0 && length == 148);
    assert(call(0x1b, 92) == -13);
    assert(call(0x1b, 88) == 0 && length == 80);
    assert(call(2, 92) == -3);
    packet[88] = 0;
    assert(call(4, 100) == 0 && length == 92);
    std::memset(packet+88, 0, sizeof(packet)-88);
    packet[88] = 0x0c;
    packet[89] = 4;
    packet[92] = packet[96] = 1;
    assert(call(0x2a, 1128 - 4) == -13 && length == 0);
    packet[92] = 2;
    assert(call(0x2a, 1128) == -10 && length == 0);
    packet[92] = 1;
    packet[100] = 2;
    assert(call(0x2a, 1128) == 0 && length == 0 && bag.environmentMode() == 0);
    packet[100] = 0;
    assert(call(0x2a, 1128) == 0 && length == 80 && bag.environmentMode() == 1);
    unsigned char replyDigest[32];
    SHA256(reply+20, length-20, replyDigest);
    assert(!std::memcmp(reply+4, replyDigest, 16));
    assert(reply[76] == 0 && reply[77] == 0 && reply[78] == 0 && reply[79] == 0);
    assert(call(0x0b, 92) == -13 && !length);
    assert(call(0x0b, 88) == 0 && length == 124 && reply[80] == 40);
    SHA256(reply+20, length-20, replyDigest);
    assert(!std::memcmp(reply+4, replyDigest, 16));
    VirtualSystemBag::WrappedDKey first{};
    std::memcpy(first.data(), reply+84, first.size());
    assert(call(0x0b, 88) == 0 && length == 124);
    assert(std::memcmp(first.data(), reply+84, first.size()) != 0);
    assert(loaded.loadDKey(key, first));
    loaded.reset();
    key[0] ^= 1;
    assert(!loaded.loadDKey(key, first));
    key[0] ^= 1;
    first[7] ^= 1;
    assert(!loaded.loadDKey(key, first));
    packet[88] = 40;
    packet[89] = 0;
    std::memcpy(packet+92, reply+84, 40);
    assert(call(0x0c,132) == 0 && length == 80);
    VirtualSystemBag::Blob original{};
    assert(bag.save(VirtualSystemBag::system, original) && original == blob);
    auto plist = bag.encode(blob);
    // A changed IV, corrupt sector or tampered nested bag must fail closed.
    std::vector<uint8_t> formatted(4096);
    bag_volume::WipeInfo info{}, found{};
    bag_volume::Envelope outer{};
    VirtualSystemBag::Plist inner{};
    assert(bag_volume::seedWipeInfo(formatted, info));
    assert(!bag_volume::seedWipeInfo(formatted, found));
    assert(bag_volume::seal(info, plist, outer));
    formatted[80] ^= 1;
    assert(bag_volume::findWipeInfo(formatted, found) && info == found);
    assert(bag_volume::unseal(found, outer, inner) && inner == plist);
    outer[48] ^= 1;
    assert(!bag_volume::unseal(found, outer, inner));
    for (size_t i=1024; i<formatted.size(); i+=1024) formatted[i+80] ^= 1;
    assert(!bag_volume::findWipeInfo(formatted, found));

    // Reopen the actual seeded disk with a fresh key store. Losing the
    // binding key or damaging the saved blob must not call init again.
    char path[] = "/tmp/bag-XXXXXX";
    assert(mkdtemp(path));
    RestoreVolume volume;
    int creates = 0;
    auto init = [&](int fd) {
        ++creates;
        return bag_volume::install(fd, plist);
    };
    auto reload = [&](int fd) { return bag_volume::reload(fd, loaded, key); };
    assert(volume.open(path, true, init, reload));
    std::vector<uint8_t> sector, reopened;
    assert(volume.loadLocker(sector, true) && sector.size() == 4096);
    for (size_t i=0; i<sector.size(); i+=1024) {
        for (size_t k=0; k<4; ++k)
            assert((sector[i+k] ^ sector[i+16+k]) == "ecaF"[k]);
        assert(sector[i+56] == 1);
    }
    sector[120] = 5;
    assert(!volume.saveLocker(sector.data(), sector.size()-1));
    assert(volume.saveLocker(sector.data(), sector.size()));
    assert(volume.close());
    assert(volume.open(path, true, init, reload));
    assert(volume.loadLocker(reopened, false) && reopened == sector);
    std::filesystem::remove(std::filesystem::path(path) / "effaceable-v1.bin");
    assert(!volume.loadLocker(reopened, true));
    VirtualSystemBag::Blob saved{};
    assert(loaded.save(VirtualSystemBag::system, saved) && saved == blob);
    // Simulate catalog growth: the bag has moved to the next linked leaf.
    uint8_t leaf[bag_volume::node]{};
    const auto firstLeaf = bag_volume::catalog + sizeof(leaf);
    assert(volume.read(firstLeaf, leaf, sizeof(leaf)));
    bag_volume::put(leaf+4, 1);
    assert(volume.write(firstLeaf+sizeof(leaf), leaf, sizeof(leaf)));
    std::memset(leaf, 0, sizeof(leaf));
    leaf[8] = 0xff;
    bag_volume::put(leaf, 2);
    assert(volume.write(firstLeaf, leaf, sizeof(leaf)));
    loaded.reset();
    assert(volume.open(path, true, init, reload));
    assert(loaded.save(VirtualSystemBag::system, saved) && saved == blob && creates == 1);
    loaded.reset();
    key[1]++;
    assert(!volume.open(path, true, init, reload));
    key[1]--;
    assert(volume.open(path, true, init, reload));
    assert(volume.write(bag_volume::block * 4096, key.data(), 1));
    loaded.reset();
    assert(!volume.open(path, true, init, reload));
    assert(!loaded.active() && creates == 1);
    assert(volume.close());
    std::filesystem::remove_all(path);

    assert(loaded.restore(key, plist));
    loaded.reset();
    key[1]++;
    assert(!loaded.restore(key, plist));
    key[1]--;
    plist[60] ^= 1;
    assert(!loaded.restore(key, plist));
    bag.reset();
    // Cold disk authentication is not a guest system-handle selection.
    assert(bag.restore(key, VirtualSystemBag::encode(blob)));
    std::memset(packet+88, 0, sizeof(packet)-88);
    std::memset(packet+92, 255, 4);
    assert(call(4, 100) == -3);
    packet[88] = 64;
    std::memcpy(packet+92, blob.data(), blob.size());
    packet[88] = 0;
    packet[92] = 1;
    assert(call(0x19,96) == -3 && !length);
    packet[88] = 64;
    std::memcpy(packet+92, blob.data(), blob.size());
    assert(call(3,156) == 0 && length == 84 && reply[80] == 1);
    std::memset(packet+88, 0, sizeof(packet)-88);
    packet[88] = 1;
    packet[80] = 2;
    assert(call(0x0d, 100) == -1 && !length);
    assert(call(5, 92) == 0 && length == 80 && bag.hasHandle(1, 1));
    packet[80] = 1;
    assert(call(0x0d, 96) == -13 && !length);
    assert(call(0x0d, 100) == 0 && length == 80);
    assert(call(5, 92) == 0 && length == 80);
    assert(!bag.hasHandle(1, 1));
    packet[88] = 0;
    std::memset(packet+92, 255, 4);
    assert(call(4, 100) == 0 && length == 92);
    std::memset(packet+92, 0, 4);
    packet[92] = 1;
    assert(call(0x19,92) == -13 && !length);
    assert(call(0x19,100) == -13 && !length);
    assert(call(0x19,96) == 0 && length == sizeof(reply));
    assert(reply[80] == 91 && reply[175] == 0);
    unsigned char digest[32];
    SHA256(reply+20, length-20, digest);
    assert(!std::memcmp(reply+4, digest, 16));
    const unsigned char* cursor = reply+84;
    auto* fields = d2i_ASN1_SET_ANY(nullptr, &cursor, reply[80]);
    assert(fields && sk_ASN1_TYPE_num(fields) == 9 && cursor == reply+175);
    sk_ASN1_TYPE_pop_free(fields, ASN1_TYPE_free);
    packet[92] = 2;
    assert(call(0x19,96) == 0 && !length);
}
