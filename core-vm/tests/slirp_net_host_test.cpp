// Standalone host test for the Relict network shim. No Android SDK or
// external network is required. Build with C++17, pthreads, the
// core-vm/include directory and the slirp_net.cpp and dual_logger.cpp sources.
#include "slirp_net.h"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cassert>
#include <cstdint>
#include <vector>

namespace {

void writeBe16(std::vector<uint8_t>& frame, size_t offset, uint16_t value) {
    frame[offset] = static_cast<uint8_t>(value >> 8);
    frame[offset + 1] = static_cast<uint8_t>(value);
}

void checkDisableResetsConnection(iosvm::SlirpEngine& net) {
    const int server = socket(AF_INET, SOCK_DGRAM, 0);
    assert(server >= 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(server, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0);
    socklen_t len = sizeof(address);
    assert(getsockname(server, reinterpret_cast<sockaddr*>(&address), &len) == 0);

    // A single guest UDP datagram to a local test socket.
    std::vector<uint8_t> tx(43, 0);
    tx[6] = 2;
    writeBe16(tx, 12, 0x0800);
    tx[14] = 0x45;
    writeBe16(tx, 16, 29);
    tx[22] = 64;
    tx[23] = 17;
    tx[26] = 10;
    tx[28] = 2;
    tx[29] = 15;
    tx[30] = 127;
    tx[33] = 1;
    writeBe16(tx, 34, 54321);
    writeBe16(tx, 36, ntohs(address.sin_port));
    writeBe16(tx, 38, 9);
    tx.back() = 42;

    auto roundTrip = [&](uint8_t response) {
        const auto previousRxCount = net.stats().rxFrames;
        net.inputGuestFrame(tx);
        pollfd pending{server, POLLIN, 0};
        assert(poll(&pending, 1, 1000) == 1 && (pending.revents & POLLIN));
        uint8_t byte = 0;
        sockaddr_in peer{};
        socklen_t peerLen = sizeof(peer);
        assert(recvfrom(server, &byte, 1, 0, reinterpret_cast<sockaddr*>(&peer), &peerLen) == 1);
        assert(byte == 42);
        assert(sendto(server, &response, 1, 0, reinterpret_cast<const sockaddr*>(&peer),
                      peerLen) == 1);
        net.pollHostSockets();
        assert(net.stats().udpNatActive == 1);
        assert(net.stats().rxFrames == previousRxCount + 1);
    };

    roundTrip(7); // Leave a queued RX frame at the point of disable.
    const auto before = net.stats();
    net.setEnabled(false);
    assert(!net.stats().enabled);
    assert(net.stats().udpNatActive == 0);
    std::vector<uint8_t> rx;
    assert(!net.popRxFrame(rx));
    net.inputGuestFrame(tx);
    net.pollHostSockets();
    assert(net.stats().txFrames == before.txFrames);
    assert(net.stats().rxFrames == before.rxFrames);

    net.setEnabled(true);
    assert(!net.popRxFrame(rx));
    roundTrip(9);
    assert(net.popRxFrame(rx));
    assert(rx.size() == 43 && rx.back() == 9);
    assert(!net.popRxFrame(rx));
    close(server);
}

}  // namespace

int main() {
    iosvm::SlirpEngine net;
    std::string probe;
    assert(net.runNatLoopbackProbe(probe));
    assert(net.stats().arpReplies == 1 && net.stats().dhcpLeases == 1);
    checkDisableResetsConnection(net);
}
