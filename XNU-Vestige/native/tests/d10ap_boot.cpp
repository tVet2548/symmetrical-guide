// Bounded host smoke test for an already prepared, disposable D10AP sandbox.
#include "d10ap_machine.h"
#include <chrono>
#include <iostream>
#include <thread>

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    iosvm::VmBootConfig config;
    config.sandboxRoot = argv[1];
    config.verboseBoot = true;
    config.hostWifiSlirp = false;
    config.watchdogAutoAbort30s = false;
    iosvm::D10ApMachine vm;
    if (!vm.start(config)) return 1;
    // Leave time for stop() inside the outer 120-second deadline.
    for (int i = 0; i < 115 && vm.status().running; ++i)
        std::this_thread::sleep_for(std::chrono::seconds(1));
    const auto status = vm.status();
    std::cout << "running=" << status.running << " instructions=" << status.instructionsExecuted
              << " framebufferWrites=" << status.guestFbWrites << std::endl;
    vm.stop();
    // Framebuffer writes alone cannot identify a running SpringBoard.
    return status.running ? 0 : 3;
}
