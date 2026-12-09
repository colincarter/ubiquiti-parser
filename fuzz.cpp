// libFuzzer entry point: `make fuzz`. Parses each input and checks what
// must hold for any input. ASan and UBSan watch every memory access.
#include "parser.hpp"

using namespace ubiquiti;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    // libFuzzer guarantees size bytes at data.
#pragma clang unsafe_buffer_usage begin
    const View<uint8_t> input(data, size);
#pragma clang unsafe_buffer_usage end

    Packet packet;
    if (parse(input, packet) != Status::ok) {
        // On error the packet must be left empty.
        if (packet.protocol != Protocol::none || !packet.addresses.empty()) {
            __builtin_trap();
        }
        return 0;
    }

    if (packet.header.length > input.size() - header_size) {
        __builtin_trap();
    }
    if (packet.protocol == Protocol::v1 && !packet.addresses.empty()) {
        __builtin_trap();
    }
    for (size_t i = 0; i < packet.addresses.size(); ++i) {
        for (size_t j = i + 1; j < packet.addresses.size(); ++j) {
            if (packet.addresses[i] == packet.addresses[j]) {
                __builtin_trap(); // duplicate
            }
        }
        (void)format(packet.addresses[i]);
    }
    return 0;
}
