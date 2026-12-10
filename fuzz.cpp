// libFuzzer entry point: `make fuzz`. Parses each input and checks what
// must hold for any input. ASan, UBSan and libc++'s own checks watch every
// memory access.
#include <cstddef>
#include <cstdint>
#include <span>

#include "parser.hpp"

using namespace ubiquiti;

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
    // libFuzzer guarantees size bytes at data. This is the only place a
    // span is made from a raw pointer.
#pragma clang unsafe_buffer_usage begin
    const std::span<const std::uint8_t> input(data, size);
#pragma clang unsafe_buffer_usage end

    const auto packet = parse(input);
    if (!packet) {
        if (message(packet.error()).empty()) {
            __builtin_trap();
        }
        return 0;
    }

    if (packet->header.length > input.size() - header_size) {
        __builtin_trap();
    }
    if (packet->protocol == Protocol::v1 && !packet->addresses.empty()) {
        __builtin_trap();
    }
    const auto& addresses = packet->addresses;
    for (std::size_t i = 0; i < addresses.size(); ++i) {
        for (std::size_t j = i + 1; j < addresses.size(); ++j) {
            if (addresses[i] == addresses[j]) {
                __builtin_trap(); // duplicate
            }
        }
        (void)to_string(addresses[i]);
    }
    return 0;
}
