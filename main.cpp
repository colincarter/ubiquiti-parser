#include <cstdio>
#include <cstdlib>
#include <print>

#include "parser.hpp"
#include "sample_packet.hpp"

int main() {
    const auto packet = ubiquiti::parse(ubiquiti::sample_packet);
    if (!packet) {
        std::println(stderr, "Failed to parse: {}", ubiquiti::message(packet.error()));
        return EXIT_FAILURE;
    }

    for (const auto& address : packet->addresses) {
        std::println("{}", ubiquiti::to_string(address));
    }
    return EXIT_SUCCESS;
}
