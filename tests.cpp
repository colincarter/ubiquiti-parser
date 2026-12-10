// Tests for the parser. Run with `make test`, or `make sanitize` for ASan
// and UBSan.
#include <array>
#include <cstdint>
#include <cstdio>
#include <print>
#include <random>
#include <span>
#include <string_view>
#include <vector>

#include "parser.hpp"
#include "sample_packet.hpp"

using namespace ubiquiti;

namespace {

// ---- A minimal test harness ----

int failures = 0;
std::string_view current_test;

void fail(std::string_view what, int line) {
    ++failures;
    std::println(stderr, "FAIL {} (tests.cpp line {}): {}", current_test, line, what);
}

#define CHECK(condition)                \
    do {                                \
        if (!(condition)) {             \
            fail(#condition, __LINE__); \
        }                               \
    } while (0)

// ---- Packet builders ----

using Bytes = std::vector<std::uint8_t>;

void add(Bytes& bytes, std::span<const std::uint8_t> more) {
    bytes.insert(bytes.end(), more.begin(), more.end());
}

constexpr std::uint8_t ip_info_type = static_cast<std::uint8_t>(V2Type::ip_info);

// An IPINFO field for MAC FC:EC:DA:19:63:<mac_last> and IP 192.168.1.<ip_last>.
Bytes ip_info(std::uint8_t mac_last, std::uint8_t ip_last) {
    return {ip_info_type, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last, 192, 168, 1, ip_last};
}

IPMACAddress address(std::uint8_t mac_last, std::uint8_t ip_last) {
    return {.ip = {192, 168, 1, ip_last}, .mac = {0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last}};
}

// A v2 packet whose header length matches the body given.
Bytes v2_packet(const Bytes& body) {
    Bytes packet{2, 6, static_cast<std::uint8_t>(body.size() >> 8), static_cast<std::uint8_t>(body.size())};
    add(packet, body);
    return packet;
}

template <typename... Fields>
Bytes v2_packet(const Bytes& first, const Fields&... rest) {
    Bytes body = first;
    (add(body, rest), ...);
    return v2_packet(body);
}

std::vector<IPMACAddress> addresses_of(std::span<const std::uint8_t> data) {
    const auto packet = parse(data);
    if (!packet) {
        fail(message(packet.error()), __LINE__);
        return {};
    }
    return packet->addresses;
}

// Parses data and checks what must hold for any input.
void check_invariants(std::span<const std::uint8_t> data) {
    const auto packet = parse(data);
    if (!packet) {
        CHECK(!message(packet.error()).empty());
        return;
    }
    CHECK(packet->header.length <= data.size() - header_size);
    CHECK(packet->protocol != Protocol::v1 || packet->addresses.empty());
    const auto& addresses = packet->addresses;
    for (std::size_t i = 0; i < addresses.size(); ++i) {
        for (std::size_t j = i + 1; j < addresses.size(); ++j) {
            CHECK(addresses[i] != addresses[j]);
        }
        CHECK(!to_string(addresses[i]).empty());
    }
}

// ---- Tests ----

void sample_packet_parses() {
    const auto packet = parse(sample_packet);
    CHECK(packet.has_value());
    if (!packet) {
        return;
    }
    CHECK(packet->protocol == Protocol::v2);
    CHECK((packet->header == Header{2, 6, 155}));
    CHECK(packet->addresses == std::vector{address(0xF0, 20)});
    CHECK(to_string(packet->addresses.at(0)) == "192.168.1.20 -> FC:EC:DA:19:63:F0");
}

void address_formatting() {
    const IPMACAddress widest{.ip = {255, 255, 255, 255}, .mac = {0xAB, 0xAB, 0xAB, 0xAB, 0xAB, 0xAB}};
    const IPMACAddress zero{};
    const IPMACAddress mixed{.ip = {10, 0, 255, 9}, .mac = {0x00, 0x01, 0x02, 0x03, 0x0A, 0x0F}};

    CHECK(to_string(widest) == "255.255.255.255 -> AB:AB:AB:AB:AB:AB");
    CHECK(to_string(zero) == "0.0.0.0 -> 00:00:00:00:00:00");
    CHECK(to_string(mixed) == "10.0.255.9 -> 00:01:02:03:0A:0F");
}

struct MalformedCase {
    std::string_view name;
    Bytes data;
    ErrorKind want;
};

void rejects_malformed_packets() {
    Bytes length_past_buffer{2, 6, 0, 20};
    add(length_past_buffer, ip_info(0xF0, 20));

    const MalformedCase cases[] = {
        {"empty", {}, ErrorKind::too_short},
        {"three bytes", {2, 6, 0}, ErrorKind::too_short},
        {"length past buffer", length_past_buffer, ErrorKind::length_past_buffer},
        {"truncated field", {2, 6, 0, 7, ip_info_type, 0, 10, 1, 2, 3, 4}, ErrorKind::truncated_field},
        {"partial field header", {2, 6, 0, 2, ip_info_type, 0}, ErrorKind::truncated_field_header},
        {"short ipinfo", v2_packet(Bytes{ip_info_type, 0, 4, 192, 168, 1, 20}), ErrorKind::short_ip_info},
        {"empty v1", {1, 0, 0, 0}, ErrorKind::empty_v1},
        {"v1 with cmd 5", {1, 5, 0, 0}, ErrorKind::unsupported},
        {"version 3", {3, 0, 0, 0}, ErrorKind::unsupported},
    };

    for (const MalformedCase& c : cases) {
        const auto packet = parse(c.data);
        if (packet || packet.error().kind != c.want) {
            fail(c.name, __LINE__);
        }
    }
}

void error_messages() {
    const Bytes data{2, 6, 0, 20};
    const auto packet = parse(data);
    CHECK(!packet);
    if (!packet) {
        CHECK(message(packet.error()) == "header length runs past the buffer: header says 20 bytes, 0 available");
    }

    const Bytes truncated{2, 6, 0, 7, ip_info_type, 0, 10, 1, 2, 3, 4};
    const auto field = parse(truncated);
    CHECK(!field);
    if (!field) {
        CHECK(message(field.error()) == "field runs past the end of the packet: type 2 needs 10 bytes, 4 left");
    }

    const ErrorKind kinds[] = {
        ErrorKind::too_short, ErrorKind::length_past_buffer, ErrorKind::empty_v1,
        ErrorKind::truncated_field_header, ErrorKind::truncated_field,
        ErrorKind::short_ip_info, ErrorKind::unsupported,
    };
    for (const ErrorKind kind : kinds) {
        CHECK(describe(kind) != "unknown error");
        CHECK(message(ParseError{.kind = kind, .numbers = {}}).starts_with(describe(kind)));
    }
}

void ignores_bytes_after_packet() {
    // The header covers only the first IPINFO; the second must not be parsed.
    Bytes data = v2_packet(ip_info(0xF0, 20));
    add(data, ip_info(0xF1, 21));
    CHECK(addresses_of(data) == std::vector{address(0xF0, 20)});
}

void skips_duplicates() {
    CHECK(addresses_of(v2_packet(ip_info(0xF0, 20), ip_info(0xF0, 20))) == std::vector{address(0xF0, 20)});
}

void keeps_distinct_pairs_in_order() {
    // Same MAC with two IPs, and a different MAC: three distinct pairs.
    const Bytes data = v2_packet(ip_info(0xF0, 20), ip_info(0xF0, 21), ip_info(0xF1, 20));
    CHECK(addresses_of(data) == (std::vector{address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)}));
}

void skips_unknown_fields() {
    const Bytes hostname{static_cast<std::uint8_t>(V2Type::hostname), 0, 4, 'U', 'B', 'N', 'T'};
    const Bytes unknown{0x24, 0, 2, 0xAA, 0xBB};
    CHECK(addresses_of(v2_packet(hostname, unknown, ip_info(0xF0, 20))) == std::vector{address(0xF0, 20)});
}

void many_addresses() {
    // 300 distinct pairs, each sent twice: all kept, once each, in order.
    Bytes body;
    std::vector<IPMACAddress> expected;
    for (std::size_t i = 0; i < 300; ++i) {
        const auto mac_last = static_cast<std::uint8_t>(i / 256);
        const auto ip_last = static_cast<std::uint8_t>(i % 256);
        add(body, ip_info(mac_last, ip_last));
        add(body, ip_info(mac_last, ip_last));
        expected.push_back(address(mac_last, ip_last));
    }
    CHECK(addresses_of(v2_packet(body)) == expected);
}

void parses_v1() {
    const Bytes v1{1, 0, 0, 1, 0};
    const auto packet = parse(v1);
    CHECK(packet.has_value());
    if (packet) {
        CHECK(packet->protocol == Protocol::v1);
        CHECK(packet->addresses.empty());
    }
}

void every_truncation_of_sample_fails() {
    for (std::size_t n = 0; n < sample_packet.size(); ++n) {
        if (parse(std::span(sample_packet).first(n))) {
            fail("a truncated sample parsed", __LINE__);
        }
    }
}

void single_byte_corruption_never_crashes() {
    for (std::size_t i = 0; i < sample_packet.size(); ++i) {
        for (const std::uint8_t value : std::array<std::uint8_t, 5>{0x00, 0x01, 0x02, 0x7F, 0xFF}) {
            Bytes data(sample_packet.begin(), sample_packet.end());
            data[i] = value;
            check_invariants(data);
        }
    }
}

void random_input_never_crashes() {
    std::mt19937_64 rng{12345};
    const auto below = [&rng](std::size_t limit) { return static_cast<std::size_t>(rng() % limit); };
    const auto byte = [&rng] { return static_cast<std::uint8_t>(rng()); };

    for (std::size_t round = 0; round < 20'000; ++round) {
        Bytes data(below(513));
        for (auto& b : data) {
            b = byte();
        }
        // Half the time give it a plausible v2 header so fields get walked.
        if (data.size() >= header_size && round % 2 == 0) {
            const std::size_t body = data.size() - header_size;
            data[0] = 2;
            data[1] = 6;
            data[2] = static_cast<std::uint8_t>(body >> 8);
            data[3] = static_cast<std::uint8_t>(body);
        }
        check_invariants(data);
    }

    for (std::size_t round = 0; round < 20'000; ++round) {
        Bytes data(sample_packet.begin(), sample_packet.end());
        for (std::size_t k = 0; k <= round % 4; ++k) {
            data[below(data.size())] = byte();
        }
        check_invariants(data);
    }
}

struct Test {
    std::string_view name;
    void (*run)();
};

} // namespace

int main() {
    const Test tests[] = {
        {"sample_packet_parses", sample_packet_parses},
        {"address_formatting", address_formatting},
        {"rejects_malformed_packets", rejects_malformed_packets},
        {"error_messages", error_messages},
        {"ignores_bytes_after_packet", ignores_bytes_after_packet},
        {"skips_duplicates", skips_duplicates},
        {"keeps_distinct_pairs_in_order", keeps_distinct_pairs_in_order},
        {"skips_unknown_fields", skips_unknown_fields},
        {"many_addresses", many_addresses},
        {"parses_v1", parses_v1},
        {"every_truncation_of_sample_fails", every_truncation_of_sample_fails},
        {"single_byte_corruption_never_crashes", single_byte_corruption_never_crashes},
        {"random_input_never_crashes", random_input_never_crashes},
    };

    for (const Test& test : tests) {
        current_test = test.name;
        test.run();
    }

    if (failures > 0) {
        std::println(stderr, "{} check(s) failed", failures);
        return 1;
    }
    std::println("All {} tests passed", std::size(tests));
    return 0;
}
