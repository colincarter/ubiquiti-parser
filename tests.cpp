// Tests for the parser, written without the standard C++ library.
// Run with `make test`, or `make sanitize` for ASan and UBSan.
#include "io.hpp"
#include "parser.hpp"
#include "sample_packet.hpp"

using namespace ubiquiti;

namespace {

// ---- A minimal test harness ----

using Text = FixedVector<char, 128>;

int failures = 0;
View<char> current_test;

void print(View<char> text) {
    (void)io::write(io::Stream::err, text);
}

Text decimal(size_t value) {
    // Collect digits least significant first, then copy them out reversed.
    Text reversed;
    do {
        (void)reversed.push_back(static_cast<char>('0' + value % 10));
        value /= 10;
    } while (value > 0);

    Text out;
    for (size_t i = reversed.size(); i > 0; --i) {
        (void)out.push_back(reversed[i - 1]);
    }
    return out;
}

void fail(View<char> what, int line) {
    ++failures;
    print(literal("FAIL "));
    print(current_test);
    print(literal(" (tests.cpp line "));
    print(decimal(static_cast<size_t>(line)).view());
    print(literal("): "));
    print(what);
    print(literal("\n"));
}

#define CHECK(condition)                         \
    do {                                         \
        if (!(condition)) {                      \
            fail(literal(#condition), __LINE__); \
        }                                        \
    } while (0)

// ---- Packet builders ----

using Bytes = FixedVector<uint8_t, 2048>;

void add(Bytes& bytes, uint8_t value) {
    if (!bytes.push_back(value)) {
        bounds_failure(); // test buffers are sized for every test
    }
}

void add(Bytes& bytes, View<uint8_t> values) {
    if (!bytes.append(values)) {
        bounds_failure();
    }
}

template <size_t N>
Bytes bytes_of(const uint8_t (&values)[N]) {
    Bytes bytes;
    add(bytes, View<uint8_t>(values));
    return bytes;
}

constexpr uint8_t ip_info_type = static_cast<uint8_t>(V2Type::ip_info);

// An IPINFO field for MAC FC:EC:DA:19:63:<mac_last> and IP 192.168.1.<ip_last>.
Bytes ip_info(uint8_t mac_last, uint8_t ip_last) {
    const uint8_t field[] = {ip_info_type, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last, 192, 168, 1, ip_last};
    return bytes_of(field);
}

IPMACAddress address(uint8_t mac_last, uint8_t ip_last) {
    return IPMACAddress{IPv4Address{0xC0A80100u | ip_last}, MACAddress{0xFCECDA196300ull | mac_last}};
}

// A v2 packet whose header length matches the fields given.
template <typename... Fields>
Bytes v2_packet(const Fields&... fields) {
    Bytes body;
    (add(body, fields.view()), ...);

    Bytes packet;
    add(packet, 2);
    add(packet, 6);
    add(packet, static_cast<uint8_t>(body.size() >> 8));
    add(packet, static_cast<uint8_t>(body.size()));
    add(packet, body.view());
    return packet;
}

Packet must_parse(View<uint8_t> data) {
    Packet packet;
    if (const Status status = parse(data, packet); status != Status::ok) {
        fail(describe(status), __LINE__);
    }
    return packet;
}

template <size_t N>
bool addresses_are(const Packet& packet, const IPMACAddress (&expected)[N]) {
    return packet.addresses.view() == View<IPMACAddress>(expected);
}

bool is_empty(const Packet& packet) {
    return packet.header == Header{} && packet.protocol == Protocol::none && packet.addresses.empty();
}

// A seeded SplitMix64 generator, so random tests repeat exactly.
struct SplitMix64 {
    uint64_t state;

    uint64_t next() {
        state += 0x9E3779B97F4A7C15ull;
        uint64_t z = state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ull;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBull;
        return z ^ (z >> 31);
    }

    size_t below(size_t limit) { return static_cast<size_t>(next() % limit); }
    uint8_t byte() { return static_cast<uint8_t>(next()); }
};

// Parses data and checks what must hold for any input.
void check_invariants(View<uint8_t> data) {
    Packet packet;
    if (parse(data, packet) != Status::ok) {
        CHECK(is_empty(packet));
        return;
    }
    CHECK(packet.header.length <= data.size() - header_size);
    CHECK(packet.protocol != Protocol::v1 || packet.addresses.empty());
    for (size_t i = 0; i < packet.addresses.size(); ++i) {
        for (size_t j = i + 1; j < packet.addresses.size(); ++j) {
            CHECK(!(packet.addresses[i] == packet.addresses[j]));
        }
    }
}

// ---- Tests ----

void sample_packet_parses() {
    CHECK(sample_packet.size() == 159);

    const Packet packet = must_parse(sample_packet);
    CHECK(packet.protocol == Protocol::v2);
    CHECK((packet.header == Header{2, 6, 155}));

    const IPMACAddress expected[] = {address(0xF0, 20)};
    CHECK(addresses_are(packet, expected));
    if (!packet.addresses.empty()) {
        CHECK(format(packet.addresses[0]).view() == literal("192.168.1.20 -> FC:EC:DA:19:63:F0"));
    }
}

void address_formatting() {
    const IPMACAddress widest{IPv4Address{0xFFFFFFFFu}, MACAddress{0xABABABABABABull}};
    const IPMACAddress narrowest{};
    const IPMACAddress mixed{IPv4Address{0x0A00FF09u}, MACAddress{0x000102030A0Full}};

    CHECK(format(widest).view() == literal("255.255.255.255 -> AB:AB:AB:AB:AB:AB"));
    CHECK(format(widest).full());
    CHECK(format(narrowest).view() == literal("0.0.0.0 -> 00:00:00:00:00:00"));
    CHECK(format(mixed).view() == literal("10.0.255.9 -> 00:01:02:03:0A:0F"));
}

struct MalformedCase {
    View<char> name;
    Bytes data;
    Status want;
};

void rejects_malformed_packets() {
    const uint8_t three_bytes[] = {2, 6, 0};
    const uint8_t truncated_field[] = {2, 6, 0, 7, ip_info_type, 0, 10, 1, 2, 3, 4};
    const uint8_t partial_header[] = {2, 6, 0, 2, ip_info_type, 0};
    const uint8_t short_ip_info[] = {ip_info_type, 0, 4, 192, 168, 1, 20};
    const uint8_t empty_v1[] = {1, 0, 0, 0};
    const uint8_t v1_cmd_5[] = {1, 5, 0, 0};
    const uint8_t version_3[] = {3, 0, 0, 0};

    Bytes length_past_buffer;
    const uint8_t header_20[] = {2, 6, 0, 20};
    add(length_past_buffer, View<uint8_t>(header_20));
    add(length_past_buffer, ip_info(0xF0, 20).view());

    const MalformedCase cases[] = {
        {literal("empty"), Bytes{}, Status::too_short},
        {literal("three bytes"), bytes_of(three_bytes), Status::too_short},
        {literal("length past buffer"), length_past_buffer, Status::length_past_buffer},
        {literal("truncated field"), bytes_of(truncated_field), Status::truncated_field},
        {literal("partial field header"), bytes_of(partial_header), Status::truncated_field_header},
        {literal("short ipinfo"), v2_packet(bytes_of(short_ip_info)), Status::short_ip_info},
        {literal("empty v1"), bytes_of(empty_v1), Status::empty_v1},
        {literal("v1 with cmd 5"), bytes_of(v1_cmd_5), Status::unsupported},
        {literal("version 3"), bytes_of(version_3), Status::unsupported},
    };

    for (const MalformedCase& c : cases) {
        Packet packet;
        packet.protocol = Protocol::v2; // must be cleared on error
        if (parse(c.data.view(), packet) != c.want) {
            fail(c.name, __LINE__);
        }
        if (!is_empty(packet)) {
            fail(c.name, __LINE__);
        }
    }
}

void ignores_bytes_after_packet() {
    // The header covers only the first IPINFO; the second must not be parsed.
    Bytes data = v2_packet(ip_info(0xF0, 20));
    add(data, ip_info(0xF1, 21).view());

    const IPMACAddress expected[] = {address(0xF0, 20)};
    CHECK(addresses_are(must_parse(data.view()), expected));
}

void skips_duplicates() {
    const IPMACAddress expected[] = {address(0xF0, 20)};
    CHECK(addresses_are(must_parse(v2_packet(ip_info(0xF0, 20), ip_info(0xF0, 20)).view()), expected));
}

void keeps_distinct_pairs_in_order() {
    // Same MAC with two IPs, and a different MAC: three distinct pairs.
    const Bytes data = v2_packet(ip_info(0xF0, 20), ip_info(0xF0, 21), ip_info(0xF1, 20));
    const IPMACAddress expected[] = {address(0xF0, 20), address(0xF0, 21), address(0xF1, 20)};
    CHECK(addresses_are(must_parse(data.view()), expected));
}

void skips_unknown_fields() {
    const uint8_t hostname[] = {static_cast<uint8_t>(V2Type::hostname), 0, 4, 'U', 'B', 'N', 'T'};
    const uint8_t unknown[] = {0x24, 0, 2, 0xAA, 0xBB};
    const Bytes data = v2_packet(bytes_of(hostname), bytes_of(unknown), ip_info(0xF0, 20));

    const IPMACAddress expected[] = {address(0xF0, 20)};
    CHECK(addresses_are(must_parse(data.view()), expected));
}

void limits_address_count() {
    // max_addresses distinct pairs, each sent twice, fit.
    Bytes body;
    for (size_t i = 0; i < max_addresses; ++i) {
        add(body, ip_info(0xF0, static_cast<uint8_t>(i)).view());
        add(body, ip_info(0xF0, static_cast<uint8_t>(i)).view());
    }
    CHECK(must_parse(v2_packet(body).view()).addresses.size() == max_addresses);

    // One more is rejected rather than dropped or written past the end.
    add(body, ip_info(0xF1, 0).view());
    Packet packet;
    CHECK(parse(v2_packet(body).view(), packet) == Status::too_many_addresses);
    CHECK(is_empty(packet));
}

void parses_v1() {
    const uint8_t v1[] = {1, 0, 0, 1, 0};
    const Packet packet = must_parse(View<uint8_t>(v1));
    CHECK(packet.protocol == Protocol::v1);
    CHECK(packet.addresses.empty());
}

void reuse_replaces_previous_result() {
    Packet packet;
    CHECK(parse(v2_packet(ip_info(0xF0, 20), ip_info(0xF0, 21), ip_info(0xF1, 20)).view(), packet) == Status::ok);
    CHECK(parse(sample_packet, packet) == Status::ok);

    const IPMACAddress expected[] = {address(0xF0, 20)};
    CHECK(addresses_are(packet, expected));

    const uint8_t truncated[] = {2, 6, 0, 7, ip_info_type, 0, 10, 1, 2, 3, 4};
    CHECK(parse(View<uint8_t>(truncated), packet) == Status::truncated_field);
    CHECK(is_empty(packet));
}

void describes_every_status() {
    const Status statuses[] = {
        Status::ok, Status::too_short, Status::length_past_buffer, Status::empty_v1,
        Status::truncated_field_header, Status::truncated_field, Status::short_ip_info,
        Status::too_many_addresses, Status::unsupported,
    };
    for (const Status status : statuses) {
        CHECK(!describe(status).empty());
        CHECK(!(describe(status) == literal("unknown status")));
    }
}

void every_truncation_of_sample_fails() {
    for (size_t n = 0; n < sample_packet.size(); ++n) {
        Packet packet;
        if (parse(sample_packet.first(n), packet) == Status::ok) {
            fail(literal("a truncated sample parsed"), __LINE__);
        }
    }
}

void single_byte_corruption_never_crashes() {
    const uint8_t values[] = {0x00, 0x01, 0x02, 0x7F, 0xFF};
    for (size_t i = 0; i < sample_packet.size(); ++i) {
        for (const uint8_t value : values) {
            Bytes data;
            add(data, sample_packet);
            data[i] = value;
            check_invariants(data.view());
        }
    }
}

void random_input_never_crashes() {
    SplitMix64 rng{12345};

    for (size_t round = 0; round < 20'000; ++round) {
        Bytes data;
        const size_t length = rng.below(513);
        for (size_t i = 0; i < length; ++i) {
            add(data, rng.byte());
        }
        // Half the time give it a plausible v2 header so fields get walked.
        if (data.size() >= header_size && round % 2 == 0) {
            const size_t body = data.size() - header_size;
            data[0] = 2;
            data[1] = 6;
            data[2] = static_cast<uint8_t>(body >> 8);
            data[3] = static_cast<uint8_t>(body);
        }
        check_invariants(data.view());
    }

    for (size_t round = 0; round < 20'000; ++round) {
        Bytes data;
        add(data, sample_packet);
        for (size_t k = 0; k <= round % 4; ++k) {
            data[rng.below(data.size())] = rng.byte();
        }
        check_invariants(data.view());
    }
}

struct Test {
    View<char> name;
    void (*run)();
};

} // namespace

int main() {
    const Test tests[] = {
        {literal("sample_packet_parses"), sample_packet_parses},
        {literal("address_formatting"), address_formatting},
        {literal("rejects_malformed_packets"), rejects_malformed_packets},
        {literal("ignores_bytes_after_packet"), ignores_bytes_after_packet},
        {literal("skips_duplicates"), skips_duplicates},
        {literal("keeps_distinct_pairs_in_order"), keeps_distinct_pairs_in_order},
        {literal("skips_unknown_fields"), skips_unknown_fields},
        {literal("limits_address_count"), limits_address_count},
        {literal("parses_v1"), parses_v1},
        {literal("reuse_replaces_previous_result"), reuse_replaces_previous_result},
        {literal("describes_every_status"), describes_every_status},
        {literal("every_truncation_of_sample_fails"), every_truncation_of_sample_fails},
        {literal("single_byte_corruption_never_crashes"), single_byte_corruption_never_crashes},
        {literal("random_input_never_crashes"), random_input_never_crashes},
    };

    size_t count = 0;
    for (const Test& test : tests) {
        current_test = test.name;
        test.run();
        ++count;
    }

    if (failures > 0) {
        print(decimal(static_cast<size_t>(failures)).view());
        print(literal(" check(s) failed\n"));
        return 1;
    }
    print(literal("All "));
    print(decimal(count).view());
    print(literal(" tests passed\n"));
    return 0;
}
