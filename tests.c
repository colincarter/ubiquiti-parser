#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parser.h"
#include "sample_packet.h"

static int failures = 0;

#define CHECK(cond)                                                         \
    do {                                                                    \
        if (!(cond)) {                                                      \
            fprintf(stderr, "%s:%d: check failed: %s\n",                    \
                    __FILE__, __LINE__, #cond);                             \
            failures++;                                                     \
        }                                                                   \
    } while (0)

// An IPINFO field: type, length 10, MAC FC:EC:DA:19:63:<mac_last>, IP 192.168.1.<ip_last>
#define IPINFO(mac_last, ip_last) \
    V2_IPINFO, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, (mac_last), 192, 168, 1, (ip_last)

static struct ubiquity *new_or_die(void) {
    struct ubiquity *ubi = new_parsed_data();
    if (ubi == nullptr) {
        fprintf(stderr, "out of memory\n");
        exit(EXIT_FAILURE);
    }
    return ubi;
}

static size_t count_addresses(const struct ubiquity *ubi) {
    size_t count = 0;
    for (const struct ip_mac_address *a = ubi->addresses; a != nullptr; a = a->next) {
        count++;
    }
    return count;
}

static void test_sample_packet(void) {
    struct ubiquity *ubi = new_or_die();

    CHECK(parse(ubi, sample_packet, sizeof sample_packet));
    CHECK(ubi->protocol == v2);
    CHECK(ubi->head.version == 2);
    CHECK(ubi->head.cmd == 6);
    CHECK(ubi->head.length == 155);
    CHECK(count_addresses(ubi) == 1);
    if (ubi->addresses != nullptr) {
        CHECK(strcmp(ubi->addresses->ip_address, "192.168.1.20") == 0);
        CHECK(strcmp(ubi->addresses->mac_address, "FC:EC:DA:19:63:F0") == 0);
    }

    free_parsed_data(ubi);
}

static void test_rejects_short_input(void) {
    struct ubiquity *ubi = new_or_die();
    constexpr uint8_t three_bytes[] = { 2, 6, 0 };

    CHECK(!parse(ubi, three_bytes, 0));
    CHECK(!parse(ubi, three_bytes, sizeof three_bytes));
    CHECK(!parse(ubi, nullptr, 10));
    CHECK(!parse(nullptr, sample_packet, sizeof sample_packet));

    free_parsed_data(ubi);
}

static void test_rejects_length_past_buffer(void) {
    struct ubiquity *ubi = new_or_die();
    constexpr uint8_t packet[] = { 2, 6, 0, 20, IPINFO(0xF0, 20) }; // claims 20, has 13

    CHECK(!parse(ubi, packet, sizeof packet));

    free_parsed_data(ubi);
}

static void test_rejects_truncated_field(void) {
    struct ubiquity *ubi = new_or_die();
    // Field says 10 bytes but the packet ends after 4.
    constexpr uint8_t packet[] = { 2, 6, 0, 7, V2_IPINFO, 0, 10, 1, 2, 3, 4 };

    CHECK(!parse(ubi, packet, sizeof packet));

    free_parsed_data(ubi);
}

static void test_rejects_partial_field_header(void) {
    struct ubiquity *ubi = new_or_die();
    // Two bytes left: not enough for a type and a length.
    constexpr uint8_t packet[] = { 2, 6, 0, 2, V2_IPINFO, 0 };

    CHECK(!parse(ubi, packet, sizeof packet));

    free_parsed_data(ubi);
}

static void test_rejects_short_ipinfo(void) {
    struct ubiquity *ubi = new_or_die();
    constexpr uint8_t packet[] = { 2, 6, 0, 7, V2_IPINFO, 0, 4, 192, 168, 1, 20 };

    CHECK(!parse(ubi, packet, sizeof packet));

    free_parsed_data(ubi);
}

static void test_ignores_bytes_after_packet(void) {
    struct ubiquity *ubi = new_or_die();
    // Header covers only the first IPINFO; the second must not be parsed.
    constexpr uint8_t packet[] = { 2, 6, 0, 13, IPINFO(0xF0, 20), IPINFO(0xF1, 21) };

    CHECK(parse(ubi, packet, sizeof packet));
    CHECK(count_addresses(ubi) == 1);

    free_parsed_data(ubi);
}

static void test_skips_duplicates(void) {
    struct ubiquity *ubi = new_or_die();
    constexpr uint8_t packet[] = { 2, 6, 0, 26, IPINFO(0xF0, 20), IPINFO(0xF0, 20) };

    CHECK(parse(ubi, packet, sizeof packet));
    CHECK(count_addresses(ubi) == 1);

    free_parsed_data(ubi);
}

static void test_keeps_distinct_pairs(void) {
    struct ubiquity *ubi = new_or_die();
    // Same MAC with two IPs, and a different MAC: three distinct pairs.
    constexpr uint8_t packet[] = {
        2, 6, 0, 39, IPINFO(0xF0, 20), IPINFO(0xF0, 21), IPINFO(0xF1, 20)
    };

    CHECK(parse(ubi, packet, sizeof packet));
    CHECK(count_addresses(ubi) == 3);

    free_parsed_data(ubi);
}

static void test_skips_unknown_fields(void) {
    struct ubiquity *ubi = new_or_die();
    constexpr uint8_t packet[] = {
        2, 6, 0, 20, V2_HOSTNAME, 0, 4, 'U', 'B', 'N', 'T', IPINFO(0xF0, 20)
    };

    CHECK(parse(ubi, packet, sizeof packet));
    CHECK(count_addresses(ubi) == 1);

    free_parsed_data(ubi);
}

static void test_reuse_replaces_previous_result(void) {
    struct ubiquity *ubi = new_or_die();
    constexpr uint8_t two[] = { 2, 6, 0, 26, IPINFO(0xF0, 20), IPINFO(0xF1, 21) };
    constexpr uint8_t one[] = { 2, 6, 0, 13, IPINFO(0xF2, 22) };

    CHECK(parse(ubi, two, sizeof two));
    CHECK(count_addresses(ubi) == 2);
    CHECK(parse(ubi, one, sizeof one));
    CHECK(count_addresses(ubi) == 1);
    if (ubi->addresses != nullptr) {
        CHECK(strcmp(ubi->addresses->ip_address, "192.168.1.22") == 0);
    }

    free_parsed_data(ubi);
}

static void test_versions(void) {
    struct ubiquity *ubi = new_or_die();
    constexpr uint8_t empty_v1[] = { 1, 0, 0, 0 };
    constexpr uint8_t v1_packet[] = { 1, 0, 0, 1, 0 };
    constexpr uint8_t v3_packet[] = { 3, 0, 0, 0 };

    CHECK(!parse(ubi, empty_v1, sizeof empty_v1));
    CHECK(parse(ubi, v1_packet, sizeof v1_packet));
    CHECK(ubi->protocol == v1);
    CHECK(!parse(ubi, v3_packet, sizeof v3_packet));

    free_parsed_data(ubi);
}

int main(void) {
    test_sample_packet();
    test_rejects_short_input();
    test_rejects_length_past_buffer();
    test_rejects_truncated_field();
    test_rejects_partial_field_header();
    test_rejects_short_ipinfo();
    test_ignores_bytes_after_packet();
    test_skips_duplicates();
    test_keeps_distinct_pairs();
    test_skips_unknown_fields();
    test_reuse_replaces_previous_result();
    test_versions();

    if (failures > 0) {
        fprintf(stderr, "%d check(s) failed\n", failures);
        return EXIT_FAILURE;
    }

    printf("all tests passed\n");
    return EXIT_SUCCESS;
}
