#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stddef.h>
#include <stdlib.h>
#include "parser.h"

constexpr size_t MAC_ADDRESS_LENGTH = 17 + 1; // "AA:BB:CC:DD:EE:FF" + NUL
constexpr size_t IP_ADDRESS_LENGTH  = 15 + 1; // "255.255.255.255" + NUL

static constexpr uint8_t data[] = {
  2, 6, 0, 155, 2, 0, 10, 252, 236, 218, 25, 99, 240, 192, 168, 1, 20, 1, 0, 6,
  252, 236, 218, 25, 99, 240, 10, 0, 4, 0, 13, 248, 59, 11, 0, 4, 85, 66, 78,
  84, 12, 0, 4, 85, 55, 76, 84, 3, 0, 36, 66, 90, 46, 113, 99, 97, 57, 53, 54,
  120, 46, 118, 52, 46, 51, 46, 50, 52, 46, 49, 49, 51, 53, 53, 46, 50, 48, 49,
  50, 48, 55, 46, 49, 55, 49, 55, 22, 0, 12, 52, 46, 51, 46, 50, 52, 46, 49, 49,
  51, 53, 53, 21, 0, 4, 85, 55, 76, 84, 23, 0, 1, 1, 24, 0, 1, 0, 25, 0, 1, 1,
  26, 0, 1, 1, 19, 0, 6, 252, 236, 218, 25, 99, 240, 18, 0, 4, 0, 2, 202, 219,
  27, 0, 5, 51, 46, 52, 46, 49, 36, 0, 8, 90, 86, 255, 125, 241, 210, 243, 21
};

// Read a big-endian uint16 byte by byte (no unaligned access or aliasing issues).
static inline uint16_t read_uint16_be(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

struct header {
    uint8_t version;
    uint8_t cmd;
    uint16_t length;
};

constexpr size_t HEADER_SIZE = 4; // version + cmd + length on the wire
static_assert(sizeof(struct header) == HEADER_SIZE);

enum protocol : uint8_t {
    v1 = 1,
    v2 = 2,
};

struct ip_mac_address {
    char *mac_address;
    char *ip_address;
    struct ip_mac_address *next;
};

struct ubiquity {
    struct header head;
    enum protocol protocol; // v1 or v2
    struct ip_mac_address *addresses;
};

static void add_address(struct ubiquity *ubi, const char *ip, const char *mac) {
    // Skip if this exact IP/MAC pair is already in the list.
    for (const struct ip_mac_address *current = ubi->addresses;
         current != nullptr;
         current = current->next) {
        if (strcmp(current->ip_address, ip) == 0 &&
            strcmp(current->mac_address, mac) == 0) {
            printf("%s %s already exists\n", ip, mac);
            return;
        }
    }

    struct ip_mac_address *new = malloc(sizeof(struct ip_mac_address));
    if (new == nullptr) {
        return;
    }

    char *new_ip_address = malloc(IP_ADDRESS_LENGTH);
    if (new_ip_address == nullptr) {
        free(new);
        return;
    }

    char *new_mac_address = malloc(MAC_ADDRESS_LENGTH);
    if (new_mac_address == nullptr) {
        free(new_ip_address);
        free(new);
        return;
    }

    strcpy(new_ip_address, ip);
    strcpy(new_mac_address, mac);

    new->ip_address = new_ip_address;
    new->mac_address = new_mac_address;
    new->next = ubi->addresses; // push onto the front of the list

    ubi->addresses = new;
}

static void print_addresses(const struct ubiquity *ubi) {
    for (const struct ip_mac_address *current = ubi->addresses;
         current != nullptr;
         current = current->next) {
        printf("%s -> %s\n", current->ip_address, current->mac_address);
    }
}

[[nodiscard]]
static bool parse_v1_packet(struct ubiquity *ubi, [[maybe_unused]] const uint8_t *data) {
    ubi->protocol = v1;
    return true;
}

static void read_mac_address(const uint8_t *data, char mac_address[static MAC_ADDRESS_LENGTH]) {
    snprintf(mac_address, MAC_ADDRESS_LENGTH, "%02X:%02X:%02X:%02X:%02X:%02X",
             data[0], data[1], data[2], data[3], data[4], data[5]);
}

static void read_ip_address(const uint8_t *data, char ip_address[static IP_ADDRESS_LENGTH]) {
    snprintf(ip_address, IP_ADDRESS_LENGTH, "%u.%u.%u.%u",
             data[0], data[1], data[2], data[3]);
}

[[nodiscard]]
static bool parse_v2_packet([[maybe_unused]] uint8_t cmd, struct ubiquity *ubi,
                            const uint8_t *data, size_t len) {
    char mac_address[MAC_ADDRESS_LENGTH] = {};
    char ip_address[IP_ADDRESS_LENGTH] = {};
    const uint8_t *d = data + HEADER_SIZE;
    const uint8_t *const end = data + len;

    ubi->protocol = v2;

    while (d + 3 <= end) {
        const uint8_t type = *d++;
        const uint16_t length = read_uint16_be(d);
        d += sizeof(uint16_t);

        if (d + length > end) {
            return false; // truncated TLV
        }

        printf("type=%d length=%d\n", type, length);

        switch (type) {
            case V2_IPINFO: {
                if (length < 10) {
                    return false; // 6 byte MAC + 4 byte IPv4
                }
                read_mac_address(d, mac_address);
                read_ip_address(d + 6, ip_address);
                add_address(ubi, ip_address, mac_address);
                break;
            }
            default:
                break;
        }

        d += length;
    }

    return true;
}

[[nodiscard]]
static bool parse(struct ubiquity *ubi, const uint8_t *d, size_t len) {
    if (ubi == nullptr || d == nullptr || len < HEADER_SIZE) {
        return false;
    }

    const uint8_t version = d[0];
    const uint8_t cmd = d[1];
    const uint16_t length = read_uint16_be(d + 2);

    if ((size_t)length + HEADER_SIZE > len) {
        return false;
    }

    if (version == 1 && cmd == 0 && length == 0) {
        return false;
    }

    memset(ubi, 0, sizeof(struct ubiquity));

    ubi->head.version = version;
    ubi->head.cmd = cmd;
    ubi->head.length = length;

    if (version == 1 && cmd == 0) {
        return parse_v1_packet(ubi, d);
    }
    if (version == 2) {
        return parse_v2_packet(cmd, ubi, d, len);
    }

    return false;
}

[[nodiscard]]
static struct ubiquity *new_parsed_data(void) {
    struct ubiquity *new = malloc(sizeof(struct ubiquity));
    if (new != nullptr) {
        new->addresses = nullptr;
    }

    return new;
}

static void free_addresses(struct ubiquity *ubi) {
    struct ip_mac_address *head = ubi->addresses;

    while (head != nullptr) {
        struct ip_mac_address *new_head = head->next;

        free(head->ip_address);
        free(head->mac_address);
        free(head);

        head = new_head;
    }

    ubi->addresses = nullptr;
}

static void free_parsed_data(struct ubiquity *u) {
    if (u == nullptr) return;

    free_addresses(u);

    free(u);
}

int main(void) {
    int retcode = EXIT_SUCCESS;

    struct ubiquity *parsed_data = new_parsed_data();
    if (parsed_data == nullptr) {
        retcode = EXIT_FAILURE;
        goto error;
    }

    if (!parse(parsed_data, data, sizeof data)) {
        retcode = EXIT_FAILURE;
        goto error;
    }

    print_addresses(parsed_data);

error:
    free_parsed_data(parsed_data);

    return retcode;
}
