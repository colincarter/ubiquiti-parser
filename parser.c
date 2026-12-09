#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "parser.h"

// Build with -DDEBUG (make DEBUG=1) to trace parsing on stderr.
#ifdef DEBUG
#define debug_print(...) fprintf(stderr, __VA_ARGS__)
#else
#define debug_print(...) ((void)0)
#endif

static constexpr uint16_t V2_IPINFO_LENGTH = 6 + 4; // MAC + IPv4

// Read a big-endian uint16 byte by byte (no unaligned access or aliasing issues).
static inline uint16_t read_uint16_be(const uint8_t *p) {
    return (uint16_t)((p[0] << 8) | p[1]);
}

// Add an IP/MAC pair to the list, skipping pairs already present.
// Returns false only if memory runs out.
[[nodiscard]]
static bool add_address(struct ubiquity *ubi, const char *ip, const char *mac) {
    for (const struct ip_mac_address *current = ubi->addresses;
         current != nullptr;
         current = current->next) {
        if (strcmp(current->ip_address, ip) == 0 &&
            strcmp(current->mac_address, mac) == 0) {
            debug_print("%s %s already exists\n", ip, mac);
            return true;
        }
    }

    struct ip_mac_address *new = malloc(sizeof(struct ip_mac_address));
    if (new == nullptr) {
        return false;
    }

    snprintf(new->ip_address, sizeof new->ip_address, "%s", ip);
    snprintf(new->mac_address, sizeof new->mac_address, "%s", mac);
    new->next = ubi->addresses; // push onto the front of the list

    ubi->addresses = new;
    return true;
}

static void free_addresses(struct ubiquity *ubi) {
    struct ip_mac_address *head = ubi->addresses;

    while (head != nullptr) {
        struct ip_mac_address *new_head = head->next;
        free(head);
        head = new_head;
    }

    ubi->addresses = nullptr;
}

void print_addresses(const struct ubiquity *ubi) {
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

// Walk the TLV fields between the header and the end of the packet.
[[nodiscard]]
static bool parse_v2_packet(struct ubiquity *ubi, const uint8_t *data, size_t packet_len) {
    char mac_address[MAC_ADDRESS_LENGTH] = {};
    char ip_address[IP_ADDRESS_LENGTH] = {};
    const uint8_t *d = data + HEADER_SIZE;
    const uint8_t *const end = data + packet_len;

    ubi->protocol = v2;

    while (d < end) {
        if (end - d < 3) {
            return false; // not enough bytes for type + length
        }

        const uint8_t type = *d++;
        const uint16_t length = read_uint16_be(d);
        d += sizeof(uint16_t);

        if (length > end - d) {
            return false; // truncated TLV
        }

        debug_print("type=%d length=%d\n", type, length);

        switch (type) {
            case V2_IPINFO: {
                if (length < V2_IPINFO_LENGTH) {
                    return false;
                }
                read_mac_address(d, mac_address);
                read_ip_address(d + 6, ip_address);
                if (!add_address(ubi, ip_address, mac_address)) {
                    return false; // out of memory
                }
                break;
            }
            default:
                break;
        }

        d += length;
    }

    return true;
}

bool parse(struct ubiquity *ubi, const uint8_t *data, size_t len) {
    if (ubi == nullptr) {
        return false;
    }

    // Drop anything left from an earlier parse before clearing the struct.
    free_addresses(ubi);
    memset(ubi, 0, sizeof(struct ubiquity));

    if (data == nullptr || len < HEADER_SIZE) {
        return false;
    }

    const uint8_t version = data[0];
    const uint8_t cmd = data[1];
    const uint16_t length = read_uint16_be(data + 2);

    if ((size_t)length + HEADER_SIZE > len) {
        return false;
    }

    if (version == 1 && cmd == 0 && length == 0) {
        return false;
    }

    ubi->head.version = version;
    ubi->head.cmd = cmd;
    ubi->head.length = length;

    if (version == 1 && cmd == 0) {
        return parse_v1_packet(ubi, data);
    }
    if (version == 2) {
        // Stop at the length the header gives; ignore any bytes after it.
        return parse_v2_packet(ubi, data, HEADER_SIZE + length);
    }

    return false;
}

struct ubiquity *new_parsed_data(void) {
    return calloc(1, sizeof(struct ubiquity));
}

void free_parsed_data(struct ubiquity *ubi) {
    if (ubi == nullptr) return;

    free_addresses(ubi);
    free(ubi);
}
