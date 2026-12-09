#ifndef UBIQUITI_PARSER
#define UBIQUITI_PARSER

#include <stddef.h>
#include <stdint.h>

// Field (TLV) types in a v2 discovery packet.
enum v2_type : uint8_t {
    V2_HWADDR       = 0x01,
    V2_IPINFO       = 0x02,
    V2_FWVERSION    = 0x03,
    V2_UPTIME       = 0x0a,
    V2_HOSTNAME     = 0x0b,
    V2_PLATFORM     = 0x0c,
    V2_ESSID        = 0x0d,
    V2_WMODE        = 0x0e,
    V2_SEQ          = 0x12,
    V2_SOURCE_MAC   = 0x13,
    V2_MODEL        = 0x15,
    V2_SHORT_VER    = 0x16,
    V2_DEFAULT      = 0x17,
    V2_LOCATING     = 0x18,
    V2_DHCPC        = 0x19,
    V2_DHCPC_BOUND  = 0x1a,
    V2_REQ_FW       = 0x1b,
    V2_SSHD_PORT    = 0x1c,
};

static constexpr size_t MAC_ADDRESS_LENGTH = 17 + 1; // "AA:BB:CC:DD:EE:FF" + NUL
static constexpr size_t IP_ADDRESS_LENGTH  = 15 + 1; // "255.255.255.255" + NUL
static constexpr size_t HEADER_SIZE        = 4;      // version + cmd + length on the wire

struct header {
    uint8_t version;
    uint8_t cmd;
    uint16_t length;
};

static_assert(sizeof(struct header) == HEADER_SIZE);

enum protocol : uint8_t {
    v1 = 1,
    v2 = 2,
};

struct ip_mac_address {
    char mac_address[MAC_ADDRESS_LENGTH];
    char ip_address[IP_ADDRESS_LENGTH];
    struct ip_mac_address *next;
};

struct ubiquity {
    struct header head;
    enum protocol protocol; // v1 or v2
    struct ip_mac_address *addresses;
};

// Allocate an empty result. Free it with free_parsed_data().
[[nodiscard]] struct ubiquity *new_parsed_data(void);

// Parse one packet into ubi, replacing anything parsed into it before.
// ubi must come from new_parsed_data(). Returns false if the packet is
// malformed or memory runs out; ubi is still safe to free either way.
[[nodiscard]] bool parse(struct ubiquity *ubi, const uint8_t *data, size_t len);

void print_addresses(const struct ubiquity *ubi);

void free_parsed_data(struct ubiquity *ubi);

#endif
