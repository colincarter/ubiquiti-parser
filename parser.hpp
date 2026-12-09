// Parser for Ubiquiti device discovery packets.
//
// Written in C++23 without the standard C++ library, exceptions or heap
// allocation. Errors are returned as a Status, which must not be ignored.
// All memory access goes through the bounds-checked types in safe.hpp.
#pragma once

#include "safe.hpp"

namespace ubiquiti {

// Size of the packet header on the wire: version, cmd and a big-endian length.
inline constexpr size_t header_size = 4;

// The most distinct IP/MAC pairs one packet may hold. Results are stored
// inline with no heap, so there is a fixed limit; real packets carry a
// handful. A packet with more is rejected with Status::too_many_addresses.
inline constexpr size_t max_addresses = 16;

// Field (TLV) types in a v2 discovery packet. Unknown types are skipped.
enum class V2Type : uint8_t {
    hw_addr     = 0x01,
    ip_info     = 0x02,
    fw_version  = 0x03,
    uptime      = 0x0a,
    hostname    = 0x0b,
    platform    = 0x0c,
    essid       = 0x0d,
    wmode       = 0x0e,
    seq         = 0x12,
    source_mac  = 0x13,
    model       = 0x15,
    short_ver   = 0x16,
    default_    = 0x17,
    locating    = 0x18,
    dhcpc       = 0x19,
    dhcpc_bound = 0x1a,
    req_fw      = 0x1b,
    sshd_port   = 0x1c,
};

struct Header {
    uint8_t version = 0;
    uint8_t cmd = 0;
    uint16_t length = 0;

    bool operator==(const Header&) const = default;
};

enum class Protocol : uint8_t {
    none = 0,
    v1 = 1,
    v2 = 2,
};

// A 6 byte hardware address, held in the low 48 bits.
struct MACAddress {
    uint64_t value = 0;

    bool operator==(const MACAddress&) const = default;
};

struct IPv4Address {
    uint32_t value = 0;

    bool operator==(const IPv4Address&) const = default;
};

struct IPMACAddress {
    IPv4Address ip;
    MACAddress mac;

    bool operator==(const IPMACAddress&) const = default;
};

// Text of the longest address: "255.255.255.255 -> AA:BB:CC:DD:EE:FF".
inline constexpr size_t address_text_length = 15 + 4 + 17;
using AddressText = FixedVector<char, address_text_length>;

// Formats as "192.168.1.20 -> FC:EC:DA:19:63:F0".
AddressText format(const IPMACAddress& address);

struct Packet {
    Header header;
    Protocol protocol = Protocol::none;
    // The distinct IP/MAC pairs, in the order they appear.
    FixedVector<IPMACAddress, max_addresses> addresses;
};

enum class [[nodiscard]] Status : uint8_t {
    ok,
    too_short,              // fewer bytes than the header
    length_past_buffer,     // header length runs past the data
    empty_v1,               // v1 packet with no body
    truncated_field_header, // fewer than 3 bytes left for a field's type and length
    truncated_field,        // field length runs past the packet
    short_ip_info,          // IPINFO field shorter than a MAC and an IPv4 address
    too_many_addresses,     // more than max_addresses distinct pairs
    unsupported,            // unknown version or cmd
};

// A short description of status, for error messages.
View<char> describe(Status status);

// Parses one packet into out, replacing anything in it. Bytes after the
// length given in the header are ignored. On error out is left empty.
// Never reads outside data and never allocates.
Status parse(View<uint8_t> data, Packet& out);

} // namespace ubiquiti
