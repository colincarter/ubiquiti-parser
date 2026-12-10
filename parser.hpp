// Parser for Ubiquiti device discovery packets.
//
// Written in C++23 with the standard library but without exceptions.
// Errors come back in a std::expected. Memory is reached only through
// std::span, std::array and std::vector, which the hardened libc++ build
// bounds-checks, and the compiler rejects raw pointer indexing.
#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <expected>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace ubiquiti {

// Size of the packet header on the wire: version, cmd and a big-endian length.
inline constexpr std::size_t header_size = 4;

// Field (TLV) types in a v2 discovery packet. Unknown types are skipped.
enum class V2Type : std::uint8_t {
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
    std::uint8_t version = 0;
    std::uint8_t cmd = 0;
    std::uint16_t length = 0;

    bool operator==(const Header&) const = default;
};

enum class Protocol : std::uint8_t {
    v1 = 1,
    v2 = 2,
};

using IPv4Address = std::array<std::uint8_t, 4>;
using MACAddress = std::array<std::uint8_t, 6>;

struct IPMACAddress {
    IPv4Address ip{};
    MACAddress mac{};

    bool operator==(const IPMACAddress&) const = default;
};

// Formats as "192.168.1.20 -> FC:EC:DA:19:63:F0".
std::string to_string(const IPMACAddress& address);

struct Packet {
    Header header;
    Protocol protocol = Protocol::v2;
    // The distinct IP/MAC pairs, in the order they appear.
    std::vector<IPMACAddress> addresses;
};

enum class ErrorKind : std::uint8_t {
    too_short,              // fewer bytes than the header
    length_past_buffer,     // header length runs past the data
    empty_v1,               // v1 packet with no body
    truncated_field_header, // fewer than 3 bytes left for a field's type and length
    truncated_field,        // field length runs past the packet
    short_ip_info,          // IPINFO field shorter than a MAC and an IPv4 address
    unsupported,            // unknown version or cmd
};

// What went wrong, with the numbers that explain it. Which numbers are
// set depends on the kind; message() puts them in words.
struct ParseError {
    ErrorKind kind = ErrorKind::too_short;
    std::array<std::size_t, 3> numbers{};

    bool operator==(const ParseError&) const = default;
};

// A short description of kind, such as "header length runs past the buffer".
std::string_view describe(ErrorKind kind);

// The description with its numbers, such as
// "header length runs past the buffer: header says 20 bytes, 0 available".
std::string message(const ParseError& error);

// Parses one packet. Bytes after the length given in the header are
// ignored. Never reads outside data.
[[nodiscard]] std::expected<Packet, ParseError> parse(std::span<const std::uint8_t> data);

} // namespace ubiquiti
