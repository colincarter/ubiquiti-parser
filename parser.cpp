#include "parser.hpp"

#include <algorithm>
#include <format>

namespace ubiquiti {

namespace {

constexpr std::size_t field_header_size = 3;    // type + big-endian length
constexpr std::size_t ip_info_length = 6 + 4;   // MAC + IPv4

std::uint16_t read_u16(std::span<const std::uint8_t> bytes) {
    return static_cast<std::uint16_t>(bytes[0] << 8 | bytes[1]);
}

// Copies N bytes starting at offset. Both sides are bounds-checked.
template <std::size_t N>
std::array<std::uint8_t, N> take(std::span<const std::uint8_t> bytes, std::size_t offset) {
    const auto source = bytes.subspan(offset, N);
    std::array<std::uint8_t, N> out{};
    for (std::size_t i = 0; i < N; ++i) {
        out[i] = source[i];
    }
    return out;
}

std::unexpected<ParseError> fail(ErrorKind kind, std::size_t a = 0, std::size_t b = 0, std::size_t c = 0) {
    return std::unexpected(ParseError{kind, {a, b, c}});
}

// Walks the TLV fields of a v2 packet body, adding each new IP/MAC pair.
std::expected<void, ParseError> parse_fields(std::span<const std::uint8_t> body,
                                             std::vector<IPMACAddress>& addresses) {
    auto rest = body;
    while (!rest.empty()) {
        if (rest.size() < field_header_size) {
            return fail(ErrorKind::truncated_field_header, rest.size());
        }
        const std::uint8_t type = rest[0];
        const std::size_t length = read_u16(rest.subspan(1, 2));
        rest = rest.subspan(field_header_size);

        if (length > rest.size()) {
            return fail(ErrorKind::truncated_field, type, length, rest.size());
        }
        const auto value = rest.first(length);
        rest = rest.subspan(length);

        if (type != static_cast<std::uint8_t>(V2Type::ip_info)) {
            continue;
        }
        if (value.size() < ip_info_length) {
            return fail(ErrorKind::short_ip_info, value.size(), ip_info_length);
        }

        const IPMACAddress address{.ip = take<4>(value, 6), .mac = take<6>(value, 0)};
        if (!std::ranges::contains(addresses, address)) {
            addresses.push_back(address);
        }
    }
    return {};
}

} // namespace

std::string to_string(const IPMACAddress& address) {
    const auto& ip = address.ip;
    const auto& mac = address.mac;
    return std::format("{}.{}.{}.{} -> {:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
                       ip[0], ip[1], ip[2], ip[3],
                       mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

std::string_view describe(ErrorKind kind) {
    switch (kind) {
        case ErrorKind::too_short:              return "packet shorter than the header";
        case ErrorKind::length_past_buffer:     return "header length runs past the buffer";
        case ErrorKind::empty_v1:               return "empty v1 packet";
        case ErrorKind::truncated_field_header: return "field header cut off";
        case ErrorKind::truncated_field:        return "field runs past the end of the packet";
        case ErrorKind::short_ip_info:          return "IPINFO field too short";
        case ErrorKind::unsupported:            return "unsupported packet version or cmd";
    }
    return "unknown error";
}

std::string message(const ParseError& error) {
    const auto [a, b, c] = error.numbers;
    const std::string_view text = describe(error.kind);
    switch (error.kind) {
        case ErrorKind::too_short:
            return std::format("{}: {} bytes", text, a);
        case ErrorKind::length_past_buffer:
            return std::format("{}: header says {} bytes, {} available", text, a, b);
        case ErrorKind::empty_v1:
            return std::string(text);
        case ErrorKind::truncated_field_header:
            return std::format("{}: {} bytes left", text, a);
        case ErrorKind::truncated_field:
            return std::format("{}: type {} needs {} bytes, {} left", text, a, b, c);
        case ErrorKind::short_ip_info:
            return std::format("{}: {} bytes, needs {}", text, a, b);
        case ErrorKind::unsupported:
            return std::format("{}: version {} cmd {}", text, a, b);
    }
    return std::string(text);
}

std::expected<Packet, ParseError> parse(std::span<const std::uint8_t> data) {
    if (data.size() < header_size) {
        return fail(ErrorKind::too_short, data.size());
    }

    const Header header{data[0], data[1], read_u16(data.subspan(2, 2))};
    const auto rest = data.subspan(header_size);
    if (header.length > rest.size()) {
        return fail(ErrorKind::length_past_buffer, header.length, rest.size());
    }
    // Stop at the length the header gives; ignore any bytes after it.
    const auto body = rest.first(header.length);

    if (header.version == 1 && header.cmd == 0) {
        if (body.empty()) {
            return fail(ErrorKind::empty_v1);
        }
        return Packet{.header = header, .protocol = Protocol::v1, .addresses = {}};
    }

    if (header.version == 2) {
        Packet packet{.header = header, .protocol = Protocol::v2, .addresses = {}};
        if (auto fields = parse_fields(body, packet.addresses); !fields) {
            return std::unexpected(fields.error());
        }
        return packet;
    }

    return fail(ErrorKind::unsupported, header.version, header.cmd);
}

} // namespace ubiquiti
