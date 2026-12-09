#include "parser.hpp"

namespace ubiquiti {

namespace {

// An IPINFO field: a 6 byte MAC followed by a 4 byte IPv4 address.
constexpr size_t mac_length = 6;
constexpr size_t ip_length = 4;
constexpr size_t ip_info_length = mac_length + ip_length;

// Reads from the front of a byte view. Every read checks the remaining
// length first and returns false, consuming nothing, if it is too short.
class Reader {
public:
    explicit Reader(View<uint8_t> bytes) : rest_(bytes) {}

    size_t remaining() const { return rest_.size(); }

    [[nodiscard]] bool read_u8(uint8_t& out) {
        if (rest_.empty()) {
            return false;
        }
        out = rest_[0];
        rest_ = rest_.drop(1);
        return true;
    }

    [[nodiscard]] bool read_u16_be(uint16_t& out) {
        if (rest_.size() < 2) {
            return false;
        }
        out = static_cast<uint16_t>(rest_[0] << 8 | rest_[1]);
        rest_ = rest_.drop(2);
        return true;
    }

    [[nodiscard]] bool take(size_t count, View<uint8_t>& out) {
        if (count > rest_.size()) {
            return false;
        }
        out = rest_.first(count);
        rest_ = rest_.drop(count);
        return true;
    }

private:
    View<uint8_t> rest_;
};

Status parse_ip_info(View<uint8_t> value, IPMACAddress& out) {
    if (value.size() < ip_info_length) {
        return Status::short_ip_info;
    }

    uint64_t mac = 0;
    for (size_t i = 0; i < mac_length; ++i) {
        mac = mac << 8 | value[i];
    }
    uint32_t ip = 0;
    for (size_t i = mac_length; i < ip_info_length; ++i) {
        ip = ip << 8 | value[i];
    }

    out = IPMACAddress{IPv4Address{ip}, MACAddress{mac}};
    return Status::ok;
}

// Walks the TLV fields of a v2 packet body, adding each new IP/MAC pair.
Status parse_v2_fields(View<uint8_t> body, FixedVector<IPMACAddress, max_addresses>& addresses) {
    Reader reader(body);

    while (reader.remaining() > 0) {
        uint8_t type = 0;
        uint16_t length = 0;
        if (reader.remaining() < 3 || !reader.read_u8(type) || !reader.read_u16_be(length)) {
            return Status::truncated_field_header;
        }

        View<uint8_t> value;
        if (!reader.take(length, value)) {
            return Status::truncated_field;
        }

        if (static_cast<V2Type>(type) != V2Type::ip_info) {
            continue;
        }

        IPMACAddress address;
        if (Status status = parse_ip_info(value, address); status != Status::ok) {
            return status;
        }
        if (addresses.contains(address)) {
            continue;
        }
        if (!addresses.push_back(address)) {
            return Status::too_many_addresses;
        }
    }

    return Status::ok;
}

// Text is sized for the longest address, so running out of room is a bug.
void put(AddressText& text, char c) {
    if (!text.push_back(c)) {
        bounds_failure();
    }
}

void put_decimal(AddressText& text, uint32_t byte) {
    if (byte >= 100) {
        put(text, static_cast<char>('0' + byte / 100));
    }
    if (byte >= 10) {
        put(text, static_cast<char>('0' + byte / 10 % 10));
    }
    put(text, static_cast<char>('0' + byte % 10));
}

char hex_digit(uint64_t nibble) {
    return static_cast<char>(nibble < 10 ? '0' + nibble : 'A' + (nibble - 10));
}

} // namespace

AddressText format(const IPMACAddress& address) {
    AddressText text;

    for (int shift = 24; shift >= 0; shift -= 8) {
        put_decimal(text, address.ip.value >> shift & 0xFF);
        if (shift > 0) {
            put(text, '.');
        }
    }

    put(text, ' ');
    put(text, '-');
    put(text, '>');
    put(text, ' ');

    for (int shift = 40; shift >= 0; shift -= 8) {
        const uint64_t byte = address.mac.value >> shift & 0xFF;
        put(text, hex_digit(byte >> 4));
        put(text, hex_digit(byte & 0x0F));
        if (shift > 0) {
            put(text, ':');
        }
    }

    return text;
}

View<char> describe(Status status) {
    switch (status) {
        case Status::ok:                     return literal("ok");
        case Status::too_short:              return literal("packet shorter than the header");
        case Status::length_past_buffer:     return literal("header length runs past the buffer");
        case Status::empty_v1:               return literal("empty v1 packet");
        case Status::truncated_field_header: return literal("field header cut off");
        case Status::truncated_field:        return literal("field runs past the end of the packet");
        case Status::short_ip_info:          return literal("IPINFO field too short");
        case Status::too_many_addresses:     return literal("too many addresses in one packet");
        case Status::unsupported:            return literal("unsupported packet version or cmd");
    }
    return literal("unknown status");
}

Status parse(View<uint8_t> data, Packet& out) {
    out = Packet{};

    Reader reader(data);
    Header header;
    if (!reader.read_u8(header.version) || !reader.read_u8(header.cmd) ||
        !reader.read_u16_be(header.length)) {
        return Status::too_short;
    }

    // Stop at the length the header gives; ignore any bytes after it.
    View<uint8_t> body;
    if (!reader.take(header.length, body)) {
        return Status::length_past_buffer;
    }

    if (header.version == 1 && header.cmd == 0) {
        if (header.length == 0) {
            return Status::empty_v1;
        }
        out.header = header;
        out.protocol = Protocol::v1;
        return Status::ok;
    }

    if (header.version == 2) {
        if (Status status = parse_v2_fields(body, out.addresses); status != Status::ok) {
            out = Packet{};
            return status;
        }
        out.header = header;
        out.protocol = Protocol::v2;
        return Status::ok;
    }

    return Status::unsupported;
}

} // namespace ubiquiti
