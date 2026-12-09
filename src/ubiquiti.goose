// Parser for Ubiquiti device discovery packets.
//
// Memory safety comes from the language: Goose has no heap, no pointers
// and no `unsafe`. Every index and slice is bounds-checked in every build
// (a failure is a clean abort), and the compiler proves that no slice or
// reference outlives the data it points into. The parsed addresses live in
// a grow-only array owned by the caller's variable and are freed when that
// variable goes out of scope. audit.sh forbids `extern` (calling C), the
// one way out of these rules.
namespace ubiquiti;

// Size of the packet header on the wire: version, cmd and a big-endian length.
let HEADER_SIZE = 4;

// An IPINFO field: a 6 byte MAC followed by a 4 byte IPv4 address.
let MAC_LENGTH = 6;
let IP_LENGTH = 4;
let IPINFO_LENGTH = MAC_LENGTH + IP_LENGTH;

// Field (TLV) types in a v2 packet. Any other type is skipped.
let HWADDR = 0x01;
let IPINFO = 0x02;
let FWVERSION = 0x03;
let UPTIME = 0x0a;
let HOSTNAME = 0x0b;
let PLATFORM = 0x0c;
let ESSID = 0x0d;
let WMODE = 0x0e;
let SEQ = 0x12;
let SOURCE_MAC = 0x13;
let MODEL = 0x15;
let SHORT_VER = 0x16;
let DEFAULT = 0x17;
let LOCATING = 0x18;
let DHCPC = 0x19;
let DHCPC_BOUND = 0x1a;
let REQ_FW = 0x1b;
let SSHD_PORT = 0x1c;

struct Header { version: u8, cmd: u8, length: u16 }

enum Protocol { None, V1, V2 }

// An IPv4 address and the MAC it belongs to.
struct IpMacAddress { ip: u8[4], mac: u8[6] }

struct Packet {
    header:   Header,
    protocol: Protocol,
    // The unique IP/MAC pairs, in the order they appear.
    addresses: IpMacAddress[>..],
}

// Why a packet could not be parsed, with the numbers for the message.
enum ParseError {
    None,
    TooShort { got: i64 },                                  // fewer bytes than the header
    LengthPastBuffer { says: i64, available: i64 },         // the header's length runs past the data
    EmptyV1,                                                // a v1 packet with no body
    TruncatedFieldHeader { left: i64 },                     // too few bytes for a field's type and length
    TruncatedField { kind: u8, needs: i64, left: i64 },     // a field's length runs past the packet
    ShortIpInfo { got: i64 },                               // IPINFO shorter than a MAC and an IPv4 address
    Unsupported { version: u8, cmd: u8 },                   // a version or cmd this parser doesn't handle
}

fn empty() -> Packet {
    return Packet { header: Header { 0, 0, 0 }, protocol: Protocol.None, addresses: [] };
}

// Parses one discovery packet. Bytes after the length given in the header
// are ignored. On error the packet is empty and the error says why.
fn parse(data: const u8[:]) -> Packet, ParseError {
    guard data.len >= HEADER_SIZE else {
        return empty(), ParseError.TooShort { got: data.len };
    }
    let header = Header { data[0], data[1], read_u16(data[2], data[3]) };
    let length = header.length as i64;
    let available = data.len - HEADER_SIZE;
    guard length <= available else {
        return empty(), ParseError.LengthPastBuffer { says: length, available: available };
    }

    if header.version == 1 && header.cmd == 0 {
        guard length > 0 else { return empty(), ParseError.EmptyV1; }
        return Packet { header: header, protocol: Protocol.V1, addresses: [] }, ParseError.None;
    }
    guard header.version == 2 else {
        return empty(), ParseError.Unsupported { version: header.version, cmd: header.cmd };
    }

    var packet = Packet { header: header, protocol: Protocol.V2, addresses: [] };
    // Stop at the length the header gives; ignore any bytes after it.
    // A malformed field returns from parse directly (see parse_fields).
    parse_fields(packet.addresses, data[HEADER_SIZE..HEADER_SIZE + length]);
    return packet, ParseError.None;
}

// Walks the TLV fields, adding each new IP/MAC pair to addresses.
fn parse_fields(addresses: IpMacAddress[>..]&, data: const u8[:]) {
    var fields = data;
    while fields.len > 0 {
        guard fields.len >= 3 else {
            return empty(), ParseError.TruncatedFieldHeader { left: fields.len } from parse;
        }
        let kind = fields[0];
        let length = read_u16(fields[1], fields[2]) as i64;
        fields = fields[3..];
        guard length <= fields.len else {
            return empty(), ParseError.TruncatedField { kind: kind, needs: length, left: fields.len } from parse;
        }
        let value = fields[..length];
        fields = fields[length..];

        if kind != IPINFO { continue; }
        guard value.len >= IPINFO_LENGTH else {
            return empty(), ParseError.ShortIpInfo { got: value.len } from parse;
        }
        let address = IpMacAddress {
            ip:  [value[6], value[7], value[8], value[9]],
            mac: [value[0], value[1], value[2], value[3], value[4], value[5]],
        };
        if !contains(addresses, address) { addresses.push(address); }
    }
}

fn contains(list: IpMacAddress[:], address: IpMacAddress) -> bool {
    for a in list { if a.ip == address.ip && a.mac == address.mac { return true; } }
    return false;
}

fn read_u16(high: u8, low: u8) -> u16 {
    return ((high as u16) << 8) | low;
}

// A short description of an error, with its numbers.
fn format(out: u8[>..]&, e: ParseError) {
    match e {
        None => format(out, "no error"),
        TooShort t => format(out, "packet shorter than the header: ", t.got, " bytes"),
        LengthPastBuffer l => format(out, "header length runs past the buffer: header says ",
                                     l.says, " bytes, ", l.available, " available"),
        EmptyV1 => format(out, "empty v1 packet"),
        TruncatedFieldHeader t => format(out, "field header cut off: ", t.left, " bytes left"),
        TruncatedField t => format(out, "field runs past the end of the packet: type ", t.kind,
                                   " needs ", t.needs, " bytes, ", t.left, " left"),
        ShortIpInfo s => format(out, "IPINFO field too short: ", s.got, " bytes, needs ", IPINFO_LENGTH),
        Unsupported u => format(out, "unsupported packet version or cmd: version ", u.version,
                                " cmd ", u.cmd),
    }
}

// "192.168.1.20 -> FC:EC:DA:19:63:F0"
fn format(out: u8[>..]&, a: IpMacAddress) {
    format(out, a.ip[0], ".", a.ip[1], ".", a.ip[2], ".", a.ip[3], " -> ");
    for b, i in a.mac {
        if i > 0 { out.push(':'); }
        out.push(HEX_DIGITS[b >> 4]);
        out.push(HEX_DIGITS[b & 15]);
    }
}

let HEX_DIGITS = "0123456789ABCDEF";
