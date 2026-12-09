/**
 * Parser for Ubiquiti device discovery packets.
 *
 * The whole module is `@safe`, so the compiler rejects pointer arithmetic,
 * unsafe casts and other unchecked operations, and bounds-checks every
 * index and slice. With -preview=dip1000, `scope` parameters are checked
 * too: the parser cannot keep a reference to the caller's data. Memory is
 * garbage collected. Malformed input throws a ParseException.
 */
module ubiquiti.parser;

@safe:

import std.format : format;

/// Size of the packet header on the wire: version, cmd and a big-endian
/// length.
enum headerSize = 4;

// An IPINFO field is a 6 byte MAC followed by a 4 byte IPv4 address.
private enum macLength = 6;
private enum ipLength = 4;
private enum ipInfoLength = macLength + ipLength;

/// Field (TLV) types in a v2 discovery packet. Unknown types are skipped.
enum V2Type : ubyte
{
    hwAddr = 0x01,
    ipInfo = 0x02,
    fwVersion = 0x03,
    uptime = 0x0a,
    hostname = 0x0b,
    platform = 0x0c,
    essid = 0x0d,
    wmode = 0x0e,
    seq = 0x12,
    sourceMAC = 0x13,
    model = 0x15,
    shortVer = 0x16,
    default_ = 0x17,
    locating = 0x18,
    dhcpc = 0x19,
    dhcpcBound = 0x1a,
    reqFW = 0x1b,
    sshdPort = 0x1c,
}

struct Header
{
    ubyte version_;
    ubyte cmd;
    ushort length;
}

enum Protocol
{
    v1 = 1,
    v2 = 2,
}

/// A 6 byte hardware address, held in the low 48 bits.
struct MACAddress
{
    ulong value;

    /// AA:BB:CC:DD:EE:FF
    string toString() const
    {
        return format!"%02X:%02X:%02X:%02X:%02X:%02X"(
            value >> 40 & 0xFF, value >> 32 & 0xFF, value >> 24 & 0xFF,
            value >> 16 & 0xFF, value >> 8 & 0xFF, value & 0xFF);
    }
}

struct IPv4Address
{
    uint value;

    /// Dotted decimal.
    string toString() const
    {
        return format!"%d.%d.%d.%d"(value >> 24, value >> 16 & 0xFF, value >> 8 & 0xFF, value & 0xFF);
    }
}

/// An IPv4 address and the MAC it belongs to.
struct IPMACAddress
{
    IPv4Address ip;
    MACAddress mac;

    /// "192.168.1.20 -> FC:EC:DA:19:63:F0"
    string toString() const
    {
        return ip.toString ~ " -> " ~ mac.toString;
    }
}

/// A parsed discovery packet.
struct Packet
{
    Header header;
    Protocol protocol;
    /// The unique IP/MAC pairs, in the order they appear.
    IPMACAddress[] addresses;
}

enum ErrorKind
{
    tooShort, /// Fewer bytes than the header.
    lengthPastBuffer, /// The header's length runs past the data.
    emptyV1, /// A v1 packet with no body.
    truncatedFieldHeader, /// Fewer than 3 bytes left for a field's type and length.
    truncatedField, /// A field's length runs past the packet.
    shortIPInfo, /// IPINFO shorter than a MAC and an IPv4 address.
    unsupported, /// A version or cmd this parser doesn't handle.
}

/// A short description of kind, for error messages.
string describe(ErrorKind kind) pure nothrow @nogc
{
    final switch (kind)
    {
    case ErrorKind.tooShort:
        return "packet shorter than the header";
    case ErrorKind.lengthPastBuffer:
        return "header length runs past the buffer";
    case ErrorKind.emptyV1:
        return "empty v1 packet";
    case ErrorKind.truncatedFieldHeader:
        return "field header cut off";
    case ErrorKind.truncatedField:
        return "field runs past the end of the packet";
    case ErrorKind.shortIPInfo:
        return "IPINFO field too short";
    case ErrorKind.unsupported:
        return "unsupported packet version or cmd";
    }
}

/// Thrown by parse for malformed or unsupported packets.
class ParseException : Exception
{
    ErrorKind kind;

    this(ErrorKind kind, string detail = "", string file = __FILE__, size_t line = __LINE__) pure nothrow
    {
        super(detail.length ? describe(kind) ~ ": " ~ detail : describe(kind), file, line);
        this.kind = kind;
    }
}

/**
 * Parses one discovery packet. Bytes after the length given in the header
 * are ignored. `data` is `scope`: the result never refers to it.
 *
 * Throws: ParseException if the packet is malformed or unsupported.
 */
Packet parse(scope const(ubyte)[] data)
{
    if (data.length < headerSize)
        throw new ParseException(ErrorKind.tooShort, format!"%d bytes"(data.length));

    const header = Header(data[0], data[1], readU16(data, 2));

    const rest = data[headerSize .. $];
    if (header.length > rest.length)
        throw new ParseException(ErrorKind.lengthPastBuffer,
            format!"header says %d bytes, %d available"(header.length, rest.length));

    // Stop at the length the header gives; ignore any bytes after it.
    const fields = rest[0 .. header.length];

    if (header.version_ == 1 && header.cmd == 0)
    {
        if (header.length == 0)
            throw new ParseException(ErrorKind.emptyV1);
        return Packet(header, Protocol.v1);
    }

    if (header.version_ == 2)
        return Packet(header, Protocol.v2, parseV2Fields(fields));

    throw new ParseException(ErrorKind.unsupported,
        format!"version %d cmd %d"(header.version_, header.cmd));
}

/// Big-endian 16-bit value at data[at .. at + 2].
private ushort readU16(scope const(ubyte)[] data, size_t at) pure
{
    return cast(ushort)(data[at] << 8 | data[at + 1]);
}

/// Walks the TLV fields of a v2 packet body, collecting each new IP/MAC pair.
private IPMACAddress[] parseV2Fields(scope const(ubyte)[] fields)
{
    IPMACAddress[] addresses;
    bool[IPMACAddress] seen;
    size_t pos = 0; // start of the next field; always <= fields.length

    while (pos < fields.length)
    {
        if (fields.length - pos < 3)
            throw new ParseException(ErrorKind.truncatedFieldHeader,
                format!"%d bytes left"(fields.length - pos));

        const kind = fields[pos];
        const length = readU16(fields, pos + 1);
        const start = pos + 3;

        if (length > fields.length - start)
            throw new ParseException(ErrorKind.truncatedField,
                format!"type %d needs %d bytes, %d left"(kind, length, fields.length - start));

        pos = start + length;

        if (kind != V2Type.ipInfo)
            continue;

        const address = parseIPInfo(fields[start .. pos]);
        if (address in seen)
            continue;
        seen[address] = true;
        addresses ~= address;
    }

    return addresses;
}

private IPMACAddress parseIPInfo(scope const(ubyte)[] value)
{
    if (value.length < ipInfoLength)
        throw new ParseException(ErrorKind.shortIPInfo,
            format!"%d bytes, needs %d"(value.length, ipInfoLength));

    ulong mac;
    foreach (b; value[0 .. macLength])
        mac = mac << 8 | b;

    uint ip;
    foreach (b; value[macLength .. ipInfoLength])
        ip = ip << 8 | b;

    return IPMACAddress(IPv4Address(ip), MACAddress(mac));
}
