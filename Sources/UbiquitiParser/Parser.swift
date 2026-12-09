// Parser for Ubiquiti device discovery packets.
//
// Every read goes through ByteReader, which checks the remaining length
// first, so malformed input throws a ParseError instead of trapping. The
// package builds with strict memory safety and warnings as errors: there are
// no unsafe pointers, and memory is managed automatically.

/// Size of the packet header on the wire: version, cmd and a big-endian length.
public let headerSize = 4

/// Bytes in an IPINFO field: a 6 byte MAC followed by a 4 byte IPv4 address.
let ipInfoLength = 6 + 4

/// Field (TLV) types in a v2 discovery packet. Unknown types are skipped.
public enum V2Type: UInt8, Sendable {
    case hwAddr = 0x01
    case ipInfo = 0x02
    case fwVersion = 0x03
    case uptime = 0x0a
    case hostname = 0x0b
    case platform = 0x0c
    case essid = 0x0d
    case wMode = 0x0e
    case seq = 0x12
    case sourceMAC = 0x13
    case model = 0x15
    case shortVer = 0x16
    case `default` = 0x17
    case locating = 0x18
    case dhcpc = 0x19
    case dhcpcBound = 0x1a
    case reqFW = 0x1b
    case sshdPort = 0x1c
}

public struct Header: Equatable, Sendable {
    public var version: UInt8
    public var cmd: UInt8
    public var length: UInt16

    public init(version: UInt8, cmd: UInt8, length: UInt16) {
        self.version = version
        self.cmd = cmd
        self.length = length
    }
}

public enum ProtocolVersion: Equatable, Sendable {
    case v1
    case v2
}

/// A 48-bit hardware address, shown as `AA:BB:CC:DD:EE:FF`.
public struct MACAddress: Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt64

    public init(_ b0: UInt8, _ b1: UInt8, _ b2: UInt8, _ b3: UInt8, _ b4: UInt8, _ b5: UInt8) {
        rawValue = [b0, b1, b2, b3, b4, b5].reduce(0) { $0 << 8 | UInt64($1) }
    }

    public var description: String {
        stride(from: 40, through: 0, by: -8)
            .map { shift in
                let byte = UInt8(truncatingIfNeeded: rawValue >> UInt64(shift))
                let hex = String(byte, radix: 16, uppercase: true)
                return byte < 0x10 ? "0" + hex : hex
            }
            .joined(separator: ":")
    }
}

/// An IPv4 address, shown as `192.168.1.20`.
public struct IPv4Address: Hashable, Sendable, CustomStringConvertible {
    public let rawValue: UInt32

    public init(_ a: UInt8, _ b: UInt8, _ c: UInt8, _ d: UInt8) {
        rawValue = UInt32(a) << 24 | UInt32(b) << 16 | UInt32(c) << 8 | UInt32(d)
    }

    public var description: String {
        stride(from: 24, through: 0, by: -8)
            .map { String(UInt8(truncatingIfNeeded: rawValue >> UInt32($0))) }
            .joined(separator: ".")
    }
}

public struct IPMACAddress: Hashable, Sendable, CustomStringConvertible {
    public let ip: IPv4Address
    public let mac: MACAddress

    public init(ip: IPv4Address, mac: MACAddress) {
        self.ip = ip
        self.mac = mac
    }

    public var description: String { "\(ip) -> \(mac)" }
}

/// A parsed discovery packet.
public struct Packet: Equatable, Sendable {
    public let header: Header
    public let protocolVersion: ProtocolVersion
    /// Unique IP/MAC pairs, in the order they appear in the packet.
    public let addresses: [IPMACAddress]
}

public enum ParseError: Error, Equatable, Sendable {
    /// Fewer bytes than a header.
    case tooShort
    /// The header's length runs past the end of the buffer.
    case lengthPastBuffer(length: Int, available: Int)
    /// A v1 packet with cmd 0 and no body.
    case emptyV1
    /// Not enough bytes left for a field's type and length.
    case truncatedFieldHeader
    /// A field's length runs past the end of the packet.
    case truncatedField(kind: UInt8, length: Int)
    /// An IPINFO field too short to hold a MAC and an IPv4 address.
    case shortIPInfo(length: Int)
    /// A version/cmd combination this parser does not handle.
    case unsupported(version: UInt8, cmd: UInt8)
}

/// Reads bytes from the front of a buffer. Every read checks the remaining
/// length first and returns nil rather than reading past the end.
struct ByteReader {
    private let bytes: [UInt8]
    private var offset = 0

    init(_ bytes: [UInt8]) {
        self.bytes = bytes
    }

    var remaining: Int { bytes.count - offset }

    mutating func readByte() -> UInt8? {
        guard remaining >= 1 else { return nil }
        defer { offset += 1 }
        return bytes[offset]
    }

    mutating func readUInt16BE() -> UInt16? {
        guard remaining >= 2 else { return nil }
        defer { offset += 2 }
        return UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }

    /// The next `count` bytes as their own zero-based array.
    mutating func read(_ count: Int) -> [UInt8]? {
        guard count >= 0, remaining >= count else { return nil }
        defer { offset += count }
        return Array(bytes[offset..<offset + count])
    }
}

/// Parse one discovery packet. Bytes after the length given in the header
/// are ignored.
public func parse(_ data: some Sequence<UInt8>) throws(ParseError) -> Packet {
    var reader = ByteReader(Array(data))

    guard let version = reader.readByte(),
          let cmd = reader.readByte(),
          let length = reader.readUInt16BE()
    else {
        throw .tooShort
    }

    guard let body = reader.read(Int(length)) else {
        throw .lengthPastBuffer(length: Int(length), available: reader.remaining)
    }

    let header = Header(version: version, cmd: cmd, length: length)

    switch (version, cmd) {
    case (1, 0):
        guard length > 0 else { throw .emptyV1 }
        return Packet(header: header, protocolVersion: .v1, addresses: [])
    case (2, _):
        return Packet(header: header, protocolVersion: .v2, addresses: try parseV2Fields(body))
    default:
        throw .unsupported(version: version, cmd: cmd)
    }
}

/// Walk the TLV fields of a v2 packet body.
func parseV2Fields(_ body: [UInt8]) throws(ParseError) -> [IPMACAddress] {
    var reader = ByteReader(body)
    var addresses: [IPMACAddress] = []
    var seen: Set<IPMACAddress> = []

    while reader.remaining > 0 {
        guard let kind = reader.readByte(), let length = reader.readUInt16BE() else {
            throw .truncatedFieldHeader
        }
        guard let value = reader.read(Int(length)) else {
            throw .truncatedField(kind: kind, length: Int(length))
        }

        if V2Type(rawValue: kind) == .ipInfo {
            let address = try parseIPInfo(value)
            if seen.insert(address).inserted {
                addresses.append(address)
            }
        }
    }

    return addresses
}

func parseIPInfo(_ value: [UInt8]) throws(ParseError) -> IPMACAddress {
    var reader = ByteReader(value)
    guard let mac = reader.read(6), let ip = reader.read(4) else {
        throw .shortIPInfo(length: value.count)
    }
    // read() returns zero-based arrays of exactly the requested size.
    return IPMACAddress(
        ip: IPv4Address(ip[0], ip[1], ip[2], ip[3]),
        mac: MACAddress(mac[0], mac[1], mac[2], mac[3], mac[4], mac[5])
    )
}
