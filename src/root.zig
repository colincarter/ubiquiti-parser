//! Parser for Ubiquiti device discovery packets.
//!
//! Every read is checked against the length of the input: malformed packets
//! return an error. In Debug and ReleaseSafe builds Zig also bounds-checks
//! every slice and index, so a mistake here panics instead of reading past
//! the buffer.

const std = @import("std");
const Allocator = std.mem.Allocator;
const Writer = std.Io.Writer;
const build_options = @import("build_options");

pub const sample_packet = @import("sample.zig").sample_packet;

/// Size of the packet header on the wire: version, cmd and a big-endian length.
pub const header_size = 4;

/// Bytes in an IPINFO field: a 6 byte MAC followed by a 4 byte IPv4 address.
const ipinfo_length = 6 + 4;

/// Field (TLV) types in a v2 discovery packet. Non-exhaustive, so any byte
/// converts safely; unknown types are skipped.
pub const V2Type = enum(u8) {
    hw_addr = 0x01,
    ip_info = 0x02,
    fw_version = 0x03,
    uptime = 0x0a,
    hostname = 0x0b,
    platform = 0x0c,
    essid = 0x0d,
    wmode = 0x0e,
    seq = 0x12,
    source_mac = 0x13,
    model = 0x15,
    short_ver = 0x16,
    default = 0x17,
    locating = 0x18,
    dhcpc = 0x19,
    dhcpc_bound = 0x1a,
    req_fw = 0x1b,
    sshd_port = 0x1c,
    _,
};

pub const Header = struct {
    version: u8,
    cmd: u8,
    length: u16,
};

pub const Protocol = enum { v1, v2 };

/// A 6 byte hardware address, formatted as `AA:BB:CC:DD:EE:FF`.
pub const MacAddress = struct {
    bytes: [6]u8,

    pub fn format(self: MacAddress, w: *Writer) Writer.Error!void {
        for (self.bytes, 0..) |byte, i| {
            if (i != 0) try w.writeByte(':');
            try w.print("{X:0>2}", .{byte});
        }
    }
};

/// An IPv4 address, formatted as `192.168.1.20`.
pub const Ipv4Address = struct {
    bytes: [4]u8,

    pub fn format(self: Ipv4Address, w: *Writer) Writer.Error!void {
        const b = self.bytes;
        try w.print("{d}.{d}.{d}.{d}", .{ b[0], b[1], b[2], b[3] });
    }
};

pub const IpMacAddress = struct {
    ip: Ipv4Address,
    mac: MacAddress,

    pub fn eql(a: IpMacAddress, b: IpMacAddress) bool {
        return std.mem.eql(u8, &a.ip.bytes, &b.ip.bytes) and
            std.mem.eql(u8, &a.mac.bytes, &b.mac.bytes);
    }

    pub fn format(self: IpMacAddress, w: *Writer) Writer.Error!void {
        try w.print("{f} -> {f}", .{ self.ip, self.mac });
    }
};

/// A parsed discovery packet. Owns its address list: call `deinit`.
pub const Packet = struct {
    header: Header,
    protocol: Protocol,
    /// Unique IP/MAC pairs, in the order they appear in the packet.
    addresses: std.ArrayList(IpMacAddress),

    pub fn deinit(self: *Packet, gpa: Allocator) void {
        self.addresses.deinit(gpa);
        // Poison the struct so any use after deinit is caught in safe builds.
        self.* = undefined;
    }
};

pub const ParseError = error{
    /// Fewer bytes than a header.
    TooShort,
    /// The header's length runs past the end of the buffer.
    LengthPastBuffer,
    /// A v1 packet with cmd 0 and no body.
    EmptyV1,
    /// Not enough bytes left for a field's type and length.
    TruncatedFieldHeader,
    /// A field's length runs past the end of the packet.
    TruncatedField,
    /// An IPINFO field too short to hold a MAC and an IPv4 address.
    ShortIpInfo,
    /// A version/cmd combination this parser does not handle.
    Unsupported,
} || Allocator.Error;

/// Parse one discovery packet. Bytes after the length given in the header
/// are ignored. The caller owns the result and must call `Packet.deinit`.
pub fn parse(gpa: Allocator, data: []const u8) ParseError!Packet {
    if (data.len < header_size) return error.TooShort;

    const header: Header = .{
        .version = data[0],
        .cmd = data[1],
        .length = std.mem.readInt(u16, data[2..4], .big),
    };

    const rest = data[header_size..];
    if (header.length > rest.len) return error.LengthPastBuffer;
    const body = rest[0..header.length];

    if (header.version == 1 and header.cmd == 0) {
        if (header.length == 0) return error.EmptyV1;
        return .{ .header = header, .protocol = .v1, .addresses = .empty };
    }

    if (header.version == 2) {
        return .{
            .header = header,
            .protocol = .v2,
            .addresses = try parseV2Fields(gpa, body),
        };
    }

    return error.Unsupported;
}

/// Walk the TLV fields of a v2 packet body.
fn parseV2Fields(gpa: Allocator, body: []const u8) ParseError!std.ArrayList(IpMacAddress) {
    var addresses: std.ArrayList(IpMacAddress) = .empty;
    errdefer addresses.deinit(gpa);

    var rest = body;
    while (rest.len > 0) {
        if (rest.len < 3) return error.TruncatedFieldHeader;

        const kind = rest[0];
        const length = std.mem.readInt(u16, rest[1..3], .big);
        rest = rest[3..];

        if (length > rest.len) return error.TruncatedField;
        const value = rest[0..length];
        rest = rest[length..];

        if (build_options.trace) std.debug.print("type={d} length={d}\n", .{ kind, length });

        switch (@as(V2Type, @fromBackingInt(@intCast(kind)))) {
            .ip_info => {
                const address = try parseIpInfo(value);
                if (contains(addresses.items, address)) {
                    if (build_options.trace) std.debug.print("{f} already exists\n", .{address});
                } else {
                    try addresses.append(gpa, address);
                }
            },
            else => {},
        }
    }

    return addresses;
}

fn parseIpInfo(value: []const u8) ParseError!IpMacAddress {
    if (value.len < ipinfo_length) return error.ShortIpInfo;

    return .{
        .mac = .{ .bytes = value[0..6].* },
        .ip = .{ .bytes = value[6..10].* },
    };
}

fn contains(addresses: []const IpMacAddress, address: IpMacAddress) bool {
    for (addresses) |existing| {
        if (existing.eql(address)) return true;
    }
    return false;
}

test {
    _ = @import("tests.zig");
}
