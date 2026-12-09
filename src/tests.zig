//! Parser tests. They all use std.testing.allocator, which fails the test on
//! any leak or double free.

const std = @import("std");
const testing = std.testing;
const Allocator = std.mem.Allocator;
const parser = @import("root.zig");
const parse = parser.parse;
const IpMacAddress = parser.IpMacAddress;

const ip_info: u8 = @backingInt(parser.V2Type.ip_info);
const hostname: u8 = @backingInt(parser.V2Type.hostname);

/// An IPINFO field for MAC FC:EC:DA:19:63:<mac_last> and IP 192.168.1.<ip_last>.
fn ipinfo(mac_last: u8, ip_last: u8) [13]u8 {
    return .{ ip_info, 0, 10, 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last, 192, 168, 1, ip_last };
}

fn address(mac_last: u8, ip_last: u8) IpMacAddress {
    return .{
        .ip = .{ .bytes = .{ 192, 168, 1, ip_last } },
        .mac = .{ .bytes = .{ 0xFC, 0xEC, 0xDA, 0x19, 0x63, mac_last } },
    };
}

/// A v2 packet whose header length matches the fields given. Caller frees.
fn v2Packet(gpa: Allocator, fields: []const []const u8) ![]u8 {
    const body = try std.mem.concat(gpa, u8, fields);
    defer gpa.free(body);

    const packet = try gpa.alloc(u8, parser.header_size + body.len);
    packet[0] = 2;
    packet[1] = 6;
    std.mem.writeInt(u16, packet[2..4], @intCast(body.len), .big);
    @memcpy(packet[parser.header_size..], body);
    return packet;
}

fn expectAddresses(expected: []const IpMacAddress, actual: []const IpMacAddress) !void {
    try testing.expectEqual(expected.len, actual.len);
    for (expected, actual) |e, a| {
        try testing.expect(e.eql(a));
    }
}

/// Parse and free, ignoring the result. Used where only "no crash, no leak" matters.
fn parseAndFree(gpa: Allocator, data: []const u8) !void {
    var packet = try parse(gpa, data);
    packet.deinit(gpa);
}

test "sample packet" {
    var packet = try parse(testing.allocator, &parser.sample_packet);
    defer packet.deinit(testing.allocator);

    try testing.expectEqual(.v2, packet.protocol);
    try testing.expectEqual(parser.Header{ .version = 2, .cmd = 6, .length = 155 }, packet.header);
    try expectAddresses(&.{address(0xF0, 20)}, packet.addresses.items);

    var buf: [64]u8 = undefined;
    const text = try std.fmt.bufPrint(&buf, "{f}", .{packet.addresses.items[0]});
    try testing.expectEqualStrings("192.168.1.20 -> FC:EC:DA:19:63:F0", text);
}

test "rejects short input" {
    try testing.expectError(error.TooShort, parse(testing.allocator, &[_]u8{}));
    try testing.expectError(error.TooShort, parse(testing.allocator, &[_]u8{ 2, 6, 0 }));
}

test "rejects length past buffer" {
    const packet = [_]u8{ 2, 6, 0, 20 } ++ ipinfo(0xF0, 20); // claims 20, has 13
    try testing.expectError(error.LengthPastBuffer, parse(testing.allocator, &packet));
}

test "rejects truncated field" {
    // Field says 10 bytes but the packet ends after 4.
    const packet = [_]u8{ 2, 6, 0, 7, ip_info, 0, 10, 1, 2, 3, 4 };
    try testing.expectError(error.TruncatedField, parse(testing.allocator, &packet));
}

test "rejects partial field header" {
    // Two bytes left: not enough for a type and a length.
    const packet = [_]u8{ 2, 6, 0, 2, ip_info, 0 };
    try testing.expectError(error.TruncatedFieldHeader, parse(testing.allocator, &packet));
}

test "rejects short ipinfo" {
    const packet = [_]u8{ 2, 6, 0, 7, ip_info, 0, 4, 192, 168, 1, 20 };
    try testing.expectError(error.ShortIpInfo, parse(testing.allocator, &packet));
}

test "ignores bytes after packet" {
    // Header covers only the first IPINFO; the second must not be parsed.
    const packet = [_]u8{ 2, 6, 0, 13 } ++ ipinfo(0xF0, 20) ++ ipinfo(0xF1, 21);

    var parsed = try parse(testing.allocator, &packet);
    defer parsed.deinit(testing.allocator);
    try expectAddresses(&.{address(0xF0, 20)}, parsed.addresses.items);
}

test "skips duplicates" {
    const packet = try v2Packet(testing.allocator, &.{ &ipinfo(0xF0, 20), &ipinfo(0xF0, 20) });
    defer testing.allocator.free(packet);

    var parsed = try parse(testing.allocator, packet);
    defer parsed.deinit(testing.allocator);
    try expectAddresses(&.{address(0xF0, 20)}, parsed.addresses.items);
}

test "keeps distinct pairs in order" {
    // Same MAC with two IPs, and a different MAC: three distinct pairs.
    const packet = try v2Packet(testing.allocator, &.{ &ipinfo(0xF0, 20), &ipinfo(0xF0, 21), &ipinfo(0xF1, 20) });
    defer testing.allocator.free(packet);

    var parsed = try parse(testing.allocator, packet);
    defer parsed.deinit(testing.allocator);
    try expectAddresses(&.{ address(0xF0, 20), address(0xF0, 21), address(0xF1, 20) }, parsed.addresses.items);
}

test "skips unknown fields" {
    const host = [_]u8{ hostname, 0, 4, 'U', 'B', 'N', 'T' };
    const unknown = [_]u8{ 0x24, 0, 2, 0xAA, 0xBB };
    const packet = try v2Packet(testing.allocator, &.{ &host, &unknown, &ipinfo(0xF0, 20) });
    defer testing.allocator.free(packet);

    var parsed = try parse(testing.allocator, packet);
    defer parsed.deinit(testing.allocator);
    try expectAddresses(&.{address(0xF0, 20)}, parsed.addresses.items);
}

test "versions" {
    try testing.expectError(error.EmptyV1, parse(testing.allocator, &[_]u8{ 1, 0, 0, 0 }));

    var v1 = try parse(testing.allocator, &[_]u8{ 1, 0, 0, 1, 0 });
    defer v1.deinit(testing.allocator);
    try testing.expectEqual(.v1, v1.protocol);
    try testing.expectEqual(0, v1.addresses.items.len);

    try testing.expectError(error.Unsupported, parse(testing.allocator, &[_]u8{ 1, 5, 0, 0 }));
    try testing.expectError(error.Unsupported, parse(testing.allocator, &[_]u8{ 3, 0, 0, 0 }));
}

test "every truncation of the sample fails cleanly" {
    const sample = &parser.sample_packet;
    for (0..sample.len) |len| {
        if (parse(testing.allocator, sample[0..len])) |result| {
            var packet = result;
            packet.deinit(testing.allocator);
            return error.TestUnexpectedResult;
        } else |_| {}
    }
}

test "single byte corruption never crashes or leaks" {
    for (0..parser.sample_packet.len) |i| {
        for ([_]u8{ 0x00, 0x01, 0x02, 0x7F, 0xFF }) |value| {
            var packet = parser.sample_packet;
            packet[i] = value;
            parseAndFree(testing.allocator, &packet) catch {};
        }
    }
}

test "no leaks when any allocation fails" {
    const packet = try v2Packet(testing.allocator, &.{ &ipinfo(0xF0, 20), &ipinfo(0xF1, 21), &ipinfo(0xF2, 22) });
    defer testing.allocator.free(packet);

    // Re-runs the parse, failing each allocation in turn, and checks for leaks.
    try testing.checkAllAllocationFailures(testing.allocator, parseAndFree, .{packet});
}

test "fuzz parse" {
    try testing.fuzz({}, fuzzParse, .{ .corpus = &.{&parser.sample_packet} });
}

fn fuzzParse(_: void, smith: *testing.Smith) anyerror!void {
    var buf: [512]u8 = undefined;
    const len = smith.slice(&buf);
    parseAndFree(testing.allocator, buf[0..len]) catch |err| switch (err) {
        error.OutOfMemory => return err,
        else => {},
    };
}
