const std = @import("std");
const Io = std.Io;
const parser = @import("ubiquiti_parser");

pub fn main(init: std.process.Init) !void {
    // In Debug builds this allocator reports leaks and double frees on exit.
    const gpa = init.gpa;

    var packet = parser.parse(gpa, &parser.sample_packet) catch |err| {
        std.debug.print("Failed to parse: {s}\n", .{@errorName(err)});
        std.process.exit(1);
    };
    defer packet.deinit(gpa);

    var stdout_buffer: [1024]u8 = undefined;
    var stdout_file_writer: Io.File.Writer = .init(.stdout(), init.io, &stdout_buffer);
    const stdout = &stdout_file_writer.interface;

    for (packet.addresses.items) |address| {
        try stdout.print("{f}\n", .{address});
    }
    try stdout.flush();
}
