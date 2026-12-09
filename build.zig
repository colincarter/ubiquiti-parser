const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    // Debug by default; -Drelease builds ReleaseSafe, which keeps bounds,
    // overflow and other safety checks. ReleaseFast/ReleaseSmall are not offered.
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });

    const trace = b.option(bool, "trace", "Print each field to stderr while parsing") orelse false;
    const options = b.addOptions();
    options.addOption(bool, "trace", trace);

    const mod = b.addModule("ubiquiti_parser", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod.addOptions("build_options", options);

    const exe = b.addExecutable(.{
        .name = "ubiquiti-parser",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/main.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "ubiquiti_parser", .module = mod },
            },
        }),
    });
    b.installArtifact(exe);

    const run_step = b.step("run", "Parse the sample packet");
    const run_cmd = b.addRunArtifact(exe);
    run_step.dependOn(&run_cmd.step);
    run_cmd.step.dependOn(b.getInstallStep());
    run_cmd.addPassthruArgs();

    const mod_tests = b.addTest(.{ .root_module = mod });
    const run_mod_tests = b.addRunArtifact(mod_tests);

    const test_step = b.step("test", "Run tests (add --fuzz to fuzz the parser)");
    test_step.dependOn(&run_mod_tests.step);
}
