const std = @import("std");

const Config = struct {
    blocked: []const []const u8,
    shims: []const [:0]const u8,
    debug: bool = false,
    dumps: struct {
        text: bool = false,
        sections: bool = false,
        imports: bool = false,
    },
    console: bool = false,
};
const config: Config = @import("config.zon");

pub fn build(b: *std.Build) void {
    const optimize = b.option(std.builtin.Optimize, "optimize", "Build optimization mode") orelse .small;
    const target = b.standardTargetOptions(.{
        .default_target = .{
            .cpu_arch = .x86_64,
            .cpu_model = .baseline,
            .os_tag = .windows,
        },
    });

    const debug = b.option(bool, "debug", "Enable debug logging") orelse config.debug;
    const console = b.option(bool, "console", "Open a diagnostic console") orelse config.console;
    const dump_text = b.option(bool, "dump-text", "Dump reconstructed code") orelse config.dumps.text;
    const dump_sections = b.option(bool, "dump-sections", "Dump decompressed sections") orelse config.dumps.sections;
    const dump_imports = b.option(bool, "dump-imports", "Dump restored imports") orelse config.dumps.imports;

    const options = b.addOptions();
    options.addOption([]const []const u8, "blocked", config.blocked);
    options.addOption([]const [:0]const u8, "shims", config.shims);
    options.addOption(bool, "debug", debug);
    options.addOption(bool, "dump_text", dump_text);
    options.addOption(bool, "dump_sections", dump_sections);
    options.addOption(bool, "dump_imports", dump_imports);
    options.addOption(bool, "console", console);

    const tpgate = b.addModule("tpgate", .{
        .root_source_file = b.path("src/shell.zig"),
        .target = target,
        .optimize = optimize,
    });

    const standalone = b.addLibrary(.{
        .name = "tpgate",
        .linkage = .dynamic,
        .win32_module_definition = b.path("resources/tpgate.def"),
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/standalone.zig"),
            .target = target,
            .optimize = optimize,
            .imports = &.{
                .{ .name = "tpgate", .module = tpgate },
            },
        }),
    });
    standalone.root_module.addOptions("build_options", options);
    b.installArtifact(standalone);

    const exports = b.createModule(.{ .root_source_file = b.path("resources/exports.bin") });
    const unpacker = b.addExecutable(.{
        .name = "tpshuck",
        .root_module = b.createModule(.{
            .root_source_file = b.path("src/unpack.zig"),
            .target = b.graph.host,
            .optimize = .ReleaseSmall,
        }),
    });
    unpacker.root_module.addImport("exports", exports);
    b.installArtifact(unpacker);

    const test_step = b.step("test", "Run native tests");
    inline for (.{ "src/dumps.zig", "src/restore.zig", "src/hooks.zig", "src/protection/fragments.zig", "src/decompression.zig", "src/unpack.zig" }) |path| {
        const module = b.createModule(.{
            .root_source_file = b.path(path),
            .target = b.graph.host,
            .optimize = .Debug,
        });
        module.addOptions("build_options", options);
        if (std.mem.eql(u8, path, "src/unpack.zig")) module.addImport("exports", exports);
        const tests = b.addTest(.{ .name = std.fs.path.stem(path), .root_module = module });
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
}
