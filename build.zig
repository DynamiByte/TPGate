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
        .root_source_file = b.path("src/tpgate.zig"),
        .target = target,
        .optimize = optimize,
    });

    const standalone = b.addLibrary(.{
        .name = "tpgate",
        .linkage = .dynamic,
        .win32_module_definition = b.path("tpgate.def"),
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

    const test_step = b.step("test", "Run native tests");
    inline for (.{ "dumps", "restore", "recipe", "fragments", "hooks", "protection", "compression", "tp6_sections" }) |name| {
        const module = b.createModule(.{
            .root_source_file = b.path("src/" ++ name ++ ".zig"),
            .target = b.graph.host,
            .optimize = .Debug,
        });
        module.addOptions("build_options", options);
        const tests = b.addTest(.{ .name = name, .root_module = module });
        test_step.dependOn(&b.addRunArtifact(tests).step);
    }
}
