//! TPShuck entry point

const std = @import("std");
const builtin = @import("builtin");
const pe = @import("unpack/pe.zig");
const inputs = @import("unpack/inputs.zig");
const unpack = @import("unpack/reconstruct.zig");
const imports = @import("unpack/imports.zig");
const fragments = @import("unpack/fragments.zig");

fn ioReason(err: anyerror) []const u8 {
    return switch (err) {
        error.FileNotFound => "not found",
        error.AccessDenied => "permission denied",
        error.NotDir => "not a directory",
        error.IsDir => "is a directory",
        else => @errorName(err),
    };
}

pub fn main(init: std.process.Init) void {
    run(init) catch |err| {
        if (err != error.Reported) std.log.err("unpack failed: {s}", .{@errorName(err)});
        std.process.exit(1);
    };
}

const Options = struct {
    depth: u8 = 10,
    output: []const u8 = "shucked",
    paths: []const []const u8,
};

fn optionValue(args: []const []const u8, index: *usize, name: []const u8) !?[]const u8 {
    const arg = args[index.*];
    if (std.mem.eql(u8, arg, name)) {
        index.* += 1;
        if (index.* == args.len or std.mem.startsWith(u8, args[index.*], "--")) {
            std.log.err("{s} requires a value", .{name});
            return error.Reported;
        }
        return args[index.*];
    }
    if (arg.len > name.len and std.mem.startsWith(u8, arg, name) and arg[name.len] == '=') return arg[name.len + 1 ..];
    return null;
}

fn parseArgs(arena: std.mem.Allocator, args: []const []const u8) !Options {
    var options: Options = .{ .paths = &.{} };
    var paths: std.ArrayList([]const u8) = .empty;
    var index: usize = 1;
    while (index < args.len) : (index += 1) {
        if (try optionValue(args, &index, "--input")) |value| {
            if (value.len == 0) {
                std.log.err("--input requires a path", .{});
                return error.Reported;
            }
            try paths.append(arena, value);
        } else if (try optionValue(args, &index, "--depth")) |value| {
            options.depth = std.fmt.parseInt(u8, value, 10) catch {
                std.log.err("invalid --depth value '{s}': expected an integer from 0 to 255", .{value});
                return error.Reported;
            };
        } else if (try optionValue(args, &index, "--output")) |value| {
            if (value.len == 0) {
                std.log.err("--output requires a directory", .{});
                return error.Reported;
            }
            options.output = value;
        } else {
            if (std.mem.startsWith(u8, args[index], "--"))
                std.log.err("unknown option: {s}", .{args[index]})
            else
                std.log.err("unexpected argument: {s}. Pass paths with --input", .{args[index]});
            return error.Reported;
        }
    }
    if (paths.items.len == 0) {
        std.log.err("input required. Usage: tpshuck --input PATH [--input PATH]... [--depth N] [--output DIR]", .{});
        return error.Reported;
    }
    options.paths = try paths.toOwnedSlice(arena);
    return options;
}

fn process(init: std.process.Init, output_dir: []const u8, candidate: inputs.Candidate, catalogs: *imports.CatalogCache, candidates: []const inputs.Candidate) !bool {
    const arena = init.arena.allocator();
    const input_bytes = std.Io.Dir.cwd().readFileAlloc(init.io, candidate.path, init.gpa, .limited(std.math.maxInt(u32))) catch |err| {
        std.log.err("cannot read input {s}: {s}", .{ candidate.path, ioReason(err) });
        return error.Reported;
    };
    defer init.gpa.free(input_bytes);
    const file = pe.File.parse(input_bytes) catch |err| {
        if (!candidate.explicit and (err == error.InvalidPe or err == error.UnsupportedPe)) return false;
        return err;
    };
    const has_gap = fragments.hasGap(file);
    const main_protected = unpack.hasMainProtection(file);
    if (main_protected and !has_gap) {
        if (try fragments.shellData(init.gpa, input_bytes)) |payload| {
            init.gpa.free(payload);
            return false;
        }
    }
    if (!main_protected and !has_gap) return false;

    const target_dir = std.fs.path.dirname(candidate.path) orelse ".";
    var main_result: ?unpack.Result = if (main_protected)
        try unpack.run(init.gpa, input_bytes, catalogs, target_dir)
    else
        null;
    defer if (main_result) |*result| result.deinit(init.gpa);
    const working = if (main_result) |result| result.bytes else input_bytes;
    var fragment_result: ?fragments.Result = null;
    defer if (fragment_result) |*result| result.deinit(init.gpa);
    if (fragments.hasGap(try pe.File.parse(working))) {
        fragment_result = try fragments.restore(init.gpa, init.io, working, candidates);
    }
    const final_bytes = if (fragment_result) |result| result.bytes else main_result.?.bytes;
    const output_path = try std.fs.path.join(arena, &.{ output_dir, std.fs.path.basename(candidate.path) });
    const input_path = try std.fs.path.resolveAlloc(arena, &.{candidate.path});
    const same_file = if (builtin.os.tag == .windows)
        std.ascii.eqlIgnoreCase(input_path, output_path)
    else
        std.mem.eql(u8, input_path, output_path);
    if (same_file) return error.InputOutputSameFile;
    std.Io.Dir.cwd().createDirPath(init.io, output_dir) catch |err| {
        std.log.err("cannot create output directory {s}: {s}", .{ output_dir, ioReason(err) });
        return error.Reported;
    };
    var atomic = std.Io.Dir.cwd().createFileAtomic(init.io, output_path, .{ .replace = true }) catch |err| {
        std.log.err("cannot open output {s}: {s}", .{ output_path, ioReason(err) });
        return error.Reported;
    };
    defer atomic.deinit(init.io);
    atomic.file.writeStreamingAll(init.io, final_bytes) catch |err| {
        std.log.err("cannot write output {s}: {s}", .{ output_path, ioReason(err) });
        return error.Reported;
    };
    atomic.replace(init.io) catch |err| {
        std.log.err("cannot finalize output {s}: {s}", .{ output_path, ioReason(err) });
        return error.Reported;
    };

    const summary = if (main_result) |result|
        try std.fmt.allocPrint(arena, "{s}: {s}, {d} imports, {d} sections", .{
            candidate.relative, @tagName(result.report.mode), result.report.imports, result.report.sections,
        })
    else
        try std.fmt.allocPrint(arena, "{s}: native fragments", .{candidate.relative});
    const line = if (fragment_result) |result|
        try std.fmt.allocPrint(arena, "{s}, {d} fragments\n", .{ summary, result.fragments })
    else
        try std.fmt.allocPrint(arena, "{s}\n", .{summary});
    try std.Io.File.stdout().writeStreamingAll(init.io, line);
    return true;
}

fn reportFileError(path: []const u8, err: anyerror) void {
    const message: []const u8 = switch (err) {
        error.InvalidPe => "not a valid PE file",
        error.UnsupportedPe => "unsupported PE file (expected 64-bit PE32+)",
        error.UnsupportedProtectionFamily => "unsupported TPShell protection format",
        error.ProtectedCodeNotFound => "could not locate protected code",
        error.TextKeyNotFound => "could not recover code decryption key",
        error.ImportTableNotFound => "could not locate protected import table",
        error.OriginalEntryNotFound => "could not recover original entry point",
        error.RecipeNotFound => "could not recover import recipe",
        error.InvalidTable => "invalid import recipe",
        error.InvalidWrapper, error.InvalidData => "invalid compressed data",
        error.EntrySectionNotFound => "could not locate packed entry section",
        error.SectionPayloadNotFound => "could not find embedded section data",
        error.AmbiguousSectionPayload => "multiple embedded section payloads matched",
        error.InvalidTls => "invalid TLS callback data",
        error.MissingNativeFragments => "native fragments missing. Include original TPShell DLL with --input",
        error.ImportModuleNotFound => "could not identify a required import DLL",
        error.ImportNameNotFound => "could not identify an imported function",
        error.ImportOrdinalNotFound => "imported ordinal not found in DLL",
        error.InputOutputSameFile => "output would overwrite input. Choose another --output directory",
        else => @errorName(err),
    };
    std.log.err("{s}: {s}", .{ path, message });
}

fn run(init: std.process.Init) !void {
    const arena = init.arena.allocator();
    const args = try init.minimal.args.toSlice(arena);
    const options = try parseArgs(arena, args);
    const candidates = try inputs.collect(arena, init.io, options.paths, options.depth);
    var source_dirs: std.ArrayList([]const u8) = .empty;
    var seen_dirs: std.StringHashMapUnmanaged(void) = .empty;
    for (candidates) |candidate| {
        const directory = std.fs.path.dirname(candidate.path) orelse ".";
        const entry = try seen_dirs.getOrPut(arena, directory);
        if (!entry.found_existing) try source_dirs.append(arena, directory);
    }
    var catalogs = imports.CatalogCache.init(init.gpa, init.io, source_dirs.items);
    defer catalogs.deinit();
    const output_dir = try std.fs.path.resolveAlloc(arena, &.{options.output});
    var rebuilt: usize = 0;
    for (candidates) |candidate| {
        const changed = process(init, output_dir, candidate, &catalogs, candidates) catch |err| {
            if (err != error.Reported) reportFileError(candidate.path, err);
            return error.Reported;
        };
        if (changed) rebuilt += 1;
    }
    if (rebuilt == 0) {
        std.log.err("no supported TPShell-protected files found in the selected inputs", .{});
        return error.Reported;
    }
}

test {
    _ = @import("unpack/pe.zig");
    _ = @import("unpack/imports.zig");
}
