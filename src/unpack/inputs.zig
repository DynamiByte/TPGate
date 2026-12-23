//! input discovery and output path selection

const std = @import("std");

pub const Candidate = struct {
    path: []const u8,
    relative: []const u8,
    explicit: bool,
};

fn candidateLessThan(_: void, left: Candidate, right: Candidate) bool {
    return std.mem.order(u8, left.relative, right.relative) == .lt;
}

fn directoryName(path: []const u8) []const u8 {
    const trimmed = std.mem.trimEnd(u8, path, "/\\");
    if (trimmed.len == 0) return "root";
    const name = std.fs.path.basename(trimmed);
    if (std.mem.eql(u8, name, ".")) return "current";
    if (std.mem.eql(u8, name, "..")) return "parent";
    return name;
}

fn isPeName(name: []const u8) bool {
    return std.ascii.endsWithIgnoreCase(name, ".exe") or std.ascii.endsWithIgnoreCase(name, ".dll");
}

pub fn collect(allocator: std.mem.Allocator, io: std.Io, paths: []const []const u8, depth: u8) ![]Candidate {
    var found: std.ArrayList(Candidate) = .empty;
    errdefer found.deinit(allocator);
    for (paths) |path| {
        const stat = std.Io.Dir.cwd().statFile(io, path, .{}) catch |err| {
            if (err == error.FileNotFound)
                std.log.err("input not found: {s}", .{path})
            else
                std.log.err("cannot inspect input {s}: {s}", .{ path, @errorName(err) });
            return error.Reported;
        };
        if (stat.kind == .file) {
            try found.append(allocator, .{ .path = path, .relative = std.fs.path.basename(path), .explicit = true });
            continue;
        }
        if (stat.kind != .directory) {
            std.log.err("input is not a regular file or directory: {s}", .{path});
            return error.Reported;
        }
        var dir = std.Io.Dir.cwd().openDir(io, path, .{ .iterate = true }) catch |err| {
            std.log.err("cannot open input directory {s}: {s}", .{ path, @errorName(err) });
            return error.Reported;
        };
        defer dir.close(io);
        var walker = try dir.walkSelectively(allocator);
        defer walker.deinit();
        const prefix = directoryName(path);
        while (walker.next(io) catch |err| {
            std.log.err("cannot scan input directory {s}: {s}", .{ path, @errorName(err) });
            return error.Reported;
        }) |entry| {
            if (entry.kind == .directory) {
                if (entry.depth() <= depth) walker.enter(io, entry) catch |err| {
                    std.log.err("cannot enter {s}/{s}: {s}", .{ path, entry.path, @errorName(err) });
                    return error.Reported;
                };
                continue;
            }
            if (entry.kind != .file or !isPeName(entry.basename)) continue;
            try found.append(allocator, .{
                .path = try std.fs.path.join(allocator, &.{ path, entry.path }),
                .relative = try std.fs.path.join(allocator, &.{ prefix, entry.path }),
                .explicit = false,
            });
        }
    }
    std.sort.pdq(Candidate, found.items, {}, candidateLessThan);
    return found.toOwnedSlice(allocator);
}
