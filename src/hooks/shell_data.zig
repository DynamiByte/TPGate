//! TPShell fragment data extraction

const std = @import("std");
const windows = std.os.windows;
const log = std.log.scoped(.tpgate);
const compression = @import("../decompression.zig");
const winapi = @import("../winapi.zig");

fn readAt(file: windows.HANDLE, offset: usize, bytes: []u8) !void {
    if (offset > std.math.maxInt(i64) or bytes.len > std.math.maxInt(u32)) return error.InvalidShellFile;
    if (winapi.SetFilePointerEx(file, @intCast(offset), null, 0) == .FALSE) return error.ShellReadFailed;
    var count: u32 = 0;
    if (winapi.ReadFile(file, bytes.ptr, @intCast(bytes.len), &count, null) == .FALSE or count != bytes.len) {
        return error.ShellReadFailed;
    }
}

fn fileSize(file: windows.HANDLE) !usize {
    var size: i64 = 0;
    if (winapi.GetFileSizeEx(file, &size) == .FALSE) return error.ShellReadFailed;
    if (size < 0) return error.InvalidShellFile;
    return @intCast(size);
}

fn loadFile(allocator: std.mem.Allocator, file: windows.HANDLE) !?[]u8 {
    const size = try fileSize(file);
    if (size < 64) return error.InvalidShellFile;
    var dos: [64]u8 = undefined;
    try readAt(file, 0, &dos);
    if (!std.mem.eql(u8, dos[0..2], "MZ")) return error.InvalidShellFile;
    const pe_offset = std.mem.readInt(u32, dos[0x3c..0x40], .little);
    if (pe_offset > size or size - pe_offset < 24) return error.InvalidShellFile;
    var pe: [24]u8 = undefined;
    try readAt(file, pe_offset, &pe);
    if (!std.mem.eql(u8, pe[0..4], "PE\x00\x00")) return error.InvalidShellFile;
    const count = std.mem.readInt(u16, pe[6..8], .little);
    const optional_size = std.mem.readInt(u16, pe[20..22], .little);
    const sections = @as(usize, pe_offset) + 24 + optional_size;
    if (count == 0 or sections > size or size - sections < @as(usize, count) * 40) return error.InvalidShellFile;
    for (0..count) |index| {
        var section: [40]u8 = undefined;
        try readAt(file, sections + index * 40, &section);
        const raw_size = std.mem.readInt(u32, section[16..20], .little);
        const raw_offset = std.mem.readInt(u32, section[20..24], .little);
        if (raw_size < compression.header_size or raw_offset > size or raw_size > size - raw_offset) continue;
        var header: [compression.header_size]u8 = undefined;
        try readAt(file, raw_offset, &header);
        if (!std.mem.startsWith(u8, &header, compression.magic)) continue;
        const input_size = compression.inputSize(&header) orelse continue;
        if (input_size < 5 or input_size > raw_size - compression.header_size) continue;
        const wrapper = try allocator.alloc(u8, compression.header_size + input_size);
        defer allocator.free(wrapper);
        try readAt(file, raw_offset, wrapper);
        const data = compression.decode(allocator, wrapper, compression.dictionary_size) catch |err| {
            if (err == error.OutOfMemory) return err;
            continue;
        };
        if (data.len >= 8 and std.mem.readInt(u32, data[0..4], .little) == 0x9856d69a) return data;
        allocator.free(data);
    }
    return null;
}

pub fn load(allocator: std.mem.Allocator) !?[]u8 {
    var path: [32768]u16 = undefined;
    const length = winapi.GetModuleFileNameW(null, &path, path.len);
    if (length == 0 or length >= path.len) return error.ShellPathFailed;
    const name_start = (std.mem.lastIndexOfAny(u16, path[0..length], &.{ '\\', '/' }) orelse return error.ShellPathFailed) + 1;
    const pattern = std.unicode.utf8ToUtf16LeStringLiteral("*.tpo");
    if (path.len - name_start <= pattern.len) return error.ShellPathFailed;
    @memcpy(path[name_start..][0 .. pattern.len + 1], pattern[0 .. pattern.len + 1]);

    var entry: winapi.FindDataW = undefined;
    const search = winapi.FindFirstFileW(@ptrCast(&path), &entry);
    if (@intFromPtr(search) == 0 or @intFromPtr(search) == winapi.INVALID_HANDLE_VALUE) return null;
    defer _ = winapi.FindClose(search);
    if (entry.attributes & winapi.FILE_ATTRIBUTE_DIRECTORY != 0) return null;
    const name_length = std.mem.indexOfScalar(u16, &entry.filename, 0) orelse return error.ShellPathFailed;
    if (path.len - name_start <= name_length) return error.ShellPathFailed;
    @memcpy(path[name_start..][0 .. name_length + 1], entry.filename[0 .. name_length + 1]);
    const file = winapi.CreateFileW(@ptrCast(&path), winapi.GENERIC_READ, winapi.FILE_SHARE_ALL, null, winapi.OPEN_EXISTING, winapi.FILE_ATTRIBUTE_NORMAL, null) orelse return null;
    if (@intFromPtr(file) == winapi.INVALID_HANDLE_VALUE) return null;
    defer _ = winapi.CloseHandle(file);
    log.debug("reading original shell fragment data", .{});
    const data = loadFile(allocator, file) catch |err| {
        log.warn("original shell data read failed: {s}", .{@errorName(err)});
        return err;
    };
    log.debug("original shell fragment data: {d} bytes", .{if (data) |bytes| bytes.len else @as(usize, 0)});
    return data;
}
