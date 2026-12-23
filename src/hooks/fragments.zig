//! native fragment installation in loaded modules

const std = @import("std");
const coff = std.coff;
const log = std.log.scoped(.tpgate);

const compression = @import("../decompression.zig");
const interceptor = @import("../interceptor.zig");
const shell_data = @import("shell_data.zig");

const winapi = @import("../winapi.zig");

fn rd16(address: usize) u16 {
    return @as(*align(1) const u16, @ptrFromInt(address)).*;
}

fn rd32(address: usize) u32 {
    return @as(*align(1) const u32, @ptrFromInt(address)).*;
}

const fragments = @import("../protection/fragments.zig");
const Layout = fragments.Layout;
const Record = fragments.Record;
const Run = fragments.Run;
const findRun = fragments.findRun;
const findShellRun = fragments.findShellRun;

fn restoreRun(data: []const u8, run: Run, layout: Layout) !void {
    const allocation = winapi.VirtualAlloc(null, run.code_size, 0x3000, 0x04) orelse {
        log.err("native fragment allocation failed: Win32 {d}", .{winapi.GetLastError()});
        return error.FragmentAllocationFailed;
    };
    var installed = false;
    defer {
        if (!installed) _ = winapi.VirtualFree(allocation, 0, 0x8000);
    }
    const code: [*]u8 = @ptrCast(allocation);
    var offset = run.start;
    var cursor: usize = 0;
    while (offset < run.end) {
        const item = Record.decode(data[offset..]);
        @memcpy(code[cursor..][0..5], "\x48\x8d\x64\x24\x08");
        @memcpy(code[cursor + 5 ..][0..item.size], data[offset + 16 ..][0..item.size]);
        const jump = cursor + 5 + item.size;
        @memcpy(code[jump..][0..6], "\xff\x25\x00\x00\x00\x00");
        std.mem.writeInt(u64, code[jump + 6 ..][0..8], layout.base + item.continuation, .little);
        cursor += item.size + 19;
        offset += 16 + item.size;
    }
    var old: u32 = 0;
    if (winapi.VirtualProtect(allocation, run.code_size, 0x20, &old) == .FALSE) {
        log.err("native fragment code protection failed: Win32 {d}", .{winapi.GetLastError()});
        return error.FragmentCodeProtectionFailed;
    }
    const tail = @as([*]u8, @ptrFromInt(layout.base + layout.tail))[0 .. layout.end - layout.tail];
    if (winapi.VirtualProtect(tail.ptr, tail.len, 0x40, &old) == .FALSE) {
        log.err("native fragment tail protection failed: Win32 {d}", .{winapi.GetLastError()});
        return error.FragmentTailProtectionFailed;
    }
    offset = run.start;
    cursor = 0;
    while (offset < run.end) {
        const item = Record.decode(data[offset..]);
        const thunk = @as([*]u8, @ptrFromInt(layout.base + item.thunk))[0..6];
        @memcpy(thunk[0..2], "\xff\x25");
        std.mem.writeInt(u32, thunk[2..6], item.slot -% (item.thunk + 6), .little);
        @as(*align(1) usize, @ptrFromInt(layout.base + item.slot)).* = @intFromPtr(allocation) + cursor;
        cursor += item.size + 19;
        offset += 16 + item.size;
    }
    installed = true;
    var ignored: u32 = 0;
    if (winapi.VirtualProtect(tail.ptr, tail.len, old, &ignored) == .FALSE) {
        log.warn("native fragment tail protection restore failed: Win32 {d}", .{winapi.GetLastError()});
    }
    const process = std.os.windows.GetCurrentProcess();
    if (winapi.FlushInstructionCache(process, allocation, run.code_size) == 0) {
        log.warn("native fragment code cache flush failed: Win32 {d}", .{winapi.GetLastError()});
    }
    if (winapi.FlushInstructionCache(process, tail.ptr, tail.len) == 0) {
        log.warn("native fragment tail cache flush failed: Win32 {d}", .{winapi.GetLastError()});
    }
    log.debug("restored native fragments in module 0x{x}, {d} bytes", .{ layout.base, run.code_size });
}

var original_shell_data: ?[]u8 = null;
var original_shell_checked = false;

pub fn prepareShell() !void {
    if (original_shell_checked) return;
    original_shell_data = try shell_data.load(std.heap.page_allocator);
    original_shell_checked = true;
}

fn restorePayload(layout: Layout, base: usize, tp6: bool) !void {
    const pe = base + rd32(base + 0x3c);
    const entry = rd32(pe + 0x28);
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + rd16(pe + 0x14));
    for (sections[0..rd16(pe + 6)]) |section| {
        if (entry < section.virtual_address or @as(u64, entry) >= @as(u64, section.virtual_address) + section.virtual_size) continue;
        const bytes = @as([*]const u8, @ptrFromInt(base + section.virtual_address))[0..section.virtual_size];
        var cursor: usize = 2;
        while (std.mem.indexOfPos(u8, bytes, cursor, compression.magic[2..])) |candidate| {
            cursor = candidate + 1;
            const start = candidate - 2;
            if (bytes.len - start < compression.header_size) continue;
            const address = base + section.virtual_address + start;
            // the entry jump can overwrite the first two magic bytes
            if (!std.mem.startsWith(u8, bytes[start..], compression.magic) and
                !(address >= base + entry and address + 2 <= base + entry + interceptor.replacement_size)) continue;
            const allocator = std.heap.page_allocator;
            const data = compression.decode(allocator, bytes[start..], compression.dictionary_size) catch |err| {
                if (err == error.OutOfMemory) return err;
                continue;
            };
            defer allocator.free(data);
            if (findRun(data, layout, 1)) |run| return restoreRun(data, run, layout);
        }
    }
    if (tp6) {
        if (original_shell_data) |data| {
            if (findShellRun(data, layout)) |match| {
                log.debug("original shell fragments matched module 0x{x}", .{layout.base});
                return restoreRun(match.data, match.run, layout);
            }
        }
        log.err("TP6 native fragments missing for module 0x{x}; original TPShell DLL data unavailable or unmatched", .{layout.base});
        return error.MissingTp6Fragments;
    }
    log.debug("no native fragment payload for module 0x{x}", .{layout.base});
}

pub fn restore(module: ?*anyopaque, main_base: usize, tp6: bool) !void {
    const base = @intFromPtr(module);
    const pe = base + rd32(base + 0x3c);
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + rd16(pe + 0x14));
    for (sections[0..rd16(pe + 6)]) |section| {
        if (!std.mem.eql(u8, section.name[0..5], ".tvm0") or section.virtual_size <= section.size_of_raw_data) continue;
        const layout: Layout = .{
            .base = base,
            .tail = section.virtual_address + section.size_of_raw_data,
            .end = section.virtual_address + section.virtual_size,
        };
        const tail = @as([*]const u8, @ptrFromInt(base + layout.tail))[0 .. layout.end - layout.tail];
        if (std.mem.indexOf(u8, tail, "\xff\x25") != null) continue;
        log.debug("module 0x{x} .tvm0 RVA 0x{x}, missing 0x{x} bytes", .{ base, section.virtual_address, tail.len });
        try restorePayload(layout, main_base, tp6);
    }
}
