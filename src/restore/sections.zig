//! mapped section decompression and header restoration

const std = @import("std");
const coff = std.coff;
const windows = std.os.windows;
const winapi = @import("../winapi.zig");
const log = std.log.scoped(.tpgate);
const compression = @import("../decompression.zig");
const dumps = @import("../dumps.zig");
const recipe = @import("../protection/recipe.zig");
const DWORD = windows.DWORD;
const tp6_headers = @import("../protection/tp6_headers.zig");
const max_sections = tp6_headers.max_sections;

fn rd16(address: usize) u16 {
    return @as(*align(1) const u16, @ptrFromInt(address)).*;
}

fn rd32(address: usize) u32 {
    return @as(*align(1) const u32, @ptrFromInt(address)).*;
}

// compressed sections
fn dumpSection(rva: u32, output: []const u8) void {
    var name_buffer: [32]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&name_buffer, "section-0x{x}.bin", .{rva}, 0) catch unreachable;
    dumps.writeFile(name, output);
}

fn decompressSection(
    base: usize,
    rva: u32,
    raw_size: u32,
    virtual_size: u32,
    file_alignment: u32,
    comptime dump_contents: bool,
    chunked: bool,
) !void {
    const source: []const u8 = @as([*]const u8, @ptrFromInt(base + rva))[0..raw_size];
    const allocator = std.heap.page_allocator;
    const limit = std.mem.alignForward(usize, virtual_size, file_alignment);
    const output = (if (chunked)
        compression.decodeChunks(allocator, source, limit)
    else
        compression.decode(allocator, source, limit)) catch |err| {
        log.err("section 0x{x} decode failed: {s}", .{ rva, @errorName(err) });
        return err;
    };
    defer allocator.free(output);
    const destination = base + rva;
    const restored_size = @max(output.len, virtual_size);
    var old_protect: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(destination), restored_size, winapi.PAGE_EXECUTE_READWRITE, &old_protect) == .FALSE) {
        log.err("section 0x{x} protection failed: Win32 {d}", .{ rva, winapi.GetLastError() });
        return error.SectionProtectionFailed;
    }
    const bytes = @as([*]u8, @ptrFromInt(destination))[0..restored_size];
    @memcpy(bytes[0..output.len], output);
    @memset(bytes[output.len..], 0);
    var ignored: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(destination), restored_size, old_protect, &ignored) == .FALSE) {
        log.warn("section 0x{x} protection restore failed: Win32 {d}", .{ rva, winapi.GetLastError() });
    }
    if (dump_contents) dumpSection(rva, output);
}

pub fn restoreContents(base: usize, tp6: bool, comptime dump_contents: bool, chunked_code_rva: ?u32) !?recipe.Decoded {
    const pe = base + rd32(base + 0x3C);
    const section_count = rd16(pe + 6);
    const optional_size = rd16(pe + 0x14);
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + optional_size);

    const file_alignment = rd32(pe + 0x3c);

    for (sections[0..section_count]) |section| {
        const virtual_size = section.virtual_size;
        const rva = section.virtual_address;
        const raw_size = section.size_of_raw_data;
        if (raw_size < compression.header_size or rd32(base + rva) != 0x575757f8) continue;
        log.debug("decompressing {s} section RVA 0x{x}", .{ std.mem.sliceTo(section.name[0..], 0), rva });
        try decompressSection(base, rva, raw_size, virtual_size, file_alignment, dump_contents, rva == (chunked_code_rva orelse 0));
    }

    if (!tp6) return null;

    log.debug("decoding embedded import table", .{});
    var decoded = recipe.decodeFromEmbeddedTable(std.heap.page_allocator, base) catch |err| {
        log.err("import recipe decode failed: {s}", .{@errorName(err)});
        return err;
    };
    errdefer decoded.deinit(std.heap.page_allocator);
    const recipe_wrapper_rva = decoded.wrapper_rva orelse return error.RecipeNotFound;

    const entry_rva = rd32(pe + 0x28);
    var entry_section: ?[]const u8 = null;
    var entry_section_rva: u32 = 0;
    for (sections[0..section_count]) |section| {
        if (entry_rva >= section.virtual_address and
            entry_rva < @as(u64, section.virtual_address) + section.virtual_size)
        {
            entry_section = @as([*]const u8, @ptrFromInt(base + section.virtual_address))[0..section.virtual_size];
            entry_section_rva = section.virtual_address;
            break;
        }
    }
    const entry = entry_section orelse return error.EntrySectionNotFound;
    for (sections[0..section_count]) |section| {
        if (section.size_of_raw_data != 0 or section.virtual_size == 0 or
            !std.mem.eql(u8, section.name[0..4], ".tp6")) continue;
        log.debug("restoring embedded {s} section RVA 0x{x}", .{ std.mem.sliceTo(section.name[0..], 0), section.virtual_address });
        const padded_size = std.mem.alignForward(usize, section.virtual_size, file_alignment);
        var cursor: usize = 0;
        var restored = false;
        while (std.mem.indexOfPos(u8, entry, cursor, compression.magic)) |candidate| {
            cursor = candidate + 1;
            if (recipe_wrapper_rva == entry_section_rva + @as(u32, @intCast(candidate))) continue;
            const output = compression.decode(std.heap.page_allocator, entry[candidate..], padded_size) catch |err| {
                if (err == error.OutOfMemory) return err;
                continue;
            };
            defer std.heap.page_allocator.free(output);
            if (output.len != padded_size) continue;
            var old_protect: DWORD = 0;
            const destination: [*]u8 = @ptrFromInt(base + section.virtual_address);
            if (winapi.VirtualProtect(destination, output.len, winapi.PAGE_READWRITE, &old_protect) == .FALSE) {
                log.err("TP6 section 0x{x} protection failed: Win32 {d}", .{ section.virtual_address, winapi.GetLastError() });
                return error.SectionProtectionFailed;
            }
            @memcpy(destination[0..output.len], output);
            var ignored: DWORD = 0;
            if (winapi.VirtualProtect(destination, output.len, old_protect, &ignored) == .FALSE) {
                log.warn("TP6 section 0x{x} protection restore failed: Win32 {d}", .{ section.virtual_address, winapi.GetLastError() });
            }
            if (dump_contents) dumpSection(section.virtual_address, output);
            restored = true;
            break;
        }
        if (!restored) {
            log.err("TP6 section 0x{x} payload not found", .{section.virtual_address});
            return error.SectionPayloadNotFound;
        }
    }
    return decoded;
}

fn protection(flags: u32) windows.DWORD {
    const execute = flags & 0x20000000 != 0;
    const read = flags & 0x40000000 != 0;
    const write = flags & 0x80000000 != 0;
    if (execute) return if (write) 0x40 else if (read) 0x20 else 0x10;
    if (write) return 0x04;
    return if (read) 0x02 else 0x01;
}

pub fn restoreTp6Headers(base: usize) !void {
    const headers = try tp6_headers.collectTp6Headers(base);
    const sections_address = headers.sections_address;
    const count = headers.section_count;
    const entry = headers.entry_index;
    const records = headers.records;
    const sections: [*]align(1) coff.SectionHeader = @ptrFromInt(sections_address);

    var prior_flags: [max_sections]u32 = undefined;
    for (sections[0..entry], 0..) |section, index|
        prior_flags[index] = @bitCast(section.flags);

    const header_bytes: [*]u8 = @ptrFromInt(sections_address);
    var old_header_protection: windows.DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(sections_address), count * @sizeOf(coff.SectionHeader), winapi.PAGE_READWRITE, &old_header_protection) == .FALSE)
        return error.Tp6HeaderProtectionFailed;

    for (records[0..entry], 0..) |maybe_record, index| {
        const header = maybe_record orelse unreachable;
        @memcpy(header_bytes[index * 40 ..][0..40], &header);
    }
    var ignored: windows.DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(sections_address), count * @sizeOf(coff.SectionHeader), old_header_protection, &ignored) == .FALSE)
        return error.Tp6HeaderProtectionRestoreFailed;

    var changes: usize = 0;
    for (records[0..entry], 0..) |maybe_record, index| {
        const header = maybe_record orelse unreachable;
        const flags = std.mem.readInt(u32, header[36..40], .little);
        if (flags == prior_flags[index]) continue;
        const section = sections[index];
        var old_protection: windows.DWORD = 0;
        if (winapi.VirtualProtect(@ptrFromInt(base + section.virtual_address), section.virtual_size, protection(flags), &old_protection) == .FALSE)
            return error.Tp6SectionProtectionFailed;
        changes += 1;
        log.debug("TP6 section RVA 0x{x} permissions 0x{x} -> 0x{x}", .{
            section.virtual_address, prior_flags[index], flags,
        });
    }
    log.info("restored {d} TP6 section headers ({d} protection changes)", .{ entry, changes });
}

test "derive runtime page protections from restored PE flags" {
    try std.testing.expectEqual(@as(windows.DWORD, 0x02), protection(0x40000040));
    try std.testing.expectEqual(@as(windows.DWORD, 0x04), protection(0xc0000040));
    try std.testing.expectEqual(@as(windows.DWORD, 0x20), protection(0x60000020));
    try std.testing.expectEqual(@as(windows.DWORD, 0x40), protection(0xe0000020));
}
