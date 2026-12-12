// tp6 section restoration
const std = @import("std");
const coff = std.coff;
const windows = std.os.windows;
const winapi = @import("winapi.zig");
const log = std.log.scoped(.tpgate);

const marker = "\xf5\xa8\xf3\x7a\x8f\xbc\x00\x00";
const record_size: usize = 0x204;
const field_offsets = [10]usize{ 0x1e4, 0x178, 0x1bc, 0x104, 0x1f8, 0x0ac, 0x1c8, 0x074, 0x0bc, 0x134 };
const max_sections: usize = 96;

fn rd16(address: usize) u16 {
    return @as(*align(1) const u16, @ptrFromInt(address)).*;
}

fn rd32(address: usize) u32 {
    return @as(*align(1) const u32, @ptrFromInt(address)).*;
}

// tp6 section-record lanes 5..14
fn decodeField(index: usize, value: u32) u32 {
    return switch (index) {
        0 => (((value ^ 0xccdf2e5c) -% 0x33af55a7) ^ 0x7c419418) -% 0x1c1fe652,
        1 => (value -% 0x1cca797a) ^ 0x4e935860,
        2 => (((value ^ 0xf5a14bab) +% 0x1f1f2b53) ^ 0xcace1969) +% 0x5c3877f9,
        3 => ((value -% 0x5c7dc380) ^ 0xc5616a35) +% 0x582160b4,
        4 => (value +% 0x523e69a5) ^ 0x77371607,
        5 => (value -% 0x7989c8ee) ^ 0xc25da2f3,
        6 => (value -% 0x2bd2e412) ^ 0xe742fb8d,
        7 => (((value ^ 0x51097330) -% 0x08263282) ^ 0xcc1a8959) +% 0x4b409059,
        8 => (((value ^ 0x18dda0c9) -% 0x262c5564) ^ 0x0bd1e364) -% 0x20a8813e,
        9 => (((value ^ 0x200bfa47) -% 0x4e1fb61f) ^ 0xd268409a) +% 0x2d31de37,
        else => unreachable,
    };
}

fn decodeRecord(record: []const u8) ?[40]u8 {
    if (record.len < record_size or !std.mem.eql(u8, record[0..marker.len], marker))
        return null;
    var header: [40]u8 = undefined;
    for (field_offsets, 0..) |offset, index| {
        const encoded = std.mem.readInt(u32, record[offset..][0..4], .little);
        std.mem.writeInt(u32, header[index * 4 ..][0..4], decodeField(index, encoded), .little);
    }
    return header;
}

fn protection(flags: u32) windows.DWORD {
    const execute = flags & 0x20000000 != 0;
    const read = flags & 0x40000000 != 0;
    const write = flags & 0x80000000 != 0;
    if (execute) return if (write) 0x40 else if (read) 0x20 else 0x10;
    if (write) return 0x04;
    return if (read) 0x02 else 0x01;
}

pub fn restore(base: usize) !void {
    if (rd16(base) != 0x5a4d) return error.InvalidTp6Image;
    const pe = base + rd32(base + 0x3c);
    if (rd32(pe) != 0x00004550) return error.InvalidTp6Image;

    const count = rd16(pe + 6);
    if (count < 2 or count > max_sections) return error.InvalidTp6Image;
    const image_size = rd32(pe + 0x50);
    const entry_rva = rd32(pe + 0x28);
    const sections_address = pe + 0x18 + rd16(pe + 0x14);
    const sections: [*]align(1) coff.SectionHeader = @ptrFromInt(sections_address);

    var entry_index: ?usize = null;
    for (sections[0..count], 0..) |section, index| {
        if (@as(u64, entry_rva) >= section.virtual_address and
            @as(u64, entry_rva) < @as(u64, section.virtual_address) + section.virtual_size)
        {
            entry_index = index;
            break;
        }
    }
    const entry = entry_index orelse return error.Tp6EntrySectionNotFound;
    if (entry == 0 or sections[entry].virtual_address >= image_size)
        return error.InvalidTp6Image;

    const entry_length = @min(@as(usize, sections[entry].size_of_raw_data), @as(usize, image_size - sections[entry].virtual_address));
    const source: []const u8 = @as([*]const u8, @ptrFromInt(base + sections[entry].virtual_address))[0..entry_length];

    var records: [max_sections]?[40]u8 = @splat(null);
    var matched: usize = 0;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, source, cursor, marker)) |offset| {
        cursor = offset + 1;
        if (offset + record_size > source.len) continue;
        const header = decodeRecord(source[offset..]) orelse continue;
        const target_rva = std.mem.readInt(u32, header[12..16], .little);
        const target_size = std.mem.readInt(u32, header[8..12], .little);
        for (sections[0..entry], 0..) |section, index| {
            if (section.virtual_address != target_rva or section.virtual_size != target_size)
                continue;
            if (records[index] != null) return error.AmbiguousTp6SectionRecord;
            records[index] = header;
            matched += 1;
            break;
        }
    }
    if (matched != entry) return error.IncompleteTp6SectionRecords;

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
    log.info("restored {d} TP6 section headers ({d} protection changes)", .{ matched, changes });
}

test "decode embedded TP6 section header" {
    const encoded = [_]u32{
        0xae5e0a63, 0x6b5dd1da, 0xbc4bd9c8, 0xbf3c48f9, 0x24f8b262,
        0x3be65be1, 0x1315df9f, 0xd1c56ab0, 0x49781777, 0xaecde2f5,
    };
    const expected = [_]u32{
        0x3670742e, 0, 0x1cd8, 0x15000, 0xa00, 0x13000, 0, 0, 0, 0xc0000040,
    };
    var record: [record_size]u8 = @splat(0);
    @memcpy(record[0..marker.len], marker);
    for (field_offsets, encoded) |offset, value|
        std.mem.writeInt(u32, record[offset..][0..4], value, .little);
    const header = decodeRecord(&record).?;
    for (expected, 0..) |value, index|
        try std.testing.expectEqual(value, std.mem.readInt(u32, header[index * 4 ..][0..4], .little));
    record[0] ^= 1;
    try std.testing.expect(decodeRecord(&record) == null);
}

test "derive runtime page protections from restored PE flags" {
    try std.testing.expectEqual(@as(windows.DWORD, 0x02), protection(0x40000040));
    try std.testing.expectEqual(@as(windows.DWORD, 0x04), protection(0xc0000040));
    try std.testing.expectEqual(@as(windows.DWORD, 0x20), protection(0x60000020));
    try std.testing.expectEqual(@as(windows.DWORD, 0x40), protection(0xe0000020));
}
