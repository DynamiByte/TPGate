//! native fragment insertion and relocation rebuild

const std = @import("std");
const coff = std.coff;
const pe = @import("pe.zig");
const inputs = @import("inputs.zig");
const compression = @import("../decompression.zig");
const records = @import("../protection/fragments.zig");

pub const Result = struct {
    bytes: []u8,
    modules: usize,
    fragments: usize,

    pub fn deinit(self: *Result, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

pub fn hasGap(file: pe.File) bool {
    for (0..file.sections_len) |index| {
        const section = file.sectionHeader(index);
        if (std.mem.eql(u8, section.name[0..5], ".tvm0") and section.virtual_size > section.size_of_raw_data)
            return true;
    }
    return false;
}

pub fn shellData(allocator: std.mem.Allocator, source: []const u8) !?[]u8 {
    const file = try pe.File.parse(source);
    for (0..file.sections_len) |index| {
        const section = file.sectionHeader(index);
        if (section.size_of_raw_data < compression.header_size) continue;
        const raw = try file.raw(section.virtual_address, section.size_of_raw_data);
        if (!std.mem.startsWith(u8, raw, compression.magic)) continue;
        const size = compression.inputSize(raw[0..compression.header_size]) orelse continue;
        if (size > raw.len - compression.header_size) continue;
        const data = compression.decode(allocator, raw[0 .. compression.header_size + size], compression.dictionary_size) catch |err| {
            if (err == error.OutOfMemory) return err;
            continue;
        };
        if (data.len >= 8 and pe.read(u32, data, 0) == 0x9856d69a) return data;
        allocator.free(data);
    }
    return null;
}

const Payload = struct { data: []u8, run: records.Run };
const SourcePayload = struct { data: []u8, match: records.ShellRun };

fn discoverShellData(allocator: std.mem.Allocator, io: std.Io, candidates: []const inputs.Candidate, layout: records.Layout) !?SourcePayload {
    var found: ?SourcePayload = null;
    errdefer if (found) |payload| allocator.free(payload.data);
    for (candidates) |candidate| {
        const source = std.Io.Dir.cwd().readFileAlloc(io, candidate.path, allocator, .limited(std.math.maxInt(u32))) catch |err| {
            if (err == error.OutOfMemory) return err;
            continue;
        };
        defer allocator.free(source);
        const payload = shellData(allocator, source) catch |err| {
            if (err == error.OutOfMemory) return err;
            continue;
        } orelse continue;
        const match = records.findShellRun(payload, layout) orelse {
            allocator.free(payload);
            continue;
        };
        if (found) |prior| {
            const duplicate = std.mem.eql(u8, prior.data, payload);
            allocator.free(payload);
            if (!duplicate) return error.AmbiguousShellData;
        } else {
            found = .{ .data = payload, .match = match };
        }
    }
    return found;
}

fn embeddedPayload(allocator: std.mem.Allocator, image: pe.Image, layout: records.Layout) !?Payload {
    const entry_rva = pe.read(u32, image.bytes, image.source.optional + 16);
    for (0..image.source.sections_len) |index| {
        const section = image.sectionHeader(index);
        if (entry_rva < section.virtual_address or entry_rva - section.virtual_address >= section.virtual_size) continue;
        const bytes = try image.slice(section.virtual_address, section.virtual_size);
        var cursor: usize = 0;
        while (std.mem.indexOfPos(u8, bytes, cursor, compression.magic)) |offset| {
            cursor = offset + 1;
            const data = compression.decode(allocator, bytes[offset..], compression.dictionary_size) catch |err| {
                if (err == error.OutOfMemory) return err;
                continue;
            };
            if (records.findRun(data, layout, 1)) |run| return .{ .data = data, .run = run };
            allocator.free(data);
        }
        break;
    }
    return null;
}

const Relocation = struct { rva: u32, kind: u16 };

fn relocationLessThan(_: void, left: Relocation, right: Relocation) bool {
    return left.rva < right.rva or (left.rva == right.rva and left.kind < right.kind);
}

fn relocationTable(allocator: std.mem.Allocator, image: pe.Image, added: []const u32) ![]u8 {
    const directory = image.source.directory(5);
    if (directory.rva == 0 or directory.size == 0) return error.RelocationsMissing;
    const source = try image.slice(directory.rva, directory.size);
    var entries: std.ArrayList(Relocation) = .empty;
    defer entries.deinit(allocator);
    var cursor: usize = 0;
    while (cursor < source.len) {
        if (!pe.fits(cursor, 8, source.len)) return error.InvalidRelocations;
        const page = pe.read(u32, source, cursor);
        const size = pe.read(u32, source, cursor + 4);
        if (page == 0 and size == 0) break;
        if (page & 0xfff != 0 or size < 8 or size & 1 != 0 or !pe.fits(cursor, size, source.len))
            return error.InvalidRelocations;
        for (0..(size - 8) / 2) |index| {
            const value = pe.read(u16, source, cursor + 8 + index * 2);
            const kind = value >> 12;
            if (kind != 0) try entries.append(allocator, .{ .rva = page + (value & 0xfff), .kind = kind });
        }
        cursor += size;
    }
    for (added) |rva| try entries.append(allocator, .{ .rva = rva, .kind = 10 });
    std.sort.pdq(Relocation, entries.items, {}, relocationLessThan);
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    var index: usize = 0;
    while (index < entries.items.len) {
        const page = entries.items[index].rva & ~@as(u32, 0xfff);
        const start = output.items.len;
        try output.appendNTimes(allocator, 0, 8);
        while (index < entries.items.len and entries.items[index].rva & ~@as(u32, 0xfff) == page) : (index += 1) {
            const entry = entries.items[index];
            const value: u16 = entry.kind << 12 | @as(u16, @intCast(entry.rva & 0xfff));
            const at = output.items.len;
            try output.appendNTimes(allocator, 0, 2);
            pe.write(u16, output.items, at, value);
        }
        if (output.items.len & 3 != 0) try output.appendNTimes(allocator, 0, 2);
        pe.write(u32, output.items, start, page);
        pe.write(u32, output.items, start + 4, @intCast(output.items.len - start));
    }
    return output.toOwnedSlice(allocator);
}

fn installRun(
    allocator: std.mem.Allocator,
    image: pe.Image,
    payload: []const u8,
    run: records.Run,
    section_rva: u32,
    code: *std.ArrayList(u8),
    relocations: *std.ArrayList(u32),
) !usize {
    const start = code.items.len;
    try code.appendNTimes(allocator, 0, run.code_size);
    var source = run.start;
    var cursor: usize = 0;
    var count: usize = 0;
    while (source < run.end) {
        const record = records.Record.decode(payload[source..]);
        const new_rva = std.math.add(u32, section_rva, std.math.cast(u32, start + cursor) orelse return error.ImageTooLarge) catch return error.ImageTooLarge;
        const code_at = start + cursor;
        @memcpy(code.items[code_at..][0..5], "\x48\x8d\x64\x24\x08");
        @memcpy(code.items[code_at + 5 ..][0..record.size], payload[source + 16 ..][0..record.size]);
        const jump = code_at + 5 + record.size;
        @memcpy(code.items[jump..][0..6], "\xff\x25\x00\x00\x00\x00");
        pe.write(u64, code.items, jump + 6, image.source.image_base + record.continuation);
        try relocations.append(allocator, new_rva + 5 + record.size + 6);

        const thunk = try image.slice(record.thunk, 6);
        @memcpy(thunk[0..2], "\xff\x25");
        pe.write(u32, thunk, 2, record.slot -% (record.thunk + 6));
        pe.write(u64, try image.slice(record.slot, 8), 0, image.source.image_base + new_rva);
        try relocations.append(allocator, record.slot);
        cursor += record.size + 19;
        source += 16 + record.size;
        count += 1;
    }
    if (cursor != run.code_size) return error.InvalidNativeFragments;
    return count;
}

pub fn restore(allocator: std.mem.Allocator, io: std.Io, input: []const u8, candidates: []const inputs.Candidate) !Result {
    const file = try pe.File.parse(input);
    var image = try file.map(allocator);
    defer image.deinit(allocator);
    const section_rva = std.mem.alignForward(u32, file.image_size, file.section_alignment);
    var code: std.ArrayList(u8) = .empty;
    defer code.deinit(allocator);
    var relocations: std.ArrayList(u32) = .empty;
    defer relocations.deinit(allocator);
    var shell_payload: ?[]u8 = null;
    defer if (shell_payload) |data| allocator.free(data);
    var modules: usize = 0;
    var fragments: usize = 0;
    for (0..file.sections_len) |index| {
        const section: coff.SectionHeader = image.sectionHeader(index);
        if (!std.mem.eql(u8, section.name[0..5], ".tvm0") or section.virtual_size <= section.size_of_raw_data) continue;
        const layout: records.Layout = .{
            .base = image.base(),
            .tail = section.virtual_address + section.size_of_raw_data,
            .end = section.virtual_address + section.virtual_size,
        };
        const tail = try image.slice(layout.tail, layout.end - layout.tail);
        if (std.mem.indexOf(u8, tail, "\xff\x25") != null) continue;
        const embedded = try embeddedPayload(allocator, image, layout);
        defer if (embedded) |payload| allocator.free(payload.data);
        const match = if (embedded) |payload|
            records.ShellRun{ .data = payload.data, .run = payload.run }
        else if (shell_payload) |data|
            records.findShellRun(data, layout) orelse return error.MissingNativeFragments
        else blk: {
            const payload = (try discoverShellData(allocator, io, candidates, layout)) orelse return error.MissingNativeFragments;
            shell_payload = payload.data;
            break :blk payload.match;
        };
        fragments += try installRun(allocator, image, match.data, match.run, section_rva, &code, &relocations);
        modules += 1;
    }
    if (modules == 0) return error.NoNativeFragmentGap;
    const relocation_offset = std.mem.alignForward(usize, code.items.len, 4);
    try code.appendNTimes(allocator, 0, relocation_offset - code.items.len);
    const table = try relocationTable(allocator, image, relocations.items);
    defer allocator.free(table);
    try code.appendSlice(allocator, table);
    image.setDirectory(5, .{
        .rva = std.math.add(u32, section_rva, std.math.cast(u32, relocation_offset) orelse return error.ImageTooLarge) catch return error.ImageTooLarge,
        .size = std.math.cast(u32, table.len) orelse return error.ImageTooLarge,
    });
    return .{
        .bytes = try image.serialize(allocator, .{ .name = ".tpfrag\x00".*, .flags = 0x60000060, .data = code.items }),
        .modules = modules,
        .fragments = fragments,
    };
}
