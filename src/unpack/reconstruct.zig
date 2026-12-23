//! reconstruction of protected code, sections, imports, and entry point

const std = @import("std");
const coff = std.coff;
const pe = @import("pe.zig");
const imports = @import("imports.zig");
const compression = @import("../decompression.zig");
const protection = @import("../protection/mode.zig");
const protected_code = @import("../protection/code.zig");
const tp6_headers = @import("../protection/tp6_headers.zig");
const protected_imports = @import("../protection/imports.zig");
const recipe = @import("../protection/recipe.zig");

pub const Report = struct {
    mode: protection.Mode,
    original_entry: u32,
    code_size: u32,
    sections: usize,
    imports: usize,
    callbacks_removed: usize,
};

pub const Result = struct {
    bytes: []u8,
    report: Report,

    pub fn deinit(self: *Result, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        self.* = undefined;
    }
};

pub fn hasMainProtection(file: pe.File) bool {
    for (0..file.sections_len) |index| {
        const name = std.mem.sliceTo(&file.sectionHeader(index).name, 0);
        if (std.mem.eql(u8, name, ".ace") or std.mem.eql(u8, name, ".std") or
            (std.mem.startsWith(u8, name, ".tp6") and !std.mem.eql(u8, name, ".tp6d"))) return true;
    }
    return false;
}

fn detectMode(file: pe.File) !protection.Mode {
    const sections: [*]align(1) const coff.SectionHeader = @ptrCast(file.bytes[file.sections_offset..].ptr);
    return switch (protection.inspect(sections[0..file.sections_len]).family()) {
        .ace => .ace,
        .standard => .std,
        .tp6 => .tp6,
        .unknown => error.UnsupportedProtectionFamily,
    };
}

fn decrypt(bytes: []u8, key: protected_code.TextKey) void {
    for (0..bytes.len / 8) |index| {
        const position = (index & 511) + 4096 * (index >> 9);
        const mask = key.seed +% key.step *% @as(u64, position);
        pe.write(u64, bytes, index * 8, pe.read(u64, bytes, index * 8) ^ mask);
    }
    const full = bytes.len / 8;
    const position = (full & 511) + 4096 * (full >> 9);
    const mask = key.seed +% key.step *% @as(u64, position);
    for (bytes[full * 8 ..], 0..) |*byte, index|
        byte.* ^= @truncate(mask >> @as(u6, @intCast(index * 8)));
}

fn restoreCompressed(allocator: std.mem.Allocator, image: pe.Image, mode: protection.Mode, code_rva: u32) !usize {
    const file = image.source;
    var count: usize = 0;
    for (0..file.sections_len) |index| {
        const section = image.sectionHeader(index);
        if (section.size_of_raw_data < compression.header_size) continue;
        const source = try image.slice(section.virtual_address, section.size_of_raw_data);
        if (!std.mem.startsWith(u8, source, compression.magic)) continue;
        const limit = std.mem.alignForward(usize, section.virtual_size, file.file_alignment);
        const output = if (mode == .ace and section.virtual_address == code_rva)
            try compression.decodeChunks(allocator, source, limit)
        else
            try compression.decode(allocator, source, limit);
        defer allocator.free(output);
        const size = @max(output.len, section.virtual_size);
        const destination = try image.slice(section.virtual_address, size);
        @memcpy(destination[0..output.len], output);
        @memset(destination[output.len..], 0);
        count += 1;
    }
    return count;
}

fn restoreEmbedded(allocator: std.mem.Allocator, image: pe.Image, decoded: recipe.Decoded) !usize {
    const file = image.source;
    const packed_entry = pe.read(u32, image.bytes, file.optional + 16);
    var entry_section: ?coff.SectionHeader = null;
    for (0..file.sections_len) |index| {
        const section = image.sectionHeader(index);
        if (packed_entry >= section.virtual_address and packed_entry - section.virtual_address < section.virtual_size) {
            entry_section = section;
            break;
        }
    }
    const entry = entry_section orelse return error.EntrySectionNotFound;
    const payload = try image.slice(entry.virtual_address, entry.virtual_size);
    var count: usize = 0;
    for (0..file.sections_len) |index| {
        const section = image.sectionHeader(index);
        if (section.size_of_raw_data != 0 or section.virtual_size == 0 or
            !std.mem.startsWith(u8, &section.name, ".tp6")) continue;
        const size = std.mem.alignForward(usize, section.virtual_size, file.file_alignment);
        var found = false;
        var cursor: usize = 0;
        while (std.mem.indexOfPos(u8, payload, cursor, compression.magic)) |offset| {
            cursor = offset + 1;
            if (decoded.wrapper_rva == entry.virtual_address + @as(u32, @intCast(offset))) continue;
            if (compression.outputSize(payload[offset..]) != size) continue;
            const bytes = compression.decode(allocator, payload[offset..], size) catch |err| {
                if (err == error.OutOfMemory) return err;
                continue;
            };
            defer allocator.free(bytes);
            if (found) return error.AmbiguousSectionPayload;
            @memcpy(try image.slice(section.virtual_address, size), bytes);
            found = true;
        }
        if (!found) return error.SectionPayloadNotFound;
        count += 1;
    }
    return count;
}

fn executableSection(image: pe.Image, rva: u32) bool {
    for (0..image.source.sections_len) |index| {
        const section = image.sectionHeader(index);
        if (section.flags.MEM_EXECUTE and rva >= section.virtual_address and
            rva - section.virtual_address < section.virtual_size) return true;
    }
    return false;
}

fn removePackerCallbacks(image: pe.Image, packed_entry: u32) !usize {
    const file = image.source;
    const tls = file.directory(9);
    if (tls.rva == 0) return 0;
    if (tls.size < 40) return error.InvalidTls;
    const callbacks_va = pe.read(u64, try image.slice(tls.rva + 24, 8), 0);
    if (callbacks_va == 0) return 0;
    if (callbacks_va < file.image_base or callbacks_va - file.image_base >= file.image_size) return error.InvalidTls;
    const callbacks_rva: u32 = @intCast(callbacks_va - file.image_base);
    var packer: ?coff.SectionHeader = null;
    for (0..file.sections_len) |index| {
        const section = image.sectionHeader(index);
        if (packed_entry >= section.virtual_address and packed_entry - section.virtual_address < section.virtual_size) {
            packer = section;
            break;
        }
    }
    const entry_section = packer orelse return error.EntrySectionNotFound;
    var retained: usize = 0;
    var removed: usize = 0;
    for (0..256) |index| {
        const callback_rva = std.math.add(u32, callbacks_rva, @as(u32, @intCast(index * 8))) catch return error.InvalidTls;
        const callback = pe.read(u64, try image.slice(callback_rva, 8), 0);
        if (callback == 0) {
            pe.write(u64, try image.slice(callbacks_rva + @as(u32, @intCast(retained * 8)), 8), 0, 0);
            return removed;
        }
        if (callback < file.image_base or callback - file.image_base >= file.image_size) return error.InvalidTls;
        const rva: u32 = @intCast(callback - file.image_base);
        if (rva >= entry_section.virtual_address and rva - entry_section.virtual_address < entry_section.virtual_size) {
            removed += 1;
            continue;
        }
        if (!executableSection(image, rva)) return error.InvalidTls;
        pe.write(u64, try image.slice(callbacks_rva + @as(u32, @intCast(retained * 8)), 8), 0, callback);
        retained += 1;
    }
    return error.InvalidTls;
}

pub fn run(allocator: std.mem.Allocator, input: []const u8, catalogs: *imports.CatalogCache, target_dir: []const u8) !Result {
    const file = try pe.File.parse(input);
    var image = try file.map(allocator);
    defer image.deinit(allocator);
    const mode = try detectMode(file);
    const packed_entry = pe.read(u32, image.bytes, file.optional + 16);
    const code = protected_code.findProtectedCode(image.base()) orelse return error.ProtectedCodeNotFound;
    var decrypted: u32 = 0;
    if (mode != .ace and !(mode == .tp6 and protected_code.hasPlainPadding(image.base(), code))) {
        const key = (try protected_code.findTextKey(image.base(), code)) orelse return error.TextKeyNotFound;
        decrypt(try image.slice(code.rva, code.virtual_size), key);
        decrypted = code.virtual_size;
    }
    var sections = try restoreCompressed(allocator, image, mode, code.rva);

    var decoded = if (mode == .tp6)
        try recipe.decodeFromEmbeddedTable(allocator, image.base())
    else blk: {
        const layout = protected_imports.findProtectedImports(image.base()) orelse return error.ImportTableNotFound;
        break :blk try recipe.decode(allocator, image.base(), layout.section_rva, layout.section_size, layout.table_end_rva, layout.pointer_slots + layout.ordinal_slots);
    };
    defer decoded.deinit(allocator);
    if (mode == .tp6) sections += try restoreEmbedded(allocator, image, decoded);

    const original_entry = (if (mode == .tp6)
        protected_code.findTp6Entry(image.base(), code)
    else
        protected_code.findOriginalEntry(image.base(), code)) orelse return error.OriginalEntryNotFound;
    if (!executableSection(image, original_entry)) return error.OriginalEntryNotFound;

    const catalog = try catalogs.get(target_dir);
    var found: std.ArrayList(imports.Import) = .empty;
    defer found.deinit(allocator);
    for (decoded.records) |record| try found.append(allocator, try catalog.resolve(record));
    try imports.appendExisting(allocator, image, &found);
    const removed = try removePackerCallbacks(image, packed_entry);
    if (mode == .tp6) {
        const headers = try tp6_headers.collectTp6Headers(image.base());
        const output: [*]u8 = @ptrFromInt(headers.sections_address);
        for (headers.records[0..headers.entry_index], 0..) |record, index|
            @memcpy(output[index * 40 ..][0..40], &(record orelse unreachable));
    }

    const table_rva = std.mem.alignForward(u32, file.image_size, file.section_alignment);
    var table = try imports.buildTable(allocator, image, found.items, table_rva);
    defer table.deinit(allocator);
    image.setDirectory(1, .{ .rva = table_rva, .size = table.directory_size });
    image.setDirectory(11, .{ .rva = 0, .size = 0 });
    image.setDirectory(12, .{ .rva = table.iat_rva, .size = table.iat_size });
    pe.write(u32, image.bytes, file.optional + 16, original_entry);
    return .{
        .bytes = try image.serialize(allocator, .{ .name = ".tpgate\x00".*, .flags = 0x40000040, .data = table.bytes }),
        .report = .{
            .mode = mode,
            .original_entry = original_entry,
            .code_size = decrypted,
            .sections = sections,
            .imports = found.items.len,
            .callbacks_removed = removed,
        },
    };
}
