// protected PE restore

const std = @import("std");
const coff = std.coff;
const windows = std.os.windows;
const BOOL = windows.BOOL;
const DWORD = windows.DWORD;
const HANDLE = windows.HANDLE;
const log = std.log.scoped(.tpgate);

const hooks = @import("hooks.zig");
const recipe = @import("recipe.zig");
const protection = @import("protection.zig");
const tp6_sections = @import("tp6_sections.zig");
const compression = @import("compression.zig");

const winapi = @import("winapi.zig");
const HMODULE = winapi.HMODULE;

const ProtectedCode = struct {
    rva: u32,
    virtual_size: u32,
    raw_size: u32 = 0,
};

const TextKey = struct {
    seed: u64,
    step: u64,
};

const ProtectedImports = struct {
    section_rva: u32,
    section_size: u32,
    table_end_rva: u32,
    pointer_slots: usize,
    ordinal_slots: usize,
};

pub const Mode = enum { ace, std, tp6 };

const ModuleCache = struct {
    metadata: u64,
    module: HMODULE,
};

fn rd16(address: usize) u16 {
    return @as(*align(1) const u16, @ptrFromInt(address)).*;
}

fn rd32(address: usize) u32 {
    return @as(*align(1) const u32, @ptrFromInt(address)).*;
}

fn rd64(address: usize) u64 {
    return @as(*align(1) const u64, @ptrFromInt(address)).*;
}

// protected code
fn findProtectedCode(base: usize) ?ProtectedCode {
    if (rd16(base) != 0x5A4D) return null;
    const pe = base + rd32(base + 0x3C);
    if (rd32(pe) != 0x00004550) return null;
    const section_count = rd16(pe + 6);
    const optional_size = rd16(pe + 0x14);
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + optional_size);
    const optional = pe + 0x18;
    const image_size = rd32(optional + 0x38);
    const exception_rva = rd32(optional + 0x70 + 3 * 8);
    const exception_size = rd32(optional + 0x70 + 3 * 8 + 4);
    if (!rangeInImage(exception_rva, exception_size, image_size)) return null;

    var result: ?ProtectedCode = null;
    var most_functions: usize = 0;
    for (sections[0..section_count]) |section| {
        const virtual_size = section.virtual_size;
        const is_executable_code = section.flags.CNT_CODE and section.flags.MEM_EXECUTE;
        if (!is_executable_code) continue;
        var functions: usize = 0;
        for (0..exception_size / 12) |index| {
            const entry = base + exception_rva + index * 12;
            const begin = rd32(entry);
            const end = rd32(entry + 4);
            if (begin >= section.virtual_address and begin < end and
                @as(u64, end) <= @as(u64, section.virtual_address) + virtual_size) functions += 1;
        }
        if (functions > most_functions) {
            most_functions = functions;
            result = .{
                .rva = section.virtual_address,
                .virtual_size = virtual_size,
                .raw_size = if (@as(u64, section.virtual_address) + section.size_of_raw_data <= image_size)
                    section.size_of_raw_data
                else
                    0,
            };
        }
    }
    return result;
}

fn textKeyFromPadding(base: usize, code: ProtectedCode, padding_rva: u32, byte: u8) ?TextKey {
    const word_index = @as(u64, padding_rva - code.rva) / 8;
    if ((word_index & 511) > 510) return null;

    const padding = @as(u64, byte) * 0x0101010101010101;
    const first = rd64(base + padding_rva) ^ padding;
    const second = rd64(base + padding_rva + 8) ^ padding;
    const step = second -% first;
    return .{
        .seed = first -% (step *% ((word_index & 511) + 4096 * (word_index >> 9))),
        .step = step,
    };
}

test "recover text key across cipher blocks" {
    const seed: u64 = 0x46173b4ae4ee35ce;
    const step: u64 = 0x4f6007dcdf78975a;
    const code_rva: u32 = 16;
    const padding_rva: u32 = code_rva + 512 * 8;
    var image: [padding_rva + 24]u8 = @splat(0);
    for (0..3) |index| {
        const pad = seed +% (step *% (4096 + @as(u64, index)));
        std.mem.writeInt(u64, image[padding_rva + index * 8 ..][0..8], pad ^ 0xcccccccccccccccc, .little);
    }

    const key = textKeyFromPadding(
        @intFromPtr(&image),
        .{ .rva = code_rva, .virtual_size = 512 * 8 + 24 },
        padding_rva,
        0xcc,
    ).?;
    try std.testing.expectEqual(seed, key.seed);
    try std.testing.expectEqual(step, key.step);
}

test "two padding words at the end of a cipher block" {
    const seed: u64 = 0x46173b4ae4ee35ce;
    const step: u64 = 0x4f6007dcdf78975a;
    const padding_rva: u32 = 510 * 8;
    var image: [512 * 8]u8 = @splat(0);
    for (0..2) |index| {
        std.mem.writeInt(u64, image[padding_rva + index * 8 ..][0..8], (seed +% step *% (510 + index)) ^ 0xcccccccccccccccc, .little);
    }
    const key = textKeyFromPadding(@intFromPtr(&image), .{ .rva = 0, .virtual_size = image.len }, padding_rva, 0xcc).?;
    try std.testing.expectEqual(seed, key.seed);
    try std.testing.expectEqual(step, key.step);
}

test "protected code uses unwind coverage and short padding inside gaps" {
    var image: [0x9000]u8 = @splat(0);
    std.mem.writeInt(u16, image[0..2], 0x5a4d, .little);
    std.mem.writeInt(u32, image[0x3c..0x40], 0x80, .little);
    std.mem.writeInt(u32, image[0x80..0x84], 0x4550, .little);
    std.mem.writeInt(u16, image[0x86..0x88], 2, .little);
    std.mem.writeInt(u16, image[0x94..0x96], 0xf0, .little);
    std.mem.writeInt(u32, image[0xd0..0xd4], image.len, .little);
    std.mem.writeInt(u32, image[0x120..0x124], 0x8000, .little);
    std.mem.writeInt(u32, image[0x124..0x128], 36, .little);
    const sections: *align(1) [2]coff.SectionHeader = @ptrCast(image[0x188..][0..80]);
    sections[0].virtual_address = 0x1000;
    sections[0].virtual_size = 0x2000;
    sections[0].flags.CNT_CODE = true;
    sections[0].flags.MEM_EXECUTE = true;
    sections[1].virtual_address = 0x4000;
    sections[1].virtual_size = 0x4000;
    sections[1].flags.CNT_CODE = true;
    sections[1].flags.MEM_EXECUTE = true;
    for ([_][2]u32{ .{ 0x1000, 0x1018 }, .{ 0x1040, 0x1060 }, .{ 0x2030, 0x2040 } }, 0..) |entry, index| {
        std.mem.writeInt(u32, image[0x8000 + index * 12 ..][0..4], entry[0], .little);
        std.mem.writeInt(u32, image[0x8004 + index * 12 ..][0..4], entry[1], .little);
    }
    var random: std.Random.DefaultPrng = .init(0);
    random.random().bytes(image[0x1000..0x3000]);
    @memset(image[0x1028..0x1038], 0xcc);
    @memset(image[0x2018..0x2028], 0xcc);
    const seed: u64 = 0x46173b4ae4ee35ce;
    const step: u64 = 0x4f6007dcdf78975a;
    for (0..0x2000 / 8) |index| {
        const word = image[0x1000 + index * 8 ..][0..8];
        const pad = seed +% step *% ((index & 511) + 4096 * (index >> 9));
        std.mem.writeInt(u64, word, std.mem.readInt(u64, word, .little) ^ pad, .little);
    }
    const code = findProtectedCode(@intFromPtr(&image)).?;
    try std.testing.expectEqual(@as(u32, 0x1000), code.rva);
    const key = (try findTextKey(@intFromPtr(&image), code)).?;
    try std.testing.expectEqual(seed, key.seed);
    try std.testing.expectEqual(step, key.step);
}

test "recover text key from sparse padding" {
    var image: [0x9000]u8 = @splat(0);
    std.mem.writeInt(u16, image[0..2], 0x5a4d, .little);
    std.mem.writeInt(u32, image[0x3c..0x40], 0x80, .little);
    std.mem.writeInt(u32, image[0x80..0x84], 0x4550, .little);
    std.mem.writeInt(u16, image[0x86..0x88], 2, .little);
    std.mem.writeInt(u16, image[0x94..0x96], 0xf0, .little);
    std.mem.writeInt(u32, image[0xd0..0xd4], image.len, .little);
    std.mem.writeInt(u32, image[0x120..0x124], 0x8000, .little);
    std.mem.writeInt(u32, image[0x124..0x128], 36, .little);
    const sections: *align(1) [2]coff.SectionHeader = @ptrCast(image[0x188..][0..80]);
    sections[0].virtual_address = 0x1000;
    sections[0].virtual_size = 0x2000;
    sections[0].flags.CNT_CODE = true;
    sections[0].flags.MEM_EXECUTE = true;
    sections[1].virtual_address = 0x4000;
    sections[1].virtual_size = 0x4000;
    sections[1].flags.CNT_CODE = true;
    sections[1].flags.MEM_EXECUTE = true;
    for ([_][2]u32{ .{ 0x1000, 0x1029 }, .{ 0x1040, 0x1060 }, .{ 0x1f00, 0x1f20 } }, 0..) |entry, index| {
        std.mem.writeInt(u32, image[0x8000 + index * 12 ..][0..4], entry[0], .little);
        std.mem.writeInt(u32, image[0x8004 + index * 12 ..][0..4], entry[1], .little);
    }
    var random: std.Random.DefaultPrng = .init(1);
    random.random().bytes(image[0x1000..0x3000]);
    @memset(image[0x1028..0x1038], 0xcc);
    @memset(image[0x1200..0x1208], 0xcc);
    @memset(image[0x1800..0x1808], 0xcc);
    const seed: u64 = 0x46173b4ae4ee35ce;
    const step: u64 = 0x4f6007dcdf78975a;
    for (0..0x2000 / 8) |index| {
        const word = image[0x1000 + index * 8 ..][0..8];
        const pad = seed +% step *% ((index & 511) + 4096 * (index >> 9));
        std.mem.writeInt(u64, word, std.mem.readInt(u64, word, .little) ^ pad, .little);
    }
    const code = findProtectedCode(@intFromPtr(&image)).?;
    try std.testing.expect((try scanTextKey(@intFromPtr(&image), code, true)) == null);
    const key = (try findTextKey(@intFromPtr(&image), code)).?;
    try std.testing.expectEqual(seed, key.seed);
    try std.testing.expectEqual(step, key.step);
}

fn corroborateSparseTextKey(base: usize, code: ProtectedCode, key: TextKey, candidate_rva: u32, exception_rva: u32, exception_size: u32) bool {
    var previous_end: ?u32 = null;
    var matches: usize = 0;
    for (0..exception_size / 12) |entry_index| {
        const entry = base + exception_rva + entry_index * 12;
        const begin = rd32(entry);
        const end = rd32(entry + 4);
        if (begin < code.rva or begin >= end or
            @as(u64, end) > @as(u64, code.rva) + code.virtual_size) continue;

        if (previous_end) |last_end| {
            var rva = (last_end + 7) & ~@as(u32, 7);
            while (@as(u64, rva) + 8 <= begin) : (rva += 8) {
                if (rva == candidate_rva or rva == candidate_rva + 8) continue;
                const index = @as(u64, rva - code.rva) / 8;
                const pad = key.seed +% key.step *% ((index & 511) + 4096 * (index >> 9));
                const word = rd64(base + rva) ^ pad;
                if (word == 0 or word == 0x9090909090909090 or word == 0xcccccccccccccccc) {
                    matches += 1;
                    if (matches == 2) return true;
                }
            }
        }
        previous_end = end;
    }
    return false;
}

fn scanTextKey(base: usize, code: ProtectedCode, corroborate_word: bool) error{OutOfMemory}!?TextKey {
    const pe = base + rd32(base + 0x3c);
    const optional = pe + 0x18;
    const image_size = rd32(optional + 0x38);
    const exception_rva = rd32(optional + 0x70 + 3 * 8);
    const exception_size = rd32(optional + 0x70 + 3 * 8 + 4);
    if (!rangeInImage(exception_rva, exception_size, image_size)) return null;

    var previous_end: ?u32 = null;
    var candidates: std.AutoHashMap(TextKey, void) = .init(std.heap.page_allocator);
    defer candidates.deinit();
    for (0..exception_size / 12) |index| {
        const entry = base + exception_rva + index * 12;
        const begin = rd32(entry);
        const end = rd32(entry + 4);
        if (begin < code.rva or begin >= end or
            @as(u64, end) > @as(u64, code.rva) + code.virtual_size) continue;

        if (previous_end) |last_end| {
            var padding_rva = if (corroborate_word)
                (last_end + 7) & ~@as(u32, 7)
            else
                last_end & ~@as(u32, 7);
            const sample_size: u32 = if (corroborate_word) 24 else 16;
            while (@as(u64, padding_rva) + sample_size <= begin) : (padding_rva += 8) {
                for ([_]u8{ 0xcc, 0x90, 0 }) |byte| {
                    const key = textKeyFromPadding(base, code, padding_rva, byte) orelse continue;
                    if (corroborate_word) {
                        const pad = @as(u64, byte) * 0x0101010101010101;
                        const first = rd64(base + padding_rva) ^ pad;
                        if (rd64(base + padding_rva + 16) ^ pad != first +% key.step *% 2) continue;
                    }
                    if (!corroborate_word and corroborateSparseTextKey(base, code, key, padding_rva, exception_rva, exception_size)) return key;
                    const candidate = try candidates.getOrPut(key);
                    if (candidate.found_existing) return key;
                }
            }
        }
        previous_end = end;
    }
    return null;
}

const page_cipher_multiplier: u64 = 0x54c81ea2;
const page_cipher_offset: u64 = 0x9468d8b4;

fn scalarKeyFromPadding(base: usize, code: ProtectedCode, first_offset: usize, end_offset: usize) ?TextKey {
    const maximum = @as(usize, code.raw_size);
    var offset = std.mem.alignForward(usize, first_offset, 8);
    while (offset + 16 <= @min(end_offset, maximum)) : (offset += 8) {
        const index = offset / 8;
        if ((index & 511) == 511) continue;
        for ([_]u8{ 0xcc, 0x90, 0 }) |byte| {
            const fill = @as(u64, byte) * 0x0101010101010101;
            const first = rd64(base + code.rva + offset) ^ fill;
            const second = rd64(base + code.rva + offset + 8) ^ fill;
            const step = second -% first;
            if (step % page_cipher_multiplier != 0) continue;
            const scalar = step / page_cipher_multiplier;
            if (scalar == 0 or scalar > std.math.maxInt(u32)) continue;
            const seed = ((scalar +% code.rva) *% page_cipher_multiplier -% page_cipher_offset) *% scalar;
            const position = (index & 511) + 4096 * (index >> 9);
            if (first != seed +% step *% position) continue;
            return .{ .seed = seed, .step = step };
        }
    }
    return null;
}

fn findTextKey(base: usize, code: ProtectedCode) error{OutOfMemory}!?TextKey {
    if (try scanTextKey(base, code, true)) |key| return key;
    if (try scanTextKey(base, code, false)) |key| return key;
    if (code.raw_size <= code.virtual_size) return null;
    return scalarKeyFromPadding(base, code, code.virtual_size, code.raw_size);
}

test "recover page scalar from raw alignment padding beyond virtual code" {
    const code: ProtectedCode = .{ .rva = 0x1000, .virtual_size = 0x1b0, .raw_size = 0x200 };
    const scalar: u64 = 0xee84a23f;
    const seed = ((scalar +% code.rva) *% page_cipher_multiplier -% page_cipher_offset) *% scalar;
    const step = scalar * page_cipher_multiplier;
    var image: [0x1200]u8 = @splat(0);
    var offset: usize = code.virtual_size;
    while (offset + 8 <= code.raw_size) : (offset += 8) {
        const index = offset / 8;
        const position = (index & 511) + 4096 * (index >> 9);
        std.mem.writeInt(u64, image[code.rva + offset ..][0..8], seed +% step *% position, .little);
    }
    const recovered = scalarKeyFromPadding(@intFromPtr(&image), code, code.virtual_size, code.raw_size).?;
    try std.testing.expectEqual(seed, recovered.seed);
    try std.testing.expectEqual(step, recovered.step);
    try std.testing.expect(scalarKeyFromPadding(@intFromPtr(&image), code, 0, code.virtual_size) == null);
}

test "reject raw padding without a consistent page cipher" {
    const code: ProtectedCode = .{ .rva = 0x1000, .virtual_size = 0x1b0, .raw_size = 0x200 };
    var image: [0x1200]u8 = @splat(0);
    var value: u64 = 0x1122334455667788;
    var offset: usize = code.virtual_size;
    while (offset + 8 <= code.raw_size) : (offset += 8) {
        std.mem.writeInt(u64, image[code.rva + offset ..][0..8], value, .little);
        value +%= 0xdeadbeef01020304;
    }
    try std.testing.expect(scalarKeyFromPadding(@intFromPtr(&image), code, code.virtual_size, code.raw_size) == null);
}

fn hasPlainPadding(base: usize, code: ProtectedCode) bool {
    const pe = base + rd32(base + 0x3c);
    const optional = pe + 0x18;
    const image_size = rd32(optional + 0x38);
    const exception_rva = rd32(optional + 0x70 + 3 * 8);
    const exception_size = rd32(optional + 0x70 + 3 * 8 + 4);
    if (!rangeInImage(exception_rva, exception_size, image_size)) return false;

    var previous_end: ?u32 = null;
    var matches: usize = 0;
    for (0..exception_size / 12) |index| {
        const entry = base + exception_rva + index * 12;
        const begin = rd32(entry);
        const end = rd32(entry + 4);
        if (begin < code.rva or begin >= end or
            @as(u64, end) > @as(u64, code.rva) + code.virtual_size) continue;
        if (previous_end) |last_end| {
            var rva = (last_end + 7) & ~@as(u32, 7);
            while (@as(u64, rva) + 8 <= begin) : (rva += 8) {
                const word = rd64(base + rva);
                if (word == 0 or word == 0x9090909090909090 or word == 0xcccccccccccccccc) {
                    matches += 1;
                    if (matches == 16) return true;
                }
            }
        }
        previous_end = end;
    }
    return false;
}

fn decryptText(
    base: usize,
    code: ProtectedCode,
    preserved_address: usize,
    preserved_size: usize,
    mode: Mode,
    comptime dump_contents: bool,
) !void {
    const text = base + code.rva;
    const bytes: [*]u8 = @ptrFromInt(text);
    if (mode == .tp6 and hasPlainPadding(base, code)) {
        log.debug("code RVA 0x{x} already plain", .{code.rva});
        if (comptime dump_contents)
            @import("dumps.zig").writeFile("decrypted_text.bin", bytes[0..code.virtual_size]);
        return;
    }
    const key = (try findTextKey(base, code)) orelse return error.TextKeyNotFound;
    log.debug("decrypting code RVA 0x{x}, size 0x{x}", .{ code.rva, code.virtual_size });
    const e_step = key.step *% 4096;
    var old_protect: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(text), code.virtual_size, winapi.PAGE_EXECUTE_READWRITE, &old_protect) == .FALSE) {
        log.err("text protection failed: Win32 {d}", .{winapi.GetLastError()});
        return error.TextProtectionFailed;
    }

    const full_qwords: usize = code.virtual_size / 8;
    var qword_index: usize = 0;
    var block_pad = key.seed;
    while (qword_index < full_qwords) {
        const block_end = @min(qword_index + 512, full_qwords);
        var pad = block_pad;
        while (qword_index < block_end) : (qword_index += 1) {
            const offset = qword_index * 8;
            const word_address = text + offset;
            if (word_address + 8 <= preserved_address or
                word_address >= preserved_address + preserved_size)
            {
                const word: *align(1) u64 = @ptrCast(bytes + offset);
                word.* ^= pad;
            } else {
                for (0..8) |byte_index| {
                    const address = word_address + byte_index;
                    if (address < preserved_address or address >= preserved_address + preserved_size) {
                        bytes[offset + byte_index] ^= @truncate(pad >> @intCast(byte_index * 8));
                    }
                }
            }
            pad +%= key.step;
        }
        block_pad +%= e_step;
    }

    const remainder: usize = code.virtual_size & 7;
    if (remainder != 0) {
        const b: u64 = full_qwords;
        const pad = key.seed +% (e_step *% (b >> 9)) +% (key.step *% (b & 511));
        var i: usize = 0;
        while (i < remainder) : (i += 1) {
            const offset = full_qwords * 8 + i;
            const address = text + offset;
            if (address < preserved_address or address >= preserved_address + preserved_size) {
                bytes[offset] ^= @truncate(pad >> @intCast(i * 8));
            }
        }
    }

    var ignored: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(text), code.virtual_size, old_protect, &ignored) == .FALSE) {
        log.warn("text protection restore failed: Win32 {d}", .{winapi.GetLastError()});
    }
    if (dump_contents)
        @import("dumps.zig").writeFile("decrypted_text.bin", bytes[0..code.virtual_size]);
}

// compressed sections
fn dumpSection(rva: u32, output: []const u8) void {
    var name_buffer: [32]u8 = undefined;
    const name = std.fmt.bufPrintSentinel(&name_buffer, "section-0x{x}.bin", .{rva}, 0) catch unreachable;
    @import("dumps.zig").writeFile(name, output);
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

fn restoreSections(base: usize, mode: Mode, comptime dump_contents: bool, chunked_code_rva: ?u32) !?recipe.Decoded {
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

    if (mode != .tp6) return null;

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

// protected imports
fn isImportOrdinal(value: u64) bool {
    return value & winapi.IMPORT_ORDINAL_FLAG != 0 and value & ~winapi.IMPORT_ORDINAL_FLAG <= 0xFFFF;
}

fn isImportRecordPointer(value: u64, section_rva: u32, section_size: u32) bool {
    const section_end = @as(u64, section_rva) + section_size;
    return value >= section_rva and value < section_end;
}

fn importSectionScore(base: usize, section_rva: u32, section_size: u32) usize {
    const slot_count = @min(@as(usize, section_size) / 8, winapi.IMPORT_SCORE_SLOTS);
    var score: usize = 0;
    var slot: usize = 0;
    while (slot < slot_count) : (slot += 1) {
        const value = rd64(base + section_rva + slot * 8);
        if (isImportRecordPointer(value, section_rva, section_size) or isImportOrdinal(value)) {
            score += 1;
        }
    }
    return score;
}

fn findProtectedImports(base: usize) ?ProtectedImports {
    const pe = base + rd32(base + 0x3C);
    const image_size = rd32(pe + 0x50);
    const section_count = rd16(pe + 6);
    const optional_size = rd16(pe + 0x14);
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + optional_size);

    var best_rva: u32 = 0;
    var best_size: u32 = 0;
    var best_score: usize = 0;
    for (sections[0..section_count]) |section| {
        const rva = section.virtual_address;
        if (rva >= image_size) continue;
        const virtual_size = section.virtual_size;
        const raw_size = section.size_of_raw_data;
        const declared_size = @max(virtual_size, raw_size);
        const size = @min(declared_size, image_size - rva);
        if (size < 32 * 8) continue;
        const score = importSectionScore(base, rva, size);
        if (score > best_score) {
            best_rva = rva;
            best_size = size;
            best_score = score;
        }
    }
    if (best_score < 32) return null;

    var pointer_slots: usize = 0;
    var ordinal_slots: usize = 0;
    var invalid_run: usize = 0;
    var table_slots: usize = 0;
    const slot_count = @as(usize, best_size) / 8;
    var slot: usize = 0;
    while (slot < slot_count) : (slot += 1) {
        const value = rd64(base + best_rva + slot * 8);
        const is_pointer = isImportRecordPointer(value, best_rva, best_size);
        const is_ordinal = isImportOrdinal(value);
        if (is_pointer) {
            pointer_slots += 1;
        } else if (is_ordinal) {
            ordinal_slots += 1;
        }

        if (is_pointer or is_ordinal) {
            invalid_run = 0;
            table_slots = slot + 1;
        } else {
            invalid_run += 1;
            if (pointer_slots >= 32 and invalid_run >= winapi.IMPORT_INVALID_RUN_LIMIT) break;
        }
    }
    if (pointer_slots < 32) return null;

    return .{
        .section_rva = best_rva,
        .section_size = best_size,
        .table_end_rva = best_rva + @as(u32, @intCast(table_slots * 8)),
        .pointer_slots = pointer_slots,
        .ordinal_slots = ordinal_slots,
    };
}

// import lookup
fn combinedHashAscii(name: []const u8) u64 {
    var fnv: u32 = 0x811c9dc5;
    var polynomial: u32 = 0;
    for (name) |byte| {
        fnv = fnv *% 0x01000193 ^ byte;
        polynomial = polynomial *% 131 +% byte;
    }
    return @as(u64, fnv) << 32 | polynomial;
}

fn combinedHashWideLower(name: []const u16) ?u64 {
    var fnv: u32 = 0x811c9dc5;
    var polynomial: u32 = 0;
    for (name) |unit| {
        if (unit > 0x7f) return null;
        const byte = std.ascii.toLower(@intCast(unit));
        fnv = fnv *% 0x01000193 ^ byte;
        polynomial = polynomial *% 131 +% byte;
    }
    return @as(u64, fnv) << 32 | polynomial;
}

fn findModuleInDirectory(
    directory: []const u16,
    wanted_hash: u64,
    expected_name_length: usize,
) ?HMODULE {
    var pattern: [4096]u16 = undefined;
    if (directory.len + 3 > pattern.len) return null;
    @memcpy(pattern[0..directory.len], directory);
    pattern[directory.len] = '\\';
    pattern[directory.len + 1] = '*';
    pattern[directory.len + 2] = 0;

    var data: winapi.FindDataW = undefined;
    const search = winapi.FindFirstFileW(@ptrCast(&pattern), &data);
    if (@intFromPtr(search) == 0 or @intFromPtr(search) == winapi.INVALID_HANDLE_VALUE) return null;
    defer _ = winapi.FindClose(search);

    while (true) {
        if (data.attributes & winapi.FILE_ATTRIBUTE_DIRECTORY == 0) {
            const length = std.mem.indexOfScalar(u16, &data.filename, 0) orelse data.filename.len;
            const filename = data.filename[0..length];
            if ((expected_name_length == 0 or length == expected_name_length) and
                combinedHashWideLower(filename) == wanted_hash)
            {
                var full_path: [4096]u16 = undefined;
                if (directory.len + 1 + filename.len + 1 > full_path.len) return null;
                @memcpy(full_path[0..directory.len], directory);
                full_path[directory.len] = '\\';
                @memcpy(full_path[directory.len + 1 ..][0..filename.len], filename);
                full_path[directory.len + 1 + filename.len] = 0;
                return winapi.LoadLibraryW(@ptrCast(&full_path));
            }
        }
        if (winapi.FindNextFileW(search, &data) == .FALSE) break;
    }
    return null;
}

fn namespaceRange(offset: u32, length: usize, namespace_size: u32) bool {
    return offset <= namespace_size and length <= @as(usize, namespace_size - offset);
}

fn loadApiSetHost(namespace: usize, namespace_size: u32, value_offset: u32, value_count: u32) ?HMODULE {
    if (value_count == 0 or value_count > 256 or
        !namespaceRange(value_offset, @as(usize, value_count) * 20, namespace_size)) return null;
    var selected: ?usize = null;
    for (0..value_count) |index| {
        const value = namespace + value_offset + index * 20;
        const alias_length = rd32(value + 8);
        if (selected == null or alias_length == 0) selected = value;
        if (alias_length == 0) break;
    }
    const value = selected orelse return null;
    const host_offset = rd32(value + 12);
    const host_bytes = rd32(value + 16);
    if (host_bytes == 0 or host_bytes & 1 != 0 or
        !namespaceRange(host_offset, host_bytes, namespace_size)) return null;
    const host_length = @as(usize, host_bytes) / 2;
    if (host_length + 1 > 260) return null;
    var host: [260]u16 = undefined;
    const source: [*]const u16 = @ptrFromInt(namespace + host_offset);
    @memcpy(host[0..host_length], source[0..host_length]);
    host[host_length] = 0;
    return winapi.LoadLibraryW(@ptrCast(&host));
}

const ApiSetLookup = struct {
    matched: bool = false,
    module: ?HMODULE = null,
};

fn findApiSetPass(
    namespace: usize,
    namespace_size: u32,
    count: u32,
    entries_offset: u32,
    wanted_hash: u64,
    expected_name_length: usize,
    siblings: bool,
) ApiSetLookup {
    var candidate: [128]u16 = undefined;
    for (0..count) |index| {
        const entry = namespace + entries_offset + index * 24;
        const name_offset = rd32(entry + 4);
        const name_bytes = rd32(entry + 8);
        const value_offset = rd32(entry + 16);
        const value_count = rd32(entry + 20);
        if (name_bytes == 0 or name_bytes & 1 != 0 or
            !namespaceRange(name_offset, name_bytes, namespace_size)) continue;
        const name_length = @as(usize, name_bytes) / 2;
        const dll_length = name_length + 4;
        if (dll_length > candidate.len or
            (expected_name_length != 0 and dll_length != expected_name_length)) continue;
        const name: [*]const u16 = @ptrFromInt(namespace + name_offset);
        @memcpy(candidate[0..name_length], name[0..name_length]);
        candidate[name_length..][0..4].* = .{ '.', 'd', 'l', 'l' };

        if (!siblings) {
            if (combinedHashWideLower(candidate[0..dll_length]) == wanted_hash) {
                return .{
                    .matched = true,
                    .module = loadApiSetHost(namespace, namespace_size, value_offset, value_count),
                };
            }
            continue;
        }

        for (0..name_length) |character_index| {
            const original = candidate[character_index];
            if (original < '0' or original > '9') continue;
            var digit: u16 = '0';
            while (digit <= '9') : (digit += 1) {
                if (digit == original) continue;
                candidate[character_index] = digit;
                if (combinedHashWideLower(candidate[0..dll_length]) == wanted_hash) {
                    return .{
                        .matched = true,
                        .module = loadApiSetHost(namespace, namespace_size, value_offset, value_count),
                    };
                }
            }
            candidate[character_index] = original;
        }
    }
    return .{};
}

fn findApiSetModule(wanted_hash: u64, expected_name_length: usize) ?HMODULE {
    const schema = winapi.LoadLibraryExW(
        std.unicode.utf8ToUtf16LeStringLiteral("apisetschema.dll"),
        null,
        winapi.DONT_RESOLVE_DLL_REFERENCES,
    ) orelse return null;
    defer _ = winapi.FreeLibrary(schema);
    const base = @intFromPtr(schema);
    if (rd16(base) != 0x5a4d) return null;
    const pe = base + rd32(base + 0x3c);
    if (rd32(pe) != 0x00004550) return null;
    const section_count = rd16(pe + 6);
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + rd16(pe + 0x14));
    var namespace: usize = 0;
    var section_size: u32 = 0;
    for (sections[0..section_count]) |section| {
        if (std.mem.eql(u8, section.name[0..7], ".apiset")) {
            namespace = base + section.virtual_address;
            section_size = section.virtual_size;
            break;
        }
    }
    if (namespace == 0 or section_size < 28 or rd32(namespace) < 6) return null;
    const namespace_size = rd32(namespace + 4);
    const count = rd32(namespace + 12);
    const entries_offset = rd32(namespace + 16);
    if (namespace_size > section_size or count == 0 or count > 4096 or
        !namespaceRange(entries_offset, @as(usize, count) * 24, namespace_size)) return null;

    const exact = findApiSetPass(
        namespace,
        namespace_size,
        count,
        entries_offset,
        wanted_hash,
        expected_name_length,
        false,
    );
    if (exact.matched) return exact.module;
    return findApiSetPass(
        namespace,
        namespace_size,
        count,
        entries_offset,
        wanted_hash,
        expected_name_length,
        true,
    ).module;
}

fn findModule(wanted_hash: u64, expected_name_length: usize) ?HMODULE {
    if (findApiSetModule(wanted_hash, expected_name_length)) |module| return module;

    var game_path: [4096]u16 = undefined;
    const game_length = winapi.GetModuleFileNameW(null, &game_path, @intCast(game_path.len));
    if (game_length != 0 and game_length < game_path.len) {
        if (std.mem.lastIndexOfAny(u16, game_path[0..game_length], &.{ '\\', '/' })) |slash| {
            if (findModuleInDirectory(game_path[0..slash], wanted_hash, expected_name_length)) |module| {
                return module;
            }
        }
    }

    var system_path: [4096]u16 = undefined;
    const system_length = winapi.GetSystemDirectoryW(&system_path, @intCast(system_path.len));
    if (system_length != 0 and system_length < system_path.len) {
        if (findModuleInDirectory(system_path[0..system_length], wanted_hash, expected_name_length)) |module| {
            return module;
        }
    }
    return null;
}

fn iosbAssignIdentity(self: ?*anyopaque, other: ?*anyopaque) callconv(.winapi) ?*anyopaque {
    // MSVC's std::_Iosb<int> has no instance state to move.
    _ = other;
    return self;
}

fn rangeInImage(rva: u32, size: usize, image_size: u32) bool {
    return rva < image_size and size <= @as(usize, image_size - rva);
}

const NamedImport = struct {
    name: [*:0]const u8,
    ptr: ?*const anyopaque,
};

fn resolveNamed(module: HMODULE, wanted_hash: u64) ?NamedImport {
    if (wanted_hash == combinedHashAscii("LoadLibraryA"))
        return .{ .name = "LoadLibraryA", .ptr = &hooks.loadLibraryA };

    if (wanted_hash == combinedHashAscii("LoadLibraryW")) return .{ .name = "LoadLibraryW", .ptr = &hooks.loadLibraryW };
    if (wanted_hash == combinedHashAscii("LoadLibraryExA")) return .{ .name = "LoadLibraryExA", .ptr = &hooks.loadLibraryExA };
    if (wanted_hash == combinedHashAscii("LoadLibraryExW")) return .{ .name = "LoadLibraryExW", .ptr = &hooks.loadLibraryExW };
    if (wanted_hash == combinedHashAscii("GetProcAddress")) return .{ .name = "GetProcAddress", .ptr = &hooks.getProcAddress };
    if (wanted_hash == combinedHashAscii("FreeLibrary")) return .{ .name = "FreeLibrary", .ptr = &hooks.freeLibrary };
    if (wanted_hash == combinedHashAscii("??4?$_Iosb@H@std@@QEAAAEAV01@$$QEAV01@@Z")) return .{ .name = "??4?$_Iosb@H@std@@QEAAAEAV01@$$QEAV01@@Z", .ptr = &iosbAssignIdentity };
    if (wanted_hash == combinedHashAscii("NtdllDefWindowProc_A")) {
        const user32 = winapi.LoadLibraryW(std.unicode.utf8ToUtf16LeStringLiteral("user32.dll")) orelse return null;
        return .{ .name = "NtdllDefWindowProc_A", .ptr = winapi.GetProcAddress(user32, "DefWindowProcA") };
    }
    if (wanted_hash == combinedHashAscii("NtdllDefWindowProc_W")) {
        const user32 = winapi.LoadLibraryW(std.unicode.utf8ToUtf16LeStringLiteral("user32.dll")) orelse return null;
        return .{ .name = "NtdllDefWindowProc_W", .ptr = winapi.GetProcAddress(user32, "DefWindowProcW") };
    }
    if (wanted_hash == combinedHashAscii("RtlGetCurrentProcessorNumber")) {
        const ntdll = winapi.LoadLibraryW(std.unicode.utf8ToUtf16LeStringLiteral("ntdll.dll")) orelse return null;
        return .{ .name = "RtlGetCurrentProcessorNumber", .ptr = winapi.GetProcAddress(ntdll, "NtGetCurrentProcessorNumber") };
    }

    const module_base = @intFromPtr(module);
    if (module_base == 0 or rd16(module_base) != 0x5a4d) return null;
    const pe = module_base + rd32(module_base + 0x3c);
    if (rd32(pe) != 0x00004550) return null;
    const optional = pe + 0x18;
    const magic = rd16(optional);
    const export_directory_offset: usize = if (magic == 0x20b) 0x70 else if (magic == 0x10b) 0x60 else return null;
    const image_size = rd32(optional + 0x38);
    const export_rva = rd32(optional + export_directory_offset);
    const export_size = rd32(optional + export_directory_offset + 4);
    if (!rangeInImage(export_rva, @max(@as(usize, export_size), 40), image_size)) return null;

    const exports = module_base + export_rva;
    const name_count = rd32(exports + 24);
    const names_rva = rd32(exports + 32);
    if (name_count > 1 << 20 or
        !rangeInImage(names_rva, @as(usize, name_count) * 4, image_size)) return null;
    for (0..name_count) |index| {
        const name_rva = rd32(module_base + names_rva + index * 4);
        if (!rangeInImage(name_rva, 1, image_size)) continue;
        const maximum = @min(@as(usize, image_size - name_rva), 4096);
        const bytes: [*]const u8 = @ptrFromInt(module_base + name_rva);
        const length = std.mem.indexOfScalar(u8, bytes[0..maximum], 0) orelse continue;
        if (combinedHashAscii(bytes[0..length]) != wanted_hash) continue;
        const name: [*:0]const u8 = @ptrCast(bytes);
        return .{ .name = name, .ptr = winapi.GetProcAddress(module, name) };
    }
    return null;
}

fn writeImport(base: usize, target_rva: u32, address: usize) !void {
    const target = base + target_rva;
    var old_protect: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(target), @sizeOf(usize), winapi.PAGE_READWRITE, &old_protect) == .FALSE) {
        log.err("import slot 0x{x} protection failed: Win32 {d}", .{ target_rva, winapi.GetLastError() });
        return error.ImportProtectionFailed;
    }
    @as(*align(1) usize, @ptrFromInt(target)).* = address;
    var ignored: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(target), @sizeOf(usize), old_protect, &ignored) == .FALSE) {
        log.warn("import slot 0x{x} protection restore failed: Win32 {d}", .{ target_rva, winapi.GetLastError() });
    }
}

// entry-point recovery
fn relativeTarget(next_rva: u32, displacement: i32) ?u32 {
    const result = @as(i64, next_rva) + displacement;
    if (result < 0 or result > std.math.maxInt(u32)) return null;
    return @intCast(result);
}

fn isCodeTarget(target: ?u32, code: ProtectedCode) bool {
    const rva = target orelse return false;
    return rva >= code.rva and rva < @as(u64, code.rva) + code.virtual_size;
}

fn findOriginalEntry(base: usize, code: ProtectedCode) ?u32 {
    const bytes: [*]const u8 = @ptrFromInt(base + code.rva);
    if (code.virtual_size < 20) return null;
    var offset = @as(usize, code.virtual_size) - 20;
    while (true) {
        const candidate = bytes[offset..][0..20];
        if (std.mem.eql(u8, candidate[0..5], "\x48\x83\xec\x28\xe8") and
            std.mem.eql(u8, candidate[9..14], "\x48\x83\xc4\x28\xe9") and
            candidate[18] == 0xcc and candidate[19] == 0xcc)
        {
            const candidate_rva = code.rva + @as(u32, @intCast(offset));
            const call_target = relativeTarget(
                candidate_rva + 9,
                std.mem.readInt(i32, candidate[5..9], .little),
            );
            const jump_target = relativeTarget(
                candidate_rva + 18,
                std.mem.readInt(i32, candidate[14..18], .little),
            );
            if (isCodeTarget(call_target, code) and isCodeTarget(jump_target, code)) {
                return candidate_rva;
            }
        }
        if (offset == 0) break;
        offset -= 1;
    }
    return null;
}

test "original entry uses the last valid candidate" {
    const code_rva: u32 = 16;
    const code_size: u32 = 96;
    const target_rva: u32 = code_rva + 40;
    var image: [code_rva + code_size]u8 = @splat(0);
    const code: ProtectedCode = .{ .rva = code_rva, .virtual_size = code_size };

    try std.testing.expectEqual(@as(?u32, null), findOriginalEntry(@intFromPtr(&image), code));

    for ([_]u32{ code_rva, code_rva + code_size - 20 }) |candidate_rva| {
        const candidate = image[candidate_rva..][0..20];
        @memcpy(candidate[0..5], "\x48\x83\xec\x28\xe8");
        std.mem.writeInt(i32, candidate[5..9], @as(i32, @intCast(target_rva)) - @as(i32, @intCast(candidate_rva + 9)), .little);
        @memcpy(candidate[9..14], "\x48\x83\xc4\x28\xe9");
        std.mem.writeInt(i32, candidate[14..18], @as(i32, @intCast(target_rva)) - @as(i32, @intCast(candidate_rva + 18)), .little);
        @memcpy(candidate[18..20], "\xcc\xcc");
    }
    try std.testing.expectEqual(code_rva + code_size - 20, findOriginalEntry(@intFromPtr(&image), code).?);

    const last = image[code_rva + code_size - 20 ..][0..20];
    std.mem.writeInt(i32, last[14..18], @as(i32, @intCast(code_rva + code_size)) - @as(i32, @intCast(code_rva + code_size - 2)), .little);
    try std.testing.expectEqual(code_rva, findOriginalEntry(@intFromPtr(&image), code).?);
}

pub const Options = struct {
    blocked_libraries: []const []const u8,
    dump: struct {
        text: bool,
        sections: bool,
        imports: bool,
    },
};

fn restoreImports(base: usize, mode: Mode, comptime dump: bool, tp6_recipe: ?recipe.Decoded) !void {
    const allocator = std.heap.page_allocator;
    var decoded = if (tp6_recipe) |prepared| prepared else switch (mode) {
        .ace, .std => blk: {
            const layout = findProtectedImports(base) orelse return error.ImportTableNotFound;
            log.debug("import table RVA 0x{x}, {d} slots", .{ layout.section_rva, layout.pointer_slots + layout.ordinal_slots });
            break :blk recipe.decode(
                allocator,
                base,
                layout.section_rva,
                layout.section_size,
                layout.table_end_rva,
                layout.pointer_slots + layout.ordinal_slots,
            );
        },
        .tp6 => unreachable,
    } catch |err| {
        log.err("import recipe decode failed: {s}", .{@errorName(err)});
        return err;
    };
    defer if (tp6_recipe == null) decoded.deinit(allocator);
    log.debug("restoring {d} imports across {d} modules", .{ decoded.records.len, decoded.module_runs });

    var dump_records: ?[]@import("dumps.zig").Import = null;
    if (dump) {
        dump_records = allocator.alloc(@import("dumps.zig").Import, decoded.records.len) catch blk: {
            log.warn("imports dump allocation failed", .{});
            break :blk null;
        };
    }
    defer if (dump_records) |records| allocator.free(records);
    if (dump_records) |records| {
        for (decoded.records, records) |record, *saved| {
            saved.* = .{
                .module_hash = record.module_hash,
                .slot_rva = record.slot_rva,
                .ordinal = record.ordinal,
                .name_hash = record.name_hash,
            };
        }
    }
    defer if (dump_records) |records| @import("dumps.zig").writeImports(records);

    const cache = try allocator.alloc(ModuleCache, decoded.module_runs);
    defer allocator.free(cache);
    var cache_count: usize = 0;

    for (decoded.records, 0..) |record, index| {
        const module: HMODULE = module: {
            for (cache[0..cache_count]) |cached| {
                if (cached.metadata == record.metadata) {
                    break :module cached.module;
                }
            } else {
                const encoded_length: u32 = @truncate(record.metadata >> 32);
                const expected_length: usize = if (encoded_length >= 2) encoded_length - 2 else 0;
                var named_module: ?HMODULE = null;
                if (decoded.modules) |modules| {
                    for (modules) |descriptor| {
                        if (descriptor.metadata == record.metadata) {
                            named_module = winapi.LoadLibraryW(@ptrCast(descriptor.name.ptr));
                            break;
                        }
                    }
                }
                const module = named_module orelse findModule(record.module_hash, expected_length) orelse {
                    log.err("import module hash 0x{x} not found for slot 0x{x}", .{ record.module_hash, record.slot_rva });
                    return error.ImportModuleNotFound;
                };
                cache[cache_count] = .{ .metadata = record.metadata, .module = module };
                cache_count += 1;
                break :module module;
            }
        };

        var address: *const anyopaque = undefined;
        if (record.ordinal != 0) {
            address = winapi.GetProcAddress(module, @ptrFromInt(@as(usize, record.ordinal))) orelse {
                log.err("import ordinal {d} missing in module 0x{x} at slot 0x{x}", .{ record.ordinal, record.module_hash, record.slot_rva });
                return error.ImportOrdinalNotFound;
            };
        } else {
            const named = resolveNamed(module, record.name_hash) orelse {
                log.err("import name hash 0x{x} missing in module 0x{x} at slot 0x{x}", .{ record.name_hash, record.module_hash, record.slot_rva });
                return error.ImportNameNotFound;
            };
            if (dump_records) |records| records[index].name = named.name;
            address = named.ptr orelse {
                log.err("import {s} has no address at slot 0x{x}", .{ std.mem.span(named.name), record.slot_rva });
                return error.ImportAddressNotFound;
            };
        }
        try writeImport(base, record.slot_rva, @intFromPtr(address));
        if (dump_records) |records| records[index].address = @intFromPtr(address);
    }
}

pub fn protectionFamily() protection.Family {
    const base = @intFromPtr(windows.peb().ImageBaseAddress);
    if (base == 0 or rd16(base) != 0x5a4d) return .unknown;
    const pe = base + rd32(base + 0x3c);
    if (rd32(pe) != 0x00004550) return .unknown;
    const section_count = rd16(pe + 6);
    if (section_count == 0 or section_count > 96) return .unknown;
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + rd16(pe + 0x14));
    return protection.inspect(sections[0..section_count]).family();
}

pub fn protectionMode() ?Mode {
    return switch (protectionFamily()) {
        .tp6 => .tp6,
        .ace => .ace,
        .standard => .std,
        .unknown => null,
    };
}

fn findTp6Entry(base: usize, code: ProtectedCode) ?u32 {
    const pe = base + rd32(base + 0x3c);
    const image_size = rd32(pe + 0x50);
    const exception_rva = rd32(pe + 0x18 + 0x70 + 3 * 8);
    const exception_size = rd32(pe + 0x18 + 0x70 + 3 * 8 + 4);
    if (!rangeInImage(exception_rva, exception_size, image_size)) return null;
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + rd16(pe + 0x14));
    var found: ?u32 = null;
    for (sections[0..rd16(pe + 6)]) |section| {
        if (!section.flags.MEM_EXECUTE or section.virtual_address <= code.rva) continue;
        const rva = section.virtual_address;
        if (rva >= image_size) continue;
        const size = @min(section.virtual_size, image_size - rva);
        if (size < 11) continue;
        const bytes: [*]const u8 = @ptrFromInt(base + rva);
        for (0..size - 10) |offset| {
            const candidate = bytes[offset..][0..11];
            if (candidate[0] != 0x40 or candidate[1] != 0x68 or candidate[6] != 0xe8) continue;
            const candidate_rva = rva + @as(u32, @intCast(offset)) + 1;
            const target = relativeTarget(candidate_rva + 10, std.mem.readInt(i32, candidate[7..11], .little)) orelse continue;
            if (target < rva or target >= @as(u64, rva) + size) continue;
            var covered = false;
            for (0..exception_size / 12) |index| {
                const entry = base + exception_rva + index * 12;
                if (candidate_rva >= rd32(entry) and candidate_rva < rd32(entry + 4)) {
                    covered = true;
                    break;
                }
            }
            if (covered) continue;
            if (found != null) return null;
            found = candidate_rva;
        }
    }
    return found;
}

test "tp6 entry is uncovered trampoline" {
    var image: [0x800]u8 = @splat(0);
    const base = @intFromPtr(&image);
    const pe = base + 0x80;
    @as(*align(1) u32, @ptrFromInt(base + 0x3c)).* = 0x80;
    @as(*align(1) u16, @ptrFromInt(pe + 6)).* = 2;
    @as(*align(1) u16, @ptrFromInt(pe + 0x14)).* = 0xf0;
    @as(*align(1) u32, @ptrFromInt(pe + 0x50)).* = image.len;
    @as(*align(1) u32, @ptrFromInt(pe + 0xa0)).* = 0x280;
    @as(*align(1) u32, @ptrFromInt(pe + 0xa4)).* = 12;
    const sections: [*]align(1) coff.SectionHeader = @ptrFromInt(pe + 0x108);
    sections[0].virtual_address = 0x300;
    sections[0].virtual_size = 0x100;
    sections[0].flags.MEM_EXECUTE = true;
    sections[1].virtual_address = 0x500;
    sections[1].virtual_size = 0x200;
    sections[1].flags.MEM_EXECUTE = true;
    for ([_]u32{ 0x520, 0x5a0 }) |rva| {
        image[rva - 1] = 0x40;
        image[rva] = 0x68;
        image[rva + 5] = 0xe8;
        std.mem.writeInt(i32, image[rva + 6 ..][0..4], @as(i32, @intCast(0x600 - rva - 10)), .little);
    }
    std.mem.writeInt(u32, image[0x280..][0..4], 0x5a0, .little);
    std.mem.writeInt(u32, image[0x284..][0..4], 0x5b0, .little);
    const code: ProtectedCode = .{ .rva = 0x300, .virtual_size = 0x100 };
    try std.testing.expectEqual(@as(?u32, 0x520), findTp6Entry(base, code));
    std.mem.writeInt(u32, image[0x280..][0..4], 0x580, .little);
    std.mem.writeInt(u32, image[0x284..][0..4], 0x590, .little);
    try std.testing.expectEqual(@as(?u32, null), findTp6Entry(base, code));
    image[0x51f] = 0;
    image[0x59f] = 0;
    image[0x6f5] = 0x40;
    image[0x6f6] = 0x68;
    image[0x6fb] = 0xe8;
    std.mem.writeInt(i32, image[0x6fc..0x700], -0x100, .little);
    try std.testing.expectEqual(@as(?u32, 0x6f6), findTp6Entry(base, code));
    sections[1].virtual_size = 11;
    image[0x500] = 0x40;
    image[0x501] = 0x68;
    image[0x506] = 0xe8;
    std.mem.writeInt(i32, image[0x507..0x50b], -11, .little);
    try std.testing.expectEqual(@as(?u32, 0x501), findTp6Entry(base, code));
}

pub const MainModuleError = error{InvalidMainModule};

pub fn protectedEntry() MainModuleError!usize {
    const base = @intFromPtr(windows.peb().ImageBaseAddress);
    if (base == 0 or rd16(base) != 0x5A4D) return error.InvalidMainModule;
    const pe = base + rd32(base + 0x3C);
    if (rd32(pe) != 0x00004550) return error.InvalidMainModule;
    const entry_rva = rd32(pe + 0x28);
    return base + entry_rva;
}

pub const DisableTlsCallbacksError = error{TlsProtectionFailed} || MainModuleError;

pub fn disableTlsCallbacks() !void {
    const base = @intFromPtr(windows.peb().ImageBaseAddress);
    if (base == 0 or rd16(base) != 0x5A4D) return error.InvalidMainModule;
    const pe = base + rd32(base + 0x3C);
    if (rd32(pe) != 0x00004550) return error.InvalidMainModule;
    const optional = pe + 0x18;
    const tls_rva = rd32(optional + 112 + 9 * 8);
    if (tls_rva == 0) return;
    const callbacks = rd64(base + tls_rva + 24);
    if (callbacks == 0) return;

    var old_protect: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(callbacks), @sizeOf(usize), winapi.PAGE_READWRITE, &old_protect) == .FALSE) {
        log.err("TLS callback protection failed: Win32 {d}", .{winapi.GetLastError()});
        return error.TlsProtectionFailed;
    }
    @as(*align(1) usize, @ptrFromInt(callbacks)).* = 0;
    var ignored: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(callbacks), @sizeOf(usize), old_protect, &ignored) == .FALSE) {
        log.warn("TLS callback protection restore failed: Win32 {d}", .{winapi.GetLastError()});
    }
}

pub fn apply(
    self_module: HMODULE,
    preserved_address: usize,
    preserved_size: usize,
    mode: Mode,
    comptime options: Options,
) !usize {
    const base = @intFromPtr(windows.peb().ImageBaseAddress);
    if (base == 0) return error.InvalidMainModule;
    logSections(base);

    hooks.initialize(.{
        .self = self_module,
        .base = base,
        .blocked_libraries = options.blocked_libraries,
        .tp6 = mode == .tp6,
    });

    const code = findProtectedCode(base) orelse return error.ProtectedCodeNotFound;
    log.debug("protected code RVA 0x{x}, size 0x{x}", .{ code.rva, code.virtual_size });
    var tp6_recipe: ?recipe.Decoded = null;
    defer if (tp6_recipe) |*decoded| decoded.deinit(std.heap.page_allocator);
    const original_entry = blk: {
        const code_bytes: [*]const u8 = @ptrFromInt(base + code.rva);
        if (mode == .ace) {
            if (!std.mem.startsWith(u8, code_bytes[0..compression.magic.len], compression.magic))
                return error.AceCodeNotChunked;
            log.debug("decompressing chunked protected code RVA 0x{x}", .{code.rva});
            tp6_recipe = try restoreSections(base, mode, options.dump.sections, code.rva);
            if (options.dump.text)
                @import("dumps.zig").writeFile("decrypted_text.bin", code_bytes[0..code.virtual_size]);
        } else {
            try decryptText(base, code, preserved_address, preserved_size, mode, options.dump.text);
            tp6_recipe = try restoreSections(base, mode, options.dump.sections, null);
        }
        try restoreImports(base, mode, options.dump.imports, tp6_recipe);
        break :blk switch (mode) {
            .ace, .std => findOriginalEntry(base, code),
            .tp6 => findTp6Entry(base, code),
        } orelse return error.OriginalEntryNotFound;
    };
    log.debug("original entry RVA 0x{x}", .{original_entry});
    if (mode == .tp6) try hooks.prepareFragmentData();
    try hooks.patchLoaded();
    if (mode == .tp6) try tp6_sections.restore(base);
    return base + original_entry;
}

fn logSections(base: usize) void {
    if (rd16(base) != 0x5a4d) return;
    const pe = base + rd32(base + 0x3c);
    if (rd32(pe) != 0x00004550) return;
    const count = rd16(pe + 6);
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + rd16(pe + 0x14));
    log.debug("executable sections: {d}", .{count});
    for (sections[0..count], 0..) |section, index| {
        log.debug("exe section {d} {s}: RVA 0x{x}, virtual 0x{x}, raw 0x{x}, flags 0x{x}", .{
            index,
            std.mem.sliceTo(section.name[0..], 0),
            section.virtual_address,
            section.virtual_size,
            section.size_of_raw_data,
            @as(u32, @bitCast(section.flags)),
        });
    }
}
