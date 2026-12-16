//! protected code and entry recovery
const std = @import("std");
const coff = std.coff;
const DWORD = std.os.windows.DWORD;
const log = std.log.scoped(.tpgate);
const winapi = @import("../winapi.zig");
const dumps = @import("../dumps.zig");
const Mode = @import("protection.zig").Mode;

pub const ProtectedCode = struct {
    rva: u32,
    virtual_size: u32,
    raw_size: u32 = 0,
};

const TextKey = struct {
    seed: u64,
    step: u64,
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

fn rangeInImage(rva: u32, size: usize, image_size: u32) bool {
    return rva < image_size and size <= @as(usize, image_size - rva);
}

// protected code
pub fn findProtectedCode(base: usize) ?ProtectedCode {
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

pub fn decryptText(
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
            dumps.writeFile("decrypted_text.bin", bytes[0..code.virtual_size]);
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
        dumps.writeFile("decrypted_text.bin", bytes[0..code.virtual_size]);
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

pub fn findOriginalEntry(base: usize, code: ProtectedCode) ?u32 {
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

pub fn findTp6Entry(base: usize, code: ProtectedCode) ?u32 {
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
