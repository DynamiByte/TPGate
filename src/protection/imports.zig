//! protected import layout detection and name hashing

const std = @import("std");
const coff = std.coff;

const import_ordinal_flag: u64 = @as(u64, 1) << 63;
const import_invalid_run_limit: usize = 64;
const import_score_slots: usize = 2048;

pub const ProtectedImports = struct {
    section_rva: u32,
    section_size: u32,
    table_end_rva: u32,
    pointer_slots: usize,
    ordinal_slots: usize,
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

// protected imports
fn isImportOrdinal(value: u64) bool {
    return value & import_ordinal_flag != 0 and value & ~import_ordinal_flag <= 0xFFFF;
}

fn isImportRecordPointer(value: u64, section_rva: u32, section_size: u32) bool {
    const section_end = @as(u64, section_rva) + section_size;
    return value >= section_rva and value < section_end;
}

fn importSectionScore(base: usize, section_rva: u32, section_size: u32) usize {
    const slot_count = @min(@as(usize, section_size) / 8, import_score_slots);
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

pub fn findProtectedImports(base: usize) ?ProtectedImports {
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
            if (pointer_slots >= 32 and invalid_run >= import_invalid_run_limit) break;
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

pub fn combinedHashAscii(name: []const u8) u64 {
    var fnv: u32 = 0x811c9dc5;
    var polynomial: u32 = 0;
    for (name) |byte| {
        fnv = fnv *% 0x01000193 ^ byte;
        polynomial = polynomial *% 131 +% byte;
    }
    return @as(u64, fnv) << 32 | polynomial;
}

pub fn moduleHashAscii(name: []const u8) u64 {
    var fnv: u32 = 0x811c9dc5;
    var polynomial: u32 = 0;
    for (name) |character| {
        const byte = std.ascii.toLower(character);
        fnv = fnv *% 0x01000193 ^ byte;
        polynomial = polynomial *% 131 +% byte;
    }
    return @as(u64, fnv) << 32 | polynomial;
}
