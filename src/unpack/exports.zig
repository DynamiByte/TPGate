//! bundled Windows export names by protected import hash

const std = @import("std");

const data = @embedFile("exports");
const header_size = 8;
const module_size = 20;
const export_size = 12;

fn read(comptime T: type, offset: usize) T {
    return std.mem.readInt(T, data[offset..][0..@sizeOf(T)], .little);
}

const module_count: usize = read(u32, 0);
const export_count: usize = read(u32, 4);
const exports_offset = header_size + module_count * module_size;
const strings_offset = exports_offset + export_count * export_size;

comptime {
    if (data.len < header_size or strings_offset > data.len)
        @compileError("invalid bundled export data");
}

pub const Module = struct {
    name: []const u8,
    first_export: usize,
    export_count: usize,
};

fn nameAt(offset: u32) []const u8 {
    return std.mem.sliceTo(data[strings_offset + offset ..], 0);
}

pub fn module(hash: u64) ?Module {
    var low: usize = 0;
    var high: usize = module_count;
    while (low < high) {
        const middle = low + (high - low) / 2;
        const offset = header_size + middle * module_size;
        const candidate = read(u64, offset);
        if (candidate < hash) {
            low = middle + 1;
        } else if (candidate > hash) {
            high = middle;
        } else return .{
            .name = nameAt(read(u32, offset + 8)),
            .first_export = read(u32, offset + 12),
            .export_count = read(u32, offset + 16),
        };
    }
    return null;
}

pub fn symbol(owner: Module, hash: u64) ?[]const u8 {
    var low = owner.first_export;
    var high = low + owner.export_count;
    while (low < high) {
        const middle = low + (high - low) / 2;
        const offset = exports_offset + middle * export_size;
        const candidate = read(u64, offset);
        if (candidate < hash) {
            low = middle + 1;
        } else if (candidate > hash) {
            high = middle;
        } else return nameAt(read(u32, offset + 8));
    }
    return null;
}
