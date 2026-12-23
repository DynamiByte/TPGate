//! PE image parsing, mapping, and serialization

const std = @import("std");
const coff = std.coff;

pub const Error = error{ InvalidPe, UnsupportedPe, ImageTooLarge, OutOfMemory };
pub const Directory = struct { rva: u32, size: u32 };
pub const ExtraSection = struct {
    name: [8]u8,
    flags: u32,
    data: []const u8,
};

pub fn read(comptime T: type, bytes: []const u8, offset: usize) T {
    return std.mem.readInt(T, bytes[offset..][0..@sizeOf(T)], .little);
}

pub fn write(comptime T: type, bytes: []u8, offset: usize, value: T) void {
    std.mem.writeInt(T, bytes[offset..][0..@sizeOf(T)], value, .little);
}

pub fn fits(offset: usize, size: usize, limit: usize) bool {
    return offset <= limit and size <= limit - offset;
}

pub const File = struct {
    bytes: []const u8,
    nt: usize,
    optional: usize,
    sections_offset: usize,
    sections_len: usize,
    image_size: u32,
    image_base: u64,
    headers_size: u32,
    file_alignment: u32,
    section_alignment: u32,

    pub fn parse(bytes: []const u8) Error!File {
        if (bytes.len < 64 or read(u16, bytes, 0) != 0x5a4d) return error.InvalidPe;
        const nt: usize = read(u32, bytes, 0x3c);
        if (!fits(nt, 24, bytes.len) or read(u32, bytes, nt) != 0x4550) return error.InvalidPe;
        if (read(u16, bytes, nt + 4) != 0x8664) return error.UnsupportedPe;
        const optional = nt + 24;
        const optional_size = read(u16, bytes, nt + 20);
        if (optional_size < 0xf0 or !fits(optional, optional_size, bytes.len)) return error.InvalidPe;
        if (read(u16, bytes, optional) != 0x20b) return error.UnsupportedPe;
        const sections_len = read(u16, bytes, nt + 6);
        const headers_size = read(u32, bytes, optional + 60);
        const image_size = read(u32, bytes, optional + 56);
        const file_alignment = read(u32, bytes, optional + 36);
        const section_alignment = read(u32, bytes, optional + 32);
        const sections_offset = optional + optional_size;
        if (sections_len == 0 or sections_len > 96 or
            headers_size == 0 or headers_size > bytes.len or headers_size > image_size or
            !fits(sections_offset, @as(usize, sections_len) * 40, headers_size) or
            !std.math.isPowerOfTwo(file_alignment) or !std.math.isPowerOfTwo(section_alignment) or
            file_alignment < 0x200 or section_alignment < file_alignment or
            image_size % section_alignment != 0 or headers_size % file_alignment != 0 or
            read(u32, bytes, optional + 108) < 16) return error.InvalidPe;

        const file: File = .{
            .bytes = bytes,
            .nt = nt,
            .optional = optional,
            .sections_offset = sections_offset,
            .sections_len = sections_len,
            .image_size = image_size,
            .image_base = read(u64, bytes, optional + 24),
            .headers_size = headers_size,
            .file_alignment = file_alignment,
            .section_alignment = section_alignment,
        };
        for (0..sections_len) |index| {
            const section = file.sectionHeader(index);
            const span = @max(section.virtual_size, section.size_of_raw_data);
            if (section.virtual_address < headers_size or
                section.virtual_address % section_alignment != 0 or
                !fits(section.virtual_address, span, image_size)) return error.InvalidPe;
            if (section.size_of_raw_data != 0 and
                (section.pointer_to_raw_data < headers_size or
                    section.pointer_to_raw_data % file_alignment != 0 or
                    section.size_of_raw_data % file_alignment != 0 or
                    !fits(section.pointer_to_raw_data, section.size_of_raw_data, bytes.len))) return error.InvalidPe;
            for (0..index) |prior_index| {
                const prior = file.sectionHeader(prior_index);
                const prior_span = @max(prior.virtual_size, prior.size_of_raw_data);
                if (span != 0 and prior_span != 0 and
                    section.virtual_address < @as(u64, prior.virtual_address) + prior_span and
                    prior.virtual_address < @as(u64, section.virtual_address) + span) return error.InvalidPe;
            }
        }
        return file;
    }

    pub fn sectionHeader(self: File, index: usize) coff.SectionHeader {
        const offset = self.sections_offset + index * 40;
        const header: *align(1) const coff.SectionHeader = @ptrCast(self.bytes[offset..][0..40]);
        return header.*;
    }

    pub fn directory(self: File, index: usize) Directory {
        return .{
            .rva = read(u32, self.bytes, self.optional + 112 + index * 8),
            .size = read(u32, self.bytes, self.optional + 116 + index * 8),
        };
    }

    pub fn raw(self: File, rva: u32, size: usize) Error![]const u8 {
        if (rva < self.headers_size and fits(rva, size, self.headers_size))
            return self.bytes[rva..][0..size];
        for (0..self.sections_len) |index| {
            const section = self.sectionHeader(index);
            if (rva >= section.virtual_address and
                fits(rva - section.virtual_address, size, section.size_of_raw_data))
            {
                const offset = @as(usize, section.pointer_to_raw_data) + rva - section.virtual_address;
                return self.bytes[offset..][0..size];
            }
        }
        return error.InvalidPe;
    }

    pub fn string(self: File, rva: u32) Error![]const u8 {
        if (rva < self.headers_size) return stringWithin(self.bytes[rva..self.headers_size]);
        for (0..self.sections_len) |index| {
            const section = self.sectionHeader(index);
            if (rva >= section.virtual_address and rva - section.virtual_address < section.size_of_raw_data) {
                const offset = @as(usize, section.pointer_to_raw_data) + rva - section.virtual_address;
                const end = @as(usize, section.pointer_to_raw_data) + section.size_of_raw_data;
                return stringWithin(self.bytes[offset..end]);
            }
        }
        return error.InvalidPe;
    }

    pub fn map(self: File, allocator: std.mem.Allocator) Error!Image {
        const image = try allocator.alloc(u8, self.image_size);
        @memset(image, 0);
        @memcpy(image[0..self.headers_size], self.bytes[0..self.headers_size]);
        for (0..self.sections_len) |index| {
            const section = self.sectionHeader(index);
            if (section.size_of_raw_data == 0) continue;
            @memcpy(
                image[section.virtual_address..][0..section.size_of_raw_data],
                self.bytes[section.pointer_to_raw_data..][0..section.size_of_raw_data],
            );
        }
        return .{ .source = self, .bytes = image };
    }
};

fn stringWithin(bytes: []const u8) Error![]const u8 {
    const limit = @min(bytes.len, 4096);
    const end = std.mem.indexOfScalar(u8, bytes[0..limit], 0) orelse return error.InvalidPe;
    return bytes[0..end];
}

pub const Image = struct {
    source: File,
    bytes: []u8,

    pub fn deinit(self: *Image, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
        self.* = undefined;
    }

    pub fn base(self: Image) usize {
        return @intFromPtr(self.bytes.ptr);
    }

    pub fn sectionHeader(self: Image, index: usize) coff.SectionHeader {
        const offset = self.source.sections_offset + index * 40;
        const header: *align(1) const coff.SectionHeader = @ptrCast(self.bytes[offset..][0..40]);
        return header.*;
    }

    pub fn slice(self: Image, rva: u32, size: usize) Error![]u8 {
        if (!fits(rva, size, self.bytes.len)) return error.InvalidPe;
        return self.bytes[rva..][0..size];
    }

    pub fn string(self: Image, rva: u32) Error![]const u8 {
        if (rva < self.source.headers_size) return stringWithin(self.bytes[rva..self.source.headers_size]);
        for (0..self.source.sections_len) |index| {
            const section = self.source.sectionHeader(index);
            const span = @max(section.virtual_size, section.size_of_raw_data);
            if (rva >= section.virtual_address and rva - section.virtual_address < span) {
                const end = @as(usize, section.virtual_address) + span;
                return stringWithin(self.bytes[rva..end]);
            }
        }
        return error.InvalidPe;
    }

    pub fn setDirectory(self: Image, index: usize, directory: Directory) void {
        write(u32, self.bytes, self.source.optional + 112 + index * 8, directory.rva);
        write(u32, self.bytes, self.source.optional + 116 + index * 8, directory.size);
    }

    pub fn serialize(self: Image, allocator: std.mem.Allocator, extra: ExtraSection) Error![]u8 {
        const file = self.source;
        const data = extra.data;
        if (file.sections_len >= 96 or data.len == 0) return error.InvalidPe;
        const header_end = file.sections_offset + (file.sections_len + 1) * 40;
        const headers_size = std.mem.alignForward(usize, @max(header_end, file.headers_size), file.file_alignment);
        const extra_rva = std.mem.alignForward(usize, file.image_size, file.section_alignment);
        const extra_raw_size = std.mem.alignForward(usize, data.len, file.file_alignment);
        const new_image_size = std.mem.alignForward(usize, extra_rva + data.len, file.section_alignment);
        if (new_image_size > std.math.maxInt(u32)) return error.ImageTooLarge;

        var offsets: [96]u32 = undefined;
        var sizes: [96]u32 = undefined;
        var cursor: usize = headers_size;
        var old_end: usize = file.headers_size;
        for (0..file.sections_len) |index| {
            const before = file.sectionHeader(index);
            const section = self.sectionHeader(index);
            if (section.virtual_address < headers_size) return error.InvalidPe;
            const span = @max(section.virtual_size, section.size_of_raw_data);
            const raw_size = std.mem.alignForward(usize, span, file.file_alignment);
            if (!fits(section.virtual_address, raw_size, self.bytes.len)) return error.InvalidPe;
            offsets[index] = std.math.cast(u32, cursor) orelse return error.ImageTooLarge;
            sizes[index] = std.math.cast(u32, raw_size) orelse return error.ImageTooLarge;
            cursor += raw_size;
            old_end = @max(old_end, @as(usize, before.pointer_to_raw_data) + before.size_of_raw_data);
        }
        const data_offset = cursor;
        cursor += extra_raw_size;
        const overlay_offset = cursor;
        const certificate = file.directory(4);
        const cert_begin: usize = if (certificate.size == 0) file.bytes.len else certificate.rva;
        const cert_end = cert_begin + certificate.size;
        if (cert_begin < old_end or cert_end > file.bytes.len) return error.InvalidPe;
        cursor += cert_begin - old_end + file.bytes.len - cert_end;
        if (cursor > std.math.maxInt(u32)) return error.ImageTooLarge;

        const output = try allocator.alloc(u8, cursor);
        errdefer allocator.free(output);
        @memset(output, 0);
        @memcpy(output[0..file.headers_size], self.bytes[0..file.headers_size]);
        for (0..file.sections_len) |index| {
            const section = self.sectionHeader(index);
            const count = sizes[index];
            if (count != 0) @memcpy(output[offsets[index]..][0..count], self.bytes[section.virtual_address..][0..count]);
            const at = file.sections_offset + index * 40;
            write(u32, output, at + 16, count);
            write(u32, output, at + 20, offsets[index]);
        }
        @memcpy(output[data_offset..][0..data.len], data);
        @memcpy(output[overlay_offset..][0 .. cert_begin - old_end], file.bytes[old_end..cert_begin]);
        @memcpy(output[overlay_offset + cert_begin - old_end ..], file.bytes[cert_end..]);

        const at = file.sections_offset + file.sections_len * 40;
        @memcpy(output[at..][0..8], &extra.name);
        write(u32, output, at + 8, std.math.cast(u32, data.len) orelse return error.ImageTooLarge);
        write(u32, output, at + 12, @intCast(extra_rva));
        write(u32, output, at + 16, @intCast(extra_raw_size));
        write(u32, output, at + 20, @intCast(data_offset));
        write(u32, output, at + 36, extra.flags);
        write(u16, output, file.nt + 6, @intCast(file.sections_len + 1));
        write(u32, output, file.optional + 56, @intCast(new_image_size));
        write(u32, output, file.optional + 60, @intCast(headers_size));
        write(u64, output, file.optional + 112 + 4 * 8, 0);
        write(u64, output, file.optional + 112 + 11 * 8, 0);
        const symbols = read(u32, file.bytes, file.nt + 12);
        if (symbols != 0) {
            const relocated = if (symbols >= old_end and symbols < cert_begin)
                overlay_offset + symbols - old_end
            else if (symbols >= cert_end and symbols < file.bytes.len)
                overlay_offset + cert_begin - old_end + symbols - cert_end
            else
                return error.InvalidPe;
            write(u32, output, file.nt + 12, std.math.cast(u32, relocated) orelse return error.ImageTooLarge);
        }

        var code_size: u64 = 0;
        var data_size: u64 = if (extra.flags & 0x40 != 0) extra_raw_size else 0;
        var bss_size: u64 = 0;
        if (extra.flags & 0x20 != 0) code_size += extra_raw_size;
        for (0..file.sections_len) |index| {
            const section = self.sectionHeader(index);
            if (section.flags.CNT_CODE) code_size += sizes[index];
            if (section.flags.CNT_INITIALIZED_DATA) data_size += sizes[index];
            if (section.flags.CNT_UNINITIALIZED_DATA) bss_size += section.virtual_size;
        }
        write(u32, output, file.optional + 4, std.math.cast(u32, code_size) orelse return error.ImageTooLarge);
        write(u32, output, file.optional + 8, std.math.cast(u32, data_size) orelse return error.ImageTooLarge);
        write(u32, output, file.optional + 12, std.math.cast(u32, bss_size) orelse return error.ImageTooLarge);

        const debug = file.directory(6);
        if (debug.size != 0) {
            if (debug.size % 28 != 0) return error.InvalidPe;
            for (0..debug.size / 28) |index| {
                const rva = std.math.add(u32, debug.rva, @as(u32, @intCast(index * 28))) catch return error.InvalidPe;
                const entry = try self.slice(rva, 28);
                const payload_rva = read(u32, entry, 20);
                const payload_size = read(u32, entry, 16);
                const pointer = if (payload_rva == 0 or payload_size == 0) 0 else try outputOffset(self, &offsets, &sizes, payload_rva, payload_size, headers_size);
                const entry_offset = try outputOffset(self, &offsets, &sizes, rva, 28, headers_size);
                write(u32, output, entry_offset + 24, @intCast(pointer));
            }
        }
        write(u32, output, file.optional + 64, 0);
        write(u32, output, file.optional + 64, checksum(output, file.optional + 64));
        _ = try File.parse(output);
        return output;
    }
};

fn outputOffset(image: Image, offsets: []const u32, sizes: []const u32, rva: u32, size: usize, headers_size: usize) Error!usize {
    if (rva < image.source.headers_size and fits(rva, size, headers_size)) return rva;
    for (0..image.source.sections_len) |index| {
        const section = image.sectionHeader(index);
        if (rva >= section.virtual_address and fits(rva - section.virtual_address, size, sizes[index]))
            return @as(usize, offsets[index]) + rva - section.virtual_address;
    }
    return error.InvalidPe;
}

pub fn checksum(bytes: []const u8, checksum_at: usize) u32 {
    var sum: u64 = 0;
    var index: usize = 0;
    while (index < bytes.len) : (index += 2) {
        if (index >= checksum_at and index < checksum_at + 4) continue;
        const word: u16 = bytes[index] | (if (index + 1 < bytes.len) @as(u16, bytes[index + 1]) << 8 else 0);
        sum += word;
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    return @intCast((sum & 0xffff) + bytes.len);
}

test "reject section outside mapped image" {
    var bytes: [0x400]u8 = @splat(0);
    write(u16, &bytes, 0, 0x5a4d);
    write(u32, &bytes, 0x3c, 0x80);
    write(u32, &bytes, 0x80, 0x4550);
    write(u16, &bytes, 0x84, 0x8664);
    write(u16, &bytes, 0x86, 1);
    write(u16, &bytes, 0x94, 0xf0);
    write(u16, &bytes, 0x98, 0x20b);
    write(u32, &bytes, 0x98 + 32, 0x1000);
    write(u32, &bytes, 0x98 + 36, 0x200);
    write(u32, &bytes, 0x98 + 56, 0x2000);
    write(u32, &bytes, 0x98 + 60, 0x200);
    write(u32, &bytes, 0x98 + 108, 16);
    write(u32, &bytes, 0x188 + 8, 0x1000);
    write(u32, &bytes, 0x188 + 12, 0x2000);
    write(u32, &bytes, 0x188 + 16, 0x200);
    write(u32, &bytes, 0x188 + 20, 0x200);
    try std.testing.expectError(error.InvalidPe, File.parse(&bytes));
}
