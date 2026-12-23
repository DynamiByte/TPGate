//! native fragment record decoding and matching

const std = @import("std");

fn rd32(address: usize) u32 {
    return @as(*align(1) const u32, @ptrFromInt(address)).*;
}

pub const Layout = struct { base: usize, tail: u32, end: u32 };
pub const Record = struct {
    thunk: u32,
    slot: u32,
    continuation: u32,
    size: u32,

    pub fn decode(bytes: []const u8) Record {
        const address = @intFromPtr(bytes.ptr);
        return .{
            .thunk = (rd32(address) ^ 0x64d5e500) +% 0x762105df,
            .slot = (rd32(address + 4) ^ 0x53820949) -% 0x26bb8505,
            .continuation = (rd32(address + 8) ^ 0xbf362745) +% 0x43734d1f,
            .size = (rd32(address + 12) ^ 0x9496cc41) +% 0x3e817d55,
        };
    }

    fn matches(self: Record, layout: Layout, remaining: usize) bool {
        if (self.thunk < layout.tail or @as(u64, self.thunk) + 6 > layout.end or
            self.slot < layout.tail or @as(u64, self.slot) + 8 > layout.end or
            self.size == 0 or self.size > remaining) return false;
        if (self.continuation == 0) return true;
        return self.continuation >= 5 and self.continuation < layout.tail;
    }

    fn referencesCall(self: Record, layout: Layout) bool {
        // the continuation skips junk bytes after the call
        for (5..17) |distance| {
            if (self.continuation < distance) break;
            const call_rva = self.continuation - @as(u32, @intCast(distance));
            const call = layout.base + call_rva;
            if (@as(*const u8, @ptrFromInt(call)).* == 0xe8 and
                call_rva +% 5 +% rd32(call + 1) == self.thunk) return true;
        }
        return false;
    }
};

pub const Run = struct { start: usize, end: usize, code_size: usize };

pub fn findRun(data: []const u8, layout: Layout, required_calls: usize) ?Run {
    var start: usize = 0;
    while (start + 16 <= data.len) : (start += 1) {
        var offset = start;
        var code_size: usize = 0;
        var matched_calls: usize = 0;
        while (offset + 16 <= data.len) {
            const item = Record.decode(data[offset..]);
            if (!item.matches(layout, data.len - offset - 16)) break;
            if (item.referencesCall(layout)) matched_calls += 1;
            code_size += item.size + 19;
            offset += 16 + item.size;
        }
        if (matched_calls >= required_calls) return .{ .start = start, .end = offset, .code_size = code_size };
    }
    return null;
}

pub const ShellRun = struct { data: []const u8, run: Run };

pub fn findShellRun(data: []const u8, layout: Layout) ?ShellRun {
    if (data.len < 8 or std.mem.readInt(u32, data[0..4], .little) != 0x9856d69a) return null;
    const count = (std.mem.readInt(u32, data[4..8], .little) ^ 0xeca953dc) +% 0xb6208be5;
    if (count == 0 or count > (data.len - 8) / 8) return null;
    var cursor: usize = 8 + @as(usize, count) * 8;
    for (0..count) |index| {
        const descriptor = 8 + index * 8;
        const length = (std.mem.readInt(u32, data[descriptor + 4 ..][0..4], .little) ^ 0x00670c3d) +% 0x3ca1095a;
        if (length > data.len - cursor) return null;
        const block = data[cursor..][0..length];
        if (findRun(block, layout, 2)) |run| return .{ .data = block, .run = run };
        cursor += length;
    }
    return null;
}

test "fragment run includes call-site junk and unreferenced continuations" {
    var image: [128]u8 = @splat(0);
    image[17] = 0xe8;
    std.mem.writeInt(u32, image[18..22], 80 - 22, .little);
    const layout: Layout = .{ .base = @intFromPtr(&image), .tail = 80, .end = image.len };
    var data: [41]u8 = @splat(0);
    for ([_]Record{
        .{ .thunk = 80, .slot = 100, .continuation = 24, .size = 1 },
        .{ .thunk = 86, .slot = 108, .continuation = 40, .size = 1 },
    }, 0..) |item, index| {
        const start = 7 + index * 17;
        std.mem.writeInt(u32, data[start..][0..4], (item.thunk -% 0x762105df) ^ 0x64d5e500, .little);
        std.mem.writeInt(u32, data[start + 4 ..][0..4], (item.slot +% 0x26bb8505) ^ 0x53820949, .little);
        std.mem.writeInt(u32, data[start + 8 ..][0..4], (item.continuation -% 0x43734d1f) ^ 0xbf362745, .little);
        std.mem.writeInt(u32, data[start + 12 ..][0..4], (item.size -% 0x3e817d55) ^ 0x9496cc41, .little);
        data[start + 16] = 0xc3;
    }
    const run = findRun(&data, layout, 1).?;
    try std.testing.expectEqual(@as(usize, 7), run.start);
    try std.testing.expectEqual(data.len, run.end);
    try std.testing.expectEqual(@as(usize, 40), run.code_size);
    try std.testing.expect(findRun(&data, layout, 2) == null);
    image[35] = 0xe8;
    std.mem.writeInt(u32, image[36..40], 86 - 40, .little);
    const confirmed = findRun(&data, layout, 2).?;
    try std.testing.expectEqual(run.start, confirmed.start);
    var container: [16 + data.len]u8 = @splat(0);
    std.mem.writeInt(u32, container[0..4], 0x9856d69a, .little);
    std.mem.writeInt(u32, container[4..8], (1 -% @as(u32, 0xb6208be5)) ^ 0xeca953dc, .little);
    std.mem.writeInt(u32, container[12..16], (@as(u32, data.len) -% 0x3ca1095a) ^ 0x00670c3d, .little);
    @memcpy(container[16..], &data);
    const shell_run = findShellRun(&container, layout).?;
    try std.testing.expectEqual(run.start, shell_run.run.start);
    image[17] = 0x90;
    try std.testing.expect(findShellRun(&container, layout) == null);
    image[35] = 0x90;
    try std.testing.expectEqual(@as(?Run, null), findRun(&data, layout, 1));
    const item = Record.decode(data[7..]);
    try std.testing.expect(!item.matches(.{ .base = layout.base, .tail = 80, .end = 107 }, 1));
    try std.testing.expect(!item.matches(layout, 0));
}
