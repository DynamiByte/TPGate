const std = @import("std");
const root = @import("root");
const winapi = @import("winapi.zig");

const DebugWriter = struct {
    buffer: [512]u8 = undefined,
    writer: std.Io.Writer = undefined,

    fn init(self: *DebugWriter) void {
        self.writer = .{ .buffer = self.buffer[0 .. self.buffer.len - 1], .vtable = &.{ .drain = drain } };
    }

    fn drain(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *DebugWriter = @alignCast(@fieldParentPtr("writer", writer));
        self.flush();
        var written: usize = 0;
        for (data[0 .. data.len - 1]) |part| {
            self.output(part);
            written += part.len;
        }
        const last = data[data.len - 1];
        for (0..splat) |_| {
            self.output(last);
            written += last.len;
        }
        return written;
    }

    fn flush(self: *DebugWriter) void {
        if (self.writer.end == 0) return;
        self.buffer[self.writer.end] = 0;
        winapi.OutputDebugStringA(self.buffer[0..self.writer.end :0].ptr);
        self.writer.end = 0;
    }

    fn output(self: *DebugWriter, bytes: []const u8) void {
        var remaining = bytes;
        while (remaining.len != 0) {
            const length = @min(remaining.len, self.buffer.len - 1);
            @memcpy(self.buffer[0..length], remaining[0..length]);
            self.buffer[length] = 0;
            winapi.OutputDebugStringA(self.buffer[0..length :0].ptr);
            remaining = remaining[length..];
        }
    }
};

fn log(comptime level: std.log.Level, comptime format: []const u8, args: anytype) void {
    if (comptime !std.log.logEnabled(level, .tpgate)) return;
    if (comptime @hasDecl(root, "tpgateLog")) {
        root.tpgateLog(level, format, args);
    } else {
        var debug_writer: DebugWriter = .{};
        debug_writer.init();
        debug_writer.writer.print("TPGate " ++ level.asText() ++ ": " ++ format, args) catch {};
        debug_writer.flush();
    }
}

pub fn err(comptime format: []const u8, args: anytype) void {
    log(.err, format, args);
}

pub fn warn(comptime format: []const u8, args: anytype) void {
    log(.warn, format, args);
}

pub fn info(comptime format: []const u8, args: anytype) void {
    log(.info, format, args);
}

pub fn debug(comptime format: []const u8, args: anytype) void {
    log(.debug, format, args);
}
