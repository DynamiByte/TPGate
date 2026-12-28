//! standalone DLL entry point

const std = @import("std");
const log = std.log.scoped(.tpgate);
const windows = std.os.windows;

const build_options = @import("build_options");
const tpgate = @import("tpgate");
const console = @import("standalone/console.zig");

pub const std_options: std.Options = .{
    .logFn = logFn,
    .log_level = if (build_options.debug) .debug else .info,
};

const shell = tpgate.Shell(.{
    .tp_shell_dummy_export_name = "TpShellEntry", // see `resources/tpgate.def`
    .restore = .{
        .dump = .{
            .text = build_options.dump_text,
            .imports = build_options.dump_imports,
            .sections = build_options.dump_sections,
        },
        .blocked_libraries = build_options.blocked,
    },
    .before_restore_begin = beforeRestoreBegin,
    .on_restore_failed = onFailure,
    .on_restore_complete = onCompletion,
});

const LogWriter = struct {
    buffer: [512]u8 = undefined,
    writer: std.Io.Writer = undefined,

    fn init(self: *LogWriter) void {
        self.writer = .{ .buffer = self.buffer[0 .. self.buffer.len - 1], .vtable = &.{ .drain = drain } };
    }

    extern "kernel32" fn OutputDebugStringA(message: [*:0]const u8) callconv(.winapi) void;

    fn drain(writer: *std.Io.Writer, data: []const []const u8, splat: usize) std.Io.Writer.Error!usize {
        const self: *LogWriter = @alignCast(@fieldParentPtr("writer", writer));
        if (writer.end != 0) {
            self.buffer[writer.end] = 0;
            OutputDebugStringA(self.buffer[0..writer.end :0].ptr);
            if (comptime build_options.console) console.write(self.buffer[0..writer.end]);
            writer.end = 0;
        }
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

    fn finish(self: *LogWriter) void {
        const length = self.writer.end;
        if (length == 0) {
            if (comptime build_options.console) console.write("\n");
            return;
        }
        self.buffer[length] = 0;
        OutputDebugStringA(self.buffer[0..length :0].ptr);
        if (comptime build_options.console) {
            self.buffer[length] = '\n';
            console.write(self.buffer[0 .. length + 1]);
        }
        self.writer.end = 0;
    }

    fn output(self: *LogWriter, bytes: []const u8) void {
        var remaining = bytes;
        while (remaining.len != 0) {
            const length = @min(remaining.len, self.buffer.len - 1);
            @memcpy(self.buffer[0..length], remaining[0..length]);
            self.buffer[length] = 0;
            OutputDebugStringA(self.buffer[0..length :0].ptr);
            if (comptime build_options.console) console.write(self.buffer[0..length]);
            remaining = remaining[length..];
        }
    }
};

fn logFn(comptime level: std.log.Level, comptime _: @EnumLiteral(), comptime format: []const u8, args: anytype) void {
    var lw: LogWriter = .{};
    lw.init();
    lw.writer.print("TPGate " ++ level.asText() ++ ": " ++ format, args) catch {};
    lw.finish();
}

pub fn tpgateLog(comptime level: std.log.Level, comptime format: []const u8, args: anytype) void {
    logFn(level, .tpgate, format, args);
}

pub export fn DllMain(module: windows.HINSTANCE, reason: windows.DWORD, _: windows.LPVOID) callconv(.winapi) windows.BOOL {
    if (reason == 1) {
        log.info("process attach", .{});

        shell.init(.{ .self_module = module }) catch |err| {
            log.err("shell initialization failed: {t}", .{err});
            return .FALSE;
        };
    }
    return .TRUE;
}

var console_exists: bool = false;

fn beforeRestoreBegin() bool {
    console_exists = if (build_options.console) console.open() else false;
    log.info("entry bootstrap", .{});

    return true;
}

fn onFailure(err: tpgate.RestoreError) void {
    log.err("pre-entry setup failed: {s}", .{@errorName(err)});
    if (build_options.console and console_exists) {
        console.waitAfterFailure();
    }
}

fn onCompletion() bool {
    loadShims() catch |err| switch (err) {
        error.AlreadyReported => {
            if (build_options.console and console_exists) {
                console.waitAfterFailure();
            }

            return false;
        },
    };

    log.info("reconstruction complete", .{});
    return true;
}

extern "kernel32" fn LoadLibraryA(name: [*:0]const u8) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn GetProcAddress(module: *anyopaque, name: [*:0]const u8) callconv(.winapi) ?*anyopaque;
extern "kernel32" fn GetLastError() callconv(.winapi) windows.DWORD;

const ShimInitialize = *const fn () callconv(.winapi) windows.BOOL;

fn loadShims() error{AlreadyReported}!void {
    for (build_options.shims) |path| {
        const module = LoadLibraryA(path) orelse {
            log.err("DLL {s} load failed: Win32 {d}", .{ path, GetLastError() });
            return error.AlreadyReported;
        };
        if (GetProcAddress(module, "TPGateShimInitialize")) |symbol| {
            const initialize: ShimInitialize = @ptrCast(symbol);
            if (initialize() == .FALSE) {
                log.err("DLL {s} initialization failed", .{path});
                return error.AlreadyReported;
            }
            log.info("DLL {s} initialized", .{path});
        }
    }
}
