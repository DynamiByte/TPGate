//! embeddable Shell API and bootstrap

const std = @import("std");
const windows = std.os.windows;
const assert = std.debug.assert;
const log = std.log.scoped(.tpgate);

const interceptor = @import("interceptor.zig");
const restore = @import("restore.zig");

pub const ResolvedImport = @import("restore/imports.zig").ResolvedImport;

var protected_entry: usize = 0;
var self_module: windows.HINSTANCE = undefined;

pub const ShellOptions = struct {
    /// This symbol must be also exported as ordinal 1.
    tp_shell_dummy_export_name: []const u8,
    mode: ?Mode = null,
    restore: restore.Options = .{},
    /// Called right before starting the restoration of application modules.
    ///
    /// If `false` is returned, it's treated as a failure condition
    /// resulting in the process being aborted.
    before_restore_begin: ?fn () bool = null,
    /// Called right before passing the control to the application.
    ///
    /// If `false` is returned, it's treated as a failure condition
    /// resulting in the process being aborted.
    on_restore_complete: ?fn () bool = null,
    /// Called if the executable restoration has failed.
    on_restore_failed: ?fn (RestoreError) void = null,

    pub const Mode = enum { ace, std, tp6 };
};

var not_initialized: std.atomic.Value(bool) = .init(true);

pub const RestoreError = anyerror; // TODO: define proper error sets instead inferring them everywhere.

pub fn Shell(comptime options: ShellOptions) type {
    @export(&dummyTpShellEntry, .{
        .name = options.tp_shell_dummy_export_name,
    });

    return struct {
        pub const InitError = interceptor.ReplaceError ||
            restore.MainModuleError ||
            restore.DisableTlsCallbacksError ||
            error{UnsupportedProtectionFamily};

        pub const InitOptions = struct {
            self_module: windows.HINSTANCE,
        };

        pub fn init(init_options: InitOptions) InitError!void {
            assert(not_initialized.swap(false, .monotonic));
            self_module = init_options.self_module;

            const family = if (options.mode == null) restore.protectionFamily() else .unknown;
            if (options.mode == null) {
                log.info("executable protection family: {s}", .{@tagName(family)});
            }
            try restore.disableTlsCallbacks();
            protected_entry = try restore.protectedEntry();

            const bootstrap_fn_ptr: *const anyopaque = if (options.mode) |mode| switch (mode) {
                .ace => &bootstrapAce,
                .std => &bootstrapStd,
                .tp6 => &bootstrapTp6,
            } else switch (family) {
                .ace => &bootstrapAce,
                .standard => &bootstrapStd,
                .tp6 => &bootstrapTp6,
                .unknown => return error.UnsupportedProtectionFamily,
            };

            try interceptor.replace(protected_entry, bootstrap_fn_ptr);
        }

        fn bootstrapAce() callconv(.winapi) windows.DWORD {
            return bootstrapRegular(.ace);
        }

        fn bootstrapStd() callconv(.winapi) windows.DWORD {
            return bootstrapRegular(.std);
        }

        fn bootstrapRegular(comptime mode: restore.Mode) windows.DWORD {
            if (options.before_restore_begin) |beforeRestore|
                if (!beforeRestore()) return 1;

            const target = restore.apply(
                @ptrCast(self_module),
                protected_entry,
                interceptor.replacement_size,
                mode,
                options.restore,
            ) catch |err| {
                if (options.on_restore_failed) |onFail|
                    onFail(err);
                return 1;
            };

            if (options.on_restore_complete) |onCompletion|
                if (!onCompletion()) return 1;

            const entry: *const fn () callconv(.winapi) windows.DWORD = @ptrFromInt(target);
            return entry();
        }

        fn bootstrapTp6(_: usize, _: usize) callconv(.winapi) windows.DWORD {
            if (options.before_restore_begin) |beforeRestore|
                if (!beforeRestore()) return 1;

            const target = restore.apply(
                @ptrCast(self_module),
                protected_entry,
                interceptor.replacement_size,
                .tp6,
                options.restore,
            ) catch |err| {
                if (options.on_restore_failed) |onFail|
                    onFail(err);
                return 1;
            };
            if (options.on_restore_complete) |onCompletion|
                if (!onCompletion()) return 1;

            const entry: *const fn (usize, usize) callconv(.winapi) windows.DWORD = @ptrFromInt(target);
            return @call(.always_tail, entry, .{ 0, 0 });
        }
    };
}

fn dummyTpShellEntry() callconv(.winapi) windows.BOOL {
    log.info("ordinal 1 called", .{});
    return .TRUE;
}
