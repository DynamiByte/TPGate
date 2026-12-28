//! library loader hooks

const std = @import("std");
const windows = std.os.windows;
const HANDLE = windows.HANDLE;
const DWORD = windows.DWORD;
const log = @import("log.zig");

const winapi = @import("winapi.zig");
const HMODULE = winapi.HMODULE;

const fragments = @import("hooks/fragments.zig");

pub fn prepareFragmentData() !void {
    try fragments.prepareShell();
}

fn patchDependencies(module_maybe: ?HMODULE) ?HMODULE {
    const module = module_maybe orelse return null;

    if (module == self or isSystemLoader(module)) return module;
    patchLoaded() catch |err| {
        log.err("loaded module patch failed: {s}", .{@errorName(err)});
        _ = winapi.FreeLibrary(module);
        return null;
    };
    return module;
}

pub fn patchLoaded() !void {
    var stack: [1024]HMODULE = undefined;
    var owned: ?[]HMODULE = null;
    defer if (owned) |buffer| std.heap.page_allocator.free(buffer);
    var modules: []HMODULE = &stack;
    while (true) {
        var needed: DWORD = 0;
        if (winapi.K32EnumProcessModules(windows.GetCurrentProcess(), modules.ptr, @intCast(modules.len * @sizeOf(HMODULE)), &needed) == .FALSE) {
            log.err("module enumeration failed: Win32 {d}", .{winapi.GetLastError()});
            return error.ModuleEnumerationFailed;
        }
        if (needed <= modules.len * @sizeOf(HMODULE)) {
            for (modules[0 .. needed / @sizeOf(HMODULE)]) |loaded| try patch(loaded);
            return;
        }
        const count = (@as(usize, needed) + @sizeOf(HMODULE) - 1) / @sizeOf(HMODULE);
        const larger = try std.heap.page_allocator.alloc(HMODULE, count);
        if (owned) |buffer| std.heap.page_allocator.free(buffer);
        owned = larger;
        modules = larger;
    }
}

var self: HMODULE = undefined; // Populated by `initialize`
var main_base: usize = undefined; // Populated by `initialize`
var blocked_libraries: []const []const u8 = undefined; // Populated by `initialize`
var address_override: ?*const fn (usize) ?usize = null;
var tp6: bool = undefined; // populated by `initialize`

var patch_lock = windows.SRWLOCK_INIT;
const load_names = .{ "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW", "GetProcAddress", "FreeLibrary" };
var original_addresses: [2][load_names.len]usize = undefined;
var loader_modules: [3]?HMODULE = undefined;

pub const Options = struct {
    self: HMODULE,
    base: usize,
    blocked_libraries: []const []const u8,
    address_override: ?*const fn (usize) ?usize,
    tp6: bool,
};

pub fn initialize(options: Options) void {
    self = options.self;
    main_base = options.base;
    blocked_libraries = options.blocked_libraries;
    address_override = options.address_override;
    tp6 = options.tp6;

    loader_modules = @splat(null);
    original_addresses = @splat(@splat(0));
    inline for (.{ "kernel32.dll", "kernelbase.dll", "ntdll.dll" }, 0..) |library, library_index| {
        initializeLoader(library, library_index);
    }
}

fn initializeLoader(comptime library: []const u8, comptime library_index: usize) void {
    const handle = winapi.GetModuleHandleW(std.unicode.utf8ToUtf16LeStringLiteral(library)) orelse {
        log.err("loader module {s} not present", .{library});
        return;
    };
    loader_modules[library_index] = handle;
    if (library_index >= original_addresses.len) return;

    inline for (load_names, 0..) |name, index| {
        original_addresses[library_index][index] =
            if (winapi.GetProcAddress(handle, name)) |address| @intFromPtr(address) else 0;
    }
}

pub fn redirect(address: usize) usize {
    if (address == 0) return 0;
    const replacements = .{ loadLibraryA, loadLibraryW, loadLibraryExA, loadLibraryExW, getProcAddress, freeLibrary };
    inline for (replacements, 0..) |replacement, index| {
        for (original_addresses) |library| {
            if (address == library[index]) return @intFromPtr(&replacement);
        }
    }
    if (address_override) |override| return override(address) orelse address;
    return address;
}

fn isSystemLoader(module: HMODULE) bool {
    return std.mem.indexOfScalar(?HMODULE, &loader_modules, module) != null;
}

// loaded module patching
fn patch(module_maybe: ?HMODULE) !void {
    const module = module_maybe orelse return;
    if (module == self or isSystemLoader(module)) return;
    windows.ntdll.RtlAcquireSRWLockExclusive(&patch_lock);
    defer windows.ntdll.RtlReleaseSRWLockExclusive(&patch_lock);
    const base = @intFromPtr(module);
    const pe = base + @as(*align(1) const u32, @ptrFromInt(base + 0x3c)).*;
    const import_rva = @as(*align(1) const u32, @ptrFromInt(pe + 0x90)).*;
    if (import_rva != 0) {
        var descriptor = base + import_rva;
        while (@as(*align(1) const u32, @ptrFromInt(descriptor + 12)).* != 0) : (descriptor += 20) {
            const thunk_rva = @as(*align(1) const u32, @ptrFromInt(descriptor + 16)).*;
            if (thunk_rva == 0) continue;
            var slot: *align(1) usize = @ptrFromInt(base + thunk_rva);
            while (slot.* != 0) {
                const replacement = redirect(slot.*);
                if (replacement != slot.*) {
                    var old: DWORD = 0;
                    if (winapi.VirtualProtect(slot, @sizeOf(usize), 0x04, &old) == .FALSE) {
                        log.err("hook slot 0x{x} protection failed: Win32 {d}", .{ @intFromPtr(slot), winapi.GetLastError() });
                        return error.HookProtectionFailed;
                    }
                    slot.* = replacement;
                    var ignored: DWORD = 0;
                    if (winapi.VirtualProtect(slot, @sizeOf(usize), old, &ignored) == .FALSE) {
                        log.warn("hook slot 0x{x} protection restore failed: Win32 {d}", .{ @intFromPtr(slot), winapi.GetLastError() });
                    }
                }
                slot = @ptrFromInt(@intFromPtr(slot) + @sizeOf(usize));
            }
        }
    }
    fragments.restore(module, main_base, tp6) catch |err| {
        log.err("native fragment restore failed in module 0x{x}: {s}", .{ base, @errorName(err) });
        return err;
    };
}

fn isBlockedAscii(path: []const u8, names: []const []const u8) bool {
    for (names) |name| {
        if (!std.ascii.endsWithIgnoreCase(path, name)) continue;
        const start = path.len - name.len;
        if (start == 0 or path[start - 1] == '\\' or path[start - 1] == '/') return true;
    }
    return false;
}

fn isBlockedWide(path: []const u16, names: []const []const u8) bool {
    for (names) |name| {
        if (path.len < name.len) continue;
        const start = path.len - name.len;
        if (start != 0 and path[start - 1] != '\\' and path[start - 1] != '/') continue;
        for (path[start..], name) |wide, ascii| {
            if (wide > 0x7f or std.ascii.toLower(@intCast(wide)) != std.ascii.toLower(ascii)) break;
        } else return true;
    }
    return false;
}

test "ACE load matching" {
    const sample: []const []const u8 = &.{"ACE-Base64.dll"};
    try std.testing.expect(isBlockedAscii("ACE-Base64.dll", sample));
    try std.testing.expect(isBlockedAscii("C:\\Game\\AntiCheatExpert\\ace-base64.DLL", sample));
    try std.testing.expect(!isBlockedAscii("not-ACE-Base64.dll", sample));
    try std.testing.expect(!isBlockedAscii("ACE-Base64.dll.old", sample));
    try std.testing.expect(!isBlockedAscii("PerfSight.dll", sample));
    const ace_wide = std.unicode.utf8ToUtf16LeStringLiteral("C:\\Game\\ACE-Base64.dll");
    const perfsight_wide = std.unicode.utf8ToUtf16LeStringLiteral("PerfSight.dll");
    try std.testing.expect(isBlockedWide(ace_wide[0..ace_wide.len], sample));
    try std.testing.expect(!isBlockedWide(perfsight_wide[0..perfsight_wide.len], sample));
}

pub fn loadLibraryA(name: [*:0]const u8) callconv(.winapi) ?HMODULE {
    if (blocked_libraries.len != 0 and isBlockedAscii(std.mem.span(name), blocked_libraries)) return self;
    return patchDependencies(winapi.LoadLibraryA(name));
}

pub fn loadLibraryW(name: [*:0]const u16) callconv(.winapi) ?HMODULE {
    if (blocked_libraries.len != 0 and isBlockedWide(std.mem.span(name), blocked_libraries)) return self;
    return patchDependencies(winapi.LoadLibraryW(name));
}

pub fn loadLibraryExA(name: [*:0]const u8, file: ?HANDLE, flags: DWORD) callconv(.winapi) ?HMODULE {
    if (blocked_libraries.len != 0 and isBlockedAscii(std.mem.span(name), blocked_libraries)) return self;
    return patchDependencies(winapi.LoadLibraryExA(name, file, flags));
}

pub fn loadLibraryExW(name: [*:0]const u16, file: ?HANDLE, flags: DWORD) callconv(.winapi) ?HMODULE {
    if (blocked_libraries.len != 0 and isBlockedWide(std.mem.span(name), blocked_libraries)) return self;
    return patchDependencies(winapi.LoadLibraryExW(name, file, flags));
}

pub fn getProcAddress(module: HMODULE, name: [*:0]const u8) callconv(.winapi) ?*anyopaque {
    if (blocked_libraries.len != 0 and module == self) return null;
    const address = winapi.GetProcAddress(module, name) orelse return null;
    return @ptrFromInt(redirect(@intFromPtr(address)));
}

pub fn freeLibrary(module: HMODULE) callconv(.winapi) windows.BOOL {
    if (blocked_libraries.len != 0 and module == self) return .TRUE;
    return winapi.FreeLibrary(module);
}

test {
    _ = @import("hooks/fragments.zig");
}
