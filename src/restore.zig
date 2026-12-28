//! protected PE restore

const std = @import("std");
const coff = std.coff;
const windows = std.os.windows;
const DWORD = windows.DWORD;
const log = @import("log.zig");

const hooks = @import("hooks.zig");
const recipe = @import("protection/recipe.zig");
const protection = @import("protection/mode.zig");
const section_restore = @import("restore/sections.zig");
const protected_code = @import("protection/code.zig");
const code_restore = @import("restore/code.zig");
const import_restore = @import("restore/imports.zig");
const compression = @import("decompression.zig");

const winapi = @import("winapi.zig");
const HMODULE = winapi.HMODULE;

pub const Mode = protection.Mode;

fn rd16(address: usize) u16 {
    return @as(*align(1) const u16, @ptrFromInt(address)).*;
}

fn rd32(address: usize) u32 {
    return @as(*align(1) const u32, @ptrFromInt(address)).*;
}

fn rd64(address: usize) u64 {
    return @as(*align(1) const u64, @ptrFromInt(address)).*;
}

pub const Options = struct {
    blocked_libraries: []const []const u8 = &.{},
    import_override: ?import_restore.ImportOverride = null,
    address_override: ?*const fn (usize) ?usize = null,
    dump: struct {
        text: bool = false,
        sections: bool = false,
        imports: bool = false,
    } = .{},
};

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
        .address_override = options.address_override,
        .tp6 = mode == .tp6,
    });

    const code = protected_code.findProtectedCode(base) orelse return error.ProtectedCodeNotFound;
    log.debug("protected code RVA 0x{x}, size 0x{x}", .{ code.rva, code.virtual_size });
    var tp6_recipe: ?recipe.Decoded = null;
    defer if (tp6_recipe) |*decoded| decoded.deinit(std.heap.page_allocator);
    const original_entry = blk: {
        const code_bytes: [*]const u8 = @ptrFromInt(base + code.rva);
        if (mode == .ace) {
            if (!std.mem.startsWith(u8, code_bytes[0..compression.magic.len], compression.magic))
                return error.AceCodeNotChunked;
            log.debug("decompressing chunked protected code RVA 0x{x}", .{code.rva});
            tp6_recipe = try section_restore.restoreContents(base, mode == .tp6, options.dump.sections, code.rva);
            if (options.dump.text)
                @import("dumps.zig").writeFile("decrypted_text.bin", code_bytes[0..code.virtual_size]);
        } else {
            try code_restore.decryptText(base, code, preserved_address, preserved_size, mode, options.dump.text);
            tp6_recipe = try section_restore.restoreContents(base, mode == .tp6, options.dump.sections, null);
        }
        try import_restore.restoreImports(base, mode, options.dump.imports, options.import_override, tp6_recipe);
        break :blk switch (mode) {
            .ace, .std => protected_code.findOriginalEntry(base, code),
            .tp6 => protected_code.findTp6Entry(base, code),
        } orelse return error.OriginalEntryNotFound;
    };
    log.debug("original entry RVA 0x{x}", .{original_entry});
    if (mode == .tp6) try hooks.prepareFragmentData();
    try hooks.patchLoaded();
    if (mode == .tp6) try section_restore.restoreTp6Headers(base);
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

test {
    _ = @import("restore/code.zig");
    _ = @import("restore/sections.zig");
    _ = @import("protection/code.zig");
    _ = @import("protection/imports.zig");
    _ = @import("protection/tp6_headers.zig");
    _ = @import("protection/recipe.zig");
    _ = @import("protection/decoder.zig");
    _ = @import("protection/mode.zig");
}
