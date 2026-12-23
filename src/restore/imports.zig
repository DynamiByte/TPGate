//! protected import reconstruction
const std = @import("std");
const coff = std.coff;
const DWORD = std.os.windows.DWORD;
const log = std.log.scoped(.tpgate);
const winapi = @import("../winapi.zig");
const HMODULE = winapi.HMODULE;
const hooks = @import("../hooks.zig");
const recipe = @import("recipe.zig");
const dumps = @import("../dumps.zig");
const Mode = @import("protection.zig").Mode;

const ProtectedImports = struct {
    section_rva: u32,
    section_size: u32,
    table_end_rva: u32,
    pointer_slots: usize,
    ordinal_slots: usize,
};

const ModuleCache = struct {
    metadata: u64,
    module: HMODULE,
};

const ExportCache = struct {
    module: HMODULE,
    names: std.AutoHashMapUnmanaged(u64, [*:0]const u8) = .empty,
    image_size: u32 = 0,
    names_rva: u32 = 0,
    name_count: usize = 0,
    next_index: usize = 0,
    initialized: bool = false,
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
    return value & winapi.IMPORT_ORDINAL_FLAG != 0 and value & ~winapi.IMPORT_ORDINAL_FLAG <= 0xFFFF;
}

fn isImportRecordPointer(value: u64, section_rva: u32, section_size: u32) bool {
    const section_end = @as(u64, section_rva) + section_size;
    return value >= section_rva and value < section_end;
}

fn importSectionScore(base: usize, section_rva: u32, section_size: u32) usize {
    const slot_count = @min(@as(usize, section_size) / 8, winapi.IMPORT_SCORE_SLOTS);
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

fn findProtectedImports(base: usize) ?ProtectedImports {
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
            if (pointer_slots >= 32 and invalid_run >= winapi.IMPORT_INVALID_RUN_LIMIT) break;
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

// import lookup
fn combinedHashAscii(name: []const u8) u64 {
    var fnv: u32 = 0x811c9dc5;
    var polynomial: u32 = 0;
    for (name) |byte| {
        fnv = fnv *% 0x01000193 ^ byte;
        polynomial = polynomial *% 131 +% byte;
    }
    return @as(u64, fnv) << 32 | polynomial;
}

fn combinedHashWideLower(name: []const u16) ?u64 {
    var fnv: u32 = 0x811c9dc5;
    var polynomial: u32 = 0;
    for (name) |unit| {
        if (unit > 0x7f) return null;
        const byte = std.ascii.toLower(@intCast(unit));
        fnv = fnv *% 0x01000193 ^ byte;
        polynomial = polynomial *% 131 +% byte;
    }
    return @as(u64, fnv) << 32 | polynomial;
}

fn findModuleInDirectory(
    directory: []const u16,
    wanted_hash: u64,
    expected_name_length: usize,
) ?HMODULE {
    var pattern: [4096]u16 = undefined;
    if (directory.len + 3 > pattern.len) return null;
    @memcpy(pattern[0..directory.len], directory);
    pattern[directory.len] = '\\';
    pattern[directory.len + 1] = '*';
    pattern[directory.len + 2] = 0;

    var data: winapi.FindDataW = undefined;
    const search = winapi.FindFirstFileW(@ptrCast(&pattern), &data);
    if (@intFromPtr(search) == 0 or @intFromPtr(search) == winapi.INVALID_HANDLE_VALUE) return null;
    defer _ = winapi.FindClose(search);

    while (true) {
        if (data.attributes & winapi.FILE_ATTRIBUTE_DIRECTORY == 0) {
            const length = std.mem.indexOfScalar(u16, &data.filename, 0) orelse data.filename.len;
            const filename = data.filename[0..length];
            if ((expected_name_length == 0 or length == expected_name_length) and
                combinedHashWideLower(filename) == wanted_hash)
            {
                var full_path: [4096]u16 = undefined;
                if (directory.len + 1 + filename.len + 1 > full_path.len) return null;
                @memcpy(full_path[0..directory.len], directory);
                full_path[directory.len] = '\\';
                @memcpy(full_path[directory.len + 1 ..][0..filename.len], filename);
                full_path[directory.len + 1 + filename.len] = 0;
                return winapi.LoadLibraryW(@ptrCast(&full_path));
            }
        }
        if (winapi.FindNextFileW(search, &data) == .FALSE) break;
    }
    return null;
}

fn namespaceRange(offset: u32, length: usize, namespace_size: u32) bool {
    return offset <= namespace_size and length <= @as(usize, namespace_size - offset);
}

fn loadApiSetHost(namespace: usize, namespace_size: u32, value_offset: u32, value_count: u32) ?HMODULE {
    if (value_count == 0 or value_count > 256 or
        !namespaceRange(value_offset, @as(usize, value_count) * 20, namespace_size)) return null;
    var selected: ?usize = null;
    for (0..value_count) |index| {
        const value = namespace + value_offset + index * 20;
        const alias_length = rd32(value + 8);
        if (selected == null or alias_length == 0) selected = value;
        if (alias_length == 0) break;
    }
    const value = selected orelse return null;
    const host_offset = rd32(value + 12);
    const host_bytes = rd32(value + 16);
    if (host_bytes == 0 or host_bytes & 1 != 0 or
        !namespaceRange(host_offset, host_bytes, namespace_size)) return null;
    const host_length = @as(usize, host_bytes) / 2;
    if (host_length + 1 > 260) return null;
    var host: [260]u16 = undefined;
    const source: [*]const u16 = @ptrFromInt(namespace + host_offset);
    @memcpy(host[0..host_length], source[0..host_length]);
    host[host_length] = 0;
    return winapi.LoadLibraryW(@ptrCast(&host));
}

const ApiSetLookup = struct {
    matched: bool = false,
    module: ?HMODULE = null,
};

fn findApiSetPass(
    namespace: usize,
    namespace_size: u32,
    count: u32,
    entries_offset: u32,
    wanted_hash: u64,
    expected_name_length: usize,
    siblings: bool,
) ApiSetLookup {
    var candidate: [128]u16 = undefined;
    for (0..count) |index| {
        const entry = namespace + entries_offset + index * 24;
        const name_offset = rd32(entry + 4);
        const name_bytes = rd32(entry + 8);
        const value_offset = rd32(entry + 16);
        const value_count = rd32(entry + 20);
        if (name_bytes == 0 or name_bytes & 1 != 0 or
            !namespaceRange(name_offset, name_bytes, namespace_size)) continue;
        const name_length = @as(usize, name_bytes) / 2;
        const dll_length = name_length + 4;
        if (dll_length > candidate.len or
            (expected_name_length != 0 and dll_length != expected_name_length)) continue;
        const name: [*]const u16 = @ptrFromInt(namespace + name_offset);
        @memcpy(candidate[0..name_length], name[0..name_length]);
        candidate[name_length..][0..4].* = .{ '.', 'd', 'l', 'l' };

        if (!siblings) {
            if (combinedHashWideLower(candidate[0..dll_length]) == wanted_hash) {
                return .{
                    .matched = true,
                    .module = loadApiSetHost(namespace, namespace_size, value_offset, value_count),
                };
            }
            continue;
        }

        for (0..name_length) |character_index| {
            const original = candidate[character_index];
            if (original < '0' or original > '9') continue;
            var digit: u16 = '0';
            while (digit <= '9') : (digit += 1) {
                if (digit == original) continue;
                candidate[character_index] = digit;
                if (combinedHashWideLower(candidate[0..dll_length]) == wanted_hash) {
                    return .{
                        .matched = true,
                        .module = loadApiSetHost(namespace, namespace_size, value_offset, value_count),
                    };
                }
            }
            candidate[character_index] = original;
        }
    }
    return .{};
}

fn findApiSetModule(wanted_hash: u64, expected_name_length: usize) ?HMODULE {
    const schema = winapi.LoadLibraryExW(
        std.unicode.utf8ToUtf16LeStringLiteral("apisetschema.dll"),
        null,
        winapi.DONT_RESOLVE_DLL_REFERENCES,
    ) orelse return null;
    defer _ = winapi.FreeLibrary(schema);
    const base = @intFromPtr(schema);
    if (rd16(base) != 0x5a4d) return null;
    const pe = base + rd32(base + 0x3c);
    if (rd32(pe) != 0x00004550) return null;
    const section_count = rd16(pe + 6);
    const sections: [*]align(1) const coff.SectionHeader = @ptrFromInt(pe + 0x18 + rd16(pe + 0x14));
    var namespace: usize = 0;
    var section_size: u32 = 0;
    for (sections[0..section_count]) |section| {
        if (std.mem.eql(u8, section.name[0..7], ".apiset")) {
            namespace = base + section.virtual_address;
            section_size = section.virtual_size;
            break;
        }
    }
    if (namespace == 0 or section_size < 28 or rd32(namespace) < 6) return null;
    const namespace_size = rd32(namespace + 4);
    const count = rd32(namespace + 12);
    const entries_offset = rd32(namespace + 16);
    if (namespace_size > section_size or count == 0 or count > 4096 or
        !namespaceRange(entries_offset, @as(usize, count) * 24, namespace_size)) return null;

    const exact = findApiSetPass(
        namespace,
        namespace_size,
        count,
        entries_offset,
        wanted_hash,
        expected_name_length,
        false,
    );
    if (exact.matched) return exact.module;
    return findApiSetPass(
        namespace,
        namespace_size,
        count,
        entries_offset,
        wanted_hash,
        expected_name_length,
        true,
    ).module;
}

fn findModule(wanted_hash: u64, expected_name_length: usize) ?HMODULE {
    if (findApiSetModule(wanted_hash, expected_name_length)) |module| return module;

    var game_path: [4096]u16 = undefined;
    const game_length = winapi.GetModuleFileNameW(null, &game_path, @intCast(game_path.len));
    if (game_length != 0 and game_length < game_path.len) {
        if (std.mem.lastIndexOfAny(u16, game_path[0..game_length], &.{ '\\', '/' })) |slash| {
            if (findModuleInDirectory(game_path[0..slash], wanted_hash, expected_name_length)) |module| {
                return module;
            }
        }
    }

    var system_path: [4096]u16 = undefined;
    const system_length = winapi.GetSystemDirectoryW(&system_path, @intCast(system_path.len));
    if (system_length != 0 and system_length < system_path.len) {
        if (findModuleInDirectory(system_path[0..system_length], wanted_hash, expected_name_length)) |module| {
            return module;
        }
    }
    return null;
}

fn iosbAssignIdentity(self: ?*anyopaque, other: ?*anyopaque) callconv(.winapi) ?*anyopaque {
    // MSVC's std::_Iosb<int> has no instance state to move.
    _ = other;
    return self;
}

fn rangeInImage(rva: u32, size: usize, image_size: u32) bool {
    return rva < image_size and size <= @as(usize, image_size - rva);
}

const NamedImport = struct {
    name: [*:0]const u8,
    ptr: ?*const anyopaque,
};

fn resolveNamed(cache: *ExportCache, allocator: std.mem.Allocator, wanted_hash: u64) !?NamedImport {
    const module = cache.module;
    if (wanted_hash == combinedHashAscii("LoadLibraryA"))
        return .{ .name = "LoadLibraryA", .ptr = &hooks.loadLibraryA };

    if (wanted_hash == combinedHashAscii("LoadLibraryW")) return .{ .name = "LoadLibraryW", .ptr = &hooks.loadLibraryW };
    if (wanted_hash == combinedHashAscii("LoadLibraryExA")) return .{ .name = "LoadLibraryExA", .ptr = &hooks.loadLibraryExA };
    if (wanted_hash == combinedHashAscii("LoadLibraryExW")) return .{ .name = "LoadLibraryExW", .ptr = &hooks.loadLibraryExW };
    if (wanted_hash == combinedHashAscii("GetProcAddress")) return .{ .name = "GetProcAddress", .ptr = &hooks.getProcAddress };
    if (wanted_hash == combinedHashAscii("FreeLibrary")) return .{ .name = "FreeLibrary", .ptr = &hooks.freeLibrary };
    if (wanted_hash == combinedHashAscii("??4?$_Iosb@H@std@@QEAAAEAV01@$$QEAV01@@Z")) return .{ .name = "??4?$_Iosb@H@std@@QEAAAEAV01@$$QEAV01@@Z", .ptr = &iosbAssignIdentity };
    if (wanted_hash == combinedHashAscii("NtdllDefWindowProc_A")) {
        const user32 = winapi.LoadLibraryW(std.unicode.utf8ToUtf16LeStringLiteral("user32.dll")) orelse return null;
        return .{ .name = "NtdllDefWindowProc_A", .ptr = winapi.GetProcAddress(user32, "DefWindowProcA") };
    }
    if (wanted_hash == combinedHashAscii("NtdllDefWindowProc_W")) {
        const user32 = winapi.LoadLibraryW(std.unicode.utf8ToUtf16LeStringLiteral("user32.dll")) orelse return null;
        return .{ .name = "NtdllDefWindowProc_W", .ptr = winapi.GetProcAddress(user32, "DefWindowProcW") };
    }
    if (wanted_hash == combinedHashAscii("RtlGetCurrentProcessorNumber")) {
        const ntdll = winapi.LoadLibraryW(std.unicode.utf8ToUtf16LeStringLiteral("ntdll.dll")) orelse return null;
        return .{ .name = "RtlGetCurrentProcessorNumber", .ptr = winapi.GetProcAddress(ntdll, "NtGetCurrentProcessorNumber") };
    }

    const name = (try findExportName(cache, allocator, wanted_hash)) orelse return null;
    return .{ .name = name, .ptr = winapi.GetProcAddress(module, name) };
}

fn findExportName(cache: *ExportCache, allocator: std.mem.Allocator, wanted_hash: u64) !?[*:0]const u8 {
    const module = cache.module;
    if (cache.names.get(wanted_hash)) |name| {
        return name;
    }

    const module_base = @intFromPtr(module);
    if (!cache.initialized) {
        cache.initialized = true;
        if (module_base == 0 or rd16(module_base) != 0x5a4d) return null;
        const pe = module_base + rd32(module_base + 0x3c);
        if (rd32(pe) != 0x00004550) return null;
        const optional = pe + 0x18;
        const magic = rd16(optional);
        const export_directory_offset: usize = if (magic == 0x20b) 0x70 else if (magic == 0x10b) 0x60 else return null;
        const image_size = rd32(optional + 0x38);
        const export_rva = rd32(optional + export_directory_offset);
        const export_size = rd32(optional + export_directory_offset + 4);
        if (!rangeInImage(export_rva, @max(@as(usize, export_size), 40), image_size)) return null;

        const exports = module_base + export_rva;
        const name_count = rd32(exports + 24);
        const names_rva = rd32(exports + 32);
        if (name_count > 1 << 20 or
            !rangeInImage(names_rva, @as(usize, name_count) * 4, image_size)) return null;
        cache.image_size = image_size;
        cache.name_count = name_count;
        cache.names_rva = names_rva;
    }

    while (cache.next_index < cache.name_count) {
        const index = cache.next_index;
        cache.next_index += 1;
        const name_rva = rd32(module_base + cache.names_rva + index * 4);
        if (!rangeInImage(name_rva, 1, cache.image_size)) continue;
        const maximum = @min(@as(usize, cache.image_size - name_rva), 4096);
        const bytes: [*]const u8 = @ptrFromInt(module_base + name_rva);
        const length = std.mem.indexOfScalar(u8, bytes[0..maximum], 0) orelse continue;
        const hash = combinedHashAscii(bytes[0..length]);
        const entry = try cache.names.getOrPut(allocator, hash);
        if (!entry.found_existing) entry.value_ptr.* = @ptrCast(bytes);
        if (hash != wanted_hash) continue;
        const name = entry.value_ptr.*;
        return name;
    }
    return null;
}

fn writeImport(base: usize, target_rva: u32, address: usize) !void {
    const target = base + target_rva;
    var old_protect: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(target), @sizeOf(usize), winapi.PAGE_READWRITE, &old_protect) == .FALSE) {
        log.err("import slot 0x{x} protection failed: Win32 {d}", .{ target_rva, winapi.GetLastError() });
        return error.ImportProtectionFailed;
    }
    @as(*align(1) usize, @ptrFromInt(target)).* = address;
    var ignored: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(target), @sizeOf(usize), old_protect, &ignored) == .FALSE) {
        log.warn("import slot 0x{x} protection restore failed: Win32 {d}", .{ target_rva, winapi.GetLastError() });
    }
}

pub fn restoreImports(base: usize, mode: Mode, comptime dump: bool, tp6_recipe: ?recipe.Decoded) !void {
    const allocator = std.heap.page_allocator;
    var decoded = if (tp6_recipe) |prepared| prepared else switch (mode) {
        .ace, .std => blk: {
            const layout = findProtectedImports(base) orelse return error.ImportTableNotFound;
            log.debug("import table RVA 0x{x}, {d} slots", .{ layout.section_rva, layout.pointer_slots + layout.ordinal_slots });
            break :blk recipe.decode(
                allocator,
                base,
                layout.section_rva,
                layout.section_size,
                layout.table_end_rva,
                layout.pointer_slots + layout.ordinal_slots,
            );
        },
        .tp6 => unreachable,
    } catch |err| {
        log.err("import recipe decode failed: {s}", .{@errorName(err)});
        return err;
    };
    defer if (tp6_recipe == null) decoded.deinit(allocator);
    log.debug("restoring {d} imports across {d} modules", .{ decoded.records.len, decoded.module_runs });

    var dump_records: ?[]dumps.Import = null;
    if (dump) {
        dump_records = allocator.alloc(dumps.Import, decoded.records.len) catch blk: {
            log.warn("imports dump allocation failed", .{});
            break :blk null;
        };
    }
    defer if (dump_records) |records| allocator.free(records);
    if (dump_records) |records| {
        for (decoded.records, records) |record, *saved| {
            saved.* = .{
                .module_hash = record.module_hash,
                .slot_rva = record.slot_rva,
                .ordinal = record.ordinal,
                .name_hash = record.name_hash,
            };
        }
    }
    defer if (dump_records) |records| dumps.writeImports(records);

    const cache = try allocator.alloc(ModuleCache, decoded.module_runs);
    defer allocator.free(cache);
    var cache_count: usize = 0;

    const export_cache = try allocator.alloc(ExportCache, decoded.module_runs);
    var export_cache_count: usize = 0;
    defer {
        for (export_cache[0..export_cache_count]) |*entry| entry.names.deinit(allocator);
        allocator.free(export_cache);
    }

    for (decoded.records, 0..) |record, index| {
        const module: HMODULE = module: {
            for (cache[0..cache_count]) |cached| {
                if (cached.metadata == record.metadata) {
                    break :module cached.module;
                }
            } else {
                const encoded_length: u32 = @truncate(record.metadata >> 32);
                const expected_length: usize = if (encoded_length >= 2) encoded_length - 2 else 0;
                var named_module: ?HMODULE = null;
                if (decoded.modules) |modules| {
                    for (modules) |descriptor| {
                        if (descriptor.metadata == record.metadata) {
                            named_module = winapi.LoadLibraryW(@ptrCast(descriptor.name.ptr));
                            break;
                        }
                    }
                }
                const module = named_module orelse findModule(record.module_hash, expected_length) orelse {
                    log.err("import module hash 0x{x} not found for slot 0x{x}", .{ record.module_hash, record.slot_rva });
                    return error.ImportModuleNotFound;
                };
                cache[cache_count] = .{ .metadata = record.metadata, .module = module };
                cache_count += 1;
                break :module module;
            }
        };

        var address: *const anyopaque = undefined;
        if (record.ordinal != 0) {
            address = winapi.GetProcAddress(module, @ptrFromInt(@as(usize, record.ordinal))) orelse {
                log.err("import ordinal {d} missing in module 0x{x} at slot 0x{x}", .{ record.ordinal, record.module_hash, record.slot_rva });
                return error.ImportOrdinalNotFound;
            };
        } else {
            const exports: *ExportCache = exports: {
                for (export_cache[0..export_cache_count]) |*entry| {
                    if (entry.module == module) break :exports entry;
                }
                export_cache[export_cache_count] = .{ .module = module };
                export_cache_count += 1;
                break :exports &export_cache[export_cache_count - 1];
            };
            const named = (try resolveNamed(exports, allocator, record.name_hash)) orelse {
                log.err("import name hash 0x{x} missing in module 0x{x} at slot 0x{x}", .{ record.name_hash, record.module_hash, record.slot_rva });
                return error.ImportNameNotFound;
            };
            if (dump_records) |records| records[index].name = named.name;
            address = named.ptr orelse {
                log.err("import {s} has no address at slot 0x{x}", .{ std.mem.span(named.name), record.slot_rva });
                return error.ImportAddressNotFound;
            };
        }
        try writeImport(base, record.slot_rva, @intFromPtr(address));
        if (dump_records) |records| records[index].address = @intFromPtr(address);
    }
}
