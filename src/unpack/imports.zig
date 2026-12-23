//! import lookup in DLLs and PE table construction

const std = @import("std");
const pe = @import("pe.zig");
const recipe = @import("../protection/recipe.zig");
const protected_imports = @import("../protection/imports.zig");
const bundled_exports = @import("exports.zig");
const moduleHash = protected_imports.moduleHashAscii;

pub const Symbol = union(enum) { name: []const u8, ordinal: u16 };
pub const Import = struct { module: []const u8, symbol: Symbol, slot_rva: u32 };

const Entry = struct { name: []u8, path: []u8 };
const Contract = struct { name: []u8, host_hash: u64 };
const Loaded = struct { entry: *const Entry, library: *Library };

const Library = struct {
    bytes: []u8,
    names: std.AutoHashMapUnmanaged(u64, []const u8) = .empty,
    ordinal_base: u32,
    addresses: []const u8,

    fn init(allocator: std.mem.Allocator, io: std.Io, path: []const u8) !Library {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(io, path, allocator, .limited(std.math.maxInt(u32)));
        errdefer allocator.free(bytes);
        const file = try pe.File.parse(bytes);
        const exports = file.directory(0);
        if (exports.rva == 0 or exports.size < 40) return error.InvalidExports;
        const header = try file.raw(exports.rva, 40);
        const address_count = pe.read(u32, header, 20);
        const name_count = pe.read(u32, header, 24);
        if (address_count > 1 << 20 or name_count > address_count) return error.InvalidExports;
        const addresses = try file.raw(pe.read(u32, header, 28), @as(usize, address_count) * 4);
        const name_rvas = try file.raw(pe.read(u32, header, 32), @as(usize, name_count) * 4);
        const name_ordinals = try file.raw(pe.read(u32, header, 36), @as(usize, name_count) * 2);
        var result: Library = .{
            .bytes = bytes,
            .ordinal_base = pe.read(u32, header, 16),
            .addresses = addresses,
        };
        errdefer result.names.deinit(allocator);
        for (0..name_count) |index| {
            const ordinal = pe.read(u16, name_ordinals, index * 2);
            if (ordinal >= address_count) return error.InvalidExports;
            if (pe.read(u32, addresses, @as(usize, ordinal) * 4) == 0) continue;
            const name = try file.string(pe.read(u32, name_rvas, index * 4));
            try result.names.put(allocator, protected_imports.combinedHashAscii(name), name);
        }
        return result;
    }

    fn deinit(self: *Library, allocator: std.mem.Allocator) void {
        self.names.deinit(allocator);
        allocator.free(self.bytes);
    }

    fn hasOrdinal(self: Library, ordinal: u16) bool {
        if (ordinal < self.ordinal_base) return false;
        const index = @as(usize, ordinal) - self.ordinal_base;
        return index < self.addresses.len / 4 and pe.read(u32, self.addresses, index * 4) != 0;
    }
};

pub const Catalog = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    entries: std.ArrayList(Entry) = .empty,
    indices: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    libraries: std.AutoHashMapUnmanaged(usize, Library) = .empty,
    api_hosts: std.AutoHashMapUnmanaged(u64, u64) = .empty,
    contracts: std.ArrayList(Contract) = .empty,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, directories: []const []const u8) !Catalog {
        var catalog: Catalog = .{ .allocator = allocator, .io = io };
        errdefer catalog.deinit();
        for (directories) |directory| try catalog.scan(directory);
        if (catalog.indices.get(moduleHash("apisetschema.dll"))) |index|
            try catalog.readApiSets(catalog.entries.items[index].path);
        return catalog;
    }

    pub fn deinit(self: *Catalog) void {
        var libraries = self.libraries.valueIterator();
        while (libraries.next()) |library| library.deinit(self.allocator);
        self.libraries.deinit(self.allocator);
        for (self.entries.items) |entry| {
            self.allocator.free(entry.name);
            self.allocator.free(entry.path);
        }
        self.entries.deinit(self.allocator);
        self.indices.deinit(self.allocator);
        self.api_hosts.deinit(self.allocator);
        for (self.contracts.items) |contract| self.allocator.free(contract.name);
        self.contracts.deinit(self.allocator);
    }

    fn scan(self: *Catalog, directory: []const u8) !void {
        var dir = try std.Io.Dir.cwd().openDir(self.io, directory, .{ .iterate = true });
        defer dir.close(self.io);
        var iterator = dir.iterate();
        while (try iterator.next(self.io)) |item| {
            if (item.kind == .directory or !std.ascii.endsWithIgnoreCase(item.name, ".dll")) continue;
            const hash = moduleHash(item.name);
            if (self.indices.contains(hash)) continue;
            const name = try self.allocator.dupe(u8, item.name);
            errdefer self.allocator.free(name);
            const path = try std.fs.path.join(self.allocator, &.{ directory, item.name });
            errdefer self.allocator.free(path);
            const index = self.entries.items.len;
            try self.entries.append(self.allocator, .{ .name = name, .path = path });
            errdefer self.entries.items.len -= 1;
            try self.indices.put(self.allocator, hash, index);
        }
    }

    fn wideAscii(self: *Catalog, source: []const u8, offset: u32, length: u32) ![]u8 {
        if (length == 0 or length & 1 != 0 or length > 1024 or !pe.fits(offset, length, source.len)) return error.InvalidApiSet;
        const result = try self.allocator.alloc(u8, length / 2);
        errdefer self.allocator.free(result);
        for (result, 0..) |*byte, index| {
            const value = pe.read(u16, source, offset + index * 2);
            if (value == 0 or value > 127) return error.InvalidApiSet;
            byte.* = std.ascii.toLower(@intCast(value));
        }
        return result;
    }

    fn readApiSets(self: *Catalog, path: []const u8) !void {
        const bytes = try std.Io.Dir.cwd().readFileAlloc(self.io, path, self.allocator, .limited(32 << 20));
        defer self.allocator.free(bytes);
        const file = try pe.File.parse(bytes);
        var namespace: ?[]const u8 = null;
        for (0..file.sections_len) |index| {
            const section = file.sectionHeader(index);
            if (std.mem.eql(u8, std.mem.sliceTo(&section.name, 0), ".apiset")) {
                namespace = try file.raw(section.virtual_address, @min(section.virtual_size, section.size_of_raw_data));
                break;
            }
        }
        const section = namespace orelse return error.InvalidApiSet;
        if (section.len < 28 or pe.read(u32, section, 0) != 6) return error.UnsupportedApiSet;
        const size = pe.read(u32, section, 4);
        const count = pe.read(u32, section, 12);
        const entries = pe.read(u32, section, 16);
        if (size < 28 or size > section.len or count > 4096 or !pe.fits(entries, @as(usize, count) * 24, size)) return error.InvalidApiSet;
        const ns = section[0..size];
        for (0..count) |index| {
            const at = @as(usize, entries) + index * 24;
            const values = pe.read(u32, ns, at + 16);
            const value_count = pe.read(u32, ns, at + 20);
            if (value_count == 0) continue;
            if (value_count > 256 or !pe.fits(values, @as(usize, value_count) * 20, ns.len)) return error.InvalidApiSet;
            var selected: usize = values;
            for (0..value_count) |candidate| {
                const at_value = @as(usize, values) + candidate * 20;
                if (pe.read(u32, ns, at_value + 8) == 0) {
                    selected = at_value;
                    break;
                }
            }
            const host_size = pe.read(u32, ns, selected + 16);
            if (host_size == 0) continue;
            const name = try self.wideAscii(ns, pe.read(u32, ns, at + 4), pe.read(u32, ns, at + 8));
            defer self.allocator.free(name);
            const host = try self.wideAscii(ns, pe.read(u32, ns, selected + 12), host_size);
            defer self.allocator.free(host);
            const contract = try std.fmt.allocPrint(self.allocator, "{s}.dll", .{name});
            errdefer self.allocator.free(contract);
            try self.api_hosts.put(self.allocator, moduleHash(contract), moduleHash(host));
            try self.contracts.append(self.allocator, .{ .name = contract, .host_hash = moduleHash(host) });
        }
    }

    fn load(self: *Catalog, hash: u64) !Loaded {
        const index = self.indices.get(hash) orelse self.indices.get(self.api_hosts.get(hash) orelse 0) orelse {
            return error.ImportModuleNotFound;
        };
        const entry = &self.entries.items[index];
        const slot = try self.libraries.getOrPut(self.allocator, index);
        if (!slot.found_existing) {
            slot.value_ptr.* = Library.init(self.allocator, self.io, entry.path) catch |err| {
                _ = self.libraries.remove(index);
                return err;
            };
        }
        return .{ .entry = entry, .library = slot.value_ptr };
    }

    fn loadSibling(self: *Catalog, record: recipe.Record) !Loaded {
        var match: ?Loaded = null;
        for (self.contracts.items) |contract| {
            if (contract.name.len > 520) continue;
            var candidate: [520]u8 = undefined;
            @memcpy(candidate[0..contract.name.len], contract.name);
            for (contract.name, 0..) |character, index| {
                if (!std.ascii.isDigit(character)) continue;
                for ('0'..'9' + 1) |digit| {
                    candidate[index] = @intCast(digit);
                    if (moduleHash(candidate[0..contract.name.len]) != record.module_hash) continue;
                    const loaded = try self.load(contract.host_hash);
                    const exists = if (record.ordinal != 0)
                        record.ordinal <= std.math.maxInt(u16) and loaded.library.hasOrdinal(@intCast(record.ordinal))
                    else
                        loaded.library.names.contains(record.name_hash);
                    if (!exists) continue;
                    if (match) |prior| {
                        if (!std.ascii.eqlIgnoreCase(prior.entry.name, loaded.entry.name)) return error.AmbiguousApiSet;
                    } else match = loaded;
                }
                candidate[index] = character;
            }
        }
        return match orelse error.ImportModuleNotFound;
    }

    fn bundled(record: recipe.Record) !?Import {
        const owner = bundled_exports.module(record.module_hash) orelse return null;
        if (record.ordinal != 0) {
            const ordinal = std.math.cast(u16, record.ordinal) orelse return error.InvalidImport;
            return .{ .module = owner.name, .symbol = .{ .ordinal = ordinal }, .slot_rva = record.slot_rva };
        }
        const name = bundled_exports.symbol(owner, record.name_hash) orelse return null;
        return .{ .module = owner.name, .symbol = .{ .name = name }, .slot_rva = record.slot_rva };
    }

    pub fn resolve(self: *Catalog, record: recipe.Record) !Import {
        const loaded = self.load(record.module_hash) catch |err| blk: {
            if (err != error.ImportModuleNotFound) return err;
            if (try bundled(record)) |import| return import;
            break :blk self.loadSibling(record) catch |sibling_err| {
                std.log.err("DLL hash 0x{x} is missing", .{record.module_hash});
                return sibling_err;
            };
        };
        if (record.ordinal != 0) {
            const ordinal = std.math.cast(u16, record.ordinal) orelse return error.InvalidImport;
            if (!loaded.library.hasOrdinal(ordinal)) return error.ImportOrdinalNotFound;
            return .{ .module = loaded.entry.name, .symbol = .{ .ordinal = ordinal }, .slot_rva = record.slot_rva };
        }
        if (loaded.library.names.get(record.name_hash)) |name|
            return .{ .module = loaded.entry.name, .symbol = .{ .name = name }, .slot_rva = record.slot_rva };
        if (try bundled(record)) |import| return import;
        const fallbacks = .{
            .{ "NtdllDefWindowProc_A", "user32.dll", "DefWindowProcA" },
            .{ "NtdllDefWindowProc_W", "user32.dll", "DefWindowProcW" },
            .{ "RtlGetCurrentProcessorNumber", "ntdll.dll", "NtGetCurrentProcessorNumber" },
        };
        inline for (fallbacks) |fallback| {
            if (record.name_hash == protected_imports.combinedHashAscii(fallback[0])) {
                const host_hash = moduleHash(fallback[1]);
                const name_hash = protected_imports.combinedHashAscii(fallback[2]);
                if (self.load(host_hash)) |host| {
                    if (host.library.names.get(name_hash)) |name|
                        return .{ .module = host.entry.name, .symbol = .{ .name = name }, .slot_rva = record.slot_rva };
                } else |err| {
                    if (err != error.ImportModuleNotFound) return err;
                }
                const owner = bundled_exports.module(host_hash) orelse return error.ImportModuleNotFound;
                const name = bundled_exports.symbol(owner, name_hash) orelse return error.ImportNameNotFound;
                return .{ .module = owner.name, .symbol = .{ .name = name }, .slot_rva = record.slot_rva };
            }
        }
        std.log.err("name hash 0x{x} missing from {s} at 0x{x}", .{ record.name_hash, loaded.entry.name, record.slot_rva });
        return error.ImportNameNotFound;
    }
};

pub const CatalogCache = struct {
    allocator: std.mem.Allocator,
    io: std.Io,
    source_dirs: []const []const u8,
    catalogs: std.StringHashMapUnmanaged(Catalog) = .empty,

    pub fn init(allocator: std.mem.Allocator, io: std.Io, source_dirs: []const []const u8) CatalogCache {
        return .{ .allocator = allocator, .io = io, .source_dirs = source_dirs };
    }

    pub fn deinit(self: *CatalogCache) void {
        var catalogs = self.catalogs.valueIterator();
        while (catalogs.next()) |catalog| catalog.deinit();
        self.catalogs.deinit(self.allocator);
    }

    pub fn get(self: *CatalogCache, target_dir: []const u8) !*Catalog {
        const entry = try self.catalogs.getOrPut(self.allocator, target_dir);
        if (!entry.found_existing) {
            errdefer _ = self.catalogs.remove(target_dir);
            var ordered: std.ArrayList([]const u8) = .empty;
            defer ordered.deinit(self.allocator);
            try ordered.append(self.allocator, target_dir);
            for (self.source_dirs) |directory| {
                if (!std.mem.eql(u8, directory, target_dir)) try ordered.append(self.allocator, directory);
            }
            entry.value_ptr.* = try Catalog.init(self.allocator, self.io, ordered.items);
        }
        return entry.value_ptr;
    }
};

pub fn appendExisting(allocator: std.mem.Allocator, image: pe.Image, records: *std.ArrayList(Import)) !void {
    const directory = image.source.directory(1);
    if (directory.rva == 0) return;
    if (directory.size < 20 or directory.size % 20 != 0) return error.InvalidImport;
    var terminated = false;
    for (0..directory.size / 20) |index| {
        const descriptor = try image.slice(directory.rva + @as(u32, @intCast(index * 20)), 20);
        if (std.mem.allEqual(u8, descriptor, 0)) {
            terminated = true;
            break;
        }
        const module = try image.string(pe.read(u32, descriptor, 12));
        const first_thunk = pe.read(u32, descriptor, 16);
        const original_thunk = pe.read(u32, descriptor, 0);
        const lookup = if (original_thunk == 0) first_thunk else original_thunk;
        const start = records.items.len;
        var complete = false;
        for (0..65536) |slot| {
            const offset: u32 = @intCast(slot * 8);
            const thunk = pe.read(u64, try image.slice(std.math.add(u32, lookup, offset) catch return error.InvalidImport, 8), 0);
            if (thunk == 0) {
                complete = true;
                break;
            }
            const symbol: Symbol = if (thunk & (@as(u64, 1) << 63) != 0) ordinal: {
                if (thunk & ~((@as(u64, 1) << 63) | 0xffff) != 0) return error.InvalidImport;
                break :ordinal .{ .ordinal = @intCast(thunk & 0xffff) };
            } else blk: {
                const rva = std.math.cast(u32, thunk) orelse return error.InvalidImport;
                break :blk .{ .name = try image.string(std.math.add(u32, rva, 2) catch return error.InvalidImport) };
            };
            try records.append(allocator, .{
                .module = module,
                .symbol = symbol,
                .slot_rva = std.math.add(u32, first_thunk, offset) catch return error.InvalidImport,
            });
        }
        if (!complete) return error.InvalidImport;
        if (records.items.len == start + 1 and std.ascii.endsWithIgnoreCase(module, "Base.dll")) {
            const symbol = records.items[start].symbol;
            if (symbol == .ordinal and symbol.ordinal == 1) records.shrinkRetainingCapacity(start);
        }
    }
    if (!terminated) return error.InvalidImport;
}

pub const Table = struct {
    bytes: []u8,
    directory_size: u32,
    iat_rva: u32,
    iat_size: u32,

    pub fn deinit(self: *Table, allocator: std.mem.Allocator) void {
        allocator.free(self.bytes);
    }
};

fn contiguous(left: Import, right: Import) bool {
    return @as(u64, left.slot_rva) + 8 == right.slot_rva and std.ascii.eqlIgnoreCase(left.module, right.module);
}

pub fn buildTable(allocator: std.mem.Allocator, image: pe.Image, records: []const Import, rva: u32) !Table {
    if (records.len == 0) return error.InvalidImport;
    var groups: usize = 1;
    var iat_begin: u32 = std.math.maxInt(u32);
    var iat_end: u32 = 0;
    var slots: std.AutoHashMapUnmanaged(u32, void) = .empty;
    defer slots.deinit(allocator);
    for (records, 0..) |record, index| {
        if (index != 0 and !contiguous(records[index - 1], record)) groups += 1;
        iat_begin = @min(iat_begin, record.slot_rva);
        iat_end = @max(iat_end, std.math.add(u32, record.slot_rva, 8) catch return error.InvalidImport);
        const slot = try slots.getOrPut(allocator, record.slot_rva);
        if (slot.found_existing) return error.DuplicateImportSlot;
    }
    const directory_bytes = (groups + 1) * 20;
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    try output.appendNTimes(allocator, 0, std.mem.alignForward(usize, directory_bytes, 8));
    var start: usize = 0;
    var descriptor_index: usize = 0;
    while (start < records.len) : (descriptor_index += 1) {
        var end = start + 1;
        while (end < records.len and contiguous(records[end - 1], records[end])) : (end += 1) {}
        const module = records[start].module;
        if (module.len == 0 or std.mem.indexOfAny(u8, module, "\\/\x00") != null) return error.InvalidImport;
        const module_at = output.items.len;
        try output.appendSlice(allocator, module);
        try output.append(allocator, 0);
        try output.appendNTimes(allocator, 0, std.mem.alignForward(usize, output.items.len, 8) - output.items.len);
        const lookup_at = output.items.len;
        try output.appendNTimes(allocator, 0, (end - start + 1) * 8);
        for (records[start..end], 0..) |record, index| {
            if (record.slot_rva & 7 != 0) return error.InvalidImport;
            const thunk: u64 = switch (record.symbol) {
                .ordinal => |ordinal| (@as(u64, 1) << 63) | ordinal,
                .name => |name| blk: {
                    if (name.len == 0 or name.len > 4096 or std.mem.indexOfScalar(u8, name, 0) != null) return error.InvalidImport;
                    try output.appendNTimes(allocator, 0, output.items.len & 1);
                    const name_at = output.items.len;
                    try output.appendNTimes(allocator, 0, 2);
                    try output.appendSlice(allocator, name);
                    try output.append(allocator, 0);
                    break :blk std.math.add(u32, rva, std.math.cast(u32, name_at) orelse return error.ImageTooLarge) catch return error.ImageTooLarge;
                },
            };
            pe.write(u64, output.items, lookup_at + index * 8, thunk);
            pe.write(u64, try image.slice(record.slot_rva, 8), 0, thunk);
        }
        const descriptor_at = descriptor_index * 20;
        pe.write(u32, output.items, descriptor_at, std.math.add(u32, rva, @intCast(lookup_at)) catch return error.ImageTooLarge);
        pe.write(u32, output.items, descriptor_at + 12, std.math.add(u32, rva, @intCast(module_at)) catch return error.ImageTooLarge);
        pe.write(u32, output.items, descriptor_at + 16, records[start].slot_rva);
        start = end;
    }
    return .{
        .bytes = try output.toOwnedSlice(allocator),
        .directory_size = @intCast(directory_bytes),
        .iat_rva = iat_begin,
        .iat_size = iat_end - iat_begin,
    };
}

test "serialized imports retain names and original IAT slots" {
    const allocator = std.testing.allocator;
    var input: [0x420]u8 = @splat(0);
    pe.write(u16, &input, 0, 0x5a4d);
    pe.write(u32, &input, 0x3c, 0x80);
    pe.write(u32, &input, 0x80, 0x4550);
    pe.write(u16, &input, 0x84, 0x8664);
    pe.write(u16, &input, 0x86, 1);
    pe.write(u32, &input, 0x80 + 12, 0x400);
    pe.write(u32, &input, 0x80 + 16, 1);
    input[0x400] = 0x5a;
    pe.write(u16, &input, 0x94, 0xf0);
    pe.write(u16, &input, 0x98, 0x20b);
    pe.write(u64, &input, 0x98 + 24, 0x140000000);
    pe.write(u32, &input, 0x98 + 32, 0x1000);
    pe.write(u32, &input, 0x98 + 36, 0x200);
    pe.write(u32, &input, 0x98 + 56, 0x2000);
    pe.write(u32, &input, 0x98 + 60, 0x200);
    pe.write(u32, &input, 0x98 + 108, 16);
    @memcpy(input[0x188..][0..5], ".text");
    pe.write(u32, &input, 0x188 + 8, 0x1000);
    pe.write(u32, &input, 0x188 + 12, 0x1000);
    pe.write(u32, &input, 0x188 + 16, 0x200);
    pe.write(u32, &input, 0x188 + 20, 0x200);
    pe.write(u32, &input, 0x188 + 36, 0x60000020);

    const file = try pe.File.parse(&input);
    var image = try file.map(allocator);
    defer image.deinit(allocator);
    const import = [_]Import{.{ .module = "KERNEL32.dll", .symbol = .{ .name = "GetTickCount" }, .slot_rva = 0x1000 }};
    var table = try buildTable(allocator, image, &import, 0x2000);
    defer table.deinit(allocator);
    image.setDirectory(1, .{ .rva = 0x2000, .size = table.directory_size });
    image.setDirectory(12, .{ .rva = table.iat_rva, .size = table.iat_size });
    const output = try image.serialize(allocator, .{ .name = ".tpgate\x00".*, .flags = 0x40000040, .data = table.bytes });
    defer allocator.free(output);

    const rebuilt = try pe.File.parse(output);
    try std.testing.expectEqual(@as(u8, 0x5a), output[pe.read(u32, output, 0x80 + 12)]);
    var mapped = try rebuilt.map(allocator);
    defer mapped.deinit(allocator);
    var recovered: std.ArrayList(Import) = .empty;
    defer recovered.deinit(allocator);
    try appendExisting(allocator, mapped, &recovered);
    try std.testing.expectEqual(@as(usize, 1), recovered.items.len);
    try std.testing.expectEqualStrings("KERNEL32.dll", recovered.items[0].module);
    try std.testing.expectEqualStrings("GetTickCount", recovered.items[0].symbol.name);
    try std.testing.expectEqual(@as(u32, 0x1000), recovered.items[0].slot_rva);
}
