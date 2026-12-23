//! mapped code decryption and page protection

const std = @import("std");
const DWORD = std.os.windows.DWORD;
const log = std.log.scoped(.tpgate);
const winapi = @import("../winapi.zig");
const dumps = @import("../dumps.zig");
const Mode = @import("../protection/mode.zig").Mode;
const protected_code = @import("../protection/code.zig");

pub fn decryptText(
    base: usize,
    code: protected_code.ProtectedCode,
    preserved_address: usize,
    preserved_size: usize,
    mode: Mode,
    comptime dump_contents: bool,
) !void {
    const text = base + code.rva;
    const bytes: [*]u8 = @ptrFromInt(text);
    if (mode == .tp6 and protected_code.hasPlainPadding(base, code)) {
        log.debug("code RVA 0x{x} already plain", .{code.rva});
        if (comptime dump_contents)
            dumps.writeFile("decrypted_text.bin", bytes[0..code.virtual_size]);
        return;
    }
    const key = (try protected_code.findTextKey(base, code)) orelse return error.TextKeyNotFound;
    log.debug("decrypting code RVA 0x{x}, size 0x{x}", .{ code.rva, code.virtual_size });
    const e_step = key.step *% 4096;
    var old_protect: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(text), code.virtual_size, winapi.PAGE_EXECUTE_READWRITE, &old_protect) == .FALSE) {
        log.err("text protection failed: Win32 {d}", .{winapi.GetLastError()});
        return error.TextProtectionFailed;
    }

    const full_qwords: usize = code.virtual_size / 8;
    var qword_index: usize = 0;
    var block_pad = key.seed;
    while (qword_index < full_qwords) {
        const block_end = @min(qword_index + 512, full_qwords);
        var pad = block_pad;
        while (qword_index < block_end) : (qword_index += 1) {
            const offset = qword_index * 8;
            const word_address = text + offset;
            if (word_address + 8 <= preserved_address or
                word_address >= preserved_address + preserved_size)
            {
                const word: *align(1) u64 = @ptrCast(bytes + offset);
                word.* ^= pad;
            } else {
                for (0..8) |byte_index| {
                    const address = word_address + byte_index;
                    if (address < preserved_address or address >= preserved_address + preserved_size) {
                        bytes[offset + byte_index] ^= @truncate(pad >> @intCast(byte_index * 8));
                    }
                }
            }
            pad +%= key.step;
        }
        block_pad +%= e_step;
    }

    const remainder: usize = code.virtual_size & 7;
    if (remainder != 0) {
        const b: u64 = full_qwords;
        const pad = key.seed +% (e_step *% (b >> 9)) +% (key.step *% (b & 511));
        var i: usize = 0;
        while (i < remainder) : (i += 1) {
            const offset = full_qwords * 8 + i;
            const address = text + offset;
            if (address < preserved_address or address >= preserved_address + preserved_size) {
                bytes[offset] ^= @truncate(pad >> @intCast(i * 8));
            }
        }
    }

    var ignored: DWORD = 0;
    if (winapi.VirtualProtect(@ptrFromInt(text), code.virtual_size, old_protect, &ignored) == .FALSE) {
        log.warn("text protection restore failed: Win32 {d}", .{winapi.GetLastError()});
    }
    if (dump_contents)
        dumps.writeFile("decrypted_text.bin", bytes[0..code.virtual_size]);
}
