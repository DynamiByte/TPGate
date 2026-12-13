//! Winapi imports, mostly from kernel32.dll

const std = @import("std");
const w = std.os.windows;

pub const HMODULE = w.HANDLE;

pub extern "kernel32" fn LoadLibraryA(name: [*:0]const u8) callconv(.winapi) ?HMODULE;
pub extern "kernel32" fn LoadLibraryW(name: [*:0]const u16) callconv(.winapi) ?HMODULE;
pub extern "kernel32" fn LoadLibraryExA(name: [*:0]const u8, file: ?w.HANDLE, flags: w.DWORD) callconv(.winapi) ?HMODULE;
pub extern "kernel32" fn LoadLibraryExW(name: [*:0]const u16, file: ?w.HANDLE, flags: w.DWORD) callconv(.winapi) ?HMODULE;
pub extern "kernel32" fn GetProcAddress(module: HMODULE, name: [*:0]const u8) callconv(.winapi) ?*anyopaque;
pub extern "kernel32" fn FreeLibrary(module: HMODULE) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn GetModuleHandleW(name: ?[*:0]const u16) callconv(.winapi) ?HMODULE;
pub extern "kernel32" fn VirtualProtect(address: ?*anyopaque, size: usize, protection: w.DWORD, old: *w.DWORD) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn K32EnumProcessModules(process: w.HANDLE, modules: [*]HMODULE, bytes: w.DWORD, needed: *w.DWORD) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn GetLastError() callconv(.winapi) w.DWORD;
pub extern "kernel32" fn GetModuleFileNameW(module: ?HMODULE, name: [*]u16, size: w.DWORD) callconv(.winapi) w.DWORD;
pub extern "kernel32" fn CreateFileW(name: [*:0]const u16, access: w.DWORD, share: w.DWORD, security: ?*anyopaque, disposition: w.DWORD, attributes: w.DWORD, template: ?w.HANDLE) callconv(.winapi) ?w.HANDLE;
pub extern "kernel32" fn ReadFile(handle: w.HANDLE, data: [*]u8, length: w.DWORD, read: *w.DWORD, overlap: ?*anyopaque) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn CloseHandle(handle: w.HANDLE) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn GetFileSizeEx(handle: w.HANDLE, size: *i64) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn SetFilePointerEx(handle: w.HANDLE, distance: i64, position: ?*i64, method: w.DWORD) callconv(.winapi) w.BOOL;

pub extern "kernel32" fn FindFirstFileW(name: [*:0]const u16, data: *FindDataW) callconv(.winapi) w.HANDLE;
pub extern "kernel32" fn FindNextFileW(handle: w.HANDLE, data: *FindDataW) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn FindClose(handle: w.HANDLE) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn GetSystemDirectoryW(name: [*]u16, size: w.DWORD) callconv(.winapi) w.DWORD;

pub extern "kernel32" fn WriteFile(handle: w.HANDLE, data: [*]const u8, length: w.DWORD, written: *w.DWORD, overlap: ?*anyopaque) callconv(.winapi) w.BOOL;
pub extern "kernel32" fn CreateFileA(name: [*:0]const u8, access: w.DWORD, share: w.DWORD, security: ?*anyopaque, disposition: w.DWORD, attributes: w.DWORD, template: ?w.HANDLE) callconv(.winapi) ?w.HANDLE;

pub extern "kernel32" fn VirtualAlloc(address: ?*anyopaque, size: usize, allocation: u32, protection: u32) callconv(.winapi) ?*anyopaque;
pub extern "kernel32" fn VirtualFree(address: ?*anyopaque, size: usize, operation: u32) callconv(.winapi) i32;
pub extern "kernel32" fn FlushInstructionCache(process: ?*anyopaque, address: ?*const anyopaque, size: usize) callconv(.winapi) i32;

pub const FindDataW = extern struct {
    attributes: w.DWORD,
    creation_time: std.os.windows.FILETIME,
    last_access_time: std.os.windows.FILETIME,
    last_write_time: std.os.windows.FILETIME,
    file_size_high: w.DWORD,
    file_size_low: w.DWORD,
    reserved0: w.DWORD,
    reserved1: w.DWORD,
    filename: [260]u16,
    alternate_filename: [14]u16,
};

pub const PAGE_EXECUTE_READWRITE: w.DWORD = 0x40;
pub const PAGE_READWRITE: w.DWORD = 0x04;
pub const FILE_ATTRIBUTE_DIRECTORY: w.DWORD = 0x10;
pub const DONT_RESOLVE_DLL_REFERENCES: w.DWORD = 0x00000001;
pub const INVALID_HANDLE_VALUE: usize = std.math.maxInt(usize);
pub const IMPORT_ORDINAL_FLAG: u64 = @as(u64, 1) << 63;
pub const IMPORT_INVALID_RUN_LIMIT: usize = 64;
pub const IMPORT_SCORE_SLOTS: usize = 2048;

pub const GENERIC_WRITE = 0x40000000;
pub const GENERIC_READ = 0x80000000;
pub const FILE_SHARE_ALL = 0x07;
pub const OPEN_EXISTING = 3;
pub const CREATE_ALWAYS = 2;
pub const FILE_ATTRIBUTE_NORMAL = 0x80;
