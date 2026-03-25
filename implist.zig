const std = @import("std");

const ImportDescriptor = struct {
    original_first_thunk: u32,
    time_date_stamp: u32,
    forwarder_chain: u32,
    name_rva: u32,
    first_thunk: u32,
};

const Section = struct {
    name: [8]u8,
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
};

pub fn main() !void {
    var gpa = std.heap.GeneralPurposeAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    const args = try std.process.argsAlloc(allocator);
    defer std.process.argsFree(allocator, args);

    if (args.len < 2) {
        printUsage();
        return;
    }

    var file_path: ?[]const u8 = null;
    var dlls_only = false;

    var i: usize = 1;
    while (i < args.len) : (i += 1) {
        const arg = args[i];
        if (std.mem.eql(u8, arg, "-h") or std.mem.eql(u8, arg, "--help")) {
            printUsage();
            return;
        } else if (std.mem.eql(u8, arg, "--dlls-only") or std.mem.eql(u8, arg, "-d")) {
            dlls_only = true;
        } else if (file_path == null) {
            file_path = arg;
        }
    }

    if (file_path == null) {
        printUsage();
        return;
    }

    try listImports(file_path.?, dlls_only, allocator);
}

fn printUsage() void {
    const usage =
        \\implist - PE Imports/Libraries Lister
        \\
        \\Usage: implist <pe_file> [options]
        \\
        \\Options:
        \\  -d, --dlls-only   Show only DLL names
        \\  -h, --help        Show this help
        \\
        \\Examples:
        \\  implist sample.exe
        \\  implist C:\\Windows\\System32\\notepad.exe
        \\  implist sample.exe --dlls-only
        \\
    ;
    std.debug.print("{s}", .{usage});
}

fn listImports(file_path: []const u8, dlls_only: bool, allocator: std.mem.Allocator) !void {
    const file = std.fs.cwd().openFile(file_path, .{}) catch |err| {
        std.debug.print("Error opening file: {}\n", .{err});
        return;
    };
    defer file.close();

    const file_size = (try file.stat()).size;
    const data = try file.readToEndAlloc(allocator, file_size);
    defer allocator.free(data);

    if (data.len < 0x40) {
        std.debug.print("Error: File too small for PE parsing\n", .{});
        return;
    }

    if (data[0] != 'M' or data[1] != 'Z') {
        std.debug.print("Error: Not a PE file (missing MZ header)\n", .{});
        return;
    }

    const pe_offset_u32 = try readU32(data, 0x3C);
    const pe_offset = @as(usize, @intCast(pe_offset_u32));

    if (pe_offset + 4 > data.len) {
        std.debug.print("Error: Invalid PE header offset\n", .{});
        return;
    }

    if (!std.mem.eql(u8, data[pe_offset .. pe_offset + 4], "PE\x00\x00")) {
        std.debug.print("Error: Invalid PE signature\n", .{});
        return;
    }

    const file_header_offset = pe_offset + 4;
    if (file_header_offset + 20 > data.len) {
        std.debug.print("Error: Truncated COFF header\n", .{});
        return;
    }

    const number_of_sections = try readU16(data, file_header_offset + 2);
    const size_of_optional_header = try readU16(data, file_header_offset + 16);

    const optional_header_offset = file_header_offset + 20;
    const optional_header_size = @as(usize, @intCast(size_of_optional_header));
    if (optional_header_offset + optional_header_size > data.len) {
        std.debug.print("Error: Truncated optional header\n", .{});
        return;
    }

    const magic = try readU16(data, optional_header_offset);
    const is_pe32_plus = magic == 0x20B;
    if (magic != 0x10B and magic != 0x20B) {
        std.debug.print("Error: Unsupported optional header magic 0x{x}\n", .{magic});
        return;
    }

    const data_directory_offset = if (is_pe32_plus) optional_header_offset + 0x70 else optional_header_offset + 0x60;
    if (data_directory_offset + (16 * 8) > data.len) {
        std.debug.print("Error: Data directories out of bounds\n", .{});
        return;
    }

    const import_table_rva = try readU32(data, data_directory_offset + (1 * 8));
    const import_table_size = try readU32(data, data_directory_offset + (1 * 8) + 4);

    const section_table_offset = optional_header_offset + optional_header_size;
    const sec_count = @as(usize, @intCast(number_of_sections));
    if (section_table_offset + (sec_count * 40) > data.len) {
        std.debug.print("Error: Section table out of bounds\n", .{});
        return;
    }

    var sections = try allocator.alloc(Section, sec_count);
    defer allocator.free(sections);

    var s: usize = 0;
    while (s < sec_count) : (s += 1) {
        const off = section_table_offset + (s * 40);
        var name: [8]u8 = undefined;
        @memcpy(name[0..8], data[off .. off + 8]);

        sections[s] = .{
            .name = name,
            .virtual_size = try readU32(data, off + 8),
            .virtual_address = try readU32(data, off + 12),
            .size_of_raw_data = try readU32(data, off + 16),
            .pointer_to_raw_data = try readU32(data, off + 20),
        };
    }

    std.debug.print("\n=== PE Import Analysis ===\n", .{});
    std.debug.print("File:      {s}\n", .{file_path});
    std.debug.print("Type:      {s}\n", .{if (is_pe32_plus) "PE32+ (x64)" else "PE32 (x86)"});
    std.debug.print("Sections:  {d}\n", .{number_of_sections});

    if (import_table_rva == 0 or import_table_size == 0) {
        std.debug.print("Imports:   none\n\n", .{});
        return;
    }

    std.debug.print("ImportRVA: 0x{x}\n\n", .{import_table_rva});

    const import_off = rvaToOffset(import_table_rva, sections) orelse {
        std.debug.print("Error: Could not map import table RVA to file offset\n", .{});
        return;
    };

    var descriptor_index: usize = 0;
    var total_functions: usize = 0;

    while (true) : (descriptor_index += 1) {
        const desc_off = import_off + (descriptor_index * 20);
        if (desc_off + 20 > data.len) break;

        const desc = ImportDescriptor{
            .original_first_thunk = try readU32(data, desc_off),
            .time_date_stamp = try readU32(data, desc_off + 4),
            .forwarder_chain = try readU32(data, desc_off + 8),
            .name_rva = try readU32(data, desc_off + 12),
            .first_thunk = try readU32(data, desc_off + 16),
        };

        if (desc.original_first_thunk == 0 and desc.time_date_stamp == 0 and desc.forwarder_chain == 0 and desc.name_rva == 0 and desc.first_thunk == 0) {
            break;
        }

        const name_off = rvaToOffset(desc.name_rva, sections) orelse {
            std.debug.print("[!] Skipping descriptor #{d}: invalid DLL name RVA 0x{x}\n", .{ descriptor_index, desc.name_rva });
            continue;
        };

        const dll_name = readCString(data, name_off, 256);
        std.debug.print("[{d}] {s}\n", .{ descriptor_index + 1, dll_name });

        if (dlls_only) {
            continue;
        }

        const thunk_rva = if (desc.original_first_thunk != 0) desc.original_first_thunk else desc.first_thunk;
        const thunk_off = rvaToOffset(thunk_rva, sections) orelse {
            std.debug.print("    [!] Invalid thunk RVA: 0x{x}\n", .{thunk_rva});
            continue;
        };

        const thunk_size: usize = if (is_pe32_plus) 8 else 4;
        const ordinal_flag: u64 = if (is_pe32_plus) (@as(u64, 1) << 63) else (@as(u64, 1) << 31);

        var thunk_index: usize = 0;
        var dll_functions: usize = 0;

        while (thunk_index < 10000) : (thunk_index += 1) {
            const entry_off = thunk_off + (thunk_index * thunk_size);
            if (entry_off + thunk_size > data.len) break;

            const entry_val_u64 = if (is_pe32_plus)
                try readU64(data, entry_off)
            else
                @as(u64, try readU32(data, entry_off));

            if (entry_val_u64 == 0) break;

            if ((entry_val_u64 & ordinal_flag) != 0) {
                const ordinal = @as(u16, @intCast(entry_val_u64 & 0xFFFF));
                std.debug.print("    - Ordinal #{d}\n", .{ordinal});
            } else {
                const ibn_rva = @as(u32, @intCast(entry_val_u64 & 0x7FFFFFFF_FFFFFFFF));
                const ibn_off = rvaToOffset(ibn_rva, sections) orelse {
                    std.debug.print("    - [!] Invalid import-by-name RVA: 0x{x}\n", .{ibn_rva});
                    continue;
                };
                if (ibn_off + 2 > data.len) continue;

                const fn_name = readCString(data, ibn_off + 2, 512);
                std.debug.print("    - {s}\n", .{fn_name});
            }

            dll_functions += 1;
            total_functions += 1;
        }

        std.debug.print("    ({d} import(s))\n\n", .{dll_functions});
    }

    std.debug.print("Summary: {d} DLL(s), {d} import(s)\n", .{ descriptor_index, total_functions });
}

fn rvaToOffset(rva: u32, sections: []const Section) ?usize {
    for (sections) |sec| {
        const start = sec.virtual_address;
        const span = if (sec.virtual_size > sec.size_of_raw_data) sec.virtual_size else sec.size_of_raw_data;
        const end = start + span;

        if (rva >= start and rva < end) {
            const delta = rva - start;
            if (delta >= sec.size_of_raw_data) return null;
            return @as(usize, @intCast(sec.pointer_to_raw_data + delta));
        }
    }
    return null;
}

fn readCString(data: []const u8, start: usize, max_len: usize) []const u8 {
    if (start >= data.len) return "<out-of-bounds>";

    const end_limit = @min(data.len, start + max_len);
    var idx = start;
    while (idx < end_limit and data[idx] != 0) : (idx += 1) {}
    return data[start..idx];
}

fn readU16(data: []const u8, off: usize) !u16 {
    if (off + 2 > data.len) return error.OutOfBounds;
    return @as(u16, data[off]) | (@as(u16, data[off + 1]) << 8);
}

fn readU32(data: []const u8, off: usize) !u32 {
    if (off + 4 > data.len) return error.OutOfBounds;
    return @as(u32, data[off]) |
        (@as(u32, data[off + 1]) << 8) |
        (@as(u32, data[off + 2]) << 16) |
        (@as(u32, data[off + 3]) << 24);
}

fn readU64(data: []const u8, off: usize) !u64 {
    if (off + 8 > data.len) return error.OutOfBounds;

    return @as(u64, data[off]) |
        (@as(u64, data[off + 1]) << 8) |
        (@as(u64, data[off + 2]) << 16) |
        (@as(u64, data[off + 3]) << 24) |
        (@as(u64, data[off + 4]) << 32) |
        (@as(u64, data[off + 5]) << 40) |
        (@as(u64, data[off + 6]) << 48) |
        (@as(u64, data[off + 7]) << 56);
}
