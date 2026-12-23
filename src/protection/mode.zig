//! protection family detection

const std = @import("std");
const coff = std.coff;

pub const Mode = enum { ace, std, tp6 };

pub const Family = enum {
    unknown,
    ace,
    standard,
    tp6,
};

pub const Evidence = struct {
    ace_sections: usize = 0,
    std_sections: usize = 0,
    tp6_sections: usize = 0,

    pub fn family(self: Evidence) Family {
        if (self.tp6_sections != 0) return .tp6;
        if (self.std_sections != 0) return .standard;
        if (self.ace_sections != 0) return .ace;
        return .unknown;
    }
};

pub fn inspect(sections: []align(1) const coff.SectionHeader) Evidence {
    var result: Evidence = .{};
    for (sections) |section| {
        const name = std.mem.sliceTo(section.name[0..], 0);
        if (std.mem.eql(u8, name, ".ace")) {
            result.ace_sections += 1;
        } else if (std.mem.eql(u8, name, ".std")) {
            result.std_sections += 1;
        } else if (std.mem.startsWith(u8, name, ".tp6")) {
            result.tp6_sections += 1;
        }
    }
    return result;
}

fn testSection(name: []const u8) coff.SectionHeader {
    var section: coff.SectionHeader = std.mem.zeroes(coff.SectionHeader);
    @memcpy(section.name[0..name.len], name);
    return section;
}

test ".ace with ordinary code sections" {
    const sections = [_]coff.SectionHeader{
        testSection(".text"),
        testSection(".rdata"),
        testSection(".tvm0"),
        testSection(".ace"),
    };
    const found = inspect(&sections);
    try std.testing.expectEqual(Family.ace, found.family());
    try std.testing.expectEqual(@as(usize, 1), found.ace_sections);
}

test "early .ace builds with repeated sections" {
    const sections = [_]coff.SectionHeader{
        testSection(".ace"),
        testSection(".ace"),
        testSection(".tvm0"),
        testSection(".ace"),
    };
    try std.testing.expectEqual(Family.ace, inspect(&sections).family());
}

test "standard protection" {
    const sections = [_]coff.SectionHeader{
        testSection(".std"),
        testSection(".std"),
        testSection(".std"),
    };
    try std.testing.expectEqual(Family.standard, inspect(&sections).family());
}

test "TP6 sections include suffixed variants" {
    const sections = [_]coff.SectionHeader{
        testSection(".tp6"),
        testSection(".tp6\x00a"),
        testSection(".tp6d"),
        testSection(".edata2"),
    };
    const found = inspect(&sections);
    try std.testing.expectEqual(Family.tp6, found.family());
    try std.testing.expectEqual(@as(usize, 3), found.tp6_sections);
}

test "unprotected executable is not classified as standard" {
    const sections = [_]coff.SectionHeader{
        testSection(".text"),
        testSection(".rdata"),
        testSection(".reloc"),
    };
    try std.testing.expectEqual(Family.unknown, inspect(&sections).family());
}
