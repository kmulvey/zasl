const std = @import("std");

/// RFC 5802 §5.1: '=' is escaped as =3D and ',' as =2C in saslname values.
/// Used by SCRAM mechanisms (client-first gs2-header, bare username) and
/// OAUTHBEARER (gs2-header authzid). Caller owns the returned slice.
pub fn escapeSaslName(allocator: std.mem.Allocator, name: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (name) |ch| {
        switch (ch) {
            ',' => try out.appendSlice(allocator, "=2C"),
            '=' => try out.appendSlice(allocator, "=3D"),
            else => try out.append(allocator, ch),
        }
    }
    return try out.toOwnedSlice(allocator);
}

/// Reverse of escapeSaslName. Returns error.InvalidSaslName on malformed input
/// (truncated or invalid escape sequences). Caller owns the returned slice.
pub fn unescapeSaslName(allocator: std.mem.Allocator, name: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < name.len) {
        if (name[i] == '=') {
            // RFC 5802 §5.1: only =2C and =3D are legal escapes; anything
            // else (including a bare or truncated '=') MUST fail.
            if (i + 2 >= name.len) return error.InvalidSaslName;
            const val = std.fmt.parseInt(u8, name[i + 1 .. i + 3], 16) catch
                return error.InvalidSaslName;
            if (val != 0x2C and val != 0x3D) return error.InvalidSaslName;
            try out.append(allocator, val);
            i += 3;
        } else {
            try out.append(allocator, name[i]);
            i += 1;
        }
    }
    return try out.toOwnedSlice(allocator);
}

// --- Tests -----------------------------------------------------------------

test "escapeSaslName escapes comma and equals" {
    const allocator = std.testing.allocator;
    const e = try escapeSaslName(allocator, "alice,=bob");
    defer allocator.free(e);
    try std.testing.expectEqualStrings("alice=2C=3Dbob", e);
}

test "escapeSaslName plain string" {
    const allocator = std.testing.allocator;
    const e = try escapeSaslName(allocator, "alice");
    defer allocator.free(e);
    try std.testing.expectEqualStrings("alice", e);
}

test "unescapeSaslName roundtrip" {
    const allocator = std.testing.allocator;
    const escaped = try escapeSaslName(allocator, "alice,=bob");
    defer allocator.free(escaped);
    const unescaped = try unescapeSaslName(allocator, escaped);
    defer allocator.free(unescaped);
    try std.testing.expectEqualStrings("alice,=bob", unescaped);
}

test "unescapeSaslName rejects invalid escape" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidSaslName, unescapeSaslName(allocator, "bad=ZZ"));
}

test "unescapeSaslName rejects truncated escape" {
    const allocator = std.testing.allocator;
    try std.testing.expectError(error.InvalidSaslName, unescapeSaslName(allocator, "bad="));
}
