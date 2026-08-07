const std = @import("std");
const types = @import("../types.zig");
const test_helpers = @import("../test_helpers.zig");

pub const PlainClient = struct {
    options: types.ClientOptions,
    sent_first: bool = false,

    pub fn first(self: *PlainClient, allocator: std.mem.Allocator) ![]const u8 {
        if (self.sent_first) return error.InvalidState;
        self.sent_first = true;
        const authzid = self.options.authzid orelse "";
        const authnid = self.options.username;
        const password = self.options.password;
        const len = authzid.len + 1 + authnid.len + 1 + password.len;
        const buf = try allocator.alloc(u8, len);
        errdefer allocator.free(buf);
        var offset: usize = 0;
        @memcpy(buf[offset..][0..authzid.len], authzid);
        offset += authzid.len;
        buf[offset] = 0;
        offset += 1;
        @memcpy(buf[offset..][0..authnid.len], authnid);
        offset += authnid.len;
        buf[offset] = 0;
        offset += 1;
        @memcpy(buf[offset..][0..password.len], password);
        return buf;
    }

    pub fn step(_: *PlainClient, _: std.mem.Allocator, _: []const u8) !types.ClientStepResult {
        return types.ClientStepResult{ .failure = .{ .reason = "unexpected_challenge" } };
    }
};

/// Constant-time comparison for equal-length buffers. The length check itself
/// leaks length — accepted tradeoff for password verification.
fn passwordsEqual(a: []const u8, b: []const u8) bool {
    if (a.len != b.len) return false;
    var acc: u8 = 0;
    for (a, b) |x, y| acc |= x ^ y;
    return acc == 0;
}

pub const PlainServer = struct {
    options: types.ServerOptions,

    pub fn step(
        self: *PlainServer,
        allocator: std.mem.Allocator,
        input: []const u8,
        lookup_fn: types.LookupFn,
        ctx: ?*anyopaque,
    ) !types.ServerStepResult {
        if (input.len > self.options.max_token_size) {
            return error.TokenTooLarge;
        }
        var first_null: ?usize = null;
        var second_null: ?usize = null;
        for (input, 0..) |b, i| {
            if (b == 0) {
                if (first_null == null) {
                    first_null = i;
                } else if (second_null == null) {
                    second_null = i;
                    break;
                }
            }
        }
        const idx1 = first_null orelse return types.ServerStepResult{ .failure = .{ .reason = "malformed_token" } };
        const idx2 = second_null orelse return types.ServerStepResult{ .failure = .{ .reason = "malformed_token" } };
        const authzid_raw = input[0..idx1];
        const authnid = input[idx1 + 1 .. idx2];
        const password = input[idx2 + 1 ..];
        if (authnid.len == 0) {
            return types.ServerStepResult{ .failure = .{ .reason = "empty_authnid" } };
        }
        const cred = (try lookup_fn(ctx, allocator, "PLAIN", authnid)) orelse {
            return types.ServerStepResult{ .failure = .{ .reason = "user_not_found" } };
        };
        defer {
            switch (cred) {
                .plain => |p| allocator.free(p.expected_password),
                .scram_sha256 => |s| allocator.free(s.salt),
                .scram_sha512 => |s| allocator.free(s.salt),
                .external => |e| allocator.free(e.authorized_id),
            }
        }
        switch (cred) {
            .plain => |p| {
                if (passwordsEqual(p.expected_password, password)) {
                    const identity_copy = try allocator.dupe(u8, authnid);
                    errdefer allocator.free(identity_copy);
                    const authzid_copy = if (authzid_raw.len > 0)
                        try allocator.dupe(u8, authzid_raw)
                    else
                        null;
                    return types.ServerStepResult{
                        .success = .{
                            .token = null,
                            .identity = identity_copy,
                            .authzid = authzid_copy,
                        },
                    };
                } else {
                    return types.ServerStepResult{ .failure = .{ .reason = "invalid_credentials" } };
                }
            },
            else => return types.ServerStepResult{ .failure = .{ .reason = "mechanism_mismatch" } },
        }
    }
};

const MockDB = struct {
    fn lookup(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, user: []const u8) anyerror!?types.Credential {
        if (std.mem.eql(u8, mech, "PLAIN") and std.mem.eql(u8, user, "alice")) {
            const pw = try alloc_.dupe(u8, "secret123");
            return types.Credential{ .plain = .{ .expected_password = pw } };
        }
        return null;
    }
};

test "PLAIN client token format with authzid" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var client = PlainClient{ .options = .{
        .username = "alice",
        .password = "secret123",
        .authzid = "admin",
        .random = test_helpers.testPrng(1),
    } };
    const token = try client.first(allocator);
    defer allocator.free(token);
    try testing.expectEqualStrings("admin\x00alice\x00secret123", token);
}

test "PLAIN client token format without authzid" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var client = PlainClient{ .options = .{
        .username = "alice",
        .password = "secret123",
        .random = test_helpers.testPrng(2),
    } };
    const token = try client.first(allocator);
    defer allocator.free(token);
    try testing.expectEqualStrings("\x00alice\x00secret123", token);
}

test "PLAIN client rejects second first()" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var client = PlainClient{ .options = .{
        .username = "alice",
        .password = "secret123",
        .random = test_helpers.testPrng(3),
    } };
    const token = try client.first(allocator);
    defer allocator.free(token);
    try testing.expectError(error.InvalidState, client.first(allocator));
}

test "PLAIN server success" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var server = PlainServer{ .options = .{ .random = test_helpers.testPrng(4) } };
    const result = try server.step(allocator, "admin\x00alice\x00secret123", MockDB.lookup, null);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            defer if (res.authzid) |az| allocator.free(az);
            try testing.expectEqualStrings("alice", res.identity);
            try testing.expectEqualStrings("admin", res.authzid.?);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "PLAIN server invalid password failure" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var server = PlainServer{ .options = .{ .random = test_helpers.testPrng(5) } };
    const result = try server.step(allocator, "\x00alice\x00wrong", MockDB.lookup, null);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("invalid_credentials", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "PLAIN server malformed token failure" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var server = PlainServer{ .options = .{ .random = test_helpers.testPrng(6) } };
    const result = try server.step(allocator, "no-nulls-here", MockDB.lookup, null);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("malformed_token", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "PLAIN server unknown user failure" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var server = PlainServer{ .options = .{ .random = test_helpers.testPrng(7) } };
    const result = try server.step(allocator, "\x00nobody\x00pw", MockDB.lookup, null);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("user_not_found", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "PLAIN server oversized token" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var server = PlainServer{ .options = .{
        .max_token_size = 16,
        .random = test_helpers.testPrng(8),
    } };
    try testing.expectError(error.TokenTooLarge, server.step(allocator, "a\x00b\x00cccccccccccccccccccc", MockDB.lookup, null));
}
