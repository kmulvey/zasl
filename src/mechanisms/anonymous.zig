const std = @import("std");
const types = @import("../types.zig");
const test_helpers = @import("../test_helpers.zig");

/// ANONYMOUS SASL client (RFC 4505).
/// Sends an optional trace string in first(). No step() calls needed —
/// the exchange completes after first().
pub const AnonymousClient = struct {
    options: types.ClientOptions,

    /// Returns the trace string. v1 sends an empty trace; username is
    /// reserved for future trace usage.
    pub fn first(self: *AnonymousClient, allocator: std.mem.Allocator) ![]const u8 {
        _ = self;
        return allocator.dupe(u8, "");
    }

    pub fn step(_: *AnonymousClient, _: std.mem.Allocator, _: []const u8) !types.ClientStepResult {
        return types.ClientStepResult{ .failure = .{ .reason = "unexpected_challenge" } };
    }
};

/// ANONYMOUS SASL server (RFC 4505).
/// Accepts any client input (trace info is ignored) and returns success with
/// identity = "anonymous". No credentials, no callbacks required.
pub const AnonymousServer = struct {
    options: types.ServerOptions,

    pub fn step(
        self: *AnonymousServer,
        allocator: std.mem.Allocator,
        input: []const u8,
        lookup_fn: types.LookupFn,
        ctx: ?*anyopaque,
    ) !types.ServerStepResult {
        _ = lookup_fn;
        _ = ctx;
        if (input.len > self.options.max_token_size) {
            return error.TokenTooLarge;
        }
        const identity = try allocator.dupe(u8, "anonymous");
        return types.ServerStepResult{
            .success = .{
                .token = null,
                .identity = identity,
                .authzid = null,
            },
        };
    }
};

// --- Tests -----------------------------------------------------------------

test "ANONYMOUS client returns empty token" {
    const allocator = std.testing.allocator;
    var client = AnonymousClient{ .options = .{
        .username = "trace@example.com",
        .password = "",
        .random = test_helpers.testPrng(100),
    } };
    const token = try client.first(allocator);
    defer allocator.free(token);
    try std.testing.expectEqual(@as(usize, 0), token.len);
}

test "ANONYMOUS server returns success with anonymous identity" {
    const allocator = std.testing.allocator;
    var server = AnonymousServer{ .options = .{ .random = test_helpers.testPrng(101) } };
    const result = try server.step(allocator, "trace-info", test_helpers.dummyLookup, null);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            try std.testing.expectEqualStrings("anonymous", res.identity);
            try std.testing.expect(res.token == null);
            try std.testing.expect(res.authzid == null);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "ANONYMOUS server ignores trace info" {
    const allocator = std.testing.allocator;
    var server = AnonymousServer{ .options = .{ .random = test_helpers.testPrng(102) } };
    // Should still succeed even with arbitrary trace input
    const result = try server.step(allocator, "anything-at-all", test_helpers.dummyLookup, null);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            try std.testing.expectEqualStrings("anonymous", res.identity);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "ANONYMOUS server rejects oversized token" {
    const allocator = std.testing.allocator;
    var server = AnonymousServer{ .options = .{
        .max_token_size = 4,
        .random = test_helpers.testPrng(103),
    } };
    try std.testing.expectError(error.TokenTooLarge, server.step(allocator, "toolong", test_helpers.dummyLookup, null));
}
