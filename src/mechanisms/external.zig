const std = @import("std");
const types = @import("../types.zig");
const test_helpers = @import("../test_helpers.zig");

pub const ExternalClient = struct {
    options: types.ClientOptions,

    pub fn first(_: *ExternalClient, allocator: std.mem.Allocator) ![]const u8 {
        return allocator.dupe(u8, "");
    }

    pub fn step(_: *ExternalClient, _: std.mem.Allocator, _: []const u8) !types.ClientStepResult {
        return types.ClientStepResult{ .failure = .{ .reason = "unexpected_challenge" } };
    }
};

pub const ExternalServer = struct {
    options: types.ServerOptions,

    /// The caller extracts the TLS client cert DN BEFORE initializing this
    /// server; the DN reaches this library through the lookup callback, not
    /// through the SASL token. Refuse the connection before SASL if there is
    /// no verified client cert.
    pub fn step(
        self: *ExternalServer,
        allocator: std.mem.Allocator,
        input: []const u8,
        lookup_fn: types.LookupFn,
        ctx: ?*anyopaque,
    ) !types.ServerStepResult {
        if (input.len > self.options.max_token_size) {
            return error.TokenTooLarge;
        }
        const username = if (input.len > 0) input else "anonymous";
        const cred = (try lookup_fn(ctx, allocator, "EXTERNAL", username)) orelse {
            return types.ServerStepResult{ .failure = .{ .reason = "user_not_found" } };
        };
        defer {
            switch (cred) {
                .external => |e| allocator.free(e.authorized_id),
                .plain => |p| allocator.free(p.expected_password),
                .scram_sha256 => |c| allocator.free(c.salt),
                .scram_sha512 => |c| allocator.free(c.salt),
            }
        }

        switch (cred) {
            .external => |e| {
                const identity = try allocator.dupe(u8, e.authorized_id);
                return types.ServerStepResult{
                    .success = .{
                        .token = null,
                        .identity = identity,
                        .authzid = null,
                    },
                };
            },
            else => return types.ServerStepResult{ .failure = .{ .reason = "mechanism_mismatch" } },
        }
    }
};

test "EXTERNAL client first returns empty token" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var client = ExternalClient{ .options = .{
        .username = "x",
        .password = "y",
        .random = test_helpers.testPrng(9),
    } };
    const token = try client.first(allocator);
    defer allocator.free(token);
    try testing.expectEqual(@as(usize, 0), token.len);
}

test "EXTERNAL server success" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var server = ExternalServer{ .options = .{ .random = test_helpers.testPrng(10) } };
    const MockDB = struct {
        fn lookup(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, username: []const u8) anyerror!?types.Credential {
            _ = mech;
            if (std.mem.eql(u8, username, "alice")) {
                const id = try alloc_.dupe(u8, "CN=alice");
                return types.Credential{ .external = .{ .authorized_id = id } };
            }
            return null;
        }
    };
    const result = try server.step(allocator, "alice", MockDB.lookup, null);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            try testing.expectEqualStrings("CN=alice", res.identity);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "EXTERNAL server unknown user failure" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var server = ExternalServer{ .options = .{ .random = test_helpers.testPrng(11) } };
    const MockDB = struct {
        fn lookup(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, username: []const u8) anyerror!?types.Credential {
            _ = alloc_;
            _ = mech;
            _ = username;
            return null;
        }
    };
    const result = try server.step(allocator, "nobody", MockDB.lookup, null);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("user_not_found", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "EXTERNAL server rejects oversized token" {
    const testing = std.testing;
    const allocator = testing.allocator;
    var server = ExternalServer{ .options = .{
        .max_token_size = 4,
        .random = test_helpers.testPrng(12),
    } };
    try testing.expectError(error.TokenTooLarge, server.step(allocator, "toolong", test_helpers.dummyLookup, null));
}
