const std = @import("std");
const types = @import("types.zig");
const registry = @import("registry.zig");
pub const Client = @import("Client.zig").Client;
pub const Server = @import("Server.zig").Server;
pub const Credential = types.Credential;
pub const ServerOptions = types.ServerOptions;
pub const ClientOptions = types.ClientOptions;
pub const ServerStepResult = types.ServerStepResult;
pub const ClientStepResult = types.ClientStepResult;
pub const LookupFn = types.LookupFn;
pub const TokenValidatorCtx = types.TokenValidatorCtx;
pub const TokenValidateFn = types.TokenValidateFn;
const test_helpers = @import("test_helpers.zig");
const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = std.crypto.hash.sha2.Sha256;
const HmacSha512 = std.crypto.auth.hmac.sha2.HmacSha512;
const Sha512 = std.crypto.hash.sha2.Sha512;

test "anchor: analyze library modules so their unit tests run" {
    _ = std.testing.refAllDecls(@import("registry.zig"));
    _ = std.testing.refAllDecls(@import("types.zig"));
    _ = std.testing.refAllDecls(@import("saslname.zig"));
    _ = std.testing.refAllDecls(@import("Client.zig"));
    _ = std.testing.refAllDecls(@import("Server.zig"));
    _ = std.testing.refAllDecls(@import("mechanisms/plain.zig"));
    _ = std.testing.refAllDecls(@import("mechanisms/scram.zig"));
    _ = std.testing.refAllDecls(@import("mechanisms/scram_sha512.zig"));
    _ = std.testing.refAllDecls(@import("mechanisms/oauthbearer.zig"));
    _ = std.testing.refAllDecls(@import("mechanisms/anonymous.zig"));
    _ = std.testing.refAllDecls(@import("mechanisms/external.zig"));
    _ = std.testing.refAllDecls(@import("test_helpers.zig"));
}
test "Client.init and Server.init reject unsupported mechanism" {
    const testing = std.testing;
    try testing.expectError(error.UnsupportedMechanism, Client.init("DIGEST-MD5", .{
        .username = "a",
        .password = "b",
        .random = test_helpers.testPrng(30),
    }));
    try testing.expectError(error.UnsupportedMechanism, Server.init("DIGEST-MD5", .{
        .random = test_helpers.testPrng(31),
    }));
}

test "PLAIN end-to-end through tagged unions" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var client = try Client.init("PLAIN", .{
        .username = "alice",
        .password = "secret123",
        .authzid = "admin",
        .random = test_helpers.testPrng(32),
    });
    defer client.deinit(allocator);

    var server = try Server.init("PLAIN", .{
        .random = test_helpers.testPrng(33),
    });
    defer server.deinit(allocator);

    const client_token = try client.first(allocator);
    defer allocator.free(client_token);

    const MockDB = struct {
        fn lookup(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, user: []const u8) anyerror!?Credential {
            if (std.mem.eql(u8, mech, "PLAIN") and std.mem.eql(u8, user, "alice")) {
                const pw = try alloc_.dupe(u8, "secret123");
                return Credential{ .plain = .{ .expected_password = pw } };
            }
            return null;
        }
    };

    const result = try server.step(allocator, client_token, MockDB.lookup, null);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            defer if (res.authzid) |az| allocator.free(az);
            try testing.expectEqualStrings("alice", res.identity);
            try testing.expectEqualStrings("admin", res.authzid.?);
        },
        else => return error.TestFailed,
    }
}

test "SCRAM-SHA-256 end-to-end through tagged unions with authzid" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var client = try Client.init("SCRAM-SHA-256", .{
        .username = "alice",
        .password = "s3cret",
        .authzid = "admin",
        .random = test_helpers.testPrng(34),
    });
    defer client.deinit(allocator);

    var server = try Server.init("SCRAM-SHA-256", .{
        .random = test_helpers.testPrng(35),
    });
    defer server.deinit(allocator);

    const MockDB = struct {
        fn lookup(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, username: []const u8) anyerror!?Credential {
            if (std.mem.eql(u8, mech, "SCRAM-SHA-256") and std.mem.eql(u8, username, "alice")) {
                var salted: [32]u8 = undefined;
                try std.crypto.pwhash.pbkdf2(&salted, "s3cret", "saltysalt", 4096, HmacSha256);
                var ck: [32]u8 = undefined;
                HmacSha256.create(&ck, "Client Key", &salted);
                var sk: [32]u8 = undefined;
                Sha256.hash(&ck, &sk, .{});
                var svk: [32]u8 = undefined;
                HmacSha256.create(&svk, "Server Key", &salted);
                const salt = try alloc_.dupe(u8, "saltysalt");
                return Credential{ .scram_sha256 = .{
                    .stored_key = sk,
                    .server_key = svk,
                    .salt = salt,
                    .iterations = 4096,
                } };
            }
            return null;
        }
    };

    const first = try client.first(allocator);
    defer allocator.free(first);

    const c1 = try server.step(allocator, first, MockDB.lookup, null);
    const challenge = switch (c1) {
        .challenge => |tok| tok,
        else => return error.TestUnexpectedResult,
    };
    defer allocator.free(challenge);

    const c2 = try client.step(allocator, challenge);
    const final_msg = switch (c2) {
        .continuation => |tok| tok,
        else => return error.TestUnexpectedResult,
    };
    defer allocator.free(final_msg);

    const c3 = try server.step(allocator, final_msg, MockDB.lookup, null);
    const server_result = switch (c3) {
        .success => |res| res,
        else => return error.TestUnexpectedResult,
    };
    defer allocator.free(server_result.identity);
    defer if (server_result.authzid) |az| allocator.free(az);
    defer if (server_result.token) |tok| allocator.free(tok);
    try testing.expectEqualStrings("alice", server_result.identity);
    try testing.expectEqualStrings("admin", server_result.authzid.?);
    try testing.expect(server_result.token != null);

    const server_final_msg = try std.fmt.allocPrint(allocator, "v={s}", .{server_result.token.?});
    defer allocator.free(server_final_msg);

    const c4 = try client.step(allocator, server_final_msg);
    try testing.expect(c4 == .success);
}

test "EXTERNAL end-to-end through tagged unions" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var client = try Client.init("EXTERNAL", .{
        .username = "ignored",
        .password = "ignored",
        .random = test_helpers.testPrng(36),
    });
    defer client.deinit(allocator);

    var server = try Server.init("EXTERNAL", .{
        .random = test_helpers.testPrng(37),
    });
    defer server.deinit(allocator);

    const client_token = try client.first(allocator);
    defer allocator.free(client_token);
    try testing.expectEqual(@as(usize, 0), client_token.len);

    const MockDB = struct {
        fn lookup(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, username: []const u8) anyerror!?Credential {
            if (std.mem.eql(u8, mech, "EXTERNAL") and std.mem.eql(u8, username, "alice")) {
                const id = try alloc_.dupe(u8, "CN=alice");
                return Credential{ .external = .{ .authorized_id = id } };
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

test "mechanismName returns correct strings" {
    const testing = std.testing;

    var server = try Server.init("PLAIN", .{ .random = test_helpers.testPrng(40) });
    try testing.expectEqualStrings("PLAIN", registry.serverMechanismName(server));

    server = try Server.init("SCRAM-SHA-256", .{ .random = test_helpers.testPrng(41) });
    try testing.expectEqualStrings("SCRAM-SHA-256", registry.serverMechanismName(server));

    server = try Server.init("SCRAM-SHA-512", .{ .random = test_helpers.testPrng(43) });
    try testing.expectEqualStrings("SCRAM-SHA-512", registry.serverMechanismName(server));

    server = try Server.init("OAUTHBEARER", .{ .random = test_helpers.testPrng(44) });
    try testing.expectEqualStrings("OAUTHBEARER", registry.serverMechanismName(server));

    server = try Server.init("ANONYMOUS", .{ .random = test_helpers.testPrng(45) });
    try testing.expectEqualStrings("ANONYMOUS", registry.serverMechanismName(server));

    server = try Server.init("EXTERNAL", .{ .random = test_helpers.testPrng(42) });
    try testing.expectEqualStrings("EXTERNAL", registry.serverMechanismName(server));
}

test "SCRAM server rejects oversized token" {
    const testing = std.testing;
    var server = try Server.init("SCRAM-SHA-256", .{
        .random = test_helpers.testPrng(99),
        .max_token_size = 10,
    });

    const MockDB = struct {
        fn notFound(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, user: []const u8) anyerror!?Credential {
            _ = alloc_;
            _ = mech;
            _ = user;
            return null;
        }
    };

    const big_token = [_]u8{0x41} ** 100;
    try testing.expectError(error.TokenTooLarge, server.step(
        testing.allocator, &big_token, MockDB.notFound, null,
    ));
}

test "SCRAM-SHA-512 end-to-end through tagged unions" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var client = try Client.init("SCRAM-SHA-512", .{
        .username = "alice",
        .password = "s3cret",
        .random = test_helpers.testPrng(77),
    });
    defer client.deinit(allocator);

    var server = try Server.init("SCRAM-SHA-512", .{
        .random = test_helpers.testPrng(78),
    });
    defer server.deinit(allocator);

    const MockDB = struct {
        fn lookup(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, username: []const u8) anyerror!?Credential {
            if (std.mem.eql(u8, mech, "SCRAM-SHA-512") and std.mem.eql(u8, username, "alice")) {
                var salted: [64]u8 = undefined;
                try std.crypto.pwhash.pbkdf2(&salted, "s3cret", "saltysalt", 4096, HmacSha512);
                var ck: [64]u8 = undefined;
                HmacSha512.create(&ck, "Client Key", &salted);
                var sk: [64]u8 = undefined;
                Sha512.hash(&ck, &sk, .{});
                var svk: [64]u8 = undefined;
                HmacSha512.create(&svk, "Server Key", &salted);
                const salt = try alloc_.dupe(u8, "saltysalt");
                return Credential{ .scram_sha512 = .{
                    .stored_key = sk,
                    .server_key = svk,
                    .salt = salt,
                    .iterations = 4096,
                } };
            }
            return null;
        }
    };

    const first = try client.first(allocator);
    defer allocator.free(first);

    const c1 = try server.step(allocator, first, MockDB.lookup, null);
    const challenge = switch (c1) {
        .challenge => |tok| tok,
        else => return error.TestUnexpectedResult,
    };
    defer allocator.free(challenge);

    const c2 = try client.step(allocator, challenge);
    const final_msg = switch (c2) {
        .continuation => |tok| tok,
        else => return error.TestUnexpectedResult,
    };
    defer allocator.free(final_msg);

    const c3 = try server.step(allocator, final_msg, MockDB.lookup, null);
    const server_result = switch (c3) {
        .success => |res| res,
        else => return error.TestUnexpectedResult,
    };
    defer allocator.free(server_result.identity);
    defer if (server_result.authzid) |az| allocator.free(az);
    defer if (server_result.token) |tok| allocator.free(tok);
    try testing.expectEqualStrings("alice", server_result.identity);
    try testing.expect(server_result.token != null);

    const server_final_msg = try std.fmt.allocPrint(allocator, "v={s}", .{server_result.token.?});
    defer allocator.free(server_final_msg);

    const c4 = try client.step(allocator, server_final_msg);
    try testing.expect(c4 == .success);
}

test "ANONYMOUS end-to-end through tagged unions" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var client = try Client.init("ANONYMOUS", .{
        .username = "trace-info",
        .password = "ignored",
        .random = test_helpers.testPrng(300),
    });
    defer client.deinit(allocator);

    var server = try Server.init("ANONYMOUS", .{
        .random = test_helpers.testPrng(301),
    });
    defer server.deinit(allocator);

    const client_token = try client.first(allocator);
    defer allocator.free(client_token);
    try testing.expectEqual(@as(usize, 0), client_token.len);

    const result = try server.step(allocator, client_token, test_helpers.dummyLookup, null);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            try testing.expectEqualStrings("anonymous", res.identity);
            try testing.expect(res.token == null);
            try testing.expect(res.authzid == null);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER end-to-end through tagged unions" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var client = try Client.init("OAUTHBEARER", .{
        .username = "ignored",
        .password = "ignored",
        .authzid = "admin",
        .token = "ya29.valid-token",
        .host = "kafka.example.com",
        .port = 9092,
        .random = test_helpers.testPrng(302),
    });
    defer client.deinit(allocator);

    var server = try Server.init("OAUTHBEARER", .{
        .random = test_helpers.testPrng(303),
    });
    defer server.deinit(allocator);

    const MockValidator = struct {
        fn validate(ctx: ?*anyopaque, alloc_: std.mem.Allocator, tok: []const u8, az: ?[]const u8) anyerror!?[]const u8 {
            _ = ctx;
            if (std.mem.eql(u8, tok, "ya29.valid-token") and az != null and std.mem.eql(u8, az.?, "admin")) {
                return try alloc_.dupe(u8, "alice");
            }
            return null;
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = MockValidator.validate, .ctx = null };

    const client_token = try client.first(allocator);
    defer allocator.free(client_token);

    const result = try server.step(allocator, client_token, test_helpers.dummyLookup, &vctx);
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

test "OAUTHBEARER end-to-end invalid token through tagged unions" {
    const testing = std.testing;
    const allocator = testing.allocator;

    var client = try Client.init("OAUTHBEARER", .{
        .username = "ignored",
        .password = "ignored",
        .token = "ya29.bad-token",
        .host = "kafka.example.com",
        .random = test_helpers.testPrng(304),
    });
    defer client.deinit(allocator);

    var server = try Server.init("OAUTHBEARER", .{
        .random = test_helpers.testPrng(305),
    });
    defer server.deinit(allocator);

    const MockValidator = struct {
        fn validate(ctx: ?*anyopaque, alloc_: std.mem.Allocator, tok: []const u8, az: ?[]const u8) anyerror!?[]const u8 {
            _ = ctx;
            _ = alloc_;
            _ = tok;
            _ = az;
            return null; // reject everything
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = MockValidator.validate, .ctx = null };

    const client_token = try client.first(allocator);
    defer allocator.free(client_token);

    const result = try server.step(allocator, client_token, test_helpers.dummyLookup, &vctx);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("invalid_token", f.reason),
        else => return error.TestUnexpectedResult,
    }
}
