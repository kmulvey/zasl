const std = @import("std");
const types = @import("../types.zig");
const test_helpers = @import("../test_helpers.zig");
const saslname = @import("../saslname.zig");

/// OAUTHBEARER SASL client (RFC 7628).
/// Sends the bearer token in a single first() call. No step() calls needed.
pub const OAuthBearerClient = struct {
    options: types.ClientOptions,

    /// Constructs the RFC 7628 §3.1 client message:
    ///   n,a=<authzid>,\x01host=<host>\x01port=<port>\x01auth=Bearer <token>\x01\x01
    /// Without authzid:
    ///   n,,\x01host=<host>\x01port=<port>\x01auth=Bearer <token>\x01\x01
    pub fn first(self: *OAuthBearerClient, allocator: std.mem.Allocator) ![]const u8 {
        const gs2 = if (self.options.authzid) |az| blk: {
            const az_esc = try saslname.escapeSaslName(allocator, az);
            defer allocator.free(az_esc);
            break :blk try std.fmt.allocPrint(allocator, "n,a={s},", .{az_esc});
        } else try allocator.dupe(u8, "n,,");
        errdefer allocator.free(gs2);

        const host = self.options.host orelse "";
        const port = self.options.port orelse 0;
        const token = self.options.token orelse "";

        // Port is encoded as decimal string only when non-zero.
        if (port != 0) {
            const msg = try std.fmt.allocPrint(allocator, "{s}\x01host={s}\x01port={d}\x01auth=Bearer {s}\x01\x01", .{ gs2, host, port, token });
            allocator.free(gs2);
            return msg;
        } else {
            const msg = try std.fmt.allocPrint(allocator, "{s}\x01host={s}\x01auth=Bearer {s}\x01\x01", .{ gs2, host, token });
            allocator.free(gs2);
            return msg;
        }
    }

    pub fn step(_: *OAuthBearerClient, _: std.mem.Allocator, _: []const u8) !types.ClientStepResult {
        return types.ClientStepResult{ .failure = .{ .reason = "unexpected_challenge" } };
    }
};

/// OAUTHBEARER SASL server (RFC 7628).
/// Validates the bearer token via TokenValidateFn (received through ctx as
/// *TokenValidatorCtx). Ignores lookup_fn.
pub const OAuthBearerServer = struct {
    options: types.ServerOptions,

    pub fn step(
        self: *OAuthBearerServer,
        allocator: std.mem.Allocator,
        input: []const u8,
        lookup_fn: types.LookupFn,
        ctx: ?*anyopaque,
    ) !types.ServerStepResult {
        _ = lookup_fn;

        // Check for a missing validator ctx first — it's a configuration
        // error that should not be obscured by a token-size error.
        const vctx: *types.TokenValidatorCtx = @ptrCast(@alignCast(
            ctx orelse return types.ServerStepResult{ .failure = .{ .reason = "missing_validator" } },
        ));

        if (input.len > self.options.max_token_size) return error.TokenTooLarge;

        // Find the first \x01 — everything before it is the gs2 header.
        const gs2_end = std.mem.indexOfScalar(u8, input, 0x01) orelse
            return types.ServerStepResult{ .failure = .{ .reason = "malformed_token" } };
        const gs2 = input[0..gs2_end];

        // Parse authzid from gs2 header: "n,a=<value>," or "n,,"
        var authzid: ?[]const u8 = null;
        if (std.mem.startsWith(u8, gs2, "n,,")) {
            // no authzid
        } else if (std.mem.startsWith(u8, gs2, "n,a=")) {
            // RFC 7628 gs2-header grammar requires the trailing ',' — reject
            // "n,a=" and "n,a=x" before slicing to avoid a bounds panic.
            if (gs2.len < 5 or gs2[gs2.len - 1] != ',') {
                return types.ServerStepResult{ .failure = .{ .reason = "malformed_token" } };
            }
            const az_raw = gs2[4 .. gs2.len - 1]; // strip trailing comma
            if (az_raw.len > 0) {
                authzid = saslname.unescapeSaslName(allocator, az_raw) catch
                    return types.ServerStepResult{ .failure = .{ .reason = "malformed_token" } };
            }
        } else {
            return types.ServerStepResult{ .failure = .{ .reason = "malformed_token" } };
        }
        // authzid (if any) is heap-allocated by unescapeSaslName. A plain defer
        // frees it on every exit path (error returns, normal failure returns).
        // On the success path we null it out so the defer becomes a no-op and
        // ownership transfers to the caller via the success payload.
        defer if (authzid) |az| allocator.free(az);

        // Parse kv-pairs from the rest. The final kv-pair ends with \x01\x01.
        const kv_section = input[gs2_end + 1 ..];
        if (kv_section.len < 1 or kv_section[kv_section.len - 1] != 0x01) {
            return types.ServerStepResult{ .failure = .{ .reason = "malformed_token" } };
        }

        var token: ?[]const u8 = null;
        var it = std.mem.splitScalar(u8, kv_section, 0x01);
        while (it.next()) |kv| {
            if (kv.len == 0) continue; // trailing \x01 after final pair
            if (std.mem.startsWith(u8, kv, "auth=Bearer ")) {
                token = kv["auth=Bearer ".len..];
            } else if (std.mem.startsWith(u8, kv, "auth=")) {
                // Non-Bearer auth type — RFC 7628 §3.1 only defines Bearer.
                return types.ServerStepResult{ .failure = .{ .reason = "unsupported_token_type" } };
            }
            // host= and port= are validated by the token service, not us.
        }

        const tok = token orelse return types.ServerStepResult{ .failure = .{ .reason = "missing_token" } };

        const identity = (try vctx.validate_fn(vctx.ctx, allocator, tok, authzid)) orelse {
            return types.ServerStepResult{ .failure = .{ .reason = "invalid_token" } };
        };
        // Defer frees authzid on the path above (invalid_token). On the success
        // path we move authzid out so defer sees null.

        const az = authzid;
        authzid = null;
        return types.ServerStepResult{
            .success = .{
                .token = null,
                .identity = identity,
                .authzid = az,
            },
        };
    }
};

// --- Tests -----------------------------------------------------------------

const testing = std.testing;

test "OAUTHBEARER client produces correct format with authzid" {
    const allocator = testing.allocator;
    var client = OAuthBearerClient{ .options = .{
        .username = "ignored",
        .password = "ignored",
        .authzid = "user@example.com",
        .token = "ya29.some-token",
        .host = "kafka.example.com",
        .port = 9092,
        .random = test_helpers.testPrng(200),
    } };
    const token = try client.first(allocator);
    defer allocator.free(token);
    const expected = "n,a=user@example.com,\x01host=kafka.example.com\x01port=9092\x01auth=Bearer ya29.some-token\x01\x01";
    try testing.expectEqualStrings(expected, token);
}

test "OAUTHBEARER client produces correct format without authzid or port" {
    const allocator = testing.allocator;
    var client = OAuthBearerClient{ .options = .{
        .username = "ignored",
        .password = "ignored",
        .token = "ya29.some-token",
        .host = "kafka.example.com",
        .random = test_helpers.testPrng(201),
    } };
    const token = try client.first(allocator);
    defer allocator.free(token);
    const expected = "n,,\x01host=kafka.example.com\x01auth=Bearer ya29.some-token\x01\x01";
    try testing.expectEqualStrings(expected, token);
}

test "OAUTHBEARER server validates token and returns identity" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(202) } };

    const MockValidator = struct {
        fn validate(ctx: ?*anyopaque, alloc_: std.mem.Allocator, tok: []const u8, az: ?[]const u8) anyerror!?[]const u8 {
            _ = ctx;
            _ = az;
            if (std.mem.eql(u8, tok, "ya29.some-token")) {
                return try alloc_.dupe(u8, "alice");
            }
            return null;
        }
    };

    var vctx = types.TokenValidatorCtx{ .validate_fn = MockValidator.validate, .ctx = null };

    const input = "n,,\x01host=kafka.example.com\x01auth=Bearer ya29.some-token\x01\x01";
    const result = try server.step(allocator, input, test_helpers.dummyLookup, &vctx);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            try testing.expectEqualStrings("alice", res.identity);
            try testing.expect(res.authzid == null);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server rejects invalid token" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(203) } };

    const MockValidator = struct {
        fn validate(ctx: ?*anyopaque, alloc_: std.mem.Allocator, tok: []const u8, az: ?[]const u8) anyerror!?[]const u8 {
            _ = ctx;
            _ = alloc_;
            _ = tok;
            _ = az;
            return null; // always reject
        }
    };

    var vctx = types.TokenValidatorCtx{ .validate_fn = MockValidator.validate, .ctx = null };

    const input = "n,,\x01host=kafka.example.com\x01auth=Bearer bad-token\x01\x01";
    const result = try server.step(allocator, input, test_helpers.dummyLookup, &vctx);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("invalid_token", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server rejects malformed token (missing auth=)" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(204) } };

    const MockValidator = struct {
        fn validate(ctx: ?*anyopaque, alloc_: std.mem.Allocator, tok: []const u8, az: ?[]const u8) anyerror!?[]const u8 {
            _ = ctx;
            _ = alloc_;
            _ = tok;
            _ = az;
            return null;
        }
    };

    var vctx = types.TokenValidatorCtx{ .validate_fn = MockValidator.validate, .ctx = null };

    const input = "n,,\x01host=localhost\x01\x01";
    const result = try server.step(allocator, input, test_helpers.dummyLookup, &vctx);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("missing_token", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server validates token with authzid" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(205) } };

    const MockValidator = struct {
        fn validate(ctx: ?*anyopaque, alloc_: std.mem.Allocator, tok: []const u8, az: ?[]const u8) anyerror!?[]const u8 {
            _ = ctx;
            if (std.mem.eql(u8, tok, "token123") and az != null and std.mem.eql(u8, az.?, "admin")) {
                return try alloc_.dupe(u8, "alice");
            }
            return null;
        }
    };

    var vctx = types.TokenValidatorCtx{ .validate_fn = MockValidator.validate, .ctx = null };

    const input = "n,a=admin,\x01host=kafka.example.com\x01auth=Bearer token123\x01\x01";
    const result = try server.step(allocator, input, test_helpers.dummyLookup, &vctx);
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

test "OAUTHBEARER server rejects oversized token" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{
        .max_token_size = 10,
        .random = test_helpers.testPrng(206),
    } };
    const Validator = struct {
        fn v(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: ?[]const u8) anyerror!?[]const u8 {
            return null;
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = Validator.v, .ctx = null };
    try testing.expectError(error.TokenTooLarge, server.step(
        allocator,
        "n,," ++ ("\x01" ** 100),
        test_helpers.dummyLookup,
        &vctx,
    ));
}

test "OAUTHBEARER server rejects non-Bearer token type" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(207) } };

    const Validator = struct {
        fn v(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: ?[]const u8) anyerror!?[]const u8 {
            return null;
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = Validator.v, .ctx = null };

    const input = "n,,\x01auth=Basic dXNlcjpwYXNz\x01\x01";
    const result = try server.step(allocator, input, test_helpers.dummyLookup, &vctx);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("unsupported_token_type", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server rejects missing validator ctx" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(208) } };

    const input = "n,,\x01auth=Bearer token\x01\x01";
    const result = try server.step(allocator, input, test_helpers.dummyLookup, null);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("missing_validator", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server rejects gs2 header without trailing comma" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(209) } };

    const Validator = struct {
        fn v(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: ?[]const u8) anyerror!?[]const u8 {
            return null;
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = Validator.v, .ctx = null };

    // "n,a=" truncated header would previously panic in gs2[4..len-1].
    const result = try server.step(allocator, "n,a=\x01auth=Bearer x\x01\x01", test_helpers.dummyLookup, &vctx);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("malformed_token", f.reason),
        else => return error.TestUnexpectedResult,
    }

    const result2 = try server.step(allocator, "n,a=x\x01auth=Bearer x\x01\x01", test_helpers.dummyLookup, &vctx);
    switch (result2) {
        .failure => |f| try testing.expectEqualStrings("malformed_token", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server rejects kv section without trailing terminator" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(210) } };

    const Validator = struct {
        fn v(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: ?[]const u8) anyerror!?[]const u8 {
            return null;
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = Validator.v, .ctx = null };

    const result = try server.step(allocator, "n,,\x01auth=Bearer x", test_helpers.dummyLookup, &vctx);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("malformed_token", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER client saslname-escapes authzid in gs2 header" {
    const allocator = testing.allocator;
    var client = OAuthBearerClient{ .options = .{
        .username = "ignored",
        .password = "ignored",
        .authzid = "CN=alice,OU=eng",
        .token = "ya29.some-token",
        .host = "kafka.example.com",
        .random = test_helpers.testPrng(211),
    } };
    const token = try client.first(allocator);
    defer allocator.free(token);

    // The gs2 header must contain the saslname-escaped form:
    //   , → =2C, = → =3D
    try std.testing.expect(std.mem.startsWith(u8, token, "n,a=CN=3Dalice=2COU=3Deng,"));
    // The kv-pairs follow after \x01
    try std.testing.expect(std.mem.indexOfScalar(u8, token, 0x01) != null);
}

test "OAUTHBEARER server unescapes authzid from gs2 header" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(212) } };

    const MockValidator = struct {
        fn validate(ctx: ?*anyopaque, alloc_: std.mem.Allocator, tok: []const u8, az: ?[]const u8) anyerror!?[]const u8 {
            _ = ctx;
            if (std.mem.eql(u8, tok, "token") and az != null and std.mem.eql(u8, az.?, "CN=alice,OU=eng")) {
                return try alloc_.dupe(u8, "alice");
            }
            return null;
        }
    };

    var vctx = types.TokenValidatorCtx{ .validate_fn = MockValidator.validate, .ctx = null };

    // Input has saslname-escaped authzid: , → =2C, = → =3D
    const input = "n,a=CN=3Dalice=2COU=3Deng,\x01auth=Bearer token\x01\x01";
    const result = try server.step(allocator, input, test_helpers.dummyLookup, &vctx);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            defer if (res.authzid) |az| allocator.free(az);
            try std.testing.expectEqualStrings("alice", res.identity);
            try std.testing.expectEqualStrings("CN=alice,OU=eng", res.authzid.?);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server rejects malformed escaped authzid" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(213) } };

    const Validator = struct {
        fn v(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: ?[]const u8) anyerror!?[]const u8 {
            return null;
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = Validator.v, .ctx = null };

    // =ZZ is not a legal saslname escape — the server must reject it.
    const result = try server.step(allocator, "n,a=bad=ZZ,\x01auth=Bearer token\x01\x01", test_helpers.dummyLookup, &vctx);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("malformed_token", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server frees authzid on invalid token" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(214) } };

    const Validator = struct {
        fn v(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: ?[]const u8) anyerror!?[]const u8 {
            return null; // reject the token even though authzid parses fine
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = Validator.v, .ctx = null };

    // authzid "admin" is parsed + heap-allocated; the explicit free in the
    // invalid_token branch must release it (testing.allocator fails on leaks).
    const result = try server.step(allocator, "n,a=admin,\x01auth=Bearer bad\x01\x01", test_helpers.dummyLookup, &vctx);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("invalid_token", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "OAUTHBEARER server frees authzid on non-error failure paths" {
    const allocator = testing.allocator;
    var server = OAuthBearerServer{ .options = .{ .random = test_helpers.testPrng(215) } };

    const Validator = struct {
        fn v(_: ?*anyopaque, _: std.mem.Allocator, _: []const u8, _: ?[]const u8) anyerror!?[]const u8 {
            return null;
        }
    };
    var vctx = types.TokenValidatorCtx{ .validate_fn = Validator.v, .ctx = null };

    // Each input parses a heap-allocated authzid ("admin") before failing on
    // the kv section via a normal (non-error) return — errdefer must not be
    // relied on here. testing.allocator fails the test on any leak.
    const cases = [_][]const u8{
        "n,a=admin,\x01auth=Bearer",            // kv section missing trailing \x01
        "n,a=admin,\x01auth=Basic x\x01\x01",   // unsupported token type
        "n,a=admin,\x01host=localhost\x01\x01", // missing auth=
    };
    for (cases) |input| {
        const result = try server.step(allocator, input, test_helpers.dummyLookup, &vctx);
        switch (result) {
            .failure => {},
            else => return error.TestUnexpectedResult,
        }
    }
}
