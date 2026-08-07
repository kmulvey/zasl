const std = @import("std");
const errors_mod = @import("errors.zig");
pub const Credential = union(enum) {
    plain: struct { expected_password: []const u8 },
    scram_sha256: struct { stored_key: [32]u8, server_key: [32]u8, salt: []const u8, iterations: u32 },
    external: struct { authorized_id: []const u8 },
};
pub const LookupFn = *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, mechanism: []const u8, username: []const u8) anyerror!?Credential;
pub const ServerStepResult = union(enum) {
    challenge: []const u8,
    success: struct { token: ?[]const u8 = null, identity: []const u8, authzid: ?[]const u8 = null },
    failure: struct { reason: []const u8 },
};
pub const ClientStepResult = union(enum) {
    continuation: []const u8,
    success: void,
    server_signature_mismatch: void,
    failure: struct { reason: []const u8 },
};
pub const ServerOptions = struct {
    max_token_size: usize = errors_mod.DEFAULT_MAX_TOKEN_SIZE,
    random: std.Random,
};
/// Client configuration. random is REQUIRED (same reason as ServerOptions).
///
/// Note: for the EXTERNAL mechanism, username and password are ignored —
/// the identity comes from the transport layer (TLS client cert). They are
/// still required fields so a single ClientOptions type serves all mechanisms.
pub const ClientOptions = struct {
    username: []const u8,
    password: []const u8,
    authzid: ?[]const u8 = null,
    max_token_size: usize = errors_mod.DEFAULT_MAX_TOKEN_SIZE,
    random: std.Random,
};

test "Credential and Options shapes" {
    const testing = std.testing;
    var prng = std.Random.DefaultPrng.init(99);
    const opts: ServerOptions = .{ .random = prng.random() };
    try testing.expectEqual(@as(usize, 4096), opts.max_token_size);
    const cred = Credential{ .plain = .{ .expected_password = "pw" } };
    try testing.expectEqualStrings("pw", cred.plain.expected_password);
}
