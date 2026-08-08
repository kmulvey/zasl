const std = @import("std");
const errors_mod = @import("errors.zig");
pub const Credential = union(enum) {
    plain: struct { expected_password: []const u8 },
    scram_sha256: struct { stored_key: [32]u8, server_key: [32]u8, salt: []const u8, iterations: u32 },
    scram_sha512: struct { stored_key: [64]u8, server_key: [64]u8, salt: []const u8, iterations: u32 },
    external: struct { authorized_id: []const u8 },
};
pub const LookupFn = *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, mechanism: []const u8, username: []const u8) anyerror!?Credential;

/// OAUTHBEARER token validation callback (RFC 7628 §3.2).
/// Called by the OAUTHBEARER server to validate a bearer token. Returns an
/// owned identity string (caller frees) or null if the token is invalid.
/// The authzid parameter is borrowed — validators must not free or retain it.
pub const TokenValidateFn = *const fn (ctx: ?*anyopaque, allocator: std.mem.Allocator, token: []const u8, authzid: ?[]const u8) anyerror!?[]const u8;

/// OAUTHBEARER server context bundle. Pass a pointer to this as the `ctx`
/// parameter of Server.step(). The OAUTHBEARER server ignores lookup_fn and
/// uses this instead.
pub const TokenValidatorCtx = struct {
    validate_fn: TokenValidateFn,
    ctx: ?*anyopaque,
};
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
    channel_binding: ?ChannelBinding = null, // v2
};
/// Client configuration. random is REQUIRED (same reason as ServerOptions).
///
/// Per-mechanism field usage:
///   PLAIN:          username, password, authzid — all used
///   SCRAM-SHA-256:  username, password, authzid — all used
///   SCRAM-SHA-512:  username, password, authzid — all used
///   EXTERNAL:       all identity fields ignored (comes from TLS)
///   ANONYMOUS:      all identity fields ignored (trace via username)
///   OAUTHBEARER:    token, host, port, authzid used; username/password ignored
pub const ClientOptions = struct {
    username: []const u8,
    password: []const u8,
    authzid: ?[]const u8 = null,
    max_token_size: usize = errors_mod.DEFAULT_MAX_TOKEN_SIZE,
    random: std.Random,
    channel_binding: ?ChannelBinding = null, // v2
    /// OAUTHBEARER bearer token. Ignored by all other mechanisms.
    token: ?[]const u8 = null,
    /// OAUTHBEARER server hostname. Ignored by all other mechanisms.
    host: ?[]const u8 = null,
    /// OAUTHBEARER server port. Ignored by all other mechanisms.
    port: ?u16 = null,
};

/// Channel binding binds the SASL exchange to the TLS session, preventing
/// MITM relay attacks. Reserved for v2 — the type is defined so callers can
/// compile against it, but no mechanism reads these fields yet.
pub const ChannelBinding = struct {
    cb_type: enum { tls_unique, tls_server_end_point },
    data: []const u8,
};

test "Credential and Options shapes" {
    const testing = std.testing;
    var prng = std.Random.DefaultPrng.init(99);
    const opts: ServerOptions = .{ .random = prng.random() };
    try testing.expectEqual(@as(usize, 4096), opts.max_token_size);
    const cred = Credential{ .plain = .{ .expected_password = "pw" } };
    try testing.expectEqualStrings("pw", cred.plain.expected_password);
}
