const std = @import("std");
const types = @import("types.zig");
const plain = @import("mechanisms/plain.zig");
const scram = @import("mechanisms/scram.zig");
const scram_sha512 = @import("mechanisms/scram_sha512.zig");
const oauthbearer = @import("mechanisms/oauthbearer.zig");
const anonymous = @import("mechanisms/anonymous.zig");
const external = @import("mechanisms/external.zig");

/// SASL server context. A tagged union over all supported mechanisms.
/// Stack-allocated — no heap boxing.
pub const Server = union(enum) {
    plain: plain.PlainServer,
    scram_sha256: scram.ScramSha256Server,
    scram_sha512: scram_sha512.ScramSha512Server,
    oauthbearer: oauthbearer.OAuthBearerServer,
    anonymous: anonymous.AnonymousServer,
    external: external.ExternalServer,

    /// Initialize a server for the given mechanism. Returns error.UnsupportedMechanism
    /// if the mechanism is not recognized.
    pub fn init(
        mechanism: []const u8,
        options: types.ServerOptions,
    ) error{UnsupportedMechanism}!Server {
        if (std.mem.eql(u8, mechanism, "PLAIN")) {
            return .{ .plain = .{ .options = options } };
        }
        if (std.mem.eql(u8, mechanism, "SCRAM-SHA-256")) {
            return .{ .scram_sha256 = scram.ScramSha256Server.init(options) };
        }
        if (std.mem.eql(u8, mechanism, "SCRAM-SHA-512")) {
            return .{ .scram_sha512 = scram_sha512.ScramSha512Server.init(options) };
        }
        if (std.mem.eql(u8, mechanism, "OAUTHBEARER")) {
            return .{ .oauthbearer = .{ .options = options } };
        }
        if (std.mem.eql(u8, mechanism, "ANONYMOUS")) {
            return .{ .anonymous = .{ .options = options } };
        }
        if (std.mem.eql(u8, mechanism, "EXTERNAL")) {
            return .{ .external = .{ .options = options } };
        }
        return error.UnsupportedMechanism;
    }

    /// Process a client token and return the next step.
    /// For PLAIN and EXTERNAL, this is the only call — no preceding challenge.
    /// For SCRAM, first call handles client-first, second call handles client-final.
    ///
    /// ctx is opaque caller state forwarded to lookup_fn for most mechanisms.
    /// Exception: for OAUTHBEARER, ctx must be a *types.TokenValidatorCtx and
    /// lookup_fn is ignored (tokens are validated by the callback in ctx).
    pub fn step(
        self: *Server,
        allocator: std.mem.Allocator,
        input: []const u8,
        lookup_fn: types.LookupFn,
        ctx: ?*anyopaque,
    ) !types.ServerStepResult {
        return switch (self.*) {
            .plain => |*s| s.step(allocator, input, lookup_fn, ctx),
            .scram_sha256 => |*s| s.step(allocator, input, lookup_fn, ctx),
            .scram_sha512 => |*s| s.step(allocator, input, lookup_fn, ctx),
            .oauthbearer => |*s| s.step(allocator, input, lookup_fn, ctx),
            .anonymous => |*s| s.step(allocator, input, lookup_fn, ctx),
            .external => |*s| s.step(allocator, input, lookup_fn, ctx),
        };
    }

    /// Frees mechanism-internal heap state (SCRAM nonces/messages). Pass the
    /// same allocator used for step() calls. PLAIN/EXTERNAL are no-ops.
    pub fn deinit(self: *Server, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .plain => {},
            .scram_sha256 => |*s| s.deinit(allocator),
            .scram_sha512 => |*s| s.deinit(allocator),
            .oauthbearer => {},
            .anonymous => {},
            .external => {},
        }
    }
};
