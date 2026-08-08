const std = @import("std");
const types = @import("types.zig");
const plain = @import("mechanisms/plain.zig");
const scram = @import("mechanisms/scram.zig");
const scram_sha512 = @import("mechanisms/scram_sha512.zig");
const oauthbearer = @import("mechanisms/oauthbearer.zig");
const anonymous = @import("mechanisms/anonymous.zig");
const external = @import("mechanisms/external.zig");

/// SASL client context. A tagged union over all supported mechanisms.
/// Stack-allocated — no heap boxing.
pub const Client = union(enum) {
    plain: plain.PlainClient,
    scram_sha256: scram.ScramSha256Client,
    scram_sha512: scram_sha512.ScramSha512Client,
    oauthbearer: oauthbearer.OAuthBearerClient,
    anonymous: anonymous.AnonymousClient,
    external: external.ExternalClient,

    pub fn init(
        mechanism: []const u8,
        options: types.ClientOptions,
    ) error{UnsupportedMechanism}!Client {
        if (std.mem.eql(u8, mechanism, "PLAIN")) {
            return .{ .plain = .{ .options = options } };
        }
        if (std.mem.eql(u8, mechanism, "SCRAM-SHA-256")) {
            return .{ .scram_sha256 = scram.ScramSha256Client.init(options) };
        }
        if (std.mem.eql(u8, mechanism, "SCRAM-SHA-512")) {
            return .{ .scram_sha512 = scram_sha512.ScramSha512Client.init(options) };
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

    /// Generate the first client token. For PLAIN and EXTERNAL this is the
    /// only call. For SCRAM this produces the client-first message; caller
    /// then calls step() with each server message.
    /// Caller frees the returned token.
    pub fn first(
        self: *Client,
        allocator: std.mem.Allocator,
    ) ![]const u8 {
        return switch (self.*) {
            .plain => |*c| c.first(allocator),
            .scram_sha256 => |*c| c.first(allocator),
            .scram_sha512 => |*c| c.first(allocator),
            .oauthbearer => |*c| c.first(allocator),
            .anonymous => |*c| c.first(allocator),
            .external => |*c| c.first(allocator),
        };
    }

    /// Process a server message. For PLAIN/EXTERNAL this should not be called
    /// (the exchange is done after first()).
    pub fn step(
        self: *Client,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) !types.ClientStepResult {
        return switch (self.*) {
            .plain => |*c| c.step(allocator, input),
            .scram_sha256 => |*c| c.step(allocator, input),
            .scram_sha512 => |*c| c.step(allocator, input),
            .oauthbearer => |*c| c.step(allocator, input),
            .anonymous => |*c| c.step(allocator, input),
            .external => |*c| c.step(allocator, input),
        };
    }

    /// Frees mechanism-internal heap state (SCRAM nonces/messages). Pass the
    /// same allocator used for first()/step() calls.
    pub fn deinit(self: *Client, allocator: std.mem.Allocator) void {
        switch (self.*) {
            .plain => {},
            .scram_sha256 => |*c| c.deinit(allocator),
            .scram_sha512 => |*c| c.deinit(allocator),
            .oauthbearer => {},
            .anonymous => {},
            .external => {},
        }
    }
};
