const std = @import("std");
const types = @import("../types.zig");

// Placeholder state machines; replaced in Tasks 6 and 7.
// The tagged unions in Server.zig/Client.zig need these types to compile.

pub const ScramSha256Client = struct {
    options: types.ClientOptions,
    state: union(enum) {
        initial: void,
        awaiting_server_first: void,
        awaiting_server_final: void,
        done: void,
    },

    pub fn init(options: types.ClientOptions) ScramSha256Client {
        return .{ .options = options, .state = .{ .initial = {} } };
    }

    pub fn deinit(self: *ScramSha256Client, allocator: std.mem.Allocator) void {
        _ = self;
        _ = allocator;
    }

    pub fn first(self: *ScramSha256Client, allocator: std.mem.Allocator) ![]const u8 {
        _ = self;
        _ = allocator;
        return error.AuthenticationFailed;
    }

    pub fn step(self: *ScramSha256Client, allocator: std.mem.Allocator, input: []const u8) !types.ClientStepResult {
        _ = self;
        _ = allocator;
        _ = input;
        return error.AuthenticationFailed;
    }
};

pub const ScramSha256Server = struct {
    options: types.ServerOptions,
    state: union(enum) {
        expecting_client_first: void,
        expecting_client_final: void,
        done: void,
    },

    pub fn init(options: types.ServerOptions) ScramSha256Server {
        return .{ .options = options, .state = .{ .expecting_client_first = {} } };
    }

    pub fn deinit(self: *ScramSha256Server, allocator: std.mem.Allocator) void {
        _ = self;
        _ = allocator;
    }

    pub fn step(
        self: *ScramSha256Server,
        allocator: std.mem.Allocator,
        input: []const u8,
        lookup_fn: types.LookupFn,
    ) !types.ServerStepResult {
        _ = self;
        _ = allocator;
        _ = input;
        _ = lookup_fn;
        return error.AuthenticationFailed;
    }
};
