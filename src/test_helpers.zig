const std = @import("std");
const types = @import("types.zig");

/// Deterministic PRNG for tests. Use a unique seed per test to avoid
/// accidental coupling.
pub fn testPrng(seed: u64) std.Random {
    var prng = std.Random.DefaultPrng.init(seed);
    return prng.random();
}

/// A no-op credential lookup that always returns null. Useful for tests
/// that don't exercise the lookup path (e.g. golden-vector tests).
pub fn dummyLookup(_: ?*anyopaque, allocator: std.mem.Allocator, mech: []const u8, username: []const u8) anyerror!?types.Credential {
    _ = allocator;
    _ = mech;
    _ = username;
    return null;
}
