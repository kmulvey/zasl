const std = @import("std");
pub const MechanismInfo = struct { name: []const u8, has_initial_client_response: bool };
pub const PLAIN = "PLAIN";
pub const SCRAM_SHA_256 = "SCRAM-SHA-256";
pub const SCRAM_SHA_512 = "SCRAM-SHA-512";
pub const OAUTHBEARER = "OAUTHBEARER";
pub const ANONYMOUS = "ANONYMOUS";
pub const EXTERNAL = "EXTERNAL";
pub fn getSupportedMechanisms() []const MechanismInfo {
    return &[_]MechanismInfo{
        .{ .name = PLAIN, .has_initial_client_response = true },
        .{ .name = SCRAM_SHA_256, .has_initial_client_response = true },
        .{ .name = SCRAM_SHA_512, .has_initial_client_response = true },
        .{ .name = OAUTHBEARER, .has_initial_client_response = true },
        .{ .name = ANONYMOUS, .has_initial_client_response = true },
        .{ .name = EXTERNAL, .has_initial_client_response = true },
    };
}
pub fn isMechanismSupported(name: []const u8) bool {
    for (getSupportedMechanisms()) |info| {
        if (std.mem.eql(u8, info.name, name)) return true;
    }
    return false;
}

/// Return the SASL mechanism name for a Server tagged union.
/// Useful for logging and mechanism-specific error messages.
pub fn serverMechanismName(server: anytype) []const u8 {
    return switch (server) {
        .plain => PLAIN,
        .scram_sha256 => SCRAM_SHA_256,
        .scram_sha512 => SCRAM_SHA_512,
        .oauthbearer => OAUTHBEARER,
        .anonymous => ANONYMOUS,
        .external => EXTERNAL,
    };
}
test "registry lists supported mechanisms" {
    const testing = std.testing;
    try testing.expectEqual(@as(usize, 6), getSupportedMechanisms().len);
    try testing.expect(isMechanismSupported(PLAIN));
    try testing.expect(isMechanismSupported(SCRAM_SHA_256));
    try testing.expect(isMechanismSupported(SCRAM_SHA_512));
    try testing.expect(isMechanismSupported(OAUTHBEARER));
    try testing.expect(isMechanismSupported(ANONYMOUS));
    try testing.expect(isMechanismSupported(EXTERNAL));
    try testing.expect(!isMechanismSupported("DIGEST-MD5"));
}
