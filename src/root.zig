const std = @import("std");
const registry = @import("registry.zig");
const types = @import("types.zig");
const plain = @import("mechanisms/plain.zig");
const external = @import("mechanisms/external.zig");

test "anchor: analyze library modules so their unit tests run" {
    _ = std.testing.refAllDecls(@import("registry.zig"));
    _ = std.testing.refAllDecls(@import("types.zig"));
    _ = std.testing.refAllDecls(@import("mechanisms/plain.zig"));
    _ = std.testing.refAllDecls(@import("mechanisms/external.zig"));
}
