const std = @import("std");
const registry = @import("registry.zig");

test "anchor: analyze library modules so their unit tests run" {
    _ = std.testing.refAllDecls(@import("registry.zig"));
}
