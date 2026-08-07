const std = @import("std");
const types = @import("../types.zig");
const test_helpers = @import("../test_helpers.zig");

const HmacSha256 = std.crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = std.crypto.hash.sha2.Sha256;

// --- Shared helpers --------------------------------------------------------

/// RFC 5802 §5.1: '=' is escaped as =3D and ',' as =2C in saslname values.
fn escapeSaslName(allocator: std.mem.Allocator, name: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    for (name) |ch| {
        switch (ch) {
            ',' => try out.appendSlice(allocator, "=2C"),
            '=' => try out.appendSlice(allocator, "=3D"),
            else => try out.append(allocator, ch),
        }
    }
    return try out.toOwnedSlice(allocator);
}

fn unescapeSaslName(allocator: std.mem.Allocator, name: []const u8) ![]const u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(allocator);
    var i: usize = 0;
    while (i < name.len) {
        if (name[i] == '=') {
            // RFC 5802 §5.1: only =2C and =3D are legal escapes; anything
            // else (including a bare or truncated '=') MUST fail.
            if (i + 2 >= name.len) return error.InvalidSaslName;
            const val = std.fmt.parseInt(u8, name[i + 1 .. i + 3], 16) catch
                return error.InvalidSaslName;
            if (val != 0x2C and val != 0x3D) return error.InvalidSaslName;
            try out.append(allocator, val);
            i += 3;
        } else {
            try out.append(allocator, name[i]);
            i += 1;
        }
    }
    return try out.toOwnedSlice(allocator);
}

/// 18 random bytes, base64-encoded: 24 printable chars, no commas (RFC 5802 §5.1).
fn genNonce(random: std.Random, allocator: std.mem.Allocator) ![]const u8 {
    var raw: [18]u8 = undefined;
    random.bytes(&raw);
    const nonce = try allocator.alloc(u8, 24);
    errdefer allocator.free(nonce);
    const written = std.base64.standard.Encoder.encode(nonce, &raw);
    return written;
}

const ClientAwaitingServerFirst = struct {
    client_nonce: []const u8,
    gs2_header: []const u8,
    client_first_bare: []const u8,
};

const ClientAwaitingServerFinal = struct {
    salted_password: [32]u8,
    auth_message: []const u8,
};

const ServerAwaitingClientFinal = struct {
    client_nonce: []const u8,
    server_nonce: []const u8,
    stored_key: [32]u8,
    server_key: [32]u8,
    client_first_bare: []const u8,
    server_first_msg: []const u8,
    gs2_header: []const u8,
    username: []const u8,
    authzid: ?[]const u8,
};

// --- Client ----------------------------------------------------------------

pub const ScramSha256Client = struct {
    options: types.ClientOptions,
    state: union(enum) {
        initial: void,
        awaiting_server_first: ClientAwaitingServerFirst,
        awaiting_server_final: ClientAwaitingServerFinal,
        done: void,
    },

    pub fn init(options: types.ClientOptions) ScramSha256Client {
        return .{
            .options = options,
            .state = .{ .initial = {} },
        };
    }

    /// Frees heap state (nonces, message copies) allocated by this client.
    /// Safe in any state; no-op in initial/done states.
    pub fn deinit(self: *ScramSha256Client, allocator: std.mem.Allocator) void {
        switch (self.state) {
            .awaiting_server_first => |s| {
                allocator.free(s.client_nonce);
                allocator.free(s.gs2_header);
                allocator.free(s.client_first_bare);
            },
            .awaiting_server_final => |s| allocator.free(s.auth_message),
            else => {},
        }
    }

    pub fn first(self: *ScramSha256Client, allocator: std.mem.Allocator) ![]const u8 {
        if (self.state != .initial) return error.InvalidState;

        const username_esc = try escapeSaslName(allocator, self.options.username);
        errdefer allocator.free(username_esc);

        const gs2_header = if (self.options.authzid) |az| blk: {
            const az_esc = try escapeSaslName(allocator, az);
            defer allocator.free(az_esc);
            break :blk try std.fmt.allocPrint(allocator, "n,a={s},", .{az_esc});
        } else try allocator.dupe(u8, "n,,");
        errdefer allocator.free(gs2_header);

        const nonce = try genNonce(self.options.random, allocator);
        defer allocator.free(nonce);

        const bare = try std.fmt.allocPrint(allocator, "n={s},r={s}", .{ username_esc, nonce });
        errdefer allocator.free(bare);

        const msg = try std.mem.concat(allocator, u8, &.{ gs2_header, bare });
        errdefer allocator.free(msg);

        self.state = .{ .awaiting_server_first = .{
            .client_nonce = try allocator.dupe(u8, nonce),
            .gs2_header = gs2_header,
            .client_first_bare = bare,
        } };
        allocator.free(username_esc);
        return msg;
    }

    pub fn step(
        self: *ScramSha256Client,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) !types.ClientStepResult {
        if (input.len > self.options.max_token_size) return error.TokenTooLarge;

        switch (self.state) {
            .awaiting_server_first => |s| return self.stepServerFirst(s, allocator, input),
            .awaiting_server_final => |s| return self.stepServerFinal(s, allocator, input),
            .initial, .done => return error.InvalidState,
        }
    }

    fn stepServerFirst(
        self: *ScramSha256Client,
        s: ClientAwaitingServerFirst,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) !types.ClientStepResult {
        var server_nonce: ?[]const u8 = null;
        var salt_b64: ?[]const u8 = null;
        var iterations: ?u32 = null;
        var it = std.mem.splitScalar(u8, input, ',');
        while (it.next()) |field| {
            if (std.mem.startsWith(u8, field, "r=")) {
                server_nonce = field[2..];
            } else if (std.mem.startsWith(u8, field, "s=")) {
                salt_b64 = field[2..];
            } else if (std.mem.startsWith(u8, field, "i=")) {
                iterations = std.fmt.parseInt(u32, field[2..], 10) catch
                    return .{ .failure = .{ .reason = "malformed_server_first" } };
            } else if (std.mem.startsWith(u8, field, "m=")) {
                return .{ .failure = .{ .reason = "unsupported_extension" } };
            } else if (field.len == 0) {
                return .{ .failure = .{ .reason = "malformed_server_first" } };
            }
        }
        const r_val = server_nonce orelse return .{ .failure = .{ .reason = "malformed_server_first" } };
        const salt_v = salt_b64 orelse return .{ .failure = .{ .reason = "malformed_server_first" } };
        const i_val = iterations orelse return .{ .failure = .{ .reason = "malformed_server_first" } };
        if (i_val == 0) return .{ .failure = .{ .reason = "malformed_server_first" } };
        if (!std.mem.startsWith(u8, r_val, s.client_nonce)) {
            return .{ .failure = .{ .reason = "nonce_mismatch" } };
        }

        const salt_len = std.base64.standard.Decoder.calcSizeForSlice(salt_v) catch
            return .{ .failure = .{ .reason = "malformed_server_first" } };
        const salt = try allocator.alloc(u8, salt_len);
        defer allocator.free(salt);
        std.base64.standard.Decoder.decode(salt, salt_v) catch
            return .{ .failure = .{ .reason = "malformed_server_first" } };

        var salted_password: [32]u8 = undefined;
        try std.crypto.pwhash.pbkdf2(&salted_password, self.options.password, salt, i_val, HmacSha256);
        var client_key: [32]u8 = undefined;
        HmacSha256.create(&client_key, "Client Key", &salted_password);
        var stored_key: [32]u8 = undefined;
        Sha256.hash(&client_key, &stored_key, .{});

        const c_b64_len = std.base64.standard.Encoder.calcSize(s.gs2_header.len);
        const c_b64 = try allocator.alloc(u8, c_b64_len);
        defer allocator.free(c_b64);
        _ = std.base64.standard.Encoder.encode(c_b64, s.gs2_header);

        const client_final_wo = try std.fmt.allocPrint(allocator, "c={s},r={s}", .{ c_b64, r_val });
        defer allocator.free(client_final_wo);

        const auth_message = try std.fmt.allocPrint(allocator, "{s},{s},{s}", .{ s.client_first_bare, input, client_final_wo });
        errdefer allocator.free(auth_message);

        var client_signature: [32]u8 = undefined;
        HmacSha256.create(&client_signature, auth_message, &stored_key);
        var proof: [32]u8 = undefined;
        for (client_key, client_signature, 0..) |ck, cs, i| proof[i] = ck ^ cs;

        const proof_b64_len = std.base64.standard.Encoder.calcSize(32);
        const proof_b64 = try allocator.alloc(u8, proof_b64_len);
        defer allocator.free(proof_b64);
        _ = std.base64.standard.Encoder.encode(proof_b64, &proof);

        const final_msg = try std.fmt.allocPrint(allocator, "{s},p={s}", .{ client_final_wo, proof_b64 });
        errdefer allocator.free(final_msg);

        const old_nonce = s.client_nonce;
        const old_gs2 = s.gs2_header;
        const old_bare = s.client_first_bare;
        self.state = .{ .awaiting_server_final = .{
            .salted_password = salted_password,
            .auth_message = auth_message,
        } };
        allocator.free(old_nonce);
        allocator.free(old_gs2);
        allocator.free(old_bare);
        return .{ .continuation = final_msg };
    }

    fn stepServerFinal(
        self: *ScramSha256Client,
        s: ClientAwaitingServerFinal,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) !types.ClientStepResult {
        var server_sig_b64: ?[]const u8 = null;
        var error_field: ?[]const u8 = null;
        var it = std.mem.splitScalar(u8, input, ',');
        while (it.next()) |field| {
            if (std.mem.startsWith(u8, field, "v=")) {
                server_sig_b64 = field[2..];
            } else if (std.mem.startsWith(u8, field, "e=")) {
                error_field = field[2..];
            } else if (field.len == 0) {
                return .{ .failure = .{ .reason = "malformed_server_final" } };
            }
        }

        if (error_field) |e| {
            const old_auth = s.auth_message;
            self.state = .{ .done = {} };
            allocator.free(old_auth);
            return .{ .failure = .{ .reason = e } };
        }

        const v_val = server_sig_b64 orelse return .{ .failure = .{ .reason = "malformed_server_final" } };
        const sig_len = std.base64.standard.Decoder.calcSizeForSlice(v_val) catch
            return .{ .failure = .{ .reason = "malformed_server_final" } };
        if (sig_len != 32) return .{ .failure = .{ .reason = "malformed_server_final" } };
        var sig: [32]u8 = undefined;
        _ = std.base64.standard.Decoder.decode(&sig, v_val) catch
            return .{ .failure = .{ .reason = "malformed_server_final" } };

        var server_key: [32]u8 = undefined;
        HmacSha256.create(&server_key, "Server Key", &s.salted_password);
        var expected: [32]u8 = undefined;
        HmacSha256.create(&expected, s.auth_message, &server_key);

        const old_auth = s.auth_message;
        self.state = .{ .done = {} };
        allocator.free(old_auth);

        if (!std.crypto.timing_safe.eql([32]u8, expected, sig)) {
            return .{ .server_signature_mismatch = {} };
        }
        return .{ .success = {} };
    }
};

// --- Server ----------------------------------------------------------------

pub const ScramSha256Server = struct {
    options: types.ServerOptions,
    state: union(enum) {
        expecting_client_first: void,
        expecting_client_final: ServerAwaitingClientFinal,
        done: void,
    },

    pub fn init(options: types.ServerOptions) ScramSha256Server {
        return .{
            .options = options,
            .state = .{ .expecting_client_first = {} },
        };
    }

    /// Frees heap state (nonces, message copies, username/authzid) allocated
    /// by this server. Safe in any state.
    pub fn deinit(self: *ScramSha256Server, allocator: std.mem.Allocator) void {
        switch (self.state) {
            .expecting_client_final => |s| {
                allocator.free(s.client_nonce);
                allocator.free(s.server_nonce);
                allocator.free(s.client_first_bare);
                allocator.free(s.server_first_msg);
                allocator.free(s.gs2_header);
                allocator.free(s.username);
                if (s.authzid) |az| allocator.free(az);
            },
            else => {},
        }
    }

    pub fn step(
        self: *ScramSha256Server,
        allocator: std.mem.Allocator,
        input: []const u8,
        lookup_fn: types.LookupFn,
        ctx: ?*anyopaque,
    ) !types.ServerStepResult {
        if (input.len > self.options.max_token_size) return error.TokenTooLarge;

        switch (self.state) {
            .expecting_client_first => return self.stepClientFirst(allocator, input, lookup_fn, ctx),
            .expecting_client_final => |s| return self.stepClientFinal(s, allocator, input),
            .done => return error.InvalidState,
        }
    }

    fn stepClientFirst(
        self: *ScramSha256Server,
        allocator: std.mem.Allocator,
        input: []const u8,
        lookup_fn: types.LookupFn,
        ctx: ?*anyopaque,
    ) !types.ServerStepResult {
        var comma_count: usize = 0;
        var second_comma: ?usize = null;
        for (input, 0..) |ch, i| {
            if (ch == ',') {
                comma_count += 1;
                if (comma_count == 2) {
                    second_comma = i;
                    break;
                }
            }
        }
        const idx2 = second_comma orelse return .{ .failure = .{ .reason = "malformed_token" } };
        const gs2_header = input[0 .. idx2 + 1];
        const bare = input[idx2 + 1 ..];

        // v1: no channel binding — only accept gs2 flag 'n' (RFC 5802 §7).
        if (gs2_header.len < 3 or gs2_header[0] != 'n') {
            return .{ .failure = .{ .reason = "unsupported_channel_binding" } };
        }
        var gs2_authzid: ?[]const u8 = null;
        if (std.mem.startsWith(u8, gs2_header, "n,a=")) {
            gs2_authzid = gs2_header[4 .. gs2_header.len - 1];
        } else if (!std.mem.eql(u8, gs2_header, "n,,")) {
            return .{ .failure = .{ .reason = "malformed_token" } };
        }

        var username: ?[]const u8 = null;
        var client_nonce: ?[]const u8 = null;
        var it = std.mem.splitScalar(u8, bare, ',');
        while (it.next()) |field| {
            if (std.mem.startsWith(u8, field, "m=")) {
                return .{ .failure = .{ .reason = "unsupported_extension" } };
            } else if (std.mem.startsWith(u8, field, "n=")) {
                username = field[2..];
            } else if (std.mem.startsWith(u8, field, "r=")) {
                client_nonce = field[2..];
            } else if (field.len == 0) {
                return .{ .failure = .{ .reason = "malformed_token" } };
            }
        }
        const user_raw = username orelse return .{ .failure = .{ .reason = "malformed_token" } };
        const nonce_raw = client_nonce orelse return .{ .failure = .{ .reason = "malformed_token" } };
        if (nonce_raw.len == 0) return .{ .failure = .{ .reason = "malformed_token" } };

        const user = unescapeSaslName(allocator, user_raw) catch
            return .{ .failure = .{ .reason = "malformed_token" } };
        errdefer allocator.free(user);
        const authzid = if (gs2_authzid) |az|
            (unescapeSaslName(allocator, az) catch return .{ .failure = .{ .reason = "malformed_token" } })
        else
            null;
        errdefer if (authzid) |az| allocator.free(az);

        const cred = (try lookup_fn(ctx, allocator, "SCRAM-SHA-256", user)) orelse {
            return .{ .failure = .{ .reason = "user_not_found" } };
        };
        defer {
            switch (cred) {
                .scram_sha256 => |c| allocator.free(c.salt),
                .scram_sha512 => |c| allocator.free(c.salt),
                .plain => |p| allocator.free(p.expected_password),
                .external => |e| allocator.free(e.authorized_id),
            }
        }
        const c = switch (cred) {
            .scram_sha256 => |cc| cc,
            else => return .{ .failure = .{ .reason = "mechanism_mismatch" } },
        };

        const server_nonce = try genNonce(self.options.random, allocator);
        errdefer allocator.free(server_nonce);

        const combined = try std.fmt.allocPrint(allocator, "{s}{s}", .{ nonce_raw, server_nonce });
        errdefer allocator.free(combined);

        const salt_b64_len = std.base64.standard.Encoder.calcSize(c.salt.len);
        const salt_b64 = try allocator.alloc(u8, salt_b64_len);
        errdefer allocator.free(salt_b64);
        const salt_written = std.base64.standard.Encoder.encode(salt_b64, c.salt);

        const server_first = try std.fmt.allocPrint(allocator, "r={s},s={s},i={d}", .{ combined, salt_written, c.iterations });
        errdefer allocator.free(server_first);

        // State keeps its own copy; the returned challenge is owned by the caller.
        const server_first_copy = try allocator.dupe(u8, server_first);
        errdefer allocator.free(server_first_copy);

        const bare_copy = try allocator.dupe(u8, bare);
        errdefer allocator.free(bare_copy);
        const gs2_copy = try allocator.dupe(u8, gs2_header);
        errdefer allocator.free(gs2_copy);
        const nonce_copy = try allocator.dupe(u8, nonce_raw);
        errdefer allocator.free(nonce_copy);

        self.state = .{ .expecting_client_final = .{
            .client_nonce = nonce_copy,
            .server_nonce = server_nonce,
            .stored_key = c.stored_key,
            .server_key = c.server_key,
            .client_first_bare = bare_copy,
            .server_first_msg = server_first_copy,
            .gs2_header = gs2_copy,
            .username = user,
            .authzid = authzid,
        } };
        allocator.free(combined);
        allocator.free(salt_b64);
        return .{ .challenge = server_first };
    }

    fn stepClientFinal(
        self: *ScramSha256Server,
        s: ServerAwaitingClientFinal,
        allocator: std.mem.Allocator,
        input: []const u8,
    ) !types.ServerStepResult {
        const p_idx = std.mem.indexOf(u8, input, ",p=") orelse
            return .{ .failure = .{ .reason = "malformed_client_final" } };
        const without_proof = input[0..p_idx];
        const proof_b64 = input[p_idx + 3 ..];

        var c_val: ?[]const u8 = null;
        var r_val: ?[]const u8 = null;
        var it = std.mem.splitScalar(u8, without_proof, ',');
        while (it.next()) |field| {
            if (std.mem.startsWith(u8, field, "c=")) {
                c_val = field[2..];
            } else if (std.mem.startsWith(u8, field, "r=")) {
                r_val = field[2..];
            } else if (std.mem.startsWith(u8, field, "m=")) {
                // RFC 5802 §5.1: m= in any message MUST cause authentication failure.
                return .{ .failure = .{ .reason = "unsupported_extension" } };
            } else if (field.len == 0) {
                return .{ .failure = .{ .reason = "malformed_client_final" } };
            }
        }
        const c = c_val orelse return .{ .failure = .{ .reason = "malformed_client_final" } };
        const r = r_val orelse return .{ .failure = .{ .reason = "malformed_client_final" } };

        const combined = try std.fmt.allocPrint(allocator, "{s}{s}", .{ s.client_nonce, s.server_nonce });
        defer allocator.free(combined);
        if (!std.mem.eql(u8, r, combined)) return .{ .failure = .{ .reason = "nonce_mismatch" } };

        const c_len = std.base64.standard.Decoder.calcSizeForSlice(c) catch
            return .{ .failure = .{ .reason = "malformed_client_final" } };
        const c_decoded = try allocator.alloc(u8, c_len);
        defer allocator.free(c_decoded);
        std.base64.standard.Decoder.decode(c_decoded, c) catch
            return .{ .failure = .{ .reason = "malformed_client_final" } };
        if (!std.mem.eql(u8, c_decoded, s.gs2_header)) {
            return .{ .failure = .{ .reason = "channel_binding_mismatch" } };
        }

        const auth_message = try std.fmt.allocPrint(allocator, "{s},{s},{s}", .{ s.client_first_bare, s.server_first_msg, without_proof });
        defer allocator.free(auth_message);

        const p_len = std.base64.standard.Decoder.calcSizeForSlice(proof_b64) catch
            return .{ .failure = .{ .reason = "malformed_client_final" } };
        if (p_len != 32) return .{ .failure = .{ .reason = "malformed_client_final" } };
        const proof = try allocator.alloc(u8, 32);
        defer allocator.free(proof);
        std.base64.standard.Decoder.decode(proof, proof_b64) catch
            return .{ .failure = .{ .reason = "malformed_client_final" } };

        var client_signature: [32]u8 = undefined;
        HmacSha256.create(&client_signature, auth_message, &s.stored_key);
        var client_key: [32]u8 = undefined;
        for (proof, client_signature, 0..) |pr, cs, i| client_key[i] = pr ^ cs;
        var computed_stored: [32]u8 = undefined;
        Sha256.hash(&client_key, &computed_stored, .{});
        if (!std.crypto.timing_safe.eql([32]u8, computed_stored, s.stored_key)) {
            return .{ .failure = .{ .reason = "invalid_proof" } };
        }

        var server_signature: [32]u8 = undefined;
        HmacSha256.create(&server_signature, auth_message, &s.server_key);
        const sig_b64_len = std.base64.standard.Encoder.calcSize(32);
        const sig_b64 = try allocator.alloc(u8, sig_b64_len);
        errdefer allocator.free(sig_b64);
        const sig_written = std.base64.standard.Encoder.encode(sig_b64, &server_signature);

        const identity = try allocator.dupe(u8, s.username);
        errdefer allocator.free(identity);
        const authzid_copy = if (s.authzid) |az| try allocator.dupe(u8, az) else null;

        const old = s;
        self.state = .{ .done = {} };
        allocator.free(old.client_nonce);
        allocator.free(old.server_nonce);
        allocator.free(old.client_first_bare);
        allocator.free(old.server_first_msg);
        allocator.free(old.gs2_header);
        allocator.free(old.username);
        if (old.authzid) |az| allocator.free(az);

        return .{ .success = .{
            .token = sig_written,
            .identity = identity,
            .authzid = authzid_copy,
        } };
    }
};

// --- Tests -----------------------------------------------------------------

const testing = std.testing;

/// Golden values: RFC 5802 §5 example (username "user", password "pencil",
/// client nonce fyko+d2lbbFgONRv9qkxdawL, salt QSXCR+Q6sek8bf92, 4096 rounds)
/// recomputed with SHA-256. The same parameters with SHA-1 reproduce the RFC
/// values exactly (validated against a Python reference implementation).
const GOLDEN = struct {
    const client_first = "n,,n=user,r=fyko+d2lbbFgONRv9qkxdawL";
    const server_first = "r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096";
    const client_final = "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=qQRLRHGPDGjB+7iVAE7NNi5xEoHKHuLCHPNQ8BTmvds=";
    const server_final = "v=XKW6VuW1FANROQabnJBz1KaeCnQL/HZByQtX/iU+o30=";
    const stored_key = [32]u8{
        0x14, 0xef, 0xbd, 0x8c, 0x16, 0xf7, 0x31, 0x4b,
        0xa4, 0xb7, 0xa8, 0xc9, 0x9f, 0x38, 0xcf, 0x64,
        0xe5, 0x9c, 0xe6, 0x8c, 0x3f, 0x3e, 0xee, 0x89,
        0xb4, 0xfc, 0xa3, 0xbb, 0x46, 0xaa, 0x68, 0x4f,
    };
    const server_key = [32]u8{
        0xab, 0x12, 0x75, 0x49, 0xb9, 0x92, 0x02, 0x2e,
        0x44, 0x71, 0x2d, 0x09, 0xe4, 0x29, 0x3f, 0x70,
        0xa0, 0x26, 0xff, 0xe2, 0x31, 0x6b, 0xe2, 0xb0,
        0xa7, 0xad, 0xdf, 0xe0, 0xe1, 0xc3, 0x83, 0x3a,
    };
    const salt = [12]u8{
        0x41, 0x25, 0xc2, 0x47, 0xe4, 0x3a, 0xb1, 0xe9,
        0x3c, 0x6d, 0xff, 0x76,
    };
    const iterations = 4096;
};

test "SCRAM-SHA-256 client produces RFC 5802 example vector (SHA-256)" {
    const allocator = testing.allocator;
    var client = ScramSha256Client{
        .options = .{ .username = "user", .password = "pencil", .random = test_helpers.testPrng(20) },
        .state = .{ .awaiting_server_first = .{
            .client_nonce = try allocator.dupe(u8, "fyko+d2lbbFgONRv9qkxdawL"),
            .gs2_header = try allocator.dupe(u8, "n,,"),
            .client_first_bare = try allocator.dupe(u8, "n=user,r=fyko+d2lbbFgONRv9qkxdawL"),
        } },
    };
    defer client.deinit(allocator);

    const cont = try client.step(allocator, GOLDEN.server_first);
    switch (cont) {
        .continuation => |token| {
            defer allocator.free(token);
            try testing.expectEqualStrings(GOLDEN.client_final, token);
        },
        else => return error.TestUnexpectedResult,
    }
    const res = try client.step(allocator, GOLDEN.server_final);
    try testing.expect(res == .success);
}

test "SCRAM-SHA-256 client rejects server nonce mismatch" {
    const allocator = testing.allocator;
    var client = ScramSha256Client{
        .options = .{ .username = "user", .password = "pencil", .random = test_helpers.testPrng(21) },
        .state = .{ .awaiting_server_first = .{
            .client_nonce = try allocator.dupe(u8, "fyko+d2lbbFgONRv9qkxdawL"),
            .gs2_header = try allocator.dupe(u8, "n,,"),
            .client_first_bare = try allocator.dupe(u8, "n=user,r=fyko+d2lbbFgONRv9qkxdawL"),
        } },
    };
    defer client.deinit(allocator);

    const res = try client.step(allocator, "r=WRONGNONCE3rfcNHYJY1ZVvWVs7j,s=QSXCR+Q6sek8bf92,i=4096");
    switch (res) {
        .failure => |f| try testing.expectEqualStrings("nonce_mismatch", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "SCRAM-SHA-256 server issues challenge with credential salt" {
    const allocator = testing.allocator;
    var server = ScramSha256Server.init(.{ .random = test_helpers.testPrng(22) });
    defer server.deinit(allocator);

    const MockDB = struct {
        fn lookup(_: ?*anyopaque, alloc_: std.mem.Allocator, mech: []const u8, username: []const u8) anyerror!?types.Credential {
            _ = mech;
            if (std.mem.eql(u8, username, "user")) {
                const salt = try alloc_.dupe(u8, &GOLDEN.salt);
                return types.Credential{ .scram_sha256 = .{
                    .stored_key = GOLDEN.stored_key,
                    .server_key = GOLDEN.server_key,
                    .salt = salt,
                    .iterations = GOLDEN.iterations,
                } };
            }
            return null;
        }
    };

    const result = try server.step(allocator, GOLDEN.client_first, MockDB.lookup, null);
    switch (result) {
        .challenge => |challenge| {
            defer allocator.free(challenge);
            try testing.expect(std.mem.startsWith(u8, challenge, "r=fyko+d2lbbFgONRv9qkxdawL"));
            try testing.expect(std.mem.endsWith(u8, challenge, ",s=QSXCR+Q6sek8bf92,i=4096"));
        },
        else => return error.TestUnexpectedResult,
    }
}

test "SCRAM-SHA-256 server verifies golden client-final and returns signature" {
    const allocator = testing.allocator;
    var server = ScramSha256Server{
        .options = .{ .random = test_helpers.testPrng(23) },
        .state = .{ .expecting_client_final = .{
            .client_nonce = try allocator.dupe(u8, "fyko+d2lbbFgONRv9qkxdawL"),
            .server_nonce = try allocator.dupe(u8, "3rfcNHYJY1ZVvWVs7j"),
            .stored_key = GOLDEN.stored_key,
            .server_key = GOLDEN.server_key,
            .client_first_bare = try allocator.dupe(u8, "n=user,r=fyko+d2lbbFgONRv9qkxdawL"),
            .server_first_msg = try allocator.dupe(u8, GOLDEN.server_first),
            .gs2_header = try allocator.dupe(u8, "n,,"),
            .username = try allocator.dupe(u8, "user"),
            .authzid = null,
        } },
    };
    defer server.deinit(allocator);

    const result = try server.step(allocator, GOLDEN.client_final, test_helpers.dummyLookup, null);
    switch (result) {
        .success => |res| {
            defer allocator.free(res.identity);
            defer if (res.authzid) |az| allocator.free(az);
            defer if (res.token) |tok| allocator.free(tok);
            try testing.expectEqualStrings("user", res.identity);
            try testing.expectEqualStrings("XKW6VuW1FANROQabnJBz1KaeCnQL/HZByQtX/iU+o30=", res.token.?);
        },
        else => return error.TestUnexpectedResult,
    }
}

test "SCRAM-SHA-256 server rejects invalid proof" {
    const allocator = testing.allocator;
    var server = ScramSha256Server{
        .options = .{ .random = test_helpers.testPrng(24) },
        .state = .{ .expecting_client_final = .{
            .client_nonce = try allocator.dupe(u8, "fyko+d2lbbFgONRv9qkxdawL"),
            .server_nonce = try allocator.dupe(u8, "3rfcNHYJY1ZVvWVs7j"),
            .stored_key = GOLDEN.stored_key,
            .server_key = GOLDEN.server_key,
            .client_first_bare = try allocator.dupe(u8, "n=user,r=fyko+d2lbbFgONRv9qkxdawL"),
            .server_first_msg = try allocator.dupe(u8, GOLDEN.server_first),
            .gs2_header = try allocator.dupe(u8, "n,,"),
            .username = try allocator.dupe(u8, "user"),
            .authzid = null,
        } },
    };
    defer server.deinit(allocator);

    const bad = "c=biws,r=fyko+d2lbbFgONRv9qkxdawL3rfcNHYJY1ZVvWVs7j,p=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    const result = try server.step(allocator, bad, test_helpers.dummyLookup, null);
    switch (result) {
        .failure => |f| try testing.expectEqualStrings("invalid_proof", f.reason),
        else => return error.TestUnexpectedResult,
    }
}

test "SCRAM-SHA-256 saslname escaping roundtrip" {
    const allocator = testing.allocator;
    const e = try escapeSaslName(allocator, "alice,=bob");
    defer allocator.free(e);
    try testing.expectEqualStrings("alice=2C=3Dbob", e);
    const u = try unescapeSaslName(allocator, e);
    defer allocator.free(u);
    try testing.expectEqualStrings("alice,=bob", u);
}
