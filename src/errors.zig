const std = @import("std");

pub const SaslError = error{
    TokenTooLarge,
    InvalidBase64,
    MalformedToken,
    InvalidState,
    UnsupportedMechanism,
    AuthenticationFailed,
    OutOfMemory,
};

pub const DEFAULT_MAX_TOKEN_SIZE: usize = 4096;
