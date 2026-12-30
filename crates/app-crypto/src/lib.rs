//! Protocol cryptography: identity keys, X3DH, Double Ratchet.
//!
//! Primitives come from audited crates (dalek, RustCrypto). This crate only
//! composes them, following Signal's X3DH and Double Ratchet specifications.
#![forbid(unsafe_code)]

mod keys;
mod ratchet;
mod secret;
mod session;
mod x3dh;

// LocalKeys holds the user’s private identity material and prekeys.
// PublicIdentity contains the two public identity keys.
// verify_bundle checks the signed key material in a contact bundle.
// safety_number produces a fingerprint two people can compare.
// Session manages the evolving state of one conversation.
// CryptoError describes failures callers can handle.

pub use keys::{LocalKeys, PublicIdentity, safety_number, verify_bundle};
pub use session::Session;

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CryptoError {
    #[error("signature verification failed")]
    BadSignature,
    #[error("invalid public key")]
    InvalidKey,
    #[error("Diffie-Hellman output was all zero (low-order point)")]
    NonContributory,
    #[error("message authentication failed")]
    Aead,
    #[error("duplicate or replayed message")]
    Replay,
    #[error("too many skipped messages")]
    TooManySkipped,
    #[error("no sending chain yet: wait for the peer's first message")]
    NoSendingChain,
    #[error("unknown prekey id")]
    UnknownPreKey,
    #[error("sender identity does not match the expected contact")]
    IdentityMismatch,
    #[error("message counter overflow")]
    CounterOverflow,
    #[error("OS random number generator failed")]
    Rng,
    #[error("malformed data: {0}")]
    Codec(#[from] app_proto::CodecError),
}

/// Fill `buf` from the OS RNG.
pub(crate) fn random_bytes(buf: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(buf).map_err(|_| CryptoError::Rng)
}
