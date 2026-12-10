//! Wire formats and a small length-checked binary codec.
//!
//! Everything that comes off the network is parsed here, by hand, with an
//! explicit maximum for every variable-length field. Nothing in this crate
//! can panic on attacker-controlled input.
#![forbid(unsafe_code)]

mod codec;
mod packets;

pub use codec::{CodecError, Reader, Writer};
pub use packets::*;

/// Display name of the product. Rename the project by changing this and the
/// `app-` crate prefix.
pub const APP_NAME: &str = "app";
/// Name of the per-user data directory.
pub const APP_DIR_NAME: &str = "app";
/// Version byte at the start of every top-level packet.
pub const PROTOCOL_VERSION: u8 = 1;
