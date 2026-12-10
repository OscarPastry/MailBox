//! Symmetric secret types. They zero themselves on drop, print as
//! `[REDACTED]`, and cannot be cloned, serialized or compared with `==`.

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

macro_rules! secret_key {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Zeroize, ZeroizeOnDrop)]
        pub(crate) struct $name([u8; 32]);

        impl $name {
            pub(crate) fn from_bytes(b: [u8; 32]) -> Self {
                Self(b)
            }

            pub(crate) fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            /// Explicit copy for staged (not yet committed) ratchet steps.
            /// Deliberately not `Clone`, so copies are always visible in review.
            #[allow(dead_code)] // only ChainKey needs it today
            pub(crate) fn duplicate(&self) -> Self {
                Self(self.0)
            }
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }

        impl ConstantTimeEq for $name {
            fn ct_eq(&self, other: &Self) -> Choice {
                self.0.ct_eq(&other.0)
            }
        }
    };
}

secret_key!(
    /// Double Ratchet root key.
    RootKey
);
secret_key!(
    /// Sending or receiving chain key.
    ChainKey
);
secret_key!(
    /// Single-use message key; dropped (and zeroed) right after use.
    MessageKey
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let k = MessageKey::from_bytes([0x42; 32]);
        let s = format!("{k:?}");
        assert_eq!(s, "MessageKey([REDACTED])");
        assert!(!s.contains("42") && !s.contains("66"));
    }

    #[test]
    fn constant_time_eq() {
        let a = ChainKey::from_bytes([1; 32]);
        assert!(bool::from(a.ct_eq(&a.duplicate())));
        assert!(!bool::from(a.ct_eq(&ChainKey::from_bytes([2; 32]))));
    }

    #[test]
    fn zeroize_clears() {
        let mut k = RootKey::from_bytes([7; 32]);
        k.zeroize();
        assert_eq!(k.as_bytes(), &[0; 32]);
    }
}
