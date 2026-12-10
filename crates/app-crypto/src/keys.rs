//! Long-term identity, prekeys, and safety numbers.
//!
//! Identity is two keys: Ed25519 for signing and X25519 for Diffie-Hellman.
//! Signal's XEdDSA lets one key do both, but no audited Rust crate offers it,
//! so we keep two keys and bind them together in the bundle and the AD.

use app_proto::{CodecError, MAX_ADDRESS_LEN, OneTimePreKey, PreKeyBundle, Reader, Writer};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{CryptoError, random_bytes};

pub(crate) const SPK_SIG_LABEL: &[u8] = b"E2E-X3DH-SignedPreKey-v1";
const LOCAL_KEYS_VERSION: u8 = 1;
// shortcut: past 10,000 stored one-time prekeys (100 full exports) the oldest are dropped, and a contact still holding one of those bundles fails its handshake; track prekeys per contact if users export that often.
const MAX_STORED_OPKS: usize = 10_000;
// shortcut: only the last 1000 handshake ephemerals are remembered, so an older no-OPK PreKey message replays again; SPK rotation (Phase 3) closes this.
const MAX_SEEN_EPHEMERALS: usize = 1000;

pub(crate) fn random_secret() -> Result<StaticSecret, CryptoError> {
    let mut b = Zeroizing::new([0u8; 32]);
    random_bytes(b.as_mut())?;
    Ok(StaticSecret::from(*b))
}

/// Someone's public identity: what a safety number is computed from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicIdentity {
    pub ed: [u8; 32],
    pub x: [u8; 32],
}

impl PublicIdentity {
    pub(crate) fn verifying_key(&self) -> Result<VerifyingKey, CryptoError> {
        VerifyingKey::from_bytes(&self.ed).map_err(|_| CryptoError::InvalidKey)
    }

    pub(crate) fn to_bytes(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        let (a, b) = out.split_at_mut(32);
        a.copy_from_slice(&self.ed);
        b.copy_from_slice(&self.x);
        out
    }

    /// 30 digits, after Signal's numeric fingerprint: iterated SHA-512.
    fn fingerprint_digits(&self) -> String {
        let mut h: Vec<u8> = [&[0u8, 0][..], &self.ed, &self.x].concat();
        for _ in 0..5200 {
            h = Sha512::new()
                .chain_update(&h)
                .chain_update(self.ed)
                .chain_update(self.x)
                .finalize()
                .to_vec();
        }
        h.chunks_exact(5)
            .take(6)
            .map(|c| {
                let v = c.iter().fold(0u64, |acc, b| (acc << 8) | u64::from(*b));
                format!("{:05}", v % 100_000)
            })
            .collect()
    }
}

/// 60-digit safety number for a pair of identities, the same on both sides.
/// Compare it out of band to detect a swapped key.
pub fn safety_number(a: &PublicIdentity, b: &PublicIdentity) -> String {
    let (fa, fb) = (a.fingerprint_digits(), b.fingerprint_digits());
    if fa <= fb { fa + &fb } else { fb + &fa }
}

/// All of our private key material. Zeroed on drop (every field is).
pub struct LocalKeys {
    signing: SigningKey,
    pub(crate) dh: StaticSecret,
    pub(crate) spk_id: u32,
    pub(crate) spk: StaticSecret,
    spk_sig: [u8; 64],
    opks: Vec<(u32, StaticSecret)>,
    /// Id for the next one-time prekey, so ids are never reused across batches.
    next_opk_id: u32,
    /// Ephemeral keys of accepted handshakes, oldest first, to reject replays
    /// of PreKey messages that carry no one-time prekey.
    seen_ephemerals: Vec<[u8; 32]>,
    address: String,
}

impl std::fmt::Debug for LocalKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("LocalKeys([REDACTED])")
    }
}

impl LocalKeys {
    /// Fresh identity, signed prekey and `n_opks` one-time prekeys.
    pub fn generate(address: &str, n_opks: u32) -> Result<Self, CryptoError> {
        if address.len() > MAX_ADDRESS_LEN {
            return Err(CodecError::TooLong {
                len: address.len(),
                max: MAX_ADDRESS_LEN,
            }
            .into());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        random_bytes(seed.as_mut())?;
        let signing = SigningKey::from_bytes(&seed);
        let dh = random_secret()?;
        let spk = random_secret()?;
        let spk_sig = sign_prekey(&signing, &PublicKey::from(&dh), &PublicKey::from(&spk));
        let opks = (0..n_opks)
            .map(|id| Ok((id, random_secret()?)))
            .collect::<Result<_, CryptoError>>()?;
        Ok(Self {
            signing,
            dh,
            spk_id: 0,
            spk,
            spk_sig,
            opks,
            next_opk_id: n_opks,
            seen_ephemerals: Vec::new(),
            address: address.to_owned(),
        })
    }

    pub fn public_identity(&self) -> PublicIdentity {
        PublicIdentity {
            ed: self.signing.verifying_key().to_bytes(),
            x: PublicKey::from(&self.dh).to_bytes(),
        }
    }

    pub fn address(&self) -> &str {
        &self.address
    }

    /// Create `n` fresh one-time prekeys and return a bundle carrying only
    /// those. Give each contact its own bundle: two contacts holding the same
    /// prekeys would collide, and the second handshake would be dropped.
    /// Persist `LocalKeys` after.
    pub fn new_bundle(&mut self, n: u32) -> Result<PreKeyBundle, CryptoError> {
        if n as usize > app_proto::MAX_ONE_TIME_PREKEYS {
            return Err(CodecError::TooLong {
                len: n as usize,
                max: app_proto::MAX_ONE_TIME_PREKEYS,
            }
            .into());
        }
        let first = self.opks.len();
        for _ in 0..n {
            let id = self.next_opk_id;
            self.next_opk_id = id.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
            self.opks.push((id, random_secret()?));
        }
        let fresh = self.bundle_with(self.opks.get(first..).unwrap_or_default());
        let excess = self.opks.len().saturating_sub(MAX_STORED_OPKS);
        self.opks.drain(..excess);
        Ok(fresh)
    }

    /// Bundle with every stored one-time prekey (up to 100). Tests only: real
    /// exports go through [`LocalKeys::new_bundle`].
    #[cfg(test)]
    pub(crate) fn bundle(&self) -> PreKeyBundle {
        self.bundle_with(&self.opks)
    }

    fn bundle_with(&self, opks: &[(u32, StaticSecret)]) -> PreKeyBundle {
        let id = self.public_identity();
        PreKeyBundle {
            identity_ed: id.ed,
            identity_x: id.x,
            signed_prekey_id: self.spk_id,
            signed_prekey: PublicKey::from(&self.spk).to_bytes(),
            signed_prekey_sig: self.spk_sig,
            one_time_prekeys: opks
                .iter()
                .take(app_proto::MAX_ONE_TIME_PREKEYS)
                .map(|(id, k)| OneTimePreKey {
                    id: *id,
                    key: PublicKey::from(k).to_bytes(),
                })
                .collect(),
            address: self.address.clone(),
        }
    }

    pub(crate) fn one_time_prekey(&self, id: u32) -> Option<&StaticSecret> {
        self.opks.iter().find(|(i, _)| *i == id).map(|(_, k)| k)
    }

    /// Delete a used one-time prekey. Callers must persist `LocalKeys` after.
    pub(crate) fn remove_one_time_prekey(&mut self, id: u32) {
        self.opks.retain(|(i, _)| *i != id);
    }

    pub(crate) fn ephemeral_seen(&self, ek: &[u8; 32]) -> bool {
        self.seen_ephemerals.contains(ek)
    }

    /// Record an accepted handshake. Callers must persist `LocalKeys` after.
    pub(crate) fn remember_ephemeral(&mut self, ek: [u8; 32]) {
        if self.seen_ephemerals.len() >= MAX_SEEN_EPHEMERALS {
            self.seen_ephemerals.remove(0);
        }
        self.seen_ephemerals.push(ek);
    }

    /// Serialize for local storage. The buffer is zeroed when dropped.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        // Exact capacity so the Vec never reallocates and leaves stray copies.
        let cap = 1
            + 32
            + 32
            + 4
            + 32
            + 64
            + 4
            + self.opks.len() * 36
            + 4
            + 4
            + self.seen_ephemerals.len() * 32
            + 4
            + self.address.len();
        let mut w = Writer::with_capacity(cap);
        w.u8(LOCAL_KEYS_VERSION);
        w.raw(self.signing.as_bytes());
        w.raw(self.dh.as_bytes());
        w.u32(self.spk_id);
        w.raw(self.spk.as_bytes());
        w.raw(&self.spk_sig);
        // Lengths were bounded on construction/parse; saturate rather than panic.
        w.u32(u32::try_from(self.opks.len()).unwrap_or(u32::MAX));
        for (id, k) in &self.opks {
            w.u32(*id);
            w.raw(k.as_bytes());
        }
        w.u32(self.next_opk_id);
        w.u32(u32::try_from(self.seen_ephemerals.len()).unwrap_or(u32::MAX));
        for ek in &self.seen_ephemerals {
            w.raw(ek);
        }
        w.u32(u32::try_from(self.address.len()).unwrap_or(u32::MAX));
        w.raw(self.address.as_bytes());
        Zeroizing::new(w.into_bytes())
    }

    pub fn from_bytes(buf: &[u8]) -> Result<Self, CryptoError> {
        let mut r = Reader::new(buf);
        let v = r.u8()?;
        if v != LOCAL_KEYS_VERSION {
            return Err(CodecError::BadVersion(v).into());
        }
        let seed = Zeroizing::new(r.array::<32>()?);
        let signing = SigningKey::from_bytes(&seed);
        let dh = StaticSecret::from(r.array::<32>()?);
        let spk_id = r.u32()?;
        let spk = StaticSecret::from(r.array::<32>()?);
        let spk_sig = r.array()?;
        let n = usize::try_from(r.u32()?).unwrap_or(usize::MAX);
        if n > MAX_STORED_OPKS {
            return Err(CodecError::TooLong {
                len: n,
                max: MAX_STORED_OPKS,
            }
            .into());
        }
        let opks = (0..n)
            .map(|_| Ok((r.u32()?, StaticSecret::from(r.array::<32>()?))))
            .collect::<Result<_, CodecError>>()?;
        let next_opk_id = r.u32()?;
        let n = usize::try_from(r.u32()?).unwrap_or(usize::MAX);
        if n > MAX_SEEN_EPHEMERALS {
            return Err(CodecError::TooLong {
                len: n,
                max: MAX_SEEN_EPHEMERALS,
            }
            .into());
        }
        let seen_ephemerals = (0..n)
            .map(|_| r.array())
            .collect::<Result<_, CodecError>>()?;
        let address = r.var_str(MAX_ADDRESS_LEN)?.to_owned();
        r.finish()?;
        Ok(Self {
            signing,
            dh,
            spk_id,
            spk,
            spk_sig,
            opks,
            next_opk_id,
            seen_ephemerals,
            address,
        })
    }
}

/// Signs `label || identity_x || spk`, which also binds our X25519 identity
/// key to the Ed25519 one.
fn sign_prekey(signing: &SigningKey, identity_x: &PublicKey, spk: &PublicKey) -> [u8; 64] {
    signing
        .sign(&[SPK_SIG_LABEL, identity_x.as_bytes(), spk.as_bytes()].concat())
        .to_bytes()
}

/// Check a contact's bundle: valid identity key and a valid signature over
/// its X25519 identity key and signed prekey.
pub fn verify_bundle(b: &PreKeyBundle) -> Result<PublicIdentity, CryptoError> {
    let id = PublicIdentity {
        ed: b.identity_ed,
        x: b.identity_x,
    };
    id.verifying_key()?
        .verify_strict(
            &[SPK_SIG_LABEL, &b.identity_x[..], &b.signed_prekey[..]].concat(),
            &Signature::from_bytes(&b.signed_prekey_sig),
        )
        .map_err(|_| CryptoError::BadSignature)?;
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_keys_round_trip() {
        let k = LocalKeys::generate("127.0.0.1:7000", 5).unwrap();
        let k2 = LocalKeys::from_bytes(&k.to_bytes()).unwrap();
        assert_eq!(k.public_identity(), k2.public_identity());
        assert_eq!(k.bundle(), k2.bundle());
        assert_eq!(k.to_bytes().len(), k.to_bytes().capacity());
    }

    #[test]
    fn bundle_signature_verifies_and_tamper_fails() {
        let k = LocalKeys::generate("x", 1).unwrap();
        let mut b = k.bundle();
        assert_eq!(verify_bundle(&b).unwrap(), k.public_identity());
        b.signed_prekey[0] ^= 1;
        assert_eq!(verify_bundle(&b), Err(CryptoError::BadSignature));
    }

    #[test]
    fn swapped_x25519_identity_fails_signature() {
        let a = LocalKeys::generate("a", 1).unwrap();
        let m = LocalKeys::generate("m", 1).unwrap();
        let mut b = a.bundle();
        b.identity_x = m.public_identity().x; // keep Alice's Ed25519 key, swap only X25519
        assert_eq!(verify_bundle(&b), Err(CryptoError::BadSignature));
    }

    #[test]
    fn swapped_identity_fails_signature() {
        let a = LocalKeys::generate("a", 1).unwrap();
        let m = LocalKeys::generate("a", 1).unwrap();
        let mut b = a.bundle();
        b.identity_ed = m.public_identity().ed; // attacker's key, victim's prekey
        assert!(verify_bundle(&b).is_err());
    }

    #[test]
    fn safety_number_is_symmetric_and_60_digits() {
        let a = LocalKeys::generate("a", 0).unwrap().public_identity();
        let b = LocalKeys::generate("b", 0).unwrap().public_identity();
        let n = safety_number(&a, &b);
        assert_eq!(n, safety_number(&b, &a));
        assert_eq!(n.len(), 60);
        assert!(n.bytes().all(|c| c.is_ascii_digit()));
        let m = LocalKeys::generate("m", 0).unwrap().public_identity();
        assert_ne!(n, safety_number(&a, &m));
    }

    #[test]
    fn debug_is_redacted() {
        let k = LocalKeys::generate("a", 0).unwrap();
        assert_eq!(format!("{k:?}"), "LocalKeys([REDACTED])");
    }
}
