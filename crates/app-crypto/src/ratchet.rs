//! Double Ratchet (Signal spec, Rev. 4).
//!
//! KDF_RK = HKDF-SHA-256, KDF_CK = HMAC-SHA-256, AEAD = XChaCha20-Poly1305
//! with key and nonce derived from the message key. Decryption is
//! transactional: all state changes are staged in locals and committed only
//! after the AEAD tag verifies, so a forged message cannot corrupt the session.

use std::collections::{HashMap, VecDeque};

use app_proto::RatchetHeader;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hkdf::hmac::{Hmac, Mac};
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::keys::random_secret;
use crate::secret::{ChainKey, MessageKey, RootKey};
use crate::x3dh::dh;

/// Most message keys skipped in one go, and most kept in total.
pub(crate) const MAX_SKIP: u32 = 1000;
const MAX_STORED_SKIPPED: usize = 1000;

const RK_INFO: &[u8] = b"E2E-Ratchet-RootKey-v1";
const MSG_INFO: &[u8] = b"E2E-Ratchet-MessageKey-v1";

type SkippedId = ([u8; 32], u32);

fn kdf_rk(rk: &RootKey, dh_out: &[u8; 32]) -> Result<(RootKey, ChainKey), CryptoError> {
    let mut okm = Zeroizing::new([0u8; 64]);
    Hkdf::<Sha256>::new(Some(rk.as_bytes()), dh_out)
        .expand(RK_INFO, okm.as_mut())
        .map_err(|_| CryptoError::InvalidKey)?;
    let (a, b) = okm.split_at(32);
    let a: [u8; 32] = a.try_into().map_err(|_| CryptoError::InvalidKey)?;
    let b: [u8; 32] = b.try_into().map_err(|_| CryptoError::InvalidKey)?;
    Ok((RootKey::from_bytes(a), ChainKey::from_bytes(b)))
}

fn hmac(key: &ChainKey, byte: u8) -> Result<[u8; 32], CryptoError> {
    let mut mac = <Hmac<Sha256> as KeyInit>::new_from_slice(key.as_bytes())
        .map_err(|_| CryptoError::InvalidKey)?;
    mac.update(&[byte]);
    Ok(mac.finalize().into_bytes().into())
}

/// Returns (message key, next chain key). The old chain key is dropped by the
/// caller, which is what makes past message keys unrecoverable.
pub(crate) fn kdf_ck(ck: &ChainKey) -> Result<(MessageKey, ChainKey), CryptoError> {
    Ok((
        MessageKey::from_bytes(hmac(ck, 1)?),
        ChainKey::from_bytes(hmac(ck, 2)?),
    ))
}

/// Expand a message key into a 32-byte AEAD key and a 24-byte nonce.
fn aead_parts(mk: &MessageKey) -> Result<(XChaCha20Poly1305, XNonce), CryptoError> {
    let mut okm = Zeroizing::new([0u8; 56]);
    Hkdf::<Sha256>::new(None, mk.as_bytes())
        .expand(MSG_INFO, okm.as_mut())
        .map_err(|_| CryptoError::InvalidKey)?;
    let (k, n) = okm.split_at(32);
    let cipher = XChaCha20Poly1305::new_from_slice(k).map_err(|_| CryptoError::InvalidKey)?;
    let nonce = XNonce::try_from(n).map_err(|_| CryptoError::InvalidKey)?;
    Ok((cipher, nonce))
}

fn full_ad(ad: &[u8], header: &RatchetHeader) -> Vec<u8> {
    [ad, &header.to_bytes()].concat()
}

pub(crate) fn seal(mk: &MessageKey, pt: &[u8], ad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (cipher, nonce) = aead_parts(mk)?;
    cipher
        .encrypt(&nonce, Payload { msg: pt, aad: ad })
        .map_err(|_| CryptoError::Aead)
}

pub(crate) fn open(mk: &MessageKey, ct: &[u8], ad: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (cipher, nonce) = aead_parts(mk)?;
    cipher
        .decrypt(&nonce, Payload { msg: ct, aad: ad })
        .map_err(|_| CryptoError::Aead)
}

/// Derive message keys for `nr..until` on chain `ck` into `out`.
fn skip(
    ck: &mut ChainKey,
    nr: &mut u32,
    until: u32,
    dh: [u8; 32],
    out: &mut Vec<(SkippedId, MessageKey)>,
) -> Result<(), CryptoError> {
    if until.saturating_sub(*nr) > MAX_SKIP {
        return Err(CryptoError::TooManySkipped);
    }
    while *nr < until {
        let (mk, next) = kdf_ck(ck)?;
        out.push(((dh, *nr), mk));
        *ck = next;
        *nr += 1; // cannot overflow: nr < until <= u32::MAX
    }
    Ok(())
}

pub(crate) struct Ratchet {
    dhs: StaticSecret,
    dhr: Option<PublicKey>,
    rk: RootKey,
    cks: Option<ChainKey>,
    ckr: Option<ChainKey>,
    ns: u32,
    nr: u32,
    pn: u32,
    skipped: HashMap<SkippedId, MessageKey>,
    /// Insertion order of `skipped`, so the oldest key is evicted first.
    skipped_order: VecDeque<SkippedId>,
}

impl std::fmt::Debug for Ratchet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ratchet([REDACTED])")
    }
}

impl Ratchet {
    /// Alice: she knows Bob's signed prekey and can send immediately.
    pub(crate) fn init_initiator(sk: RootKey, bob_spk: PublicKey) -> Result<Self, CryptoError> {
        let dhs = random_secret()?;
        let (rk, cks) = kdf_rk(&sk, &*dh(&dhs, &bob_spk)?)?;
        Ok(Self::new(dhs, Some(bob_spk), rk, Some(cks)))
    }

    /// Bob: his ratchet key starts as his signed prekey. He cannot send until
    /// Alice's first message arrives.
    pub(crate) fn init_responder(sk: RootKey, spk: StaticSecret) -> Self {
        Self::new(spk, None, sk, None)
    }

    fn new(dhs: StaticSecret, dhr: Option<PublicKey>, rk: RootKey, cks: Option<ChainKey>) -> Self {
        Self {
            dhs,
            dhr,
            rk,
            cks,
            ckr: None,
            ns: 0,
            nr: 0,
            pn: 0,
            skipped: HashMap::new(),
            skipped_order: VecDeque::new(),
        }
    }

    pub(crate) fn encrypt(
        &mut self,
        pt: &[u8],
        ad: &[u8],
    ) -> Result<(RatchetHeader, Vec<u8>), CryptoError> {
        let cks = self.cks.as_ref().ok_or(CryptoError::NoSendingChain)?;
        let header = RatchetHeader {
            dh: PublicKey::from(&self.dhs).to_bytes(),
            pn: self.pn,
            n: self.ns,
        };
        let next_ns = self.ns.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
        let (mk, next) = kdf_ck(cks)?;
        let ct = seal(&mk, pt, &full_ad(ad, &header))?;
        self.cks = Some(next);
        self.ns = next_ns;
        Ok((header, ct))
    }

    pub(crate) fn decrypt(
        &mut self,
        header: &RatchetHeader,
        ct: &[u8],
        ad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let ad = full_ad(ad, header);
        let id = (header.dh, header.n);

        // 1. A key we skipped earlier. Removed only once the tag verifies.
        if let Some(mk) = self.skipped.get(&id) {
            let pt = open(mk, ct, &ad)?;
            self.skipped.remove(&id);
            self.skipped_order.retain(|x| *x != id);
            return Ok(pt);
        }

        let mut staged = Vec::new();
        let same_chain = self.dhr.is_some_and(|p| *p.as_bytes() == header.dh);

        if same_chain {
            // 2. Current receiving chain. A lower counter means the key was
            // already used and deleted: a replay.
            if header.n < self.nr {
                return Err(CryptoError::Replay);
            }
            let mut ck = self.ckr.as_ref().ok_or(CryptoError::Replay)?.duplicate();
            let mut nr = self.nr;
            skip(&mut ck, &mut nr, header.n, header.dh, &mut staged)?;
            let (mk, next) = kdf_ck(&ck)?;
            let pt = open(&mk, ct, &ad)?;
            // Commit.
            self.ckr = Some(next);
            self.nr = nr.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
            self.store_skipped(staged);
            return Ok(pt);
        }

        // 3. New ratchet key from the peer: finish the old chain, then step.
        if let (Some(ckr), Some(dhr)) = (&self.ckr, &self.dhr) {
            let mut ck = ckr.duplicate();
            let mut nr = self.nr;
            skip(&mut ck, &mut nr, header.pn, dhr.to_bytes(), &mut staged)?;
        }
        let their = PublicKey::from(header.dh);
        let (rk1, mut ckr) = kdf_rk(&self.rk, &*dh(&self.dhs, &their)?)?;
        let new_dhs = random_secret()?;
        let (rk2, cks) = kdf_rk(&rk1, &*dh(&new_dhs, &their)?)?;
        let mut nr = 0;
        skip(&mut ckr, &mut nr, header.n, header.dh, &mut staged)?;
        let (mk, next) = kdf_ck(&ckr)?;
        let pt = open(&mk, ct, &ad)?;
        // Commit.
        self.pn = self.ns;
        self.ns = 0;
        self.nr = nr.checked_add(1).ok_or(CryptoError::CounterOverflow)?;
        self.dhr = Some(their);
        self.dhs = new_dhs;
        self.rk = rk2;
        self.cks = Some(cks);
        self.ckr = Some(next);
        self.store_skipped(staged);
        Ok(pt)
    }

    fn store_skipped(&mut self, staged: Vec<(SkippedId, MessageKey)>) {
        for (id, mk) in staged {
            self.skipped.insert(id, mk);
            self.skipped_order.push_back(id);
        }
        while self.skipped_order.len() > MAX_STORED_SKIPPED {
            if let Some(old) = self.skipped_order.pop_front() {
                self.skipped.remove(&old); // MessageKey zeroes itself on drop
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use subtle::ConstantTimeEq;

    const AD: &[u8] = b"test-ad";

    /// Alice and Bob with a shared SK, as X3DH would leave them.
    fn pair() -> (Ratchet, Ratchet) {
        let spk = random_secret().unwrap();
        let spk_pub = PublicKey::from(&spk);
        let a = Ratchet::init_initiator(RootKey::from_bytes([9; 32]), spk_pub).unwrap();
        let b = Ratchet::init_responder(RootKey::from_bytes([9; 32]), spk);
        (a, b)
    }

    fn send(r: &mut Ratchet, m: &str) -> (RatchetHeader, Vec<u8>) {
        r.encrypt(m.as_bytes(), AD).unwrap()
    }

    fn recv(r: &mut Ratchet, (h, c): &(RatchetHeader, Vec<u8>)) -> Result<String, CryptoError> {
        r.decrypt(h, c, AD).map(|p| String::from_utf8(p).unwrap())
    }

    #[test]
    fn round_trip_both_directions() {
        let (mut a, mut b) = pair();
        assert_eq!(
            b.encrypt(b"x", AD).unwrap_err(),
            CryptoError::NoSendingChain
        );
        for i in 0..5 {
            let m = send(&mut a, &format!("a{i}"));
            assert_eq!(recv(&mut b, &m).unwrap(), format!("a{i}"));
            let m = send(&mut b, &format!("b{i}"));
            assert_eq!(recv(&mut a, &m).unwrap(), format!("b{i}"));
        }
    }

    #[test]
    fn out_of_order_across_ratchet_steps() {
        let (mut a, mut b) = pair();
        let a0 = send(&mut a, "a0");
        let a1 = send(&mut a, "a1");
        let a2 = send(&mut a, "a2");
        assert_eq!(recv(&mut b, &a2).unwrap(), "a2");
        let b0 = send(&mut b, "b0");
        assert_eq!(recv(&mut a, &b0).unwrap(), "b0");
        let a3 = send(&mut a, "a3"); // new chain; a0, a1 still pending from the old one
        assert_eq!(recv(&mut b, &a3).unwrap(), "a3");
        assert_eq!(recv(&mut b, &a0).unwrap(), "a0");
        assert_eq!(recv(&mut b, &a1).unwrap(), "a1");
        assert!(b.skipped.is_empty());
    }

    #[test]
    fn replay_is_rejected() {
        let (mut a, mut b) = pair();
        let a0 = send(&mut a, "a0");
        let a1 = send(&mut a, "a1");
        recv(&mut b, &a1).unwrap();
        recv(&mut b, &a0).unwrap(); // from the skipped store
        assert!(recv(&mut b, &a0).is_err());
        assert_eq!(recv(&mut b, &a1), Err(CryptoError::Replay));
    }

    #[test]
    fn tampering_is_rejected_and_state_survives() {
        let (mut a, mut b) = pair();
        let (h, c) = send(&mut a, "hello");
        let mut bad_ct = c.clone();
        bad_ct[0] ^= 1;
        assert_eq!(b.decrypt(&h, &bad_ct, AD), Err(CryptoError::Aead));
        let mut bad_h = h;
        bad_h.n = 5;
        assert!(b.decrypt(&bad_h, &c, AD).is_err());
        let mut bad_pn = h;
        bad_pn.pn = 1;
        assert!(b.decrypt(&bad_pn, &c, AD).is_err());
        assert_eq!(b.decrypt(&h, &c, b"other-ad"), Err(CryptoError::Aead));
        // None of the failures changed Bob's state.
        assert!(b.skipped.is_empty() && b.dhr.is_none());
        assert_eq!(recv(&mut b, &(h, c)).unwrap(), "hello");
    }

    #[test]
    fn skip_limit_is_enforced() {
        let (mut a, mut b) = pair();
        let first = send(&mut a, "0");
        recv(&mut b, &first).unwrap();
        let (mut h, c) = send(&mut a, "1");
        h.n = MAX_SKIP + 2;
        assert_eq!(b.decrypt(&h, &c, AD), Err(CryptoError::TooManySkipped));
    }

    #[test]
    fn skipped_store_is_bounded() {
        let (mut a, mut b) = pair();
        let mut msgs: Vec<_> = (0..=MAX_SKIP)
            .map(|i| send(&mut a, &i.to_string()))
            .collect();
        let last = msgs.pop().unwrap();
        recv(&mut b, &last).unwrap();
        assert_eq!(b.skipped.len(), MAX_STORED_SKIPPED);
        // One more chain step from Bob and back pushes the oldest out.
        let b0 = send(&mut b, "b0");
        recv(&mut a, &b0).unwrap();
        let mut more: Vec<_> = (0..3).map(|i| send(&mut a, &i.to_string())).collect();
        let tail = more.pop().unwrap();
        recv(&mut b, &tail).unwrap();
        assert_eq!(b.skipped.len(), MAX_STORED_SKIPPED);
        assert!(recv(&mut b, &msgs[0]).is_err()); // evicted
        assert_eq!(recv(&mut b, &more[0]).unwrap(), "0");
    }

    #[test]
    fn forward_secrecy_used_keys_are_gone() {
        let (mut a, mut b) = pair();
        let m0 = send(&mut a, "secret");
        let m1 = send(&mut a, "x");
        recv(&mut b, &m0).unwrap();
        recv(&mut b, &m1).unwrap();
        // An attacker who steals Bob's state now (chain key + skipped store)
        // cannot rebuild m0's key: KDF_CK only runs forward.
        let mut ck = b.ckr.as_ref().unwrap().duplicate();
        for _ in 0..50 {
            let (mk, next) = kdf_ck(&ck).unwrap();
            assert!(open(&mk, &m0.1, &full_ad(AD, &m0.0)).is_err());
            ck = next;
        }
        assert!(b.skipped.is_empty());
    }

    #[test]
    fn leaked_chain_key_cannot_read_after_dh_ratchet() {
        let (mut a, mut b) = pair();
        recv(&mut b, &send(&mut a, "a0")).unwrap();
        // Attacker steals Bob's receiving chain key.
        let leaked = b.ckr.as_ref().unwrap().duplicate();
        // One round trip later Alice uses a fresh chain from a new DH.
        recv(&mut a, &send(&mut b, "b0")).unwrap();
        let new = send(&mut a, "after");
        assert_eq!(recv(&mut b, &new).unwrap(), "after");
        let mut ck = leaked;
        for _ in 0..50 {
            let (mk, next) = kdf_ck(&ck).unwrap();
            assert!(open(&mk, &new.1, &full_ad(AD, &new.0)).is_err());
            ck = next;
        }
        assert!(!bool::from(ck.ct_eq(b.ckr.as_ref().unwrap())));
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(32))]

        /// Any delivery order of a burst of messages decrypts every one exactly once.
        #[test]
        fn any_permutation_decrypts(order in Just((0..20usize).collect::<Vec<_>>()).prop_shuffle()) {
            let (mut a, mut b) = pair();
            let msgs: Vec<_> = (0..20).map(|i| send(&mut a, &i.to_string())).collect();
            for i in order {
                prop_assert_eq!(recv(&mut b, &msgs[i]).unwrap(), i.to_string());
            }
            for m in &msgs {
                prop_assert!(recv(&mut b, m).is_err());
            }
        }

        #[test]
        fn random_headers_never_panic(dh in any::<[u8; 32]>(), pn in any::<u32>(), n in any::<u32>(),
                                      ct in proptest::collection::vec(any::<u8>(), 0..64)) {
            let (mut a, mut b) = pair();
            recv(&mut b, &send(&mut a, "x")).unwrap();
            let header = RatchetHeader { dh, pn, n };
            prop_assert!(b.decrypt(&header, &ct, AD).is_err());
        }
    }
}
