//! A session with one contact: X3DH to start, Double Ratchet after.

use app_proto::{PreKeyBundle, PreKeyMessage, RatchetMessage, WirePacket};
use x25519_dalek::PublicKey;

use crate::CryptoError;
use crate::keys::{LocalKeys, PublicIdentity};
use crate::ratchet::Ratchet;
use crate::x3dh;

/// X3DH data the initiator repeats in every message until the peer replies,
/// so the session survives a lost first message (as in Signal).
struct PendingPreKey {
    identity: PublicIdentity,
    ephemeral: [u8; 32],
    signed_prekey_id: u32,
    one_time_prekey_id: Option<u32>,
}

pub struct Session {
    ratchet: Ratchet,
    ad: [u8; 128],
    remote: PublicIdentity,
    pending: Option<PendingPreKey>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session([REDACTED])")
    }
}

impl Session {
    /// Start a session from a contact's bundle. The caller should drop the
    /// one-time prekey returned by [`Session::used_one_time_prekey`] from the
    /// stored bundle so it is not reused.
    pub fn initiate(local: &LocalKeys, bundle: &PreKeyBundle) -> Result<Self, CryptoError> {
        let x = x3dh::initiate(local, bundle)?;
        let me = local.public_identity();
        Ok(Self {
            ratchet: Ratchet::init_initiator(x.sk, PublicKey::from(bundle.signed_prekey))?,
            ad: x3dh::associated_data(&me, &x.remote),
            remote: x.remote,
            pending: Some(PendingPreKey {
                identity: me,
                ephemeral: x.ephemeral,
                signed_prekey_id: bundle.signed_prekey_id,
                one_time_prekey_id: x.one_time_prekey_id,
            }),
        })
    }

    /// Accept a session from a PreKey message sent by `expected`. Fails closed:
    /// the one-time prekey is deleted from `local` only after the first
    /// message decrypts. Replayed handshakes are rejected, with or without a
    /// one-time prekey. Persist `local` afterwards.
    pub fn respond(
        local: &mut LocalKeys,
        msg: &PreKeyMessage,
        expected: &PublicIdentity,
    ) -> Result<(Self, Vec<u8>), CryptoError> {
        if local.ephemeral_seen(&msg.ephemeral) {
            return Err(CryptoError::Replay);
        }
        let (sk, remote) = x3dh::respond(local, msg)?;
        if remote != *expected {
            return Err(CryptoError::IdentityMismatch);
        }
        let ad = x3dh::associated_data(&remote, &local.public_identity());
        let mut ratchet = Ratchet::init_responder(sk, local.spk.clone());
        let pt = ratchet.decrypt(&msg.message.header, &msg.message.ciphertext, &ad)?;
        if let Some(id) = msg.one_time_prekey_id {
            local.remove_one_time_prekey(id);
        }
        local.remember_ephemeral(msg.ephemeral);
        Ok((
            Self {
                ratchet,
                ad,
                remote,
                pending: None,
            },
            pt,
        ))
    }

    pub fn used_one_time_prekey(&self) -> Option<u32> {
        self.pending.as_ref().and_then(|p| p.one_time_prekey_id)
    }

    pub fn remote_identity(&self) -> &PublicIdentity {
        &self.remote
    }

    pub fn encrypt(&mut self, plaintext: &[u8]) -> Result<WirePacket, CryptoError> {
        let (header, ciphertext) = self.ratchet.encrypt(plaintext, &self.ad)?;
        let message = RatchetMessage { header, ciphertext };
        Ok(match &self.pending {
            Some(p) => WirePacket::PreKey(PreKeyMessage {
                identity_ed: p.identity.ed,
                identity_x: p.identity.x,
                ephemeral: p.ephemeral,
                signed_prekey_id: p.signed_prekey_id,
                one_time_prekey_id: p.one_time_prekey_id,
                message,
            }),
            None => WirePacket::Message(message),
        })
    }

    pub fn decrypt(&mut self, msg: &RatchetMessage) -> Result<Vec<u8>, CryptoError> {
        let pt = self
            .ratchet
            .decrypt(&msg.header, &msg.ciphertext, &self.ad)?;
        self.pending = None; // the peer has the session now
        Ok(pt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prekey(p: WirePacket) -> PreKeyMessage {
        match p {
            WirePacket::PreKey(m) => m,
            WirePacket::Message(_) => panic!("expected PreKey message"),
        }
    }

    fn msg(p: WirePacket) -> RatchetMessage {
        match p {
            WirePacket::Message(m) => m,
            WirePacket::PreKey(m) => m.message,
        }
    }

    #[test]
    fn x3dh_then_ratchet() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let mut bob = LocalKeys::generate("b", 3).unwrap();
        let mut sa = Session::initiate(&alice, &bob.bundle()).unwrap();
        assert_eq!(sa.used_one_time_prekey(), Some(0));

        let p0 = prekey(sa.encrypt(b"hi bob").unwrap());
        let p1 = prekey(sa.encrypt(b"again").unwrap()); // still PreKey until a reply
        let (mut sb, pt) = Session::respond(&mut bob, &p0, &alice.public_identity()).unwrap();
        assert_eq!(pt, b"hi bob");
        assert_eq!(sb.decrypt(&p1.message).unwrap(), b"again");
        assert!(bob.one_time_prekey(0).is_none(), "used OPK must be deleted");

        assert_eq!(
            sa.decrypt(&msg(sb.encrypt(b"hi alice").unwrap())).unwrap(),
            b"hi alice"
        );
        assert!(matches!(sa.encrypt(b"x").unwrap(), WirePacket::Message(_)));
    }

    #[test]
    fn works_without_one_time_prekey() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let mut bob = LocalKeys::generate("b", 0).unwrap();
        let mut sa = Session::initiate(&alice, &bob.bundle()).unwrap();
        let p = prekey(sa.encrypt(b"hi").unwrap());
        assert_eq!(p.one_time_prekey_id, None);
        let (_, pt) = Session::respond(&mut bob, &p, &alice.public_identity()).unwrap();
        assert_eq!(pt, b"hi");
    }

    #[test]
    fn prekey_message_replay_is_rejected() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let mut bob = LocalKeys::generate("b", 2).unwrap();
        let p = prekey(
            Session::initiate(&alice, &bob.bundle())
                .unwrap()
                .encrypt(b"x")
                .unwrap(),
        );
        Session::respond(&mut bob, &p, &alice.public_identity()).unwrap();
        assert_eq!(
            Session::respond(&mut bob, &p, &alice.public_identity()).unwrap_err(),
            CryptoError::Replay
        );
    }

    #[test]
    fn prekey_message_replay_without_opk_is_rejected() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let mut bob = LocalKeys::generate("b", 0).unwrap();
        let p = prekey(
            Session::initiate(&alice, &bob.bundle())
                .unwrap()
                .encrypt(b"old")
                .unwrap(),
        );
        assert_eq!(p.one_time_prekey_id, None);
        Session::respond(&mut bob, &p, &alice.public_identity()).unwrap();
        // Survives a restart: the seen list is persisted with the keys.
        let mut bob = LocalKeys::from_bytes(&bob.to_bytes()).unwrap();
        assert_eq!(
            Session::respond(&mut bob, &p, &alice.public_identity()).unwrap_err(),
            CryptoError::Replay
        );
    }

    #[test]
    fn each_contact_gets_its_own_prekeys() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let carol = LocalKeys::generate("c", 0).unwrap();
        let mut bob = LocalKeys::generate("b", 0).unwrap();
        let for_alice = bob.new_bundle(3).unwrap();
        let for_carol = bob.new_bundle(3).unwrap();
        let ids = |b: &PreKeyBundle| b.one_time_prekeys.iter().map(|k| k.id).collect::<Vec<_>>();
        assert_eq!(
            (ids(&for_alice), ids(&for_carol)),
            (vec![0, 1, 2], vec![3, 4, 5])
        );
        // Both use the first key of their own bundle; neither collides.
        let pa = prekey(
            Session::initiate(&alice, &for_alice)
                .unwrap()
                .encrypt(b"a")
                .unwrap(),
        );
        let pc = prekey(
            Session::initiate(&carol, &for_carol)
                .unwrap()
                .encrypt(b"c")
                .unwrap(),
        );
        Session::respond(&mut bob, &pa, &alice.public_identity()).unwrap();
        Session::respond(&mut bob, &pc, &carol.public_identity()).unwrap();
        // The counter survives a save/load, so ids are not reused.
        let mut bob = LocalKeys::from_bytes(&bob.to_bytes()).unwrap();
        assert_eq!(ids(&bob.new_bundle(1).unwrap()), vec![6]);
        assert!(bob.new_bundle(101).is_err());
    }

    #[test]
    fn forged_prekey_message_does_not_burn_opk() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let mut bob = LocalKeys::generate("b", 2).unwrap();
        let mut p = prekey(
            Session::initiate(&alice, &bob.bundle())
                .unwrap()
                .encrypt(b"x")
                .unwrap(),
        );
        p.message.ciphertext[0] ^= 1;
        assert_eq!(
            Session::respond(&mut bob, &p, &alice.public_identity()).unwrap_err(),
            CryptoError::Aead
        );
        assert!(bob.one_time_prekey(0).is_some());
    }

    #[test]
    fn impostor_is_rejected() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let mallory = LocalKeys::generate("m", 0).unwrap();
        let mut bob = LocalKeys::generate("b", 2).unwrap();
        let p = prekey(
            Session::initiate(&mallory, &bob.bundle())
                .unwrap()
                .encrypt(b"x")
                .unwrap(),
        );
        assert_eq!(
            Session::respond(&mut bob, &p, &alice.public_identity()).unwrap_err(),
            CryptoError::IdentityMismatch
        );
        // Claiming Alice's identity without her private key gives the wrong SK.
        let mut p2 = p.clone();
        p2.identity_ed = alice.public_identity().ed;
        p2.identity_x = alice.public_identity().x;
        assert!(Session::respond(&mut bob, &p2, &alice.public_identity()).is_err());
    }

    #[test]
    fn forged_bundle_is_rejected() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let mut b = LocalKeys::generate("b", 1).unwrap().bundle();
        b.signed_prekey = LocalKeys::generate("m", 0).unwrap().bundle().signed_prekey;
        assert_eq!(
            Session::initiate(&alice, &b).unwrap_err(),
            CryptoError::BadSignature
        );
    }

    #[test]
    fn wire_bytes_hide_plaintext() {
        let alice = LocalKeys::generate("a", 0).unwrap();
        let bob = LocalKeys::generate("b", 1).unwrap();
        let mut sa = Session::initiate(&alice, &bob.bundle()).unwrap();
        let secret = b"ATTACK AT DAWN ATTACK AT DAWN";
        let wire = sa.encrypt(secret).unwrap().encode().unwrap();
        assert!(!wire.windows(8).any(|w| secret.windows(8).any(|s| s == w)));
    }
}
