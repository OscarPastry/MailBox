//! X3DH key agreement (Signal spec, Rev. 1), with HKDF-SHA-256.

use app_proto::{PreKeyBundle, PreKeyMessage};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::CryptoError;
use crate::keys::{LocalKeys, PublicIdentity, random_secret, verify_bundle};
use crate::secret::RootKey;

const X3DH_INFO: &[u8] = b"E2E-X3DH-v1";

/// DH that refuses low-order points (an all-zero shared secret).
pub(crate) fn dh(s: &StaticSecret, p: &PublicKey) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ss = s.diffie_hellman(p);
    if !ss.was_contributory() {
        return Err(CryptoError::NonContributory);
    }
    Ok(Zeroizing::new(ss.to_bytes()))
}

/// SK = HKDF(F || DH1 || DH2 || DH3 [|| DH4]), F = 32 bytes of 0xFF.
fn derive_sk(dhs: &[&[u8; 32]]) -> Result<RootKey, CryptoError> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(32 * 5));
    ikm.extend_from_slice(&[0xFF; 32]);
    for d in dhs {
        ikm.extend_from_slice(*d);
    }
    let mut sk = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&[0u8; 32]), &ikm)
        .expand(X3DH_INFO, sk.as_mut())
        .map_err(|_| CryptoError::InvalidKey)?;
    Ok(RootKey::from_bytes(*sk))
}

/// AD = Encode(IK_A) || Encode(IK_B), initiator first.
pub(crate) fn associated_data(initiator: &PublicIdentity, responder: &PublicIdentity) -> [u8; 128] {
    let mut ad = [0u8; 128];
    let (a, b) = ad.split_at_mut(64);
    a.copy_from_slice(&initiator.to_bytes());
    b.copy_from_slice(&responder.to_bytes());
    ad
}

pub(crate) struct Initiated {
    pub sk: RootKey,
    pub remote: PublicIdentity,
    pub ephemeral: [u8; 32],
    pub one_time_prekey_id: Option<u32>,
}

/// Alice's side. Verifies the bundle signature before any DH.
pub(crate) fn initiate(local: &LocalKeys, bundle: &PreKeyBundle) -> Result<Initiated, CryptoError> {
    let remote = verify_bundle(bundle)?;
    let ek = random_secret()?;
    let spk = PublicKey::from(bundle.signed_prekey);
    let dh1 = dh(&local.dh, &spk)?;
    let dh2 = dh(&ek, &PublicKey::from(remote.x))?;
    let dh3 = dh(&ek, &spk)?;
    let opk = bundle.one_time_prekeys.first();
    let dh4 = opk.map(|o| dh(&ek, &PublicKey::from(o.key))).transpose()?;
    let mut dhs = vec![&*dh1, &*dh2, &*dh3];
    dhs.extend(dh4.as_deref());
    Ok(Initiated {
        sk: derive_sk(&dhs)?,
        remote,
        ephemeral: PublicKey::from(&ek).to_bytes(),
        one_time_prekey_id: opk.map(|o| o.id),
    })
}

/// Bob's side. Does not delete the one-time prekey: the caller does that only
/// after the first message decrypts, so a forged message cannot burn it.
pub(crate) fn respond(
    local: &LocalKeys,
    msg: &PreKeyMessage,
) -> Result<(RootKey, PublicIdentity), CryptoError> {
    if msg.signed_prekey_id != local.spk_id {
        return Err(CryptoError::UnknownPreKey);
    }
    let remote = PublicIdentity {
        ed: msg.identity_ed,
        x: msg.identity_x,
    };
    remote.verifying_key()?;
    let ek = PublicKey::from(msg.ephemeral);
    let dh1 = dh(&local.spk, &PublicKey::from(remote.x))?;
    let dh2 = dh(&local.dh, &ek)?;
    let dh3 = dh(&local.spk, &ek)?;
    let dh4 = match msg.one_time_prekey_id {
        Some(id) => Some(dh(
            local
                .one_time_prekey(id)
                .ok_or(CryptoError::UnknownPreKey)?,
            &ek,
        )?),
        None => None,
    };
    let mut dhs = vec![&*dh1, &*dh2, &*dh3];
    dhs.extend(dh4.as_deref());
    Ok((derive_sk(&dhs)?, remote))
}
