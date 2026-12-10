//! Packet formats. Keys are raw byte arrays here: this crate knows the layout,
//! `app-crypto` knows what the bytes mean.

use crate::{CodecError, PROTOCOL_VERSION, Reader, Writer};

pub const KEY_LEN: usize = 32;
pub const SIG_LEN: usize = 64;
pub const MAX_ONE_TIME_PREKEYS: usize = 100;
pub const MAX_ADDRESS_LEN: usize = 255;
pub const MAX_CIPHERTEXT_LEN: usize = 64 * 1024;
/// Upper bound for any single wire packet; transports drop larger frames.
pub const MAX_PACKET_LEN: usize = MAX_CIPHERTEXT_LEN + 1024;

const TAG_BUNDLE: u8 = 0x01;
const TAG_PREKEY_MSG: u8 = 0x02;
const TAG_RATCHET_MSG: u8 = 0x03;

type Key = [u8; KEY_LEN];

fn read_header(r: &mut Reader<'_>) -> Result<u8, CodecError> {
    let v = r.u8()?;
    if v != PROTOCOL_VERSION {
        return Err(CodecError::BadVersion(v));
    }
    r.u8()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OneTimePreKey {
    pub id: u32,
    pub key: Key,
}

/// Everything a contact needs to start a session with us. Shared out of band.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreKeyBundle {
    pub identity_ed: Key,
    pub identity_x: Key,
    pub signed_prekey_id: u32,
    pub signed_prekey: Key,
    pub signed_prekey_sig: [u8; SIG_LEN],
    pub one_time_prekeys: Vec<OneTimePreKey>,
    /// Where to reach the owner: `host:port` in Phase 1, an onion address later.
    pub address: String,
}

impl PreKeyBundle {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = Writer::with_capacity(256 + self.one_time_prekeys.len() * 36);
        w.u8(PROTOCOL_VERSION);
        w.u8(TAG_BUNDLE);
        w.raw(&self.identity_ed);
        w.raw(&self.identity_x);
        w.u32(self.signed_prekey_id);
        w.raw(&self.signed_prekey);
        w.raw(&self.signed_prekey_sig);
        let n = self.one_time_prekeys.len();
        if n > MAX_ONE_TIME_PREKEYS {
            return Err(CodecError::TooLong {
                len: n,
                max: MAX_ONE_TIME_PREKEYS,
            });
        }
        w.u8(n as u8); // fits: checked above against 100
        for k in &self.one_time_prekeys {
            w.u32(k.id);
            w.raw(&k.key);
        }
        w.var_bytes(self.address.as_bytes(), MAX_ADDRESS_LEN)?;
        Ok(w.into_bytes())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(buf);
        match read_header(&mut r)? {
            TAG_BUNDLE => {}
            t => return Err(CodecError::BadTag(t)),
        }
        let identity_ed = r.array()?;
        let identity_x = r.array()?;
        let signed_prekey_id = r.u32()?;
        let signed_prekey = r.array()?;
        let signed_prekey_sig = r.array()?;
        let n = usize::from(r.u8()?);
        if n > MAX_ONE_TIME_PREKEYS {
            return Err(CodecError::TooLong {
                len: n,
                max: MAX_ONE_TIME_PREKEYS,
            });
        }
        let one_time_prekeys = (0..n)
            .map(|_| {
                Ok(OneTimePreKey {
                    id: r.u32()?,
                    key: r.array()?,
                })
            })
            .collect::<Result<_, CodecError>>()?;
        let address = r.var_str(MAX_ADDRESS_LEN)?.to_owned();
        r.finish()?;
        Ok(Self {
            identity_ed,
            identity_x,
            signed_prekey_id,
            signed_prekey,
            signed_prekey_sig,
            one_time_prekeys,
            address,
        })
    }
}

/// Double Ratchet message header. Fixed size; also used as AEAD associated data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RatchetHeader {
    pub dh: Key,
    /// Length of the previous sending chain.
    pub pn: u32,
    /// Message number in the current sending chain.
    pub n: u32,
}

impl RatchetHeader {
    pub const LEN: usize = KEY_LEN + 8;

    pub fn to_bytes(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        let (dh, rest) = out.split_at_mut(KEY_LEN);
        let (pn, n) = rest.split_at_mut(4);
        dh.copy_from_slice(&self.dh);
        pn.copy_from_slice(&self.pn.to_be_bytes());
        n.copy_from_slice(&self.n.to_be_bytes());
        out
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            dh: r.array()?,
            pn: r.u32()?,
            n: r.u32()?,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RatchetMessage {
    pub header: RatchetHeader,
    pub ciphertext: Vec<u8>,
}

impl RatchetMessage {
    fn write(&self, w: &mut Writer) -> Result<(), CodecError> {
        w.raw(&self.header.to_bytes());
        w.var_bytes(&self.ciphertext, MAX_CIPHERTEXT_LEN)
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, CodecError> {
        Ok(Self {
            header: RatchetHeader::read(r)?,
            ciphertext: r.var_bytes(MAX_CIPHERTEXT_LEN)?.to_vec(),
        })
    }
}

/// First message(s) of a session: X3DH data plus the first ratchet message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreKeyMessage {
    pub identity_ed: Key,
    pub identity_x: Key,
    pub ephemeral: Key,
    pub signed_prekey_id: u32,
    pub one_time_prekey_id: Option<u32>,
    pub message: RatchetMessage,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WirePacket {
    PreKey(PreKeyMessage),
    Message(RatchetMessage),
}

impl WirePacket {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut w = Writer::with_capacity(256);
        w.u8(PROTOCOL_VERSION);
        match self {
            WirePacket::PreKey(m) => {
                w.u8(TAG_PREKEY_MSG);
                w.raw(&m.identity_ed);
                w.raw(&m.identity_x);
                w.raw(&m.ephemeral);
                w.u32(m.signed_prekey_id);
                match m.one_time_prekey_id {
                    Some(id) => {
                        w.u8(1);
                        w.u32(id);
                    }
                    None => w.u8(0),
                }
                m.message.write(&mut w)?;
            }
            WirePacket::Message(m) => {
                w.u8(TAG_RATCHET_MSG);
                m.write(&mut w)?;
            }
        }
        Ok(w.into_bytes())
    }

    pub fn decode(buf: &[u8]) -> Result<Self, CodecError> {
        if buf.len() > MAX_PACKET_LEN {
            return Err(CodecError::TooLong {
                len: buf.len(),
                max: MAX_PACKET_LEN,
            });
        }
        let mut r = Reader::new(buf);
        let packet = match read_header(&mut r)? {
            TAG_PREKEY_MSG => WirePacket::PreKey(PreKeyMessage {
                identity_ed: r.array()?,
                identity_x: r.array()?,
                ephemeral: r.array()?,
                signed_prekey_id: r.u32()?,
                one_time_prekey_id: match r.u8()? {
                    0 => None,
                    1 => Some(r.u32()?),
                    t => return Err(CodecError::BadTag(t)),
                },
                message: RatchetMessage::read(&mut r)?,
            }),
            TAG_RATCHET_MSG => WirePacket::Message(RatchetMessage::read(&mut r)?),
            t => return Err(CodecError::BadTag(t)),
        };
        r.finish()?;
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::collection::vec;
    use proptest::prelude::*;

    fn key() -> impl Strategy<Value = Key> {
        any::<Key>()
    }

    fn bundle() -> impl Strategy<Value = PreKeyBundle> {
        (
            key(),
            key(),
            any::<u32>(),
            key(),
            any::<[u8; 32]>(),
            vec((any::<u32>(), key()), 0..=MAX_ONE_TIME_PREKEYS),
            "[a-z0-9.:]{0,64}",
        )
            .prop_map(|(ie, ix, sid, spk, s, otk, address)| PreKeyBundle {
                identity_ed: ie,
                identity_x: ix,
                signed_prekey_id: sid,
                signed_prekey: spk,
                signed_prekey_sig: {
                    let mut sig = [0u8; 64];
                    sig[..32].copy_from_slice(&s);
                    sig
                },
                one_time_prekeys: otk
                    .into_iter()
                    .map(|(id, key)| OneTimePreKey { id, key })
                    .collect(),
                address,
            })
    }

    fn ratchet_msg() -> impl Strategy<Value = RatchetMessage> {
        (key(), any::<u32>(), any::<u32>(), vec(any::<u8>(), 0..512)).prop_map(
            |(dh, pn, n, ciphertext)| RatchetMessage {
                header: RatchetHeader { dh, pn, n },
                ciphertext,
            },
        )
    }

    fn packet() -> impl Strategy<Value = WirePacket> {
        prop_oneof![
            ratchet_msg().prop_map(WirePacket::Message),
            (
                key(),
                key(),
                key(),
                any::<u32>(),
                any::<Option<u32>>(),
                ratchet_msg()
            )
                .prop_map(
                    |(
                        identity_ed,
                        identity_x,
                        ephemeral,
                        signed_prekey_id,
                        one_time_prekey_id,
                        message,
                    )| {
                        WirePacket::PreKey(PreKeyMessage {
                            identity_ed,
                            identity_x,
                            ephemeral,
                            signed_prekey_id,
                            one_time_prekey_id,
                            message,
                        })
                    }
                ),
        ]
    }

    proptest! {
        #[test]
        fn bundle_round_trip(b in bundle()) {
            prop_assert_eq!(PreKeyBundle::decode(&b.encode().unwrap()).unwrap(), b);
        }

        #[test]
        fn packet_round_trip(p in packet()) {
            prop_assert_eq!(WirePacket::decode(&p.encode().unwrap()).unwrap(), p);
        }

        #[test]
        fn every_strict_prefix_is_rejected(p in packet()) {
            let bytes = p.encode().unwrap();
            for cut in 0..bytes.len() {
                prop_assert!(WirePacket::decode(&bytes[..cut]).is_err());
            }
        }

        #[test]
        fn random_bytes_never_panic(bytes in vec(any::<u8>(), 0..2048)) {
            let _ = WirePacket::decode(&bytes);
            let _ = PreKeyBundle::decode(&bytes);
        }
    }

    #[test]
    fn rejects_wrong_version_and_trailing_bytes() {
        let p = WirePacket::Message(RatchetMessage {
            header: RatchetHeader {
                dh: [1; 32],
                pn: 0,
                n: 0,
            },
            ciphertext: vec![1, 2, 3],
        });
        let mut bytes = p.encode().unwrap();
        bytes.push(0);
        assert_eq!(WirePacket::decode(&bytes), Err(CodecError::TrailingBytes));
        bytes[0] = 9;
        assert_eq!(WirePacket::decode(&bytes), Err(CodecError::BadVersion(9)));
    }
}
