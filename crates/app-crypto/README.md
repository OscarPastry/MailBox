# Understanding app-crypto

`app-crypto` handles the cryptography for one-to-one encrypted conversations.
It creates identities, verifies public key material, establishes shared secrets
and encrypts or decrypts individual messages.

Two protocols divide the work. **X3DH** lets Alice start a conversation using
a public bundle Bob prepared earlier, even while Bob is offline.
**Double Ratchet** then derives a fresh key for every message in either direction.

For a short working example, start with the
[`x3dh_then_ratchet` test](src/session.rs#L139). The walkthrough below follows
Alice and Bob through the same conversation.

## Folder map

| File | What to look for |
| --- | --- |
| [Cargo.toml](Cargo.toml) | Libraries that supply cryptographic operations |
| [src/lib.rs](src/lib.rs) | Public API, errors and operating system randomness |
| [src/keys.rs](src/keys.rs) | Identities, prekeys, contact verification and local key storage |
| [src/secret.rs](src/secret.rs) | Typed symmetric keys and memory handling |
| [src/x3dh.rs](src/x3dh.rs) | Initial shared secret derivation |
| [src/ratchet.rs](src/ratchet.rs) | Per-message keys, authentication and out-of-order delivery |
| [src/session.rs](src/session.rs) | Conversation lifecycle and packet selection |

```text
app-cli
  ├── LocalKeys                 keys.rs
  └── Session                   session.rs
        ├── X3DH                x3dh.rs
        └── Double Ratchet      ratchet.rs
              └── Secret types  secret.rs

app-proto defines the bundles, headers, packets and binary encoding.
```

## 1. Public API and dependencies

[lib.rs](src/lib.rs) declares five private modules. Other crates import the
public types and functions through the crate root. Rust uses an underscore in
the import path for the package named `app-crypto`.

```rust
use app_crypto::{
    CryptoError, LocalKeys, PublicIdentity, Session, safety_number, verify_bundle,
};
```

- `LocalKeys` holds the user's private identity material and prekeys.
- `PublicIdentity` contains the two public identity keys.
- `verify_bundle` checks the signed key material in a contact bundle.
- `safety_number` produces a fingerprint two people can compare.
- `Session` manages the evolving state of one conversation.
- `CryptoError` describes failures callers can handle.

Internal functions marked `pub(crate)` are available only inside this crate.
The crate forbids unsafe Rust in its own code. Its `random_bytes` helper calls
`getrandom::fill` and reports an operating system randomness failure as
`CryptoError::Rng`.

### What the dependencies provide

| Dependency | Role |
| --- | --- |
| [app-proto](../app-proto) | Shared packet types, encoding and decoding |
| `ed25519-dalek` | Ed25519 signing and signature verification |
| `x25519-dalek` | X25519 Diffie-Hellman key agreement |
| `chacha20poly1305` | XChaCha20-Poly1305 authenticated encryption |
| `getrandom` | Random bytes from the operating system |
| `hkdf`, `sha2` | Key derivation and SHA-256/SHA-512 hashing |
| `subtle` | Constant-time comparison primitives |
| `zeroize` | Clearing sensitive buffers |
| `thiserror` | Error definitions and conversions |
| `proptest` | Property-based tests during development |

## 2. Identity and prekeys

[PublicIdentity](src/keys.rs#L30) contains two public keys.

```rust
pub struct PublicIdentity {
    pub ed: [u8; 32],
    pub x: [u8; 32],
}
```

In Rust, `[u8; 32]` is a fixed array of 32 bytes. The two keys together occupy
64 bytes. The Ed25519 key verifies signatures. The X25519 key participates in
key agreement.

[LocalKeys](src/keys.rs#L77) holds the private material and bookkeeping
associated with the local user.

| Field | Purpose |
| --- | --- |
| `signing` | Private Ed25519 signing key |
| `dh` | Private X25519 identity key |
| `spk_id`, `spk`, `spk_sig` | Signed prekey ID, private key and signature over public key material |
| `opks` | One-time private prekeys indexed by ID |
| `next_opk_id` | Next ID to allocate |
| `seen_ephemerals` | Recently accepted handshake public keys for replay detection |
| `address` | Network address included in exported bundles |

### Generating and exporting keys

Bob can prepare a bundle before Alice wants to send anything.

```rust
let mut bob = LocalKeys::generate("127.0.0.1:5001", 0)?;
let bob_bundle = bob.new_bundle(10)?;
```

[generate](src/keys.rs#L100) creates the identity keys, signed prekey and the
requested initial number of one-time prekeys. The CLI starts at zero.
[new_bundle](src/keys.rs#L145) generates a fresh set for each export. In this
example Bob retains ten private prekeys and shares their public halves.

```text
PreKeyBundle
├── identity_ed and identity_x
├── signed_prekey_id and signed_prekey
├── signed_prekey_sig
├── one_time_prekeys
│   └── ID and public key for each entry
└── address
```

A signed prekey can participate in multiple handshakes. A one-time prekey is
intended for one successful handshake. Its ID tells Bob which local private
key to use. The local store retains up to 10,000 one-time prekeys, dropping
the oldest entries when that limit is exceeded.

### Verifying a contact

[sign_prekey and verify_bundle](src/keys.rs#L305) use Ed25519 to sign and
verify the following bytes in order.

```text
"E2E-X3DH-SignedPreKey-v1" || identity_x || signed_prekey
```

Here `||` means byte concatenation. The signature binds the X25519 identity
key and signed prekey to the supplied Ed25519 signing identity. The address,
prekey ID and individual one-time prekeys are outside that signature.

**How does Alice know the signing identity belongs to Bob?** She and Bob can
compare their [safety number](src/keys.rs#L71) over an independently trusted
channel. Each identity produces 30 digits using 5,200 iterations of SHA-512
and decimal formatting. The function orders the fingerprints consistently
and combines them into 60 digits, so both users see the same result.

```rust
assert_eq!(safety_number(&alice, &bob), safety_number(&bob, &alice));
```

In this assertion, `alice` and `bob` are public identities.

### Local storage

[to_bytes](src/keys.rs#L214) serializes local keys into a
`Zeroizing<Vec<u8>>`. [from_bytes](src/keys.rs#L252) restores them.
**The serialized bytes contain private keys.** The wrapper clears the buffer
on drop. Encryption at rest is a separate storage concern.

The CLI [saves Bob's updated keys before exporting](../app-cli/src/main.rs#L151)
so the private halves are available when Alice's handshake arrives. It
[saves them again after accepting a handshake](../app-cli/src/main.rs#L265)
to retain prekey consumption and replay history.

## 3. Secret types and memory handling

[secret.rs](src/secret.rs) uses the `secret_key!` macro to generate three
distinct Rust types, each wrapping 32 bytes.

| Type | Lifetime and purpose |
| --- | --- |
| `RootKey` | Evolves with fresh Diffie-Hellman results and derives chain keys |
| `ChainKey` | Advances with each message in one direction |
| `MessageKey` | Protects one message, including a delayed message if cached |

Separate types let the compiler catch accidental substitutions. A function
that expects a `MessageKey` cannot accept a `RootKey`.

The wrappers derive `Zeroize` and `ZeroizeOnDrop`, redact debug output and
implement `ConstantTimeEq`. They omit ordinary `Clone` and `==` implementations.
The explicit `duplicate()` method lets the receiver stage a chain update
while checking a message. Debugging a message key prints
`MessageKey([REDACTED])`.

## 4. X3DH establishes the initial secret

[Initiating X3DH](src/x3dh.rs#L55) starts with Alice verifying Bob's bundle
and generating a temporary X25519 key pair. A Diffie-Hellman operation
combines one party's private key with the other's public key. Bob can derive
the same result using his corresponding private key and Alice's public key.

| Agreement | Alice's private key | Bob's public key |
| --- | --- | --- |
| DH1 | Identity | Signed prekey |
| DH2 | Ephemeral | Identity |
| DH3 | Ephemeral | Signed prekey |
| DH4, when available | Ephemeral | First one-time prekey in the bundle |

[Bob's responder code](src/x3dh.rs#L76) uses the corresponding keys in
reverse roles, preserving the order of the results. The shared `dh` helper
rejects an all-zero output with `CryptoError::NonContributory`.

[derive_sk](src/x3dh.rs#L25) combines the results using HKDF-SHA256.

```text
Input  = 32 bytes of 0xFF || DH1 || DH2 || DH3 || optional DH4
Salt   = 32 zero bytes
Info   = E2E-X3DH-v1
Output = 32-byte initial RootKey
```

Both sides derive this root key locally. Alice sends the public handshake
information Bob needs to repeat the computation. The root key stays local.

[associated_data](src/x3dh.rs#L39) concatenates the two 64-byte public
identities, initiator first. Each side uses these same 128 bytes when
authenticating messages. Associated data is authenticated without being
encrypted.

## 5. Double Ratchet protects each message

[ratchet.rs](src/ratchet.rs) combines two updates. The symmetric ratchet
advances for each message. The Diffie-Hellman ratchet refreshes the root and
chain keys when a new remote ratchet public key arrives.

### Symmetric ratchet

Alice's sending chain corresponds to Bob's receiving chain. The opposite
direction has a separate chain. [kdf_ck](src/ratchet.rs#L53) uses HMAC-SHA256
with two distinct one-byte inputs.

```text
MessageKey    = HMAC-SHA256(ChainKey, 0x01)
Next ChainKey = HMAC-SHA256(ChainKey, 0x02)

ChainKey 0 ─────► ChainKey 1 ─────► ChainKey 2
    │                 │                 │
    ▼                 ▼                 ▼
MessageKey 0      MessageKey 1      MessageKey 2
    │                 │                 │
 "Hello"          "How are you?"    "Are you free?"
```

Replacing old chain keys and discarding used message keys supports forward
secrecy. Keys cached for delayed messages remain available until used or
evicted.

### Diffie-Hellman ratchet

[kdf_rk](src/ratchet.rs#L33) uses the previous root key as HKDF salt and a
fresh Diffie-Hellman result as input. It splits the 64-byte output into a
new 32-byte root key and a 32-byte chain key.

When Bob receives a new ratchet public key from Alice, he derives a receiving
chain, generates a fresh local ratchet key pair and derives a sending chain.
Fresh secret material can restore future confidentiality after a temporary
compromise once the necessary exchanges occur and the new private keys
remain secret.

### Reading the ratchet state

| [Field](src/ratchet.rs#L110) | Meaning |
| --- | --- |
| `dhs`, `dhr` | Local ratchet private key and remote ratchet public key |
| `rk` | Current root key |
| `cks`, `ckr` | Sending and receiving chain keys |
| `ns`, `nr` | Sending and receiving counters in the current chains |
| `pn` | Length of the previous sending chain |
| `skipped`, `skipped_order` | Delayed-message keys and their eviction order |

### Encryption and authentication

[aead_parts](src/ratchet.rs#L61) uses HKDF-SHA256 to expand a message key
into a 32-byte encryption key and a 24-byte nonce. A nonce must be unique
for a given encryption key. Here both values derive from the single-use
message key.

```text
RatchetMessage
├── header
│   ├── dh    sender's current ratchet public key
│   ├── pn    previous sending chain length
│   └── n     message number in this chain
└── ciphertext, including the authentication tag
```

The receiver reads the header to determine which message key to use.
`full_ad` combines the header with both identities. `seal` uses
XChaCha20-Poly1305 to encrypt and authenticate the plaintext. `open`
checks authentication during decryption and returns `CryptoError::Aead`
on failure.

### Delayed messages and replays

Suppose Alice sends messages 0, 1, 2 and 3. Bob receives them in this order.

| Arrival | Bob's action |
| --- | --- |
| 0 | Decrypt normally and advance the receiving chain |
| 3 | Derive and cache keys 1 and 2, then decrypt 3 |
| 1 | Use cached key 1 and remove it after authentication |
| 2 | Use cached key 2 and remove it after authentication |
| 1 again | Reject the duplicate because the key has already been consumed |

The cache indexes keys by ratchet public key and message number. The skip
limit and the total stored-key limit are both 1,000.

[decrypt](src/ratchet.rs#L178) checks cached keys first, then distinguishes
the current chain from a new remote ratchet key. It stages candidate changes
and authenticates the ciphertext before committing them. If authentication
fails, the receiver can still process a valid message using the original
state.

## 6. Session lifecycle

[Session](src/session.rs#L20) ties the handshake and ratchet together. Each
contact's session has its own ratchet, 128 bytes of associated data, remote
public identity and optional pending handshake information.

```text
Alice                                             Bob
  │                                                │
  │◄────────────── public bundle ───────────────────│
  │ Session::initiate                              │
  │ encrypt("Hello Bob!")                          │
  │────────────── WirePacket::PreKey ──────────────►│
  │                                Session::respond│
  │                       receives "Hello Bob!"    │
  │                            encrypt("Hi Alice!")│
  │◄───────────── WirePacket::Message ──────────────│
  │ decrypt succeeds, pending becomes None          │
  │────────────── WirePacket::Message ─────────────►│
```

1. [Session::initiate](src/session.rs#L37) runs X3DH, initializes Alice's
   ratchet and saves public handshake information in `PendingPreKey`.
   The caller uses `used_one_time_prekey()` to remove the selected public
   prekey from the stored contact bundle.
2. [Session::encrypt](src/session.rs#L95) encrypts the plaintext and wraps
   the ratchet message in `WirePacket::PreKey` while a handshake is pending.
   This packet also carries Alice's public identity, ephemeral public key
   and Bob's selected prekey IDs.
3. [Session::respond](src/session.rs#L57) checks for a repeated handshake,
   derives the shared secret, checks Alice's expected identity and decrypts
   the first message. Only after authentication does Bob remove the used
   private prekey and remember the ephemeral key. The replay history holds
   up to 1,000 recent entries. The function returns both the session and
   the first plaintext.
4. [Session::decrypt](src/session.rs#L111) clears Alice's pending handshake
   after a valid reply. Subsequent packets use `WirePacket::Message`.

**What if the first message gets lost?** Alice repeats the public handshake
information on each outgoing packet until a reply authenticates. Bob can
start from a later packet. If he already has the session, he can decrypt
the inner ratchet message using that session, as shown in the
[session test](src/session.rs#L139).

## 7. Complete in-memory example

This example assumes both parties already trust each other's public
identities. It uses a single disposable bundle and omits networking and
disk storage. The [CLI](../app-cli/src/main.rs#L217) handles those tasks
when running the application.

```rust
use app_crypto::{CryptoError, LocalKeys, Session, safety_number};
use app_proto::WirePacket;

fn main() -> Result<(), CryptoError> {
    let alice = LocalKeys::generate("127.0.0.1:5000", 0)?;
    let mut bob = LocalKeys::generate("127.0.0.1:5001", 0)?;
    let bob_bundle = bob.new_bundle(10)?;

    let number = safety_number(&alice.public_identity(), &bob.public_identity());
    println!("Safety number: {number}");

    let mut alice_session = Session::initiate(&alice, &bob_bundle)?;
    let WirePacket::PreKey(first) = alice_session.encrypt(b"Hello Bob!")? else {
        panic!("Expected a prekey message");
    };

    let (mut bob_session, plaintext) =
        Session::respond(&mut bob, &first, &alice.public_identity())?;
    assert_eq!(plaintext, b"Hello Bob!");
    println!("Bob received: {}", String::from_utf8_lossy(&plaintext));

    let WirePacket::Message(reply) = bob_session.encrypt(b"Hi Alice!")? else {
        panic!("Expected a ratchet message");
    };
    let plaintext = alice_session.decrypt(&reply)?;
    assert_eq!(plaintext, b"Hi Alice!");
    println!("Alice received: {}", String::from_utf8_lossy(&plaintext));
    Ok(())
}
```

## 8. Errors and tests

[CryptoError](src/lib.rs#L17) groups failures callers may encounter.

| Error | Meaning |
| --- | --- |
| `BadSignature` | Signature verification failed |
| `InvalidKey` | Invalid key or failed key operation |
| `NonContributory` | Diffie-Hellman produced an all-zero result |
| `Aead` | Message authentication failed |
| `Replay` | Previously processed message or handshake |
| `TooManySkipped` | Message gap exceeds the supported limit |
| `NoSendingChain` | Sending chain has not been established |
| `UnknownPreKey` | Requested prekey is unavailable |
| `IdentityMismatch` | Sender differs from the expected contact |
| `CounterOverflow` | Counter cannot advance within its numeric type |
| `Rng` | Operating system randomness failed |
| `Codec` | Malformed or unsupported encoded data |

Run the crate tests from the workspace root or this directory.

```bash
cargo test -p app-crypto
```

The tests live alongside the implementation. Useful starting points include
[key serialization and signature checks](src/keys.rs#L332),
[secret handling](src/secret.rs#L62),
[out-of-order delivery and replay checks](src/ratchet.rs#L297) and
[handshake behavior](src/session.rs#L139).

These tests exercise this implementation. They do not establish compatibility
with Signal or constitute an independent security audit.
