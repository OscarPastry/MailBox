# PLAN

End-to-end encrypted messenger in Rust: Tor (Arti) for internet traffic, an
untrusted onion mailbox for offline delivery, and a local mesh fallback.
Working name `app` (see `APP_NAME` / `APP_DIR_NAME` in `crates/app-proto/src/lib.rs`).

## Crate layout

| Crate | Status | Contents |
|---|---|---|
| `app-proto` | Phase 1 | length-checked codec, packet formats, version byte, name constants |
| `app-crypto` | Phase 1 | secret types, identity/prekeys, X3DH, Double Ratchet, Session, safety numbers. Later: pqxdh, sealed_sender, padding, pow |
| `app-transport` | Phase 1 | `Transport` trait, `TcpTransport` (dev only). Later: TorTransport, MailboxClient, MeshTransport, transport manager |
| `app-cli` | Phase 1 | binary `app`: `init`, `show-id`, `add-contact`, `chat` |
| `app-tor` | Phase 2 | Arti bootstrap, onion service, per-contact isolation |
| `app-mailbox` | Phase 3 | onion mailbox server binary |
| `app-store` | Phase 3 | encrypted SQLite store |
| `app-mesh` | Phase 4 | discovery, flooding, Bloom-filter dedup, fragmentation, Noise_XX |
| `fuzz/` | Phase 1 | cargo-fuzz targets (outside the workspace, needs nightly) |
| `demos/` | Phase 1+ | demo scripts |

Crates are only created in the phase that needs them.

## Phase 1: Workspace and crypto core ✅

- [x] Cargo workspace, shared lints (`unsafe_code = forbid`, clippy `unwrap_used`/`expect_used`/`indexing_slicing`/`panic` denied outside tests)
- [x] CI: fmt, build, test, clippy, cargo-audit, cargo-deny, cargo-fuzz build + 30 s smoke run
- [x] Secret types: zeroize on drop, redacted `Debug`, no `Clone`/`Serialize`/`PartialEq`, `ConstantTimeEq`
- [x] Binary codec in `app-proto` with explicit maxima; proptest round-trip, prefix-rejection, random-bytes tests
- [x] X3DH (signed prekey verified, DH1..DH4, contributory check, HKDF-SHA-256)
- [x] Double Ratchet: DH ratchet, chains, counters, PN, skipped keys (max 1000 per step and stored), transactional decrypt
- [x] Tests: round trip, out-of-order, skipped keys, store bound, replay, tamper, forward secrecy, leaked-chain-key recovery, impostor, forged bundle, OPK not burnt by forgeries
- [x] Safety numbers (60 digits, iterated SHA-512)
- [x] `TcpTransport` (localhost dev) and CLI `init`, `show-id`, `add-contact`, `chat`
- [x] Fuzz targets: `wire_packet`, `prekey_bundle`, `local_keys`
- [x] Done-when: `demos/phase1_tcp_chat.sh` runs two clients, captures with tshark, asserts no plaintext on the wire

### Known Phase 1 shortcuts (tracked)
- Keys stored unencrypted in a 0600 file → Phase 3 encrypted store.
- Sessions are in memory per `chat` run; each run does a fresh X3DH → Phase 3 persists sessions.
- If the responder restarts mid-chat, the initiator must restart too (no session resync yet).
- Signed prekey is not rotated yet (weekly rotation needs timestamps + grace period) → Phase 3 with the store.
- Replayed handshakes are rejected via a persisted list of the last 1000 handshake ephemeral keys; older ones are only stopped once SPK rotation lands (Phase 3).
- Each `show-id` run creates and exports a fresh batch of one-time prekeys, so every contact gets its own (run it once per contact). When a contact's copy runs out, X3DH runs without DH4 (allowed by the spec). Over 10,000 stored prekeys the oldest are dropped.
- Initiator is the side with the smaller X25519 identity key, which sends an empty handshake message.
- `clippy::arithmetic_side_effects` is not enabled yet; counters use `checked_add`. Full overflow audit in Phase 5.

## Phase 2: Tor transport with Arti
- [x] Embedded Arti `TorClient`, per-user state/cache dir (Arti 0.49.0 pinned, API checked against crate source)
- [x] Own v3 onion service via `tor-hsservice`, key in Arti keystore
- [x] Outbound via Arti with per-contact isolation tokens
- [x] Bundle `address` field carries the onion address
- Arti works directly. No C Tor fallback needed.
- [x] Transport manager (order: Tor P2P, mesh, mailbox). Mesh and mailbox implementations remain in later phases.
- [x] Two disposable profiles exchange messages over live Tor on one machine
- [ ] Final acceptance: two machines chat with no IP exchanged; LAN capture shows only Tor

## Phase 3: Onion mailbox and metadata protection
- [ ] `app-mailbox` onion service with client authorization
- [ ] Sealed, padded blobs under rotating mailbox IDs (HKDF(shared, "mailbox" || UTC date)), 7-day expiry, no ID/timing logs, PoW on upload, per-mailbox quotas
- [ ] Client: sealed sender, padding (1/4/16 KB), mailbox polling, cover traffic
- [ ] `app-store`: rusqlite + Argon2id key; keys, sessions, history; SPK rotation
- Done when: offline recipient gets queued messages; mailbox DB shows only fixed-size unlinkable blobs

## Phase 4: Local mesh
- [ ] `MeshTransport` over UDP broadcast/multicast
- [ ] Noise_XX_25519_ChaChaPoly_BLAKE2s link sessions (`snow`)
- [ ] TTL 7 flooding, Bloom-filter dedup, fragmentation after padding, signed packets, per-neighbour rate limits, 5-min ephemeral mesh IDs
- [ ] Gateway bridging to the mailbox; mesh off by default with warning
- Done when: 3-4 laptops, no internet, 2+ hops; one gateway forwards to the mailbox

## Phase 5: Hardening
- [ ] PQXDH (X25519 + ML-KEM-768) behind a Cargo feature
- [ ] QR safety-number export, disappearing messages
- [ ] Fuzz every parser ≥ 1 h each; fix findings
- [ ] Audit unwrap/expect/indexing/overflow on untrusted input
- [ ] `docs/PROTOCOL.md`, `docs/THREAT_MODEL.md`

## Phase 6: Evaluation and demos
- [ ] Demos: mailbox key swap caught by safety numbers, tamper, replay, forward secrecy after key leak, offline delivery, mesh without internet
- [ ] criterion benchmarks (handshake, per-message cost); Tor latency and mesh delivery rate by hop count, CSV output

## Stretch (only on request)
BLE mesh (`btleplug`), ProVerif model, obfs4/Snowflake via Arti, random mailbox delays, duress password, ratatui UI, small file transfer.
