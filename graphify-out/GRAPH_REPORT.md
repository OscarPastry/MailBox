# Graph Report - e2e_cryptograph  (2026-12-30)

## Corpus Check
- 18 files · ~9,148 words
- Verdict: corpus is large enough that graph structure adds value.

## Summary
- 287 nodes · 654 edges · 15 communities (13 shown, 2 thin omitted)
- Extraction: 98% EXTRACTED · 2% INFERRED · 0% AMBIGUOUS · INFERRED: 10 edges (avg confidence: 0.8)
- Token cost: 0 input · 0 output

## Graph Freshness
- Built from commit: `2eb02e6d`
- Run `git rev-parse HEAD` and compare to check if the graph is stale.
- Run `graphify update .` after code changes (no API cost).

## Community Hubs (Navigation)
- [[_COMMUNITY_Community 0|Community 0]]
- [[_COMMUNITY_Community 1|Community 1]]
- [[_COMMUNITY_Community 2|Community 2]]
- [[_COMMUNITY_Community 3|Community 3]]
- [[_COMMUNITY_Community 4|Community 4]]
- [[_COMMUNITY_Community 5|Community 5]]
- [[_COMMUNITY_Community 6|Community 6]]
- [[_COMMUNITY_Community 7|Community 7]]
- [[_COMMUNITY_Community 8|Community 8]]
- [[_COMMUNITY_Community 9|Community 9]]
- [[_COMMUNITY_Community 10|Community 10]]
- [[_COMMUNITY_Community 11|Community 11]]

## God Nodes (most connected - your core abstractions)
1. `Ratchet` - 21 edges
2. `LocalKeys` - 19 edges
3. `TcpTransport` - 14 edges
4. `Session` - 13 edges
5. `pair()` - 13 edges
6. `send()` - 13 edges
7. `recv()` - 13 edges
8. `Result` - 12 edges
9. `CryptoError` - 12 edges
10. `kdf_ck()` - 11 edges

## Surprising Connections (you probably didn't know these)
- `initiate()` --calls--> `random_secret()`  [INFERRED]
  crates/app-crypto/src/x3dh.rs → crates/app-crypto/src/keys.rs
- `initiate()` --calls--> `verify_bundle()`  [INFERRED]
  crates/app-crypto/src/x3dh.rs → crates/app-crypto/src/keys.rs
- `pair()` --calls--> `random_secret()`  [INFERRED]
  crates/app-crypto/src/ratchet.rs → crates/app-crypto/src/keys.rs
- `print_safety_number()` --calls--> `safety_number()`  [INFERRED]
  crates/app-cli/src/main.rs → crates/app-crypto/src/keys.rs
- `random_secret()` --calls--> `random_bytes()`  [INFERRED]
  crates/app-crypto/src/keys.rs → crates/app-crypto/src/lib.rs

## Communities (15 total, 2 thin omitted)

### Community 0 - "Community 0"
Cohesion: 0.14
Nodes (39): ChainKey, CryptoError, Debug, Formatter, Option, PublicKey, Result, RootKey (+31 more)

### Community 1 - "Community 1"
Cohesion: 0.10
Nodes (29): CryptoError, Debug, Formatter, Option, PreKeyBundle, PublicKey, Result, Self (+21 more)

### Community 2 - "Community 2"
Cohesion: 0.14
Nodes (26): CryptoError, Debug, Formatter, LocalKeys, Option, PreKeyBundle, PreKeyMessage, PublicIdentity (+18 more)

### Community 3 - "Community 3"
Cohesion: 0.16
Nodes (23): CodecError, Option, Result, Self, String, Vec, Key, Reader (+15 more)

### Community 4 - "Community 4"
Cohesion: 0.12
Nodes (23): Option, Result, Self, Vec, Mutex, PeerAddress, Receiver, Send (+15 more)

### Community 5 - "Community 5"
Cohesion: 0.20
Nodes (24): Cmd, LocalKeys, Option, PreKeyBundle, PublicIdentity, Result, String, Path (+16 more)

### Community 6 - "Community 6"
Cohesion: 0.17
Nodes (9): Result, Self, Vec, CodecError, length_is_checked_before_reading(), Reader, Reader<'a>, truncated_and_trailing() (+1 more)

### Community 7 - "Community 7"
Cohesion: 0.24
Nodes (17): CryptoError, LocalKeys, Option, PreKeyBundle, PreKeyMessage, PublicIdentity, PublicKey, Result (+9 more)

### Community 8 - "Community 8"
Cohesion: 0.18
Nodes (10): Crate layout, Known Phase 1 shortcuts (tracked), Phase 1: Workspace and crypto core ✅, Phase 2: Tor transport with Arti, Phase 3: Onion mailbox and metadata protection, Phase 4: Local mesh, Phase 5: Hardening, Phase 6: Evaluation and demos (+2 more)

### Community 9 - "Community 9"
Cohesion: 0.33
Nodes (5): app: end-to-end encrypted messenger (working name), Build and test, Check the wire, Renaming, Try it: two users on one machine

## Knowledge Gaps
- **53 isolated node(s):** `ponytail@ponytail`, `Reader`, `String`, `Writer`, `Option` (+48 more)
  These have ≤1 connection - possible missing edges or undocumented components.
- **2 thin communities (<3 nodes) omitted from report** — run `graphify query` to explore isolated nodes.

## Suggested Questions
_Questions this graph is uniquely positioned to answer:_

- **Why does `random_secret()` connect `Community 1` to `Community 0`, `Community 7`?**
  _High betweenness centrality (0.107) - this node is a cross-community bridge._
- **Why does `safety_number()` connect `Community 1` to `Community 5`?**
  _High betweenness centrality (0.072) - this node is a cross-community bridge._
- **Why does `print_safety_number()` connect `Community 5` to `Community 1`?**
  _High betweenness centrality (0.069) - this node is a cross-community bridge._
- **What connects `ponytail@ponytail`, `Reader`, `String` to the rest of the system?**
  _53 weakly-connected nodes found - possible documentation gaps or missing edges._
- **Should `Community 0` be split into smaller, more focused modules?**
  _Cohesion score 0.14246068455134134 - nodes in this community are weakly interconnected._
- **Should `Community 1` be split into smaller, more focused modules?**
  _Cohesion score 0.09620721554116558 - nodes in this community are weakly interconnected._
- **Should `Community 2` be split into smaller, more focused modules?**
  _Cohesion score 0.1365079365079365 - nodes in this community are weakly interconnected._