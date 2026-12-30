# app: end-to-end encrypted messenger (working name)

University project for Cryptography and Network Security. X3DH + Double
Ratchet in Rust with embedded Arti for Tor onion services. Offline mailboxes
and local mesh delivery are planned in [PLAN.md](PLAN.md).

**Phase 2** uses Tor by default for new profiles. Existing loopback TCP
profiles remain in development mode. Create a separate home for Tor and
exchange new bundles. Private identity keys are still stored unencrypted
on disk and sessions last one chat run. Use test identities.

## Build and test

Use Rust 1.92 or newer for Arti 0.49. On Linux the native TLS backend
also needs OpenSSL development headers and pkg-config.

```sh
cargo build
cargo test
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

Fuzzing (nightly + `cargo install cargo-fuzz`):

```sh
cargo +nightly fuzz run wire_packet      # also: prekey_bundle, local_keys
```

## Phase 2 onion chat

Run the [demo](demos/phase2_onion_chat.sh) with disposable profiles.

```sh
demos/phase2_onion_chat.sh --offline   # generate and exchange bundles locally
demos/phase2_onion_chat.sh             # also check delivery both ways over public Tor
```

The live demo publishes two temporary onion services and waits up to ten
minutes per check. The mixed-profile rejection messages are expected.
It removes its temporary profiles on exit.

### Try two machines

On each machine, build the app and run the following with a fresh home.

```sh
APP=target/debug/app
PROFILE="$HOME/.local/share/app-tor-test"
"$APP" --home "$PROFILE" init
```

Exchange only the generated `bundle.bin` files over an authenticated channel.
Save the other person's file as `peer.bin` outside your profile. The bundle
signature does not cover the address, so verify the onion address as well
as the safety number with your contact. For another contact use `show-id`
to export a fresh bundle.

```sh
"$APP" --home "$PROFILE" add-contact peer.bin --name peer
"$APP" --home "$PROFILE" chat peer
```

Both users must be online. Allow time for Tor bootstrap and publication.
Once one side reports an established session, send a line from each side
and check delivery. Ctrl-D exits an active chat.

Each profile stores Arti state and its service keystore in `arti/state`
and cache in `arti/cache`. Keep the profile private and intact. The client
checks the stored onion identity before bootstrap. The service accepts
length-prefixed sealed packets on virtual port 7001. Each chat uses an
isolated Arti client bound to one contact. Tor profiles reject IP destinations
and cannot fall back to development TCP.

### Two-machine acceptance check

Capture each test machine's LAN interface during chat with Wireshark.
Keep the bundle exchange outside the capture window. Check that both
messages arrive, bundles contain onion addresses, and the app connects to
Tor relays without direct peer connections or DNS queries for onion names.
Compare captured endpoints with the chat process's sockets to separate
unrelated host traffic. A single-machine demo cannot verify this condition.

## Phase 1 development TCP on one machine

```sh
APP=target/debug/app
$APP --home /tmp/alice init --listen 127.0.0.1:7101   # also writes a first bundle.bin
$APP --home /tmp/bob   init --listen 127.0.0.1:7102
$APP --home /tmp/alice add-contact /tmp/bob/bundle.bin   --name bob
$APP --home /tmp/bob   add-contact /tmp/alice/bundle.bin --name alice
# Both print the same 60-digit safety number. Compare it out of band.
# Each bundle.bin is for ONE contact. For the next contact, run `show-id`
# again: it writes a new bundle with fresh one-time prekeys.

# Two terminals:
$APP --home /tmp/alice chat bob
$APP --home /tmp/bob   chat alice
```

Type a line and press Enter to send. Ctrl-D quits. Without `--home`, data goes to
`$XDG_DATA_HOME/app` (or `~/.local/share/app`).

## Check the development TCP wire

```sh
demos/phase1_tcp_chat.sh     # needs tshark with capture rights on lo
```

This runs two clients, records the loopback traffic with tshark, and fails if
any plaintext appears in the captured TCP payloads. It prints the path of the
`.pcapng` file so you can open it in Wireshark.

## Renaming

The product name is not decided yet. Change `APP_NAME` and `APP_DIR_NAME` in
`crates/app-proto/src/lib.rs`, then find and replace the `app-` crate prefix
and the `app` binary name in `crates/app-cli/Cargo.toml`.
