# app: end-to-end encrypted messenger (working name)

University project for Cryptography and Network Security. X3DH + Double
Ratchet in Rust; Tor, onion mailbox and local mesh transports are coming in
later phases (see `PLAN.md`).

**Phase 1 status:** crypto core works, with a localhost TCP transport for
development only. TCP exposes IP addresses. Do not use it for real
conversations.

## Build and test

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

## Try it: two users on one machine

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

## Check the wire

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
