#!/usr/bin/env bash
# Phase 1 check: two local clients chat over TCP while tshark records the
# loopback traffic, then we confirm no plaintext appears on the wire.
# Usage: demos/phase1_tcp_chat.sh [workdir]   (needs tshark with capture rights)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cargo build -q --manifest-path "$ROOT/Cargo.toml" -p app-cli
APP="$ROOT/target/debug/app"
WORK="${1:-$(mktemp -d)}"
mkdir -p "$WORK" && cd "$WORK" && rm -rf A B cap.pcapng a.in b.in
PIDS=()
trap 'kill "${PIDS[@]}" 2>/dev/null || true' EXIT

"$APP" --home A init --listen 127.0.0.1:7101 >/dev/null
"$APP" --home B init --listen 127.0.0.1:7102 >/dev/null
"$APP" --home A add-contact B/bundle.bin --name bob
"$APP" --home B add-contact A/bundle.bin --name alice

tshark -q -i lo -f "tcp port 7101 or tcp port 7102" -w cap.pcapng 2>/dev/null &
PIDS+=($!)
sleep 2

mkfifo a.in b.in
"$APP" --home A chat bob <a.in >a.out 2>&1 & PIDS+=($!)
"$APP" --home B chat alice <b.in >b.out 2>&1 & PIDS+=($!)
exec 3>a.in 4>b.in
sleep 2
echo "hello bob SECRET_MARKER_1" >&3
sleep 1
echo "hi alice SECRET_MARKER_2" >&4
sleep 1
echo "third message SECRET_MARKER_3" >&3
sleep 1
exec 3>&- 4>&-
sleep 1
kill "${PIDS[@]}" 2>/dev/null || true
wait 2>/dev/null || true

echo "== Alice's terminal"; cat a.out
echo "== Bob's terminal"; cat b.out
tshark -r cap.pcapng -T fields -e tcp.payload 2>/dev/null | tr -d '\n' | xxd -r -p >payload.bin
echo "== Captured $(tshark -r cap.pcapng 2>/dev/null | wc -l) packets, $(wc -c <payload.bin) payload bytes"
if grep -qa "SECRET_MARKER" payload.bin; then
    echo "FAIL: plaintext found on the wire"; exit 1
fi
echo "PASS: no plaintext on the wire. Open $WORK/cap.pcapng in Wireshark to inspect."
