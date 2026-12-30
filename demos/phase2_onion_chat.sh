#!/usr/bin/env bash
# Uses temporary profiles. Pass --offline to check bundle handling without Tor.
set -euo pipefail
cd "$(dirname "$0")/.."
cargo build -q --locked -p app-cli
app="$PWD/target/debug/app"
work=$(mktemp -d)
cd "$work"
pids=()
cleanup() {
    for pid in "${pids[@]}"; do kill "$pid" 2>/dev/null || true; done
    wait || true
    rm -rf -- "$work"
}
trap cleanup EXIT
mkdir -m 755 invalid
for addr in 192.0.2.1:7001 127.0.0.1:0; do
    if "$app" --home invalid init --listen "$addr"; then exit 1; fi
    [[ ! -e invalid/contacts && -n $(find invalid -prune -perm 0755) ]]
done
for profile in alice bob; do
    "$app" --home "$profile" init > "$profile.init"
    "$app" --home "$profile" show-id > "$profile.show"
    grep -Ex 'Address: +[a-z2-7]{56}\.onion' "$profile.init" > "$profile.addr"
    grep -Fxq -f "$profile.addr" "$profile.show"
done
! cmp -s alice.addr bob.addr || exit 1
"$app" --home alice add-contact bob/bundle.bin --name bob
"$app" --home bob add-contact alice/bundle.bin --name alice
"$app" --home dev init --listen 127.0.0.1:7101 >/dev/null
if "$app" --home alice add-contact dev/bundle.bin --name dev; then exit 1; fi
if "$app" --home dev add-contact alice/bundle.bin --name alice; then exit 1; fi
echo "PASS: separate onion addresses, bundle exchange and mixed transport rejection"
if [[ ${1:-} == --offline ]]; then exit 0; fi
mkfifo alice.in bob.in
"$app" --home alice chat bob <alice.in >alice.log 2>&1 & pids+=("$!")
"$app" --home bob chat alice <bob.in >bob.log 2>&1 & pids+=("$!")
exec 3>alice.in 4>bob.in
await_line() {
    for ((i=0; i<600; i++)); do
        if grep -Fq "$@"; then return 0; fi
        for pid in "${pids[@]}"; do kill -0 "$pid" 2>/dev/null || break 2; done
        sleep 1
    done
    cat alice.log bob.log >&2
    exit 1
}
await_line 'established]' alice.log bob.log
echo 'hello from alice' >&3
await_line 'alice> hello from alice' bob.log
echo 'hello from bob' >&4
await_line 'bob> hello from bob' alice.log
echo 'PASS: both clients received their messages over Tor'
