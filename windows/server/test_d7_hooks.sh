#!/bin/bash
# Run only in the isolated Linux Auth workspace with public D4 fixtures.
set -euo pipefail
umask 077
ulimit -c 0
src=$(cd "$(dirname "$0")" && pwd)
mm=$(realpath "${1:?path to the reviewed D3 mm test directory}")
test -f auth/src/d4_revocation.rs
test -f "$mm/d3/CMakeFiles/fronchguard.dir/flags.make"
(cd "$mm" && echo '1de1c184f4a36177422155e2d9d74dfad403ea5b8f452d494eba4e6f399573bd  host/native_gate_hooks_check.cpp' | sha256sum -c -)
out=$(mktemp -d ./hooks-d7.XXXXXXXX)
read -ra includes <<<"$(sed -n 's/^CXX_INCLUDES = //p' "$mm/d3/CMakeFiles/fronchguard.dir/flags.make")"
for item in "${includes[@]}"; do [[ $item == -I/* ]]; done
g++ -m32 -std=c++17 -Dlinux -D__linux__ -D__USE_GNU -I"$mm/host" "${includes[@]}" "$src/d7_hooks.cpp" -o "$out/hooks"
cargo test --locked --offline -p fronchguard-auth --lib d4_public_revocation -- --ignored --nocapture >"$out/trace"
grep -q 'test result: ok. 1 passed;' "$out/trace"
for profile in 1 2; do
    mapfile -t records < <(grep -E "^D7_GATE $profile [0-4] [0-4] [0-4] [0-4]$" "$out/trace")
    [[ ${#records[@]} == 1 ]]
    read -r _ _ before control_before after control_after <<<"${records[0]}"
    for slot in 1 2; do
        "$out/hooks" "$slot" "$before" "$control_before" "$after" "$control_after"
        echo "D7 profile=$profile slot=$slot selective kick verified"
    done
done
