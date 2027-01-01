#!/bin/bash
set -euo pipefail
umask 077
src=$(realpath "$1")
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
(cd "$src" && echo 'd0ab612bca32daec518f75f4a0e5326d9ef0c06f12b8c8e0c780a7295dc1211e  auth/src/gate.rs' |sha256sum -c -)
testdir=$(mktemp -d "$here/gate.XXXXXXXX")
mkdir -p "$testdir"/{auth/src,protocol/src}
cp "$src"/Cargo.{lock,toml} "$testdir/"
for pkg in auth protocol; do
    cp "$src/$pkg/Cargo.toml" "$testdir/$pkg/"
    cp "$src/$pkg/src/"*.rs "$testdir/$pkg/src/"
done
cp central_gate.rs "$testdir/auth/src/"
sed -i '/include!("d4_revocation.rs");/a\    include!("central_gate.rs");' "$testdir/auth/src/gate.rs"
cd "$testdir"
cargo test --locked --offline -p fronchguard-auth --lib --no-run
cd "$here"
FG_GATE_ROOT="$testdir" python3 -B central_lab.py
