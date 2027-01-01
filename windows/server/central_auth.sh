#!/bin/bash
# D11 build in a clean directory. No launch of HLDS or key-dependent tests.
set -euo pipefail
umask 077
src=$(realpath "$1")
work=$(dirname "$src")
cd "$(dirname "$0")"
here=$PWD
(cd "$src" && sha256sum -c - <<'EOF'
0bf96b421d55313e4735e6325e110fab647065188d1bfc971acac9480cb5b8b5  auth/src/lib.rs
6c30d7bfc25d414e5b70a27277684e0f1b30db8638187ed97363e306b69c73ba  auth/src/trust.rs
d0ab612bca32daec518f75f4a0e5326d9ef0c06f12b8c8e0c780a7295dc1211e  auth/src/gate.rs
EOF
)
build=$(mktemp -d "$here/auth11.XXXXXXXX")
echo "$build"
mkdir -p "$build"/{auth/src,protocol/src}
cp "$src"/Cargo.{lock,toml} "$build/"
for pkg in auth protocol; do
    cp "$src/$pkg/Cargo.toml" "$build/$pkg/"
    cp "$src/$pkg/src/"*.rs "$build/$pkg/src/"
done
cp central_guard.rs central_gate.rs "$build/auth/src/"
cd "$build"
cat >>auth/src/trust.rs <<'EOF'

impl ServerTrust {
    pub fn central_guard(&self, peer:&[u8])->Result<crate::central_guard::Guard> {
        let Mode::Dynamic(d)=&self.mode else {return Err(invalid("D11 requires dynamic trust"));};
        let cert=u::certificate(&d.material.cert).map_err(err)?;
        Ok(crate::central_guard::Guard::new(cert.as_ref(),peer))
    }
}
EOF
sed -i '/^mod trust;/a mod central_guard;
 /^    cfg.recheck(&peer)?;/a\    let central=cfg.central_guard(peer.as_ref())?; central.require()?;
 /^        cfg.recheck(&peer)?;/a\        central.require()?;
' auth/src/lib.rs
test "$(grep -c 'central.require()' auth/src/lib.rs)" = 2
sed -i '/include!("d4_revocation.rs");/a\    include!("central_gate.rs");' auth/src/gate.rs
cargo test --locked --offline -p fronchguard-auth --lib --no-run
bin=$(find "$build/target/debug/deps" -name 'fronchguard_auth-*' -executable -type f |head -1)
"$bin" --list | grep 'central_guard::d11_policy: test'
(cd "$here"; FG_TEST_AUTH="$bin" python3 -B central_panel_tests.py; FG_GATE_ROOT="$build" python3 -B central_lab.py)
cargo build --locked --offline --lib --release --target i686-unknown-linux-gnu -p fronchguard-auth
cmake -S "$work/mm/metamod" -B mm -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS=-m32 -DFG_AUTH_STATICLIB="$build/target/i686-unknown-linux-gnu/release/libfronchguard_auth.a"
cmake --build mm -j2
g++ -m32 -std=c++17 "$work/mm/host/dlopen_check.cpp" -ldl -o abi
./abi "$build/mm/fronchguard_mm_i386.so"
sha256sum mm/fronchguard_mm_i386.so
