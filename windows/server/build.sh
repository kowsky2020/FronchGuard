#!/usr/bin/env bash
# Build a separate D3 tree from the reviewed LAB11A checkout. No installation.
set -euo pipefail
umask 077
base=$(realpath "${1:?path to LAB11A server directory}")
repo=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/fg-d3.XXXXXXXX")
echo "$work"
cd "$base/auth/ubuntu"
echo '4ece69fd6e68702cf9695c53f4fe5c2441c0b13c7902db43403f71ca715ba215  auth/src/lib.rs
6bf47314704d93ccfeeddb74b8f410615209577bb5bc6c4df7a266bc8c3e285f  auth/src/gate.rs
631c084d39024c3a4bf5cbdf2be8564ed4bafa972ecb4c1789f028fe52e92c6f  ../../metamod-lab/metamod/dllapi.cpp' | sha256sum -c -
mkdir -p "$work"/{auth,protocol,mm/host}
cp Cargo.toml Cargo.lock "$work/"
for d in auth protocol; do cp -r "$d/src" "$d/Cargo.toml" "$work/$d/"; done
cp -r "$base/metamod-lab/metamod" "$work/mm/"
cp "$base"/metamod-lab/host/{dlopen_check,native_gate_hooks_check}.cpp "$work/mm/host/"
cd "$work"
cp "$repo"/server/{gate,lib,d3_tls,d4_revocation}.rs auth/src/
cp "$repo"/protocol/src/admission.rs protocol/src/
echo 'pub mod admission;' >>protocol/src/lib.rs
echo 'include!("d3_tls.rs");' >>auth/src/tls_lab.rs
cargo test --offline --locked --lib
PYTHONDONTWRITEBYTECODE=1 python3 - "$base/../pki-lab/make-fixtures.py" <<'PY'
import os,sys,tempfile,subprocess
with tempfile.TemporaryDirectory(dir=".",prefix="test.") as fixtures:
    subprocess.run([sys.executable,sys.argv[1],fixtures],check=True)
    subprocess.run(["cargo","test","--offline","--locked","-p","fronchguard-auth","--lib","gate::tls_lab::d3_","--","--ignored"],env=dict(os.environ,FG_TEST_PKI=os.path.abspath(fixtures)),check=True)
PY
cargo build --locked --offline --lib --release --target i686-unknown-linux-gnu -p fronchguard-auth
cmake -S mm/metamod -B mm/d3 -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS=-m32 -DFG_AUTH_STATICLIB="$work/target/i686-unknown-linux-gnu/release/libfronchguard_auth.a"
cmake --build mm/d3 -j2
g++ -m32 -std=c++17 mm/host/dlopen_check.cpp -ldl -o abi
./abi "$work/mm/d3/fronchguard_mm_i386.so"
# Diagnostic-only stubs for the old fake-engine adapter, never linked into the module.
cat >>mm/host/native_gate_hooks_check.cpp <<'FGTEST'
bool FG_StartAimTrace(){return false;}
void FG_StopAimTrace(){}
extern "C" void fg_auth_frame_health(unsigned int){}
extern "C" int fg_auth_loaded_snapshot(const char*,unsigned int,unsigned char*,unsigned int){return -3;}
FGTEST
g++ -m32 -std=c++17 -Dlinux -D__linux__ -D__USE_GNU $(sed -n 's/^CXX_INCLUDES = //p' mm/d3/CMakeFiles/fronchguard.dir/flags.make) mm/host/native_gate_hooks_check.cpp -o hooks >hooks.log 2>&1
./hooks
sha256sum mm/d3/fronchguard_mm_i386.so
