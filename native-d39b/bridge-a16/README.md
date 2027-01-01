# Native bridge A16 and tests A17

This is a Linux i386 Metamod integration candidate. It is **not** the
production plugin, an installation package, or evidence that cheats are
detected in a real match.

The six source/recipe files are the exact A16 candidate. The two C++ tests
are the exact A17 harnesses. The new entry/bridge code replaces the old
template-derived integration while keeping FronchGuard's own logic.
The historical eight files and 275 external SDK files remain excluded.
Obtain compatible SDK headers lawfully; their respective notices and
license terms still apply. No SDK, private key, deployment configuration,
compiled binary, or private dependency inventory is bundled here.

## Isolated build

Requirements: Linux, CMake 3.16+, C++17 multilib compiler, compatible
HLSDK and Metamod headers, and the verified FronchGuard Auth i686 archive.
The external paths below must be absolute and supplied by the developer.
Run from the repository root, in a dedicated development environment.

```bash
BRIDGE="$PWD/native-d39b/bridge-a16"
PROJECT_SOURCE="$PWD/native-d39b/t1/metamod"
# Set HLSDK_ROOT, METAMOD_ROOT and AUTH_ARCHIVE to your authorized
# local i386 build inputs (not production credentials).
cmake -S "$BRIDGE" -B build-native-a16 \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_FLAGS=-m32 \
  -DFG_PROJECT_SOURCE="$PROJECT_SOURCE" \
  -DFG_HLSDK_ROOT="$HLSDK_ROOT" \
  -DFG_METAMOD_ROOT="$METAMOD_ROOT" \
  -DFG_AUTH_STATICLIB="$AUTH_ARCHIVE"
cmake --build build-native-a16 -j2
```

The project source directory must contain the original FronchGuard
headers and fg_embedded_auth_probe.cpp. The Rust sources for Auth are
in native-d39b/rust; the historical build used the locked i686 Linux
target. A16 linked against the verified historical archive and SDK
inputs, not an archive reconstructed from this sanitized repository.
The recipe therefore does not establish a reproducible source-only build.

## ABI and synthetic hook tests

Run outside the game server, in the same isolated development environment.
The first program exercises hooks with fake engine/Auth inputs; the second
loads the candidate DSO to test its exported interface. Neither starts
a real game nor a successfully authenticated production connection.

```bash
opts=(-m32 -std=c++17 -O2 -UNDEBUG -Dlinux -D__linux__ -D__USE_GNU
  -I"$BRIDGE" -I"$PROJECT_SOURCE" -I"$METAMOD_ROOT")
for name in common dlls engine game_shared pm_shared public; do
  opts+=(-I"$HLSDK_ROOT/$name")
done
g++ "${opts[@]}" "$BRIDGE/tests/gate_hooks_a17.cpp" -o build-native-a16/gate_hooks_a17
g++ "${opts[@]}" "$BRIDGE/tests/dso_probe.cpp" -ldl -o build-native-a16/dso_probe
build-native-a16/gate_hooks_a17
SO="$PWD/build-native-a16/fronchguard_mm_i386.so"
build-native-a16/dso_probe "$SO"
# This separate negative test must exit 1 and log the required-interface
# startup rejection. A successful startup here would be a test failure.
if build-native-a16/dso_probe "$SO" --reject-startup; then
  echo "Unexpected startup acceptance" >&2
  exit 1
else
  status=$?
  test "$status" -eq 1 || exit 1
  echo "Negative-test exit: $status"
fi
```

Operator results from the private Ubuntu validation: A16 configure and
native link exited 0; A17 verified 305 input pins, both test compilations
and the hook and ABI tests exited 0, and startup-reject exited 1 as
expected. The production plugin was not changed. These results do not
establish compatibility with every server, a real authenticated player
session, or independently audited detection efficacy. A live isolated
integration test and a clean public-source build remain pending.

## A19C follow-up: real engine smoke test

After A17, the operator completed a real ReHLDS test in a private network
and filesystem environment: native Auth started, the map activated,
three distinct frame health markers were observed, native enforcement
reported running, and Auth shut down normally. The production module
remained unchanged. The remaining real-player admission/authorization
test and reproducibility limits still apply; see
[the A19 report](../../docs/D414-A19-runtime-validation.md).
