## Public-source development preview

These historical development recipes are retained for transparency.
They require locally authorized external inputs; they have not
established a clean source-only reproduction of the signed 0.9.4
distribution. See [release status](RELEASE-STATUS.md) and
[transparency](TRANSPARENCY.md). Do not run production deployment recipes
or substitute signing pins to force builds.

# Development build checks

These commands are for a separate review copy on Windows with the appropriate
Rust/MSVC toolchain and existing trusted Cargo cache. The original A12 review
used offline locked builds. No reproducible clean-room or distributable
release build is claimed. Do not execute the compiled applications against
production or install them from this review tree.

From the root (PowerShell):

```powershell
cargo build --locked --offline --manifest-path windows/Cargo.toml --release --package fronchguard-protocol
cargo build --locked --offline --manifest-path windows/Cargo.toml --release --package fronchguard-client --bins
cargo test --locked --offline --manifest-path windows/D413-H9D2-discovery/core/Cargo.toml --lib
cargo test --locked --offline --manifest-path windows/D413-H9D2-discovery/Cargo.toml --lib
cargo build --locked --offline --manifest-path windows/D413-H9D2-discovery/Cargo.toml --release --lib
cargo build --locked --offline --manifest-path windows/D413-H9D1-updater/Cargo.toml --release
```

Selector/Worker A12 also compiled from windows/D413-C-selector with
central-d25,d16-tpm and the public release key pinned in client/build.rs.
The A12 GUI used a newly generated neutral test icon, not the later confirmed
artwork. The artwork has been verified by hash, not rebuilt in A12.

The 0.9.4 launcher requires the exact historical signed D8, RC8 and E2
payloads, plus Windows resource compiler inputs. Do not disable the release
hash or signature checks. The complete native plugin requires authorized SDK
and template-derived integration sources. Neither component is currently a
source-only build from this repository.

Central/portal passed static syntax checks only; placeholder values do not
constitute a runnable deployment configuration. Linux native build, authorized
SDK setup and independent development configuration are separate work.
MSI, bundle signing, and production deployment are outside this review.

## A16 native bridge candidate and A17 tests

Use the [new integration recipe](../native-d39b/bridge-a16/README.md)
rather than the historical template integration for reviewing A16/A17.
The build and test pass reported by the operator used the exact historical
private SDK and Auth inputs. The sanitized repository alone has not been
shown to reproduce the current production module or the 0.9.4 package.
