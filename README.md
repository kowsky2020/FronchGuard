# FronchGuard

Independent anti-cheat project for Counter-Strike 1.6, developed by Facundo Fronch.

**Pre-publication source review. This repository is not the complete
corresponding source or a reproducible build of the signed 0.9.4 distribution.**

FronchGuard combines player authentication, server admission, local integrity
checks, and a signed update mechanism. Its purpose is to support fair play.
This project has not undergone an independent security audit.

## Contents

- `windows/`: Windows client, protocol, selector, launcher, updater and installation sources.
- `ubuntu/`: Central, player portal and related server tools.
- `native-d39b/`: recovered FronchGuard authentication and native integration sources.

The review tree contains 673 recovered project source and resource files, plus eight A16/A17 native source and test files.
Historical source variants are retained for transparency; they are not
necessarily current production entrypoints. Concrete deployment values were
replaced by examples in 117 files, followed by a second review pass over
additional path and IP indicators. This is not a production configuration.

The 283 withheld files are third-party SDK files or native template-derived
files with unresolved redistribution terms. They are not included in this
repository. In particular, the complete native module cannot yet be built
from this tree alone.

## Build and licensing

See [build and verification](docs/BUILD.md), [license scope](THIRD-PARTY-NOTICES.md),
[release status](docs/RELEASE-STATUS.md), and [security](SECURITY.md).
Original FronchGuard code is intended for GPL-3.0-only; third-party files and
artwork have their own applicable terms. The complete GPL text is in LICENSE.

Official website: https://play.fronchguard.net.ar/

No Counter-Strike game assets, game client distribution, or private signing
keys are intended to be included. The software is independent of Valve.

## Native bridge A16/A17

The original 673 recovered source/resource files are now accompanied by
eight new native source/test files. See the
[A16 bridge and A17 tests](native-d39b/bridge-a16/README.md).
The operator's Linux i386 build and isolated ABI/hook tests passed.
External SDK inputs remain excluded; no real-game validation,
independent audit or production replacement is claimed.
This remains a private source-review snapshot.
