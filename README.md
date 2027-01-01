# FronchGuard

Independent anti-cheat project for Counter-Strike 1.6, developed and operated
by Facundo Fronchkowsky ([kowsky2020](https://github.com/kowsky2020)).

[Español](README.es.md) · [Official website](https://play.fronchguard.net.ar/) ·
[Transparency](docs/TRANSPARENCY.md) · [Build notes](docs/BUILD.md) ·
[Development status](docs/RELEASE-STATUS.md)

## About the project

FronchGuard is a personal project intended to help CS 1.6 communities
operate fair-play servers. It combines Windows client authentication,
device and integrity checks, server-side admission and a Central service.
The player client is free. This project is independent of Valve and does
not distribute Counter-Strike itself.

This repository is a **public development-source snapshot**, not a
certified security product, a complete reproducible build of the released
installer or a guarantee that all cheats are detected.

## Development with AI

FronchGuard has been developed with substantial AI assistance, including
ChatGPT/Codex. AI has been used for code generation and modification,
architecture, testing tools, debugging and documentation. I have directed
the project and run the reported tests on my own Windows and Ubuntu
systems. This is not a claim that every line was handwritten or
independently reviewed. AI assistance and passing tests do not make this
project automatically safe or secure.

I am opening the source so that others can examine the implementation,
identify problems and contribute improvements. Independent security
review is welcome; none is being claimed as already completed.

## Current status

- Version 0.9.4 was tested by the operator and distributed through the
  project website, including remembered login and signed update checking.
- The newer native bridge A16 passed an isolated Linux i386 build,
  ABI and synthetic hook tests, and a real ReHLDS map-start/frame/shutdown
  smoke test (A19C).
- The A16 bridge is not the production binary. Real player authorization
  with it remains a required test before community distribution.
- A clean, reproducible source-only build of the distributed 0.9.4
  installer has not been demonstrated. The published Windows package
  was not Authenticode-signed when last validated; Ed25519 distribution
  signatures are a different mechanism.
- Central multiservidor and the community server installation package
  are planned next. They are not ready for general deployment.

## Source tree

- `windows/`: client, launcher, updater and historical packaging sources.
- `ubuntu/`: Central, player portal, and recovered server tools.
- `native-d39b/`: native code, Rust Auth, and
  [A16 bridge and A17 tests](native-d39b/bridge-a16/README.md).
- `docs/`: build notes, test scope and planned work.

Historical source variants are included for transparency; not every
variant is a current production entry point. Production configurations
and credentials are not part of the intended public snapshot.

## License and external components

The project's own code is offered under the GNU General Public License,
version 3 (see [LICENSE](LICENSE)). Third-party material retains its
respective terms. The external SDK and historical template-derived files
with unresolved redistribution terms remain outside this snapshot.
See [licensing notes](THIRD-PARTY-NOTICES.md) for details. Do not assume the
tree contains all inputs needed to rebuild a previously released binary.

## Feedback and security

Constructive code review, issues and community testing are welcome.
Read [SECURITY.md](SECURITY.md) before reporting a vulnerability, and do
not post account data, tokens, private keys or exploitable operational
details publicly. Keep Windows security protections enabled.
