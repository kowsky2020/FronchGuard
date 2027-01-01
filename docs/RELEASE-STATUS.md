# Source review status D414

- 956 recovered source/resource files verified against historical inventories.
- 673 source/resource files included: 545 unchanged, 117 sanitized for
  disclosure, 11 operator-confirmed graphics.
- 283 files excluded (275 SDK, 8 template-derived integration).
- A12: 8/8 local build/test tasks passed, 21/21 unit tests passed, 256 static
  syntax checks passed, no reported errors. Build tested the earlier
  662-file tree plus a disposable neutral GUI icon.
- No bit-identical match to the public signed 0.9.4 binary is established.
- No independent audit, end-to-end authorization or anti-cheat effectiveness
  test has been performed for this source disclosure tree.
- A13 verified a private local Git index.
- A14 performed additional disclosure substitutions in 43 source files.
  A12 builds precede these changes; they do not validate this revision.
  Explicit reviewed public resolver/test IP fixtures remain.
  A14 creates the first local commit; no remote or public release.

Do not publish as the complete corresponding source for 0.9.4. Continue the
upstream license and native integration work, clean development configuration,
credential and data review, and source-only build validation. Keep the private
original inventories and logs outside Git.

## D414-A16 / A17 / A18

Operator-reported private Ubuntu results:
- A16: configure and native Linux i386 link exited 0.
- A17: 305 source/dependency pins verified; compile-gate, compile-abi,
  gate and abi exited 0. The intentional missing-interface startup
  test exited 1, as expected. Actual candidate DSO ABI and synthetic
  hook paths were exercised, not a real game or successful Auth startup.
- A18 adds exactly the reviewed native candidate and C++ test sources
  with documentation; it does not add dependencies, binaries or private
  operational recipes.

The production module remains unchanged. No clean source-only build,
successful real-game authorization or new signed release is established
by this commit. Public visibility and deployment are separate decisions.
