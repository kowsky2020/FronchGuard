# Development and release status / Estado del desarrollo

This is the initial public development-source preview, prepared 2027-01-01.
The earlier private-review labels in historical source and reports describe
their original context. Publication of this source preview does not
authorize deployment of any historical or candidate binary.

## Observed test results

- D414-A12: 8/8 planned build/test tasks completed with existing local
  toolchain/dependency cache; 21 unit tests and 256 static checks were
  recorded in the review. These precede the later disclosure substitutions
  and are not a clean source-only build proof.
- D414-A14/A18: the reviewed source snapshot and exact A16/A17 candidate
  source/test changes were committed. External SDK inputs excluded.
- D414-A16/A17: isolated i386 link and actual DSO ABI checks, synthetic
  native hooks and expected rejection of incomplete startup.
- D414-A19C: real ReHLDS startup, map activation, three distinct frame
  markers, native enforcement status and normal Auth shutdown. Exit 0.
  Production module and service states unchanged.

See [A19 runtime validation](D414-A19-runtime-validation.md).
These are operator-reported development results, not independent audit
results.

## Not established

- Positive and negative player admission, live revocation and session
  closure with the A16 bridge on an authorized real test server.
- A clean rebuild from the sanitized tree and exact corresponding source
  for the already distributed Windows 0.9.4 artifacts.
- Completed Authenticode code signing, independent security audits or
  measured detection coverage across cheats and operating environments.
- General release of the multiservidor backend or community server kit.

The existing production version is separate from A16. No production
update is included in this documentation-only preparation.

## Next

[D415 multiservidor roadmap](D415-multiserver-roadmap.md), then D416
community server installer. Validate isolation, authorization and
supportability before deployment and keep the existing server working.
