## Public source preview scope (D414-A21)

The project-owned code is offered under GPL v3; the standard license text
is available as LICENSE. Existing third-party notices and restrictions
remain in force. The earlier review text below is retained as historical
context: the public preview excludes the withheld SDK and historical
template-derived files. This is not a claim of complete corresponding
source for the current distributed binaries or legal clearance for
external material.

# License scope and external dependencies

The project owner chose GNU GPL version 3 (GPL-3.0-only) for original
FronchGuard code. LICENSE does not relicense third-party material.
Keep existing copyright notices and licensing terms.

## Included resources
- Barlow Condensed and Inter font files: preserve the accompanying SIL OFL
  notices in each asset directory. Do not remove or replace the notices.
- Eleven project artwork files: the project operator confirmed authorization
  to redistribute them for FronchGuard. This confirmation does not represent
  an independent chain-of-title audit or automatically grant GPL terms to art.
- Rust dependencies are referred to by pinned Cargo.lock files rather than
  vendored here. Their respective terms apply. Local dependency metadata was
  inventoried; it is not a comprehensive independent license audit.

## Not included
- 275 recovered HLSDK/Metamod files (including the upstream template README).
  They are kept in a separate private inventory. The Valve Half-Life SDK has
  separate redistribution terms and prohibits charging for distribution under
  its SDK license. A GPL label does not remove those conditions. The upstream
  folder also contains files with other notices and must not be licensed as
  one undifferentiated GPL collection.
- Eight native integration/template-derived files: CMakeLists.txt, dllapi.cpp,
  engine_api.cpp, ex_rehlds_api.cpp, ex_rehlds_api.h, h_export.cpp,
  meta_api.cpp and public_amalgamation.cpp. The FWGS example repository lists
  the corresponding files but an explicit applicable redistribution license
  for the template files was not located in the public repository root.
  Preserve original FronchGuard contributions privately. Obtain author
  permission or develop an independently authored integration layer with
  appropriate dependencies before redistributing those files.
- Game binaries/assets, external server plugins, private state and release
  credentials. Their inclusion is not authorized by this source preview.

## Official references reviewed
- Valve Half-Life SDK: https://github.com/ValveSoftware/halflife
- SDK license: https://github.com/ValveSoftware/halflife/blob/master/LICENSE
- FWGS template: https://github.com/FWGS/metamod-plugin-template
- Metamod-R upstream (GPL-3.0): https://github.com/rehlds/Metamod-R
- Current ReHLDS upstream license (MIT; verify the exact historical files
  and additional notices separately): https://github.com/rehlds/ReHLDS/blob/master/LICENSE

This is a practical source distribution boundary, not a legal opinion
or a finding that all licensing questions have been resolved.

## A16/A17 native integration candidate

The replacement entry/bridge code and tests have been added in
native-d39b/bridge-a16, retaining the project's own logic. The historical
eight template-derived files and the 275 SDK files remain excluded.
The project's GPL v3 choice applies to its own code, not to external
SDK material. License review and reproducible corresponding-source
verification are still outstanding. This integration is not a legal
clearance to redistribute the withheld files or a new binary.
