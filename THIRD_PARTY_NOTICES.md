# Third-party software

Ghidra Drop is an independent project, released under the GNU AGPL-3.0-or-later (see LICENSE). Every component below is used under its own licence, which is compatible with the AGPL-3.0 or runs as a separate program. It is **not affiliated with or endorsed by** the NSA, the Ghidra project,
Microsoft, Google or any other vendor named below.

## Bundled in the application (npm, all permissive)
Electron (MIT, includes Chromium and other components: see `LICENSES.chromium.html` in the package),
@babel/parser, @babel/traverse, @babel/generator, @babel/types (MIT), js-beautify (MIT) and their dependencies
(MIT / ISC / BlueOak-1.0.0). Run `npx license-checker --production` for the exact list.

## Downloaded on the user's request (NOT redistributed by this repository)
| Tool | Licence | Source |
|---|---|---|
| Ghidra | Apache-2.0 | https://github.com/NationalSecurityAgency/ghidra |
| CFR | MIT | https://github.com/leibnitz27/cfr (Maven Central) |
| jadx | Apache-2.0 | https://github.com/skylot/jadx |
| ILSpy (ilspycmd) | MIT | https://github.com/icsharpcode/ILSpy |
| Ghidra extensions (wasm, Go analyzer, Kaiju, Ghidrathon) | see each repository | GitHub |
| p7zip, squashfs-tools, UPX, OpenJDK | system packages (GPL / LGPL variants) | installed with apt, not bundled |

These tools are launched as separate programs; their licences stay theirs.

## node-llama-cpp (MIT) et llama.cpp (MIT)
Utilisés pour l'IA locale (modèles .gguf). Les modèles eux-mêmes ont leurs propres licences : vérifiez celle du modèle que vous choisissez.

## capstone (BSD-3) et keystone-engine (GPL-2.0)
Installés à la demande avec pip dans le dossier de données de l'application (non redistribués avec elle) pour désassembler et assembler le code modifié. keystone est sous GPL-2.0 ; ils sont appelés comme programme séparé.
