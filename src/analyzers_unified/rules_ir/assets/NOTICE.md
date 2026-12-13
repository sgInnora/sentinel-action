# Third-Party Asset Notices

## APKLeaks regexes.json
- Source: https://github.com/dwisiswant0/apkleaks (config/regexes.json)
- Upstream commit: 35d4facdcd0d (2021-08-10, last change to regexes.json)
- License: Apache-2.0 — Copyright (c) dwisiswant0
  Full license text: https://www.apache.org/licenses/LICENSE-2.0
- Vendored: 2026-10-27 (absorption_ledger #6)
- Usage: loaded via rules_ir.load_apkleaks_style(); 53 keys -> 58 RuleIR entries
  (multi-pattern keys expand to indexed IDs)
- Apache-2.0 NOTICE requirement: this notice retained per Section 4.

## Nuclei Templates (subset)
- Source: https://github.com/projectdiscovery/nuclei-templates (http/cves/2023/ subset, 5 templates)
- License: MIT — Copyright (c) 2024 ProjectDiscovery
- Vendored: 2026-10-27 (absorption_ledger #39)
- Usage: parsed via rules_ir.load_nuclei_style(); demonstrates matcher DSL semantics
  (id/info/matchers schema) for RuleIR mapping
- Upstream commit: ecfecad2dec6 (2026-10-27, HEAD at vendoring time)

MIT License (ProjectDiscovery):
Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:
The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.

## ATT&CK Mobile STIX Mapping
- Source: https://github.com/mitre-attack/attack-stix-data (mobile-attack/mobile-attack.json)
- Vendored: 2026-10-27 (master; 125 active techniques extracted to 27KB mapping)
- License: MITRE — non-exclusive, royalty-free, commercial use permitted.
  Required notice: © 2026 The MITRE Corporation. This work is reproduced and
  distributed with the permission of The MITRE Corporation.
- Usage: rules_ir.attack_asset.load() — technique ID lookup + coverage map source

## YARA Clean-Room Rules (android_packers.yar)
- Source: clean-room (APKiD taxonomy-inspired, self-written signatures)
- Classification dimension borrowed from rednaga/APKiD (GPLv3 — taxonomy only,
  no rule text copied); all strings/metas written from public vendor documentation
- Depends: yara-python>=4.5.0 (Apache-2.0) — activates static_analyzer/yara_engine.py
- Vendored: 2026-10-27 (absorption_ledger #41 + #23)
- Usage: rules_ir.yara_asset.load()/scan_bytes() — 10 rules (7 vendor packer
  fingerprints + 2 generic shell behavior + 1 obfuscator)

## MASTG First-20 Test Cases
- Source: https://github.com/OWASP/mastg (tests-beta/android, master 2026-10-27)
- License: CC BY-SA 4.0 — test IDs/descriptions are factual metadata;
  detection patterns are Sentinel-derived (structure absorption per R5 ruling)
- Vendored: 2026-10-27 (absorption_ledger #49)
- Usage: rules_ir.mastg_asset.load() — 20 tests (19 strict static + 1 boundary),
  13 mature / 5 placeholder / 1 boundary; MASVS-mapped for compliance engine
