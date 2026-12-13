# Sentinel Security Scan — GitHub Action

AI-driven security analysis for mobile/binary files: **APK / ELF / PE / Mach-O / firmware (.rsc/.cfg/.bin/.img)**.

By [Innora.ai](https://innora.ai). Powered by [Innora-Sentinel](https://innora.ai/sentinel).

## Quick Start

```yaml
- name: Sentinel Security Scan
  uses: sgInnora/sentinel-action@v1
  with:
    target: .
    mode: fast
    sarif: true
    fail-on-severity: none
```

## Inputs

| Input | Description | Required | Default |
|---|---|---|---|
| `target` | File or directory to scan (APK/ELF/PE/Mach-O) | no | `.` |
| `mode` | Scan mode: `fast` (source/manifest) \| `full` (binary formats) \| `masvs` (mobile compliance) | no | `fast` |
| `sarif` | Upload SARIF to GitHub code scanning | no | `true` |
| `fail-on-severity` | Fail workflow if findings >= this severity (`critical`/`high`/`medium`/`low`/`none`) | no | `none` |
| `ai-verification` | Enable 3LLM cross-validation (requires API key) | no | `false` |

## Outputs

| Output | Description |
|---|---|
| `findings-count` | Number of findings |
| `critical-count` | Number of critical findings |
| `sarif-file` | Path to generated SARIF file |

## SARIF + GitHub Security Tab

When `sarif: true` (default), the action generates a SARIF 2.1.0 report and uploads it to GitHub code scanning. To display results in the Security tab, add the `security-events: write` permission to your workflow:

```yaml
permissions:
  security-events: write
  contents: read
```

## Example: Full Workflow

```yaml
name: Security Scan
on: [push, pull_request]

permissions:
  security-events: write
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Sentinel Security Scan
        uses: sgInnora/sentinel-action@v1
        with:
          target: .
          mode: fast
          sarif: true
          fail-on-severity: high
```

## Scan Modes

- **`fast`** — Regex rules + manifest analysis (source code, AndroidManifest.xml, config files). Fast, no binary tooling.
- **`full`** — Full binary analysis (APK/ELF/PE/Mach-O): static + dynamic analysis, 1000+ analysis tools.
- **`masvs`** — OWASP MASVS 2.1 mobile compliance check (8 categories).

## Detection Quality Benchmark

Detection generalization is publicly benchmarked: **semantic recall 0.9479** (91/96, Wilson 95% CI [0.8838, 0.9776]), **FP rate 0.0** (0/96) on independently-built held-out blind test sets. Reproduce: `make reproduce-benchmark` in the [Innora-Sentinel repo](https://innora.ai/sentinel).

## License

AGPL-3.0 (same as Innora-Sentinel). See [LICENSE](LICENSE).
