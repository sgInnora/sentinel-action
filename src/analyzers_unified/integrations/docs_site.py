"""
Documentation Site Generator — 公开文档站生成
================================================

对标: docs.snyk.io, docs.semgrep.com
目标: 生成公开文档站
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path


logger = logging.getLogger(__name__)


class DocsSiteGenerator:
    """文档站生成器"""

    SECTIONS = [
        {
            "slug": "getting-started",
            "title": "Getting Started",
            "icon": "🚀",
            "pages": [
                {
                    "slug": "introduction",
                    "title": "Introduction",
                    "content": """# Introduction

Innora-Sentinel is an AI-driven security analysis platform that provides comprehensive binary and source code security analysis across multiple formats.

## Key Features

- **Multi-format analysis**: APK, ELF, PE, Mach-O, firmware
- **950+ analysis tools**: The most comprehensive tool integration
- **6-way AI multi-model voting**: MLX + Ollama + Z.AI + Codex + GPT + Gemini
- **MASVS 2.1 compliance**: 8/8 categories covered
- **IAST with process isolation**: execution_proof backed
- **Automated exploit verification**: Real execution evidence

## Quick Start

```bash
# Install
pip install innora-sentinel

# Scan a file
sentinel scan --file app.apk

# Full scan with all tools
sentinel full-scan --file app.apk --output report/
```
""",
                },
                {
                    "slug": "installation",
                    "title": "Installation",
                    "content": """# Installation

## Prerequisites

- Python 3.13+
- 4GB RAM minimum (8GB recommended)
- Docker (for containerized analysis)

## Install via pip

```bash
pip install innora-sentinel
```

## Install from source

```bash
git clone https://github.com/innora/sentinel.git
cd sentinel
pip install -e .
```

## Docker

```bash
docker pull innora/sentinel:latest
docker run -p 8000:8000 innora/sentinel:latest
```

## Verify installation

```bash
sentinel --version
sentinel --health
```
""",
                },
                {
                    "slug": "first-scan",
                    "title": "Your First Scan",
                    "content": """# Your First Scan

## CLI Scan

```bash
# Basic scan
sentinel scan --file app.apk

# Full scan with all tools
sentinel full-scan --file app.apk --output report/

# Scan with specific format
sentinel scan --file binary.elf --format elf
```

## API Scan

```bash
curl -X POST http://localhost:8000/api/v1/scan \\
  -H "Authorization: Bearer $TOKEN" \\
  -F "file=@app.apk"
```

## Report Formats

Innora-Sentinel generates reports in multiple formats:
- SARIF 2.1 (for CI/CD integration)
- HTML (interactive, dark theme)
- Markdown (for documentation)
- CycloneDX SBOM
- SPDX SBOM
- VEX (Vulnerability Exploitability Exchange)
""",
                },
            ],
        },
        {
            "slug": "guides",
            "title": "Guides",
            "icon": "📖",
            "pages": [
                {
                    "slug": "apk-analysis",
                    "title": "APK Analysis",
                    "content": """# APK Analysis

Innora-Sentinel provides comprehensive Android APK security analysis.

## Static Analysis

```bash
sentinel scan --file app.apk --type static
```

## Dynamic Analysis

```bash
sentinel scan --file app.apk --type dynamic --avd sentinel_root
```

## MASVS Compliance

```bash
sentinel scan --file app.apk --compliance masvs
```

## MASVS Categories Covered

1. MASVS-STORAGE (Data Storage)
2. MASVS-CRYPTO (Cryptography)
3. MASVS-NETWORK (Network Communication)
4. MASVS-PLATFORM (Platform Interaction)
5. MASVS-CODE (Code Quality)
6. MASVS-RESILIENCE (Resilience)
7. MASVS-PRIVACY (Privacy)
""",
                },
                {
                    "slug": "binary-analysis",
                    "title": "Binary Analysis",
                    "content": """# Binary Analysis

Innora-Sentinel supports ELF, PE, and Mach-O binary analysis.

## ELF Analysis

```bash
sentinel scan --file binary.elf --format elf
```

## PE Analysis

```bash
sentinel scan --file binary.exe --format pe
```

## Mach-O Analysis

```bash
sentinel scan --file binary.macho --format macho
```

## Firmware Analysis

```bash
sentinel scan --file firmware.bin --format firmware
```
""",
                },
                {
                    "slug": "ai-analysis",
                    "title": "AI-Driven Analysis",
                    "content": """# AI-Driven Analysis

Innora-Sentinel uses 6-way multi-model voting for AI-driven security analysis.

## Models

- **MLX (local)**: nora-qwen3-14b, 45 tok/s, no content filtering
- **Ollama Cloud**: qwen3-coder:480b (code), deepseek-v3.1:671b (security)
- **Z.AI**: GLM-5 (Chinese security reports)
- **Codex**: Final arbitration
- **GPT**: General analysis
- **Gemini**: CVE/threat intelligence

## AI Logic Vulnerability Detection

```bash
sentinel scan --file app.py --ai-logic-vuln
```

## AI-Generated Code Security

```bash
sentinel scan --file generated_code.py --ai-code-check
```
""",
                },
            ],
        },
        {
            "slug": "integrations",
            "title": "Integrations",
            "icon": "🔌",
            "pages": [
                {
                    "slug": "github-actions",
                    "title": "GitHub Actions",
                    "content": """# GitHub Actions Integration

```yaml
name: Security Scan
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - name: Run Sentinel Scan
        uses: innora/sentinel-action@v1
        with:
          api-key: ${{ secrets.SENTINEL_API_KEY }}
          file: app.apk
```
""",
                },
                {
                    "slug": "git-auto-fix",
                    "title": "Git Auto-Fix PR",
                    "content": """# Git Auto-Fix PR

Innora-Sentinel can automatically create fix PRs on GitHub and GitLab.

## GitHub

```bash
sentinel auto-fix --repo ./my-repo --platform github
```

## GitLab

```bash
sentinel auto-fix --repo ./my-repo --platform gitlab
```

## Dry Run

```bash
sentinel auto-fix --repo ./my-repo --dry-run
```
""",
                },
                {
                    "slug": "ci-cd",
                    "title": "CI/CD Integration",
                    "content": """# CI/CD Integration

Innora-Sentinel integrates with major CI/CD platforms.

## GitHub Actions
See [GitHub Actions guide](./github-actions).

## GitLab CI

```yaml
sentinel_scan:
  script:
    - sentinel scan --file app.apk --format sarif -o report.sarif
  artifacts:
    reports:
      sast: report.sarif
```

## Jenkins

```groovy
pipeline {
    agent any
    stages {
        stage('Security Scan') {
            steps {
                sh 'sentinel scan --file app.apk'
            }
        }
    }
}
```
""",
                },
            ],
        },
        {
            "slug": "api",
            "title": "API Reference",
            "icon": "⚙️",
            "pages": [
                {
                    "slug": "overview",
                    "title": "API Overview",
                    "content": """# API Overview

Innora-Sentinel provides a RESTful API for programmatic access.

## Base URL

```
https://api.innora.ai/v1
```

## Authentication

All API requests require an API key:

```bash
curl -H "Authorization: Bearer $API_KEY" https://api.innora.ai/v1/health
```

## Rate Limits

| Tier | Requests/hour |
|------|--------------|
| Free | 20 |
| Starter | 100 |
| Professional | 1,000 |
| Enterprise | Unlimited |
| Sovereign | Unlimited |
""",
                },
                {
                    "slug": "endpoints",
                    "title": "Endpoints",
                    "content": """# API Endpoints

## Scan

### POST /scan
Start a new security scan.

### GET /scan/{id}
Get scan status and results.

### GET /scan/{id}/report
Download scan report.

## Findings

### GET /findings
List all findings.

### GET /findings/{id}
Get finding details.

## Reports

### GET /reports
List all reports.

### GET /reports/{id}
Get report details.

## Health

### GET /health
Check API health.
""",
                },
            ],
        },
        {
            "slug": "compliance",
            "title": "Compliance",
            "icon": "📋",
            "pages": [
                {
                    "slug": "masvs",
                    "title": "MASVS 2.1",
                    "content": """# MASVS 2.1 Compliance

Innora-Sentinel covers all 8 MASVS 2.1 categories.

## Categories

1. MASVS-STORAGE
2. MASVS-CRYPTO
3. MASVS-NETWORK
4. MASVS-PLATFORM
5. MASVS-CODE
6. MASVS-RESILIENCE
7. MASVS-PRIVACY

## Generate Report

```bash
sentinel scan --file app.apk --compliance masvs --output masvs_report.html
```
""",
                },
                {
                    "slug": "frameworks",
                    "title": "Compliance Frameworks",
                    "content": """# Compliance Frameworks

Innora-Sentinel maps findings to multiple compliance frameworks:

- OWASP Top 10
- OWASP ASVS
- OWASP MASVS 2.1
- PCI DSS
- NIST 800-53
- NIST 800-218 SSDF
- ISO 27001
- CIS Controls
- CWE Top 25
- MITRE ATT&CK
""",
                },
            ],
        },
    ]

    @classmethod
    def generate_site(cls) -> dict[str, str]:
        """生成完整文档站"""
        pages = {}
        for section in cls.SECTIONS:
            for page in section["pages"]:
                slug = f"{section['slug']}/{page['slug']}"
                pages[slug] = page["content"]
        return pages

    @classmethod
    def generate_index_html(cls) -> str:
        """生成首页HTML"""
        sections_html = ""
        for section in cls.SECTIONS:
            pages_html = ""
            for page in section["pages"]:
                pages_html += f'<li><a href="#/docs/{section["slug"]}/{page["slug"]}">{page["title"]}</a></li>'
            sections_html += f"""
            <div class="section">
                <h2>{section["icon"]} {section["title"]}</h2>
                <ul class="pages">{pages_html}</ul>
            </div>"""

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Innora-Sentinel Documentation</title>
    <meta name="description" content="Innora-Sentinel documentation — AI-driven multi-format security analysis platform">
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
        .container {{ max-width: 1000px; margin: 0 auto; padding: 0 20px; }}
        header {{ padding: 20px 0; border-bottom: 1px solid #30363d; }}
        header h1 {{ color: #58a6ff; }}
        .hero {{ text-align: center; padding: 60px 0; }}
        .hero h2 {{ font-size: 2.5rem; color: #f0f6fc; margin-bottom: 16px; }}
        .hero p {{ font-size: 1.2rem; color: #8b949e; }}
        .sections {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 20px; padding: 40px 0; }}
        .section {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 24px; }}
        .section h2 {{ color: #f0f6fc; font-size: 1.3rem; margin-bottom: 16px; }}
        .pages {{ list-style: none; }}
        .pages li {{ padding: 4px 0; }}
        .pages a {{ color: #58a6ff; text-decoration: none; }}
        .pages a:hover {{ text-decoration: underline; }}
        footer {{ padding: 40px 0; border-top: 1px solid #30363d; text-align: center; color: #8b949e; }}
    </style>
</head>
<body>
    <header><div class="container"><h1>Innora-Sentinel Docs</h1></div></header>
    <div class="hero"><div class="container"><h2>Documentation</h2><p>AI-driven multi-format security analysis platform</p></div></div>
    <div class="container"><div class="sections">{sections_html}</div></div>
    <footer><div class="container"><p>© {datetime.now(UTC).year} Innora</p></div></footer>
</body>
</html>"""

    @classmethod
    def save_site(cls, output_dir: str) -> None:
        """保存文档站到目录"""
        out = Path(output_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "index.html").write_text(cls.generate_index_html())
        pages = cls.generate_site()
        for slug, content in pages.items():
            page_path = out / f"{slug}.md"
            page_path.parent.mkdir(parents=True, exist_ok=True)
            page_path.write_text(content)
        logger.info(f"Docs site saved to {output_dir}")
