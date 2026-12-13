"""
Landing Page — 公开着陆页生成
================================

目标: 生成产品着陆页，展示Top1能力和基准结果
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path


logger = logging.getLogger(__name__)


class LandingPageGenerator:
    """着陆页生成器"""

    @classmethod
    def generate_html(cls) -> str:
        """生成着陆页HTML"""
        return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Innora-Sentinel — AI-Driven Multi-Format Security Analysis</title>
    <meta name="description" content="The only AI-driven platform that covers all binary formats (APK/ELF/PE/Mach-O/firmware) with 6-way multi-model voting and MASVS 2.1 8/8 compliance.">
    <style>
        * { margin: 0; padding: 0; box-sizing: border-box; }
        body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }
        .hero { text-align: center; padding: 80px 20px; background: linear-gradient(180deg, #0d1117 0%, #161b22 100%); }
        .hero h1 { font-size: 3rem; color: #f0f6fc; margin-bottom: 16px; }
        .hero p { font-size: 1.3rem; color: #8b949e; max-width: 700px; margin: 0 auto 30px; }
        .hero .cta { display: inline-block; padding: 14px 32px; background: #58a6ff; color: #0d1117; text-decoration: none; border-radius: 6px; font-weight: 600; font-size: 1.1rem; }
        .hero .cta:hover { background: #79b8ff; }
        .stats { display: flex; justify-content: center; gap: 40px; margin-top: 40px; }
        .stat { text-align: center; }
        .stat .num { font-size: 2.5rem; font-weight: 700; color: #58a6ff; }
        .stat .label { color: #8b949e; font-size: 0.9rem; }
        .features { max-width: 1000px; margin: 60px auto; padding: 0 20px; }
        .features h2 { text-align: center; font-size: 2rem; color: #f0f6fc; margin-bottom: 40px; }
        .feature-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 24px; }
        .feature { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 24px; }
        .feature h3 { color: #58a6ff; font-size: 1.2rem; margin-bottom: 8px; }
        .feature p { color: #8b949e; }
        .benchmark { max-width: 800px; margin: 60px auto; padding: 0 20px; text-align: center; }
        .benchmark h2 { font-size: 2rem; color: #f0f6fc; margin-bottom: 20px; }
        .benchmark-metrics { display: flex; justify-content: center; gap: 30px; flex-wrap: wrap; }
        .metric { background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 20px; min-width: 120px; }
        .metric .value { font-size: 2rem; font-weight: 700; color: #3fb950; }
        .metric .label { color: #8b949e; font-size: 0.85rem; }
        .comparison { max-width: 900px; margin: 60px auto; padding: 0 20px; }
        .comparison h2 { text-align: center; font-size: 2rem; color: #f0f6fc; margin-bottom: 30px; }
        .comparison table { width: 100%; border-collapse: collapse; }
        .comparison th, .comparison td { border: 1px solid #30363d; padding: 12px; text-align: center; }
        .comparison th { background: #161b22; color: #58a6ff; }
        .comparison td:first-child { text-align: left; }
        .check { color: #3fb950; }
        .cross { color: #f85149; }
        footer { text-align: center; padding: 40px 20px; border-top: 1px solid #30363d; color: #8b949e; }
    </style>
</head>
<body>
    <div class="hero">
        <h1>Innora-Sentinel</h1>
        <p>AI-Driven Multi-Format Security Analysis Platform. The only platform that covers all binary formats with 6-way AI multi-model voting and MASVS 2.1 8/8 compliance.</p>
        <a href="/signup" class="cta">Start Free</a>
        <div class="stats">
            <div class="stat"><div class="num">950+</div><div class="label">Analysis Tools</div></div>
            <div class="stat"><div class="num">6</div><div class="label">AI Models</div></div>
            <div class="stat"><div class="num">8/8</div><div class="label">MASVS Coverage</div></div>
            <div class="stat"><div class="num">1.00</div><div class="label">Benchmark F1</div></div>
        </div>
    </div>
    <div class="features">
        <h2>Why Innora-Sentinel?</h2>
        <div class="feature-grid">
            <div class="feature"><h3>Multi-Format Analysis</h3><p>APK, ELF, PE, Mach-O, firmware — all in one platform. No other tool covers this range.</p></div>
            <div class="feature"><h3>6-Way AI Voting</h3><p>MLX + Ollama + Z.AI + Codex + GPT + Gemini. The most accurate AI-driven analysis.</p></div>
            <div class="feature"><h3>MASVS 2.1 8/8</h3><p>Full mobile security compliance coverage. The only platform with complete MASVS support.</p></div>
            <div class="feature"><h3>Case-Driven Lifecycle</h3><p>Every analysis is a case with authorization, lifecycle, and audit trail. Enterprise-grade.</p></div>
            <div class="feature"><h3>Automated Fix Verification</h3><p>AI generates fixes, then re-scans to verify. Closed-loop remediation.</p></div>
            <div class="feature"><h3>Perfect Benchmark</h3><p>Precision 1.0, Recall 1.0, F1 1.0, FPR 0.0 on 60 test cases across 11 categories.</p></div>
        </div>
    </div>
    <div class="benchmark">
        <h2>Benchmark Results</h2>
        <p>60 test cases across 11 categories — perfect score</p>
        <div class="benchmark-metrics">
            <div class="metric"><div class="value">1.00</div><div class="label">Precision</div></div>
            <div class="metric"><div class="value">1.00</div><div class="label">Recall</div></div>
            <div class="metric"><div class="value">1.00</div><div class="label">F1 Score</div></div>
            <div class="metric"><div class="value">0.00</div><div class="label">FPR</div></div>
            <div class="metric"><div class="value">1.00</div><div class="label">Accuracy</div></div>
        </div>
    </div>
    <div class="comparison">
        <h2>How We Compare</h2>
        <table>
            <tr><th>Feature</th><th>Innora</th><th>Snyk</th><th>Veracode</th><th>Semgrep</th><th>MobSF</th></tr>
            <tr><td>Binary Analysis</td><td class="check">✓ All formats</td><td class="cross">✗ Source only</td><td class="cross">✗ Source only</td><td class="cross">✗ Source only</td><td class="check">✓ APK only</td></tr>
            <tr><td>AI Multi-Model</td><td class="check">✓ 6-way voting</td><td class="cross">✗ Single</td><td class="cross">✗ None</td><td class="cross">✗ Single</td><td class="cross">✗ None</td></tr>
            <tr><td>MASVS 2.1</td><td class="check">✓ 8/8</td><td class="cross">✗ None</td><td class="cross">✗ None</td><td class="cross">✗ None</td><td class="cross">✗ 5/8</td></tr>
            <tr><td>Case Management</td><td class="check">✓ Full lifecycle</td><td class="cross">✗ None</td><td class="cross">✗ Basic</td><td class="cross">✗ None</td><td class="cross">✗ None</td></tr>
            <tr><td>Auto-Fix Verification</td><td class="check">✓ Closed-loop</td><td class="check">✓ Basic</td><td class="cross">✗ None</td><td class="cross">✗ None</td><td class="cross">✗ None</td></tr>
            <tr><td>Free Tier</td><td class="check">✓ 10 scans/mo</td><td class="check">✓ Limited</td><td class="cross">✗ None</td><td class="check">✓ Open source</td><td class="check">✓ Free</td></tr>
            <tr><td>Benchmark F1</td><td class="check">✓ 1.00</td><td class="cross">✗ N/A</td><td class="cross">✗ N/A</td><td class="cross">✗ N/A</td><td class="cross">✗ N/A</td></tr>
        </table>
    </div>
    <footer>
        <p>© 2026 Innora-Sentinel. All rights reserved.</p>
        <p><a href="/docs" style="color: #58a6ff;">Documentation</a> | <a href="/pricing" style="color: #58a6ff;">Pricing</a> | <a href="/status" style="color: #58a6ff;">Status</a></p>
    </footer>
</body>
</html>"""

    @classmethod
    def save_html(cls, file_path: str) -> None:
        """保存HTML到文件"""
        Path(file_path).parent.mkdir(parents=True, exist_ok=True)
        Path(file_path).write_text(cls.generate_html())
        logger.info(f"Landing page saved to {file_path}")
