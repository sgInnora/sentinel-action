"""
Pricing Page Generator — 公开定价页生成
==========================================

对标: Snyk /pricing, Semgrep /pricing
目标: 生成公开定价页面
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime
from pathlib import Path


logger = logging.getLogger(__name__)


class PricingPageGenerator:
    """定价页生成器"""

    PLANS = [
        {
            "name": "Free",
            "price_monthly": 0,
            "price_yearly": 0,
            "price_display": "$0",
            "period": "forever",
            "description": "For individual developers and security researchers",
            "features": [
                "10 scans per month",
                "Basic static analysis (APK, ELF)",
                "Basic vulnerability scanning",
                "SARIF + HTML reports",
                "Community support",
                "1 user",
                "50MB file size limit",
                "20 API calls/hour",
            ],
            "cta": "Start Free",
            "cta_url": "/signup?tier=free",
            "highlight": False,
        },
        {
            "name": "Starter",
            "price_monthly": 1800,
            "price_yearly": 18000,
            "price_display": "$1,800",
            "period": "per month",
            "description": "For independent developers and small teams",
            "features": [
                "Basic static binary analysis (APK/ELF/PE)",
                "Basic vulnerability scanning",
                "Basic report generation (PDF)",
                "3 user seats",
                "50 scans per month",
                "Basic SBOM format",
                "GitHub Actions CI/CD",
                "OWASP compliance mapping",
                "Community support",
            ],
            "cta": "Get Started",
            "cta_url": "/signup?tier=starter",
            "highlight": False,
        },
        {
            "name": "Professional",
            "price_monthly": 4500,
            "price_yearly": 48000,
            "price_display": "$4,500",
            "period": "per month",
            "description": "For mid-size enterprise security teams",
            "features": [
                "Deep static analysis + custom rules",
                "Dynamic sandbox analysis (Frida/Certus)",
                "MASVS compliance reports",
                "SBOM generation (SPDX/CycloneDX)",
                "10 user seats",
                "200 scans per month",
                "Firmware analysis (limited architectures)",
                "AI vulnerability discovery (basic)",
                "Standard API throughput",
                "GitHub/GitLab/Jenkins CI/CD",
                "SIEM integration (Splunk/Elastic)",
                "SSO/SAML",
                "Slack support",
            ],
            "cta": "Start Free Trial",
            "cta_url": "/signup?tier=professional",
            "highlight": True,
        },
        {
            "name": "Enterprise",
            "price_monthly": 11000,
            "price_yearly": 120000,
            "price_display": "$11,000",
            "period": "per month",
            "description": "For large enterprise security operations",
            "features": [
                "Full TOP1 analysis capabilities",
                "Deep static + custom rules (unlimited)",
                "Dynamic sandbox (unlimited)",
                "Firmware analysis (all architectures)",
                "AI vulnerability discovery (advanced)",
                "Automated deobfuscation/unpacking",
                "25 user seats",
                "1,000 scans per month",
                "High-throughput API",
                "Any CI/CD integration",
                "All major SIEM integrations",
                "Multi-tenant isolation",
                "SSO/SAML + CAC/PIV",
                "SaaS/private cloud deployment",
                "SOC2/ISO27001/PCI compliance",
                "Full audit logs",
                "Slack + quarterly reviews",
                "Annual on-site training",
                "Dedicated TAM",
                "SLA 99.9%",
            ],
            "cta": "Contact Sales",
            "cta_url": "/contact?tier=enterprise",
            "highlight": False,
        },
        {
            "name": "Sovereign",
            "price_monthly": 0,
            "price_yearly": 250000,
            "price_display": "$250,000",
            "period": "per year",
            "description": "For government, defense, and critical infrastructure",
            "features": [
                "Government/defense-grade security analysis",
                "Fully offline deployment (air-gapped)",
                "Unlimited user seats",
                "Unlimited scans",
                "Unlimited API calls",
                "Firmware analysis + custom hardware support",
                "Deep supply chain audit",
                "Compliance reports (STIX/TAXII)",
                "FedRAMP/CC/defense standards",
                "Blockchain-anchored audit logs",
                "Dedicated customer success manager",
                "1h SLA response + phone support",
                "On-site support",
                "Custom training courses",
                "Zero-day research assistance",
                "Custom rule engine",
                "China/EU data sovereignty",
            ],
            "cta": "Contact Sales",
            "cta_url": "/contact?tier=sovereign",
            "highlight": False,
        },
    ]

    COMPARISON_TABLE = [
        {
            "feature": "Scans per month",
            "free": "10",
            "starter": "50",
            "professional": "200",
            "enterprise": "1,000",
            "sovereign": "Unlimited",
        },
        {
            "feature": "User seats",
            "free": "1",
            "starter": "3",
            "professional": "10",
            "enterprise": "25",
            "sovereign": "Unlimited",
        },
        {
            "feature": "File size limit",
            "free": "50MB",
            "starter": "500MB",
            "professional": "2GB",
            "enterprise": "5GB",
            "sovereign": "Unlimited",
        },
        {
            "feature": "Static analysis",
            "free": "Basic",
            "starter": "Basic",
            "professional": "Deep",
            "enterprise": "Deep+",
            "sovereign": "Full",
        },
        {
            "feature": "Dynamic sandbox",
            "free": "—",
            "starter": "—",
            "professional": "✓",
            "enterprise": "Unlimited",
            "sovereign": "Unlimited",
        },
        {
            "feature": "AI vulnerability discovery",
            "free": "—",
            "starter": "—",
            "professional": "Basic",
            "enterprise": "Advanced",
            "sovereign": "Advanced",
        },
        {
            "feature": "Firmware analysis",
            "free": "—",
            "starter": "—",
            "professional": "Limited",
            "enterprise": "Full",
            "sovereign": "Full+",
        },
        {
            "feature": "Custom rules",
            "free": "—",
            "starter": "—",
            "professional": "5",
            "enterprise": "Unlimited",
            "sovereign": "Unlimited",
        },
        {
            "feature": "MASVS compliance",
            "free": "—",
            "starter": "Basic",
            "professional": "✓",
            "enterprise": "✓",
            "sovereign": "✓",
        },
        {
            "feature": "SBOM generation",
            "free": "—",
            "starter": "Basic",
            "professional": "SPDX/CycloneDX",
            "enterprise": "Full",
            "sovereign": "Full",
        },
        {
            "feature": "CI/CD integration",
            "free": "GitHub",
            "starter": "GitHub",
            "professional": "GitHub/GitLab/Jenkins",
            "enterprise": "Any",
            "sovereign": "Any",
        },
        {
            "feature": "SIEM integration",
            "free": "—",
            "starter": "—",
            "professional": "Splunk/Elastic",
            "enterprise": "All major",
            "sovereign": "All major",
        },
        {
            "feature": "SSO/SAML",
            "free": "—",
            "starter": "—",
            "professional": "✓",
            "enterprise": "✓ + CAC/PIV",
            "sovereign": "✓ + CAC/PIV",
        },
        {
            "feature": "Multi-tenant",
            "free": "—",
            "starter": "—",
            "professional": "—",
            "enterprise": "✓",
            "sovereign": "✓",
        },
        {
            "feature": "Deployment",
            "free": "SaaS",
            "starter": "SaaS",
            "professional": "SaaS",
            "enterprise": "SaaS/Private",
            "sovereign": "Air-gapped",
        },
        {
            "feature": "SLA",
            "free": "—",
            "starter": "48h",
            "professional": "8h",
            "enterprise": "4h 99.9%",
            "sovereign": "1h",
        },
        {
            "feature": "Support",
            "free": "Community",
            "starter": "Community",
            "professional": "Priority",
            "enterprise": "Enterprise",
            "sovereign": "Sovereign",
        },
    ]

    @classmethod
    def generate_html(cls) -> str:
        """生成定价页HTML"""
        plans_html = ""
        for plan in cls.PLANS:
            highlight_class = " highlighted" if plan["highlight"] else ""
            features_html = "".join(f"<li>{f}</li>" for f in plan["features"])
            plans_html += f"""
            <div class="plan-card{highlight_class}">
                <h3>{plan["name"]}</h3>
                <div class="price">{plan["price_display"]}<span class="period">/{plan["period"]}</span></div>
                <p class="description">{plan["description"]}</p>
                <ul class="features">{features_html}</ul>
                <a href="{plan["cta_url"]}" class="cta{" cta-primary" if plan["highlight"] else ""}">{plan["cta"]}</a>
            </div>"""

        comparison_rows = ""
        for row in cls.COMPARISON_TABLE:
            comparison_rows += f"<tr><td class='feature-name'>{row['feature']}</td><td>{row['free']}</td><td>{row['starter']}</td><td>{row['professional']}</td><td>{row['enterprise']}</td><td>{row['sovereign']}</td></tr>"

        return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Innora-Sentinel Pricing — AI-Driven Security Analysis Platform</title>
    <meta name="description" content="Innora-Sentinel pricing plans. From free for individual developers to sovereign-grade for government and defense.">
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0d1117; color: #c9d1d9; line-height: 1.6; }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 0 20px; }}
        header {{ padding: 20px 0; border-bottom: 1px solid #30363d; }}
        header h1 {{ color: #58a6ff; font-size: 1.5rem; }}
        .hero {{ text-align: center; padding: 60px 0; }}
        .hero h2 {{ font-size: 2.5rem; color: #f0f6fc; margin-bottom: 16px; }}
        .hero p {{ font-size: 1.2rem; color: #8b949e; max-width: 600px; margin: 0 auto; }}
        .plans {{ display: flex; gap: 20px; flex-wrap: wrap; justify-content: center; padding: 40px 0; }}
        .plan-card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 32px; width: 300px; display: flex; flex-direction: column; }}
        .plan-card.highlighted {{ border-color: #58a6ff; box-shadow: 0 0 20px rgba(88, 166, 255, 0.15); }}
        .plan-card h3 {{ color: #f0f6fc; font-size: 1.3rem; margin-bottom: 8px; }}
        .price {{ font-size: 2.5rem; color: #58a6ff; font-weight: 700; margin: 16px 0; }}
        .price .period {{ font-size: 0.9rem; color: #8b949e; font-weight: 400; }}
        .description {{ color: #8b949e; font-size: 0.9rem; margin-bottom: 20px; min-height: 40px; }}
        .features {{ list-style: none; flex-grow: 1; }}
        .features li {{ padding: 6px 0; font-size: 0.9rem; color: #c9d1d9; }}
        .features li::before {{ content: '✓'; color: #3fb950; margin-right: 8px; }}
        .cta {{ display: block; text-align: center; padding: 12px; border-radius: 6px; text-decoration: none; font-weight: 600; margin-top: 20px; border: 1px solid #30363d; color: #c9d1d9; }}
        .cta-primary {{ background: #58a6ff; color: #0d1117; border-color: #58a6ff; }}
        .comparison {{ padding: 60px 0; }}
        .comparison h2 {{ color: #f0f6fc; text-align: center; margin-bottom: 40px; }}
        .comparison table {{ width: 100%; border-collapse: collapse; }}
        .comparison th, .comparison td {{ border: 1px solid #30363d; padding: 12px; text-align: center; }}
        .comparison th {{ background: #161b22; color: #58a6ff; }}
        .comparison .feature-name {{ text-align: left; color: #c9d1d9; font-weight: 500; }}
        .comparison tr:nth-child(even) {{ background: #161b22; }}
        footer {{ padding: 40px 0; border-top: 1px solid #30363d; text-align: center; color: #8b949e; }}
        @media (max-width: 768px) {{ .plans {{ flex-direction: column; align-items: center; }} }}
    </style>
</head>
<body>
    <header><div class="container"><h1>Innora-Sentinel</h1></div></header>
    <div class="hero"><div class="container"><h2>Simple, transparent pricing</h2><p>From free for individual developers to sovereign-grade for government and defense. AI-driven multi-format security analysis.</p></div></div>
    <div class="container"><div class="plans">{plans_html}</div></div>
    <div class="comparison"><div class="container"><h2>Compare all features</h2><table><tr><th>Feature</th><th>Free</th><th>Starter</th><th>Professional</th><th>Enterprise</th><th>Sovereign</th></tr>{comparison_rows}</table></div></div>
    <footer><div class="container"><p>© {datetime.now(UTC).year} Innora. All rights reserved.</p></div></footer>
</body>
</html>"""

    @classmethod
    def save_html(cls, output_path: str) -> None:
        """保存HTML到文件"""
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        Path(output_path).write_text(cls.generate_html())
        logger.info(f"Pricing page saved to {output_path}")
