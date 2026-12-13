"""G3 Week 1: Report Quality MVP — 执行摘要 + 修复建议 + 交互式 HTML

增强现有 reporting/ 模块:
1. ExecutiveSummary — 决策者可读 (风险评分 + 合规状态 + Top 发现)
2. FixRecommendation — 可操作修复建议 (按严重度)
3. InteractiveHTML — 交互式报告 (图表 + 过滤 + 展开)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class ExecutiveSummary:
    """执行摘要 — 决策者可读"""

    total_findings: int = 0
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    low_count: int = 0
    risk_score: float = 0.0  # 0-100
    risk_level: str = "LOW"  # LOW/MEDIUM/HIGH/CRITICAL
    compliance_status: str = "UNKNOWN"  # PASS/FAIL/PARTIAL
    scan_duration: float = 0.0
    tools_executed: int = 0
    top_findings: List[Dict[str, Any]] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)

    def calculate_risk_score(self) -> float:
        """计算风险评分 (0-100)."""
        # 权重: critical=25, high=10, medium=3, low=1
        score = (
            self.critical_count * 25
            + self.high_count * 10
            + self.medium_count * 3
            + self.low_count * 1
        )
        self.risk_score = min(100.0, float(score))
        if self.risk_score >= 75:
            self.risk_level = "CRITICAL"
        elif self.risk_score >= 50:
            self.risk_level = "HIGH"
        elif self.risk_score >= 25:
            self.risk_level = "MEDIUM"
        else:
            self.risk_level = "LOW"
        return self.risk_score

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_findings": self.total_findings,
            "severity": {
                "critical": self.critical_count,
                "high": self.high_count,
                "medium": self.medium_count,
                "low": self.low_count,
            },
            "risk_score": round(self.risk_score, 1),
            "risk_level": self.risk_level,
            "compliance_status": self.compliance_status,
            "scan_duration_s": round(self.scan_duration, 1),
            "tools_executed": self.tools_executed,
            "top_findings": self.top_findings[:5],
            "recommendations": self.recommendations,
        }


# 修复建议模板 (按 CWE)
FIX_TEMPLATES = {
    "CWE-798": "移除硬编码凭据, 使用环境变量或密钥管理服务 (如 AWS Secrets Manager)",
    "CWE-295": "实施正确的证书验证, 禁用 trust-all 证书管理器",
    "CWE-926": "为导出组件添加 android:permission 或设置 android:exported=false",
    "CWE-489": "在发布构建中设置 android:debuggable=false",
    "CWE-319": "禁用明文流量, 使用 HTTPS (android:usesCleartextTraffic=false)",
    "CWE-532": "移除敏感信息的日志输出, 使用 ProGuard/R8 移除 Log 调用",
    "CWE-749": "限制 addJavascriptInterface 仅暴露必要方法, 使用 @JavascriptInterface",
    "CWE-530": "设置 android:allowBackup=false 或加密备份数据",
    "CWE-120": "使用 strncpy/snprintf 替代 strcpy/sprintf, 添加边界检查",
    "CWE-190": "添加整数溢出检查, 使用安全算术库",
    "CWE-476": "malloc 后添加 NULL 检查",
    "CWE-415": "使用 use-after-free 检测工具, 确保 free 后置 NULL",
    "CWE-327": "使用 AES-256-GCM 替代 DES/MD5, 使用 crypto 库的标准实现",
    "CWE-338": "安全场景使用 secrets模块 或 Crypto.getRandom, 禁用 random.random",
}


def get_fix_recommendation(cwe: str) -> str:
    """获取 CWE 对应的修复建议."""
    return FIX_TEMPLATES.get(cwe, f"参考 OWASP 修复指南: {cwe}")


def generate_executive_summary(
    findings: List[Dict[str, Any]], scan_duration: float = 0.0, tools_executed: int = 0
) -> ExecutiveSummary:
    """从 findings 生成执行摘要."""
    summary = ExecutiveSummary(
        scan_duration=scan_duration,
        tools_executed=tools_executed,
    )

    for f in findings:
        summary.total_findings += 1
        severity = f.get("severity", "LOW").upper()
        if severity == "CRITICAL" or severity == "HIGH":
            if severity == "CRITICAL":
                summary.critical_count += 1
            else:
                summary.high_count += 1
        elif severity == "MEDIUM":
            summary.medium_count += 1
        else:
            summary.low_count += 1

    # Top findings (按严重度排序)
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    sorted_findings = sorted(
        findings, key=lambda f: severity_order.get(f.get("severity", "LOW").upper(), 4)
    )
    summary.top_findings = [
        {
            "title": f.get("description", f.get("rule_id", "Unknown"))[:60],
            "severity": f.get("severity", "LOW").upper(),
            "cwe": f.get("cwe", ""),
            "fix": get_fix_recommendation(f.get("cwe", "")),
        }
        for f in sorted_findings[:5]
    ]

    # 总体建议
    if summary.critical_count > 0:
        summary.recommendations.append(f"立即修复 {summary.critical_count} 个 CRITICAL 级别问题")
    if summary.high_count > 0:
        summary.recommendations.append(f"优先处理 {summary.high_count} 个 HIGH 级别问题")
    if summary.medium_count > 5:
        summary.recommendations.append("批量处理 MEDIUM 级别问题 (建议使用自动化修复)")
    if not summary.recommendations:
        summary.recommendations.append("未发现严重问题, 建议持续监控")

    # 合规状态
    if summary.critical_count > 0:
        summary.compliance_status = "FAIL"
    elif summary.high_count > 0:
        summary.compliance_status = "PARTIAL"
    else:
        summary.compliance_status = "PASS"

    summary.calculate_risk_score()
    return summary


def generate_interactive_html(
    summary: ExecutiveSummary,
    findings: List[Dict[str, Any]],
    title: str = "Sentinel Security Report",
) -> str:
    """生成交互式 HTML 报告."""
    # 严重度分布 (用于图表)
    severity_data = {
        "Critical": summary.critical_count,
        "High": summary.high_count,
        "Medium": summary.medium_count,
        "Low": summary.low_count,
    }

    # 风险颜色
    risk_colors = {
        "CRITICAL": "#ff4444",
        "HIGH": "#ff8800",
        "MEDIUM": "#ffcc00",
        "LOW": "#88cc88",
    }
    risk_color = risk_colors.get(summary.risk_level, "#88cc88")

    # Findings 表格行
    table_rows = ""
    for i, f in enumerate(findings[:50]):  # 最多 50 行
        severity = f.get("severity", "LOW").upper()
        color = risk_colors.get(severity, "#888")
        cwe = f.get("cwe", "")
        fix = get_fix_recommendation(cwe) if cwe else "N/A"
        desc = f.get("description", f.get("rule_id", "Unknown"))[:80]
        table_rows += f"""
        <tr class="finding-row" data-severity="{severity.lower()}">
            <td><span class="badge" style="background:{color}">{severity}</span></td>
            <td>{desc}</td>
            <td>{cwe}</td>
            <td class="fix-cell" style="display:none">{fix}</td>
            <td><button onclick="toggleFix({i})" class="fix-btn">修复建议</button></td>
        </tr>"""

    # 建议
    rec_html = "".join(f"<li>{r}</li>" for r in summary.recommendations)

    return f"""<!DOCTYPE html>
<html>
<head>
<title>{title}</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
       background: #0d1117; color: #e6edf3; padding: 2rem; }}
.container {{ max-width: 1200px; margin: 0 auto; }}
h1 {{ color: #58a6ff; margin-bottom: 1rem; }}
.card {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px;
        padding: 1.5rem; margin-bottom: 1.5rem; }}
.grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 1rem; margin-bottom: 1.5rem; }}
.stat {{ text-align: center; padding: 1rem; }}
.stat-value {{ font-size: 2.5rem; font-weight: bold; }}
.stat-label {{ color: #8b949e; font-size: 0.9rem; }}
.badge {{ padding: 2px 8px; border-radius: 4px; color: white; font-size: 0.8rem;
         font-weight: bold; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 1rem; }}
th, td {{ padding: 8px 12px; text-align: left; border-bottom: 1px solid #30363d; }}
th {{ background: #21262d; color: #58a6ff; }}
.filter-btn {{ padding: 4px 12px; margin: 0 4px 8px 0; border: 1px solid #30363d;
              background: #21262d; color: #e6edf3; border-radius: 4px; cursor: pointer; }}
.filter-btn.active {{ background: #58a6ff; color: #0d1117; }}
.fix-btn {{ padding: 2px 8px; background: #238636; color: white; border: none;
           border-radius: 4px; cursor: pointer; font-size: 0.8rem; }}
.recommendations {{ color: #e6edf3; }}
.recommendations li {{ margin: 0.5rem 0; }}
</style>
</head>
<body>
<div class="container">
<h1>🛡️ {title}</h1>

<div class="card">
<h2>📊 执行摘要</h2>
<div class="grid">
    <div class="stat">
        <div class="stat-value" style="color:{risk_color}">{summary.risk_score:.0f}</div>
        <div class="stat-label">风险评分</div>
    </div>
    <div class="stat">
        <div class="stat-value" style="color:{risk_color}">{summary.risk_level}</div>
        <div class="stat-label">风险等级</div>
    </div>
    <div class="stat">
        <div class="stat-value">{summary.total_findings}</div>
        <div class="stat-label">总发现</div>
    </div>
    <div class="stat">
        <div class="stat-value" style="color:#ff4444">{summary.critical_count}</div>
        <div class="stat-label">Critical</div>
    </div>
    <div class="stat">
        <div class="stat-value" style="color:#ff8800">{summary.high_count}</div>
        <div class="stat-label">High</div>
    </div>
    <div class="stat">
        <div class="stat-value">{summary.compliance_status}</div>
        <div class="stat-label">合规状态</div>
    </div>
</div>
<h3>💡 建议</h3>
<ul class="recommendations">{rec_html}</ul>
</div>

<div class="card">
<h2>🔍 发现详情 ({summary.total_findings} 项)</h2>
<div>
<button class="filter-btn active" onclick="filterFindings('all')">全部</button>
<button class="filter-btn" onclick="filterFindings('critical')">Critical</button>
<button class="filter-btn" onclick="filterFindings('high')">High</button>
<button class="filter-btn" onclick="filterFindings('medium')">Medium</button>
<button class="filter-btn" onclick="filterFindings('low')">Low</button>
</div>
<table>
<tr><th>严重度</th><th>描述</th><th>CWE</th><th>修复建议</th><th></th></tr>
{table_rows}
</table>
</div>

<div class="card">
<p style="color:#8b949e;font-size:0.9rem">
扫描耗时: {summary.scan_duration:.1f}s | 工具执行: {summary.tools_executed} |
Sentinel v0.8.0 | {summary.compliance_status}
</p>
</div>
</div>

<script>
function filterFindings(severity) {{
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    event.target.classList.add('active');
    document.querySelectorAll('.finding-row').forEach(row => {{
        if (severity === 'all' || row.dataset.severity === severity) {{
            row.style.display = '';
        }} else {{
            row.style.display = 'none';
        }}
    }});
}}

function toggleFix(index) {{
    const rows = document.querySelectorAll('.finding-row');
    const row = rows[index];
    if (row) {{
        const fixCell = row.querySelector('.fix-cell');
        if (fixCell) {{
            fixCell.style.display = fixCell.style.display === 'none' ? '' : 'none';
        }}
    }}
}}
</script>
</body>
</html>"""


__all__ = [
    "ExecutiveSummary",
    "FIX_TEMPLATES",
    "get_fix_recommendation",
    "generate_executive_summary",
    "generate_interactive_html",
]
