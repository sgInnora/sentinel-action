#!/usr/bin/env python3
"""
Sentinel CLI — 快速安全扫描命令 (G3 Week 2: Developer Experience)

用法:
    sentinel scan <target> [--mode fast|full|masvs] [--sarif] [--json]
    sentinel quick <target>  # 一行命令快速扫描
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def cmd_scan(args: Any) -> int:
    """执行安全扫描."""
    target = args.target
    mode = getattr(args, "mode", "fast")
    output_json = getattr(args, "json", False)
    output_sarif = getattr(args, "sarif", False)

    path = Path(target)
    if not path.exists():
        print(f"❌ 目标不存在: {target}", file=sys.stderr)
        return 1

    # 导入扫描引擎
    try:
        from src.analyzers_unified.rules_ir.apkdeeplens_asset import scan_manifest_rules
    except ImportError:
        print("❌ 无法导入扫描引擎 (请确保在项目目录内运行)", file=sys.stderr)
        return 1

    # 扫描
    findings = []
    if path.is_file():
        # c147: fails-closed——APK/zip 等二进制不能 read_text 乱码后静默
        # 输出 LOW（误导性）；明确报错引导正确模式
        if path.suffix.lower() in (".apk", ".zip", ".jar", ".so", ".dex", ".bin", ".img", ".ipa"):
            print(
                f"❌ fast 模式不支持二进制格式 {path.suffix}（read_text 会产生"
                f"误导性 LOW 结果）。请用完整安装后的 full 模式："
                f"sentinel-scan scan {target} --mode full",
                file=sys.stderr,
            )
            return 1
        content = path.read_text(errors="ignore")
        findings = scan_manifest_rules(content)
    elif path.is_dir():
        for f in path.rglob("*"):
            if f.suffix in (".xml", ".java", ".kt", ".smali", ".py", ".js"):
                try:
                    content = f.read_text(errors="ignore")
                    file_findings = scan_manifest_rules(content)
                    for fd in file_findings:
                        fd["file"] = str(f)
                    findings.extend(file_findings)
                except Exception:
                    continue
                if len(findings) > 500:
                    break

    # 生成摘要
    try:
        from src.analyzers_unified.reporting.executive_report import generate_executive_summary

        summary = generate_executive_summary(findings)
    except ImportError:
        # 简化摘要
        critical = sum(1 for f in findings if f.get("severity") == "HIGH")
        summary = type(
            "S",
            (),
            {
                "total_findings": len(findings),
                "critical_count": critical,
                "high_count": critical,
                "risk_score": critical * 25,
                "risk_level": "HIGH" if critical > 0 else "LOW",
                "compliance_status": "FAIL" if critical > 0 else "PASS",
            },
        )()

    # 输出
    if output_json:
        print(
            json.dumps(
                {
                    "target": target,
                    "mode": mode,
                    "findings": findings,
                    "summary": {
                        "total": summary.total_findings,
                        "critical": summary.critical_count,
                        "risk_level": summary.risk_level,
                    },
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print("╔════════════════════════════════════════╗")
        print("║  Sentinel Security Scan                ║")
        print("╚════════════════════════════════════════╝")
        print(f"  目标: {target}")
        print(f"  模式: {mode}")
        print("  ─────────────────────────────────────")
        print(f"  发现: {summary.total_findings} 项")
        print(f"  Critical: {summary.critical_count}")
        print(f"  风险等级: {summary.risk_level}")
        print(f"  合规状态: {summary.compliance_status}")
        print("  ─────────────────────────────────────")

        if findings:
            print("\n  Top 发现:")
            for f in findings[:5]:
                severity = f.get("severity", "LOW")
                icon = "🔴" if severity == "HIGH" else "🟡" if severity == "MEDIUM" else "🟢"
                desc = f.get("description", "?")[:50]
                print(f"    {icon} [{severity}] {desc}")

        print("\n  ✅ 扫描完成")

    # SARIF 输出
    if output_sarif:
        sarif_path = Path(target).with_suffix(".sarif")
        sarif = {
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {"driver": {"name": "Sentinel", "version": "0.8.0"}},
                    "results": [
                        {
                            "ruleId": f.get("rule_id", "unknown"),
                            "level": "error" if f.get("severity") == "HIGH" else "warning",
                            "message": {"text": f.get("description", "")},
                        }
                        for f in findings
                    ],
                }
            ],
        }
        sarif_path.write_text(json.dumps(sarif, indent=2))
        print(f"\n  📄 SARIF: {sarif_path}")

    return 0


def main() -> int:
    """CLI 入口."""
    parser = argparse.ArgumentParser(
        prog="sentinel-scan",
        description="Sentinel 快速安全扫描",
    )
    subparsers = parser.add_subparsers(dest="command")

    # scan 命令
    scan_parser = subparsers.add_parser("scan", help="执行安全扫描")
    scan_parser.add_argument("target", help="目标文件或目录")
    scan_parser.add_argument("--mode", default="fast", choices=["fast", "full", "masvs"])
    scan_parser.add_argument("--sarif", action="store_true", help="输出 SARIF")
    scan_parser.add_argument("--json", action="store_true", help="JSON 输出")
    scan_parser.set_defaults(func=cmd_scan)

    args = parser.parse_args()
    if hasattr(args, "func"):
        return args.func(args)
    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
