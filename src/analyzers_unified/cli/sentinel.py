#!/usr/bin/env python3
"""
Sentinel CLI - 命令行接口
========================

Innora-Sentinel 安全分析平台的命令行入口

支持:
- APK/ELF/PE 分析
- SBOM 生成
- 安全报告
- 漏洞扫描

用法:
    sentinel analyze <target>
    sentinel sbom <target>
    sentinel report <target>
    sentinel version
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any


# 添加项目根目录到路径
PROJECT_ROOT = Path(__file__).parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


def cmd_analyze(args: Any) -> int:
    """分析命令"""
    from src.analyzers_unified.core.unified_analyzer import UnifiedAnalyzer

    target = Path(args.target)
    if not target.exists():
        print(f"Error: Target not found: {target}")
        return 1

    analyzer = UnifiedAnalyzer()
    print(f"Analyzing {target}...")

    # 根据类型执行分析
    if target.suffix == ".apk":
        result = analyzer.analyze_apk(str(target), mode=args.mode)
    elif target.suffix == ".elf":
        result = analyzer.analyze_elf(str(target), mode=args.mode)
    else:
        print(f"Error: Unsupported file type: {target.suffix}")
        return 1

    # 输出结果
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"Results saved to {args.output}")
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False))

    return 0


def cmd_sbom(args: Any) -> int:
    """SBOM生成命令"""
    from src.analyzers_unified.reporting.sbom_generator import (
        SBOMFormat,
        SBOMGenerator,
        generate_sbom_from_analysis,
    )

    target = Path(args.target)
    if not target.exists():
        print(f"Error: Target not found: {target}")
        return 1

    # 分析目标
    from src.analyzers_unified.core.unified_analyzer import UnifiedAnalyzer

    analyzer = UnifiedAnalyzer()

    if target.suffix == ".apk":
        analysis_result = analyzer.analyze_apk(str(target), mode="quick")
    else:
        analysis_result = analyzer.analyze_elf(str(target), mode="quick")

    # 生成SBOM
    format_map = {
        "cyclonedx": SBOMFormat.CYCLONEDX,
        "spdx": SBOMFormat.SPDX,
    }
    sbom_format = format_map.get(args.format, SBOMFormat.CYCLONEDX)

    sbom = generate_sbom_from_analysis(
        analysis_result,
        target_type=target.suffix[1:],  # 去掉点号
        output_path=args.output,
        format=sbom_format,
    )

    print(sbom)

    if args.output:
        print(f"SBOM saved to {args.output}")

    return 0


def cmd_report(args: Any) -> int:
    """报告生成命令"""
    from src.analyzers_unified.reporting.security_report_generator import SecurityReportGenerator

    target = Path(args.target)
    if not target.exists():
        print(f"Error: Target not found: {target}")
        return 1

    # 分析目标
    from src.analyzers_unified.core.unified_analyzer import UnifiedAnalyzer

    analyzer = UnifiedAnalyzer()

    if target.suffix == ".apk":
        analysis_result = analyzer.analyze_apk(str(target), mode=args.mode)
    else:
        analysis_result = analyzer.analyze_elf(str(target), mode=args.mode)

    # 生成报告
    report_gen = SecurityReportGenerator()
    report = report_gen.generate(analysis_result, format=args.format)

    output_path = args.output or f"{target.stem}_report.{args.format}"
    Path(output_path).write_text(report, encoding="utf-8")

    print(f"Report saved to {output_path}")
    return 0


def cmd_version(args: Any) -> int:
    """版本信息命令"""
    version_file = PROJECT_ROOT / "VERSION"
    if version_file.exists():
        version = version_file.read_text().strip()
    else:
        version = "0.8.0"

    print(f"Innora-Sentinel {version}")
    print("TOP1 Security Analysis Platform")
    print(f"Python {sys.version.split()[0]}")
    return 0


def main() -> int:
    """主入口"""
    parser = argparse.ArgumentParser(
        prog="sentinel",
        description="Innora-Sentinel - TOP1 Security Analysis Platform",
    )

    subparsers = parser.add_subparsers(dest="command", help="Available commands")

    # analyze命令
    analyze_parser = subparsers.add_parser("analyze", help="Analyze binary files")
    analyze_parser.add_argument("target", help="Target file to analyze")
    analyze_parser.add_argument(
        "--mode",
        choices=["quick", "standard", "deep", "security"],
        default="standard",
        help="Analysis mode",
    )
    analyze_parser.add_argument("-o", "--output", help="Output file")
    analyze_parser.set_defaults(func=cmd_analyze)

    # sbom命令
    sbom_parser = subparsers.add_parser("sbom", help="Generate SBOM")
    sbom_parser.add_argument("target", help="Target file")
    sbom_parser.add_argument(
        "--format",
        choices=["cyclonedx", "spdx"],
        default="cyclonedx",
        help="SBOM format",
    )
    sbom_parser.add_argument("-o", "--output", help="Output file")
    sbom_parser.set_defaults(func=cmd_sbom)

    # report命令
    report_parser = subparsers.add_parser("report", help="Generate security report")
    report_parser.add_argument("target", help="Target file")
    report_parser.add_argument(
        "--mode",
        choices=["quick", "standard", "deep", "security"],
        default="standard",
        help="Analysis mode",
    )
    report_parser.add_argument(
        "--format",
        choices=["markdown", "html", "pdf"],
        default="markdown",
        help="Report format",
    )
    report_parser.add_argument("-o", "--output", help="Output file")
    report_parser.set_defaults(func=cmd_report)

    # version命令
    version_parser = subparsers.add_parser("version", help="Show version")
    version_parser.set_defaults(func=cmd_version)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        return 0

    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
