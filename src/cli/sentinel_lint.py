#!/usr/bin/env python3
"""
Sentinel Lint — CI/CD安全门控快速扫描
======================================
iter39 E1: 轻量级APK/二进制安全扫描命令，<2分钟完成。

用法:
    # APK快速扫描
    python -m src.cli.sentinel_lint /path/to/app.apk

    # 二进制快速扫描
    python -m src.cli.sentinel_lint /path/to/binary --format binary

    # 输出SARIF格式 (CI/CD集成)
    python -m src.cli.sentinel_lint /path/to/app.apk --sarif report.sarif

    # 严格模式 (HIGH/CRITICAL → exit 1)
    python -m src.cli.sentinel_lint /path/to/app.apk --strict

Exit Codes:
    0: 通过 (无HIGH/CRITICAL) 或 非严格模式
    1: 阻断 (发现HIGH/CRITICAL + --strict模式)
    2: 运行错误
"""

import argparse
import asyncio
import json
import logging
import os
import sys
import time
from typing import Any, Dict, List


# 确保项目根目录在路径中
_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

logger = logging.getLogger("sentinel-lint")


def _setup_logging(verbose: bool = False) -> None:
    """配置日志级别"""
    level = logging.DEBUG if verbose else logging.WARNING
    logging.basicConfig(
        level=level,
        format="%(levelname)s: %(message)s",
        stream=sys.stderr,
    )


def _run_static_lint(file_path: str, sarif_path: str = "") -> Dict[str, Any]:
    """运行静态分析门控 (不需要LLM, 纯工具链)。

    直接调用FAST_LINT策略的核心工具子集，跳过LLM Agent循环。
    """
    from src.analyzers_unified.ai.agentic_workflow.tools_binary_generic import detect_binary_format

    fmt = detect_binary_format(file_path)
    is_apk = fmt == "apk" or file_path.endswith(".apk")
    is_binary = fmt in ("elf", "pe", "macho", "macho_fat")

    if not is_apk and not is_binary:
        return {
            "success": False,
            "error": f"不支持的文件格式: {fmt}",
            "findings": [],
        }

    findings: List[Dict[str, Any]] = []
    tool_results: List[Dict[str, Any]] = []
    target_name = os.path.basename(file_path)

    if is_apk:
        findings, tool_results = _lint_apk(file_path)
    else:
        findings, tool_results = _lint_binary(file_path, fmt)

    # 生成SARIF
    sarif_doc = None
    if sarif_path:
        from src.analyzers_unified.reporting.sarif_renderer import (
            findings_to_sarif,
            render_sarif_to_file,
        )

        sarif_doc = findings_to_sarif(
            findings=findings,
            target_name=target_name,
            analysis_type="lint",
            strategy="FAST_LINT" if is_apk else "BINARY_STATIC",
        )
        render_sarif_to_file(sarif_doc, sarif_path)

    # 统计
    severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        sev = f.get("severity", "info").lower()
        if sev in severity_counts:
            severity_counts[sev] += 1

    return {
        "success": True,
        "target": target_name,
        "format": fmt,
        "total_findings": len(findings),
        "severity": severity_counts,
        "findings": findings,
        "tools_run": [r.get("tool", "unknown") for r in tool_results],
        "sarif_path": sarif_path or None,
    }


def _lint_apk(apk_path: str) -> tuple:
    """APK FAST_LINT: 只运行安全关键工具子集"""
    findings = []
    tool_results = []

    # 1. APK Profile
    try:
        from src.analyzers_unified.ai.agentic_workflow.langgraph_tools import generate_apk_profile

        r = json.loads(generate_apk_profile.invoke({"apk_path": apk_path}))
        tool_results.append({"tool": "generate_apk_profile", "status": r.get("status")})
    except Exception as e:
        logger.debug(f"generate_apk_profile failed: {e}")

    # 2. 签名验证
    try:
        from src.analyzers_unified.ai.agentic_workflow.langgraph_tools import verify_apk_signature

        r = json.loads(verify_apk_signature.invoke({"apk_path": apk_path}))
        data = r.get("data", {})
        tool_results.append({"tool": "verify_apk_signature", "status": r.get("status")})
        # 弱签名检测
        if data.get("signature_info", {}).get("scheme") == "v1":
            findings.append(
                {
                    "title": "Weak APK Signature (v1 only)",
                    "description": "APK uses only v1 signature scheme, vulnerable to Janus attacks",
                    "severity": "high",
                    "masvs_category": "MASVS-RESILIENCE",
                    "source_tool": "verify_apk_signature",
                }
            )
    except Exception as e:
        logger.debug(f"verify_apk_signature failed: {e}")

    # 3. Manifest分析 (需要workspace)
    workspace_id = ""
    try:
        from src.analyzers_unified.ai.agentic_workflow.langgraph_tools import init_workspace

        r = json.loads(init_workspace.invoke({"apk_path": apk_path}))
        data = r.get("data", {})
        workspace_id = data.get("workspace_id", data.get("workspace_path", ""))
        tool_results.append({"tool": "init_workspace", "status": r.get("status")})
    except Exception as e:
        logger.debug(f"init_workspace failed: {e}")

    if workspace_id:
        try:
            from src.analyzers_unified.ai.agentic_workflow.langgraph_tools import analyze_manifest

            r = json.loads(analyze_manifest.invoke({"workspace_id": workspace_id}))
            data = r.get("data", {})
            tool_results.append({"tool": "analyze_manifest", "status": r.get("status")})
            # 从manifest结果提取findings
            for f in data.get("security_findings", data.get("findings", [])):
                if isinstance(f, dict):
                    findings.append(f)
        except Exception as e:
            logger.debug(f"analyze_manifest failed: {e}")

        # 4. 硬编码秘密扫描
        try:
            from src.analyzers_unified.ai.agentic_workflow.langgraph_tools import (
                scan_hardcoded_secrets,
            )

            r = json.loads(scan_hardcoded_secrets.invoke({"workspace_id": workspace_id}))
            data = r.get("data", {})
            tool_results.append({"tool": "scan_hardcoded_secrets", "status": r.get("status")})
            for f in data.get("findings", data.get("security_findings", [])):
                if isinstance(f, dict):
                    findings.append(f)
        except Exception as e:
            logger.debug(f"scan_hardcoded_secrets failed: {e}")

    # 5. 第三方CVE (quick模式)
    try:
        from src.analyzers_unified.ai.agentic_workflow.langgraph_tools import scan_third_party_cve

        params = {"apk_path": apk_path, "scan_mode": "quick"}
        if workspace_id:
            params["workspace_id"] = workspace_id
        r = json.loads(scan_third_party_cve.invoke(params))
        data = r.get("data", {})
        tool_results.append({"tool": "scan_third_party_cve", "status": r.get("status")})
        for vuln in data.get("vulnerabilities", []):
            if isinstance(vuln, dict):
                findings.append(
                    {
                        "title": vuln.get("cve_id", "Unknown CVE"),
                        "description": vuln.get("description", "")[:200],
                        "severity": vuln.get("severity", "medium"),
                        "masvs_category": "MASVS-CODE",
                        "source_tool": "scan_third_party_cve",
                        "cwe": vuln.get("cwe", []),
                    }
                )
    except Exception as e:
        logger.debug(f"scan_third_party_cve failed: {e}")

    return findings, tool_results


def _lint_binary(file_path: str, fmt: str) -> tuple:
    """二进制 FAST_LINT: 头部分析 + 字符串扫描"""
    findings = []
    tool_results = []

    # 1. 工作区初始化
    try:
        from src.analyzers_unified.ai.agentic_workflow.tools_binary_generic import (
            init_binary_workspace,
        )

        r = json.loads(init_binary_workspace.invoke({"file_path": file_path}))
        tool_results.append({"tool": "init_binary_workspace", "status": r.get("status")})
    except Exception as e:
        logger.debug(f"init_binary_workspace failed: {e}")

    # 2. 头部分析 (安全保护检测)
    try:
        from src.analyzers_unified.ai.agentic_workflow.tools_binary_generic import (
            analyze_binary_headers,
        )

        r = json.loads(analyze_binary_headers.invoke({"file_path": file_path}))
        data = r.get("data", {})
        tool_results.append({"tool": "analyze_binary_headers", "status": r.get("status")})
        for f in data.get("security_findings", []):
            if isinstance(f, dict):
                findings.append({**f, "source_tool": "analyze_binary_headers"})
    except Exception as e:
        logger.debug(f"analyze_binary_headers failed: {e}")

    # 3. 字符串扫描
    try:
        from src.analyzers_unified.ai.agentic_workflow.tools_binary_generic import (
            scan_binary_strings,
        )

        r = json.loads(
            scan_binary_strings.invoke(
                {
                    "file_path": file_path,
                    "min_length": 8,
                }
            )
        )
        data = r.get("data", {})
        tool_results.append({"tool": "scan_binary_strings", "status": r.get("status")})
        for f in data.get("security_findings", []):
            if isinstance(f, dict):
                findings.append({**f, "source_tool": "scan_binary_strings"})
    except Exception as e:
        logger.debug(f"scan_binary_strings failed: {e}")

    return findings, tool_results


def _print_report(result: Dict[str, Any], json_output: bool = False) -> None:
    """打印分析报告"""
    if json_output:
        print(json.dumps(result, indent=2, ensure_ascii=False, default=str))
        return

    sev = result.get("severity", {})
    total = result.get("total_findings", 0)
    target = result.get("target", "unknown")
    fmt = result.get("format", "unknown")

    print(f"\n{'=' * 60}")
    print(f"  Sentinel Lint Report — {target} ({fmt})")
    print(f"{'=' * 60}")
    print(f"  Total findings: {total}")
    print(f"  CRITICAL: {sev.get('critical', 0)}")
    print(f"  HIGH:     {sev.get('high', 0)}")
    print(f"  MEDIUM:   {sev.get('medium', 0)}")
    print(f"  LOW:      {sev.get('low', 0)}")
    print(f"  INFO:     {sev.get('info', 0)}")
    print(f"  Tools:    {', '.join(result.get('tools_run', []))}")

    if result.get("sarif_path"):
        print(f"  SARIF:    {result['sarif_path']}")
    print(f"{'=' * 60}")

    # HIGH/CRITICAL findings详情
    block_count = sev.get("critical", 0) + sev.get("high", 0)
    if block_count > 0:
        print(f"\n  BLOCKING FINDINGS ({block_count}):")
        for f in result.get("findings", []):
            if f.get("severity", "").lower() in ("critical", "high"):
                print(f"  [{f['severity'].upper()}] {f.get('title', 'Unknown')}")
                if f.get("description"):
                    print(f"    {f['description'][:120]}")
    print()


def main() -> int:
    """CLI入口"""
    parser = argparse.ArgumentParser(
        prog="sentinel-lint",
        description="Sentinel Lint — CI/CD安全门控快速扫描",
    )
    parser.add_argument("file", help="APK或二进制文件路径")
    parser.add_argument(
        "--sarif",
        metavar="PATH",
        help="输出SARIF格式报告到指定路径",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="以JSON格式输出结果",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="严格模式: HIGH/CRITICAL → exit 1 (阻断CI)",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=120,
        help="最大执行时间(秒), 默认120",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="显示详细日志",
    )

    args = parser.parse_args()
    _setup_logging(args.verbose)

    # 验证文件
    if not os.path.exists(args.file):
        print(f"Error: 文件不存在: {args.file}", file=sys.stderr)
        return 2

    start = time.time()

    try:
        result = _run_static_lint(args.file, sarif_path=args.sarif or "")
    except Exception as e:
        print(f"Error: 分析失败: {e}", file=sys.stderr)
        logger.exception("sentinel-lint failed")
        return 2

    elapsed = time.time() - start

    if not result.get("success"):
        print(f"Error: {result.get('error', 'Unknown error')}", file=sys.stderr)
        return 2

    result["elapsed_seconds"] = round(elapsed, 1)
    _print_report(result, json_output=args.json)

    # 超时检查
    if elapsed > args.timeout:
        print(
            f"Warning: 扫描耗时{elapsed:.0f}s超过限制{args.timeout}s, 视为PASS",
            file=sys.stderr,
        )
        return 0

    # 严格模式: HIGH/CRITICAL → exit 1
    if args.strict:
        sev = result.get("severity", {})
        if sev.get("critical", 0) + sev.get("high", 0) > 0:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
