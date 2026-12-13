"""
sentinel-verify CLI - Multi-LLM 交叉验证命令行
================================================

使用方式:
    sentinel-verify --report report.md --models 3
    sentinel-verify --findings findings.json --consensus 0.67
    sentinel-verify --report report.md --output verified_report.md
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
from typing import Any, Dict, List

from .context import PipelineConfig, PipelineContext, VulnerabilityInfo


try:
    from ..ai.multi_llm_engine import AnalysisTier, BinaryTarget, MultiLLMEngine

    HAS_MULTI_LLM = True
except ImportError:
    MultiLLMEngine = None
    HAS_MULTI_LLM = False

try:
    from ..ai.model_voter import ModelVoter

    HAS_MODEL_VOTER = True
except ImportError:
    ModelVoter = None
    HAS_MODEL_VOTER = False


def create_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-verify",
        description="Multi-LLM cross-validation for security findings",
    )
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--report", help="Markdown report to validate")
    group.add_argument("--findings", help="JSON findings file to validate")

    parser.add_argument("--models", type=int, default=3, help="Number of LLM models (default: 3)")
    parser.add_argument(
        "--consensus", type=float, default=0.67, help="Consensus threshold (default: 0.67)"
    )
    parser.add_argument("--output", "-o", help="Output file for verified report")
    parser.add_argument(
        "--tier", choices=["screening", "standard", "deep", "expert"], default="standard"
    )
    parser.add_argument("-v", "--verbose", action="store_true")

    return parser


async def run_verification(args: argparse.Namespace) -> int:
    """执行验证流程。"""

    if not HAS_MULTI_LLM and not HAS_MODEL_VOTER:
        print("Error: No LLM validation engine available", file=sys.stderr)
        print("Install required packages or configure AI backends", file=sys.stderr)
        return 1

    # 加载 findings
    if args.report:
        findings_text = _load_report(args.report)
        if not findings_text:
            return 1
    else:
        findings_text = _load_findings_json(args.findings)
        if not findings_text:
            return 1

    print("Innora-Sentinel Multi-LLM Verification")
    print(f"Models: {args.models}, Consensus: {args.consensus:.0%}")
    print(f"Tier: {args.tier}")
    print()

    if HAS_MULTI_LLM:
        result = await _verify_with_engine(findings_text, args)
    else:
        result = _verify_with_voter(findings_text, args)

    if result:
        _print_verification_result(result)
        if args.output:
            _save_result(result, args.output)
            print(f"\nVerification saved to: {args.output}")

    return 0


async def _verify_with_engine(findings_text: str, args: argparse.Namespace) -> Dict[str, Any]:
    """使用 MultiLLMEngine 验证。"""
    try:
        engine = MultiLLMEngine()
        tier = AnalysisTier(args.tier)

        result = await engine.analyze(
            task_description=f"Validate these security findings. For each finding, assess:\n"
            f"1. Is the vulnerability real or theoretical?\n"
            f"2. Is the severity rating accurate?\n"
            f"3. What evidence supports/contradicts it?\n\n"
            f"Findings:\n{findings_text}",
            target_type=BinaryTarget.GENERIC,
            tier=tier,
        )

        if result:
            return result.to_dict()
    except Exception as e:
        logging.exception(f"Multi-LLM verification failed: {e}")
    return {}


def _verify_with_voter(findings_text: str, args: argparse.Namespace) -> Dict[str, Any]:
    """使用 ModelVoter 验证。"""
    try:
        voter = ModelVoter()
        return voter.vote_on_text(findings_text)
    except Exception as e:
        logging.exception(f"Model voter failed: {e}")
    return {}


def _load_report(path: str) -> str:
    """加载 Markdown 报告。"""
    if not os.path.exists(path):
        print(f"Error: Report not found: {path}", file=sys.stderr)
        return ""
    with open(path, encoding="utf-8") as f:
        return f.read()


def _load_findings_json(path: str) -> str:
    """加载 JSON findings。"""
    if not os.path.exists(path):
        print(f"Error: Findings file not found: {path}", file=sys.stderr)
        return ""
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, list):
        lines = []
        for i, finding in enumerate(data, 1):
            lines.append(
                f"{i}. [{finding.get('severity', 'N/A')}] {finding.get('title', 'Unknown')}"
            )
            if finding.get("description"):
                lines.append(f"   {finding['description']}")
        return "\n".join(lines)
    return json.dumps(data, indent=2)


def _print_verification_result(result: Dict[str, Any]) -> None:
    """打印验证结果。"""
    print("=" * 60)
    print("VERIFICATION RESULTS")
    print("=" * 60)

    print(f"Overall confidence: {result.get('overall_confidence', 0):.0%}")
    print(f"Models used: {result.get('total_models_used', 0)}")
    print(f"LLM calls: {result.get('total_llm_calls', 0)}")
    print()

    agreement = result.get("agreement_summary", {})
    if agreement:
        print("Agreement Summary:")
        for key, value in agreement.items():
            print(f"  {key}: {value:.0%}")
        print()

    findings = result.get("merged_findings", [])
    if findings:
        print(f"Validated Findings ({len(findings)}):")
        for i, f in enumerate(findings, 1):
            conf = f.get("confidence", 0)
            status = "CONFIRMED" if conf >= 0.7 else "DISPUTED" if conf < 0.4 else "PLAUSIBLE"
            print(f"  {i}. [{status}] {f.get('title', 'Unknown')} (confidence: {conf:.0%})")


def _save_result(result: Dict[str, Any], output_path: str) -> None:
    """保存验证结果。"""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2, ensure_ascii=False)


def main() -> None:
    parser = create_parser()
    args = parser.parse_args()
    if args.verbose:
        logging.basicConfig(level=logging.DEBUG)

    exit_code = asyncio.run(run_verification(args))
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
