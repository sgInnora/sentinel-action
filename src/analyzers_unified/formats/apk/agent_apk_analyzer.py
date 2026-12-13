#!/usr/bin/env python3
"""
APK Agent 驱动分析入口 - 整合 LangGraph Agent 与现有管道
========================================================
将 Agent 框架接入 APK 分析管道，实现 AI 自主分析能力。

使用方式:
    from src.analyzers_unified.formats.apk.agent_apk_analyzer import agent_analyze_apk
    result = await agent_analyze_apk("path/to/apk", task_id="my_task")
"""

import asyncio
import logging
import uuid
from pathlib import Path
from typing import Any, Dict, Optional

from src.analyzers_unified.ai.agentic_workflow.apk_agent_pipeline import APKAgentPipeline
from src.analyzers_unified.ai.multi_llm_engine import MultiLLMEngine
from src.analyzers_unified.formats.apk.analysis_pipeline import (
    PipelineConfig,
    analyze_apk_full,
    quick_scan,
)


logger = logging.getLogger(__name__)


# ==================== Agent 驱动分析 ====================


async def agent_analyze_apk(
    apk_path: str,
    task_id: Optional[str] = None,
    analysis_type: str = "security",
    max_iterations: int = 15,
    use_agent: bool = True,
) -> Dict[str, Any]:
    """
    Agent 驱动的 APK 分析

    Args:
        apk_path: APK 文件路径
        task_id: 任务ID (默认自动生成)
        analysis_type: 分析类型 (security/deep/quick/full)
        max_iterations: 最大迭代次数
        use_agent: 是否使用 Agent 框架

    Returns:
        分析结果
    """
    if not Path(apk_path).exists():
        return {"error": f"APK文件不存在: {apk_path}", "success": False}

    task_id = task_id or str(uuid.uuid4())[:8]

    if use_agent:
        logger.info(f"[{task_id}] 启动 Agent 驱动的 APK 分析: {apk_path}")

        try:
            # 初始化 Agent 管道
            engine = MultiLLMEngine()
            pipeline = APKAgentPipeline(engine=engine, max_iterations=max_iterations)

            # 执行 Agent 分析
            result = await pipeline.run(
                apk_path=apk_path,
                task_id=task_id,
                analysis_type=analysis_type,
            )

            # 基于pipeline真实状态判断 (D2修复: 不硬编码success)
            pipeline_status = result.get("status", "unknown")
            is_success = pipeline_status in ("completed", "success", "finished")
            findings = result.get("findings", [])

            return {
                "success": is_success,
                "task_id": task_id,
                "agent_analysis": {
                    "status": pipeline_status,
                    "findings": findings,
                    "stage_history": result.get("stage_history", []),
                    "iteration": result.get("iteration", 0),
                    "error": result.get("error") if not is_success else None,
                },
            }

        except Exception as e:
            logger.error(f"[{task_id}] Agent 分析失败: {e}", exc_info=True)

            # D3修复: 尝试从pipeline抢救中间状态
            rescued_findings = []
            try:
                state = getattr(pipeline, "last_state", None)
                if state and isinstance(state, dict):
                    rescued_findings = state.get("findings", [])
            except Exception:
                pass

            if rescued_findings:
                logger.warning(f"[{task_id}] 抢救到 {len(rescued_findings)} 条中间发现")
                return {
                    "success": False,
                    "task_id": task_id,
                    "error": str(e),
                    "agent_analysis": {
                        "status": "crashed_but_rescued",
                        "findings": rescued_findings,
                    },
                }

            # 回退到传统分析
            logger.info(f"[{task_id}] 回退到传统分析管道")
            return await _fallback_analysis(apk_path, task_id, analysis_type)
    else:
        return await _fallback_analysis(apk_path, task_id, analysis_type)


async def _fallback_analysis(
    apk_path: str,
    task_id: str,
    analysis_type: str,
) -> Dict[str, Any]:
    """传统管道回退分析"""
    logger.info(f"[{task_id}] 使用传统管道分析")

    if analysis_type == "quick":
        result = quick_scan(apk_path)
    else:
        result = analyze_apk_full(apk_path, deep=(analysis_type == "deep"))

    return {
        "success": True,
        "task_id": task_id,
        "pipeline_analysis": result,
        "analysis_type": "fallback",
    }


# ==================== 混合分析模式 ====================


async def hybrid_analyze_apk(
    apk_path: str,
    task_id: Optional[str] = None,
    strategy: str = "auto",
) -> Dict[str, Any]:
    """
    混合分析: Agent 决策 + 管道执行

    策略:
    - auto: 根据 APK 特征自动选择
    - quick: 快速扫描优先
    - deep: 深度分析优先
    - agent: Agent 驱动优先

    Args:
        apk_path: APK 文件路径
        task_id: 任务ID
        strategy: 分析策略

    Returns:
        分析结果
    """
    task_id = task_id or str(uuid.uuid4())[:8]
    logger.info(f"[{task_id}] 混合分析启动: {apk_path}, 策略: {strategy}")

    # 快速特征提取
    apk_features = _extract_apk_features(apk_path)

    # 根据策略选择
    if strategy == "quick":
        return await agent_analyze_apk(apk_path, task_id, "quick")
    elif strategy == "deep":
        return await agent_analyze_apk(apk_path, task_id, "deep", max_iterations=20)
    elif strategy == "agent":
        return await agent_analyze_apk(apk_path, task_id, "security", max_iterations=25)
    else:  # auto
        # D1修复: 畸形APK强制路由到deep (不降级到quick)
        if apk_features.get("is_malformed"):
            logger.warning(f"[{task_id}] 检测到畸形APK结构，强制使用deep分析")
            return await agent_analyze_apk(apk_path, task_id, "deep", max_iterations=20)

        complexity = _calculate_complexity(apk_features)

        if complexity < 30:
            return await agent_analyze_apk(apk_path, task_id, "quick")
        elif complexity < 70:
            return await agent_analyze_apk(apk_path, task_id, "security")
        else:
            return await agent_analyze_apk(apk_path, task_id, "deep", max_iterations=20)


def _extract_apk_features(apk_path: str) -> Dict[str, Any]:
    """提取 APK 特征用于策略选择

    D1修复: 畸形APK不再被吞掉→路由到quick,
    而是标记is_malformed→强制路由到deep分析。
    文件大小提取放在zipfile之外,确保异常时仍有物理尺寸。
    """
    import zipfile

    features = {
        "file_size": 0,
        "dex_count": 0,
        "lib_count": 0,
        "has_assets": False,
        "has_resources": False,
        "is_malformed": False,
    }

    # 文件大小在try之外获取 (R2 Critic: 原代码放在zipfile块内会丢失)
    try:
        features["file_size"] = Path(apk_path).stat().st_size
    except OSError:
        pass

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            files = zf.namelist()
            features["dex_count"] = len([f for f in files if f.endswith(".dex")])
            features["lib_count"] = len(
                [f for f in files if f.startswith("lib/") and f.endswith(".so")]
            )
            features["has_assets"] = any(f.startswith("assets/") for f in files)
            features["has_resources"] = any(f.startswith("res/") for f in files)
    except (zipfile.BadZipFile, Exception) as e:
        logger.warning(f"特征提取失败(畸形APK?): {e}")
        features["is_malformed"] = True

    return features


def _calculate_complexity(features: Dict[str, Any]) -> int:
    """计算 APK 复杂度评分"""
    score = 0

    # 文件大小 (每10MB +10)
    score += min(features["file_size"] // (10 * 1024 * 1024), 20)

    # DEX 数量
    score += features["dex_count"] * 5

    # 原生库数量
    score += min(features["lib_count"], 10) * 3

    # 资源存在
    if features["has_assets"]:
        score += 10
    if features["has_resources"]:
        score += 5

    return min(score, 100)


# ==================== 便捷函数 ====================


async def analyze_apk_autonomous(
    apk_path: str,
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """
    自主分析入口 - 面向首次遇到的未知 APK

    这是主要入口函数，用于分析未知 APK。
    系统会自动选择最优策略并迭代优化。
    """
    return await hybrid_analyze_apk(apk_path, task_id, strategy="auto")


# ==================== CLI 支持 ====================


def main() -> None:
    """CLI 入口"""
    import argparse
    import json

    parser = argparse.ArgumentParser(description="APK Agent 分析器")
    parser.add_argument("apk_path", help="APK 文件路径")
    parser.add_argument("--task-id", "-t", help="任务ID")
    parser.add_argument(
        "--strategy",
        "-s",
        default="auto",
        choices=["auto", "quick", "deep", "agent"],
        help="分析策略",
    )
    parser.add_argument("--output", "-o", help="输出文件路径")

    args = parser.parse_args()

    # 执行分析
    result = asyncio.run(hybrid_analyze_apk(args.apk_path, args.task_id, args.strategy))

    # 输出
    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        print(f"结果已保存到: {args.output}")
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
