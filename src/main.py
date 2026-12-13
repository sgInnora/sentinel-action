#!/usr/bin/env python3
"""
Rever-APK 安全分析系统主入口
--------------------------

集成多AI引擎增强的全功能APK安全分析系统
"""

import argparse
import asyncio
import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Optional

from dotenv import load_dotenv


# 加载环境变量
load_dotenv()

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join(os.path.dirname(__file__), "../logs/main.log")),
    ],
)
logger = logging.getLogger(__name__)

# 导入AI增强组件
from src.analyzers_unified.binary.enhanced_binary_analysis_service import (
    EnhancedBinaryAnalysisService,
)
from src.analyzers_unified.binary.verification.enhanced_verification_service import (
    EnhancedVerificationService,
)
from src.analyzers_unified.binary.visualization.ai_enhanced_report_generator import (
    AIEnhancedReportGenerator,
)
from src.analyzers_unified.binary.visualization.ai_enhanced_visualization_engine import (
    AIEnhancedVisualizationEngine,
)
from src.api.services.enhanced_knowledge_service import EnhancedKnowledgeService


async def analyze_apk(
    apk_path: str,
    output_dir: Optional[str] = None,
    use_ai: bool = True,
    ai_engine: Optional[str] = None,
    analysis_type: str = "full",
) -> Dict[str, Any]:
    """
    分析APK文件

    Args:
        apk_path: APK文件路径
        output_dir: 输出目录
        use_ai: 是否使用AI增强功能
        ai_engine: AI引擎名称（openai, anthropic, ollama）
        analysis_type: 分析类型

    Returns:
        Dict[str, Any]: 分析结果
    """
    try:
        # 初始化分析服务
        analysis_service = EnhancedBinaryAnalysisService(use_ai=use_ai, ai_engine=ai_engine)

        # 分析APK
        logger.info(f"开始分析APK: {apk_path}")
        analysis_result = await analysis_service.analyze_binary(apk_path, analysis_type, output_dir)

        # 更新知识库
        knowledge_service = EnhancedKnowledgeService(use_ai=use_ai, ai_engine=ai_engine)
        knowledge_service.update_knowledge(analysis_result)

        return analysis_result
    except Exception as e:
        logger.error(f"分析APK时出错: {e!s}", exc_info=True)
        return {"error": f"分析失败: {e!s}"}


async def generate_report(
    analysis_result: Dict[str, Any],
    output_dir: Optional[str] = None,
    format: str = "markdown",
    use_ai: bool = True,
    ai_engine: Optional[str] = None,
) -> str:
    """
    生成分析报告

    Args:
        analysis_result: 分析结果
        output_dir: 输出目录
        format: 报告格式
        use_ai: 是否使用AI增强功能
        ai_engine: AI引擎名称

    Returns:
        str: 报告文件路径
    """
    try:
        # 初始化报告生成服务
        report_generator = AIEnhancedReportGenerator(use_ai=use_ai, ai_engine=ai_engine)

        # 确定输出目录
        if output_dir is None:
            output_dir = os.path.join(os.path.dirname(__file__), "../reports")

        os.makedirs(output_dir, exist_ok=True)

        # 确定报告文件名
        timestamp = analysis_result.get("timestamp", "unknown")
        apk_name = analysis_result.get("apk_name", "analysis")
        report_filename = f"{apk_name}_{timestamp}_report.{format}"
        report_path = os.path.join(output_dir, report_filename)

        # 生成报告
        logger.info(f"开始生成{format}格式报告")
        report_generator.generate_report(analysis_result, format, report_path)

        logger.info(f"报告已生成: {report_path}")
        return report_path
    except Exception as e:
        logger.error(f"生成报告时出错: {e!s}", exc_info=True)
        return f"报告生成失败: {e!s}"


async def generate_visualizations(
    analysis_result: Dict[str, Any],
    output_dir: Optional[str] = None,
    use_ai: bool = True,
    ai_engine: Optional[str] = None,
) -> Dict[str, str]:
    """
    生成可视化图表

    Args:
        analysis_result: 分析结果
        output_dir: 输出目录
        use_ai: 是否使用AI增强功能
        ai_engine: AI引擎名称

    Returns:
        Dict[str, str]: 生成的图表文件路径
    """
    try:
        # 初始化可视化引擎
        visualization_engine = AIEnhancedVisualizationEngine(use_ai=use_ai, ai_engine=ai_engine)

        # 确定输出目录
        if output_dir is None:
            timestamp = analysis_result.get("timestamp", "unknown")
            apk_name = analysis_result.get("apk_name", "analysis")
            output_dir = os.path.join(
                os.path.dirname(__file__), f"../visualizations/{apk_name}_{timestamp}"
            )

        os.makedirs(output_dir, exist_ok=True)

        # 生成可视化图表
        logger.info("开始生成可视化图表")
        graphs = visualization_engine.generate_graphs(analysis_result, output_dir)

        logger.info(f"已生成 {len(graphs)} 个可视化图表")
        return graphs
    except Exception as e:
        logger.error(f"生成可视化图表时出错: {e!s}", exc_info=True)
        return {"error": f"可视化生成失败: {e!s}"}


async def verify_issues(
    analysis_result: Dict[str, Any],
    apk_path: str,
    output_dir: Optional[str] = None,
    use_ai: bool = True,
    ai_engine: Optional[str] = None,
) -> Dict[str, Dict[str, Any]]:
    """
    验证分析中发现的安全问题

    Args:
        analysis_result: 分析结果
        apk_path: APK文件路径
        output_dir: 输出目录
        use_ai: 是否使用AI增强功能
        ai_engine: AI引擎名称

    Returns:
        Dict[str, Dict[str, Any]]: 验证结果
    """
    try:
        # 初始化验证服务
        verification_service = EnhancedVerificationService(use_ai=use_ai, ai_engine=ai_engine)

        # 提取安全问题
        security_issues = analysis_result.get("security_issues", [])

        if not security_issues:
            logger.warning("没有发现安全问题，无需验证")
            return {}

        # 批量验证安全问题
        logger.info(f"开始验证 {len(security_issues)} 个安全问题")
        verification_results = await verification_service.batch_verify(apk_path, security_issues)

        # 更新分析结果中的验证结果
        analysis_result["verification_results"] = verification_results

        logger.info("安全问题验证完成")
        return verification_results
    except Exception as e:
        logger.error(f"验证安全问题时出错: {e!s}", exc_info=True)
        return {"error": f"验证失败: {e!s}"}


async def main() -> Any:
    """主函数入口点"""
    parser = argparse.ArgumentParser(description="Rever-APK 安全分析系统")
    parser.add_argument("apk_path", help="APK文件路径")
    parser.add_argument("--output", "-o", help="输出目录")
    parser.add_argument("--no-ai", action="store_true", help="禁用AI增强功能")
    parser.add_argument(
        "--ai-engine", choices=["openai", "anthropic", "ollama"], help="选择使用的AI引擎"
    )
    parser.add_argument(
        "--type", choices=["full", "quick", "security"], default="full", help="分析类型"
    )
    parser.add_argument(
        "--format", choices=["markdown", "html", "pdf", "json"], default="markdown", help="报告格式"
    )
    parser.add_argument("--no-verify", action="store_true", help="跳过问题验证")
    parser.add_argument("--no-report", action="store_true", help="跳过报告生成")
    parser.add_argument("--no-viz", action="store_true", help="跳过可视化生成")

    args = parser.parse_args()

    use_ai = not args.no_ai
    ai_engine = args.ai_engine or os.getenv("DEFAULT_AI_ENGINE")

    # 创建输出目录
    output_dir = args.output
    if output_dir is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        apk_name = Path(args.apk_path).stem
        output_dir = os.path.join(os.path.dirname(__file__), f"../output/{apk_name}_{timestamp}")

    os.makedirs(output_dir, exist_ok=True)

    # 分析APK
    analysis_result = await analyze_apk(
        args.apk_path,
        output_dir=output_dir,
        use_ai=use_ai,
        ai_engine=ai_engine,
        analysis_type=args.type,
    )

    # 保存分析结果
    result_path = os.path.join(output_dir, "analysis_result.json")
    with open(result_path, "w", encoding="utf-8") as f:
        json.dump(analysis_result, f, indent=2)

    logger.info(f"分析结果已保存: {result_path}")

    # 验证安全问题
    if not args.no_verify:
        verification_results = await verify_issues(
            analysis_result,
            args.apk_path,
            output_dir=os.path.join(output_dir, "verification"),
            use_ai=use_ai,
            ai_engine=ai_engine,
        )

        # 更新分析结果
        analysis_result["verification_results"] = verification_results

        # 保存更新后的分析结果
        with open(result_path, "w", encoding="utf-8") as f:
            json.dump(analysis_result, f, indent=2)

    # 生成报告
    if not args.no_report:
        report_path = await generate_report(
            analysis_result,
            output_dir=os.path.join(output_dir, "reports"),
            format=args.format,
            use_ai=use_ai,
            ai_engine=ai_engine,
        )
        logger.info(f"报告已生成: {report_path}")

    # 生成可视化
    if not args.no_viz:
        viz_results = await generate_visualizations(
            analysis_result,
            output_dir=os.path.join(output_dir, "visualizations"),
            use_ai=use_ai,
            ai_engine=ai_engine,
        )
        viz_count = len(viz_results) - (1 if "error" in viz_results else 0)
        logger.info(f"已生成 {viz_count} 个可视化图表")

    logger.info(f"分析完成，所有结果已保存至: {output_dir}")
    return analysis_result


if __name__ == "__main__":
    asyncio.run(main())
