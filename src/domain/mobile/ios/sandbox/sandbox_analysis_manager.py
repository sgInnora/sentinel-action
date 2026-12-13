#!/usr/bin/env python3
"""
iOS沙盒分析管理器

集成沙盒数据分析器和沙盒隔离绕过检测器，提供完整的iOS应用沙盒安全分析功能。

作者: Claude
日期: 2025-05-28
版本: 0.1.0
"""

import datetime
import json
import logging
import os
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .sandbox_bypass_detector import SandboxBypassDetector
from .sandbox_data_analyzer import SandboxDataAnalyzer


# 配置日志
logger = logging.getLogger(__name__)


class SandboxAnalysisManager:
    """
    iOS沙盒分析管理器

    提供集成的沙盒安全分析功能，包括沙盒数据分析和隔离绕过检测。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化沙盒分析管理器

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 初始化组件
        self.data_analyzer = SandboxDataAnalyzer(self.config.get("data_analyzer_config"))
        self.bypass_detector = SandboxBypassDetector(self.config.get("bypass_detector_config"))

        # 初始化临时目录
        self.temp_dir = tempfile.mkdtemp(prefix="sandbox_analysis_manager_")

    def analyze(
        self,
        sandbox_path: str,
        app_bundle_path: str,
        source_code_paths: Optional[List[str]] = None,
        output_path: Optional[str] = None,
    ) -> Dict[str, Any]:
        """
        执行完整的沙盒安全分析

        参数:
            sandbox_path: 沙盒目录路径
            app_bundle_path: 应用包路径
            source_code_paths: 源代码路径列表（如果有）
            output_path: 输出文件路径（如果需要保存结果）

        返回:
            分析结果字典
        """
        logger.info(f"开始沙盒安全分析: {sandbox_path}")

        # 初始化结果
        result = {
            "success": True,
            "timestamp": datetime.datetime.now().isoformat(),
            "sandbox_path": sandbox_path,
            "app_bundle_path": app_bundle_path,
            "data_analysis": {},
            "bypass_detection": {},
            "integrated_findings": [],
            "risk_assessment": {
                "overall_risk_level": "low",
                "data_exposure_risk": "low",
                "bypass_risk": "low",
                "recommendations": [],
            },
        }

        try:
            # 验证路径存在
            if not os.path.exists(sandbox_path):
                logger.error(f"沙盒路径不存在: {sandbox_path}")
                return {"success": False, "error": "沙盒路径不存在"}

            if not os.path.exists(app_bundle_path):
                logger.error(f"应用包路径不存在: {app_bundle_path}")
                return {"success": False, "error": "应用包路径不存在"}

            # 执行沙盒数据分析
            logger.info("执行沙盒数据分析...")
            result["data_analysis"] = self.data_analyzer.analyze_sandbox(sandbox_path)

            # 执行沙盒隔离绕过检测
            logger.info("执行沙盒隔离绕过检测...")
            result["bypass_detection"] = self.bypass_detector.detect_bypass_techniques(
                app_bundle_path, source_code_paths
            )

            # 整合分析结果
            self._integrate_results(result)

            # 评估总体风险
            self._assess_overall_risk(result)

            # 保存结果（如果需要）
            if output_path:
                with open(output_path, "w", encoding="utf-8") as f:
                    json.dump(result, f, indent=2)
                logger.info(f"分析结果已保存到: {output_path}")

            return result

        except Exception as e:
            logger.error(f"沙盒安全分析时出错: {e}")
            import traceback

            logger.error(traceback.format_exc())
            return {"success": False, "error": str(e)}
        finally:
            # 清理临时资源
            self.cleanup()

    def _integrate_results(self, result: Dict[str, Any]) -> None:
        """
        整合分析结果

        参数:
            result: 分析结果字典，将被修改
        """
        integrated_findings = []

        # 整合沙盒数据分析发现
        if result["data_analysis"].get("success"):
            # 添加敏感文件发现
            for file in result["data_analysis"].get("sensitive_files", []):
                if file["sensitivity"] == "high":
                    integrated_findings.append(
                        {
                            "type": "sensitive_file",
                            "severity": "high",
                            "title": "高敏感度文件",
                            "description": f"发现高敏感度文件：{file['path']}，保护级别：{file['protection']}",
                            "recommendation": "确保所有高敏感度文件使用适当的文件保护级别",
                            "evidence": {
                                "path": file["path"],
                                "protection": file["protection"],
                                "reason": file.get("reason", "文件敏感度分析"),
                            },
                            "source": "data_analysis",
                        }
                    )

            # 添加不安全存储发现
            for storage in result["data_analysis"].get("insecure_storage", []):
                integrated_findings.append(
                    {
                        "type": storage["type"],
                        "severity": "high",
                        "title": "不安全的敏感数据存储",
                        "description": storage["description"],
                        "recommendation": storage["recommendation"],
                        "evidence": {"path": storage["path"]},
                        "source": "data_analysis",
                    }
                )

            # 添加安全发现
            for finding in result["data_analysis"].get("security_findings", []):
                integrated_findings.append(
                    {
                        "type": finding["type"],
                        "severity": finding["severity"],
                        "title": finding["title"],
                        "description": finding["description"],
                        "recommendation": finding["recommendation"],
                        "evidence": finding.get("evidence", {}),
                        "source": "data_analysis",
                    }
                )

        # 整合沙盒隔离绕过检测发现
        if result["bypass_detection"].get("success"):
            # 添加二进制分析发现
            for finding in (
                result["bypass_detection"].get("binary_analysis_results", {}).get("findings", [])
            ):
                integrated_findings.append(
                    {
                        "type": finding["technique"],
                        "severity": finding["severity"],
                        "title": finding["name"],
                        "description": finding["description"],
                        "recommendation": finding["recommendation"],
                        "evidence": finding["evidence"],
                        "source": "binary_analysis",
                    }
                )

            # 添加配置分析发现
            for finding in (
                result["bypass_detection"].get("config_analysis_results", {}).get("findings", [])
            ):
                integrated_findings.append(
                    {
                        "type": finding["technique"],
                        "severity": finding["severity"],
                        "title": finding["name"],
                        "description": finding["description"],
                        "recommendation": finding["recommendation"],
                        "evidence": finding["evidence"],
                        "source": "config_analysis",
                    }
                )

            # 添加源代码分析发现
            for finding in (
                result["bypass_detection"]
                .get("source_code_analysis_results", {})
                .get("findings", [])
            ):
                integrated_findings.append(
                    {
                        "type": finding["technique"],
                        "severity": finding["severity"],
                        "title": finding["name"],
                        "description": finding["description"],
                        "recommendation": finding["recommendation"],
                        "evidence": finding["evidence"],
                        "source": "source_code_analysis",
                    }
                )

        # 更新结果
        result["integrated_findings"] = integrated_findings

    def _assess_overall_risk(self, result: Dict[str, Any]) -> None:
        """
        评估总体风险

        参数:
            result: 分析结果字典，将被修改
        """
        risk_assessment = {
            "overall_risk_level": "low",
            "data_exposure_risk": "low",
            "bypass_risk": "low",
            "recommendations": [],
        }

        # 评估数据暴露风险
        if result["data_analysis"].get("success"):
            data_risk = (
                result["data_analysis"].get("risk_assessment", {}).get("overall_risk_level", "low")
            )
            risk_assessment["data_exposure_risk"] = data_risk

        # 评估绕过风险
        if result["bypass_detection"].get("success"):
            bypass_risk = result["bypass_detection"].get("risk_level", "low")
            risk_assessment["bypass_risk"] = bypass_risk

        # 评估总体风险级别
        risk_levels = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}

        data_risk_level = risk_levels.get(risk_assessment["data_exposure_risk"], 0)
        bypass_risk_level = risk_levels.get(risk_assessment["bypass_risk"], 0)

        overall_risk_level = max(data_risk_level, bypass_risk_level)

        for level, value in risk_levels.items():
            if value == overall_risk_level:
                risk_assessment["overall_risk_level"] = level
                break

        # 生成建议
        recommendations = set()

        # 添加数据分析建议
        if result["data_analysis"].get("success"):
            for rec in (
                result["data_analysis"].get("risk_assessment", {}).get("recommendations", [])
            ):
                recommendations.add(rec)

        # 添加绕过检测建议
        if result["bypass_detection"].get("success"):
            for rec in result["bypass_detection"].get("recommendations", []):
                recommendations.add(rec)

        # 添加通用建议
        if risk_assessment["overall_risk_level"] in ["critical", "high"]:
            recommendations.add("执行全面的应用安全评估，重点关注数据存储和沙盒访问")
            recommendations.add("实施最小权限原则，只请求和使用应用功能所必需的权限和访问")
            recommendations.add("对所有敏感数据使用适当的保护机制（如加密和安全存储）")

        risk_assessment["recommendations"] = list(recommendations)

        # 更新结果
        result["risk_assessment"] = risk_assessment

    def cleanup(self) -> None:
        """清理临时资源"""
        try:
            self.data_analyzer.cleanup()
            self.bypass_detector.cleanup()

            import shutil

            if os.path.exists(self.temp_dir):
                shutil.rmtree(self.temp_dir, ignore_errors=True)
        except Exception as e:
            logger.warning(f"清理资源时出错: {e}")


# 使用示例
if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="iOS沙盒安全分析")
    parser.add_argument("sandbox_path", help="沙盒目录路径")
    parser.add_argument("app_bundle_path", help="应用包路径")
    parser.add_argument("--source", nargs="*", help="源代码路径列表")
    parser.add_argument("--output", help="输出文件路径")

    args = parser.parse_args()

    # 配置日志级别
    logging.basicConfig(level=logging.INFO)

    # 创建管理器
    manager = SandboxAnalysisManager()

    # 执行分析
    result = manager.analyze(args.sandbox_path, args.app_bundle_path, args.source, args.output)

    # 如果没有指定输出路径，打印结果摘要
    if not args.output:
        print("\n===== iOS沙盒安全分析摘要 =====")
        print(f"总体风险级别: {result['risk_assessment']['overall_risk_level'].upper()}")
        print(f"数据暴露风险: {result['risk_assessment']['data_exposure_risk'].upper()}")
        print(f"沙盒绕过风险: {result['risk_assessment']['bypass_risk'].upper()}")
        print(f"发现数量: {len(result['integrated_findings'])}")

        if result["integrated_findings"]:
            print("\n主要发现:")
            for i, finding in enumerate(result["integrated_findings"][:5], 1):  # 显示前5个
                print(f"{i}. [{finding['severity'].upper()}] {finding['title']}")
                print(f"   描述: {finding['description']}")
                print(f"   建议: {finding['recommendation']}")
                print()

        if result["risk_assessment"]["recommendations"]:
            print("\n建议:")
            for i, rec in enumerate(
                result["risk_assessment"]["recommendations"][:5], 1
            ):  # 显示前5个
                print(f"{i}. {rec}")
