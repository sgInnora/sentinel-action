#!/usr/bin/env python3
"""
Web3智能合约安全分析命令行工具

提供命令行界面，用于分析智能合约的安全性。

作者: Claude
日期: 2025-04-12
"""

import argparse
import asyncio
import json
import logging
import os
import sys
from datetime import datetime
from typing import Any, Dict, List, Optional, Union

from .adapters.slither_adapter import SlitherAdapter
from .core.contract_parser import UnifiedContractParser
from .models import ContractLanguage, FindingSeverity


# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("web3_security_cli")


class Web3SecurityCLI:
    """Web3智能合约安全分析命令行工具类"""

    def __init__(self) -> None:
        """初始化命令行工具"""
        self.parser = UnifiedContractParser()
        self.adapters = {}

    async def analyze_contract(self, contract_path: str, options: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析智能合约

        Args:
            contract_path: 合约文件路径
            options: 分析选项

        Returns:
            分析结果
        """
        # 解析合约
        language = None
        if options.get("language"):
            try:
                language = ContractLanguage(options["language"])
            except ValueError:
                logger.warning(f"不支持的语言类型: {options['language']}，将自动检测")

        try:
            logger.info(f"正在解析合约: {contract_path}")
            contract_model = self.parser.parse(contract_path, language)
            logger.info(f"解析成功: {contract_model.name} ({contract_model.language.value})")

            # 运行所选分析器
            results = {}
            tools = options.get("tools", ["slither"])

            for tool in tools:
                if tool == "slither":
                    # 初始化Slither适配器
                    if "slither" not in self.adapters:
                        slither_config = options.get("slither_config", {})
                        self.adapters["slither"] = SlitherAdapter(slither_config)

                    # 运行Slither分析
                    logger.info("正在运行Slither分析...")
                    adapter = self.adapters["slither"]
                    result = await adapter.analyze(contract_model, options)
                    results["slither"] = result.to_dict()

                    # 打印分析结果摘要
                    self._print_analysis_summary(result.to_dict())

                # 其他工具可以在这里添加

            # 保存结果
            if options.get("output"):
                self._save_results(results, options["output"])

            return results

        except Exception as e:
            logger.error(f"分析合约出错: {e}")
            import traceback

            logger.debug(traceback.format_exc())
            return {"error": str(e)}

    def _print_analysis_summary(self, result: Dict[str, Any]) -> None:
        """
        打印分析结果摘要

        Args:
            result: 分析结果
        """
        if not result.get("success", False):
            print(f"\n[错误] 分析失败: {result.get('error_message', 'Unknown error')}")
            return

        # 获取发现数量
        findings = result.get("findings", [])

        # 按严重性分组
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for finding in findings:
            severity = finding.get("severity", "info").lower()
            if severity in severity_counts:
                severity_counts[severity] += 1

        # 打印摘要
        print("\n===== 分析结果摘要 =====")
        print(
            f"工具: {result.get('tool_name', 'Unknown')} v{result.get('tool_version', 'Unknown')}"
        )
        print(f"执行时间: {result.get('execution_time', 0):.2f} 秒")
        print(f"发现总数: {len(findings)}")
        print("\n严重性分布:")
        print(f"  严重: {severity_counts['critical']}")
        print(f"  高危: {severity_counts['high']}")
        print(f"  中危: {severity_counts['medium']}")
        print(f"  低危: {severity_counts['low']}")
        print(f"  信息: {severity_counts['info']}")

        # 打印高危及以上发现
        if severity_counts["critical"] > 0 or severity_counts["high"] > 0:
            print("\n严重和高危发现:")
            for finding in findings:
                severity = finding.get("severity", "").lower()
                if severity in ["critical", "high"]:
                    print(f"  - [{severity.upper()}] {finding.get('title', 'Unknown')}")
                    print(
                        f"    位置: {finding.get('location', {}).get('file_path', 'Unknown')}:{finding.get('location', {}).get('start_line', 0)}"
                    )
                    print(f"    描述: {finding.get('description', 'No description')[:100]}...")

        print("\n详细结果请查看输出文件。")

    def _save_results(self, results: Dict[str, Any], output_path: str) -> None:
        """
        保存分析结果

        Args:
            results: 分析结果
            output_path: 输出文件路径
        """
        try:
            # 确保输出目录存在
            output_dir = os.path.dirname(output_path)
            if output_dir:
                os.makedirs(output_dir, exist_ok=True)

            # 保存结果
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(results, f, indent=2, ensure_ascii=False)

            logger.info(f"分析结果已保存至: {output_path}")

        except Exception as e:
            logger.error(f"保存分析结果出错: {e}")


async def main() -> None:
    """主函数"""
    parser = argparse.ArgumentParser(description="Web3智能合约安全分析工具")
    parser.add_argument("contract", help="智能合约文件路径")
    parser.add_argument("--output", "-o", help="输出文件路径")
    parser.add_argument("--language", "-l", choices=["solidity", "vyper"], help="合约语言类型")
    parser.add_argument("--tools", "-t", nargs="+", default=["slither"], help="使用的分析工具")
    parser.add_argument("--verbose", "-v", action="store_true", help="显示详细日志")

    args = parser.parse_args()

    # 设置日志级别
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # 创建CLI工具
    cli = Web3SecurityCLI()

    # 构建选项
    options = {"language": args.language, "tools": args.tools, "output": args.output}

    # 分析合约
    result = await cli.analyze_contract(args.contract, options)

    # 检查是否有错误
    if "error" in result:
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    # 在Windows上需要特殊处理asyncio
    if sys.platform == "win32":
        asyncio.set_event_loop_policy(asyncio.WindowsSelectorEventLoopPolicy())

    asyncio.run(main())
