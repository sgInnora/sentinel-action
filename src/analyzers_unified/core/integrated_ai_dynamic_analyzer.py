#!/usr/bin/env python3

"""
集成AI与动态调试分析工具

该工具整合了动态调试和AI分析功能，
提供全面的二进制安全评估和漏洞检测能力。

作者: Innora-Sentinel 团队
"""

import asyncio
import json
import logging
import os
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


# 设置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("integrated_ai_dynamic_analyzer")

# 导入分析模块 (graceful fallback — 不阻塞整个进程)
try:
    from src.modules.autogdb.ai_analyzer import AIAnalyzer
    from src.modules.autogdb.autogdb_engine import AutoGDBEngine
except ImportError:
    AutoGDBEngine = None  # type: ignore[assignment,misc]
    AIAnalyzer = None  # type: ignore[assignment,misc]


class IntegratedAIDynamicAnalyzer:
    """集成AI与动态调试分析器，提供深入的二进制分析"""

    def __init__(self, binary_path: str, options: Dict[str, Any] = None) -> None:
        """初始化分析器

        Args:
            binary_path: 二进制文件路径
            options: 分析选项
        """
        self.binary_path = binary_path
        self.options = options or {}
        self.output_dir = self.options.get("output_dir", "ai_dynamic_analysis_results")
        self.temp_dir = tempfile.mkdtemp(prefix="ai_dynamic_analysis_")
        self.enable_memory = self.options.get("enable_memory", True)
        self.enable_behavior = self.options.get("enable_behavior", True)
        self.analysis_results = {}

        # 创建输出目录
        Path(self.output_dir).mkdir(parents=True, exist_ok=True)
        logger.info(f"分析结果将保存到: {self.output_dir}")
        logger.info(f"临时文件存放于: {self.temp_dir}")

    async def analyze(self) -> Dict[str, Any]:
        """执行完整的AI增强动态分析

        Returns:
            分析结果
        """
        start_time = time.time()
        analysis_id = f"analysis_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

        try:
            # 检查文件存在
            if not os.path.exists(self.binary_path):
                return {"error": f"文件不存在: {self.binary_path}"}

            logger.info(f"开始分析二进制文件: {self.binary_path}")

            # 收集基本文件信息
            file_info = {
                "path": self.binary_path,
                "name": os.path.basename(self.binary_path),
                "size": os.path.getsize(self.binary_path),
                "modification_time": datetime.fromtimestamp(
                    os.path.getmtime(self.binary_path)
                ).isoformat(),
                "analysis_id": analysis_id,
                "analysis_time": datetime.now().isoformat(),
            }

            # 创建AutoGDB引擎
            logger.info("初始化AutoGDB引擎...")
            autogdb = AutoGDBEngine(
                config={
                    "enable_ai_analysis": True,  # 启用AI分析
                    "api_timeout": 30,
                    "debug": False,
                }
            )

            # 执行基本的二进制分析
            logger.info("执行基本二进制分析...")
            binary_result = await autogdb.analyze_binary(
                binary_path=self.binary_path,
                options={
                    "command_timeout": 60,
                    "init_commands": ["set disassembly-flavor intel", "set print asm-demangle on"],
                    "ai_provider": "openai",
                    "ai_model": "gpt-4-turbo",
                    "ai_temperature": 0.0,
                    "use_ai_cache": True,
                },
            )

            # 存储结果
            results = {"file_info": file_info, "binary_analysis": binary_result}

            # 如果启用了内存分析
            if self.enable_memory:
                logger.info("执行内存分析...")
                memory_result = await autogdb.analyze_memory(
                    binary_path=self.binary_path,
                    options={
                        "scan_heap": True,
                        "scan_stack": True,
                        "pattern_search": True,
                        "analyze_allocations": True,
                        "security_check": True,
                        "timeout": 120,
                        "ai_provider": "openai",
                        "ai_model": "gpt-4-turbo",
                        "ai_temperature": 0.0,
                        "use_ai_cache": True,
                    },
                )

                # 添加内存分析结果
                results["memory_analysis"] = memory_result

            # 如果启用了行为分析
            if self.enable_behavior:
                logger.info("执行行为分析...")
                behavior_result = await autogdb.analyze_behavior(
                    binary_path=self.binary_path,
                    function_patterns=[
                        "main",
                        "strcpy",
                        "memcpy",
                        "malloc",
                        "free",
                        "read",
                        "write",
                    ],
                    trace_syscalls=True,
                    args=[],
                    env={},
                    execution_timeout=60,
                )

                # 添加行为分析结果
                results["behavior_analysis"] = behavior_result

            # 关闭AutoGDB引擎
            await autogdb.close()

            # 添加性能信息
            results["performance"] = {"total_time_ms": int((time.time() - start_time) * 1000)}

            # 整体风险评估
            risk_level = "UNKNOWN"
            if "ai_analysis" in binary_result:
                risk_level = binary_result["ai_analysis"].get("risk_level", "UNKNOWN")
            results["risk_level"] = risk_level

            # 保存结果
            result_file = os.path.join(
                self.output_dir, f"{os.path.basename(self.binary_path)}_analysis_{analysis_id}.json"
            )
            with open(result_file, "w", encoding="utf-8") as f:
                json.dump(results, f, ensure_ascii=False, indent=2)

            logger.info(f"分析完成，用时: {results['performance']['total_time_ms']}ms")
            logger.info(f"分析结果已保存到: {result_file}")

            # 生成HTML报告
            report_file = self.generate_html_report(results)
            logger.info(f"HTML报告已生成: {report_file}")

            return results

        except Exception as e:
            logger.error(f"分析过程中出错: {e}")
            return {
                "error": str(e),
                "error_type": "analysis_failure",
                "analysis_id": analysis_id,
                "file_path": self.binary_path,
            }

    def generate_html_report(self, result: Dict[str, Any]) -> str:
        """生成HTML格式报告

        Args:
            result: 分析结果

        Returns:
            HTML报告文件路径
        """
        file_name = os.path.basename(self.binary_path)
        analysis_id = result.get("file_info", {}).get("analysis_id", "unknown")
        report_file = os.path.join(self.output_dir, f"{file_name}_report_{analysis_id}.html")

        # 提取关键信息
        file_info = result.get("file_info", {})
        binary_analysis = result.get("binary_analysis", {})
        memory_analysis = result.get("memory_analysis", {})
        behavior_analysis = result.get("behavior_analysis", {})
        risk_level = result.get("risk_level", "UNKNOWN")

        # 提取AI分析结果
        ai_analysis = binary_analysis.get("ai_analysis", {})

        # 风险级别对应的颜色
        risk_colors = {
            "CRITICAL": "#ff0000",
            "HIGH": "#ff6600",
            "MEDIUM": "#ffcc00",
            "LOW": "#00cc00",
            "UNKNOWN": "#808080",
        }

        # 构建HTML内容
        html_content = f"""
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <title>AI增强动态分析报告 - {file_name}</title>
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    line-height: 1.6;
                    margin: 0;
                    padding: 20px;
                    color: #333;
                }}
                .container {{
                    max-width: 1200px;
                    margin: 0 auto;
                }}
                h1, h2, h3, h4 {{
                    color: #444;
                }}
                .header {{
                    border-bottom: 2px solid #ddd;
                    padding-bottom: 10px;
                    margin-bottom: 20px;
                }}
                .risk-badge {{
                    display: inline-block;
                    padding: 5px 10px;
                    border-radius: 4px;
                    font-weight: bold;
                    color: white;
                    background-color: {risk_colors.get(risk_level, "#808080")};
                }}
                .section {{
                    margin-bottom: 30px;
                    border: 1px solid #ddd;
                    border-radius: 4px;
                    padding: 15px;
                }}
                .subsection {{
                    margin-bottom: 20px;
                }}
                table {{
                    width: 100%;
                    border-collapse: collapse;
                }}
                table, th, td {{
                    border: 1px solid #ddd;
                }}
                th, td {{
                    padding: 10px;
                    text-align: left;
                }}
                th {{
                    background-color: #f2f2f2;
                }}
                pre {{
                    background-color: #f5f5f5;
                    padding: 10px;
                    border-radius: 4px;
                    overflow-x: auto;
                }}
                .footer {{
                    margin-top: 40px;
                    text-align: center;
                    font-size: 0.8em;
                    color: #777;
                }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="header">
                    <h1>AI增强动态二进制分析报告</h1>
                    <p>
                        文件名: <strong>{file_info.get("name", "Unknown")}</strong><br>
                        分析时间: {file_info.get("analysis_time", "Unknown")}<br>
                        风险级别: <span class="risk-badge">{risk_level}</span>
                    </p>
                </div>
        """

        # 添加AI分析部分
        if ai_analysis:
            html_content += """
                <div class="section">
                    <h2>AI安全评估</h2>
            """

            if "security_assessment" in ai_analysis:
                html_content += f"""
                    <div class="subsection">
                        <h3>整体安全评估</h3>
                        <p>{ai_analysis.get("security_assessment", "未提供安全评估")}</p>
                    </div>
                """

            if "vulnerability_analysis" in ai_analysis:
                html_content += f"""
                    <div class="subsection">
                        <h3>漏洞分析</h3>
                        <p>{ai_analysis.get("vulnerability_analysis", "未提供漏洞分析")}</p>
                    </div>
                """

            if "security_recommendations" in ai_analysis:
                html_content += f"""
                    <div class="subsection">
                        <h3>安全加固建议</h3>
                        <p>{ai_analysis.get("security_recommendations", "未提供安全建议")}</p>
                    </div>
                """

            html_content += """
                </div>
            """

        # 添加基本二进制分析部分
        html_content += """
            <div class="section">
                <h2>基本二进制分析</h2>
        """

        # 添加架构信息
        arch = binary_analysis.get("architecture", "未知")
        html_content += f"""
                <div class="subsection">
                    <h3>基本信息</h3>
                    <p>架构: {arch}</p>
                </div>
        """

        # 添加函数信息
        functions = binary_analysis.get("functions", [])
        if functions:
            html_content += """
                <div class="subsection">
                    <h3>发现的函数</h3>
                    <table>
                        <tr>
                            <th>地址</th>
                            <th>函数名</th>
                        </tr>
            """

            for func in functions[:20]:  # 只显示前20个
                html_content += f"""
                        <tr>
                            <td>{func.get("address", "Unknown")}</td>
                            <td>{func.get("name", "Unknown")}</td>
                        </tr>
                """

            html_content += """
                    </table>
                </div>
            """

        html_content += """
            </div>
        """

        # 添加内存分析部分
        if memory_analysis:
            html_content += """
                <div class="section">
                    <h2>内存分析</h2>
            """

            # 添加内存映射
            memory_maps = memory_analysis.get("memory_maps", [])
            if memory_maps:
                html_content += """
                    <div class="subsection">
                        <h3>内存映射</h3>
                        <table>
                            <tr>
                                <th>起始地址</th>
                                <th>结束地址</th>
                                <th>名称</th>
                            </tr>
                """

                for mem_map in memory_maps[:10]:  # 只显示前10个
                    html_content += f"""
                            <tr>
                                <td>{mem_map.get("start_address", "Unknown")}</td>
                                <td>{mem_map.get("end_address", "Unknown")}</td>
                                <td>{mem_map.get("name", "Unknown")}</td>
                            </tr>
                    """

                html_content += """
                        </table>
                    </div>
                """

            # 添加AI内存分析
            memory_ai = memory_analysis.get("ai_analysis", {})
            if memory_ai:
                html_content += f"""
                    <div class="subsection">
                        <h3>内存安全评估</h3>
                        <p>{memory_ai.get("memory_safety_assessment", "未提供内存安全评估")}</p>

                        <h4>内存问题分析</h4>
                        <p>{memory_ai.get("memory_issues_analysis", "未提供内存问题分析")}</p>

                        <h4>资源使用评估</h4>
                        <p>{memory_ai.get("resource_usage_assessment", "未提供资源使用评估")}</p>

                        <h4>敏感数据风险</h4>
                        <p>{memory_ai.get("sensitive_data_risk", "未提供敏感数据风险分析")}</p>

                        <h4>建议</h4>
                        <p>{memory_ai.get("recommendations", "未提供建议")}</p>
                    </div>
                """

            html_content += """
                </div>
            """

        # 添加行为分析部分
        if behavior_analysis:
            html_content += """
                <div class="section">
                    <h2>行为分析</h2>
            """

            # 添加函数调用
            function_calls = behavior_analysis.get("function_calls", [])
            if function_calls:
                html_content += """
                    <div class="subsection">
                        <h3>函数调用跟踪</h3>
                        <table>
                            <tr>
                                <th>函数名</th>
                                <th>调用次数</th>
                                <th>上下文</th>
                            </tr>
                """

                for call in function_calls[:10]:  # 只显示前10个
                    html_content += f"""
                            <tr>
                                <td>{call.get("function_name", "Unknown")}</td>
                                <td>{call.get("count", 0)}</td>
                                <td>{call.get("context", "")}</td>
                            </tr>
                    """

                html_content += """
                        </table>
                    </div>
                """

            # 添加系统调用
            syscalls = behavior_analysis.get("syscalls", [])
            if syscalls:
                html_content += """
                    <div class="subsection">
                        <h3>系统调用</h3>
                        <table>
                            <tr>
                                <th>系统调用名</th>
                                <th>调用次数</th>
                                <th>参数</th>
                            </tr>
                """

                for syscall in syscalls[:10]:  # 只显示前10个
                    html_content += f"""
                            <tr>
                                <td>{syscall.get("name", "Unknown")}</td>
                                <td>{syscall.get("count", 0)}</td>
                                <td>{syscall.get("arguments", [])!s}</td>
                            </tr>
                    """

                html_content += """
                        </table>
                    </div>
                """

            html_content += """
                </div>
            """

        # 添加页脚
        html_content += f"""
                <div class="footer">
                    <p>由Innora-Sentinel AI动态分析器生成 - {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
                </div>
            </div>
        </body>
        </html>
        """

        # 写入HTML文件
        with open(report_file, "w", encoding="utf-8") as f:
            f.write(html_content)

        return report_file

    def cleanup(self) -> None:
        """清理临时文件"""
        try:
            import shutil

            if os.path.exists(self.temp_dir):
                shutil.rmtree(self.temp_dir)
                logger.info(f"临时目录已清理: {self.temp_dir}")
        except Exception as e:
            logger.error(f"清理临时文件时出错: {e}")


async def analyze_binary(binary_path: str, options: Dict[str, Any] = None) -> Dict[str, Any]:
    """分析二进制文件的便捷函数

    Args:
        binary_path: 二进制文件路径
        options: 分析选项

    Returns:
        分析结果
    """
    analyzer = IntegratedAIDynamicAnalyzer(binary_path, options)
    try:
        return await analyzer.analyze()
    finally:
        analyzer.cleanup()


async def main() -> int:
    """主函数"""
    import argparse

    parser = argparse.ArgumentParser(description="Innora-Sentinel AI增强动态分析工具")
    parser.add_argument("binary_path", help="要分析的二进制文件路径")
    parser.add_argument(
        "--output-dir", help="分析结果输出目录", default="ai_dynamic_analysis_results"
    )
    parser.add_argument("--no-memory", help="禁用内存分析", action="store_true")
    parser.add_argument("--no-behavior", help="禁用行为分析", action="store_true")
    parser.add_argument("--verbose", help="启用详细日志", action="store_true")

    args = parser.parse_args()

    # 设置日志级别
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # 准备分析选项
    options = {
        "output_dir": args.output_dir,
        "enable_memory": not args.no_memory,
        "enable_behavior": not args.no_behavior,
    }

    # 执行分析
    result = await analyze_binary(args.binary_path, options)

    # 输出结果
    if "error" in result:
        logger.error(f"分析失败: {result['error']}")
        return 1
    logger.info(f"分析成功完成，风险级别: {result.get('risk_level', 'UNKNOWN')}")
    print("\n" + "=" * 50)
    print("二进制分析摘要")
    print("=" * 50)
    print(f"文件: {args.binary_path}")
    print(f"分析时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"风险级别: {result.get('risk_level', 'UNKNOWN')}")

    # 输出AI分析摘要
    ai_analysis = result.get("binary_analysis", {}).get("ai_analysis", {})
    if ai_analysis and "security_assessment" in ai_analysis:
        print("\nAI安全评估摘要:")
        assessment = ai_analysis["security_assessment"]
        # 限制长度
        if len(assessment) > 300:
            assessment = assessment[:300] + "..."
        print(assessment)

    print("\n完成分析。")
    return 0


if __name__ == "__main__":
    # 执行分析
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
