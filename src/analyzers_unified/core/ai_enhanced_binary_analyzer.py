#!/usr/bin/env python3

"""
AI增强二进制分析工具

该工具整合了静态二进制分析和AI增强功能，
提供全面的二进制安全评估和漏洞检测能力。

作者: Innora-Sentinel 团队
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


# 设置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
logger = logging.getLogger("ai_enhanced_binary_analyzer")

# 导入分析模块
try:
    from binary_memory_analyzer import BinaryMemoryAnalyzer
except ImportError:
    BinaryMemoryAnalyzer = None  # type: ignore[assignment,misc]


class AIEnhancedBinaryAnalyzer:
    """AI增强二进制分析器，整合静态分析和AI增强功能"""

    def __init__(self, binary_path: str, options: Dict[str, Any] = None) -> None:
        """初始化分析器

        Args:
            binary_path: 二进制文件路径
            options: 分析选项
        """
        self.binary_path = binary_path
        self.options = options or {}
        self.output_dir = self.options.get("output_dir", "ai_enhanced_analysis_results")
        self.temp_dir = tempfile.mkdtemp(prefix="ai_enhanced_analysis_")
        self.ai_mode = self.options.get("ai_mode", "embedded")  # embedded, api, or none
        self.analysis_results = {}

        # 创建输出目录
        Path(self.output_dir).mkdir(parents=True, exist_ok=True)
        logger.info(f"分析结果将保存到: {self.output_dir}")
        logger.info(f"临时文件存放于: {self.temp_dir}")

    def analyze(self) -> Dict[str, Any]:
        """执行完整的AI增强静态分析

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

            # 执行静态分析
            logger.info("执行静态二进制分析...")

            # 创建静态分析器实例
            static_analyzer = BinaryMemoryAnalyzer(
                {
                    "output_dir": os.path.join(self.output_dir, "static_analysis"),
                    "max_processes": 1,
                    "process_filter": [],
                }
            )

            # 创建进程信息对象
            process_info = {
                "pid": "static",
                "ppid": "static",
                "name": os.path.basename(self.binary_path),
                "is_critical": False,
                "is_user_app": False,
            }

            # 执行静态分析
            static_result = static_analyzer.analyze_binary(self.binary_path, process_info)

            # 执行AI增强分析
            ai_result = {}
            if self.ai_mode != "none":
                logger.info("执行AI增强分析...")
                ai_result = self._perform_ai_analysis(static_result)

            # 合并所有结果
            integrated_result = {
                "file_info": file_info,
                "static_analysis": static_result,
                "ai_analysis": ai_result,
                "performance": {"total_time_ms": int((time.time() - start_time) * 1000)},
            }

            # 确定整体风险级别
            risk_levels = [
                static_result.get("risk_level", "UNKNOWN"),
                ai_result.get("risk_level", "UNKNOWN"),
            ]
            # 按严重程度排序
            severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "UNKNOWN": 0}
            try:
                highest_risk = max(risk_levels, key=lambda x: severity_order.get(x, 0))
                integrated_result["risk_level"] = highest_risk
            except Exception:
                integrated_result["risk_level"] = "UNKNOWN"

            # 保存结果
            result_file = os.path.join(
                self.output_dir, f"{os.path.basename(self.binary_path)}_analysis_{analysis_id}.json"
            )
            with open(result_file, "w", encoding="utf-8") as f:
                json.dump(integrated_result, f, ensure_ascii=False, indent=2)

            logger.info(
                f"AI增强分析完成，用时: {integrated_result['performance']['total_time_ms']}ms"
            )
            logger.info(f"分析结果已保存到: {result_file}")

            # 生成HTML报告
            report_file = self.generate_html_report(integrated_result)
            logger.info(f"HTML报告已生成: {report_file}")

            return integrated_result

        except Exception as e:
            logger.error(f"分析过程中出错: {e}")
            return {
                "error": str(e),
                "error_type": "analysis_failure",
                "analysis_id": analysis_id,
                "file_path": self.binary_path,
            }

    def _perform_ai_analysis(self, static_result: Dict[str, Any]) -> Dict[str, Any]:
        """执行AI增强分析

        Args:
            static_result: 静态分析结果

        Returns:
            AI分析结果
        """
        # 这里实现内嵌AI分析
        if self.ai_mode == "embedded":
            return self._embedded_ai_analysis(static_result)
        if self.ai_mode == "api":
            return self._api_ai_analysis(static_result)
        return {}

    def _embedded_ai_analysis(self, static_result: Dict[str, Any]) -> Dict[str, Any]:
        """执行内嵌的AI增强分析

        Args:
            static_result: 静态分析结果

        Returns:
            AI分析结果
        """
        logger.info("执行内嵌AI分析...")

        # 提取关键信息进行AI分析
        binary_info = static_result.get("binary_info", {})
        binary_protection = static_result.get("binary_protection", {})
        vulnerabilities = static_result.get("vulnerabilities", [])

        # 安全评估
        security_assessment = self._assess_security(binary_info, binary_protection, vulnerabilities)

        # 漏洞分析
        vulnerability_analysis = self._analyze_vulnerabilities(vulnerabilities)

        # 攻击面评估
        attack_surface = self._assess_attack_surface(
            binary_info, binary_protection, vulnerabilities
        )

        # 安全建议
        security_recommendations = self._generate_recommendations(
            binary_info, binary_protection, vulnerabilities
        )

        # 风险级别
        risk_level = self._determine_risk_level(binary_info, binary_protection, vulnerabilities)

        # 生成合成的AI分析结果
        ai_result = {
            "security_assessment": security_assessment,
            "vulnerability_analysis": vulnerability_analysis,
            "attack_surface": attack_surface,
            "security_recommendations": security_recommendations,
            "risk_level": risk_level,
            "analysis_method": "embedded",
        }

        return ai_result

    def _api_ai_analysis(self, static_result: Dict[str, Any]) -> Dict[str, Any]:
        """通过API执行AI增强分析 (未实现)

        Args:
            static_result: 静态分析结果

        Returns:
            AI分析结果
        """
        logger.warning("API AI分析尚未实现，返回内嵌分析结果")
        return self._embedded_ai_analysis(static_result)

    def _assess_security(
        self,
        binary_info: Dict[str, Any],
        binary_protection: Dict[str, Any],
        vulnerabilities: List[Dict[str, Any]],
    ) -> str:
        """评估二进制安全状况

        Args:
            binary_info: 二进制信息
            binary_protection: 保护机制
            vulnerabilities: 漏洞列表

        Returns:
            安全评估结果
        """
        # 检查保护机制
        protection_score = 0
        max_protection_score = 5

        if binary_protection.get("NX", False):
            protection_score += 1
        if binary_protection.get("ASLR", False):
            protection_score += 1
        if binary_protection.get("PIE", False):
            protection_score += 1
        if binary_protection.get("Stack Canary", False):
            protection_score += 1
        if binary_protection.get("RELRO") == "Full":
            protection_score += 1
        elif binary_protection.get("RELRO") == "Partial":
            protection_score += 0.5

        protection_percentage = (protection_score / max_protection_score) * 100

        # 漏洞严重性评分
        vulnerability_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}

        for vuln in vulnerabilities:
            severity = vuln.get("severity", "UNKNOWN").upper()
            if severity in vulnerability_counts:
                vulnerability_counts[severity] += 1

        # 危险区域检查
        has_rwx_sections = binary_info.get("has_rwx_sections", False)

        # 编译安全评估
        assessment = f"该二进制文件实现了{protection_score}/{max_protection_score}个关键安全保护机制({protection_percentage:.1f}%)。"

        if vulnerability_counts["CRITICAL"] > 0:
            assessment += f" 发现{vulnerability_counts['CRITICAL']}个严重漏洞，需要立即修复。"
        if vulnerability_counts["HIGH"] > 0:
            assessment += f" 发现{vulnerability_counts['HIGH']}个高危漏洞，应优先修复。"

        if has_rwx_sections:
            assessment += (
                " 存在可写可执行内存区域，这是一个严重的安全隐患，可能被用于执行恶意代码。"
            )

        if protection_score < 2:
            assessment += " 安全保护机制不足，容易受到多种攻击。"
        elif protection_score < 4:
            assessment += " 安全保护机制有待改进，部分攻击类型仍可能成功。"
        else:
            assessment += " 安全保护机制较完善，但仍需注意潜在漏洞。"

        if sum(vulnerability_counts.values()) == 0:
            assessment += " 未发现明显的漏洞模式，但这不能保证代码完全安全。"

        return assessment

    def _analyze_vulnerabilities(self, vulnerabilities: List[Dict[str, Any]]) -> str:
        """分析漏洞详情

        Args:
            vulnerabilities: 漏洞列表

        Returns:
            漏洞分析结果
        """
        if not vulnerabilities:
            return "未发现明显的漏洞模式。仍建议进行全面的安全审计，因为静态分析可能无法检测所有类型的漏洞。"

        # 按类型分组漏洞
        vuln_by_type = {}
        for vuln in vulnerabilities:
            vuln_type = vuln.get("type", "unknown")
            if vuln_type not in vuln_by_type:
                vuln_by_type[vuln_type] = []
            vuln_by_type[vuln_type].append(vuln)

        analysis = "发现以下漏洞类型:\n\n"

        for vuln_type, vulns in vuln_by_type.items():
            analysis += f"- {vuln_type} ({len(vulns)}个实例): "

            if vuln_type == "buffer_overflow":
                analysis += "缓冲区溢出漏洞可能导致内存损坏、程序崩溃或代码执行。这些漏洞通常由不安全的函数如strcpy、strcat或memcpy引起，这些函数在复制数据时不检查缓冲区大小。"
            elif vuln_type == "format_string":
                analysis += "格式字符串漏洞可能导致信息泄露、内存损坏或代码执行。这些漏洞由直接传递用户控制的输入到printf类函数引起。"
            elif vuln_type == "command_injection":
                analysis += "命令注入漏洞可能允许攻击者执行任意系统命令。这些漏洞由不安全地使用system、exec或popen函数引起。"
            elif vuln_type == "memory_leak":
                analysis += "内存泄漏问题可能导致程序随时间推移消耗越来越多的内存，最终导致性能下降或程序崩溃。"
            elif vuln_type == "use_after_free":
                analysis += "使用已释放内存漏洞可能导致程序崩溃或被攻击者利用执行任意代码。这些漏洞源于访问已被free()释放的内存。"
            elif vuln_type == "integer_overflow":
                analysis += "整数溢出可能导致内存损坏、信息泄露或程序崩溃。当算术运算结果超出整数类型能表示的范围时发生。"
            elif vuln_type == "null_pointer_dereference":
                analysis += (
                    "空指针解引用漏洞可能导致程序崩溃。当程序尝试访问NULL指针指向的内存位置时发生。"
                )
            else:
                analysis += "这类漏洞可能导致程序安全问题。"

            analysis += "\n"

        return analysis

    def _assess_attack_surface(
        self,
        binary_info: Dict[str, Any],
        binary_protection: Dict[str, Any],
        vulnerabilities: List[Dict[str, Any]],
    ) -> str:
        """评估攻击面

        Args:
            binary_info: 二进制信息
            binary_protection: 保护机制
            vulnerabilities: 漏洞列表

        Returns:
            攻击面评估结果
        """
        # 评估保护机制
        has_nx = binary_protection.get("NX", False)
        has_aslr = binary_protection.get("ASLR", False)
        has_pie = binary_protection.get("PIE", False)
        has_canary = binary_protection.get("Stack Canary", False)
        relro = binary_protection.get("RELRO", "None")

        # 风险评估
        risks = []

        if not has_nx:
            risks.append("可执行栈（无NX保护）允许在栈上执行代码，便于攻击者执行shellcode")

        if not has_aslr or not has_pie:
            risks.append(
                "缺少地址随机化（ASLR/PIE）使得攻击者更容易预测内存地址，有助于构建可靠的漏洞利用"
            )

        if not has_canary:
            risks.append("缺少栈保护（Stack Canary）使栈溢出攻击更容易成功")

        if relro == "None":
            risks.append("缺少RELRO保护使得GOT劫持攻击成为可能")
        elif relro == "Partial":
            risks.append("部分RELRO保护，但GOT仍可写，可能被劫持")

        # 危险区域
        has_rwx_sections = binary_info.get("has_rwx_sections", False)
        if has_rwx_sections:
            risks.append("存在可写可执行的内存区域，可用于代码注入攻击")

        # 动态库相关风险
        dynamic_libs = binary_info.get("dynamic_libraries", [])
        if "libc.so" in str(dynamic_libs):
            risks.append("依赖libc库，可能受到libc相关漏洞的影响")

        # 敏感字符串
        sensitive_strings = binary_info.get("sensitive_strings", [])
        if sensitive_strings and len(sensitive_strings) > 0:
            risks.append(f"包含{len(sensitive_strings)}个可能的敏感字符串，可能被用于信息收集")

        # 漏洞类型分析
        vuln_types = set(v.get("type", "unknown") for v in vulnerabilities)

        # 生成攻击面描述
        if not risks:
            return "未识别出显著的攻击面。该二进制文件实现了良好的安全保护机制，没有明显的漏洞。"

        attack_surface = "该二进制文件存在以下攻击面和风险:\n\n"
        for risk in risks:
            attack_surface += f"- {risk}\n"

        if vuln_types:
            attack_surface += "\n可能的攻击向量包括:\n"
            for vuln_type in vuln_types:
                if vuln_type == "buffer_overflow":
                    attack_surface += "- 缓冲区溢出攻击，可能导致代码执行或程序崩溃\n"
                elif vuln_type == "format_string":
                    attack_surface += "- 格式字符串攻击，可能导致信息泄露或代码执行\n"
                elif vuln_type == "command_injection":
                    attack_surface += "- 命令注入攻击，可能导致任意命令执行\n"
                elif vuln_type == "use_after_free":
                    attack_surface += "- 释放后使用攻击，可能导致代码执行\n"
                elif vuln_type == "integer_overflow":
                    attack_surface += "- 整数溢出攻击，可能导致内存损坏\n"
                else:
                    attack_surface += f"- 基于{vuln_type}类型漏洞的攻击\n"

        return attack_surface

    def _generate_recommendations(
        self,
        binary_info: Dict[str, Any],
        binary_protection: Dict[str, Any],
        vulnerabilities: List[Dict[str, Any]],
    ) -> str:
        """生成安全建议

        Args:
            binary_info: 二进制信息
            binary_protection: 保护机制
            vulnerabilities: 漏洞列表

        Returns:
            安全建议
        """
        recommendations = "基于分析结果，建议采取以下安全措施:\n\n"

        # 保护机制建议
        protection_recs = []

        if not binary_protection.get("NX", False):
            protection_recs.append("启用NX（不可执行栈）保护: 使用编译器标志 -Wl,-z,noexecstack")

        if not binary_protection.get("ASLR", False) or not binary_protection.get("PIE", False):
            protection_recs.append("启用ASLR和PIE: 使用编译器标志 -fPIE -pie")

        if not binary_protection.get("Stack Canary", False):
            protection_recs.append("启用栈保护: 使用编译器标志 -fstack-protector-all")

        if binary_protection.get("RELRO", "None") == "None":
            protection_recs.append("启用RELRO: 使用编译器标志 -Wl,-z,relro,-z,now")
        elif binary_protection.get("RELRO") == "Partial":
            protection_recs.append("启用完全RELRO: 使用编译器标志 -Wl,-z,relro,-z,now")

        if protection_recs:
            recommendations += "编译保护:\n"
            for rec in protection_recs:
                recommendations += f"- {rec}\n"
            recommendations += "\n"

        # 漏洞修复建议
        if vulnerabilities:
            recommendations += "代码修复:\n"

            vuln_types = set(v.get("type", "unknown") for v in vulnerabilities)

            for vuln_type in vuln_types:
                if vuln_type == "buffer_overflow":
                    recommendations += "- 替换不安全的字符串和内存处理函数: 使用strncpy替代strcpy，strncat替代strcat，使用memcpy时确保正确的缓冲区大小\n"
                    recommendations += "- 对所有缓冲区操作实施严格的边界检查\n"
                elif vuln_type == "format_string":
                    recommendations += '- 修复格式字符串漏洞: 在printf类函数中使用常量格式字符串，如printf("%s", user_input)而非printf(user_input)\n'
                elif vuln_type == "command_injection":
                    recommendations += "- 避免使用system, popen或exec函数处理不受信任的输入\n"
                    recommendations += "- 如必须使用这些函数，实施严格的输入验证和转义\n"
                elif vuln_type == "memory_leak":
                    recommendations += "- 确保每个malloc/calloc都有对应的free调用\n"
                    recommendations += "- 考虑使用智能指针或自动内存管理\n"
                elif vuln_type == "use_after_free":
                    recommendations += "- 在free后立即将指针设为NULL\n"
                    recommendations += "- 实施更严格的指针生命周期管理\n"
                elif vuln_type == "integer_overflow":
                    recommendations += "- 实施整数边界检查\n"
                    recommendations += "- 考虑使用更大的整数类型或安全的整数处理库\n"
                elif vuln_type == "null_pointer_dereference":
                    recommendations += "- 在解引用前始终检查指针是否为NULL\n"

            recommendations += "\n"

        # 一般性建议
        recommendations += "一般建议:\n"
        recommendations += "- 进行全面的代码审计，特别关注已发现漏洞的区域\n"
        recommendations += "- 实施模糊测试以发现更多潜在漏洞\n"
        recommendations += "- 定期更新依赖的库和组件\n"
        recommendations += "- 采用安全开发生命周期(SDLC)流程\n"

        return recommendations

    def _determine_risk_level(
        self,
        binary_info: Dict[str, Any],
        binary_protection: Dict[str, Any],
        vulnerabilities: List[Dict[str, Any]],
    ) -> str:
        """确定整体风险级别

        Args:
            binary_info: 二进制信息
            binary_protection: 保护机制
            vulnerabilities: 漏洞列表

        Returns:
            风险级别
        """
        # 计算保护分数
        protection_score = 0
        max_protection_score = 5

        if binary_protection.get("NX", False):
            protection_score += 1
        if binary_protection.get("ASLR", False):
            protection_score += 1
        if binary_protection.get("PIE", False):
            protection_score += 1
        if binary_protection.get("Stack Canary", False):
            protection_score += 1
        if binary_protection.get("RELRO") == "Full":
            protection_score += 1
        elif binary_protection.get("RELRO") == "Partial":
            protection_score += 0.5

        # 计算漏洞影响
        vulnerability_score = 0
        for vuln in vulnerabilities:
            severity = vuln.get("severity", "LOW")
            if severity == "CRITICAL":
                vulnerability_score += 10
            elif severity == "HIGH":
                vulnerability_score += 5
            elif severity == "MEDIUM":
                vulnerability_score += 2
            elif severity == "LOW":
                vulnerability_score += 1

        # 评估危险特征
        danger_score = 0
        if binary_info.get("has_rwx_sections", False):
            danger_score += 5

        # 计算总分
        total_score = vulnerability_score + (5 - protection_score) * 2 + danger_score

        # 确定风险级别
        if total_score >= 20:
            return "CRITICAL"
        if total_score >= 10:
            return "HIGH"
        if total_score >= 5:
            return "MEDIUM"
        return "LOW"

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
        static_analysis = result.get("static_analysis", {})
        ai_analysis = result.get("ai_analysis", {})
        risk_level = result.get("risk_level", "UNKNOWN")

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
            <title>AI增强安全分析报告 - {file_name}</title>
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
                .vulnerability {{
                    margin-bottom: 20px;
                    padding: 10px;
                    border-left: 4px solid #ff6600;
                    background-color: #fff8f0;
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
                    <h1>AI增强二进制安全分析报告</h1>
                    <p>
                        文件名: <strong>{file_info.get("name", "Unknown")}</strong><br>
                        分析时间: {file_info.get("analysis_time", "Unknown")}<br>
                        风险级别: <span class="risk-badge">{risk_level}</span>
                    </p>
                </div>

                <div class="section">
                    <h2>总体安全评估</h2>
                    <p>{ai_analysis.get("security_assessment", "未提供安全评估")}</p>
                </div>
        """

        # 添加漏洞部分
        vulnerabilities = static_analysis.get("vulnerabilities", [])
        if vulnerabilities:
            html_content += """
                <div class="section">
                    <h2>发现的漏洞</h2>
            """

            for vuln in vulnerabilities:
                html_content += f"""
                    <div class="vulnerability">
                        <h3>{vuln.get("id", "Unknown")} - {vuln.get("type", "Unknown")}</h3>
                        <p><strong>严重性:</strong> {vuln.get("severity", "Unknown")}</p>
                        <p><strong>描述:</strong> {vuln.get("description", "未提供描述")}</p>
                        <p><strong>影响:</strong> {vuln.get("impact", "未提供影响分析")}</p>
                        <p><strong>建议:</strong> {vuln.get("recommendation", "未提供修复建议")}</p>
                    </div>
                """

            html_content += """
                </div>
            """

        # 添加二进制保护机制
        binary_protection = static_analysis.get("binary_protection", {})
        if binary_protection:
            html_content += """
                <div class="section">
                    <h2>二进制保护机制</h2>
                    <table>
                        <tr>
                            <th>保护机制</th>
                            <th>状态</th>
                        </tr>
            """

            for mech, status in binary_protection.items():
                # 对于布尔值，转换为启用/禁用
                if isinstance(status, bool):
                    status_str = "启用" if status else "禁用"
                else:
                    status_str = str(status)

                html_content += f"""
                        <tr>
                            <td>{mech}</td>
                            <td>{status_str}</td>
                        </tr>
                """

            html_content += """
                    </table>
                </div>
            """

        # 添加AI分析部分
        if ai_analysis:
            # 添加漏洞分析
            vulnerability_analysis = ai_analysis.get("vulnerability_analysis")
            if vulnerability_analysis:
                html_content += f"""
                    <div class="section">
                        <h2>漏洞分析</h2>
                        <p>{vulnerability_analysis}</p>
                    </div>
                """

            # 添加攻击面评估
            attack_surface = ai_analysis.get("attack_surface")
            if attack_surface:
                html_content += f"""
                    <div class="section">
                        <h2>攻击面评估</h2>
                        <p>{attack_surface}</p>
                    </div>
                """

            # 添加安全建议
            security_recommendations = ai_analysis.get("security_recommendations")
            if security_recommendations:
                html_content += f"""
                    <div class="section">
                        <h2>安全加固建议</h2>
                        <p>{security_recommendations}</p>
                    </div>
                """

        # 添加基本二进制信息
        binary_info = static_analysis.get("binary_info", {})
        if binary_info:
            html_content += """
                <div class="section">
                    <h2>二进制文件信息</h2>
                    <table>
                        <tr>
                            <th>属性</th>
                            <th>值</th>
                        </tr>
            """

            for key, value in binary_info.items():
                if isinstance(value, (list, dict)) or key == "sensitive_strings":
                    continue

                html_content += f"""
                        <tr>
                            <td>{key}</td>
                            <td>{value}</td>
                        </tr>
                """

            html_content += """
                    </table>
                </div>
            """

        # 添加页脚
        html_content += f"""
                <div class="footer">
                    <p>由Innora-Sentinel AI增强分析器生成 - {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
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


def main() -> int:
    """主函数"""
    parser = argparse.ArgumentParser(description="Innora-Sentinel AI增强二进制分析工具")
    parser.add_argument("binary_path", help="要分析的二进制文件路径")
    parser.add_argument(
        "--output-dir", help="分析结果输出目录", default="ai_enhanced_analysis_results"
    )
    parser.add_argument(
        "--ai-mode",
        help="AI分析模式 (embedded, api, none)",
        choices=["embedded", "api", "none"],
        default="embedded",
    )
    parser.add_argument("--verbose", help="启用详细日志", action="store_true")

    args = parser.parse_args()

    # 设置日志级别
    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    # 准备分析选项
    options = {
        "output_dir": args.output_dir,
        "ai_mode": args.ai_mode,
    }

    # 创建分析器
    analyzer = AIEnhancedBinaryAnalyzer(args.binary_path, options)

    try:
        # 执行分析
        result = analyzer.analyze()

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
        ai_analysis = result.get("ai_analysis", {})
        if ai_analysis and "security_assessment" in ai_analysis:
            print("\nAI安全评估摘要:")
            assessment = ai_analysis["security_assessment"]
            # 限制长度
            if len(assessment) > 300:
                assessment = assessment[:300] + "..."
            print(assessment)

        print("\n完成分析。详细结果请查看HTML报告。")
        return 0
    except Exception as e:
        logger.error(f"执行分析时出错: {e}")
        return 1
    finally:
        # 清理资源
        analyzer.cleanup()


if __name__ == "__main__":
    # 执行分析
    exit_code = main()
    sys.exit(exit_code)
