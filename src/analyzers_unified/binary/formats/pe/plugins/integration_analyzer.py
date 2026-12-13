#!/usr/bin/env python3
"""
集成分析器 (integration_analyzer)

整合多个插件的分析结果，进行跨插件关联分析，提高检测精度和减少误报。
可同时调用和协调多个插件分析，并基于各自的发现进行综合判断。
可作为pecompare_simple.py的统一入口点，实现更智能的威胁检测。
"""

import importlib
import importlib.util
import logging
import os
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any, Dict, List, Optional, Set, Tuple


# 设置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("integration_analyzer")


class IntegrationAnalyzer:
    """整合多个插件的结果并进行跨插件关联分析"""

    # 插件优先级（越小越先执行）
    PLUGIN_PRIORITIES = {
        "anti_entropy_analysis": 1,  # 熵值分析优先，为其他插件提供信息
        "nti_analysis": 2,  # 反分析技术检测
        "network_behavior_analysis": 3,  # 网络行为分析
        "encryption_behavior_analysis": 4,  # 加密和勒索行为检测
        # 可添加更多插件及其优先级
    }

    # 威胁分类与对应的MITRE ATT&CK术语映射
    THREAT_CATEGORY_MAPPING = {
        "anti_debugging": "Defense Evasion: T1622 - Debugger Evasion",
        "vm_detection": "Defense Evasion: T1497 - Virtualization/Sandbox Evasion",
        "peb_access": "Defense Evasion: T1620 - Reflective Code Loading",
        "high_entropy": "Defense Evasion: T1027 - Obfuscated Files or Information",
        "extreme_high_entropy": "Defense Evasion: T1027.002 - Obfuscated Files: Software Packing",
        "packer_detected": "Defense Evasion: T1027.002 - Obfuscated Files: Software Packing",
        "network_api_usage": "Command and Control: T1071 - Application Layer Protocol",
        "tor_onion_domains": "Command and Control: T1090.003 - Proxy: Multi-hop Proxy",
        "hardcoded_ips": "Command and Control: T1102 - Web Service",
        "c2_framework": "Command and Control: T1041 - Exfiltration Over C2 Channel",
        "port_scanning": "Discovery: T1046 - Network Service Scanning",
        "eternalblue_exploit": "Lateral Movement: T1210 - Exploitation of Remote Services",
        "exploit_code": "Lateral Movement: T1210 - Exploitation of Remote Services",
        "encryption_api_usage": "Impact: T1486 - Data Encrypted for Impact",
        "ransomware_extension": "Impact: T1486 - Data Encrypted for Impact",
        "ransomware_file_operations": "Impact: T1486 - Data Encrypted for Impact",
        "bitcoin_addresses": "Impact: T1567 - Exfiltration Over Web Service",
        "ransom_note": "Impact: T1486 - Data Encrypted for Impact",
        "ransomware_behavior": "Impact: T1486 - Data Encrypted for Impact",
    }

    def __init__(self, plugins_dir: str = "plugins") -> None:
        """初始化集成分析器

        Args:
            plugins_dir: 包含插件的目录路径
        """
        self.plugins_dir = plugins_dir
        self.plugins = {}
        self.findings = []
        self.plugin_results = {}
        self.mitre_findings = {}
        self.confidence_scores = {}
        self.load_plugins()

    def load_plugins(self) -> None:
        """动态加载所有可用插件"""
        # 检查插件目录是否存在
        if not os.path.isdir(self.plugins_dir):
            logger.error(f"插件目录'{self.plugins_dir}'不存在")
            return

        # 查找所有Python文件
        for file in os.listdir(self.plugins_dir):
            if file.endswith(".py") and not file.startswith("__"):
                plugin_name = file[:-3]  # 去掉.py后缀
                plugin_path = os.path.join(self.plugins_dir, file)

                try:
                    # 动态加载模块
                    spec = importlib.util.spec_from_file_location(plugin_name, plugin_path)
                    if spec is None or spec.loader is None:
                        logger.warning(f"无法加载插件: {plugin_name}")
                        continue

                    plugin = importlib.util.module_from_spec(spec)
                    spec.loader.exec_module(plugin)

                    # 检查插件是否有enhance_pe_analysis函数
                    if hasattr(plugin, "enhance_pe_analysis"):
                        self.plugins[plugin_name] = plugin
                        logger.info(f"成功加载插件: {plugin_name}")
                    else:
                        logger.warning(f"插件{plugin_name}缺少enhance_pe_analysis函数")

                except Exception as e:
                    logger.error(f"加载插件{plugin_name}时出错: {e!s}")

    def analyze(self, pe_file: str, parallel: bool = True) -> Dict[str, Any]:
        """分析PE文件

        Args:
            pe_file: PE文件路径
            parallel: 是否并行运行插件

        Returns:
            Dict包含整合后的分析结果
        """
        if not self.plugins:
            logger.error("未加载任何插件")
            return {"error": "未加载任何插件", "findings": []}

        # 重置存储
        self.findings = []
        self.plugin_results = {}
        self.mitre_findings = {}
        self.confidence_scores = {}

        logger.info(f"开始对{pe_file}进行集成分析")

        # 获取排序后的插件列表（基于优先级）
        sorted_plugins = sorted(
            self.plugins.items(), key=lambda x: self.PLUGIN_PRIORITIES.get(x[0], 999)
        )

        if parallel:
            # 并行执行插件
            with ThreadPoolExecutor(max_workers=min(4, len(sorted_plugins))) as executor:
                futures = {}
                for plugin_name, plugin in sorted_plugins:
                    logger.info(f"启动插件: {plugin_name}")
                    futures[executor.submit(plugin.enhance_pe_analysis, pe_file)] = plugin_name

                for future in as_completed(futures):
                    plugin_name = futures[future]
                    try:
                        result = future.result()
                        self.plugin_results[plugin_name] = result
                        logger.info(f"插件{plugin_name}发现{len(result)}个问题")
                    except Exception as e:
                        logger.error(f"运行插件{plugin_name}时出错: {e!s}")
        else:
            # 顺序执行插件
            for plugin_name, plugin in sorted_plugins:
                try:
                    logger.info(f"运行插件: {plugin_name}")
                    result = plugin.enhance_pe_analysis(pe_file)
                    self.plugin_results[plugin_name] = result
                    logger.info(f"插件{plugin_name}发现{len(result)}个问题")
                except Exception as e:
                    logger.error(f"运行插件{plugin_name}时出错: {e!s}")

        # 整合结果
        self._integrate_results()
        self._map_to_mitre()
        self._calculate_confidence()
        self._reduce_false_positives()

        return {
            "findings": self.findings,
            "plugin_results": self.plugin_results,
            "mitre_mapping": self.mitre_findings,
            "confidence_scores": self.confidence_scores,
            "summary": self._generate_summary(),
        }

    def _integrate_results(self) -> None:
        """整合各插件结果"""
        # 收集所有发现
        all_findings = []
        for plugin_name, results in self.plugin_results.items():
            for finding in results:
                finding["source_plugin"] = plugin_name
                all_findings.append(finding)

        # 合并相关发现
        merged_findings = {}

        for finding in all_findings:
            finding_type = finding.get("type")
            severity = finding.get("severity", "info")

            if finding_type is None:
                continue

            key = f"{finding_type}:{severity}"

            if key not in merged_findings:
                merged_findings[key] = {
                    "type": finding_type,
                    "severity": severity,
                    "description": finding.get("description", "未知问题"),
                    "details": [],
                    "plugins": [],
                    "source_data": [],
                    "related_findings": [],
                }

            # 收集来源插件
            plugin = finding.get("source_plugin")
            if plugin and plugin not in merged_findings[key]["plugins"]:
                merged_findings[key]["plugins"].append(plugin)

            # 收集详情
            if "details" in finding:
                detail = finding["details"]
                if detail not in merged_findings[key]["details"]:
                    merged_findings[key]["details"].append(detail)

            # 保存原始数据
            merged_findings[key]["source_data"].append(finding)

        # 关联相关发现
        self._correlate_findings(merged_findings)

        # 转换为列表形式
        self.findings = list(merged_findings.values())

        # 按严重性排序
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        self.findings.sort(key=lambda x: severity_order.get(x.get("severity", "info"), 999))

    def _correlate_findings(self, merged_findings: Any) -> None:
        """关联相关发现

        寻找并建立不同类型发现之间的关系
        """
        # 特定类型发现的关联规则
        correlation_rules = [
            # 勒索软件相关发现关联
            {
                "from": "ransomware_behavior",
                "to": [
                    "encryption_api_usage",
                    "ransomware_extension",
                    "ransom_note",
                    "bitcoin_addresses",
                ],
            },
            # 网络行为关联
            {
                "from": "c2_framework",
                "to": ["network_api_usage", "hardcoded_ips", "tor_onion_domains"],
            },
            # 反分析技术关联
            {"from": "anti_debugging", "to": ["vm_detection", "peb_access", "timing_detection"]},
            # 加壳/混淆关联
            {
                "from": "extreme_high_entropy",
                "to": ["packer_detected", "high_entropy", "obfuscated_flow"],
            },
            # 横向移动关联
            {"from": "eternalblue_exploit", "to": ["network_api_usage", "port_scanning"]},
        ]

        # 应用关联规则
        for rule in correlation_rules:
            from_type = rule["from"]
            to_types = rule["to"]

            # 查找所有匹配from_type的发现
            for key, finding in merged_findings.items():
                if finding["type"] == from_type:
                    # 查找所有匹配to_types的发现并建立关联
                    for rel_key, rel_finding in merged_findings.items():
                        if rel_finding["type"] in to_types:
                            if rel_key not in finding["related_findings"]:
                                finding["related_findings"].append(rel_key)

    def _map_to_mitre(self) -> None:
        """将发现映射到MITRE ATT&CK框架"""
        for finding in self.findings:
            finding_type = finding.get("type")
            if finding_type in self.THREAT_CATEGORY_MAPPING:
                mitre_technique = self.THREAT_CATEGORY_MAPPING[finding_type]
                finding["mitre_attack"] = mitre_technique

                # 收集相同MITRE技术的发现
                if mitre_technique not in self.mitre_findings:
                    self.mitre_findings[mitre_technique] = []
                self.mitre_findings[mitre_technique].append(finding)

    def _calculate_confidence(self) -> None:
        """计算每个发现的置信度"""
        for finding in self.findings:
            confidence = 0.5  # 基础置信度

            # 1. 多个插件发现同一问题，提高置信度
            plugin_count = len(finding.get("plugins", []))
            if plugin_count > 1:
                confidence += 0.2

            # 2. 与其他发现有关联，提高置信度
            related_count = len(finding.get("related_findings", []))
            if related_count > 0:
                confidence += min(0.3, related_count * 0.1)

            # 3. 有明确的详情说明，提高置信度
            if len(finding.get("details", [])) > 1:
                confidence += 0.1

            # 4. 根据严重性调整置信度
            severity_bonus = {
                "critical": 0.1,
                "high": 0.05,
                "medium": 0,
                "low": -0.05,
                "info": -0.1,
            }
            confidence += severity_bonus.get(finding.get("severity", "info"), 0)

            # 确保置信度在[0,1]范围内
            confidence = max(0, min(1, confidence))

            # 保存置信度
            finding["confidence"] = confidence
            self.confidence_scores[finding.get("type", "unknown")] = confidence

    def _reduce_false_positives(self) -> None:
        """减少误报"""
        findings_to_remove = []

        for i, finding in enumerate(self.findings):
            # 1. 移除低置信度的信息类发现
            if finding.get("severity") == "info" and finding.get("confidence", 0) < 0.3:
                findings_to_remove.append(i)
                continue

            # 2. 提升多插件支持的发现的严重性
            if len(finding.get("plugins", [])) > 1 and finding.get("confidence", 0) > 0.7:
                severity_upgrade = {"medium": "high", "low": "medium", "info": "low"}
                current_severity = finding.get("severity")
                if current_severity in severity_upgrade:
                    finding["severity"] = severity_upgrade[current_severity]
                    finding["description"] = f"[提升] {finding['description']}"

        # 从结果中移除标记的发现
        for i in sorted(findings_to_remove, reverse=True):
            del self.findings[i]

    def _generate_summary(self) -> Dict[str, Any]:
        """生成分析摘要"""
        # 按严重度统计问题数量
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

        for finding in self.findings:
            severity = finding.get("severity", "info")
            severity_counts[severity] += 1

        # 统计每类威胁的数量
        threat_categories = {}
        for finding in self.findings:
            finding_type = finding.get("type", "unknown")
            if finding_type not in threat_categories:
                threat_categories[finding_type] = 0
            threat_categories[finding_type] += 1

        # 获取最严重的问题
        top_threats = []
        for severity in ["critical", "high"]:
            for finding in self.findings:
                if finding.get("severity") == severity:
                    top_threats.append(
                        {
                            "type": finding.get("type"),
                            "description": finding.get("description"),
                            "severity": severity,
                            "plugins": finding.get("plugins", []),
                        }
                    )
            if top_threats:
                break

        # 生成总体风险评分(0-10)
        risk_score = self._calculate_risk_score()

        # 生成安全建议
        recommendations = self._generate_recommendations()

        return {
            "total_findings": len(self.findings),
            "severity_counts": severity_counts,
            "threat_categories": threat_categories,
            "top_threats": top_threats[:3],
            "risk_score": risk_score,
            "recommendations": recommendations,
        }

    def _calculate_risk_score(self) -> float:
        """计算总体风险评分(0-10)"""
        # 根据严重度加权计算
        severity_weights = {"critical": 10, "high": 5, "medium": 2, "low": 0.5, "info": 0.1}

        total_score = 0
        for finding in self.findings:
            severity = finding.get("severity", "info")
            confidence = finding.get("confidence", 0.5)
            total_score += severity_weights[severity] * confidence

        # 归一化到0-10范围
        normalized_score = min(10, total_score / max(1, len(self.findings) / 2))

        return round(normalized_score, 1)

    def _generate_recommendations(self) -> List[str]:
        """生成安全建议"""
        recommendations = []

        # 检测勒索软件特征
        has_ransomware = any(
            f.get("type") in ["ransomware_behavior", "ransomware_extension"] for f in self.findings
        )
        if has_ransomware:
            recommendations.append("立即隔离此文件，可能是勒索软件。检查系统是否已被感染。")
            recommendations.append(
                "确保所有Windows系统已安装最新安全补丁，特别是MS17-010补丁(KB4012598)。"
            )

        # 检测高级反分析技术
        has_anti_analysis = any(
            f.get("type") in ["anti_debugging", "vm_detection", "peb_access"] for f in self.findings
        )
        if has_anti_analysis:
            recommendations.append("该文件使用反分析技术，应在隔离环境中进行深入分析。")

        # 检测网络通信
        has_network = any(
            f.get("type") in ["network_api_usage", "c2_framework", "hardcoded_ips"]
            for f in self.findings
        )
        if has_network:
            recommendations.append(
                "监控网络流量，查找可疑连接。考虑阻止文件中发现的硬编码IP和域名。"
            )

        # 检测高熵值/加壳
        has_high_entropy = any(
            f.get("type") in ["high_entropy", "extreme_high_entropy", "packer_detected"]
            for f in self.findings
        )
        if has_high_entropy:
            recommendations.append("该文件可能被加壳或加密，在部署前应进行深入的静态和动态分析。")

        # 检测横向移动特征
        has_lateral = any(
            f.get("type") in ["eternalblue_exploit", "exploit_code"] for f in self.findings
        )
        if has_lateral:
            recommendations.append("检查网络隔离措施，加强内网安全，防止横向移动攻击。")

        # 通用建议
        if not recommendations:
            recommendations.append("定期更新操作系统和应用程序，保持防病毒软件最新。")
            recommendations.append("使用应用程序白名单和最小权限原则加强终端安全。")

        return recommendations


# 对外提供的集成分析入口点
def analyze_pe_file(file_path: str, parallel: bool = True) -> Dict[str, Any]:
    """对PE文件进行集成分析

    Args:
        file_path: PE文件路径
        parallel: 是否并行运行插件

    Returns:
        Dict包含整合后的分析结果
    """
    analyzer = IntegrationAnalyzer()
    return analyzer.analyze(file_path, parallel)


# 直接从命令行运行时的主函数
if __name__ == "__main__":
    import json

    if len(sys.argv) < 2:
        print("使用方法: python integration_analyzer.py <PE文件路径>")
        sys.exit(1)

    result = analyze_pe_file(sys.argv[1])
    print(json.dumps(result["summary"], ensure_ascii=False, indent=2))
    print(f"\n共发现{len(result['findings'])}个安全问题:")

    for i, finding in enumerate(result["findings"][:10], 1):  # 只显示前10个问题
        print(f"{i}. [{finding['severity'].upper()}] {finding['description']}")

    if len(result["findings"]) > 10:
        print(f"...还有{len(result['findings']) - 10}个问题未显示...")
