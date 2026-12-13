#!/usr/bin/env python3
"""
MITRE ATT&CK映射插件 (mitre_mapping)

为PE文件分析结果提供MITRE ATT&CK框架映射，增强威胁情报价值。
可与其他插件集成，为检测到的恶意行为提供战术和技术ID参考。
"""

import importlib.util
import json
import logging
import os
from typing import Any, Dict, List, Optional


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("mitre_mapping")

# 尝试导入MITRE ATT&CK模块（如果已安装）
try:
    import stix2
    from mitreattack.stix20 import MitreAttackData

    HAS_MITRE_MODULE = True
except ImportError:
    logger.warning("未安装MITRE ATT&CK模块，将使用本地映射数据")
    HAS_MITRE_MODULE = False


class MitreAttackMapper:
    """将PE文件分析结果映射到MITRE ATT&CK框架"""

    # 威胁类型与MITRE ATT&CK技术的映射
    TECHNIQUE_MAPPINGS = {
        # 反分析技术
        "anti_debugging": ["T1622"],  # 调试器逃避
        "vm_detection": ["T1497"],  # 虚拟化/沙箱逃避
        "timing_detection": ["T1497.003"],  # 时间基准操作
        "peb_access": ["T1055.012", "T1620"],  # PEB访问，进程注入
        "hardware_id_check": ["T1497.001"],  # 系统检查
        "cpuid_check": ["T1497.001"],  # 硬件检查
        "obfuscated_flow": ["T1027"],  # 混淆
        "process_check": ["T1057", "T1497"],  # 进程发现，沙箱逃避
        # 熵值和加壳相关
        "high_entropy": ["T1027"],  # 混淆的文件或信息
        "extreme_high_entropy": ["T1027.002"],  # 软件打包
        "packer_detected": ["T1027.002"],  # 软件打包
        "entropy_variation": ["T1027"],  # 混淆的文件或信息
        "suspicious_low_entropy": ["T1027.009"],  # 混淆的二进制或资源
        "high_entropy_resource": ["T1027.009"],  # 混淆的二进制或资源
        # 网络行为
        "network_api_usage": ["T1071"],  # 应用层协议
        "tor_onion_domains": ["T1090.003"],  # 多跳代理
        "hardcoded_ips": ["T1102"],  # Web服务
        "domains": ["T1568"],  # DNS解析
        "urls": ["T1071.001"],  # Web协议
        "c2_framework": ["T1105", "T1571"],  # 远程文件复制，非标准端口
        "protocol_strings": ["T1071"],  # 应用层协议
        "port_scanning": ["T1046"],  # 网络服务扫描
        "emails": ["T1566.002"],  # 鱼叉式钓鱼附件
        # 漏洞利用代码
        "eternalblue_exploit": ["T1210", "T1569.002"],  # 远程服务利用，系统服务
        "exploit_code": ["T1210"],  # 远程服务利用
        "killswitch_domain": ["T1584"],  # 恶意基础设施劫持
        # 加密和勒索软件行为
        "encryption_api_usage": ["T1486"],  # 数据加密影响
        "encryption_algorithm_reference": ["T1027"],  # 混淆的文件或信息
        "encryption_library_reference": ["T1027"],  # 混淆的文件或信息
        "ransomware_file_operations": ["T1486"],  # 数据加密影响
        "file_operations": ["T1083", "T1570"],  # 文件和目录发现，横向工具传输
        "ransomware_extension": ["T1486"],  # 数据加密影响
        "bitcoin_addresses": ["T1567"],  # 通过Web服务数据泄露
        "ransom_note": ["T1486"],  # 数据加密影响
        "encryption_constants": ["T1027"],  # 混淆的文件或信息
        "ransomware_behavior": ["T1486", "T1489"],  # 数据加密影响，服务停止
    }

    # 战术类型映射
    TACTIC_MAPPINGS = {
        "TA0001": "初始访问",
        "TA0002": "执行",
        "TA0003": "持久化",
        "TA0004": "特权提升",
        "TA0005": "防御规避",
        "TA0006": "凭证访问",
        "TA0007": "发现",
        "TA0008": "横向移动",
        "TA0009": "收集",
        "TA0010": "渗出",
        "TA0011": "命令和控制",
        "TA0040": "影响",
    }

    # 技术ID映射到描述和战术
    TECHNIQUE_INFO = {}

    def __init__(self, use_local_data: bool = False) -> None:
        """初始化MITRE ATT&CK映射器

        Args:
            use_local_data: 是否使用本地数据而不是mitreattack模块
        """
        # 初始化MITRE ATT&CK数据
        self.use_local_data = use_local_data or not HAS_MITRE_MODULE
        self.mitre_data = None

        if not self.use_local_data:
            try:
                # 使用mitreattack模块获取数据
                self.mitre_data = MitreAttackData("enterprise-attack")
                logger.info("成功加载MITRE ATT&CK企业数据")

                # 预加载技术信息
                self._preload_technique_info()
            except Exception as e:
                logger.error(f"MITRE ATT&CK数据加载失败: {e!s}")
                self.use_local_data = True

        if self.use_local_data:
            # 使用本地数据
            self._load_local_data()

    def _preload_technique_info(self) -> None:
        """从MITRE ATT&CK数据预加载技术信息"""
        if not self.mitre_data:
            return

        try:
            for technique in self.mitre_data.techniques:
                technique_id = technique.get("external_references", [{}])[0].get("external_id", "")
                if technique_id:
                    # 获取该技术所属的战术
                    tactic_ids = []
                    kill_chain_phases = technique.get("kill_chain_phases", [])
                    for phase in kill_chain_phases:
                        if phase.get("kill_chain_name") == "mitre-attack":
                            phase_name = phase.get("phase_name", "")
                            if phase_name:
                                tactic_id = self._resolve_tactic_id(phase_name)
                                if tactic_id:
                                    tactic_ids.append(tactic_id)

                    self.TECHNIQUE_INFO[technique_id] = {
                        "name": technique.get("name", "Unknown"),
                        "description": technique.get("description", ""),
                        "tactics": tactic_ids,
                    }

            logger.info(f"预加载了{len(self.TECHNIQUE_INFO)}个MITRE ATT&CK技术")
        except Exception as e:
            logger.error(f"技术预加载出错: {e!s}")

    def _resolve_tactic_id(self, phase_name: Any) -> Any:
        """将战术阶段名称解析为战术ID"""
        tactic_map = {
            "initial-access": "TA0001",
            "execution": "TA0002",
            "persistence": "TA0003",
            "privilege-escalation": "TA0004",
            "defense-evasion": "TA0005",
            "credential-access": "TA0006",
            "discovery": "TA0007",
            "lateral-movement": "TA0008",
            "collection": "TA0009",
            "exfiltration": "TA0010",
            "command-and-control": "TA0011",
            "impact": "TA0040",
        }
        return tactic_map.get(phase_name)

    def _load_local_data(self) -> None:
        """加载本地MITRE ATT&CK数据"""
        # 简化版本的技术数据，包含常见威胁和战术
        self.TECHNIQUE_INFO = {
            "T1622": {
                "name": "调试器逃避",
                "description": "对抗性技术，用于阻止调试器附加到进程或检测程序是否在调试器下运行",
                "tactics": ["TA0005"],  # 防御规避
            },
            "T1497": {
                "name": "虚拟化/沙箱逃避",
                "description": "检测和规避沙箱和虚拟机环境",
                "tactics": ["TA0005"],  # 防御规避
            },
            "T1027": {
                "name": "混淆的文件或信息",
                "description": "使用各种混淆技术使内容难以发现或分析",
                "tactics": ["TA0005"],  # 防御规避
            },
            "T1055": {
                "name": "进程注入",
                "description": "将代码注入正在运行的进程以逃避防御或提升权限",
                "tactics": ["TA0004", "TA0005"],  # 特权提升，防御规避
            },
            "T1071": {
                "name": "应用层协议",
                "description": "使用现有应用层协议进行通信，以避免检测和过滤",
                "tactics": ["TA0011"],  # 命令和控制
            },
            "T1090": {
                "name": "代理",
                "description": "通过一个或多个代理中继网络通信",
                "tactics": ["TA0011"],  # 命令和控制
            },
            "T1102": {
                "name": "Web服务",
                "description": "利用现有Web服务进行命令和控制",
                "tactics": ["TA0011"],  # 命令和控制
            },
            "T1046": {
                "name": "网络服务扫描",
                "description": "探测网络上可用的服务",
                "tactics": ["TA0007"],  # 发现
            },
            "T1210": {
                "name": "远程服务利用",
                "description": "利用远程服务中的漏洞",
                "tactics": ["TA0008"],  # 横向移动
            },
            "T1486": {
                "name": "数据加密影响",
                "description": "加密系统上的数据，使其无法使用",
                "tactics": ["TA0040"],  # 影响
            },
            "T1567": {
                "name": "通过Web服务泄露数据",
                "description": "使用现有Web服务渠道泄露数据",
                "tactics": ["TA0010"],  # 渗出
            },
            "T1083": {
                "name": "文件和目录发现",
                "description": "枚举系统上的文件和目录",
                "tactics": ["TA0007"],  # 发现
            },
            "T1489": {
                "name": "服务停止",
                "description": "停止或禁用影响保护或可访问性的系统服务",
                "tactics": ["TA0040"],  # 影响
            },
        }
        logger.info("加载了本地MITRE ATT&CK数据")

    def map_findings(self, findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """将分析发现映射到MITRE ATT&CK框架

        Args:
            findings: 分析发现列表

        Returns:
            增强了MITRE ATT&CK信息的发现列表
        """
        if not findings:
            return []

        enhanced_findings = []

        for finding in findings:
            if not isinstance(finding, dict):
                enhanced_findings.append(finding)
                continue

            # 复制原始发现
            enhanced_finding = finding.copy()

            # 获取发现类型
            finding_type = finding.get("type")

            if finding_type and finding_type in self.TECHNIQUE_MAPPINGS:
                technique_ids = self.TECHNIQUE_MAPPINGS[finding_type]

                # 添加MITRE ATT&CK信息
                mitre_info = self._get_technique_details(technique_ids)
                if mitre_info:
                    enhanced_finding["mitre_attack"] = mitre_info

            enhanced_findings.append(enhanced_finding)

        return enhanced_findings

    def _get_technique_details(self, technique_ids: List[str]) -> Dict[str, Any]:
        """获取技术ID的详细信息

        Args:
            technique_ids: 技术ID列表

        Returns:
            技术详细信息字典
        """
        if not technique_ids:
            return {}

        techniques = []
        tactics = set()

        for tech_id in technique_ids:
            tech_info = self.TECHNIQUE_INFO.get(tech_id)

            if tech_info:
                # 添加技术信息
                techniques.append(
                    {
                        "id": tech_id,
                        "name": tech_info.get("name", "未知"),
                        "description": tech_info.get("description", ""),
                    }
                )

                # 收集战术IDs
                if "tactics" in tech_info:
                    for tactic_id in tech_info["tactics"]:
                        tactics.add(tactic_id)

        # 获取战术名称
        tactics_info = []
        for tactic_id in tactics:
            tactic_name = self.TACTIC_MAPPINGS.get(tactic_id, "未知战术")
            tactics_info.append({"id": tactic_id, "name": tactic_name})

        return {"techniques": techniques, "tactics": tactics_info}

    def get_mitigations(self, technique_ids: List[str]) -> Dict[str, Any]:
        """获取针对特定技术ID的缓解措施

        Args:
            technique_ids: 技术ID列表

        Returns:
            缓解措施信息字典
        """
        mitigations = {}

        if not self.use_local_data and self.mitre_data:
            # 使用mitreattack模块获取缓解措施
            try:
                for tech_id in technique_ids:
                    mitigations[tech_id] = []

                    # 获取与此技术相关的缓解措施
                    for mitigation in self.mitre_data.get_mitigations_by_technique(tech_id):
                        mitigations[tech_id].append(
                            {
                                "id": mitigation.get("external_references", [{}])[0].get(
                                    "external_id", ""
                                ),
                                "name": mitigation.get("name", "未知"),
                                "description": mitigation.get("description", ""),
                            }
                        )
            except Exception as e:
                logger.error(f"获取缓解措施时出错: {e!s}")
        else:
            # 使用本地缓解措施数据
            common_mitigations = {
                "T1622": [
                    {
                        "name": "使用代码签名",
                        "description": "使用可信开发者的签名验证，阻止未签名代码的安装和执行。",
                    },
                    {
                        "name": "应用控制",
                        "description": "实施应用程序白名单，仅允许运行受信任的软件。",
                    },
                ],
                "T1497": [
                    {
                        "name": "用户培训",
                        "description": "对用户进行安全意识培训，避免从不受信任的来源下载和执行文件。",
                    },
                    {
                        "name": "威胁情报",
                        "description": "使用威胁情报来了解对抗者可能使用的沙箱检测和规避技术。",
                    },
                ],
                "T1486": [
                    {
                        "name": "数据备份",
                        "description": "定期进行数据备份，并确保备份是离线的或受到保护。",
                    },
                    {
                        "name": "限制文件和目录权限",
                        "description": "实施最小权限原则，限制用户只能访问他们需要的文件和目录。",
                    },
                ],
                "T1210": [
                    {
                        "name": "漏洞管理",
                        "description": "实施强大的漏洞管理程序，定期进行漏洞评估和修补。",
                    },
                    {"name": "网络分段", "description": "实施网络分段，限制横向移动。"},
                ],
            }

            for tech_id in technique_ids:
                mitigations[tech_id] = common_mitigations.get(tech_id, [])

        return mitigations

    def generate_mitre_report(self, findings: List[Dict[str, Any]]) -> Dict[str, Any]:
        """生成MITRE ATT&CK报告

        Args:
            findings: 分析发现列表

        Returns:
            MITRE ATT&CK报告字典
        """
        if not findings:
            return {"error": "没有发现需要映射"}

        # 收集所有技术IDs
        all_technique_ids = set()
        for finding in findings:
            finding_type = finding.get("type")
            if finding_type in self.TECHNIQUE_MAPPINGS:
                technique_ids = self.TECHNIQUE_MAPPINGS[finding_type]
                for tech_id in technique_ids:
                    all_technique_ids.add(tech_id)

        # 按照战术组织技术
        tactics_data = {}
        for tech_id in all_technique_ids:
            tech_info = self.TECHNIQUE_INFO.get(tech_id)
            if tech_info and "tactics" in tech_info:
                for tactic_id in tech_info["tactics"]:
                    if tactic_id not in tactics_data:
                        tactic_name = self.TACTIC_MAPPINGS.get(tactic_id, "未知战术")
                        tactics_data[tactic_id] = {"name": tactic_name, "techniques": []}

                    # 查找使用此技术的发现
                    related_findings = []
                    for finding in findings:
                        finding_type = finding.get("type")
                        if (
                            finding_type in self.TECHNIQUE_MAPPINGS
                            and tech_id in self.TECHNIQUE_MAPPINGS[finding_type]
                        ):
                            related_findings.append(
                                {
                                    "type": finding_type,
                                    "description": finding.get("description", ""),
                                    "severity": finding.get("severity", "info"),
                                }
                            )

                    # 添加技术信息
                    tactics_data[tactic_id]["techniques"].append(
                        {
                            "id": tech_id,
                            "name": tech_info.get("name", "未知"),
                            "description": tech_info.get("description", ""),
                            "findings": related_findings,
                        }
                    )

        # 获取缓解措施
        mitigations = self.get_mitigations(list(all_technique_ids))

        # 构建报告
        report = {
            "tactics": tactics_data,
            "mitigations": mitigations,
            "summary": {
                "total_techniques": len(all_technique_ids),
                "total_tactics": len(tactics_data),
                "most_common_tactic": self._get_most_common_tactic(tactics_data),
            },
        }

        return report

    def _get_most_common_tactic(self, tactics_data: Dict[str, Any]) -> Dict[str, Any]:
        """获取最常见的战术

        Args:
            tactics_data: 战术数据字典

        Returns:
            最常见的战术信息
        """
        if not tactics_data:
            return {"id": "", "name": "", "technique_count": 0}

        # 按技术数量对战术进行排序
        sorted_tactics = sorted(
            [(tactic_id, data) for tactic_id, data in tactics_data.items()],
            key=lambda x: len(x[1]["techniques"]),
            reverse=True,
        )

        if sorted_tactics:
            tactic_id, data = sorted_tactics[0]
            return {
                "id": tactic_id,
                "name": data["name"],
                "technique_count": len(data["techniques"]),
            }

        return {"id": "", "name": "", "technique_count": 0}


# 集成到主分析工具的函数
def enhance_pe_analysis(file_path: str) -> List[Dict[str, Any]]:
    """增强PE文件分析的入口点函数

    Args:
        file_path: PE文件路径

    Returns:
        分析结果列表
    """
    # 加载其他插件的分析结果
    findings = []
    mapper = MitreAttackMapper()

    try:
        # 先尝试从集成分析器获取结果
        integration_file = os.path.join(os.path.dirname(__file__), "integration_analyzer.py")
        if os.path.exists(integration_file):
            spec = importlib.util.spec_from_file_location("integration_analyzer", integration_file)
            if spec and spec.loader:
                integration = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(integration)

                if hasattr(integration, "analyze_pe_file"):
                    logger.info("使用集成分析器获取结果")
                    analysis_result = integration.analyze_pe_file(file_path)
                    if "findings" in analysis_result:
                        findings = analysis_result["findings"]

        # 如果集成分析器不存在或未返回结果，尝试加载各个分析插件
        if not findings:
            logger.info("集成分析器未返回结果，尝试加载单个插件")
            plugins_dir = os.path.dirname(__file__)
            plugin_modules = [
                "anti_entropy_analysis",
                "nti_analysis",
                "network_behavior_analysis",
                "encryption_behavior_analysis",
            ]

            for plugin_name in plugin_modules:
                plugin_file = os.path.join(plugins_dir, f"{plugin_name}.py")
                if os.path.exists(plugin_file):
                    try:
                        spec = importlib.util.spec_from_file_location(plugin_name, plugin_file)
                        if spec and spec.loader:
                            plugin = importlib.util.module_from_spec(spec)
                            spec.loader.exec_module(plugin)

                            if hasattr(plugin, "enhance_pe_analysis"):
                                plugin_findings = plugin.enhance_pe_analysis(file_path)
                                if plugin_findings:
                                    logger.info(
                                        f"从{plugin_name}插件获取了{len(plugin_findings)}个发现"
                                    )
                                    findings.extend(plugin_findings)
                    except Exception as e:
                        logger.error(f"加载插件{plugin_name}时出错: {e!s}")

        # 映射到MITRE ATT&CK框架
        if findings:
            enhanced_findings = mapper.map_findings(findings)

            # 生成MITRE报告
            mitre_report = mapper.generate_mitre_report(findings)

            # 添加MITRE报告作为一个特殊的"发现"
            enhanced_findings.append(
                {
                    "type": "mitre_attack_report",
                    "severity": "info",
                    "description": "MITRE ATT&CK映射报告",
                    "report": mitre_report,
                }
            )

            return enhanced_findings
        return [
            {
                "type": "mitre_mapping_error",
                "severity": "info",
                "description": "没有发现可以映射到MITRE ATT&CK框架的分析结果",
            }
        ]

    except Exception as e:
        logger.error(f"MITRE映射分析时出错: {e!s}")
        return [{"type": "error", "severity": "info", "description": f"MITRE映射时发生错误: {e!s}"}]


# 直接从命令行运行时的主函数
if __name__ == "__main__":
    import json
    import sys

    if len(sys.argv) < 2:
        print("使用方法: python mitre_mapping.py <PE文件路径>")
        sys.exit(1)

    results = enhance_pe_analysis(sys.argv[1])

    # 输出MITRE报告
    mitre_report = None
    for result in results:
        if result.get("type") == "mitre_attack_report":
            mitre_report = result.get("report")
            break

    if mitre_report:
        print("\n==== MITRE ATT&CK威胁映射 ====\n")
        print(
            f"发现{mitre_report['summary']['total_techniques']}个技术，涉及{mitre_report['summary']['total_tactics']}个战术"
        )

        most_common = mitre_report["summary"]["most_common_tactic"]
        if most_common["id"]:
            print(
                f"最常见的战术: {most_common['name']} ({most_common['id']}) - {most_common['technique_count']}个技术\n"
            )

        for tactic_id, tactic_data in mitre_report["tactics"].items():
            print(f"战术: {tactic_data['name']} ({tactic_id})")
            for technique in tactic_data["techniques"]:
                print(f"  - {technique['id']}: {technique['name']}")
                if technique["findings"]:
                    for finding in technique["findings"]:
                        print(f"    * [{finding['severity'].upper()}] {finding['description']}")
            print()
    else:
        print(json.dumps(results, ensure_ascii=False, indent=2))
