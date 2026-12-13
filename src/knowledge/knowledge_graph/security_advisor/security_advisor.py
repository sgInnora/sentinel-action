"""
安全建议生成模块
基于知识图谱生成安全建议和修复方案。
"""

import json
import logging
import os
from collections import defaultdict
from typing import Any, Dict, List, Optional, Set, Tuple, Union

import networkx as nx

from ...ontology.security_ontology import (
    SecurityEntityType,
    SecurityOntologyManager,
    SecurityRelationshipType,
)
from ..entity_model import Entity, EntityType, Relationship, RelationshipType
from ..reasoning.graph_reasoning import GraphReasoner


logger = logging.getLogger(__name__)


class SecurityAdvisor:
    """基于知识图谱的安全建议生成器"""

    def __init__(
        self, reasoner: GraphReasoner = None, ontology_manager: SecurityOntologyManager = None
    ):
        """
        初始化安全建议生成器

        Args:
            reasoner: 图谱推理器
            ontology_manager: 安全本体管理器
        """
        self.reasoner = reasoner or GraphReasoner()
        self.ontology_manager = ontology_manager or SecurityOntologyManager()

        logger.info("初始化安全建议生成器")

    def generate_vulnerability_recommendations(
        self, graph: nx.MultiDiGraph, target_entity_id: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        生成漏洞修复建议

        Args:
            graph: NetworkX图
            target_entity_id: 目标实体ID，None则分析所有实体

        Returns:
            漏洞修复建议列表
        """
        # 查找漏洞
        vulnerabilities = []

        if target_entity_id:
            # 查找特定实体的漏洞
            for _, _, edge_key, edge_data in graph.in_edges(target_entity_id, keys=True, data=True):
                if edge_data.get("relationship_type") == "has_vulnerability":
                    source_id = edge_data.get("source_id")
                    vuln_node = graph.nodes.get(source_id)
                    if vuln_node and vuln_node.get("entity_type") == "vulnerability":
                        vulnerabilities.append((source_id, vuln_node))
        else:
            # 查找所有漏洞
            for node_id, node_data in graph.nodes(data=True):
                if node_data.get("entity_type") == "vulnerability":
                    vulnerabilities.append((node_id, node_data))

        # 生成建议
        recommendations = []

        for vuln_id, vuln_data in vulnerabilities:
            vuln_name = vuln_data.get("name", "Unknown Vulnerability")
            vuln_properties = vuln_data.get("properties", {})

            # 查找受影响组件
            affected_components = []
            for _, target_id, _, edge_data in graph.out_edges(vuln_id, keys=True, data=True):
                if edge_data.get("relationship_type") == "affects":
                    target_node = graph.nodes.get(target_id)
                    if target_node:
                        affected_components.append(
                            {
                                "id": target_id,
                                "name": target_node.get("name", ""),
                                "type": target_node.get("entity_type", ""),
                                "properties": target_node.get("properties", {}),
                            }
                        )

            # 查找缓解措施
            mitigations = []
            for source_id, _, _, edge_data in graph.in_edges(vuln_id, keys=True, data=True):
                if edge_data.get("relationship_type") == "mitigates":
                    source_node = graph.nodes.get(source_id)
                    if source_node:
                        mitigations.append(
                            {
                                "id": source_id,
                                "name": source_node.get("name", ""),
                                "type": source_node.get("entity_type", ""),
                                "properties": source_node.get("properties", {}),
                                "mitigation_properties": edge_data.get("properties", {}),
                            }
                        )

            # 生成建议
            recommendation = {
                "vulnerability_id": vuln_id,
                "name": vuln_name,
                "type": vuln_properties.get("type", ""),
                "severity": vuln_properties.get("severity", "medium"),
                "cve_id": vuln_properties.get("cve_id", ""),
                "cwe_id": vuln_properties.get("cwe_id", ""),
                "description": vuln_properties.get("description", ""),
                "affected_components": affected_components,
                "mitigations": mitigations,
                "recommended_actions": self._generate_recommended_actions(
                    vuln_data, affected_components, mitigations
                ),
                "references": vuln_properties.get("references", []),
            }

            recommendations.append(recommendation)

        return recommendations

    def _generate_recommended_actions(
        self,
        vuln_data: Dict[str, Any],
        affected_components: List[Dict[str, Any]],
        mitigations: List[Dict[str, Any]],
    ) -> List[Dict[str, Any]]:
        """
        生成推荐操作

        Args:
            vuln_data: 漏洞数据
            affected_components: 受影响组件列表
            mitigations: 缓解措施列表

        Returns:
            推荐操作列表
        """
        actions = []
        vuln_properties = vuln_data.get("properties", {})

        # 使用现有的缓解措施
        for mitigation in mitigations:
            mitigation_type = mitigation.get("type", "")
            mitigation_properties = mitigation.get("properties", {})

            action = {
                "title": f"Apply {mitigation.get('name', 'mitigation')}",
                "description": mitigation_properties.get(
                    "description", "Apply this mitigation to address the vulnerability."
                ),
                "steps": mitigation_properties.get("implementation_steps", []),
                "effectiveness": mitigation_properties.get("effectiveness", 0.8),
                "implementation_complexity": mitigation_properties.get(
                    "implementation_complexity", "medium"
                ),
                "type": "existing_mitigation",
                "source": "knowledge_graph",
            }

            actions.append(action)

        # 如果没有缓解措施，生成通用建议
        if not mitigations:
            vuln_type = vuln_properties.get("type", "").lower()

            if "buffer overflow" in vuln_type:
                actions.append(self._generate_buffer_overflow_recommendation())
            elif "sql injection" in vuln_type:
                actions.append(self._generate_sql_injection_recommendation())
            elif "cross-site scripting" in vuln_type or "xss" in vuln_type:
                actions.append(self._generate_xss_recommendation())
            elif "format string" in vuln_type:
                actions.append(self._generate_format_string_recommendation())
            elif "integer overflow" in vuln_type:
                actions.append(self._generate_integer_overflow_recommendation())
            elif "command injection" in vuln_type:
                actions.append(self._generate_command_injection_recommendation())
            elif "memory leak" in vuln_type:
                actions.append(self._generate_memory_leak_recommendation())
            elif "use after free" in vuln_type:
                actions.append(self._generate_use_after_free_recommendation())
            elif "race condition" in vuln_type:
                actions.append(self._generate_race_condition_recommendation())
            elif "cryptographic" in vuln_type:
                actions.append(self._generate_crypto_recommendation())
            else:
                # 默认建议
                actions.append(
                    {
                        "title": "Review and patch the affected component",
                        "description": "Review the affected component for security issues and apply appropriate patches or fixes.",
                        "steps": [
                            "Identify the vulnerable code section",
                            "Review the code against security best practices",
                            "Apply necessary security controls",
                            "Test the fix thoroughly",
                        ],
                        "effectiveness": 0.7,
                        "implementation_complexity": "medium",
                        "type": "general_recommendation",
                        "source": "security_advisor",
                    }
                )

        # 添加通用的更新建议
        if any(comp.get("type") in ["library", "package"] for comp in affected_components):
            actions.append(
                {
                    "title": "Update affected libraries",
                    "description": "Update affected libraries to their latest secure versions to address the vulnerability.",
                    "steps": [
                        "Identify the current versions of affected libraries",
                        "Research available updates and their security fixes",
                        "Test compatibility of newer versions in a development environment",
                        "Update the dependencies in your project",
                        "Perform thorough testing to ensure functionality",
                    ],
                    "effectiveness": 0.9,
                    "implementation_complexity": "low",
                    "type": "update_recommendation",
                    "source": "security_advisor",
                }
            )

        return actions

    def _generate_buffer_overflow_recommendation(self) -> Dict[str, Any]:
        """生成缓冲区溢出建议"""
        return {
            "title": "Prevent Buffer Overflow",
            "description": "Fix buffer overflow vulnerability by implementing proper bounds checking and using safe functions.",
            "steps": [
                "Replace unsafe functions (e.g., strcpy, strcat, sprintf) with safe alternatives (strncpy, strncat, snprintf)",
                "Implement input validation to ensure input size is within expected bounds",
                "Use safe string handling libraries",
                "Enable compiler options for buffer overflow detection (e.g., -fstack-protector, /GS)",
                "Consider using memory-safe programming languages or environments",
            ],
            "effectiveness": 0.9,
            "implementation_complexity": "medium",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_sql_injection_recommendation(self) -> Dict[str, Any]:
        """生成SQL注入建议"""
        return {
            "title": "Prevent SQL Injection",
            "description": "Fix SQL injection vulnerability by using parameterized queries and proper input sanitization.",
            "steps": [
                "Replace dynamic SQL queries with parameterized prepared statements",
                "Implement input validation and sanitization for all user inputs",
                "Use an ORM (Object-Relational Mapping) library",
                "Apply the principle of least privilege to database accounts",
                "Use database-specific escaping functions when parameterized queries are not possible",
            ],
            "effectiveness": 0.95,
            "implementation_complexity": "low",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_xss_recommendation(self) -> Dict[str, Any]:
        """生成XSS建议"""
        return {
            "title": "Prevent Cross-Site Scripting (XSS)",
            "description": "Fix XSS vulnerability by implementing proper output encoding and input validation.",
            "steps": [
                "Implement context-appropriate output encoding for all dynamic content",
                "Use Content-Security-Policy (CSP) headers",
                "Validate and sanitize all user inputs",
                "Use modern framework's built-in XSS protections",
                "Consider using auto-escaping template engines",
                "Use the HttpOnly flag for sensitive cookies",
            ],
            "effectiveness": 0.9,
            "implementation_complexity": "medium",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_format_string_recommendation(self) -> Dict[str, Any]:
        """生成格式化字符串建议"""
        return {
            "title": "Prevent Format String Vulnerability",
            "description": "Fix format string vulnerability by using proper format specifiers and avoiding user-controlled format strings.",
            "steps": [
                'Always use explicit format specifiers (e.g., printf("%s", user_input) instead of printf(user_input))',
                "Validate all user inputs before using them in format functions",
                "Consider using safer alternatives to printf-family functions",
                "Enable compiler options to detect format string vulnerabilities",
                "Use static analysis tools to identify format string issues",
            ],
            "effectiveness": 0.9,
            "implementation_complexity": "medium",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_integer_overflow_recommendation(self) -> Dict[str, Any]:
        """生成整数溢出建议"""
        return {
            "title": "Prevent Integer Overflow",
            "description": "Fix integer overflow vulnerability by implementing proper bounds checking and data type selection.",
            "steps": [
                "Use appropriate sized integer types for the expected range of values",
                "Implement bounds checking before arithmetic operations",
                "Consider using safe integer libraries or SafeInt classes",
                "Check for overflow conditions using platform-specific functions",
                "Use static analysis tools to identify potential integer overflow issues",
            ],
            "effectiveness": 0.85,
            "implementation_complexity": "medium",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_command_injection_recommendation(self) -> Dict[str, Any]:
        """生成命令注入建议"""
        return {
            "title": "Prevent Command Injection",
            "description": "Fix command injection vulnerability by avoiding shell commands and implementing proper input sanitization.",
            "steps": [
                "Avoid using shell commands when possible, use language-specific APIs instead",
                "If shell commands are necessary, use arrays of arguments rather than concatenated strings",
                "Implement strict input validation and whitelist filtering",
                "Escape special characters in shell arguments",
                "Run commands with minimal privileges",
            ],
            "effectiveness": 0.9,
            "implementation_complexity": "medium",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_memory_leak_recommendation(self) -> Dict[str, Any]:
        """生成内存泄漏建议"""
        return {
            "title": "Fix Memory Leak",
            "description": "Fix memory leak by ensuring proper resource management and memory deallocation.",
            "steps": [
                "Identify all memory allocation points and ensure corresponding deallocation",
                "Consider using smart pointers or other RAII mechanisms",
                "Implement consistent error handling that properly frees resources",
                "Use static analysis tools to identify potential memory leaks",
                "Consider using memory-safe programming languages or environments",
            ],
            "effectiveness": 0.8,
            "implementation_complexity": "high",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_use_after_free_recommendation(self) -> Dict[str, Any]:
        """生成Use-After-Free建议"""
        return {
            "title": "Fix Use-After-Free Vulnerability",
            "description": "Fix use-after-free vulnerability by implementing proper memory management and pointer nullification.",
            "steps": [
                "Set pointers to NULL immediately after freeing them",
                "Implement proper object lifecycle management",
                "Consider using smart pointers with RAII semantics",
                "Use memory-safe programming languages where feasible",
                "Consider using special memory allocators or guards that help detect UAF bugs",
            ],
            "effectiveness": 0.85,
            "implementation_complexity": "high",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_race_condition_recommendation(self) -> Dict[str, Any]:
        """生成竞态条件建议"""
        return {
            "title": "Fix Race Condition",
            "description": "Fix race condition vulnerability by implementing proper synchronization and atomic operations.",
            "steps": [
                "Identify shared resources and critical sections",
                "Implement appropriate synchronization mechanisms (locks, semaphores, etc.)",
                "Use atomic operations for simple shared variable access",
                "Consider redesigning to minimize shared mutable state",
                "Use thread-safe data structures and libraries",
            ],
            "effectiveness": 0.8,
            "implementation_complexity": "high",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def _generate_crypto_recommendation(self) -> Dict[str, Any]:
        """生成加密建议"""
        return {
            "title": "Fix Cryptographic Vulnerability",
            "description": "Fix cryptographic vulnerability by implementing secure algorithms and proper key management.",
            "steps": [
                "Replace weak or outdated cryptographic algorithms with strong, modern alternatives",
                "Ensure proper key lengths and generation methods",
                "Implement secure key storage and management",
                "Use established cryptographic libraries instead of custom implementations",
                "Ensure proper randomness sources for cryptographic operations",
            ],
            "effectiveness": 0.9,
            "implementation_complexity": "medium",
            "type": "vulnerability_specific",
            "source": "security_advisor",
        }

    def generate_security_report(
        self, graph: nx.MultiDiGraph, entity_id: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        生成安全报告

        Args:
            graph: NetworkX图
            entity_id: 实体ID，None则生成整体报告

        Returns:
            安全报告
        """
        # 如果指定了实体，只分析该实体
        if entity_id:
            return self._generate_entity_security_report(graph, entity_id)

        # 否则生成整体报告
        return self._generate_overall_security_report(graph)

    def _generate_entity_security_report(
        self, graph: nx.MultiDiGraph, entity_id: str
    ) -> Dict[str, Any]:
        """
        生成实体安全报告

        Args:
            graph: NetworkX图
            entity_id: 实体ID

        Returns:
            实体安全报告
        """
        entity_data = graph.nodes.get(entity_id)
        if not entity_data:
            return {"error": f"Entity with ID {entity_id} not found"}

        entity_name = entity_data.get("name", "Unknown Entity")
        entity_type = entity_data.get("entity_type", "unknown")
        entity_properties = entity_data.get("properties", {})

        # 查找漏洞
        vulnerabilities = []
        for src, tgt, k, edge_data in graph.edges(keys=True, data=True):
            if (src == entity_id or tgt == entity_id) and edge_data.get(
                "relationship_type"
            ) == "has_vulnerability":
                # 获取漏洞实体
                vuln_id = src if tgt == entity_id else tgt
                vuln_data = graph.nodes.get(vuln_id)
                if vuln_data and vuln_data.get("entity_type") == "vulnerability":
                    vulnerabilities.append(
                        {
                            "id": vuln_id,
                            "name": vuln_data.get("name", "Unknown Vulnerability"),
                            "severity": vuln_data.get("properties", {}).get("severity", "medium"),
                            "type": vuln_data.get("properties", {}).get("type", ""),
                            "description": vuln_data.get("properties", {}).get("description", ""),
                        }
                    )

        # 查找安全控制
        security_controls = []
        for src, tgt, k, edge_data in graph.edges(keys=True, data=True):
            if edge_data.get("relationship_type") in ["protects", "mitigates"] and tgt == entity_id:
                # 获取安全控制实体
                control_id = src
                control_data = graph.nodes.get(control_id)
                if control_data:
                    security_controls.append(
                        {
                            "id": control_id,
                            "name": control_data.get("name", "Unknown Control"),
                            "type": control_data.get("entity_type", ""),
                            "effectiveness": control_data.get("properties", {}).get(
                                "effectiveness", 0.5
                            ),
                            "description": control_data.get("properties", {}).get(
                                "description", ""
                            ),
                        }
                    )

        # 生成漏洞修复建议
        recommendations = self.generate_vulnerability_recommendations(graph, entity_id)

        # 获取威胁路径
        threat_paths = []
        try:
            for node_id, node_data in graph.nodes(data=True):
                if node_data.get("entity_type") == "attack_pattern":
                    # 尝试查找从攻击模式到目标实体的路径
                    paths = self.reasoner.find_all_paths(graph, node_id, entity_id, max_depth=4)
                    for path in paths:
                        threat_paths.append(
                            {
                                "attack_pattern": node_data.get("name", "Unknown Attack"),
                                "path": [
                                    {
                                        "node": step.get("source", {}).get("name", ""),
                                        "relationship": (
                                            step.get("relationship", {}).get("type", "")
                                            if step.get("relationship")
                                            else None
                                        ),
                                    }
                                    for step in path
                                ],
                            }
                        )
        except Exception as e:
            logger.warning(f"Error finding threat paths: {e}")

        # 计算安全评分
        security_score = self._calculate_security_score(vulnerabilities, security_controls)

        # 生成报告
        return {
            "entity_id": entity_id,
            "name": entity_name,
            "type": entity_type,
            "properties": entity_properties,
            "security_score": security_score,
            "vulnerabilities": vulnerabilities,
            "security_controls": security_controls,
            "recommendations": recommendations,
            "threat_paths": threat_paths,
            "summary": self._generate_entity_summary(
                entity_name, entity_type, security_score, vulnerabilities, security_controls
            ),
        }

    def _generate_overall_security_report(self, graph: nx.MultiDiGraph) -> Dict[str, Any]:
        """
        生成整体安全报告

        Args:
            graph: NetworkX图

        Returns:
            整体安全报告
        """
        # 找出所有漏洞
        all_vulnerabilities = []
        vulnerability_counts = defaultdict(int)
        severity_counts = defaultdict(int)

        for node_id, node_data in graph.nodes(data=True):
            if node_data.get("entity_type") == "vulnerability":
                vuln = {
                    "id": node_id,
                    "name": node_data.get("name", "Unknown Vulnerability"),
                    "severity": node_data.get("properties", {}).get("severity", "medium"),
                    "type": node_data.get("properties", {}).get("type", ""),
                    "description": node_data.get("properties", {}).get("description", ""),
                }
                all_vulnerabilities.append(vuln)

                # 计数
                vulnerability_counts[vuln["type"]] += 1
                severity_counts[vuln["severity"]] += 1

        # 分析受影响的组件
        affected_components = []
        for src, tgt, k, edge_data in graph.edges(keys=True, data=True):
            if edge_data.get("relationship_type") == "has_vulnerability":
                # 获取受影响的组件
                component_id = src
                component_data = graph.nodes.get(component_id)
                vuln_id = tgt
                vuln_data = graph.nodes.get(vuln_id)

                if component_data and vuln_data:
                    component = {
                        "id": component_id,
                        "name": component_data.get("name", "Unknown Component"),
                        "type": component_data.get("entity_type", ""),
                        "vulnerability_count": sum(
                            1
                            for _, t, _, e in graph.out_edges(component_id, keys=True, data=True)
                            if e.get("relationship_type") == "has_vulnerability"
                        ),
                    }

                    if component not in affected_components:
                        affected_components.append(component)

        # 找出所有安全控制
        security_controls = []
        for node_id, node_data in graph.nodes(data=True):
            if node_data.get("entity_type") in ["security_control", "protection_mechanism"]:
                security_controls.append(
                    {
                        "id": node_id,
                        "name": node_data.get("name", "Unknown Control"),
                        "type": node_data.get("entity_type", ""),
                        "effectiveness": node_data.get("properties", {}).get("effectiveness", 0.5),
                        "description": node_data.get("properties", {}).get("description", ""),
                    }
                )

        # 分析攻击路径
        critical_paths = []
        try:
            # 查找高严重性漏洞和重要组件
            critical_vulns = [
                v["id"] for v in all_vulnerabilities if v["severity"] in ["critical", "high"]
            ]
            important_components = [
                node_id
                for node_id, node_data in graph.nodes(data=True)
                if node_data.get("properties", {}).get("is_critical", False)
            ]

            # 查找从攻击模式到重要组件的路径
            for node_id, node_data in graph.nodes(data=True):
                if node_data.get("entity_type") == "attack_pattern":
                    for target_id in important_components:
                        path = self.reasoner.find_shortest_path(
                            graph, node_id, target_id, max_depth=4
                        )
                        if path:
                            critical_paths.append(
                                {
                                    "attack_pattern": node_data.get("name", "Unknown Attack"),
                                    "target_component": graph.nodes[target_id].get(
                                        "name", "Unknown Component"
                                    ),
                                    "path": [
                                        {
                                            "node": step.get("source", {}).get("name", ""),
                                            "relationship": (
                                                step.get("relationship", {}).get("type", "")
                                                if step.get("relationship")
                                                else None
                                            ),
                                        }
                                        for step in path
                                    ],
                                }
                            )
        except Exception as e:
            logger.warning(f"Error finding critical paths: {e}")

        # 生成修复建议
        recommendations = self.generate_vulnerability_recommendations(graph)

        # 生成总体统计
        stats = {
            "total_vulnerabilities": len(all_vulnerabilities),
            "severity_distribution": dict(severity_counts),
            "vulnerability_types": dict(vulnerability_counts),
            "affected_components_count": len(affected_components),
            "security_controls_count": len(security_controls),
            "critical_paths_count": len(critical_paths),
        }

        # 计算总体安全评分
        overall_security_score = self._calculate_overall_security_score(
            all_vulnerabilities, security_controls, affected_components, critical_paths
        )

        # 生成报告
        return {
            "security_score": overall_security_score,
            "statistics": stats,
            "vulnerabilities": all_vulnerabilities,
            "affected_components": affected_components,
            "security_controls": security_controls,
            "critical_paths": critical_paths,
            "recommendations": recommendations,
            "summary": self._generate_overall_summary(stats, overall_security_score),
            "generation_time": datetime.datetime.now().isoformat(),
        }

    def _calculate_security_score(
        self, vulnerabilities: List[Dict[str, Any]], security_controls: List[Dict[str, Any]]
    ) -> float:
        """
        计算安全评分

        Args:
            vulnerabilities: 漏洞列表
            security_controls: 安全控制列表

        Returns:
            安全评分 (0-100)
        """
        # 如果没有漏洞，评分为100
        if not vulnerabilities:
            return 100.0

        # 计算基础分数（基于漏洞的严重程度）
        base_score = 100.0
        severity_weights = {"critical": 25.0, "high": 15.0, "medium": 8.0, "low": 3.0, "info": 1.0}

        for vuln in vulnerabilities:
            severity = vuln.get("severity", "medium").lower()
            weight = severity_weights.get(severity, 5.0)
            base_score -= weight

        # 安全控制可以提升分数
        control_boost = 0.0
        for control in security_controls:
            effectiveness = control.get("effectiveness", 0.5)
            # 每个有效的安全控制可以提升一部分分数
            control_boost += 2.0 * effectiveness

        # 计算最终分数（不超过100）
        final_score = max(0, min(100, base_score + control_boost))

        return round(final_score, 1)

    def _calculate_overall_security_score(
        self,
        vulnerabilities: List[Dict[str, Any]],
        security_controls: List[Dict[str, Any]],
        affected_components: List[Dict[str, Any]],
        critical_paths: List[Dict[str, Any]],
    ) -> float:
        """
        计算总体安全评分

        Args:
            vulnerabilities: 漏洞列表
            security_controls: 安全控制列表
            affected_components: 受影响组件列表
            critical_paths: 关键路径列表

        Returns:
            安全评分 (0-100)
        """
        # 如果没有漏洞，评分为100
        if not vulnerabilities:
            return 100.0

        # 计算基础分数（基于漏洞的严重程度）
        base_score = 100.0
        severity_weights = {"critical": 20.0, "high": 10.0, "medium": 5.0, "low": 2.0, "info": 0.5}

        for vuln in vulnerabilities:
            severity = vuln.get("severity", "medium").lower()
            weight = severity_weights.get(severity, 5.0)
            base_score -= weight

        # 安全控制可以提升分数
        control_boost = 0.0
        for control in security_controls:
            effectiveness = control.get("effectiveness", 0.5)
            # 每个有效的安全控制可以提升一部分分数
            control_boost += 1.5 * effectiveness

        # 受影响组件数量会降低分数
        component_factor = len(affected_components) * 0.5

        # 关键路径数量会降低分数
        path_factor = len(critical_paths) * 2.0

        # 计算最终分数（不超过100）
        final_score = max(0, min(100, base_score + control_boost - component_factor - path_factor))

        return round(final_score, 1)

    def _generate_entity_summary(
        self,
        entity_name: str,
        entity_type: str,
        security_score: float,
        vulnerabilities: List[Dict[str, Any]],
        security_controls: List[Dict[str, Any]],
    ) -> str:
        """
        生成实体安全总结

        Args:
            entity_name: 实体名称
            entity_type: 实体类型
            security_score: 安全评分
            vulnerabilities: 漏洞列表
            security_controls: 安全控制列表

        Returns:
            安全总结
        """
        # 格式化实体类型
        readable_type = entity_type.replace("_", " ").title()

        # 获取漏洞数量和严重程度
        vuln_count = len(vulnerabilities)
        high_severity_count = sum(
            1 for v in vulnerabilities if v.get("severity", "").lower() in ["critical", "high"]
        )

        # 评分等级
        score_rating = (
            "Excellent"
            if security_score >= 90
            else "Good"
            if security_score >= 70
            else "Fair"
            if security_score >= 50
            else "Poor"
        )

        # 构建摘要
        summary = f"Security Analysis for {entity_name} ({readable_type})\n\n"
        summary += f"Security Score: {security_score}/100 ({score_rating})\n"
        summary += (
            f"Vulnerabilities: {vuln_count} total, {high_severity_count} high/critical severity\n"
        )
        summary += f"Security Controls: {len(security_controls)} implemented\n\n"

        # 安全状态评估
        if security_score >= 90:
            summary += "This component has excellent security posture with minimal vulnerabilities and good protection mechanisms.\n"
        elif security_score >= 70:
            summary += "This component has good security posture but could benefit from addressing the identified vulnerabilities.\n"
        elif security_score >= 50:
            summary += "This component has moderate security issues that should be addressed in the near term.\n"
        else:
            summary += "This component has significant security concerns that require immediate attention.\n"

        # 主要问题和建议
        if vuln_count > 0:
            summary += "\nKey Vulnerabilities:\n"
            for i, vuln in enumerate(
                sorted(
                    vulnerabilities,
                    key=lambda v: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(
                        v.get("severity", "").lower(), 5
                    ),
                ),
                reverse=False,
            ):
                if i >= 3:  # 最多列出3个
                    summary += f"- And {vuln_count - 3} more...\n"
                    break
                summary += f"- {vuln.get('name', 'Unknown')}: {vuln.get('severity', '').upper()} severity\n"

        if len(security_controls) > 0:
            summary += "\nImplemented Security Controls:\n"
            for i, control in enumerate(security_controls):
                if i >= 3:  # 最多列出3个
                    summary += f"- And {len(security_controls) - 3} more...\n"
                    break
                summary += f"- {control.get('name', 'Unknown')} (Effectiveness: {int(control.get('effectiveness', 0.5) * 100)}%)\n"

        return summary

    def _generate_overall_summary(self, stats: Dict[str, Any], security_score: float) -> str:
        """
        生成总体安全总结

        Args:
            stats: 统计数据
            security_score: 安全评分

        Returns:
            安全总结
        """
        # 评分等级
        score_rating = (
            "Excellent"
            if security_score >= 90
            else "Good"
            if security_score >= 70
            else "Fair"
            if security_score >= 50
            else "Poor"
        )

        # 构建摘要
        summary = "Overall Security Analysis Summary\n\n"
        summary += f"Security Score: {security_score}/100 ({score_rating})\n\n"

        # 漏洞统计
        summary += "Vulnerability Statistics:\n"
        summary += f"- Total Vulnerabilities: {stats.get('total_vulnerabilities', 0)}\n"

        severity_dist = stats.get("severity_distribution", {})
        summary += f"- Critical: {severity_dist.get('critical', 0)}\n"
        summary += f"- High: {severity_dist.get('high', 0)}\n"
        summary += f"- Medium: {severity_dist.get('medium', 0)}\n"
        summary += f"- Low: {severity_dist.get('low', 0)}\n"

        # 组件和控制统计
        summary += f"\nAffected Components: {stats.get('affected_components_count', 0)}\n"
        summary += f"Security Controls: {stats.get('security_controls_count', 0)}\n"
        summary += f"Critical Attack Paths: {stats.get('critical_paths_count', 0)}\n\n"

        # 安全状态评估
        if security_score >= 90:
            summary += "Overall Security Assessment: Excellent\n"
            summary += "The system has a strong security posture with few vulnerabilities and good protection mechanisms in place.\n"
        elif security_score >= 70:
            summary += "Overall Security Assessment: Good\n"
            summary += "The system has a good security posture but has some vulnerabilities that should be addressed.\n"
        elif security_score >= 50:
            summary += "Overall Security Assessment: Fair\n"
            summary += "The system has moderate security issues that should be addressed to improve its security posture.\n"
        else:
            summary += "Overall Security Assessment: Poor\n"
            summary += (
                "The system has significant security concerns that require immediate attention.\n"
            )

        # 主要问题和建议
        summary += "\nRecommendations:\n"
        summary += "1. Address high and critical severity vulnerabilities first\n"
        summary += "2. Implement additional security controls for affected components\n"
        summary += "3. Perform regular security assessments to identify new vulnerabilities\n"

        return summary


class SecurityRecommendationEngine:
    """安全建议引擎，提供基于特定漏洞类型的安全建议"""

    def __init__(self, ontology_manager: SecurityOntologyManager = None) -> None:
        """
        初始化安全建议引擎

        Args:
            ontology_manager: 安全本体管理器
        """
        self.ontology_manager = ontology_manager or SecurityOntologyManager()

        # 初始化建议模板
        self.recommendation_templates = self._load_recommendation_templates()

        logger.info("初始化安全建议引擎")

    def _load_recommendation_templates(self) -> Dict[str, Dict[str, Any]]:
        """
        加载建议模板

        Returns:
            建议模板字典
        """
        # 默认建议模板
        templates = {
            "buffer_overflow": {
                "title": "Buffer Overflow Prevention",
                "description": "Buffer overflows occur when a program writes data beyond the allocated memory buffer's boundaries.",
                "remediation_steps": [
                    "Replace unsafe functions (strcpy, strcat, gets, sprintf) with safe alternatives (strncpy, strncat, fgets, snprintf)",
                    "Implement input validation to verify data length before processing",
                    "Use memory-safe programming languages when possible",
                    "Enable compiler protections like stack canaries, ASLR, and DEP",
                    "Consider using static analysis tools to identify buffer overflow vulnerabilities",
                ],
                "code_examples": {
                    "unsafe": "char buffer[10];\nstrcpy(buffer, user_input); // Unsafe - no bounds checking",
                    "safe": "char buffer[10];\nstrncpy(buffer, user_input, sizeof(buffer) - 1);\nbuffer[sizeof(buffer) - 1] = '\\0'; // Safe - with bounds checking",
                },
                "references": [
                    "https://owasp.org/www-community/vulnerabilities/Buffer_Overflow",
                    "https://cwe.mitre.org/data/definitions/120.html",
                ],
            },
            "integer_overflow": {
                "title": "Integer Overflow Prevention",
                "description": "Integer overflows occur when arithmetic operations produce results that exceed the maximum value for the integer type.",
                "remediation_steps": [
                    "Use appropriate sized integer types for expected value ranges",
                    "Add validation checks before performing arithmetic operations",
                    "Consider using languages with built-in overflow protection",
                    "Use safe integer libraries that prevent overflow",
                    "Implement proper error handling for arithmetic operations",
                ],
                "code_examples": {
                    "unsafe": "int result = a + b; // No overflow checking",
                    "safe": "if (a > INT_MAX - b) {\n    // Handle error - would overflow\n} else {\n    int result = a + b; // Safe\n}",
                },
                "references": ["https://cwe.mitre.org/data/definitions/190.html"],
            },
            "sql_injection": {
                "title": "SQL Injection Prevention",
                "description": "SQL injection occurs when untrusted data is sent to an interpreter as part of a command or query.",
                "remediation_steps": [
                    "Use parameterized queries (prepared statements) for all database operations",
                    "Apply input validation and sanitization for any user-supplied data",
                    "Use ORM frameworks that handle SQL escaping automatically",
                    "Implement the principle of least privilege for database accounts",
                    "Avoid dynamic SQL queries constructed with string concatenation",
                ],
                "code_examples": {
                    "unsafe": 'String query = "SELECT * FROM users WHERE username = \'" + username + "\'";\n// Unsafe - direct string concatenation',
                    "safe": 'PreparedStatement stmt = conn.prepareStatement("SELECT * FROM users WHERE username = ?");\nstmt.setString(1, username);\n// Safe - parameterized query',
                },
                "references": [
                    "https://owasp.org/www-community/attacks/SQL_Injection",
                    "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html",
                ],
            },
            "cross_site_scripting": {
                "title": "Cross-Site Scripting (XSS) Prevention",
                "description": "XSS vulnerabilities allow attackers to inject client-side scripts into web pages viewed by users.",
                "remediation_steps": [
                    "Implement context-appropriate output encoding for all user-generated content",
                    "Use Content Security Policy (CSP) headers to restrict script execution",
                    "Validate and sanitize all user inputs on the server side",
                    "Use modern web frameworks with built-in XSS protections",
                    "Implement HTTPOnly and Secure flags for sensitive cookies",
                ],
                "code_examples": {
                    "unsafe": "element.innerHTML = userInput; // Unsafe - direct insertion",
                    "safe": "element.textContent = userInput; // Safe - automatically encoded\n// Or use a library: element.innerHTML = DOMPurify.sanitize(userInput);",
                },
                "references": [
                    "https://owasp.org/www-community/attacks/xss/",
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html",
                ],
            },
            "insecure_cryptography": {
                "title": "Cryptographic Implementation Security",
                "description": "Insecure cryptographic implementations can lead to data exposure and system compromise.",
                "remediation_steps": [
                    "Use strong, industry-standard cryptographic algorithms (AES, RSA, ECDSA)",
                    "Implement proper key management (generation, storage, rotation)",
                    "Avoid implementing your own cryptographic algorithms",
                    "Use appropriate key sizes and initialization vectors",
                    "Keep cryptographic libraries updated to address known vulnerabilities",
                ],
                "code_examples": {
                    "unsafe": "// Using outdated MD5 hashing\nString hash = md5(password);",
                    "safe": "// Using modern hashing with salt\nString hash = BCrypt.hashpw(password, BCrypt.gensalt());",
                },
                "references": [
                    "https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html",
                    "https://cwe.mitre.org/data/definitions/327.html",
                ],
            },
            "use_after_free": {
                "title": "Use-After-Free Prevention",
                "description": "Use-after-free vulnerabilities occur when a program continues to use memory after it has been freed.",
                "remediation_steps": [
                    "Set pointers to NULL immediately after freeing them",
                    "Implement proper object lifecycle management",
                    "Use memory-safe programming languages when possible",
                    "Consider smart pointers and RAII design pattern",
                    "Use static analysis tools to detect potential UAF issues",
                ],
                "code_examples": {
                    "unsafe": 'free(ptr);\n// ... some code ...\nprintf("%s", ptr); // Unsafe - using freed memory',
                    "safe": 'free(ptr);\nptr = NULL; // Set to NULL after freeing\n// ... some code ...\nif (ptr) { // Check before using\n    printf("%s", ptr);\n}',
                },
                "references": ["https://cwe.mitre.org/data/definitions/416.html"],
            },
        }

        return templates

    def get_recommendation_for_vulnerability(
        self, vulnerability_type: str, vulnerability_properties: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """
        获取针对特定漏洞类型的建议

        Args:
            vulnerability_type: 漏洞类型
            vulnerability_properties: 漏洞属性

        Returns:
            安全建议
        """
        vuln_type_lower = vulnerability_type.lower()
        properties = vulnerability_properties or {}

        # 匹配建议模板
        template = None
        if "buffer overflow" in vuln_type_lower or "buffer_overflow" in vuln_type_lower:
            template = self.recommendation_templates.get("buffer_overflow")
        elif "integer overflow" in vuln_type_lower or "integer_overflow" in vuln_type_lower:
            template = self.recommendation_templates.get("integer_overflow")
        elif "sql injection" in vuln_type_lower or "sqli" in vuln_type_lower:
            template = self.recommendation_templates.get("sql_injection")
        elif "cross site scripting" in vuln_type_lower or "xss" in vuln_type_lower:
            template = self.recommendation_templates.get("cross_site_scripting")
        elif (
            "crypto" in vuln_type_lower
            or "cipher" in vuln_type_lower
            or "encryption" in vuln_type_lower
        ):
            template = self.recommendation_templates.get("insecure_cryptography")
        elif "use after free" in vuln_type_lower or "use_after_free" in vuln_type_lower:
            template = self.recommendation_templates.get("use_after_free")

        # 如果没有匹配的模板，使用通用建议
        if not template:
            return self._generate_generic_recommendation(vulnerability_type, properties)

        # 构建建议
        recommendation = template.copy()

        # 添加漏洞特定信息（如果有的话）
        if "cwe_id" in properties:
            recommendation["cwe_id"] = properties["cwe_id"]
        if "cve_id" in properties:
            recommendation["cve_id"] = properties["cve_id"]

        # 添加严重性信息
        recommendation["severity"] = properties.get("severity", "medium")

        # 添加影响信息
        if "impact" in properties:
            recommendation["impact"] = properties["impact"]

        # 添加额外的缓解措施
        if "mitigation" in properties:
            recommendation["additional_mitigation"] = properties["mitigation"]

        return recommendation

    def _generate_generic_recommendation(
        self, vulnerability_type: str, properties: Dict[str, Any]
    ) -> Dict[str, Any]:
        """
        生成通用安全建议

        Args:
            vulnerability_type: 漏洞类型
            properties: 漏洞属性

        Returns:
            通用安全建议
        """
        return {
            "title": f"{vulnerability_type.title()} Mitigation",
            "description": f"Addressing {vulnerability_type} vulnerabilities requires careful implementation of security controls.",
            "remediation_steps": [
                "Review the affected code or component for security issues",
                "Implement input validation for all user-supplied data",
                "Follow the principle of least privilege",
                "Keep software and libraries updated to the latest secure versions",
                "Consider using static analysis tools to identify similar vulnerabilities",
            ],
            "severity": properties.get("severity", "medium"),
            "cwe_id": properties.get("cwe_id", ""),
            "cve_id": properties.get("cve_id", ""),
            "references": [
                "https://owasp.org/www-community/vulnerabilities/",
                "https://cwe.mitre.org/",
            ],
        }

    def get_recommendations_by_cwe(self, cwe_id: str) -> Dict[str, Any]:
        """
        根据CWE ID获取安全建议

        Args:
            cwe_id: CWE ID

        Returns:
            安全建议
        """
        # 根据CWE类型生成建议
        cwe_map = {
            "CWE-120": "buffer_overflow",
            "CWE-121": "buffer_overflow",
            "CWE-122": "buffer_overflow",
            "CWE-190": "integer_overflow",
            "CWE-191": "integer_overflow",
            "CWE-89": "sql_injection",
            "CWE-79": "cross_site_scripting",
            "CWE-416": "use_after_free",
            "CWE-327": "insecure_cryptography",
            "CWE-328": "insecure_cryptography",
        }

        vuln_type = cwe_map.get(cwe_id)
        if vuln_type and vuln_type in self.recommendation_templates:
            recommendation = self.recommendation_templates[vuln_type].copy()
            recommendation["cwe_id"] = cwe_id
            return recommendation

        # 通用建议
        return {
            "title": f"Security Recommendations for {cwe_id}",
            "description": f"Addressing vulnerabilities related to {cwe_id} requires following secure coding practices.",
            "remediation_steps": [
                "Review CWE documentation for specific mitigation strategies",
                "Implement proper input validation and output encoding",
                "Follow the principle of least privilege",
                "Conduct thorough code reviews and security testing",
                "Keep software and dependencies updated",
            ],
            "cwe_id": cwe_id,
            "references": [
                f"https://cwe.mitre.org/data/definitions/{cwe_id.replace('CWE-', '')}.html",
                "https://owasp.org/www-project-top-ten/",
            ],
        }
