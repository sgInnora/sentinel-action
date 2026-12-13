#!/usr/bin/env python3
"""
智能合约专用分析器

专门处理智能合约文件的分析器，提供深度的合约分析功能。
包括合约结构分析、函数分析、状态变量分析等。

功能特性:
- 合约结构深度解析
- 函数调用图分析
- 状态变量依赖分析
- 继承关系分析
- 事件和修饰符分析

作者: Claude
日期: 2025-06-07
版本: 1.0.0
"""

import ast
import json
import logging
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# 导入Web3分析器基类
from .web3_analyzer import Web3Analyzer


logger = logging.getLogger(__name__)


class ContractAnalyzer(Web3Analyzer):
    """
    智能合约专用分析器

    专门处理智能合约文件的分析，提供深度的合约结构分析、
    函数分析、安全漏洞检测等功能。
    """

    def __init__(self, config: Optional[Dict] = None) -> None:
        """
        初始化合约分析器

        Args:
            config: 分析器配置参数
        """
        super().__init__(config)
        self.supported_formats = [".sol", ".vy", ".yul"]

        # 合约特有配置
        self.analyze_inheritance = config.get("analyze_inheritance", True) if config else True
        self.analyze_call_graph = config.get("analyze_call_graph", True) if config else True
        self.check_gas_optimization = config.get("check_gas_optimization", True) if config else True

        logger.info("智能合约专用分析器初始化完成")

    def analyze_file(self, file_path: str, context: Optional[Any] = None) -> Dict[str, Any]:
        """
        分析智能合约文件

        Args:
            file_path: 合约文件路径
            context: 分析上下文

        Returns:
            Dict[str, Any]: 分析结果
        """
        start_time = time.time()

        try:
            # 验证合约文件
            if not self._validate_contract_file(file_path):
                raise ValueError(f"无效的智能合约文件: {file_path}")

            logger.info(f"开始分析智能合约文件: {file_path}")

            # 执行合约特有的分析流程
            result = self._execute_contract_analysis(file_path, context)

            # 计算分析时间
            analysis_time = time.time() - start_time
            result["analysis_time"] = analysis_time

            logger.info(f"智能合约文件分析完成，耗时: {analysis_time:.2f}秒")

            return result

        except Exception as e:
            logger.error(f"智能合约文件分析失败: {e!s}")
            return {
                "status": "failed",
                "error": str(e),
                "analysis_time": time.time() - start_time,
                "file_path": file_path,
            }

    def _validate_contract_file(self, file_path: str) -> bool:
        """
        验证智能合约文件有效性

        Args:
            file_path: 文件路径

        Returns:
            bool: 是否为有效的智能合约文件
        """
        try:
            # 检查文件存在性和扩展名
            if not os.path.exists(file_path):
                return False

            file_ext = os.path.splitext(file_path)[1].lower()
            if file_ext not in self.supported_formats:
                return False

            # 检查文件内容是否包含合约代码
            with open(file_path, encoding="utf-8") as f:
                content = f.read(500)  # 读取前500字符

                # Solidity合约标识
                if "pragma solidity" in content.lower() or "contract " in content.lower():
                    return True

                # Vyper合约标识
                if "@external" in content or "@internal" in content:
                    return True

                # Yul合约标识
                if "object " in content and "{" in content:
                    return True

            return False

        except Exception as e:
            logger.error(f"合约文件验证失败: {e}")
            return False

    def _execute_contract_analysis(self, file_path: str, context: Any) -> Dict[str, Any]:
        """
        执行合约特有的分析流程

        Args:
            file_path: 合约文件路径
            context: 分析上下文

        Returns:
            Dict[str, Any]: 分析结果
        """
        result = {
            "status": "running",
            "file_path": file_path,
            "file_type": "smart_contract",
            "contract_info": {},
            "structure_analysis": {},
            "function_analysis": {},
            "security_analysis": {},
            "gas_analysis": {},
            "findings": [],
            "security_issues": [],
        }

        # 1. 基础合约信息
        logger.info("正在分析合约基础信息...")
        result["contract_info"] = self._analyze_contract_info(file_path)

        # 2. 合约结构分析
        logger.info("正在分析合约结构...")
        result["structure_analysis"] = self._analyze_contract_structure(file_path)

        # 3. 函数分析
        logger.info("正在分析函数...")
        result["function_analysis"] = self._analyze_functions(file_path)

        # 4. 继承关系分析
        if self.analyze_inheritance:
            logger.info("正在分析继承关系...")
            result["inheritance_analysis"] = self._analyze_inheritance(file_path)

        # 5. 调用图分析
        if self.analyze_call_graph:
            logger.info("正在分析函数调用图...")
            result["call_graph_analysis"] = self._analyze_call_graph(file_path)

        # 6. Gas优化分析
        if self.check_gas_optimization:
            logger.info("正在分析Gas优化...")
            result["gas_analysis"] = self._analyze_gas_optimization(file_path)

        # 7. 安全漏洞检测
        logger.info("正在执行安全漏洞检测...")
        security_result = self._perform_security_detection(file_path)
        result["security_analysis"] = security_result
        result["findings"].extend(security_result.get("findings", []))
        result["security_issues"].extend(security_result.get("security_issues", []))

        result["status"] = "completed"
        result["summary"] = self._generate_contract_summary(result)

        return result

    def _analyze_contract_info(self, file_path: str) -> Dict[str, Any]:
        """分析合约基础信息"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            info = {
                "file_name": os.path.basename(file_path),
                "file_size": len(content),
                "line_count": len(content.split("\n")),
                "language": self._detect_language(content),
                "pragma_version": self._extract_pragma_version(content),
                "imports": self._extract_imports(content),
                "contracts": self._extract_contracts(content),
                "interfaces": self._extract_interfaces(content),
                "libraries": self._extract_libraries(content),
            }

            return info

        except Exception as e:
            logger.error(f"合约信息分析失败: {e}")
            return {"error": str(e)}

    def _extract_pragma_version(self, content: str) -> str:
        """提取pragma版本"""
        pragma_pattern = r"pragma\s+solidity\s+([^;]+);"
        match = re.search(pragma_pattern, content, re.IGNORECASE)
        return match.group(1).strip() if match else "unknown"

    def _extract_imports(self, content: str) -> List[str]:
        """提取import语句"""
        import_pattern = r'import\s+["\']([^"\']+)["\']'
        imports = re.findall(import_pattern, content)
        return imports

    def _extract_contracts(self, content: str) -> List[Dict[str, Any]]:
        """提取合约定义"""
        contracts = []
        contract_pattern = r"contract\s+(\w+)(?:\s+is\s+([^{]+))?\s*{"

        for match in re.finditer(contract_pattern, content, re.IGNORECASE):
            contract_name = match.group(1)
            inheritance = match.group(2).strip() if match.group(2) else None

            contracts.append(
                {
                    "name": contract_name,
                    "inheritance": inheritance.split(",") if inheritance else [],
                    "start_line": content[: match.start()].count("\n") + 1,
                }
            )

        return contracts

    def _extract_interfaces(self, content: str) -> List[str]:
        """提取接口定义"""
        interface_pattern = r"interface\s+(\w+)"
        interfaces = re.findall(interface_pattern, content, re.IGNORECASE)
        return interfaces

    def _extract_libraries(self, content: str) -> List[str]:
        """提取库定义"""
        library_pattern = r"library\s+(\w+)"
        libraries = re.findall(library_pattern, content, re.IGNORECASE)
        return libraries

    def _analyze_contract_structure(self, file_path: str) -> Dict[str, Any]:
        """分析合约结构"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            structure = {
                "state_variables": self._extract_state_variables(content),
                "events": self._extract_events(content),
                "modifiers": self._extract_modifiers(content),
                "enums": self._extract_enums(content),
                "structs": self._extract_structs(content),
            }

            return structure

        except Exception as e:
            logger.error(f"合约结构分析失败: {e}")
            return {"error": str(e)}

    def _extract_state_variables(self, content: str) -> List[Dict[str, Any]]:
        """提取状态变量"""
        state_vars = []

        # 简化的状态变量模式匹配
        var_pattern = r"(uint\d*|int\d*|bool|address|string|bytes\d*|mapping\([^)]+\))\s+(public|private|internal)?\s+(\w+)"

        for match in re.finditer(var_pattern, content):
            var_type = match.group(1)
            visibility = match.group(2) or "internal"
            var_name = match.group(3)

            state_vars.append({"name": var_name, "type": var_type, "visibility": visibility})

        return state_vars

    def _extract_events(self, content: str) -> List[Dict[str, Any]]:
        """提取事件定义"""
        events = []
        event_pattern = r"event\s+(\w+)\s*\(([^)]*)\)"

        for match in re.finditer(event_pattern, content, re.IGNORECASE):
            event_name = match.group(1)
            parameters = match.group(2).strip()

            events.append({"name": event_name, "parameters": parameters})

        return events

    def _extract_modifiers(self, content: str) -> List[str]:
        """提取修饰符定义"""
        modifier_pattern = r"modifier\s+(\w+)"
        modifiers = re.findall(modifier_pattern, content, re.IGNORECASE)
        return modifiers

    def _extract_enums(self, content: str) -> List[str]:
        """提取枚举定义"""
        enum_pattern = r"enum\s+(\w+)"
        enums = re.findall(enum_pattern, content, re.IGNORECASE)
        return enums

    def _extract_structs(self, content: str) -> List[str]:
        """提取结构体定义"""
        struct_pattern = r"struct\s+(\w+)"
        structs = re.findall(struct_pattern, content, re.IGNORECASE)
        return structs

    def _analyze_functions(self, file_path: str) -> Dict[str, Any]:
        """分析函数"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            functions = []

            # 函数模式匹配
            function_pattern = r"function\s+(\w+)\s*\(([^)]*)\)\s*(public|private|internal|external)?\s*(view|pure|payable)?\s*(returns\s*\([^)]*\))?"

            for match in re.finditer(function_pattern, content, re.IGNORECASE):
                func_name = match.group(1)
                parameters = match.group(2).strip()
                visibility = match.group(3) or "internal"
                state_mutability = match.group(4) or ""
                returns = match.group(5) or ""

                # 计算函数复杂度
                func_start = match.start()
                func_body = self._extract_function_body(content, func_start)
                complexity = self._calculate_complexity(func_body)

                functions.append(
                    {
                        "name": func_name,
                        "parameters": parameters,
                        "visibility": visibility,
                        "state_mutability": state_mutability,
                        "returns": returns,
                        "complexity": complexity,
                        "line_count": len(func_body.split("\n")) if func_body else 0,
                    }
                )

            return {
                "total_functions": len(functions),
                "functions": functions,
                "visibility_distribution": self._analyze_visibility_distribution(functions),
                "complexity_stats": self._analyze_complexity_stats(functions),
            }

        except Exception as e:
            logger.error(f"函数分析失败: {e}")
            return {"error": str(e)}

    def _extract_function_body(self, content: str, start_pos: int) -> str:
        """提取函数体内容"""
        try:
            # 从函数声明开始查找函数体
            remaining_content = content[start_pos:]

            # 查找函数体开始的大括号
            brace_start = remaining_content.find("{")
            if brace_start == -1:
                return ""

            # 计算匹配的大括号
            brace_count = 0
            body_start = start_pos + brace_start
            body_end = body_start

            for i, char in enumerate(content[body_start:]):
                if char == "{":
                    brace_count += 1
                elif char == "}":
                    brace_count -= 1
                    if brace_count == 0:
                        body_end = body_start + i + 1
                        break

            return content[body_start:body_end]

        except Exception as e:
            logger.warning(f"函数体提取失败: {e}")
            return ""

    def _calculate_complexity(self, func_body: str) -> int:
        """计算函数复杂度"""
        if not func_body:
            return 0

        complexity = 1  # 基础复杂度

        # 分支语句增加复杂度
        branch_keywords = ["if", "else", "while", "for", "switch", "case"]
        for keyword in branch_keywords:
            complexity += len(re.findall(rf"\b{keyword}\b", func_body, re.IGNORECASE))

        return complexity

    def _analyze_visibility_distribution(self, functions: List[Dict]) -> Dict[str, int]:
        """分析函数可见性分布"""
        distribution = {"public": 0, "private": 0, "internal": 0, "external": 0}

        for func in functions:
            visibility = func.get("visibility", "internal")
            distribution[visibility] = distribution.get(visibility, 0) + 1

        return distribution

    def _analyze_complexity_stats(self, functions: List[Dict]) -> Dict[str, float]:
        """分析复杂度统计"""
        if not functions:
            return {"average": 0, "max": 0, "min": 0}

        complexities = [func.get("complexity", 0) for func in functions]

        return {
            "average": sum(complexities) / len(complexities),
            "max": max(complexities),
            "min": min(complexities),
        }

    def _analyze_inheritance(self, file_path: str) -> Dict[str, Any]:
        """分析继承关系"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            inheritance_tree = {}

            # 提取继承关系
            contract_pattern = r"contract\s+(\w+)(?:\s+is\s+([^{]+))?\s*{"

            for match in re.finditer(contract_pattern, content, re.IGNORECASE):
                contract_name = match.group(1)
                inheritance = match.group(2)

                if inheritance:
                    parents = [parent.strip() for parent in inheritance.split(",")]
                    inheritance_tree[contract_name] = parents
                else:
                    inheritance_tree[contract_name] = []

            return {
                "inheritance_tree": inheritance_tree,
                "max_depth": self._calculate_inheritance_depth(inheritance_tree),
                "total_contracts": len(inheritance_tree),
            }

        except Exception as e:
            logger.error(f"继承关系分析失败: {e}")
            return {"error": str(e)}

    def _calculate_inheritance_depth(self, inheritance_tree: Dict[str, List[str]]) -> int:
        """计算继承深度"""

        def get_depth(contract: Any, visited: Optional[Any] = None) -> int:
            if visited is None:
                visited = set()

            if contract in visited:
                return 0  # 循环继承

            visited.add(contract)
            parents = inheritance_tree.get(contract, [])

            if not parents:
                return 1

            max_parent_depth = max(get_depth(parent, visited.copy()) for parent in parents)
            return max_parent_depth + 1

        if not inheritance_tree:
            return 0

        return max(get_depth(contract) for contract in inheritance_tree.keys())

    def _analyze_call_graph(self, file_path: str) -> Dict[str, Any]:
        """分析函数调用图"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            # 简化的调用图分析
            call_graph = {}

            # 提取所有函数调用
            function_call_pattern = r"(\w+)\s*\("
            all_calls = re.findall(function_call_pattern, content)

            # 统计调用频率
            call_frequency = {}
            for call in all_calls:
                call_frequency[call] = call_frequency.get(call, 0) + 1

            return {
                "total_calls": len(all_calls),
                "unique_calls": len(call_frequency),
                "most_called": sorted(call_frequency.items(), key=lambda x: x[1], reverse=True)[
                    :10
                ],
                "call_frequency": call_frequency,
            }

        except Exception as e:
            logger.error(f"调用图分析失败: {e}")
            return {"error": str(e)}

    def _analyze_gas_optimization(self, file_path: str) -> Dict[str, Any]:
        """分析Gas优化"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            optimizations = []

            # Gas优化检查模式
            optimization_patterns = {
                "storage_to_memory": {
                    "pattern": r"storage\s+\w+\s*=",
                    "suggestion": "考虑使用memory而不是storage变量",
                },
                "loop_optimization": {
                    "pattern": r"for\s*\([^)]*\.length[^)]*\)",
                    "suggestion": "在循环中缓存数组长度",
                },
                "redundant_checks": {
                    "pattern": r"require\([^)]*&&[^)]*\)",
                    "suggestion": "考虑分离require检查以优化gas",
                },
                "string_comparison": {
                    "pattern": r'==\s*["\'][^"\']+["\']',
                    "suggestion": "使用bytes32进行字符串比较",
                },
            }

            for check_name, check_info in optimization_patterns.items():
                matches = re.findall(check_info["pattern"], content, re.IGNORECASE)
                if matches:
                    optimizations.append(
                        {
                            "type": check_name,
                            "count": len(matches),
                            "suggestion": check_info["suggestion"],
                            "severity": "low",
                        }
                    )

            return {
                "total_optimizations": len(optimizations),
                "optimizations": optimizations,
                "gas_efficiency_score": self._calculate_gas_score(optimizations),
            }

        except Exception as e:
            logger.error(f"Gas优化分析失败: {e}")
            return {"error": str(e)}

    def _calculate_gas_score(self, optimizations: List[Dict]) -> float:
        """计算Gas效率评分"""
        if not optimizations:
            return 100.0

        # 根据优化建议数量计算评分
        penalty = min(len(optimizations) * 10, 50)  # 最多扣50分
        return max(50.0, 100.0 - penalty)

    def _perform_security_detection(self, file_path: str) -> Dict[str, Any]:
        """执行安全漏洞检测"""
        try:
            with open(file_path, encoding="utf-8") as f:
                content = f.read()

            findings = []
            security_issues = []

            # 常见安全漏洞检测模式
            security_patterns = {
                "reentrancy": {
                    "pattern": r"\.call\s*\(",
                    "severity": "high",
                    "description": "潜在的重入攻击风险",
                },
                "unchecked_call": {
                    "pattern": r"\.call\s*\([^)]*\)\s*;",
                    "severity": "medium",
                    "description": "未检查的外部调用返回值",
                },
                "tx_origin": {
                    "pattern": r"tx\.origin",
                    "severity": "high",
                    "description": "使用tx.origin进行授权检查",
                },
                "timestamp_dependence": {
                    "pattern": r"block\.timestamp|now\b",
                    "severity": "medium",
                    "description": "依赖时间戳的潜在风险",
                },
                "integer_overflow": {
                    "pattern": r"\+\+|\-\-|\+|\-|\*|\/(?!\*)",
                    "severity": "medium",
                    "description": "潜在的整数溢出风险",
                },
            }

            for vuln_type, vuln_info in security_patterns.items():
                matches = re.findall(vuln_info["pattern"], content, re.IGNORECASE)
                if matches:
                    finding = {
                        "type": vuln_type,
                        "severity": vuln_info["severity"],
                        "description": vuln_info["description"],
                        "count": len(matches),
                        "recommendation": f"审查并修复{vuln_info['description']}",
                    }
                    findings.append(finding)

                    if vuln_info["severity"] in ["high", "critical"]:
                        security_issues.append(
                            {
                                "severity": vuln_info["severity"],
                                "category": vuln_type,
                                "title": vuln_info["description"],
                                "count": len(matches),
                            }
                        )

            return {
                "findings": findings,
                "security_issues": security_issues,
                "risk_score": self._calculate_risk_score(findings),
            }

        except Exception as e:
            logger.error(f"安全检测失败: {e}")
            return {"error": str(e), "findings": [], "security_issues": []}

    def _calculate_risk_score(self, findings: List[Dict]) -> float:
        """计算风险评分"""
        if not findings:
            return 0.0

        score = 0.0
        severity_weights = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}

        for finding in findings:
            severity = finding.get("severity", "low")
            count = finding.get("count", 1)
            score += severity_weights.get(severity, 1.0) * count

        return min(100.0, score)  # 最高100分

    def _generate_contract_summary(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """生成合约分析摘要"""
        try:
            contract_info = result.get("contract_info", {})
            function_analysis = result.get("function_analysis", {})
            security_analysis = result.get("security_analysis", {})
            gas_analysis = result.get("gas_analysis", {})

            summary = {
                "file_name": contract_info.get("file_name", "unknown"),
                "language": contract_info.get("language", "unknown"),
                "total_contracts": len(contract_info.get("contracts", [])),
                "total_functions": function_analysis.get("total_functions", 0),
                "security_issues_count": len(result["security_issues"]),
                "findings_count": len(result["findings"]),
                "risk_score": security_analysis.get("risk_score", 0),
                "gas_efficiency_score": gas_analysis.get("gas_efficiency_score", 100),
                "overall_grade": self._calculate_overall_grade(
                    security_analysis.get("risk_score", 0),
                    gas_analysis.get("gas_efficiency_score", 100),
                ),
            }

            return summary

        except Exception as e:
            logger.error(f"摘要生成失败: {e}")
            return {"error": str(e)}

    def _calculate_overall_grade(self, risk_score: float, gas_score: float) -> str:
        """计算总体评级"""
        # 风险评分越高越差，Gas评分越高越好
        overall_score = (100 - risk_score + gas_score) / 2

        if overall_score >= 90:
            return "A"
        if overall_score >= 80:
            return "B"
        if overall_score >= 70:
            return "C"
        if overall_score >= 60:
            return "D"
        return "F"
