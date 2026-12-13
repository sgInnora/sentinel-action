"""
Ghidra结果解析器
==============

解析Ghidra分析脚本的输出结果，标准化数据格式。

主要功能:
- JSON结果解析和验证
- 结果数据标准化
- 错误处理和恢复
- 数据质量评估
"""

import json
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


@dataclass
class ParsedFunction:
    """解析的函数信息"""

    name: str
    entry_point: str
    size: int
    is_library: bool = False
    is_thunk: bool = False
    return_type: str = ""
    parameters: List[Dict[str, Any]] = field(default_factory=list)
    local_variables: List[Dict[str, Any]] = field(default_factory=list)
    callers: List[str] = field(default_factory=list)
    callees: List[str] = field(default_factory=list)


@dataclass
class ParsedString:
    """解析的字符串信息"""

    address: str
    value: str
    length: int
    category: str = "general"
    risk_level: str = "none"
    encoding: str = "ascii"


@dataclass
class SecurityFeature:
    """安全特性"""

    name: str
    status: str
    details: str = ""


@dataclass
class VulnerabilityFinding:
    """漏洞发现"""

    type: str
    severity: str
    description: str
    location: Optional[str] = None
    confidence: float = 0.0


@dataclass
class GhidraAnalysisResult:
    """Ghidra分析结果"""

    success: bool
    analysis_type: str
    timestamp: str
    program_info: Dict[str, Any] = field(default_factory=dict)
    functions: List[ParsedFunction] = field(default_factory=list)
    strings: List[ParsedString] = field(default_factory=list)
    imports: List[Dict[str, Any]] = field(default_factory=list)
    exports: List[Dict[str, Any]] = field(default_factory=list)
    memory_blocks: List[Dict[str, Any]] = field(default_factory=list)
    cross_references: List[Dict[str, Any]] = field(default_factory=list)
    security_features: List[SecurityFeature] = field(default_factory=list)
    vulnerabilities: List[VulnerabilityFinding] = field(default_factory=list)
    code_flow: Dict[str, Any] = field(default_factory=dict)
    data_flow: Dict[str, Any] = field(default_factory=dict)
    statistics: Dict[str, Any] = field(default_factory=dict)
    raw_data: Dict[str, Any] = field(default_factory=dict)
    parsing_errors: List[str] = field(default_factory=list)


class GhidraResultParser:
    """Ghidra结果解析器"""

    def __init__(self) -> None:
        """初始化解析器"""
        self.parsing_rules = {
            "functions": self._parse_functions,
            "strings": self._parse_strings,
            "imports": self._parse_imports,
            "exports": self._parse_exports,
            "memory_blocks": self._parse_memory_blocks,
            "cross_references": self._parse_cross_references,
            "security_features": self._parse_security_features,
            "vulnerabilities": self._parse_vulnerabilities,
            "code_flow": self._parse_code_flow,
            "data_flow": self._parse_data_flow,
        }

    async def parse_analysis_result(self, ghidra_output: Dict[str, Any]) -> GhidraAnalysisResult:
        """
        解析Ghidra分析结果

        Args:
            ghidra_output: Ghidra原始输出

        Returns:
            解析后的结果对象
        """
        try:
            # 提取基本信息
            result = GhidraAnalysisResult(
                success=True, analysis_type="unknown", timestamp=datetime.now().isoformat()
            )

            # 解析原始数据
            raw_ghidra_data = ghidra_output.get("ghidra_output", {})
            if isinstance(raw_ghidra_data, str):
                try:
                    raw_ghidra_data = json.loads(raw_ghidra_data)
                except json.JSONDecodeError as e:
                    logger.error(f"JSON解析失败: {e}")
                    result.parsing_errors.append(f"JSON解析失败: {e}")
                    raw_ghidra_data = {}

            result.raw_data = raw_ghidra_data

            # 提取基本属性
            result.analysis_type = raw_ghidra_data.get("analysis_type", "unknown")
            result.timestamp = raw_ghidra_data.get("timestamp", result.timestamp)

            # 解析程序信息
            if "program_info" in raw_ghidra_data:
                result.program_info = self._parse_program_info(raw_ghidra_data["program_info"])

            # 解析各个部分
            for section_name, parser_func in self.parsing_rules.items():
                try:
                    if section_name in raw_ghidra_data:
                        parsed_data = await parser_func(raw_ghidra_data[section_name])
                        setattr(result, section_name.replace("_analysis", ""), parsed_data)
                    elif f"{section_name}_analysis" in raw_ghidra_data:
                        parsed_data = await parser_func(raw_ghidra_data[f"{section_name}_analysis"])
                        setattr(result, section_name, parsed_data)
                except Exception as e:
                    error_msg = f"解析{section_name}失败: {e}"
                    logger.warning(error_msg)
                    result.parsing_errors.append(error_msg)

            # 生成统计信息
            result.statistics = self._generate_statistics(result)

            # 验证结果质量
            self._validate_result_quality(result)

            logger.info(f"Ghidra结果解析完成，类型: {result.analysis_type}")
            return result

        except Exception as e:
            logger.error(f"解析Ghidra结果失败: {e}")
            error_result = GhidraAnalysisResult(
                success=False, analysis_type="error", timestamp=datetime.now().isoformat()
            )
            error_result.parsing_errors.append(f"解析失败: {e}")
            return error_result

    def _parse_program_info(self, program_info: Dict[str, Any]) -> Dict[str, Any]:
        """解析程序基本信息"""
        parsed_info = {
            "name": program_info.get("name", "unknown"),
            "md5": program_info.get("md5", ""),
            "sha256": program_info.get("sha256", ""),
            "creation_date": program_info.get("creation_date", ""),
            "language_id": program_info.get("language_id", ""),
            "compiler": program_info.get("compiler", ""),
            "executable_format": program_info.get("executable_format", ""),
            "architecture": program_info.get("architecture", {}),
            "size": 0,
        }

        # 计算总大小
        if "memory_blocks" in program_info:
            total_size = 0
            for block in program_info["memory_blocks"]:
                if isinstance(block.get("size"), (int, str)):
                    try:
                        total_size += int(block["size"])
                    except (ValueError, TypeError):
                        pass
            parsed_info["size"] = total_size

        return parsed_info

    async def _parse_functions(
        self, function_data: Union[Dict[str, Any], List[Dict[str, Any]]]
    ) -> List[ParsedFunction]:
        """解析函数信息"""
        functions = []

        # 处理不同的数据格式
        if isinstance(function_data, dict):
            functions_list = function_data.get("functions", [])
        elif isinstance(function_data, list):
            functions_list = function_data
        else:
            logger.warning(f"不支持的函数数据格式: {type(function_data)}")
            return functions

        for func_info in functions_list:
            try:
                function = ParsedFunction(
                    name=func_info.get("name", "unknown"),
                    entry_point=func_info.get("entry_point", "0x0"),
                    size=int(func_info.get("size", 0)),
                    is_library=func_info.get("is_library", False),
                    is_thunk=func_info.get("is_thunk", False),
                    return_type=func_info.get("return_type", "void"),
                    parameters=func_info.get("parameters", []),
                    local_variables=func_info.get("local_variables", []),
                    callers=func_info.get("callers", []),
                    callees=func_info.get("callees", []),
                )
                functions.append(function)
            except Exception as e:
                logger.warning(f"解析函数失败: {e}")

        return functions

    async def _parse_strings(
        self, string_data: Union[Dict[str, Any], List[Dict[str, Any]]]
    ) -> List[ParsedString]:
        """解析字符串信息"""
        strings = []

        # 处理不同的数据格式
        if isinstance(string_data, dict):
            strings_list = string_data.get("strings", [])
        elif isinstance(string_data, list):
            strings_list = string_data
        else:
            logger.warning(f"不支持的字符串数据格式: {type(string_data)}")
            return strings

        for string_info in strings_list:
            try:
                string_obj = ParsedString(
                    address=string_info.get("address", "0x0"),
                    value=string_info.get("value", ""),
                    length=int(string_info.get("length", 0)),
                    category=string_info.get("category", "general"),
                    risk_level=string_info.get("risk_level", "none"),
                    encoding=string_info.get("encoding", "ascii"),
                )
                strings.append(string_obj)
            except Exception as e:
                logger.warning(f"解析字符串失败: {e}")

        return strings

    async def _parse_imports(
        self, import_data: Union[Dict[str, Any], List[Dict[str, Any]]]
    ) -> List[Dict[str, Any]]:
        """解析导入信息"""
        imports = []

        # 处理不同的数据格式
        if isinstance(import_data, dict):
            imports_list = import_data.get("imports", [])
        elif isinstance(import_data, list):
            imports_list = import_data
        else:
            return imports

        for import_info in imports_list:
            try:
                import_obj = {
                    "name": import_info.get("name", "unknown"),
                    "address": import_info.get("address", "0x0"),
                    "namespace": import_info.get("namespace", ""),
                    "library": import_info.get("library", "unknown"),
                    "ordinal": import_info.get("ordinal", 0),
                }
                imports.append(import_obj)
            except Exception as e:
                logger.warning(f"解析导入失败: {e}")

        return imports

    async def _parse_exports(
        self, export_data: Union[Dict[str, Any], List[Dict[str, Any]]]
    ) -> List[Dict[str, Any]]:
        """解析导出信息"""
        exports = []

        # 处理不同的数据格式
        if isinstance(export_data, dict):
            exports_list = export_data.get("exports", [])
        elif isinstance(export_data, list):
            exports_list = export_data
        else:
            return exports

        for export_info in exports_list:
            try:
                export_obj = {
                    "name": export_info.get("name", "unknown"),
                    "address": export_info.get("address", "0x0"),
                    "namespace": export_info.get("namespace", ""),
                    "ordinal": export_info.get("ordinal", 0),
                    "source": export_info.get("source", "unknown"),
                }
                exports.append(export_obj)
            except Exception as e:
                logger.warning(f"解析导出失败: {e}")

        return exports

    async def _parse_memory_blocks(
        self, memory_data: Union[Dict[str, Any], List[Dict[str, Any]]]
    ) -> List[Dict[str, Any]]:
        """解析内存块信息"""
        memory_blocks = []

        if isinstance(memory_data, dict):
            blocks_list = memory_data.get("memory_blocks", [])
        elif isinstance(memory_data, list):
            blocks_list = memory_data
        else:
            return memory_blocks

        for block_info in blocks_list:
            try:
                block_obj = {
                    "name": block_info.get("name", "unknown"),
                    "start": block_info.get("start", "0x0"),
                    "end": block_info.get("end", "0x0"),
                    "size": int(block_info.get("size", 0)),
                    "permissions": {
                        "read": block_info.get("is_read", False),
                        "write": block_info.get("is_write", False),
                        "execute": block_info.get("is_execute", False),
                    },
                    "is_initialized": block_info.get("is_initialized", False),
                    "type": block_info.get("type", "unknown"),
                }
                memory_blocks.append(block_obj)
            except Exception as e:
                logger.warning(f"解析内存块失败: {e}")

        return memory_blocks

    async def _parse_cross_references(
        self, xref_data: Union[Dict[str, Any], List[Dict[str, Any]]]
    ) -> List[Dict[str, Any]]:
        """解析交叉引用信息"""
        cross_references = []

        if isinstance(xref_data, dict):
            xrefs_list = xref_data.get("cross_references", [])
        elif isinstance(xref_data, list):
            xrefs_list = xref_data
        else:
            return cross_references

        for xref_info in xrefs_list:
            try:
                xref_obj = {
                    "from_address": xref_info.get("from_address", "0x0"),
                    "to_address": xref_info.get("to_address", "0x0"),
                    "target_function": xref_info.get("target_function", "unknown"),
                    "source_function": xref_info.get("source_function", "unknown"),
                    "reference_type": xref_info.get("reference_type", "unknown"),
                    "is_primary": xref_info.get("is_primary", False),
                }
                cross_references.append(xref_obj)
            except Exception as e:
                logger.warning(f"解析交叉引用失败: {e}")

        return cross_references

    async def _parse_security_features(
        self, security_data: Union[Dict[str, Any], List[Dict[str, Any]]]
    ) -> List[SecurityFeature]:
        """解析安全特性信息"""
        security_features = []

        if isinstance(security_data, dict):
            features_list = security_data.get("security_features", [])
        elif isinstance(security_data, list):
            features_list = security_data
        else:
            return security_features

        for feature_info in features_list:
            try:
                feature = SecurityFeature(
                    name=feature_info.get("name", "unknown"),
                    status=feature_info.get("status", "unknown"),
                    details=feature_info.get("details", ""),
                )
                security_features.append(feature)
            except Exception as e:
                logger.warning(f"解析安全特性失败: {e}")

        return security_features

    async def _parse_vulnerabilities(
        self, vuln_data: Union[Dict[str, Any], List[Dict[str, Any]]]
    ) -> List[VulnerabilityFinding]:
        """解析漏洞信息"""
        vulnerabilities = []

        if isinstance(vuln_data, dict):
            vulns_list = vuln_data.get("potential_vulnerabilities", [])
        elif isinstance(vuln_data, list):
            vulns_list = vuln_data
        else:
            return vulnerabilities

        for vuln_info in vulns_list:
            try:
                vulnerability = VulnerabilityFinding(
                    type=vuln_info.get("type", "unknown"),
                    severity=vuln_info.get("severity", "unknown"),
                    description=vuln_info.get("description", ""),
                    location=vuln_info.get("location"),
                    confidence=float(vuln_info.get("confidence", 0.0)),
                )
                vulnerabilities.append(vulnerability)
            except Exception as e:
                logger.warning(f"解析漏洞失败: {e}")

        return vulnerabilities

    async def _parse_code_flow(self, flow_data: Dict[str, Any]) -> Dict[str, Any]:
        """解析代码流信息"""
        try:
            return {
                "basic_block_count": flow_data.get("basic_block_count", 0),
                "basic_blocks": flow_data.get("basic_blocks", []),
                "control_flow_complexity": self._calculate_complexity(flow_data),
            }
        except Exception as e:
            logger.warning(f"解析代码流失败: {e}")
            return {}

    async def _parse_data_flow(self, flow_data: Dict[str, Any]) -> Dict[str, Any]:
        """解析数据流信息"""
        try:
            return {
                "data_reference_count": flow_data.get("data_reference_count", 0),
                "data_references": flow_data.get("data_references", []),
            }
        except Exception as e:
            logger.warning(f"解析数据流失败: {e}")
            return {}

    def _calculate_complexity(self, flow_data: Dict[str, Any]) -> float:
        """计算控制流复杂度"""
        try:
            blocks = flow_data.get("basic_blocks", [])
            if not blocks:
                return 0.0

            # 简单的复杂度计算：基于分支数量
            total_branches = 0
            for block in blocks:
                destinations = block.get("destinations", [])
                if len(destinations) > 1:
                    total_branches += len(destinations) - 1

            return total_branches / len(blocks) if blocks else 0.0
        except Exception:
            return 0.0

    def _generate_statistics(self, result: GhidraAnalysisResult) -> Dict[str, Any]:
        """生成统计信息"""
        return {
            "total_functions": len(result.functions),
            "total_strings": len(result.strings),
            "total_imports": len(result.imports),
            "total_exports": len(result.exports),
            "total_memory_blocks": len(result.memory_blocks),
            "total_cross_references": len(result.cross_references),
            "total_security_features": len(result.security_features),
            "total_vulnerabilities": len(result.vulnerabilities),
            "parsing_errors": len(result.parsing_errors),
            "data_quality_score": self._calculate_quality_score(result),
        }

    def _calculate_quality_score(self, result: GhidraAnalysisResult) -> float:
        """计算数据质量分数"""
        try:
            total_sections = 8  # 总的分析部分数量
            completed_sections = 0

            if result.functions:
                completed_sections += 1
            if result.strings:
                completed_sections += 1
            if result.imports:
                completed_sections += 1
            if result.exports:
                completed_sections += 1
            if result.memory_blocks:
                completed_sections += 1
            if result.cross_references:
                completed_sections += 1
            if result.security_features:
                completed_sections += 1
            if result.vulnerabilities:
                completed_sections += 1

            base_score = completed_sections / total_sections

            # 减去错误的影响
            error_penalty = min(len(result.parsing_errors) * 0.1, 0.5)

            return max(0.0, base_score - error_penalty)
        except Exception:
            return 0.0

    def _validate_result_quality(self, result: GhidraAnalysisResult) -> None:
        """验证结果质量"""
        if result.statistics["data_quality_score"] < 0.3:
            logger.warning(f"分析结果质量较低: {result.statistics['data_quality_score']}")

        if len(result.parsing_errors) > 0:
            logger.warning(f"发现 {len(result.parsing_errors)} 个解析错误")

    def export_to_json(self, result: GhidraAnalysisResult, output_path: str) -> None:
        """导出结果为JSON格式"""
        try:
            # 转换为可序列化的字典
            export_data = {
                "success": result.success,
                "analysis_type": result.analysis_type,
                "timestamp": result.timestamp,
                "program_info": result.program_info,
                "functions": [
                    {
                        "name": f.name,
                        "entry_point": f.entry_point,
                        "size": f.size,
                        "is_library": f.is_library,
                        "is_thunk": f.is_thunk,
                        "return_type": f.return_type,
                        "parameters": f.parameters,
                        "local_variables": f.local_variables,
                        "callers": f.callers,
                        "callees": f.callees,
                    }
                    for f in result.functions
                ],
                "strings": [
                    {
                        "address": s.address,
                        "value": s.value,
                        "length": s.length,
                        "category": s.category,
                        "risk_level": s.risk_level,
                        "encoding": s.encoding,
                    }
                    for s in result.strings
                ],
                "imports": result.imports,
                "exports": result.exports,
                "memory_blocks": result.memory_blocks,
                "cross_references": result.cross_references,
                "security_features": [
                    {"name": sf.name, "status": sf.status, "details": sf.details}
                    for sf in result.security_features
                ],
                "vulnerabilities": [
                    {
                        "type": v.type,
                        "severity": v.severity,
                        "description": v.description,
                        "location": v.location,
                        "confidence": v.confidence,
                    }
                    for v in result.vulnerabilities
                ],
                "code_flow": result.code_flow,
                "data_flow": result.data_flow,
                "statistics": result.statistics,
                "parsing_errors": result.parsing_errors,
            }

            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(export_data, f, indent=2, ensure_ascii=False)

            logger.info(f"结果已导出到: {output_path}")

        except Exception as e:
            logger.error(f"导出结果失败: {e}")
            raise
