#!/usr/bin/env python3
"""
ProGuard 映射解析器
===================

纯 Python 的 ProGuard mapping.txt 格式解析器，用于反混淆分析。
提供正向查找（混淆名→原始名）和反向查找（原始名→混淆名）。
包含混淆强度评估和可疑规则检测。

支持:
- 类映射解析（com.example.App -> a.b.c）
- 方法映射解析（void onCreate(Bundle) -> a）
- 字段映射解析
- 混淆强度指标（单字母类名、包压缩、方法名多样性）
- 敏感类未混淆检测（*Crypto*, *Password* 等）
- 风险评分（0-10）
"""

import logging
import re
from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 枚举类型 ─────────────────────────────────────────────────────


class ObfuscationLevel(Enum):
    """混淆强度等级"""

    NONE = "none"  # 无混淆
    LOW = "low"  # 低混淆
    MEDIUM = "medium"  # 中等混淆
    HIGH = "high"  # 高混淆
    EXTREME = "extreme"  # 极端混淆


# ─── 数据类 ───────────────────────────────────────────────────────


@dataclass
class MethodMapping:
    """方法映射"""

    original_name: str
    obfuscated_name: str
    return_type: str = ""
    params: List[str] = field(default_factory=list)


@dataclass
class FieldMapping:
    """字段映射"""

    original_name: str
    obfuscated_name: str
    field_type: str = ""


@dataclass
class ClassMapping:
    """类映射"""

    original_name: str
    obfuscated_name: str
    methods: List[MethodMapping] = field(default_factory=list)
    fields: List[FieldMapping] = field(default_factory=list)


@dataclass
class ProguardAnalysisResult:
    """ProGuard分析结果"""

    class_mappings: List[ClassMapping]
    method_count: int
    field_count: int
    obfuscation_level: ObfuscationLevel
    obfuscation_score: float
    suspicious_unobfuscated: List[Tuple[str, str]]  # (类名, 理由)
    stats: Dict[str, Any]
    risk_score: float  # 0-10
    risk_summary: str
    warnings: List[str] = field(default_factory=list)


# ─── 常量 ──────────────────────────────────────────────────────

SENSITIVE_PATTERNS: List[str] = [
    "Crypto",
    "Password",
    "Secret",
    "Token",
    "Key",
    "Auth",
    "Cipher",
    "AES",
    "RSA",
    "SSL",
    "Certificate",
    "Credential",
    "Login",
    "Session",
    "OAuth",
    "JWT",
    "Private",
    "Encrypt",
    "Decrypt",
    "Hash",
    "Salt",
    "IV",
    "TLS",
    "HTTPS",
]


# ─── ProGuard 映射解析器 ───────────────────────────────────────


class ProguardMapper:
    """ProGuard映射解析和分析引擎"""

    def __init__(self) -> None:
        """初始化解析器"""
        self.class_mappings: List[ClassMapping] = []
        self.class_lookup: Dict[str, str] = {}  # 原始名 -> 混淆名
        self.class_reverse: Dict[str, str] = {}  # 混淆名 -> 原始名
        self.method_lookup: Dict[str, Dict[str, str]] = {}  # 原始类 -> {原始方法 -> 混淆方法}
        self.method_reverse: Dict[str, Dict[str, str]] = {}  # 混淆类 -> {混淆方法 -> 原始方法}

    def parse(self, mapping_text: str) -> ProguardAnalysisResult:
        """解析 ProGuard mapping 文件

        Args:
            mapping_text: ProGuard mapping.txt 的文本内容

        Returns:
            分析结果
        """
        self.class_mappings = []
        self.class_lookup = {}
        self.class_reverse = {}
        self.method_lookup = {}
        self.method_reverse = {}

        if not mapping_text or not mapping_text.strip():
            return self._create_empty_result()

        lines = mapping_text.strip().split("\n")
        current_class = None
        warnings = []

        for line in lines:
            line = line.rstrip()
            if not line or line.startswith("#"):
                continue

            # 检测类映射行（不以空格开头）
            if line and not line[0].isspace():
                current_class = self._parse_class_line(line)
                if current_class:
                    self.class_mappings.append(current_class)
                    self.class_lookup[current_class.original_name] = current_class.obfuscated_name
                    self.class_reverse[current_class.obfuscated_name] = current_class.original_name

            # 检测方法/字段映射行（以空格或制表符开头）
            elif line and line[0].isspace() and current_class:
                if "->" in line:
                    # 方法或字段映射
                    mapping = self._parse_method_field_line(line)
                    if mapping:
                        if "method" in mapping:
                            method = MethodMapping(
                                original_name=mapping["method"]["original"],
                                obfuscated_name=mapping["method"]["obfuscated"],
                                return_type=mapping["method"].get("return_type", ""),
                                params=mapping["method"].get("params", []),
                            )
                            current_class.methods.append(method)

                            # 构建方法查询表
                            if current_class.original_name not in self.method_lookup:
                                self.method_lookup[current_class.original_name] = {}
                            self.method_lookup[current_class.original_name][
                                method.original_name
                            ] = method.obfuscated_name

                            if current_class.obfuscated_name not in self.method_reverse:
                                self.method_reverse[current_class.obfuscated_name] = {}
                            self.method_reverse[current_class.obfuscated_name][
                                method.obfuscated_name
                            ] = method.original_name

                        elif "field" in mapping:
                            field_map = FieldMapping(
                                original_name=mapping["field"]["original"],
                                obfuscated_name=mapping["field"]["obfuscated"],
                                field_type=mapping["field"].get("type", ""),
                            )
                            current_class.fields.append(field_map)

        # 生成分析结果
        result = self._analyze_mappings(warnings)
        return result

    def _parse_class_line(self, line: str) -> Optional[ClassMapping]:
        """解析类映射行

        格式: com.example.app.MainActivity -> a.b.c:

        Args:
            line: 映射行

        Returns:
            类映射对象或None
        """
        if "->" not in line:
            return None

        # 移除末尾冒号
        line = line.rstrip(":").strip()
        parts = [p.strip() for p in line.split("->")]

        if len(parts) != 2:
            return None

        original_name, obfuscated_name = parts
        return ClassMapping(original_name=original_name, obfuscated_name=obfuscated_name)

    def _parse_method_field_line(self, line: str) -> Optional[Dict[str, Any]]:
        """解析方法或字段映射行

        方法格式: void onCreate(android.os.Bundle) -> a
        字段格式: java.lang.String mToken -> a

        Args:
            line: 映射行

        Returns:
            解析的映射字典或None
        """
        line = line.strip()
        if "->" not in line:
            return None

        parts = line.split("->")
        if len(parts) != 2:
            return None

        left_part = parts[0].strip()
        right_part = parts[1].strip()

        # 判断是方法还是字段
        if "(" in left_part and ")" in left_part:
            # 方法映射
            return self._parse_method(left_part, right_part)
        else:
            # 字段映射
            return self._parse_field(left_part, right_part)

    def _parse_method(self, left: str, obfuscated: str) -> Dict[str, Any]:
        """解析方法映射行

        Args:
            left: 左侧部分（如 "void onCreate(android.os.Bundle)"）
            obfuscated: 混淆后的方法名

        Returns:
            方法映射字典
        """
        # 格式: [return_type] method_name([param_types])
        match = re.match(r"(\S+)\s+(\w+)\s*\((.*)\)", left)
        if not match:
            return {}

        return_type, method_name, params_str = match.groups()
        params = [p.strip() for p in params_str.split(",") if p.strip()]

        return {
            "method": {
                "original": method_name,
                "obfuscated": obfuscated,
                "return_type": return_type,
                "params": params,
            }
        }

    def _parse_field(self, left: str, obfuscated: str) -> Dict[str, Any]:
        """解析字段映射行

        Args:
            left: 左侧部分（如 "java.lang.String mToken"）
            obfuscated: 混淆后的字段名

        Returns:
            字段映射字典
        """
        # 格式: type field_name
        parts = left.rsplit(" ", 1)
        if len(parts) != 2:
            return {}

        field_type, field_name = parts
        return {"field": {"original": field_name, "obfuscated": obfuscated, "type": field_type}}

    def lookup(self, obfuscated_name: str) -> Optional[str]:
        """正向查找：混淆名 -> 原始名

        Args:
            obfuscated_name: 混淆后的名称

        Returns:
            原始名称或None
        """
        # 首先尝试类查找
        if obfuscated_name in self.class_reverse:
            return self.class_reverse[obfuscated_name]
        return None

    def reverse_lookup(self, original_name: str) -> Optional[str]:
        """反向查找：原始名 -> 混淆名

        Args:
            original_name: 原始名称

        Returns:
            混淆后的名称或None
        """
        # 首先尝试类查找
        if original_name in self.class_lookup:
            return self.class_lookup[original_name]
        return None

    def _analyze_mappings(self, warnings: List[str]) -> ProguardAnalysisResult:
        """分析映射强度和风险

        Args:
            warnings: 警告列表

        Returns:
            分析结果
        """
        if not self.class_mappings:
            return self._create_empty_result()

        # 计算统计信息
        method_count = sum(len(c.methods) for c in self.class_mappings)
        field_count = sum(len(c.fields) for c in self.class_mappings)

        # 检测混淆强度
        obfuscation_level, obfuscation_score = self._detect_obfuscation_level()

        # 检测可疑的未混淆项
        suspicious = self._detect_suspicious_unobfuscated()

        # 生成统计信息
        stats = {
            "total_classes": len(self.class_mappings),
            "total_methods": method_count,
            "total_fields": field_count,
            "single_letter_classes": self._count_single_letter_classes(),
            "package_compression_ratio": self._calculate_package_compression(),
            "method_name_diversity": self._calculate_method_diversity(),
            "unobfuscated_sensitive_count": len(suspicious),
        }

        # 计算风险评分
        risk_score = self._calculate_risk_score(obfuscation_score, len(suspicious), stats)
        risk_summary = self._generate_risk_summary(risk_score, suspicious)

        return ProguardAnalysisResult(
            class_mappings=self.class_mappings,
            method_count=method_count,
            field_count=field_count,
            obfuscation_level=obfuscation_level,
            obfuscation_score=obfuscation_score,
            suspicious_unobfuscated=suspicious,
            stats=stats,
            risk_score=min(risk_score, 10.0),  # 封顶在10.0
            risk_summary=risk_summary,
            warnings=warnings,
        )

    def _detect_obfuscation_level(self) -> Tuple[ObfuscationLevel, float]:
        """检测混淆强度

        Returns:
            (等级, 强度分数 0-10)
        """
        if not self.class_mappings:
            return ObfuscationLevel.NONE, 0.0

        # 1. 单字母类名比例
        single_letter_count = self._count_single_letter_classes()
        single_letter_ratio = single_letter_count / len(self.class_mappings)

        # 2. 包层级压缩度
        package_compression = self._calculate_package_compression()

        # 3. 方法名多样性（低多样性 = 高混淆）
        method_diversity = self._calculate_method_diversity()

        # 4. 敏感类是否被混淆
        sensitive_unobfuscated = len(self._detect_suspicious_unobfuscated())

        # 综合评分（0-10）
        score = (
            single_letter_ratio * 3.0  # 单字母类 权重 3
            + package_compression * 2.0  # 包压缩 权重 2
            + (1.0 - method_diversity) * 3.0  # 低多样性=高混淆 权重 3
            + (1.0 - min(sensitive_unobfuscated / max(len(self.class_mappings), 1), 1.0))
            * 2.0  # 权重 2
        )
        score = score / 10.0

        # 判断等级
        if score < 0.1:
            level = ObfuscationLevel.NONE
        elif score < 0.3:
            level = ObfuscationLevel.LOW
        elif score < 0.6:
            level = ObfuscationLevel.MEDIUM
        elif score < 0.85:
            level = ObfuscationLevel.HIGH
        else:
            level = ObfuscationLevel.EXTREME

        return level, score

    def _count_single_letter_classes(self) -> int:
        """计算单字母类名数量"""
        count = 0
        for mapping in self.class_mappings:
            # 只看最后一个点后的部分
            obfuscated = mapping.obfuscated_name.split(".")[-1]
            if len(obfuscated) == 1 and obfuscated.isalpha():
                count += 1
        return count

    def _calculate_package_compression(self) -> float:
        """计算包层级压缩度 (0-1，1=完全压缩)"""
        if not self.class_mappings:
            return 0.0

        original_packages = set()
        obfuscated_packages = set()

        for mapping in self.class_mappings:
            if "." in mapping.original_name:
                original_packages.add(mapping.original_name.rsplit(".", 1)[0])
            if "." in mapping.obfuscated_name:
                obfuscated_packages.add(mapping.obfuscated_name.rsplit(".", 1)[0])

        if not original_packages:
            return 0.0

        compression_ratio = 1.0 - (len(obfuscated_packages) / len(original_packages))
        return min(compression_ratio, 1.0)

    def _calculate_method_diversity(self) -> float:
        """计算方法名多样性 (0-1，1=完全不同)"""
        if not self.class_mappings:
            return 0.0

        all_methods = []
        for mapping in self.class_mappings:
            for method in mapping.methods:
                all_methods.append(method.obfuscated_name)

        if not all_methods:
            return 0.0

        # 统计不同方法名数量
        unique_methods = len(set(all_methods))
        diversity = unique_methods / len(all_methods)
        return diversity

    def _detect_suspicious_unobfuscated(self) -> List[Tuple[str, str]]:
        """检测可疑的未混淆项

        Returns:
            [(类名, 理由), ...] 列表
        """
        suspicious = []

        for mapping in self.class_mappings:
            original = mapping.original_name
            obfuscated = mapping.obfuscated_name

            # 检查类名是否被混淆（如果原始名=混淆名）
            if original == obfuscated:
                for pattern in SENSITIVE_PATTERNS:
                    if pattern.lower() in original.lower():
                        suspicious.append((original, f"敏感类未混淆: {pattern}"))
                        break

            # 检查方法名
            for method in mapping.methods:
                original_method = method.original_name
                obfuscated_method = method.obfuscated_name

                if original_method == obfuscated_method:
                    for pattern in SENSITIVE_PATTERNS:
                        if pattern.lower() in original_method.lower():
                            suspicious.append(
                                (f"{original}.{original_method}", f"敏感方法未混淆: {pattern}")
                            )
                            break

        return suspicious

    def _calculate_risk_score(
        self, obfuscation_score: float, suspicious_count: int, stats: Dict[str, Any]
    ) -> float:
        """计算整体风险评分 (0-10)

        Args:
            obfuscation_score: 混淆强度 (0-1)
            suspicious_count: 可疑未混淆项数量
            stats: 统计信息

        Returns:
            风险评分 (0-10)
        """
        # 低混淆强度 = 高风险
        obfuscation_risk = (1.0 - obfuscation_score) * 5.0

        # 敏感项未混淆 = 高风险
        total_classes = stats["total_classes"]
        sensitive_risk = min((suspicious_count / max(total_classes, 1)) * 5.0, 5.0)

        total_risk = obfuscation_risk + sensitive_risk
        return min(total_risk, 10.0)

    def _generate_risk_summary(self, risk_score: float, suspicious: List[Tuple[str, str]]) -> str:
        """生成风险摘要

        Args:
            risk_score: 风险评分
            suspicious: 可疑项列表

        Returns:
            摘要字符串
        """
        if risk_score < 2:
            summary = "低风险：混淆配置良好"
        elif risk_score < 5:
            summary = "中等风险：混淆可进一步加强"
        elif risk_score < 7:
            summary = "高风险：混淆强度不足，敏感代码可能暴露"
        else:
            summary = "极高风险：混淆不足，大量敏感代码未保护"

        if suspicious:
            summary += f"；检测到 {len(suspicious)} 个未混淆的敏感项"

        return summary

    def _create_empty_result(self) -> ProguardAnalysisResult:
        """创建空结果"""
        return ProguardAnalysisResult(
            class_mappings=[],
            method_count=0,
            field_count=0,
            obfuscation_level=ObfuscationLevel.NONE,
            obfuscation_score=0.0,
            suspicious_unobfuscated=[],
            stats={
                "total_classes": 0,
                "total_methods": 0,
                "total_fields": 0,
                "single_letter_classes": 0,
                "package_compression_ratio": 0.0,
                "method_name_diversity": 0.0,
                "unobfuscated_sensitive_count": 0,
            },
            risk_score=0.0,
            risk_summary="无映射数据",
        )

    def get_summary(self, result: ProguardAnalysisResult) -> Dict[str, Any]:
        """获取分析摘要

        Args:
            result: 分析结果

        Returns:
            摘要字典
        """
        return {
            "total_classes": result.stats["total_classes"],
            "total_methods": result.method_count,
            "total_fields": result.field_count,
            "obfuscation_level": result.obfuscation_level.value,
            "obfuscation_score": round(result.obfuscation_score, 2),
            "risk_score": round(result.risk_score, 1),
            "risk_summary": result.risk_summary,
            "suspicious_unobfuscated_count": result.stats["unobfuscated_sensitive_count"],
            "single_letter_classes": result.stats["single_letter_classes"],
            "package_compression": round(result.stats["package_compression_ratio"], 2),
            "method_diversity": round(result.stats["method_name_diversity"], 2),
            "warnings": result.warnings,
        }
