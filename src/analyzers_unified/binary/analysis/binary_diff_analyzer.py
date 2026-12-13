"""
高级二进制差异分析引擎
=====================

专业级二进制比较与差异分析能力。

功能:
- 多维度二进制对比
- 补丁分析
- 增量漏洞检测
- 版本间差异追踪
"""

import hashlib
import logging
import struct
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


class DiffType(Enum):
    """差异类型"""

    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"
    MOVED = "moved"


class ChangeType(Enum):
    """变更类型"""

    CODE = "code"
    DATA = "data"
    FUNCTION = "function"
    STRING = "string"
    IMPORT = "import"
    EXPORT = "export"
    RESOURCE = "resource"


@dataclass
class BinaryDiff:
    """二进制差异"""

    diff_type: DiffType
    change_type: ChangeType
    offset: int
    old_value: Optional[bytes] = None
    new_value: Optional[bytes] = None
    size_change: int = 0
    description: str = ""


@dataclass
class FunctionChange:
    """函数变更"""

    name: str
    address: int
    change_type: DiffType
    old_size: int = 0
    new_size: int = 0
    complexity_change: int = 0


@dataclass
class PatchAnalysis:
    """补丁分析"""

    patch_type: str
    severity: str
    vulnerabilities_fixed: List[Dict] = field(default_factory=list)
    new_functionalities: List[str] = field(default_factory=list)
    regressions: List[str] = field(default_factory=list)


class BinaryHasher:
    """二进制哈希计算器"""

    def __init__(self) -> None:
        self.algorithms = ["md5", "sha1", "sha256"]

    def compute_section_hash(self, data: bytes, algorithm: str = "sha256") -> str:
        """计算节哈希"""
        if algorithm == "md5":
            return hashlib.md5(data, usedforsecurity=False).hexdigest()
        if algorithm == "sha1":
            return hashlib.sha1(data, usedforsecurity=False).hexdigest()
        return hashlib.sha256(data).hexdigest()

    def compute_function_hash(self, function_data: bytes) -> Dict[str, str]:
        """计算函数哈希"""
        return {algo: getattr(hashlib, algo)(function_data).hexdigest() for algo in self.algorithms}

    def compute_import_hash(self, imports: List[str]) -> str:
        """计算导入表哈希"""
        combined = "|".join(sorted(imports))
        return hashlib.sha256(combined.encode()).hexdigest()[:16]


class SectionAnalyzer:
    """节分析器"""

    def __init__(self) -> None:
        self.hasher = BinaryHasher()

    def analyze_section(self, data: bytes, name: str) -> Dict:
        """分析节"""
        return {
            "name": name,
            "size": len(data),
            "entropy": self._calculate_entropy(data),
            "strings": self._extract_strings(data),
            "hashes": self.hasher.compute_section_hash(data),
            "is_executable": self._is_executable(name),
            "is_writable": self._is_writable(name),
            "is_readable": True,
        }

    def _calculate_entropy(self, data: bytes) -> float:
        """计算熵值"""
        if not data:
            return 0.0

        import math

        frequency = {}
        for byte in data:
            frequency[byte] = frequency.get(byte, 0) + 1

        entropy = 0.0
        for count in frequency.values():
            probability = count / len(data)
            if probability > 0:
                entropy -= probability * math.log2(probability)

        return entropy

    def _extract_strings(self, data: bytes, min_length: int = 4) -> List[str]:
        """提取字符串"""
        strings = []
        current = []

        for byte in data:
            if 32 <= byte < 127:
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append("".join(current))
                current = []

        return strings[:100]  # 限制数量

    def _is_executable(self, name: str) -> bool:
        """是否可执行节"""
        return ".text" in name.lower() or "exec" in name.lower()

    def _is_writable(self, name: str) -> bool:
        """是否可写节"""
        return ".data" in name.lower() or "rw" in name.lower()


class DiffEngine:
    """差异分析引擎"""

    def __init__(self) -> None:
        self.section_analyzer = SectionAnalyzer()

    def compare_binaries(
        self,
        old_data: bytes,
        new_data: bytes,
        old_sections: Dict[str, bytes],
        new_sections: Dict[str, bytes],
    ) -> Dict:
        """比较二进制"""
        result = {
            "overall": {
                "old_size": len(old_data),
                "new_size": len(new_data),
                "size_diff": len(new_data) - len(old_data),
            },
            "section_diffs": {},
            "function_diffs": [],
            "import_diffs": [],
            "string_diffs": [],
        }

        # 比较各节
        all_sections = set(old_sections.keys()) | set(new_sections.keys())

        for section in all_sections:
            old_sec = old_sections.get(section, b"")
            new_sec = new_sections.get(section, b"")

            result["section_diffs"][section] = self._compare_section(section, old_sec, new_sec)

        # 比较整体差异
        result["raw_diff"] = self._compute_raw_diff(old_data, new_data)

        return result

    def _compare_section(self, name: str, old_data: bytes, new_data: bytes) -> Dict:
        """比较节"""
        old_info = self.section_analyzer.analyze_section(old_data, name)
        new_info = self.section_analyzer.analyze_section(new_data, name)

        return {
            "old_size": len(old_data),
            "new_size": len(new_data),
            "size_change": len(new_data) - len(old_data),
            "old_hash": old_info["hashes"],
            "new_hash": new_info["hashes"],
            "hash_changed": old_info["hashes"] != new_info["hashes"],
            "entropy_change": new_info["entropy"] - old_info["entropy"],
        }

    def _compute_raw_diff(self, old_data: bytes, new_data: bytes) -> List[BinaryDiff]:
        """计算原始差异"""
        diffs = []

        # 简单比较：找到不同的字节
        min_len = min(len(old_data), len(new_data))

        i = 0
        while i < min_len:
            if old_data[i] != new_data[i]:
                # 找到差异起始
                start = i
                # 找到差异结束
                while i < min_len and old_data[i] != new_data[i]:
                    i += 1

                diffs.append(
                    BinaryDiff(
                        diff_type=DiffType.MODIFIED,
                        change_type=ChangeType.DATA,
                        offset=start,
                        old_value=old_data[start:i],
                        new_value=new_data[start:i],
                        size_change=0,
                        description=f"Data modified at offset 0x{start:x}",
                    )
                )
            else:
                i += 1

        # 检查长度差异
        if len(new_data) > len(old_data):
            diffs.append(
                BinaryDiff(
                    diff_type=DiffType.ADDED,
                    change_type=ChangeType.DATA,
                    offset=len(old_data),
                    new_value=new_data[len(old_data) :],
                    size_change=len(new_data) - len(old_data),
                    description=f"Data added at offset 0x{len(old_data):x}",
                )
            )

        return diffs


class PatchAnalyzer:
    """补丁分析器"""

    def __init__(self) -> None:
        self.diff_engine = DiffEngine()

    def analyze_patch(
        self,
        old_binary: bytes,
        new_binary: bytes,
        old_sections: Dict[str, bytes],
        new_sections: Dict[str, bytes],
    ) -> PatchAnalysis:
        """分析补丁"""
        # 执行差异分析
        diff_result = self.diff_engine.compare_binaries(
            old_binary, new_binary, old_sections, new_sections
        )

        # 分析补丁类型
        patch_type = self._identify_patch_type(diff_result)

        # 评估严重性
        severity = self._assess_severity(diff_result)

        # 检测漏洞修复
        vuln_fixes = self._detect_vulnerability_fixes(diff_result)

        # 检测新功能
        new_funcs = self._detect_new_functionalities(diff_result)

        # 检测回归
        regressions = self._detect_regressions(diff_result)

        return PatchAnalysis(
            patch_type=patch_type,
            severity=severity,
            vulnerabilities_fixed=vuln_fixes,
            new_functionalities=new_funcs,
            regressions=regressions,
        )

    def _identify_patch_type(self, diff_result: Dict) -> str:
        """识别补丁类型"""
        size_change = diff_result["overall"]["size_diff"]

        if size_change > 0:
            if size_change > 1024 * 1024:  # > 1MB
                return "Major Feature Update"
            if size_change > 100 * 1024:  # > 100KB
                return "Feature Update"
            return "Minor Update"
        if size_change < 0:
            return "Security Patch"
        return "Hotfix"

    def _assess_severity(self, diff_result: Dict) -> str:
        """评估严重性"""
        section_changes = diff_result.get("section_diffs", {})

        # 检查关键节变化
        text_changed = section_changes.get(".text", {}).get("hash_changed", False)
        import_changed = section_changes.get(".idata", {}).get("hash_changed", False)

        if text_changed and import_changed:
            return "Critical"
        if text_changed:
            return "High"
        if import_changed:
            return "Medium"
        return "Low"

    def _detect_vulnerability_fixes(self, diff_result: Dict) -> List[Dict]:
        """检测漏洞修复"""
        fixes = []

        # 基于节变化检测
        section_changes = diff_result.get("section_diffs", {})

        # .text节变化可能包含安全修复
        if section_changes.get(".text", {}).get("hash_changed", False):
            fixes.append(
                {
                    "type": "code_fix",
                    "description": "Code section modified - possible security fix",
                    "confidence": "medium",
                }
            )

        # .plt/.got变化可能与漏洞利用缓解相关
        if any(".got" in s or ".plt" in s for s in section_changes.keys()):
            fixes.append(
                {
                    "type": "got_plt_fix",
                    "description": "GOT/PLT entries modified",
                    "confidence": "high",
                }
            )

        return fixes

    def _detect_new_functionalities(self, diff_result: Dict) -> List[str]:
        """检测新功能"""
        new_funcs = []

        section_changes = diff_result.get("section_diffs", {})

        # 新增节
        for section in section_changes:
            if section_changes[section].get("size_change", 0) > 0:
                if section == ".text" and section_changes[section].get("hash_changed"):
                    new_funcs.append("New functions added")

        return new_funcs

    def _detect_regressions(self, diff_result: Dict) -> List[str]:
        """检测回归"""
        regressions = []

        # 简化：检查熵值变化
        section_changes = diff_result.get("section_diffs", {})

        for section, changes in section_changes.items():
            entropy_change = changes.get("entropy_change", 0)

            # 熵值显著降低可能表示回归
            if entropy_change < -0.5:
                regressions.append(f"Section {section} entropy decreased significantly")

        return regressions


class VersionTracker:
    """版本追踪器"""

    def __init__(self) -> None:
        self.diff_engine = DiffEngine()

    def track_versions(self, versions: List[Dict]) -> List[Dict]:
        """追踪版本变更"""
        history = []

        for i in range(1, len(versions)):
            old = versions[i - 1]
            new = versions[i]

            diff_result = self.diff_engine.compare_binaries(
                old["data"], new["data"], old.get("sections", {}), new.get("sections", {})
            )

            history.append(
                {
                    "version": new.get("version", f"v{i + 1}"),
                    "date": new.get("date", ""),
                    "changes": diff_result["overall"],
                    "security_impact": self._assess_security_impact(diff_result),
                }
            )

        return history

    def _assess_security_impact(self, diff_result: Dict) -> str:
        """评估安全影响"""
        section_changes = diff_result.get("section_diffs", {})

        # 检查安全相关节
        critical_sections = [".text", ".got", ".plt", ".reloc"]

        for section in critical_sections:
            if section in section_changes:
                if section_changes[section].get("hash_changed", False):
                    return f"Security-related changes in {section}"

        return "No significant security impact"


class AdvancedDiffAnalyzer:
    """高级差异分析器"""

    def __init__(self) -> None:
        self.hasher = BinaryHasher()
        self.section_analyzer = SectionAnalyzer()
        self.diff_engine = DiffEngine()
        self.patch_analyzer = PatchAnalyzer()
        self.version_tracker = VersionTracker()

    def full_analysis(
        self,
        old_binary: bytes,
        new_binary: bytes,
        old_sections: Dict[str, bytes],
        new_sections: Dict[str, bytes],
    ) -> Dict:
        """完整分析"""
        # 1. 差异比较
        diff_result = self.diff_engine.compare_binaries(
            old_binary, new_binary, old_sections, new_sections
        )

        # 2. 补丁分析
        patch_analysis = self.patch_analyzer.analyze_patch(
            old_binary, new_binary, old_sections, new_sections
        )

        # 3. 统计摘要
        summary = self._generate_summary(diff_result, patch_analysis)

        return {
            "diff": diff_result,
            "patch_analysis": {
                "type": patch_analysis.patch_type,
                "severity": patch_analysis.severity,
                "vulnerabilities_fixed": patch_analysis.vulnerabilities_fixed,
                "new_functionalities": patch_analysis.new_functionalities,
                "regressions": patch_analysis.regressions,
            },
            "summary": summary,
        }

    def _generate_summary(self, diff_result: Dict, patch_analysis: PatchAnalysis) -> Dict:
        """生成摘要"""
        return {
            "total_changes": len(diff_result.get("raw_diff", [])),
            "sections_modified": sum(
                1
                for s in diff_result.get("section_diffs", {}).values()
                if s.get("hash_changed", False)
            ),
            "size_delta": diff_result["overall"]["size_diff"],
            "patch_type": patch_analysis.patch_type,
            "security_severity": patch_analysis.severity,
            "risk_level": self._calculate_risk_level(patch_analysis),
        }

    def _calculate_risk_level(self, analysis: PatchAnalysis) -> str:
        """计算风险等级"""
        if analysis.severity == "Critical":
            return "HIGH"
        if analysis.severity == "High":
            return "MEDIUM"
        return "LOW"


# 便捷函数
def analyze_binary_diff(
    old_binary: bytes,
    new_binary: bytes,
    old_sections: Dict[str, bytes],
    new_sections: Dict[str, bytes],
) -> Dict:
    """便捷函数: 分析二进制差异"""
    analyzer = AdvancedDiffAnalyzer()
    return analyzer.full_analysis(old_binary, new_binary, old_sections, new_sections)


def analyze_patch(
    old_binary: bytes,
    new_binary: bytes,
    old_sections: Dict[str, bytes],
    new_sections: Dict[str, bytes],
) -> PatchAnalysis:
    """便捷函数: 分析补丁"""
    analyzer = PatchAnalyzer()
    return analyzer.analyze_patch(old_binary, new_binary, old_sections, new_sections)


__all__ = [
    "DiffType",
    "ChangeType",
    "BinaryDiff",
    "FunctionChange",
    "PatchAnalysis",
    "BinaryHasher",
    "SectionAnalyzer",
    "DiffEngine",
    "PatchAnalyzer",
    "VersionTracker",
    "AdvancedDiffAnalyzer",
    "analyze_binary_diff",
    "analyze_patch",
]
