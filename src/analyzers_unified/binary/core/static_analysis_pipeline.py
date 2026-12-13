"""
Static Analysis Pipeline - 静态分析管道
====================================

此模块提供端到端的静态分析能力：
1. 多阶段分析
2. 结果聚合
3. 置信度计算
"""

import logging
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ============================================================================
# 数据类
# ============================================================================


@dataclass
class AnalysisPhase:
    """分析阶段"""

    name: str
    enabled: bool = True
    timeout: int = 60
    dependencies: List[str] = field(default_factory=list)


@dataclass
class StaticAnalysisResult:
    """静态分析结果"""

    file_path: str
    file_type: str
    architecture: str = ""
    compiler: str = ""
    packer: str = ""
    sections: List[Dict] = field(default_factory=list)
    imports: List[str] = field(default_factory=list)
    exports: List[str] = field(default_factory=list)
    strings: List[Dict] = field(default_factory=list)
    yara_matches: List[Dict] = field(default_factory=list)
    iocs: Dict[str, List] = field(default_factory=dict)
    ir_function: Any = None
    control_flow: Dict = field(default_factory=dict)
    risk_score: float = 0.0


# ============================================================================
# 静态分析管道
# ============================================================================


class StaticAnalysisPipeline:
    """静态分析管道"""

    PHASES = [
        AnalysisPhase("file_info", True, 30),
        AnalysisPhase("yara_scan", True, 60),
        AnalysisPhase("string_extraction", True, 30),
        AnalysisPhase("ir_generation", True, 120, ["file_info"]),
        AnalysisPhase("symbolic_execution", False, 300, ["ir_generation"]),
    ]

    def __init__(self) -> None:
        self.yara_manager = None
        self.ir_generator = None
        self.symbolic_executor = None

    def analyze(self, file_path: str) -> StaticAnalysisResult:
        """执行完整分析"""
        result = StaticAnalysisResult(file_path=file_path, file_type="unknown")

        # 阶段1: 文件信息
        result = self._analyze_file_info(file_path, result)

        # 阶段2: YARA扫描
        if self.yara_manager:
            result = self._run_yara_scan(result)

        # 阶段3: 字符串提取
        result = self._extract_strings(result)

        # 阶段4: IR生成
        if self.ir_generator:
            result = self._generate_ir(result)

        # 阶段5: 符号执行
        if self.symbolic_executor:
            result = self._run_symbolic(result)

        # 计算风险评分
        result.risk_score = self._calculate_risk_score(result)

        return result

    def _analyze_file_info(
        self, file_path: str, result: StaticAnalysisResult
    ) -> StaticAnalysisResult:
        """分析文件信息"""
        import os

        stat = os.stat(file_path)
        result.file_type = self._detect_file_type(file_path)
        return result

    def _detect_file_type(self, file_path: str) -> str:
        """检测文件类型"""
        import magic

        try:
            return magic.from_file(file_path, mime=True)
        except Exception:
            return "application/octet-stream"

    def _run_yara_scan(self, result: StaticAnalysisResult) -> StaticAnalysisResult:
        """运行YARA扫描"""
        if not self.yara_manager:
            return result

        try:
            with open(result.file_path, "rb") as f:
                data = f.read(10 * 1024 * 1024)  # 10MB limit

            matches = self.yara_manager.scan_data(data)
            result.yara_matches = [{"rule": m.rule_name, "offset": m.offset} for m in matches]
        except Exception as e:
            logger.warning(f"YARA scan failed: {e}")

        return result

    def _extract_strings(self, result: StaticAnalysisResult) -> StaticAnalysisResult:
        """提取字符串"""
        try:
            with open(result.file_path, "rb") as f:
                data = f.read()

            import re

            patterns = [
                (rb"[\x20-\x7E]{8,}", "ascii"),
                (rb"(?:[\x20-\x7E]\x00){4,}", "unicode"),
            ]

            strings = []
            for pattern, enc in patterns:
                for match in re.finditer(pattern, data):
                    s = match.group().decode(
                        "ascii" if enc == "ascii" else "utf-16-le", errors="ignore"
                    )
                    if len(s) >= 8:
                        strings.append({"value": s[:100], "offset": match.start(), "encoding": enc})

            result.strings = strings[:1000]  # 限制数量
        except Exception as e:
            logger.warning(f"String extraction failed: {e}")

        return result

    def _generate_ir(self, result: StaticAnalysisResult) -> StaticAnalysisResult:
        """生成IR"""
        # 简化实现
        return result

    def _run_symbolic(self, result: StaticAnalysisResult) -> StaticAnalysisResult:
        """符号执行"""
        return result

    def _calculate_risk_score(self, result: StaticAnalysisResult) -> float:
        """计算风险评分"""
        score = 0.0

        # YARA匹配
        score += len(result.yara_matches) * 5

        # 可疑字符串
        suspicious = ["password", "token", "key", "secret", "http", "cmd"]
        for s in result.strings:
            if any(kw in s.get("value", "").lower() for kw in suspicious):
                score += 1

        return min(100.0, score)


def create_pipeline() -> StaticAnalysisPipeline:
    """创建管道"""
    return StaticAnalysisPipeline()
