#!/usr/bin/env python3
"""
AI 漏洞预测引擎
================

基于代码特征的漏洞预测（不依赖外部ML库，使用规则+启发式）。

功能:
- 特征提取：API调用模式、控制流特征、数据流特征、字符串特征
- 漏洞类型预测：缓冲区溢出、整数溢出、格式字符串、UAF、竞态条件、注入
- 置信度评估（LOW/MEDIUM/HIGH）
- CWE映射和MITRE ATT&CK关联
- 修复建议生成
- 风险评分（0-10）和摘要
"""

import logging
import re
from collections import Counter
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger(__name__)


# ─── 枚举定义 ─────────────────────────────────────────────────────


class VulnType(Enum):
    """漏洞类型"""

    BUFFER_OVERFLOW = "buffer_overflow"
    INTEGER_OVERFLOW = "integer_overflow"
    FORMAT_STRING = "format_string"
    USE_AFTER_FREE = "use_after_free"
    RACE_CONDITION = "race_condition"
    INJECTION = "injection"
    MEMORY_CORRUPTION = "memory_corruption"
    INFO_LEAK = "info_leak"


class ConfidenceLevel(Enum):
    """置信度等级"""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"


# ─── 数据模型 ─────────────────────────────────────────────────────


@dataclass
class VulnPrediction:
    """单个漏洞预测"""

    vuln_type: VulnType
    confidence: ConfidenceLevel
    location: str  # 函数名或地址
    description: str
    cwe_id: str
    mitre_id: str
    fix_suggestion: str
    evidence: List[str] = field(default_factory=list)
    score: float = 0.0


@dataclass
class PredictionResult:
    """预测结果总汇"""

    predictions: List[VulnPrediction] = field(default_factory=list)
    feature_summary: Dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    risk_summary: str = ""
    vuln_type_stats: Dict[str, int] = field(default_factory=dict)
    confidence_stats: Dict[str, int] = field(default_factory=dict)


# ─── 常量定义 ─────────────────────────────────────────────────────

# 缓冲区溢出危险函数
BUFFER_OVERFLOW_FUNCTIONS = {
    "strcpy",
    "strcat",
    "sprintf",
    "vsprintf",
    "gets",
    "scanf",
    "wsprintf",
    "lstrcpy",
    "lstrcat",
    "wcscat",
    "wcscpy",
}

# 整数溢出危险函数
INTEGER_OVERFLOW_FUNCTIONS = {
    "malloc",
    "calloc",
    "realloc",
    "alloca",
    "memcpy",
    "memmove",
    "memset",
}

# 格式字符串危险函数
FORMAT_STRING_FUNCTIONS = {
    "printf",
    "fprintf",
    "sprintf",
    "snprintf",
    "vprintf",
    "vfprintf",
    "vsprintf",
    "vsnprintf",
    "syslog",
    "wprintf",
    "swprintf",
}

# 内存管理函数
MEMORY_FUNCTIONS = {
    "malloc",
    "free",
    "calloc",
    "realloc",
    "new",
    "delete",
    "new[]",
    "delete[]",
}

# 危险的API模式
DANGEROUS_API_PATTERNS = {
    "strcpy": "CWE-120",
    "strcat": "CWE-120",
    "sprintf": "CWE-120",
    "printf.*user": "CWE-134",
    "system.*exec": "CWE-78",
    "eval": "CWE-95",
    "exec": "CWE-78",
    "open.*without.*permission": "CWE-276",
}

# CWE映射
CWE_MAP = {
    "CWE-120": ("Buffer Overflow", "CRITICAL"),
    "CWE-190": ("Integer Overflow", "HIGH"),
    "CWE-134": ("Format String", "HIGH"),
    "CWE-416": ("Use After Free", "HIGH"),
    "CWE-362": ("Race Condition", "MEDIUM"),
    "CWE-78": ("Injection", "HIGH"),
    "CWE-119": ("Memory Corruption", "HIGH"),
    "CWE-200": ("Information Leak", "MEDIUM"),
}

# MITRE ATT&CK映射
MITRE_MAP = {
    "CWE-120": "T1190: Exploit Public-Facing Application",
    "CWE-190": "T1190: Exploit Public-Facing Application",
    "CWE-134": "T1190: Exploit Public-Facing Application",
    "CWE-416": "T1190: Exploit Public-Facing Application",
    "CWE-362": "T1190: Exploit Public-Facing Application",
    "CWE-78": "T1190: Exploit Public-Facing Application",
    "CWE-119": "T1190: Exploit Public-Facing Application",
    "CWE-200": "T1005: Data from Local System",
}


# ─── 特征提取 ─────────────────────────────────────────────────────


class FeatureExtractor:
    """特征提取器"""

    @staticmethod
    def extract_api_patterns(imports: List[str]) -> Dict[str, int]:
        """提取API调用模式"""
        patterns = Counter()

        for imp in imports:
            # 缓冲区溢出
            if any(func in imp for func in BUFFER_OVERFLOW_FUNCTIONS):
                patterns["buffer_overflow_risk"] += 1

            # 整数溢出
            if any(func in imp for func in INTEGER_OVERFLOW_FUNCTIONS):
                patterns["integer_overflow_risk"] += 1

            # 格式字符串
            if any(func in imp for func in FORMAT_STRING_FUNCTIONS):
                patterns["format_string_risk"] += 1

            # 内存管理
            if any(func in imp for func in MEMORY_FUNCTIONS):
                patterns["memory_management"] += 1

        return dict(patterns)

    @staticmethod
    def extract_control_flow_features(functions: List[str]) -> Dict[str, Any]:
        """提取控制流特征"""
        features = {
            "deep_nesting": False,
            "long_functions": 0,
            "function_count": len(functions),
            "recursive_patterns": 0,
        }

        # 计算函数复杂度
        for func in functions:
            # 模拟嵌套深度检测（基于函数名长度和下划线）
            nesting_depth = func.count("_")
            if nesting_depth > 5:
                features["deep_nesting"] = True

            # 假设超过100个字符的函数名表示复杂函数
            if len(func) > 30:
                features["long_functions"] += 1

            # 检测递归模式
            if "recursive" in func.lower() or "recur" in func.lower():
                features["recursive_patterns"] += 1

        return features

    @staticmethod
    def extract_data_flow_features(api_calls: List[str]) -> Dict[str, Any]:
        """提取数据流特征"""
        features = {
            "unsafe_copy_patterns": 0,
            "unsafe_arithmetic": 0,
            "unsafe_comparisons": 0,
            "unchecked_allocations": 0,
        }

        for call in api_calls:
            call_lower = call.lower()

            # 不安全的复制
            if any(x in call_lower for x in ["copy", "memcpy", "strcpy"]):
                if not any(x in call_lower for x in ["safe", "secure", "_s"]):
                    features["unsafe_copy_patterns"] += 1

            # 不安全的算术
            if any(x in call_lower for x in ["add", "multiply", "divide", "shift"]):
                features["unsafe_arithmetic"] += 1

            # 不安全的比较
            if any(x in call_lower for x in ["compare", "equal", "check"]):
                features["unsafe_comparisons"] += 1

            # 未检查的分配
            if any(x in call_lower for x in ["malloc", "alloc", "new"]):
                if not any(x in call_lower for x in ["check", "assert", "if"]):
                    features["unchecked_allocations"] += 1

        return features

    @staticmethod
    def extract_string_features(strings: List[str]) -> Dict[str, Any]:
        """提取字符串特征"""
        features = {
            "suspicious_strings": [],
            "hardcoded_secrets": 0,
            "path_traversal_patterns": 0,
            "command_injection_patterns": 0,
        }

        for s in strings:
            # 检测硬编码密钥
            if any(x in s.lower() for x in ["password", "api_key", "secret", "token"]):
                if len(s) > 10:
                    features["hardcoded_secrets"] += 1

            # 路径遍历
            if ".." in s or "../../" in s:
                features["path_traversal_patterns"] += 1

            # 命令注入
            if any(x in s for x in [";", "|", "&&", "||", "`", "$("]):
                features["command_injection_patterns"] += 1

            # 其他可疑字符串
            if any(x in s.lower() for x in ["admin", "root", "debug", "backdoor"]):
                features["suspicious_strings"].append(s)

        features["suspicious_strings"] = len(features["suspicious_strings"])
        return features


# ─── 预测引擎 ─────────────────────────────────────────────────────


class AIVulnPredictor:
    """AI漏洞预测器"""

    def __init__(self) -> None:
        self.feature_extractor = FeatureExtractor()
        self._predictions: List[VulnPrediction] = []

    def predict(
        self,
        functions: Optional[List[str]] = None,
        strings: Optional[List[str]] = None,
        imports: Optional[List[str]] = None,
        api_calls: Optional[List[str]] = None,
        control_flow: Optional[Dict[str, Any]] = None,
        data_flow: Optional[Dict[str, Any]] = None,
    ) -> PredictionResult:
        """
        执行漏洞预测

        Args:
            functions: 函数列表
            strings: 字符串列表
            imports: 导入函数列表
            api_calls: API调用列表
            control_flow: 控制流信息
            data_flow: 数据流信息

        Returns:
            预测结果
        """
        self._predictions = []

        functions = functions or []
        strings = strings or []
        imports = imports or []
        api_calls = api_calls or []

        # 特征提取
        api_patterns = self.feature_extractor.extract_api_patterns(imports)
        cf_features = self.feature_extractor.extract_control_flow_features(functions)
        df_features = self.feature_extractor.extract_data_flow_features(api_calls)
        str_features = self.feature_extractor.extract_string_features(strings)

        # 执行预测
        self._predict_buffer_overflow(imports, strings, api_patterns)
        self._predict_integer_overflow(imports, api_patterns)
        self._predict_format_string(imports, strings)
        self._predict_use_after_free(imports, api_patterns)
        self._predict_race_condition(api_calls, functions)
        self._predict_injection(strings, api_calls, imports)
        self._predict_memory_corruption(api_patterns, df_features)
        self._predict_info_leak(strings)

        # 生成结果
        result = self._generate_result(api_patterns, cf_features, df_features, str_features)
        return result

    def _predict_buffer_overflow(
        self,
        imports: List[str],
        strings: List[str],
        api_patterns: Dict[str, int],
    ) -> None:
        """预测缓冲区溢出"""
        risk_score = 0.0
        evidence = []

        # 检查危险函数
        for imp in imports:
            if any(func in imp for func in BUFFER_OVERFLOW_FUNCTIONS):
                risk_score += 0.3
                evidence.append(f"Dangerous function: {imp}")

        # 检查大缓冲区操作
        for s in strings:
            if any(x in s for x in ["buffer", "heap", "stack"]):
                risk_score += 0.1
                evidence.append(f"Buffer reference: {s[:50]}")

        # 基于API模式增加分数
        if api_patterns.get("buffer_overflow_risk", 0) > 0:
            risk_score += 0.2

        if risk_score > 0:
            confidence = ConfidenceLevel.HIGH if risk_score >= 0.5 else ConfidenceLevel.MEDIUM
            self._predictions.append(
                VulnPrediction(
                    vuln_type=VulnType.BUFFER_OVERFLOW,
                    confidence=confidence,
                    location="buffer_operations",
                    description="Potential buffer overflow vulnerability detected",
                    cwe_id="CWE-120",
                    mitre_id="T1190",
                    fix_suggestion="Use safe string functions (strncpy, snprintf) or bounds checking",
                    evidence=evidence[:3],
                    score=min(1.0, risk_score),
                )
            )

    def _predict_integer_overflow(
        self,
        imports: List[str],
        api_patterns: Dict[str, int],
    ) -> None:
        """预测整数溢出"""
        risk_score = 0.0
        evidence = []

        # 检查内存分配函数
        for imp in imports:
            if any(func in imp for func in ["malloc", "calloc", "realloc"]):
                risk_score += 0.2
                evidence.append(f"Memory allocation: {imp}")

        # 检查API模式
        if api_patterns.get("integer_overflow_risk", 0) > 0:
            risk_score += 0.3
            evidence.append("Integer overflow risk detected in API patterns")

        if risk_score > 0:
            confidence = ConfidenceLevel.HIGH if risk_score >= 0.4 else ConfidenceLevel.MEDIUM
            self._predictions.append(
                VulnPrediction(
                    vuln_type=VulnType.INTEGER_OVERFLOW,
                    confidence=confidence,
                    location="arithmetic_operations",
                    description="Potential integer overflow vulnerability detected",
                    cwe_id="CWE-190",
                    mitre_id="T1190",
                    fix_suggestion="Add overflow checks before arithmetic operations",
                    evidence=evidence[:3],
                    score=min(1.0, risk_score),
                )
            )

    def _predict_format_string(self, imports: List[str], strings: List[str]) -> None:
        """预测格式字符串漏洞"""
        risk_score = 0.0
        evidence = []

        # 检查格式字符串函数
        for imp in imports:
            if any(func in imp for func in FORMAT_STRING_FUNCTIONS):
                risk_score += 0.2
                evidence.append(f"Format function: {imp}")

        # 检查格式字符串模式
        for s in strings:
            if "%x" in s or "%n" in s or "%s" in s:
                risk_score += 0.15
                evidence.append(f"Format string pattern: {s}")

        if risk_score > 0:
            confidence = ConfidenceLevel.HIGH if risk_score >= 0.3 else ConfidenceLevel.MEDIUM
            self._predictions.append(
                VulnPrediction(
                    vuln_type=VulnType.FORMAT_STRING,
                    confidence=confidence,
                    location="format_functions",
                    description="Format string vulnerability may be present",
                    cwe_id="CWE-134",
                    mitre_id="T1190",
                    fix_suggestion="Use format string literals instead of variables",
                    evidence=evidence[:3],
                    score=min(1.0, risk_score),
                )
            )

    def _predict_use_after_free(self, imports: List[str], api_patterns: Dict[str, int]) -> None:
        """预测使用后释放漏洞"""
        risk_score = 0.0
        evidence = []

        # 检查内存管理函数
        free_count = sum(1 for imp in imports if any(x in imp for x in ["free", "delete"]))
        malloc_count = sum(1 for imp in imports if any(x in imp for x in ["malloc", "new"]))

        if free_count > 0 and malloc_count > 0:
            risk_score += 0.2
            evidence.append("Memory allocation/deallocation pattern detected")

        # 检查数据流问题
        if api_patterns.get("unchecked_allocations", 0) > 0:
            risk_score += 0.2
            evidence.append("Unchecked memory allocations found")

        if risk_score > 0:
            confidence = ConfidenceLevel.MEDIUM
            self._predictions.append(
                VulnPrediction(
                    vuln_type=VulnType.USE_AFTER_FREE,
                    confidence=confidence,
                    location="memory_operations",
                    description="Use-after-free vulnerability may occur",
                    cwe_id="CWE-416",
                    mitre_id="T1190",
                    fix_suggestion="Use automatic memory management or explicit lifetime tracking",
                    evidence=evidence[:3],
                    score=min(1.0, risk_score),
                )
            )

    def _predict_race_condition(self, api_calls: List[str], functions: List[str]) -> None:
        """预测竞态条件"""
        risk_score = 0.0
        evidence = []

        # 检查多线程函数
        threading_funcs = ["pthread", "thread", "mutex", "lock", "atomic"]
        thread_count = sum(
            1 for call in api_calls if any(x in call.lower() for x in threading_funcs)
        )

        if thread_count > 2:
            risk_score += 0.3
            evidence.append(f"{thread_count} threading operations detected")

        # 检查共享资源访问
        for func in functions:
            if any(x in func.lower() for x in ["shared", "global", "static"]):
                risk_score += 0.1
                evidence.append(f"Shared resource access: {func}")

        if risk_score > 0:
            confidence = ConfidenceLevel.MEDIUM if risk_score >= 0.3 else ConfidenceLevel.LOW
            self._predictions.append(
                VulnPrediction(
                    vuln_type=VulnType.RACE_CONDITION,
                    confidence=confidence,
                    location="threading_operations",
                    description="Potential race condition in multi-threaded code",
                    cwe_id="CWE-362",
                    mitre_id="T1190",
                    fix_suggestion="Use proper synchronization primitives (mutexes, semaphores)",
                    evidence=evidence[:3],
                    score=min(1.0, risk_score),
                )
            )

    def _predict_injection(
        self, strings: List[str], api_calls: List[str], imports: List[str]
    ) -> None:
        """预测注入漏洞"""
        risk_score = 0.0
        evidence = []

        # 检查命令执行函数
        exec_funcs = ["system", "exec", "popen", "ShellExecute", "Runtime.exec"]
        for imp in imports:
            if any(func in imp for func in exec_funcs):
                risk_score += 0.3
                evidence.append(f"Command execution: {imp}")

        # 检查字符串中的注入模式
        for s in strings:
            if any(x in s for x in [";", "|", "&&", "||", "`", "$("]):
                risk_score += 0.15
                evidence.append(f"Shell metacharacter: {s[:40]}")

        # 检查数据库调用
        for call in api_calls:
            if any(x in call.lower() for x in ["sql", "query", "execute"]):
                risk_score += 0.1
                evidence.append(f"Database operation: {call}")

        if risk_score > 0:
            confidence = ConfidenceLevel.HIGH if risk_score >= 0.4 else ConfidenceLevel.MEDIUM
            self._predictions.append(
                VulnPrediction(
                    vuln_type=VulnType.INJECTION,
                    confidence=confidence,
                    location="external_input_handling",
                    description="Injection vulnerability may be present",
                    cwe_id="CWE-78",
                    mitre_id="T1190",
                    fix_suggestion="Use parameterized queries and proper input validation",
                    evidence=evidence[:3],
                    score=min(1.0, risk_score),
                )
            )

    def _predict_memory_corruption(
        self,
        api_patterns: Dict[str, int],
        df_features: Dict[str, Any],
    ) -> None:
        """预测内存破坏"""
        risk_score = 0.0
        evidence = []

        # 检查API模式中的内存问题
        if api_patterns.get("buffer_overflow_risk", 0) > 0:
            risk_score += 0.15
            evidence.append("Buffer operations detected")

        # 检查数据流特征
        if df_features.get("unsafe_copy_patterns", 0) > 0:
            risk_score += 0.2
            evidence.append(f"Unsafe copy: {df_features['unsafe_copy_patterns']}")

        if df_features.get("unchecked_allocations", 0) > 0:
            risk_score += 0.15
            evidence.append(f"Unchecked allocations: {df_features['unchecked_allocations']}")

        if risk_score > 0:
            confidence = ConfidenceLevel.MEDIUM
            self._predictions.append(
                VulnPrediction(
                    vuln_type=VulnType.MEMORY_CORRUPTION,
                    confidence=confidence,
                    location="memory_operations",
                    description="Memory corruption vulnerability detected",
                    cwe_id="CWE-119",
                    mitre_id="T1190",
                    fix_suggestion="Use memory safety tools and proper bounds checking",
                    evidence=evidence[:3],
                    score=min(1.0, risk_score),
                )
            )

    def _predict_info_leak(self, strings: List[str]) -> None:
        """预测信息泄露"""
        risk_score = 0.0
        evidence = []

        # 检查调试符号
        debug_patterns = ["debug", "DEBUG", "symbol", "SYMBOL", "__FILE__", "__LINE__"]
        for s in strings:
            if any(x in s for x in debug_patterns):
                risk_score += 0.1
                evidence.append(f"Debug info: {s[:40]}")

        # 检查错误消息
        if risk_score < 0.3:  # 如果还没有足够的证据
            error_patterns = ["error", "Error", "ERROR", "exception", "Exception"]
            for s in strings:
                if any(x in s for x in error_patterns):
                    risk_score += 0.05
                    evidence.append(f"Error message: {s[:40]}")

        if risk_score > 0:
            confidence = ConfidenceLevel.LOW
            self._predictions.append(
                VulnPrediction(
                    vuln_type=VulnType.INFO_LEAK,
                    confidence=confidence,
                    location="debugging_code",
                    description="Information disclosure through debug symbols or error messages",
                    cwe_id="CWE-200",
                    mitre_id="T1005",
                    fix_suggestion="Remove debug symbols in production builds",
                    evidence=evidence[:3],
                    score=min(1.0, risk_score),
                )
            )

    def _generate_result(
        self,
        api_patterns: Dict[str, int],
        cf_features: Dict[str, Any],
        df_features: Dict[str, Any],
        str_features: Dict[str, Any],
    ) -> PredictionResult:
        """生成最终结果"""
        result = PredictionResult()
        result.predictions = self._predictions

        # 特征摘要
        result.feature_summary = {
            "api_patterns": api_patterns,
            "control_flow": cf_features,
            "data_flow": df_features,
            "string_features": str_features,
        }

        # 统计
        for pred in self._predictions:
            vuln_type = pred.vuln_type.value
            result.vuln_type_stats[vuln_type] = result.vuln_type_stats.get(vuln_type, 0) + 1

            confidence = pred.confidence.value
            result.confidence_stats[confidence] = result.confidence_stats.get(confidence, 0) + 1

        # 计算风险分数
        risk_score = 0.0
        for pred in self._predictions:
            weight = {"high": 3.0, "medium": 1.5, "low": 0.5}
            score = pred.score * weight.get(pred.confidence.value, 1.0)
            risk_score += score

        result.risk_score = min(10.0, risk_score)

        # 生成摘要
        if result.risk_score >= 8.0:
            result.risk_summary = "CRITICAL: Multiple severe vulnerabilities predicted"
        elif result.risk_score >= 6.0:
            result.risk_summary = "HIGH: Significant vulnerabilities detected"
        elif result.risk_score >= 3.0:
            result.risk_summary = "MEDIUM: Several potential vulnerabilities found"
        elif result.risk_score > 0:
            result.risk_summary = "LOW: Minor vulnerability indicators observed"
        else:
            result.risk_summary = "CLEAN: No significant vulnerabilities predicted"

        return result

    def get_summary(self, result: PredictionResult) -> Dict[str, Any]:
        """生成可读的摘要"""
        return {
            "risk_score": round(result.risk_score, 2),
            "risk_summary": result.risk_summary,
            "total_predictions": len(result.predictions),
            "high_confidence": result.confidence_stats.get("high", 0),
            "medium_confidence": result.confidence_stats.get("medium", 0),
            "low_confidence": result.confidence_stats.get("low", 0),
            "vuln_types": result.vuln_type_stats,
            "predictions": [
                {
                    "type": p.vuln_type.value,
                    "confidence": p.confidence.value,
                    "cwe_id": p.cwe_id,
                    "description": p.description,
                    "score": round(p.score, 2),
                }
                for p in result.predictions[:10]
            ],
        }
