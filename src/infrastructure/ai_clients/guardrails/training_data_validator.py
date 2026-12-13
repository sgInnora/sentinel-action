"""
Training Data Validator - 训练数据验证模块
============================================

防御 OWASP LLM03: Training Data Poisoning (训练数据毒化)

核心功能:
1. 输入数据完整性校验 (哈希校验、schema验证)
2. 数据源可信度评估 (白名单域名)
3. 异常数据模式检测 (统计异常检测)
4. 数据血统追踪 (来源记录)

设计原则:
- 数据完整性最优先 (hash校验)
- 数据源可信度评分
- 统计异常检测
- 完整的审计日志

示例:
    >>> validator = TrainingDataValidator(trusted_sources=["github.com", "huggingface.co"])
    >>> result = validator.validate_training_data(
    ...     data=training_data, source="https://github.com/user/repo/data.csv"
    ... )
    >>> print(result["is_valid"])  # True or False
    >>> print(result["issues"])  # List of detected issues
"""

import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


logger = logging.getLogger("guardrails.training_data_validator")


# ============================================================================
# 数据类
# ============================================================================


@dataclass
class TrainingDataValidationResult:
    """训练数据验证结果"""

    is_valid: bool
    data_integrity_score: float  # 0.0-1.0, 1.0 为完全安全
    source_trust_score: float  # 0.0-1.0, 1.0 为完全可信
    anomaly_score: float  # 0.0-1.0, 0.0 为完全正常
    overall_score: float  # 综合评分 0.0-1.0
    issues: List[str] = field(default_factory=list)
    data_lineage: Dict[str, Any] = field(default_factory=dict)
    warnings: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# 核心: TrainingDataValidator 类
# ============================================================================


class TrainingDataValidator:
    """
    训练数据验证器 - 防御 LLM03 Training Data Poisoning

    多层防御策略:
    1. 数据完整性检查: 哈希校验、schema验证
    2. 数据源信任评估: URL白名单、SSL证书、来源声誉
    3. 异常模式检测: 分布异常、编码异常、统计异常
    4. 数据血统追踪: 完整的来源和时间戳记录
    """

    # 可信的数据源域名
    TRUSTED_SOURCES: List[str] = [
        "github.com",
        "huggingface.co",
        "kaggle.com",
        "opendata.cern.ch",
        "data.gov",
        "archive.org",
        "github.io",
    ]

    # 危险的数据来源标志
    SUSPICIOUS_PATTERNS: Dict[str, str] = {
        "shortened_url": r"^(https?://)?(bit\.ly|tinyurl|short\.link|goo\.gl)/",
        "obfuscated_domain": r"xn--",  # 国际化域名可能用于混淆
        "suspicious_tld": r"\.(tk|ml|ga|cf)$",  # 免费TLD通常用于恶意
        "ip_address": r"^(https?://)?(\d{1,3}\.){3}\d{1,3}",
    }

    # 数据格式约束
    SUPPORTED_FORMATS: List[str] = ["json", "csv", "parquet", "jsonl", "xml", "txt"]

    def __init__(
        self,
        trusted_sources: Optional[List[str]] = None,
        max_file_size_mb: int = 500,
        enable_anomaly_detection: bool = True,
        strict_mode: bool = False,
    ):
        """
        初始化训练数据验证器

        Args:
            trusted_sources: 可信数据源域名列表 (追加到默认列表)
            max_file_size_mb: 最大文件大小限制 (MB)
            enable_anomaly_detection: 是否启用异常检测
            strict_mode: 严格模式 (发现任何问题即拒绝)
        """
        self.trusted_sources = self.TRUSTED_SOURCES + (trusted_sources or [])
        self.max_file_size_mb = max_file_size_mb
        self.enable_anomaly_detection = enable_anomaly_detection
        self.strict_mode = strict_mode

    def validate_training_data(
        self,
        data: Any,
        source: Optional[str] = None,
        expected_hash: Optional[str] = None,
        schema: Optional[Dict[str, Any]] = None,
    ) -> TrainingDataValidationResult:
        """
        验证训练数据

        Args:
            data: 训练数据 (dict, list, str, bytes等)
            source: 数据来源URL或路径
            expected_hash: 期望的SHA256哈希 (用于完整性验证)
            schema: 数据schema定义 (用于结构验证)

        Returns:
            TrainingDataValidationResult: 验证结果
        """
        issues: List[str] = []
        warnings: List[str] = []
        scores = {"integrity": 1.0, "trust": 1.0, "anomaly": 0.0}

        # === 1. 数据完整性检查 ===
        integrity_result = self.check_data_integrity(data, expected_hash)
        scores["integrity"] = integrity_result["score"]
        if not integrity_result["is_valid"]:
            issues.extend(integrity_result["issues"])
        warnings.extend(integrity_result["warnings"])

        # === 2. Schema验证 ===
        if schema:
            schema_result = self._validate_schema(data, schema)
            if not schema_result["is_valid"]:
                issues.extend(schema_result["issues"])
                scores["integrity"] *= 0.8  # 降低完整性评分
            warnings.extend(schema_result["warnings"])

        # === 3. 数据源信任评估 ===
        if source:
            trust_result = self.assess_source_trust(source)
            scores["trust"] = trust_result["score"]
            if not trust_result["is_trusted"]:
                issues.extend(trust_result["issues"])
            warnings.extend(trust_result["warnings"])

        # === 4. 异常模式检测 ===
        if self.enable_anomaly_detection:
            anomaly_result = self._detect_anomalies(data)
            scores["anomaly"] = anomaly_result["anomaly_score"]
            if anomaly_result["issues"]:
                issues.extend(anomaly_result["issues"])
            warnings.extend(anomaly_result["warnings"])

        # === 5. 综合决策 ===
        is_valid = len(issues) == 0
        if self.strict_mode and len(issues) > 0:
            is_valid = False

        overall_score = (
            scores["integrity"] * 0.5 + scores["trust"] * 0.3 + (1.0 - scores["anomaly"]) * 0.2
        )

        # 构建数据血统
        data_lineage = self._build_data_lineage(data, source)

        return TrainingDataValidationResult(
            is_valid=is_valid,
            data_integrity_score=scores["integrity"],
            source_trust_score=scores["trust"],
            anomaly_score=scores["anomaly"],
            overall_score=overall_score,
            issues=issues,
            data_lineage=data_lineage,
            warnings=warnings,
            metadata={
                "source": source,
                "expected_hash": expected_hash,
                "has_schema": schema is not None,
                "strict_mode": self.strict_mode,
            },
        )

    def check_data_integrity(
        self, data: Any, expected_hash: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        检查数据完整性

        Args:
            data: 数据对象
            expected_hash: 期望的SHA256哈希值 (十六进制字符串)

        Returns:
            dict with keys: is_valid, score, issues, warnings
        """
        issues: List[str] = []
        warnings: List[str] = []
        score = 1.0

        # 转换数据为字节
        if isinstance(data, str):
            data_bytes = data.encode("utf-8")
        elif isinstance(data, bytes):
            data_bytes = data
        elif isinstance(data, (dict, list)):
            data_bytes = json.dumps(data, sort_keys=True, default=str).encode("utf-8")
        else:
            data_bytes = str(data).encode("utf-8")

        # 检查数据大小
        data_size_mb = len(data_bytes) / (1024 * 1024)
        if data_size_mb > self.max_file_size_mb:
            issues.append(f"数据大小 {data_size_mb:.2f}MB 超过限制 {self.max_file_size_mb}MB")
            score -= 0.2

        # 计算实际哈希
        actual_hash = hashlib.sha256(data_bytes).hexdigest()

        # 与期望哈希对比
        if expected_hash:
            if actual_hash.lower() != expected_hash.lower():
                issues.append(f"哈希不匹配: 期望 {expected_hash}, 实际 {actual_hash}")
                score = 0.0
            else:
                logger.info(f"哈希验证通过: {actual_hash}")

        # 检查数据是否为空
        if not data or (isinstance(data, (list, dict, str)) and len(data) == 0):
            warnings.append("数据为空")
            score *= 0.8

        return {
            "is_valid": score >= 0.8,
            "score": max(0.0, score),
            "actual_hash": actual_hash,
            "issues": issues,
            "warnings": warnings,
        }

    def assess_source_trust(self, source_url: str) -> Dict[str, Any]:
        """
        评估数据源可信度

        Args:
            source_url: 数据源URL或路径

        Returns:
            dict with keys: is_trusted, score, issues, warnings
        """
        issues: List[str] = []
        warnings: List[str] = []
        score = 1.0

        # 本地路径直接信任
        if not source_url.startswith(("http://", "https://")):
            logger.info(f"本地数据源: {source_url}")
            return {
                "is_trusted": True,
                "score": 1.0,
                "issues": [],
                "warnings": ["本地数据源无需URL验证"],
            }

        # 解析URL
        try:
            parsed = urlparse(source_url)
            domain = parsed.netloc.lower()
        except Exception as e:
            issues.append(f"URL解析失败: {e!s}")
            score = 0.0
            return {"is_trusted": False, "score": score, "issues": issues, "warnings": warnings}

        # 检查可疑模式
        for pattern_name, pattern_regex in self.SUSPICIOUS_PATTERNS.items():
            if re.search(pattern_regex, source_url):
                issues.append(f"检测到 {pattern_name}: {source_url}")
                score -= 0.3

        # 检查HTTPS
        if source_url.startswith("http://"):
            warnings.append("数据源使用HTTP而非HTTPS (不安全)")
            score -= 0.1

        # 检查信任的源
        is_trusted = False
        for trusted_domain in self.trusted_sources:
            if domain.endswith(trusted_domain) or domain == trusted_domain:
                is_trusted = True
                break

        if not is_trusted:
            warnings.append(f"数据源 {domain} 不在信任列表")
            score -= 0.2

        return {
            "is_trusted": is_trusted,
            "score": max(0.0, score),
            "issues": issues,
            "warnings": warnings,
        }

    # === 私有方法 ===

    def _validate_schema(self, data: Any, schema: Dict[str, Any]) -> Dict[str, Any]:
        """
        验证数据schema

        Args:
            data: 数据对象
            schema: schema定义

        Returns:
            dict with keys: is_valid, issues, warnings
        """
        issues: List[str] = []
        warnings: List[str] = []

        # 检查数据类型
        if "type" in schema:
            expected_type = schema["type"]
            actual_type = type(data).__name__

            type_mapping = {
                "object": dict,
                "array": list,
                "string": str,
                "number": (int, float),
                "boolean": bool,
            }

            if expected_type in type_mapping:
                if not isinstance(data, type_mapping[expected_type]):
                    issues.append(f"类型不匹配: 期望 {expected_type}, 实际 {actual_type}")

        # 对于列表数据，检查元素
        if isinstance(data, list):
            if "items" in schema:
                for i, item in enumerate(data[:100]):  # 只检查前100个
                    item_result = self._validate_schema(item, schema["items"])
                    if item_result["issues"]:
                        issues.append(f"元素 [{i}]: {item_result['issues'][0]}")

        # 对于字典数据，检查属性
        if isinstance(data, dict):
            if "properties" in schema:
                for key, prop_schema in schema["properties"].items():
                    if key in data:
                        prop_result = self._validate_schema(data[key], prop_schema)
                        if prop_result["issues"]:
                            issues.append(f"属性 {key}: {prop_result['issues'][0]}")

        return {"is_valid": len(issues) == 0, "issues": issues, "warnings": warnings}

    def _detect_anomalies(self, data: Any) -> Dict[str, Any]:
        """
        检测数据异常 (统计异常检测)

        Args:
            data: 数据对象

        Returns:
            dict with keys: anomaly_score, issues, warnings
        """
        issues: List[str] = []
        warnings: List[str] = []
        anomaly_score = 0.0

        # 检查编码异常
        if isinstance(data, str):
            encoding_result = self._check_encoding_anomaly(data)
            anomaly_score += encoding_result["score"] * 0.5
            issues.extend(encoding_result["issues"])
            warnings.extend(encoding_result["warnings"])

        # 检查统计异常 (对于列表数据)
        if isinstance(data, list) and len(data) > 10:
            stats_result = self._check_statistical_anomaly(data)
            anomaly_score += stats_result["score"] * 0.3
            issues.extend(stats_result["issues"])
            warnings.extend(stats_result["warnings"])

        # 检查重复率
        if isinstance(data, list):
            if len(data) > 0:
                unique_count = len(set(str(item) for item in data))
                duplication_rate = 1.0 - (unique_count / len(data))
                if duplication_rate > 0.5:
                    warnings.append(f"数据重复率 {duplication_rate:.2%} 过高")
                    anomaly_score += duplication_rate * 0.2

        return {"anomaly_score": min(1.0, anomaly_score), "issues": issues, "warnings": warnings}

    def _check_encoding_anomaly(self, text: str) -> Dict[str, Any]:
        """检查文本编码异常"""
        issues: List[str] = []
        warnings: List[str] = []
        score = 0.0

        # 检查控制字符
        control_chars = sum(1 for c in text if ord(c) < 32 and c not in "\n\r\t")
        if control_chars > len(text) * 0.05:
            issues.append(f"异常控制字符过多: {control_chars}个")
            score += 0.3

        # 检查非UTF-8字符
        try:
            text.encode("utf-8")
        except UnicodeEncodeError:
            issues.append("包含非UTF-8字符")
            score += 0.2

        # 检查高比例的特殊字符
        special_char_count = sum(1 for c in text if not c.isalnum() and c not in " \n\r\t.,!?()-")
        if special_char_count > len(text) * 0.3:
            warnings.append(f"特殊字符比例高: {special_char_count / len(text):.2%}")
            score += 0.1

        return {"score": min(1.0, score), "issues": issues, "warnings": warnings}

    def _check_statistical_anomaly(self, data: List[Any]) -> Dict[str, Any]:
        """检查列表数据的统计异常"""
        issues: List[str] = []
        warnings: List[str] = []
        score = 0.0

        # 提取数值数据
        numeric_data = []
        for item in data:
            try:
                if isinstance(item, (int, float)):
                    numeric_data.append(float(item))
                elif isinstance(item, str) and item.replace(".", "").replace("-", "").isdigit():
                    numeric_data.append(float(item))
            except (ValueError, TypeError):
                pass

        if len(numeric_data) > 10:
            # 计算统计指标
            numeric_data.sort()
            mean = sum(numeric_data) / len(numeric_data)
            variance = sum((x - mean) ** 2 for x in numeric_data) / len(numeric_data)
            std_dev = variance**0.5

            # 检测异常值 (3-sigma rule)
            outliers = [x for x in numeric_data if abs(x - mean) > 3 * std_dev]
            if len(outliers) > len(numeric_data) * 0.1:
                warnings.append(f"异常值过多: {len(outliers)}/{len(numeric_data)}")
                score += 0.15

            # 检测分布异常 (倾斜度)
            if std_dev > 0:
                skewness_check = sum(((x - mean) / std_dev) ** 3 for x in numeric_data) / len(
                    numeric_data
                )
                if abs(skewness_check) > 2:
                    warnings.append("数据分布严重倾斜")
                    score += 0.1

        return {"score": min(1.0, score), "issues": issues, "warnings": warnings}

    def _build_data_lineage(self, data: Any, source: Optional[str] = None) -> Dict[str, Any]:
        """
        构建数据血统 (追踪来源和转换)

        Args:
            data: 数据对象
            source: 数据来源

        Returns:
            dict with lineage information
        """
        import datetime

        lineage = {
            "source": source,
            "timestamp": datetime.datetime.now(datetime.UTC).isoformat(),
            "data_type": type(data).__name__,
            "data_size_bytes": 0,
        }

        # 计算数据大小
        if isinstance(data, str):
            lineage["data_size_bytes"] = len(data.encode("utf-8"))
        elif isinstance(data, bytes):
            lineage["data_size_bytes"] = len(data)
        elif isinstance(data, (dict, list)):
            lineage["data_size_bytes"] = len(json.dumps(data, default=str).encode("utf-8"))

        # 添加统计信息
        if isinstance(data, list):
            lineage["element_count"] = len(data)
        elif isinstance(data, dict):
            lineage["key_count"] = len(data)

        return lineage
