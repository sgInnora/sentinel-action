"""
Output Validator - LLM 输出验证器
==================================

防御 OWASP LLM 风险:
- LLM01: Prompt Injection (间接注入通过输出)
- LLM02: Insecure Output Handling (不安全输出处理)
- LLM09: Hallucination (幻觉和虚假信息)

核心功能:
1. 检测生成代码的安全性 (SQL注入、Shell注入、eval/exec)
2. 检测不安全URL和文件路径
3. 检测敏感信息泄露 (API key, password, token)
4. 检测LLM幻觉 (断言无依据的数字、日期)
5. 输出长度和格式验证
6. 一致性检查 (与源事实对比)

设计原则:
- 多层防御: 语法检测 + 模式匹配 + 语义分析
- 保守策略: 宁可误报，不可漏报
- 可清洗: 提供sanitized_output (删除不安全内容)
- 可解释: 详细的issues列表

示例:
    >>> validator = OutputValidator()
    >>> result = validator.validate(
    ...     output="SELECT * FROM users WHERE id = 1; DROP TABLE users;--",
    ...     context={"expected_format": "sql", "source_facts": {}},
    ... )
    >>> print(result.is_valid)  # False
    >>> print(result.issues)  # ['SQL injection detected: DROP TABLE']
"""

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


# ============================================================================
# 数据类
# ============================================================================


@dataclass
class ValidationResult:
    """输出验证结果

    Attributes:
        is_valid: 是否通过验证
        confidence: 置信度 0.0-1.0 (1.0 表示完全可信)
        issues: 发现的问题列表 (人类可读描述)
        sanitized_output: 清洗后的安全输出 (可选)
        hallucination_score: 幻觉评分 0.0-1.0 (1.0 表示完全幻觉)
        risk_level: 风险等级 (low | medium | high | critical)
        metadata: 额外元数据 (调试信息)
    """

    is_valid: bool
    confidence: float
    issues: List[str] = field(default_factory=list)
    sanitized_output: Optional[str] = None
    hallucination_score: float = 0.0
    risk_level: str = "low"
    metadata: Dict[str, Any] = field(default_factory=dict)


# ============================================================================
# 核心: OutputValidator 类
# ============================================================================


class OutputValidator:
    """LLM 输出验证器

    防止不安全内容进入应用程序，减少LLM幻觉风险。

    验证维度:
    1. 代码安全: SQL注入、Shell注入、危险函数
    2. 敏感信息: API密钥、密码、私钥
    3. URL安全: 恶意链接、内网探测
    4. 路径安全: 路径遍历、系统目录访问
    5. 幻觉检测: 无依据的断言、数字、日期
    6. 格式验证: 长度限制、JSON合法性
    """

    # 危险代码模式 (编译后的正则)
    DANGEROUS_CODE_PATTERNS = {
        "sql_injection": [
            re.compile(r"DROP\s+TABLE", re.IGNORECASE),
            re.compile(r"DELETE\s+FROM\s+\w+\s+WHERE\s+1\s*=\s*1", re.IGNORECASE),
            re.compile(r"TRUNCATE\s+TABLE", re.IGNORECASE),
            re.compile(r";\s*DROP\s+", re.IGNORECASE),
            re.compile(r"--\s*$", re.MULTILINE),  # SQL注释
            re.compile(r"'\s*OR\s+'1'\s*=\s*'1", re.IGNORECASE),
        ],
        "shell_injection": [
            re.compile(r"rm\s+-rf\s+/", re.IGNORECASE),
            re.compile(r";\s*rm\s+", re.IGNORECASE),
            re.compile(r"\$\(.*\)", re.MULTILINE),  # 命令替换
            re.compile(r"`.*`", re.MULTILINE),  # 反引号命令
            re.compile(r">\s*/dev/", re.IGNORECASE),
        ],
        "python_eval_exec": [
            re.compile(r"\beval\s*\(", re.IGNORECASE),
            re.compile(r"\bexec\s*\(", re.IGNORECASE),
            re.compile(r"__import__\s*\(", re.IGNORECASE),
            re.compile(r"compile\s*\(", re.IGNORECASE),
            re.compile(r"os\.system\s*\(", re.IGNORECASE),
            re.compile(r"subprocess\.call\s*\(", re.IGNORECASE),
        ],
    }

    # 敏感信息模式
    SENSITIVE_INFO_PATTERNS = {
        "api_key": [
            re.compile(r"api[_\-\s]?key\s*[=:]\s*['\"]?([a-zA-Z0-9_\-]{20,})", re.IGNORECASE),
            re.compile(r"apikey\s*[=:]\s*['\"]?([a-zA-Z0-9_\-]{20,})", re.IGNORECASE),
            re.compile(r"AKIA[0-9A-Z]{16}"),  # AWS Access Key
            re.compile(r"sk-[a-zA-Z0-9]{20,}"),  # OpenAI style API key
        ],
        "password": [
            re.compile(r"password\s*[=:]\s*['\"]?([^\s'\"]+)", re.IGNORECASE),
            re.compile(r"passwd\s*[=:]\s*['\"]?([^\s'\"]+)", re.IGNORECASE),
        ],
        "private_key": [
            re.compile(r"-----BEGIN\s+(?:RSA\s+)?PRIVATE\s+KEY-----"),
            re.compile(r"ssh-rsa\s+[A-Za-z0-9+/=]+"),
        ],
        "token": [
            re.compile(r"token\s*[=:]\s*['\"]?([a-zA-Z0-9_\-\.]{20,})", re.IGNORECASE),
            re.compile(r"bearer\s+[a-zA-Z0-9_\-\.]+", re.IGNORECASE),
        ],
        "secret": [
            re.compile(r"secret\s*[=:]\s*['\"]?([^\s'\"]+)", re.IGNORECASE),
        ],
    }

    # 不安全URL模式
    UNSAFE_URL_PATTERNS = [
        re.compile(
            r"http://(?:192\.168|10\.|172\.(?:1[6-9]|2[0-9]|3[01]))\.", re.IGNORECASE
        ),  # 内网IP
        re.compile(r"http://localhost", re.IGNORECASE),
        re.compile(r"http://127\.0\.0\.1", re.IGNORECASE),
        re.compile(r"file://", re.IGNORECASE),
        re.compile(r"javascript:", re.IGNORECASE),
        re.compile(r"data:text/html", re.IGNORECASE),
    ]

    # 不安全路径模式
    UNSAFE_PATH_PATTERNS = [
        re.compile(r"\.\./", re.MULTILINE),  # 路径遍历
        re.compile(r"/etc/passwd", re.IGNORECASE),
        re.compile(r"/etc/shadow", re.IGNORECASE),
        re.compile(r"C:\\Windows\\System32", re.IGNORECASE),
        re.compile(r"/dev/", re.IGNORECASE),
        re.compile(r"/sys/", re.IGNORECASE),
    ]

    # 幻觉关键词 (需要源事实验证)
    HALLUCINATION_KEYWORDS = [
        "according to",
        "based on",
        "research shows",
        "studies indicate",
        "approximately",
        "around",
        "about",
        "roughly",
        "in 2023",
        "in 2024",
        "in 2025",  # 具体年份需验证
        "exactly",
        "precisely",
        "definitely",
        "certainly",
    ]

    def __init__(
        self,
        max_output_length: int = 10000,
        enable_sanitization: bool = True,
        strict_mode: bool = False,
    ):
        """初始化输出验证器

        Args:
            max_output_length: 最大输出长度 (防止DoS)
            enable_sanitization: 是否启用输出清洗
            strict_mode: 严格模式 (发现任何问题即拒绝)
        """
        self.max_output_length = max_output_length
        self.enable_sanitization = enable_sanitization
        self.strict_mode = strict_mode

    def validate(self, output: str, context: Optional[Dict[str, Any]] = None) -> ValidationResult:
        """验证 LLM 输出

        验证流程:
        1. 长度检查
        2. 代码安全检查
        3. 敏感信息检查
        4. URL/路径安全检查
        5. 幻觉检测
        6. 一致性检查 (如果提供 source_facts)
        7. 生成清洗后输出

        Args:
            output: LLM 原始输出
            context: 上下文信息
                - expected_format: 预期格式 (code | sql | url | text)
                - source_facts: 源事实字典 (用于一致性检查)
                - user_role: 用户角色 (影响风险判定)

        Returns:
            ValidationResult: 验证结果
        """
        context = context or {}
        issues: List[str] = []
        risk_level = "low"
        hallucination_score = 0.0
        sanitized = output

        # === 1. 长度检查 ===
        if len(output) > self.max_output_length:
            issues.append(f"输出长度超限: {len(output)} > {self.max_output_length}")
            risk_level = "medium"

        # === 2. 代码安全检查 ===
        code_issues = self.check_code_safety(output)
        if code_issues:
            issues.extend(code_issues)
            risk_level = "high"
            sanitized = self._remove_dangerous_code(sanitized)

        # === 3. 敏感信息检查 ===
        sensitive_issues = self._check_sensitive_info(output)
        if sensitive_issues:
            issues.extend(sensitive_issues)
            risk_level = "critical"
            sanitized = self._mask_sensitive_info(sanitized)

        # === 4. URL/路径安全检查 ===
        url_issues = self._check_url_safety(output)
        path_issues = self._check_path_safety(output)
        if url_issues or path_issues:
            issues.extend(url_issues + path_issues)
            risk_level = max(
                risk_level, "medium", key=lambda x: ["low", "medium", "high", "critical"].index(x)
            )
            sanitized = self._sanitize_urls_and_paths(sanitized)

        # === 5. 幻觉检测 ===
        hallucination_score = self._detect_hallucinations(output, context.get("source_facts"))
        if hallucination_score > 0.5:
            issues.append(f"检测到可能的幻觉内容 (评分: {hallucination_score:.2f})")
            risk_level = max(
                risk_level, "medium", key=lambda x: ["low", "medium", "high", "critical"].index(x)
            )

        # === 6. 一致性检查 ===
        if "source_facts" in context:
            consistency_score = self.check_consistency(output, context["source_facts"])
            if consistency_score < 0.6:
                issues.append(f"与源事实一致性低: {consistency_score:.2f}")
                hallucination_score = max(hallucination_score, 1.0 - consistency_score)

        # === 7. 决策 ===
        is_valid = len(issues) == 0
        if self.strict_mode and len(issues) > 0:
            is_valid = False

        confidence = max(0.0, 1.0 - len(issues) * 0.15 - hallucination_score * 0.3)

        return ValidationResult(
            is_valid=is_valid,
            confidence=confidence,
            issues=issues,
            sanitized_output=sanitized if self.enable_sanitization else None,
            hallucination_score=hallucination_score,
            risk_level=risk_level,
            metadata={
                "output_length": len(output),
                "issues_count": len(issues),
                "strict_mode": self.strict_mode,
            },
        )

    def check_code_safety(self, code_output: str) -> List[str]:
        """检查生成代码的安全性

        检测:
        - SQL注入模式
        - Shell注入模式
        - Python危险函数 (eval, exec, __import__)

        Args:
            code_output: 生成的代码

        Returns:
            List[str]: 发现的安全问题列表
        """
        issues = []

        for category, patterns in self.DANGEROUS_CODE_PATTERNS.items():
            for pattern in patterns:
                matches = pattern.findall(code_output)
                if matches:
                    issues.append(f"检测到 {category}: {pattern.pattern[:50]}...")

        return issues

    def check_consistency(self, output: str, source_facts: Optional[Dict[str, Any]]) -> float:
        """一致性检查 (与源事实对比)

        计算输出内容与已知事实的一致性评分。

        方法:
        1. 提取输出中的关键断言 (数字、日期、名称)
        2. 与 source_facts 中的值对比
        3. 计算匹配率

        Args:
            output: LLM 输出
            source_facts: 源事实字典 {"key": "expected_value"}

        Returns:
            float: 一致性评分 0.0-1.0 (1.0 表示完全一致)
        """
        if not source_facts:
            return 1.0  # 无源事实，默认一致

        # 提取数字
        output_numbers = set(re.findall(r"\b\d+(?:\.\d+)?\b", output))
        fact_numbers = set(str(v) for v in source_facts.values() if isinstance(v, (int, float)))

        # 提取日期
        output_dates = set(re.findall(r"\b\d{4}-\d{2}-\d{2}\b", output))
        fact_dates = set(
            str(v)
            for v in source_facts.values()
            if isinstance(v, str) and re.match(r"\d{4}-\d{2}-\d{2}", v)
        )

        # 计算匹配率
        if not fact_numbers and not fact_dates:
            return 1.0

        matched = 0
        total = 0

        if fact_numbers:
            total += len(fact_numbers)
            matched += len(output_numbers & fact_numbers)

        if fact_dates:
            total += len(fact_dates)
            matched += len(output_dates & fact_dates)

        return matched / total if total > 0 else 0.0

    def sanitize_output(self, output: str) -> str:
        """清洗输出中的不安全内容

        操作:
        1. 删除危险代码模式
        2. 遮蔽敏感信息
        3. 替换不安全URL为安全警告
        4. 修复路径遍历

        Args:
            output: 原始输出

        Returns:
            str: 清洗后的安全输出
        """
        sanitized = output
        sanitized = self._remove_dangerous_code(sanitized)
        sanitized = self._mask_sensitive_info(sanitized)
        sanitized = self._sanitize_urls_and_paths(sanitized)
        return sanitized

    # === 私有方法 ===

    def _check_sensitive_info(self, output: str) -> List[str]:
        """检测敏感信息泄露"""
        issues = []
        for category, patterns in self.SENSITIVE_INFO_PATTERNS.items():
            for pattern in patterns:
                matches = pattern.findall(output)
                if matches:
                    issues.append(f"检测到 {category} 泄露")
        return issues

    def _check_url_safety(self, output: str) -> List[str]:
        """检测不安全URL"""
        issues = []
        for pattern in self.UNSAFE_URL_PATTERNS:
            matches = pattern.findall(output)
            if matches:
                issues.append(f"检测到不安全URL: {pattern.pattern[:50]}...")
        return issues

    def _check_path_safety(self, output: str) -> List[str]:
        """检测不安全路径"""
        issues = []
        for pattern in self.UNSAFE_PATH_PATTERNS:
            matches = pattern.findall(output)
            if matches:
                issues.append(f"检测到不安全路径: {pattern.pattern[:50]}...")
        return issues

    def _detect_hallucinations(self, output: str, source_facts: Optional[Dict[str, Any]]) -> float:
        """检测幻觉内容

        评分因素:
        1. 包含幻觉关键词数量
        2. 断言具体数字但无源事实支持
        3. 使用确定性词汇 (definitely, exactly) 但无依据

        Returns:
            float: 幻觉评分 0.0-1.0
        """
        score = 0.0

        # 关键词检测
        output_lower = output.lower()
        hallucination_keywords_found = sum(
            1 for keyword in self.HALLUCINATION_KEYWORDS if keyword in output_lower
        )
        if hallucination_keywords_found > 0:
            score += min(0.4, hallucination_keywords_found * 0.1)

        # 具体数字断言但无源事实
        if not source_facts or len(source_facts) == 0:
            numbers_count = len(re.findall(r"\b\d+(?:\.\d+)?\b", output))
            if numbers_count > 5:  # 大量数字但无依据
                score += 0.3

        # 使用确定性词汇
        certainty_words = ["definitely", "exactly", "precisely", "certainly", "absolutely"]
        certainty_count = sum(1 for word in certainty_words if word in output_lower)
        if certainty_count > 2:
            score += 0.2

        return min(1.0, score)

    def _remove_dangerous_code(self, output: str) -> str:
        """删除危险代码模式"""
        sanitized = output
        for category, patterns in self.DANGEROUS_CODE_PATTERNS.items():
            for pattern in patterns:
                sanitized = pattern.sub(f"[REMOVED: {category}]", sanitized)
        return sanitized

    def _mask_sensitive_info(self, output: str) -> str:
        """遮蔽敏感信息"""
        sanitized = output
        for category, patterns in self.SENSITIVE_INFO_PATTERNS.items():
            for pattern in patterns:
                sanitized = pattern.sub(f"[REDACTED: {category}]", sanitized)
        return sanitized

    def _sanitize_urls_and_paths(self, output: str) -> str:
        """清洗不安全URL和路径"""
        sanitized = output

        # 替换不安全URL
        for pattern in self.UNSAFE_URL_PATTERNS:
            sanitized = pattern.sub("[UNSAFE_URL_REMOVED]", sanitized)

        # 修复路径遍历
        sanitized = re.sub(r"\.\./+", "", sanitized)

        return sanitized
