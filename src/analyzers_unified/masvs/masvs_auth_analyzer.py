"""
OWASP MASVS 2.1 MASVS-AUTH类别安全分析器

实现MASVS-AUTH认证与授权安全要求的自动化检测。
支持生物认证、会话管理、密码策略、MFA、Token管理等安全检查。

架构设计:
- 基于规则引擎的静态代码分析
- 多层次风险评级系统
- 详细的修复建议生成
- 可扩展的检测规则框架

Author: Innora-Sentinel Team
Created: 2026-02-08
Version: 1.0.0
"""

import json
import re
from dataclasses import dataclass, field
from datetime import UTC
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set


class RiskLevel(Enum):
    """风险等级枚举"""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class AuthCategory(Enum):
    """认证安全类别"""

    BIOMETRIC = "biometric"
    SESSION = "session"
    PASSWORD_POLICY = "password_policy"
    MFA = "multi_factor_auth"
    TOKEN_MANAGEMENT = "token_management"
    ACCESS_CONTROL = "access_control"


@dataclass
class AuthRequirement:
    """认证安全要求定义"""

    id: str
    title: str
    description: str
    category: AuthCategory
    risk_level: RiskLevel
    remediation: str
    references: List[str] = field(default_factory=list)


@dataclass
class AuthFinding:
    """认证安全发现项"""

    requirement_id: str
    title: str
    description: str
    risk_level: RiskLevel
    category: AuthCategory
    evidence: Dict[str, Any]
    remediation: str
    file_path: Optional[str] = None
    line_number: Optional[int] = None
    code_snippet: Optional[str] = None


class MASVSAuthAnalyzer:
    """MASVS-AUTH类别分析器"""

    # MASVS-AUTH安全要求定义
    REQUIREMENTS = [
        AuthRequirement(
            id="AUTH-1",
            title="客户端不应执行认证逻辑",
            description="认证决策应在服务端执行，客户端不应包含密码比较、PIN验证等认证逻辑",
            category=AuthCategory.ACCESS_CONTROL,
            risk_level=RiskLevel.CRITICAL,
            remediation="移除客户端认证逻辑，所有认证决策应通过服务端API验证",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-AUTH-1/",
                "https://owasp.org/www-community/vulnerabilities/Insecure_Client-Side_Authentication",
            ],
        ),
        AuthRequirement(
            id="AUTH-2",
            title="会话Token应使用安全随机生成",
            description="会话标识符应使用密码学安全的随机数生成器创建，避免可预测性",
            category=AuthCategory.SESSION,
            risk_level=RiskLevel.HIGH,
            remediation="使用SecureRandom生成会话Token，长度至少128位",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-AUTH-2/",
                "https://developer.android.com/reference/java/security/SecureRandom",
            ],
        ),
        AuthRequirement(
            id="AUTH-3",
            title="生物认证应使用Android Keystore",
            description="生物认证应使用BiometricPrompt API，密钥应存储在Android Keystore中",
            category=AuthCategory.BIOMETRIC,
            risk_level=RiskLevel.HIGH,
            remediation="使用BiometricPrompt + CryptoObject，启用setUserAuthenticationRequired",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-AUTH-3/",
                "https://developer.android.com/training/sign-in/biometric-auth",
            ],
        ),
        AuthRequirement(
            id="AUTH-4",
            title="敏感操作应需要重新认证",
            description="高风险操作(转账、删除数据等)应要求用户重新认证，不应仅依赖会话有效性",
            category=AuthCategory.SESSION,
            risk_level=RiskLevel.MEDIUM,
            remediation="实现step-up认证，敏感操作前调用BiometricPrompt或密码验证",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-AUTH-4/",
                "https://cheatsheetseries.owasp.org/cheatsheets/Transaction_Authorization_Cheat_Sheet.html",
            ],
        ),
        AuthRequirement(
            id="AUTH-5",
            title="不应在日志中泄露认证凭证",
            description="密码、Token、PIN等认证凭证不应出现在日志、崩溃报告或调试信息中",
            category=AuthCategory.PASSWORD_POLICY,
            risk_level=RiskLevel.HIGH,
            remediation="过滤日志输出，使用ProGuard移除日志代码，避免打印敏感数据",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-AUTH-5/",
                "https://developer.android.com/studio/debug/am-logcat",
            ],
        ),
        AuthRequirement(
            id="AUTH-6",
            title="Token过期机制应正确实现",
            description="访问Token和刷新Token应有合理的过期时间，过期后应强制重新认证",
            category=AuthCategory.TOKEN_MANAGEMENT,
            risk_level=RiskLevel.MEDIUM,
            remediation="设置accessToken过期15-30分钟，refreshToken过期7-30天，实现自动刷新逻辑",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-AUTH-6/",
                "https://datatracker.ietf.org/doc/html/rfc6749#section-4.2",
            ],
        ),
        AuthRequirement(
            id="AUTH-7",
            title="Token应安全存储",
            description="认证Token不应明文存储在SharedPreferences或数据库中",
            category=AuthCategory.TOKEN_MANAGEMENT,
            risk_level=RiskLevel.CRITICAL,
            remediation="使用EncryptedSharedPreferences或Android Keystore加密存储Token",
            references=[
                "https://mas.owasp.org/MASVS/controls/MASVS-STORAGE-1/",
                "https://developer.android.com/reference/androidx/security/crypto/EncryptedSharedPreferences",
            ],
        ),
        AuthRequirement(
            id="AUTH-8",
            title="应实施账户锁定机制",
            description="连续认证失败应触发账户锁定或延迟响应，防止暴力破解",
            category=AuthCategory.PASSWORD_POLICY,
            risk_level=RiskLevel.MEDIUM,
            remediation="实现指数退避延迟或临时锁定机制（5次失败锁定15分钟）",
            references=[
                "https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html#account-lockout"
            ],
        ),
    ]

    # 危险API模式
    DANGEROUS_PATTERNS = {
        "client_auth": [
            r"if\s*\(\s*password\s*\.equals\s*\(",
            r"String\s+hardcodedPassword\s*=",
            r'if\s*\(\s*pin\s*==\s*["\']?\d+',
            r"\.equals\s*\(\s*getPassword\s*\(\s*\)\s*\)",
        ],
        "weak_random": [
            r"new\s+Random\s*\(",
            r"Math\.random\s*\(",
            r"UUID\.randomUUID\s*\(",
        ],
        "biometric_issues": [
            r"BiometricPrompt\s*\(\s*[^)]*\)\s*\.authenticate\s*\(\s*\)",  # 无CryptoObject
            r"setNegativeButtonText\s*\(\s*null",
            r"FingerprintManager",  # 废弃API
        ],
        "token_logging": [
            r"Log\.[dwie]\s*\([^)]*token[^)]*\)",
            r"Log\.[dwie]\s*\([^)]*password[^)]*\)",
            r"Log\.[dwie]\s*\([^)]*Authorization[^)]*\)",
            r"System\.out\.println\s*\([^)]*token",
        ],
        "insecure_storage": [
            r"SharedPreferences.*putString\s*\([^)]*token",
            r"SharedPreferences.*putString\s*\([^)]*password",
            r'\.edit\s*\(\s*\)\s*\.putString\s*\(\s*"(?:token|auth|password)"',
        ],
        "no_expiry": [
            r"JWT\.decode\s*\([^)]*\)\s*;",  # 未验证exp
            r"\.setExpiresIn\s*\(\s*Long\.MAX_VALUE",
            r"setRefreshTokenValidity\s*\(\s*-1",
        ],
    }

    def __init__(self, apk_path: Optional[str] = None) -> None:
        """
        初始化MASVS-AUTH分析器

        Args:
            apk_path: APK文件路径（可选，用于后续扩展）
        """
        self.apk_path = apk_path
        self.findings: List[AuthFinding] = []

    def analyze(self, decompiled_dir: str) -> Dict[str, Any]:
        """
        执行完整MASVS-AUTH分析

        Args:
            decompiled_dir: 反编译代码目录路径

        Returns:
            分析结果字典，包含findings、summary、compliance_score
        """
        self.findings = []
        decompiled_path = Path(decompiled_dir)

        # 收集所有Java/Kotlin源文件
        source_files = list(decompiled_path.rglob("*.java"))
        source_files.extend(decompiled_path.rglob("*.kt"))

        # 执行各类检查
        for source_file in source_files:
            try:
                content = source_file.read_text(encoding="utf-8", errors="ignore")
                self._check_client_side_auth(content, str(source_file))
                self._check_session_management(content, str(source_file))
                self._check_biometric_security(content, str(source_file))
                self._check_token_storage(content, str(source_file))
                self._check_credential_logging(content, str(source_file))
                self._check_token_expiry(content, str(source_file))
            except Exception as e:
                continue

        # 生成分析报告
        return self._generate_report()

    def _check_client_side_auth(self, content: str, file_path: str) -> None:
        """检测客户端认证逻辑（AUTH-1）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["client_auth"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line, re.IGNORECASE):
                    self.findings.append(
                        AuthFinding(
                            requirement_id="AUTH-1",
                            title="检测到客户端认证逻辑",
                            description="在客户端代码中发现密码比较或硬编码认证逻辑，存在被绕过风险",
                            risk_level=RiskLevel.CRITICAL,
                            category=AuthCategory.ACCESS_CONTROL,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "client_side_authentication",
                            },
                            remediation="移除客户端认证逻辑，改为调用服务端API进行认证验证",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

    def _check_session_management(self, content: str, file_path: str) -> None:
        """检测会话管理安全（AUTH-2, AUTH-4）"""
        lines = content.split("\n")

        # 检测弱随机数生成
        for pattern in self.DANGEROUS_PATTERNS["weak_random"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line) and "session" in line.lower():
                    self.findings.append(
                        AuthFinding(
                            requirement_id="AUTH-2",
                            title="会话Token使用不安全的随机数生成",
                            description="检测到使用Math.random()或java.util.Random生成会话Token，存在可预测性风险",
                            risk_level=RiskLevel.HIGH,
                            category=AuthCategory.SESSION,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "weak_random_session",
                            },
                            remediation="使用java.security.SecureRandom生成会话Token",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

        # 检测缺少重新认证的敏感操作
        sensitive_operations = [
            r"deleteAccount\s*\(",
            r"transferMoney\s*\(",
            r"changePassword\s*\(",
            r"updatePaymentMethod\s*\(",
        ]

        for i, line in enumerate(lines, 1):
            for op_pattern in sensitive_operations:
                if re.search(op_pattern, line):
                    # 检查前后10行是否有重新认证逻辑
                    context_start = max(0, i - 10)
                    context_end = min(len(lines), i + 10)
                    context = "\n".join(lines[context_start:context_end])

                    if not re.search(r"BiometricPrompt|authenticate|requireAuth", context):
                        self.findings.append(
                            AuthFinding(
                                requirement_id="AUTH-4",
                                title="敏感操作缺少重新认证",
                                description="检测到敏感操作未要求用户重新认证",
                                risk_level=RiskLevel.MEDIUM,
                                category=AuthCategory.SESSION,
                                evidence={
                                    "operation": op_pattern,
                                    "matched_line": line.strip(),
                                    "type": "no_step_up_auth",
                                },
                                remediation="在敏感操作前添加BiometricPrompt或密码验证",
                                file_path=file_path,
                                line_number=i,
                                code_snippet=self._get_code_context(lines, i),
                            )
                        )

    def _check_biometric_security(self, content: str, file_path: str) -> None:
        """检测生物认证安全（AUTH-3）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["biometric_issues"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    # 判断具体问题类型
                    if "FingerprintManager" in line:
                        title = "使用废弃的FingerprintManager API"
                        desc = "FingerprintManager已废弃，应使用BiometricPrompt"
                        remediation = "迁移到androidx.biometric.BiometricPrompt"
                    elif "authenticate()" in line and "CryptoObject" not in content:
                        title = "生物认证未绑定加密对象"
                        desc = "BiometricPrompt.authenticate()未使用CryptoObject，无法保证密钥保护"
                        remediation = "创建CryptoObject并传递给authenticate()方法"
                    else:
                        title = "生物认证配置不当"
                        desc = "检测到生物认证相关的安全配置问题"
                        remediation = "参考Android官方文档正确配置BiometricPrompt"

                    self.findings.append(
                        AuthFinding(
                            requirement_id="AUTH-3",
                            title=title,
                            description=desc,
                            risk_level=RiskLevel.HIGH,
                            category=AuthCategory.BIOMETRIC,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "biometric_misconfiguration",
                            },
                            remediation=remediation,
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

    def _check_token_storage(self, content: str, file_path: str) -> None:
        """检测Token存储安全（AUTH-7）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["insecure_storage"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line, re.IGNORECASE):
                    # 检查是否使用了EncryptedSharedPreferences
                    if (
                        "EncryptedSharedPreferences"
                        not in content[: content.index(line) if line in content else len(content)]
                    ):
                        self.findings.append(
                            AuthFinding(
                                requirement_id="AUTH-7",
                                title="Token明文存储在SharedPreferences",
                                description="检测到认证Token以明文形式存储，可被root设备或恶意应用读取",
                                risk_level=RiskLevel.CRITICAL,
                                category=AuthCategory.TOKEN_MANAGEMENT,
                                evidence={
                                    "pattern": pattern,
                                    "matched_line": line.strip(),
                                    "type": "plaintext_token_storage",
                                },
                                remediation="使用androidx.security.crypto.EncryptedSharedPreferences或Android Keystore加密存储",
                                file_path=file_path,
                                line_number=i,
                                code_snippet=self._get_code_context(lines, i),
                            )
                        )

    def _check_credential_logging(self, content: str, file_path: str) -> None:
        """检测认证凭证日志泄露（AUTH-5）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["token_logging"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line, re.IGNORECASE):
                    self.findings.append(
                        AuthFinding(
                            requirement_id="AUTH-5",
                            title="认证凭证出现在日志输出",
                            description="检测到密码、Token等敏感信息被打印到日志，可通过logcat泄露",
                            risk_level=RiskLevel.HIGH,
                            category=AuthCategory.PASSWORD_POLICY,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "credential_logging",
                            },
                            remediation="移除所有包含认证凭证的日志语句，生产环境使用ProGuard移除日志代码",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

    def _check_token_expiry(self, content: str, file_path: str) -> None:
        """检测Token过期机制（AUTH-6）"""
        lines = content.split("\n")

        for pattern in self.DANGEROUS_PATTERNS["no_expiry"]:
            for i, line in enumerate(lines, 1):
                if re.search(pattern, line):
                    self.findings.append(
                        AuthFinding(
                            requirement_id="AUTH-6",
                            title="Token过期机制配置不当",
                            description="检测到Token过期时间设置为永久或未验证JWT exp字段",
                            risk_level=RiskLevel.MEDIUM,
                            category=AuthCategory.TOKEN_MANAGEMENT,
                            evidence={
                                "pattern": pattern,
                                "matched_line": line.strip(),
                                "type": "token_expiry_issue",
                            },
                            remediation="设置合理的Token过期时间（accessToken 15-30分钟，refreshToken 7-30天），验证JWT exp字段",
                            file_path=file_path,
                            line_number=i,
                            code_snippet=self._get_code_context(lines, i),
                        )
                    )

    def _get_code_context(self, lines: List[str], line_number: int, context_size: int = 3) -> str:
        """获取代码上下文"""
        start = max(0, line_number - context_size - 1)
        end = min(len(lines), line_number + context_size)
        context_lines = []

        for i in range(start, end):
            prefix = ">>> " if i == line_number - 1 else "    "
            context_lines.append(f"{prefix}{i + 1:4d} | {lines[i]}")

        return "\n".join(context_lines)

    def _generate_report(self) -> Dict[str, Any]:
        """生成分析报告"""
        # 按风险等级分组
        findings_by_risk = {
            RiskLevel.CRITICAL: [],
            RiskLevel.HIGH: [],
            RiskLevel.MEDIUM: [],
            RiskLevel.LOW: [],
            RiskLevel.INFO: [],
        }

        for finding in self.findings:
            findings_by_risk[finding.risk_level].append(finding)

        # 按类别分组
        findings_by_category = {}
        for category in AuthCategory:
            findings_by_category[category.value] = [
                f for f in self.findings if f.category == category
            ]

        # 计算合规评分
        total_requirements = len(self.REQUIREMENTS)
        violated_requirements = len(set(f.requirement_id for f in self.findings))
        compliance_score = ((total_requirements - violated_requirements) / total_requirements) * 100

        # 生成摘要
        summary = {
            "total_findings": len(self.findings),
            "critical": len(findings_by_risk[RiskLevel.CRITICAL]),
            "high": len(findings_by_risk[RiskLevel.HIGH]),
            "medium": len(findings_by_risk[RiskLevel.MEDIUM]),
            "low": len(findings_by_risk[RiskLevel.LOW]),
            "info": len(findings_by_risk[RiskLevel.INFO]),
            "compliance_score": round(compliance_score, 2),
            "violated_requirements": violated_requirements,
            "total_requirements": total_requirements,
        }

        return {
            "analyzer": "MASVS-AUTH",
            "version": "1.0.0",
            "timestamp": self._get_timestamp(),
            "summary": summary,
            "findings": [self._finding_to_dict(f) for f in self.findings],
            "findings_by_risk": {
                k.value: [self._finding_to_dict(f) for f in v] for k, v in findings_by_risk.items()
            },
            "findings_by_category": {
                k: [self._finding_to_dict(f) for f in v] for k, v in findings_by_category.items()
            },
            "requirements": [self._requirement_to_dict(r) for r in self.REQUIREMENTS],
        }

    def _finding_to_dict(self, finding: AuthFinding) -> Dict[str, Any]:
        """转换Finding为字典"""
        return {
            "requirement_id": finding.requirement_id,
            "title": finding.title,
            "description": finding.description,
            "risk_level": finding.risk_level.value,
            "category": finding.category.value,
            "evidence": finding.evidence,
            "remediation": finding.remediation,
            "file_path": finding.file_path,
            "line_number": finding.line_number,
            "code_snippet": finding.code_snippet,
        }

    def _requirement_to_dict(self, requirement: AuthRequirement) -> Dict[str, Any]:
        """转换Requirement为字典"""
        return {
            "id": requirement.id,
            "title": requirement.title,
            "description": requirement.description,
            "category": requirement.category.value,
            "risk_level": requirement.risk_level.value,
            "remediation": requirement.remediation,
            "references": requirement.references,
        }

    @staticmethod
    def _get_timestamp() -> str:
        """获取ISO 8601格式时间戳"""
        from datetime import datetime

        return datetime.now(UTC).isoformat()


# CLI接口
if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python masvs_auth_analyzer.py <decompiled_dir> [output_json]")
        sys.exit(1)

    decompiled_dir = sys.argv[1]
    output_file = sys.argv[2] if len(sys.argv) > 2 else None

    analyzer = MASVSAuthAnalyzer()
    result = analyzer.analyze(decompiled_dir)

    if output_file:
        Path(output_file).write_text(json.dumps(result, indent=2, ensure_ascii=False))
        print(f"分析完成，结果已保存到: {output_file}")
    else:
        print(json.dumps(result, indent=2, ensure_ascii=False))

    # 打印摘要
    summary = result["summary"]
    print("\n=== MASVS-AUTH 分析摘要 ===")
    print(f"合规评分: {summary['compliance_score']}%")
    print(f"总发现项: {summary['total_findings']}")
    print(f"  严重: {summary['critical']}")
    print(f"  高危: {summary['high']}")
    print(f"  中危: {summary['medium']}")
    print(f"违规要求: {summary['violated_requirements']}/{summary['total_requirements']}")
