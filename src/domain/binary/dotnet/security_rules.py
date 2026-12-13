"""
领域层: .NET IL 代码安全检查规则库

提供 30+ 条安全规则，检测 IL 代码中的常见安全漏洞：
- 硬编码密钥/凭证
- SQL 注入
- 命令注入
- XSS 漏洞
- 不安全的反序列化
- 弱加密算法
- 不安全的随机数生成
- 敏感数据泄露
- 不安全的权限配置
- etc.

基于 OWASP Top 10 和 CWE 分类。

作者: Antigravity (Innora.ai CTO)
创建: 2026-02-11
"""

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Dict, List, Optional, Tuple, Type


class RuleCategory(Enum):
    """安全规则分类（基于 OWASP Top 10）"""

    INJECTION = "injection"  # A03:2021
    BROKEN_AUTH = "broken_authentication"  # A07:2021
    SENSITIVE_DATA = "sensitive_data_exposure"  # A02:2021
    BROKEN_AC = "broken_access_control"  # A01:2021
    XXE = "xml_external_entities"  # A05:2021
    INVALID_CRYPTO = "invalid_cryptography"  # A02:2021
    AUTH_BYPASS = "authentication_bypass"  # A07:2021
    INSECURE_DESERIALIZE = "insecure_deserialization"  # A08:2021
    INSUFFICIENT_LOGGING = "insufficient_logging"  # A09:2021
    SSRF = "ssrf"  # A10:2021
    CODE_INJECTION = "code_injection"  # CWE-94
    RACE_CONDITION = "race_condition"  # CWE-362
    RESOURCE_EXHAUSTION = "resource_exhaustion"  # CWE-400


class RuleSeverity(Enum):
    """严重性级别"""

    CRITICAL = 9  # 远程代码执行、认证绕过
    HIGH = 7  # SQL 注入、不安全反序列化
    MEDIUM = 5  # 敏感数据泄露、弱加密
    LOW = 3  # 信息泄露、最佳实践
    INFO = 1  # 建议、通知


@dataclass
class SecurityFinding:
    """安全发现"""

    rule_id: str
    rule_name: str
    severity: RuleSeverity
    category: RuleCategory
    line_number: int = 0
    line_content: str = ""
    match_text: str = ""
    message: str = ""
    remediation: str = ""
    cwe_ids: List[str] = field(default_factory=list)


@dataclass
class SecurityRule:
    """安全检查规则"""

    id: str
    name: str
    description: str
    pattern: re.Pattern
    severity: RuleSeverity
    category: RuleCategory
    remediation: str
    cwe_ids: List[str] = field(default_factory=list)

    def match(self, code: str) -> List[Tuple[int, str, str]]:
        """
        在代码中查找匹配项

        Returns:
            List[(line_number, line_content, match_text)]
        """
        matches = []
        if self.pattern.flags & re.DOTALL:
            # DOTALL 模式: 全文匹配（支持跨行模式）
            lines = code.splitlines()
            for match_obj in self.pattern.finditer(code):
                match_text = match_obj.group(0)
                line_num = code[: match_obj.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                matches.append((line_num, line_content, match_text))
        else:
            # 单行模式: 逐行匹配
            for line_num, line in enumerate(code.splitlines(), 1):
                match_obj = self.pattern.search(line)
                if match_obj:
                    matches.append((line_num, line.strip(), match_obj.group(0)))
        return matches


class DotNetSecurityRuleEngine:
    """
    .NET IL 安全规则引擎

    加载所有规则并对反编译后的 C# 代码执行安全检查。
    """

    def __init__(self) -> None:
        """初始化规则引擎"""
        self._rules: Dict[str, SecurityRule] = {}
        self._load_rules()

    def _load_rules(self) -> None:
        """加载所有安全规则"""
        rules = [
            # ============ A03: Injection (注入) ============
            self._rule_sql_injection(),
            self._rule_command_injection(),
            self._rule_ldap_injection(),
            self._rule_xpath_injection(),
            self._rule_os_command_injection(),
            self._rule_format_string(),
            # ============ A02: Sensitive Data Exposure (敏感数据泄露) ============
            self._rule_hardcoded_secrets(),
            self._rule_hardcoded_passwords(),
            self._rule_api_key_exposure(),
            self._rule_hardcoded_connection_string(),
            self._rule_temp_file_exposure(),
            self._rule_log_sensitive_data(),
            # ============ A02: Cryptography (加密不当) ============
            self._rule_weak_encryption(),
            self._rule_hardcoded_crypto_key(),
            self._rule_weak_hash(),
            self._rule_insecure_random(),
            self._rule_ecb_mode(),
            # ============ A08: Insecure Deserialization (不安全反序列化) ============
            self._rule_binary_formatter(),
            self._rule_netdatacontract_serializer(),
            self._rule_objectstate_formatter(),
            self._rule_unsafe_deserialization(),
            # ============ A07: Broken Authentication (认证失效) ============
            self._rule_empty_password_check(),
            self._rule_hardcoded_credentials(),
            self._rule_weak_token(),
            self._rule_session_fixation(),
            # ============ A01: Broken Access Control (访问控制失效) ============
            self._rule_unsafe_reflection(),
            self._rule_path_traversal(),
            self._rule_insecure_direct_object_ref(),
            # ============ A05: XML External Entities (XXE) ============
            self._rule_xxe_vulnerability(),
            # ============ Miscellaneous ============
            self._rule_unvalidated_redirect(),
            self._rule_unsafe_process_execution(),
            self._rule_sql_error_message(),
        ]

        for rule in rules:
            self._rules[rule.id] = rule

    # ==================== 注入漏洞规则 ====================

    def _rule_sql_injection(self) -> SecurityRule:
        """SQL 注入 - CWE-89"""
        pattern = re.compile(
            r"(?:"
            r'["\']\s*(?:SELECT|INSERT|UPDATE|DELETE)\s+[^"\']*["\']\s*\+|'  # "SELECT ..." + 拼接
            r'\+\s*["\']\s*(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|AND|OR)\s+|'  # + "WHERE ..." 拼接
            r"(?:sql|query)\s*[=+]\s*.*?\+.*?(?:user|input|param|request|Id)"  # sql = ... + variable
            r")",
            re.IGNORECASE,
        )
        return SecurityRule(
            id="DOTNET-001",
            name="SQL 注入漏洞",
            description="发现通过字符串连接构建 SQL 查询的代码，可能存在 SQL 注入漏洞",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.INJECTION,
            cwe_ids=["CWE-89"],
            remediation="""
使用参数化查询（Parameterized Queries）替代字符串连接：
✅ 正确做法：
using (SqlCommand cmd = new SqlCommand(
    "SELECT * FROM Users WHERE UserId = @UserId", connection))
{
    cmd.Parameters.AddWithValue("@UserId", userId);
    SqlDataReader reader = cmd.ExecuteReader();
}

❌ 不正确做法（存在漏洞）：
string sql = "SELECT * FROM Users WHERE UserId = " + userId;
SqlDataReader reader = cmd.ExecuteReader(sql);
""",
        )

    def _rule_command_injection(self) -> SecurityRule:
        """命令注入 - CWE-78"""
        pattern = re.compile(
            r"(?:Process\.Start|ProcessStartInfo|shell_execute|cmd\.exe|powershell\.exe)"
            r".*?(?:Arguments|FileName|command)\s*=\s*(?:"
            r'".*?\+.*?(?:textBox|request|input|param|args)|'
            r'\$".*?\{.*?\}"|'
            r"string\.Format|string\.Concat|"
            r"(?:user|textBox|request|input|param|args)\w*"
            r")",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-002",
            name="命令注入漏洞",
            description="进程启动命令由用户输入动态构造，可能导致命令注入",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.INJECTION,
            cwe_ids=["CWE-78"],
            remediation="""
使用白名单验证或参数化执行：
✅ 正确做法：
ProcessStartInfo psi = new ProcessStartInfo
{
    FileName = "/bin/bash",
    Arguments = "-c \"" + EscapeShellArg(userInput) + "\""
};
// 或使用白名单
if (!allowedCommands.Contains(userInput))
    throw new ArgumentException("Invalid command");

❌ 不正确做法：
ProcessStartInfo psi = new ProcessStartInfo
{
    FileName = userInput  // 直接使用用户输入！
};
""",
        )

    def _rule_ldap_injection(self) -> SecurityRule:
        """LDAP 注入 - CWE-90"""
        pattern = re.compile(
            r"(?:"
            r'(?:filter|ldapFilter)\w*\s*=\s*["\'].*?(?:\(&|\(|objectClass|cn=).*?["\']\s*\+|'
            r"(?:DirectorySearcher|DirectoryEntry)\s*\(.*?\+|"
            r'(?:DirectorySearcher|DirectoryEntry).*?(?:filter|Filter|ldapFilter)\s*=\s*["\'].*?["\']\s*\+'
            r")",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-003",
            name="LDAP 注入漏洞",
            description="LDAP 查询由用户输入动态构造，可能导致 LDAP 注入",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INJECTION,
            cwe_ids=["CWE-90"],
            remediation="""
对 LDAP 特殊字符进行转义：
✅ 正确做法：
string escapedInput = LdapEscape(userInput);
string filter = "(&(cn=" + escapedInput + ")(objectClass=user))";

❌ 不正确做法：
string filter = "(&(cn=" + userInput + ")(objectClass=user))";
""",
        )

    def _rule_xpath_injection(self) -> SecurityRule:
        """XPath 注入 - CWE-643"""
        pattern = re.compile(
            r"(?:XPathNavigator|XPathExpression|SelectNodes|SelectSingleNode)"
            r'.*?[\'"].*?[+\s].*?(?:textBox|input|param|args)',
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-004",
            name="XPath 注入漏洞",
            description="XPath 表达式由用户输入动态构造",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INJECTION,
            cwe_ids=["CWE-643"],
            remediation="使用 XPath 参数化查询或对特殊字符进行转义",
        )

    def _rule_os_command_injection(self) -> SecurityRule:
        """OS 命令注入 - CWE-78"""
        pattern = re.compile(
            r"(?:Runtime\.exec|sh|bash|cmd)\s*\(\s*(?:"
            r'["\'].*?[+\s].*?(?:userInput|param|args)|'
            r'\$".*?\{.*?\}")',
            re.IGNORECASE,
        )
        return SecurityRule(
            id="DOTNET-005",
            name="OS 命令注入",
            description="操作系统命令由用户输入构造",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.INJECTION,
            cwe_ids=["CWE-78"],
            remediation="避免直接执行系统命令，使用 API 替代",
        )

    def _rule_format_string(self) -> SecurityRule:
        """格式字符串漏洞 - CWE-134"""
        pattern = re.compile(
            r"(?:string\.Format|Console\.WriteLine|printf)"
            r"\s*\(\s*(?:userInput|input|textBox|param)",
            re.IGNORECASE,
        )
        return SecurityRule(
            id="DOTNET-006",
            name="格式字符串漏洞",
            description="用户输入直接用作格式字符串参数",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INJECTION,
            cwe_ids=["CWE-134"],
            remediation="""
将用户输入作为参数而非格式字符串：
✅ 正确: string.Format("{0}", userInput)
❌ 错误: string.Format(userInput)
""",
        )

    # ==================== 敏感数据泄露规则 ====================

    def _rule_hardcoded_secrets(self) -> SecurityRule:
        """硬编码密钥 - CWE-798"""
        pattern = re.compile(
            r"(?:secret|Secret|SECRET|api_?key|ApiKey|PASSWORD|password|token|Token)"
            r'\s*=\s*["\'](?![\{\$])[a-zA-Z0-9_\-\.\/\+]{16,}["\']',
            re.IGNORECASE,
        )
        return SecurityRule(
            id="DOTNET-007",
            name="硬编码密钥/令牌",
            description="在源码中发现硬编码的密钥、API key 或令牌",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.SENSITIVE_DATA,
            cwe_ids=["CWE-798"],
            remediation="""
将敏感数据移至配置文件或环境变量：
✅ 正确做法：
string apiKey = Environment.GetEnvironmentVariable("API_KEY");
// 或从配置文件读取
var config = new ConfigurationBuilder().AddJsonFile("appsettings.json").Build();
string apiKey = config["ApiKey"];

❌ 不正确做法：
string apiKey = "sk-1234567890abcdef";  // 硬编码！
""",
        )

    def _rule_hardcoded_passwords(self) -> SecurityRule:
        """硬编码密码 - CWE-798"""
        pattern = re.compile(
            r'(?:password|Password|pwd|Pwd)\w*\s*=\s*["\']([^"\']{4,})["\']', re.IGNORECASE
        )
        return SecurityRule(
            id="DOTNET-008",
            name="硬编码密码",
            description="在源码中发现硬编码的密码",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.SENSITIVE_DATA,
            cwe_ids=["CWE-798"],
            remediation="使用安全密钥管理系统（Azure Key Vault、AWS Secrets Manager）",
        )

    def _rule_api_key_exposure(self) -> SecurityRule:
        """API Key 泄露 - CWE-798"""
        pattern = re.compile(
            r"(?:sk_|pk_|api_|AIza|AKIA|ghp_|npm_)[a-zA-Z0-9_\-\.\/\+]{20,}", re.IGNORECASE
        )
        return SecurityRule(
            id="DOTNET-009",
            name="API Key 暴露",
            description="检测到 OpenAI、AWS、GitHub 等常见服务的 API Key",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.SENSITIVE_DATA,
            cwe_ids=["CWE-798"],
            remediation="立即轮换 API Key，使用环境变量存储凭证",
        )

    def _rule_hardcoded_connection_string(self) -> SecurityRule:
        """硬编码数据库连接字符串 - CWE-798"""
        pattern = re.compile(
            r"(?:ConnectionString|connection_string|connString)"
            r'\s*=\s*["\'].*?(?:User\s*Id|Password|password)\s*=[^"\']+["\']',
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-010",
            name="硬编码数据库连接字符串",
            description="连接字符串中包含用户名/密码",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.SENSITIVE_DATA,
            cwe_ids=["CWE-798"],
            remediation="使用 User Secrets（开发）或 Key Vault（生产）",
        )

    def _rule_temp_file_exposure(self) -> SecurityRule:
        """临时文件敏感数据 - CWE-377"""
        pattern = re.compile(
            r"(?:Path\.GetTempPath|TempFolder|\.tmp|\.temp|TempFile)"
            r".*?(?:password|secret|key|token|api)",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-011",
            name="临时文件中存储敏感数据",
            description="敏感数据存储在临时文件中",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.SENSITIVE_DATA,
            cwe_ids=["CWE-377"],
            remediation="使用内存中的 SecureString 或操作系统密钥链存储敏感数据",
        )

    def _rule_log_sensitive_data(self) -> SecurityRule:
        """日志中记录敏感数据 - CWE-532"""
        pattern = re.compile(
            r"(?:Console\.WriteLine|Log\.Info|log\.|Logger\.|Trace\.)"
            r".*?(?:password|secret|api_?key|token|credential)",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-012",
            name="日志中包含敏感数据",
            description="密码、密钥等敏感数据被记录到日志中",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.SENSITIVE_DATA,
            cwe_ids=["CWE-532"],
            remediation="""
在日志前对敏感数据进行掩码：
✅ 正确: logger.Info("Auth successful for user: {0}", MaskPassword(pwd))
❌ 错误: logger.Info("Password: {0}", password)
""",
        )

    # ==================== 加密不当规则 ====================

    def _rule_weak_encryption(self) -> SecurityRule:
        """弱加密算法 - CWE-327"""
        pattern = re.compile(r"(?:DES|MD5|SHA1|RC2|Rijndael)\s*(?:\.Create|\()", re.IGNORECASE)
        return SecurityRule(
            id="DOTNET-013",
            name="使用弱加密算法",
            description="代码使用已被破坏的加密算法（DES、MD5、SHA1）",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INVALID_CRYPTO,
            cwe_ids=["CWE-327"],
            remediation="""
使用现代加密算法：
✅ 正确: Aes.Create()、HMACSHA256、SHA256 等
❌ 错误: DES.Create()、MD5.Create()、SHA1.Create()
""",
        )

    def _rule_hardcoded_crypto_key(self) -> SecurityRule:
        """硬编码加密密钥 - CWE-798"""
        pattern = re.compile(
            r"(?:key|Key|IV|iv)\s*=\s*(?:"
            r"(?:Encoding\.UTF8\.GetBytes|Convert\.FromBase64String)"
            r'\s*\(\s*["\']([a-zA-Z0-9_\-=/\+]{16,})["\']|'
            r"new\s+byte\s*\[\s*\]\s*\{[0-9,\s]{16,}\})",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-014",
            name="硬编码加密密钥",
            description="加密密钥直接硬编码在源码中",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.INVALID_CRYPTO,
            cwe_ids=["CWE-798"],
            remediation="使用密钥管理服务动态获取密钥",
        )

    def _rule_weak_hash(self) -> SecurityRule:
        """弱哈希函数 - CWE-330"""
        pattern = re.compile(r"(?:MD5|SHA1|CRC32)\s*(?:\.Create|\()", re.IGNORECASE)
        return SecurityRule(
            id="DOTNET-015",
            name="使用弱哈希算法",
            description="密码哈希使用了被破坏的算法（MD5、SHA1）",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INVALID_CRYPTO,
            cwe_ids=["CWE-330"],
            remediation="使用 PBKDF2、bcrypt、scrypt 或 Argon2 进行密码哈希",
        )

    def _rule_insecure_random(self) -> SecurityRule:
        """不安全的随机数生成 - CWE-338"""
        pattern = re.compile(r"(?:Random|rand|random)\s*(?:\(\)|\.Next)\s*\(.*?\)", re.IGNORECASE)
        return SecurityRule(
            id="DOTNET-016",
            name="不安全的随机数生成",
            description="使用 Random 类生成敏感数据（密钥、令牌），应使用密码安全的 RNG",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INVALID_CRYPTO,
            cwe_ids=["CWE-338"],
            remediation="""
使用加密安全的随机数生成器：
✅ 正确: RNGCryptoServiceProvider、RandomNumberGenerator
❌ 错误: new Random().Next()
""",
        )

    def _rule_ecb_mode(self) -> SecurityRule:
        """ECB 模式加密 - CWE-327"""
        pattern = re.compile(r"CipherMode\s*\.\s*ECB", re.IGNORECASE)
        return SecurityRule(
            id="DOTNET-017",
            name="使用 ECB 模式加密",
            description="ECB 模式在密码学上不安全，相同明文产生相同密文",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INVALID_CRYPTO,
            cwe_ids=["CWE-327"],
            remediation="使用 CBC、GCM 或 CTR 等更安全的加密模式",
        )

    # ==================== 不安全反序列化规则 ====================

    def _rule_binary_formatter(self) -> SecurityRule:
        """BinaryFormatter 反序列化 - CWE-502"""
        pattern = re.compile(r"BinaryFormatter|DeserializeObject|BinaryDeserialize", re.IGNORECASE)
        return SecurityRule(
            id="DOTNET-018",
            name="使用已弃用的 BinaryFormatter",
            description="BinaryFormatter 在 .NET 5+ 中被禁用，存在远程代码执行风险",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.INSECURE_DESERIALIZE,
            cwe_ids=["CWE-502"],
            remediation="""
使用安全的序列化方式：
✅ 正确: JsonSerializer、XmlSerializer（需验证）、Protobuf
❌ 错误: BinaryFormatter、NetDataContractSerializer
""",
        )

    def _rule_netdatacontract_serializer(self) -> SecurityRule:
        """NetDataContractSerializer 反序列化 - CWE-502"""
        pattern = re.compile(
            r"NetDataContractSerializer|LosFormatter|ObjectStateFormatter", re.IGNORECASE
        )
        return SecurityRule(
            id="DOTNET-019",
            name="使用不安全的序列化器",
            description="NetDataContractSerializer 等类存在 RCE 风险",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.INSECURE_DESERIALIZE,
            cwe_ids=["CWE-502"],
            remediation="使用 JsonSerializer 或其他安全序列化库",
        )

    def _rule_objectstate_formatter(self) -> SecurityRule:
        """ObjectStateFormatter 反序列化 - CWE-502"""
        pattern = re.compile(
            r"ObjectStateFormatter|Deserialize.*?stream", re.IGNORECASE | re.DOTALL
        )
        return SecurityRule(
            id="DOTNET-020",
            name="ObjectStateFormatter 序列化",
            description="ASP.NET ObjectStateFormatter 已被证明不安全",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INSECURE_DESERIALIZE,
            cwe_ids=["CWE-502"],
            remediation="使用现代序列化方案，如 JSON 或 Protocol Buffers",
        )

    def _rule_unsafe_deserialization(self) -> SecurityRule:
        """不安全的反序列化 - CWE-502"""
        pattern = re.compile(
            r"(?:JsonConvert\.DeserializeObject|XDocument\.Parse)"
            r".*?(?:userInput|request\.Body|input|param)",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-021",
            name="不安全的反序列化",
            description="直接反序列化不信任的数据源",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.INSECURE_DESERIALIZE,
            cwe_ids=["CWE-502"],
            remediation="反序列化前进行严格的输入验证和类型检查",
        )

    # ==================== 认证失效规则 ====================

    def _rule_empty_password_check(self) -> SecurityRule:
        """空密码检查 - CWE-287"""
        pattern = re.compile(
            r"(?:string\.IsNullOrEmpty|string\.IsNullOrWhiteSpace)\s*\(\s*password", re.IGNORECASE
        )
        return SecurityRule(
            id="DOTNET-022",
            name="脆弱的密码检查",
            description="使用 IsNullOrEmpty 检查密码可能允许空密码",
            pattern=pattern,
            severity=RuleSeverity.MEDIUM,
            category=RuleCategory.BROKEN_AUTH,
            cwe_ids=["CWE-287"],
            remediation="明确检查最小长度、复杂性要求",
        )

    def _rule_hardcoded_credentials(self) -> SecurityRule:
        """硬编码凭证 - CWE-798"""
        pattern = re.compile(
            r'(?:username|user|login|User)\s*=\s*["\'](?![\{\$\(][a-zA-Z])[a-zA-Z0-9_\-\.@]{2,}["\']'
            r'.*?(?:password|pwd)\s*=\s*["\'][^"\']{4,}["\']',
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-023",
            name="硬编码凭证（用户名+密码）",
            description="用户名和密码同时硬编码在源码中",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.BROKEN_AUTH,
            cwe_ids=["CWE-798"],
            remediation="将凭证移至配置管理系统",
        )

    def _rule_weak_token(self) -> SecurityRule:
        """弱令牌生成 - CWE-330"""
        pattern = re.compile(
            r"(?:token|Token|session|Session)\s*=\s*(?:"
            r"(?:Guid\.)?NewGuid|DateTime\.Now\.Ticks|Random"
            r")",
            re.IGNORECASE,
        )
        return SecurityRule(
            id="DOTNET-024",
            name="弱令牌生成",
            description="使用 Guid 或时间戳生成令牌，缺乏熵",
            pattern=pattern,
            severity=RuleSeverity.MEDIUM,
            category=RuleCategory.BROKEN_AUTH,
            cwe_ids=["CWE-330"],
            remediation="使用加密安全的随机数生成器",
        )

    def _rule_session_fixation(self) -> SecurityRule:
        """会话固定 - CWE-384"""
        pattern = re.compile(
            r"(?:Session|session)\[.*?\]\s*=\s*(?:request|Request)\.QueryString",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-025",
            name="会话固定漏洞",
            description="直接使用用户提供的会话 ID，可导致会话固定攻击",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.BROKEN_AUTH,
            cwe_ids=["CWE-384"],
            remediation="认证成功后重新生成会话 ID",
        )

    # ==================== 访问控制失效规则 ====================

    def _rule_unsafe_reflection(self) -> SecurityRule:
        """不安全的反射 - CWE-470"""
        pattern = re.compile(
            r"(?:"
            r'(?:Type\.GetType|Activator\.CreateInstance|Assembly\.Load)\s*\(\s*(?!["\'"])[a-zA-Z]|'
            r"(?:request|Request|input|param).*?(?:Type\.GetType|Activator\.CreateInstance|Assembly\.Load)"
            r")",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-026",
            name="不安全的反射",
            description="使用用户输入执行反射操作，可能导致任意代码执行",
            pattern=pattern,
            severity=RuleSeverity.CRITICAL,
            category=RuleCategory.BROKEN_AC,
            cwe_ids=["CWE-470"],
            remediation="使用白名单验证反射的目标类和方法",
        )

    def _rule_path_traversal(self) -> SecurityRule:
        """路径遍历 - CWE-22"""
        pattern = re.compile(
            r"(?:"
            r'(?:File\.\w+|StreamReader|FileStream|Directory\.\w+)\s*\(\s*(?!["\'@])[a-zA-Z]|'
            r"(?:request|Request|input|param|QueryString|Form).*?(?:File\.|StreamReader|FileStream|Directory\.)"
            r")",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-027",
            name="目录遍历/路径穿越",
            description="文件路径由用户输入构造，允许访问未授权文件",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.BROKEN_AC,
            cwe_ids=["CWE-22"],
            remediation="""
对路径进行验证和规范化：
✅ 正确：
string basePath = "/var/www/uploads";
string fullPath = Path.GetFullPath(Path.Combine(basePath, userInput));
if (!fullPath.StartsWith(basePath)) throw new Exception("Invalid path");
""",
        )

    def _rule_insecure_direct_object_ref(self) -> SecurityRule:
        """直接对象引用 - CWE-639"""
        pattern = re.compile(
            r"(?:GetUser|GetFile|GetRecord)\s*\(\s*(?:request\[|id|userId|fileId)"
            r".*?(?:userInput|request\.QueryString|Request\.Form)",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-028",
            name="不安全的直接对象引用 (IDOR)",
            description="直接使用用户提供的 ID 访问对象，未进行授权检查",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.BROKEN_AC,
            cwe_ids=["CWE-639"],
            remediation="在访问对象前进行授权检查",
        )

    # ==================== XXE 规则 ====================

    def _rule_xxe_vulnerability(self) -> SecurityRule:
        """XML 外部实体 - CWE-611"""
        pattern = re.compile(
            r"(?:XmlDocument|XDocument|XmlParser|XmlReader)"
            r"|(?:LoadXml|Load|Parse)\s*\(\s*(?:"
            r"request|input|userInput|param|body|data)",
            re.IGNORECASE,
        )
        return SecurityRule(
            id="DOTNET-029",
            name="XML 外部实体 (XXE) 漏洞",
            description="解析不信任的 XML，未禁用外部实体扩展",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.XXE,
            cwe_ids=["CWE-611"],
            remediation="""
禁用 XXE 攻击：
✅ 正确：
XmlDocument doc = new XmlDocument();
doc.XmlResolver = null;  // 禁用外部实体
doc.Load(stream);
""",
        )

    # ==================== 杂项规则 ====================

    def _rule_unvalidated_redirect(self) -> SecurityRule:
        """未验证的重定向 - CWE-601"""
        pattern = re.compile(
            r"(?:Response\.Redirect|Redirect|RedirectPermanent)"
            r"\s*\(\s*(?:url|returnUrl|redirect|userInput|request|input|param)",
            re.IGNORECASE,
        )
        return SecurityRule(
            id="DOTNET-030",
            name="未验证的重定向",
            description="URL 完全由用户输入控制，可导致钓鱼攻击",
            pattern=pattern,
            severity=RuleSeverity.MEDIUM,
            category=RuleCategory.SSRF,
            cwe_ids=["CWE-601"],
            remediation="""
验证重定向目标：
✅ 正确：
if (allowedDomains.Contains(new Uri(userUrl).Host))
    Response.Redirect(userUrl);
""",
        )

    def _rule_unsafe_process_execution(self) -> SecurityRule:
        """不安全的进程执行 - CWE-78"""
        pattern = re.compile(
            r"ProcessStartInfo.*?UseShellExecute\s*=\s*true", re.IGNORECASE | re.DOTALL
        )
        return SecurityRule(
            id="DOTNET-031",
            name="不安全的进程执行",
            description="启用 UseShellExecute，可能导致命令注入",
            pattern=pattern,
            severity=RuleSeverity.HIGH,
            category=RuleCategory.CODE_INJECTION,
            cwe_ids=["CWE-78"],
            remediation="""
禁用 shell 执行：
✅ 正确：
ProcessStartInfo psi = new ProcessStartInfo
{
    UseShellExecute = false,
    FileName = "/usr/bin/program",
    Arguments = "--safe-arg"
};
""",
        )

    def _rule_sql_error_message(self) -> SecurityRule:
        """SQL 错误信息泄露 - CWE-209"""
        pattern = re.compile(
            r"catch\s*\(\s*(?:SqlException|DbUpdateException|Exception)\s*.*?\)\s*"
            r".*?(?:"
            r"(?:Message|StackTrace).*?(?:Response\.|Console\.|return)|"
            r"(?:Response\.|Console\.|return).*?(?:Message|StackTrace)"
            r")",
            re.IGNORECASE | re.DOTALL,
        )
        return SecurityRule(
            id="DOTNET-032",
            name="SQL 异常信息泄露",
            description="向用户返回数据库错误信息，泄露系统信息",
            pattern=pattern,
            severity=RuleSeverity.MEDIUM,
            category=RuleCategory.SENSITIVE_DATA,
            cwe_ids=["CWE-209"],
            remediation="""
隐藏错误详情，仅记录到日志：
✅ 正确：
catch (SqlException ex) {
    logger.Error(ex);
    return "An error occurred";  // 通用消息
}
""",
        )

    def check(self, decompiled_code: str) -> List[SecurityFinding]:
        """
        检查反编译后的代码

        Args:
            decompiled_code: 反编译后的 C# 代码

        Returns:
            List[SecurityFinding]: 发现的安全问题列表
        """
        findings: List[SecurityFinding] = []

        for rule_id, rule in self._rules.items():
            matches = rule.match(decompiled_code)
            for line_num, line_content, match_text in matches:
                finding = SecurityFinding(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    category=rule.category,
                    line_number=line_num,
                    line_content=line_content,
                    match_text=match_text,
                    message=rule.description,
                    remediation=rule.remediation,
                    cwe_ids=rule.cwe_ids,
                )
                findings.append(finding)

        # 按严重性排序
        findings.sort(key=lambda f: f.severity.value, reverse=True)
        return findings

    def check_by_category(
        self, decompiled_code: str, category: RuleCategory
    ) -> List[SecurityFinding]:
        """按分类检查"""
        findings = self.check(decompiled_code)
        return [f for f in findings if f.category == category]

    def check_by_severity(
        self, decompiled_code: str, severity: RuleSeverity
    ) -> List[SecurityFinding]:
        """按严重性检查"""
        findings = self.check(decompiled_code)
        return [f for f in findings if f.severity == severity]

    def get_rule(self, rule_id: str) -> Optional[SecurityRule]:
        """获取指定规则"""
        return self._rules.get(rule_id)

    def list_rules(self) -> Dict[str, SecurityRule]:
        """列出所有规则"""
        return self._rules.copy()

    def get_rules_count(self) -> int:
        """获取规则总数"""
        return len(self._rules)
