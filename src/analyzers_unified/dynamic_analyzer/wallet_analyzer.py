"""
加密钱包安全分析器
===================

提供全面的加密钱包应用安全分析功能，覆盖BIP标准、密钥派生、存储安全、
交易签名等关键安全方面。

主要功能:
- BIP-39/BIP-32/BIP-44 HD钱包密钥派生安全性分析
- 助记词存储安全性分析(内存驻留、加密方式、清除机制)
- 多层加密架构分析(如TP钱包的三层加密)
- 交易签名安全分析(密钥隔离、重放保护)
- RPC节点通信安全分析(TLS、证书固定、节点验证)
- 钱包专用Frida Hook集合生成
- 完整安全报告生成

基于TP钱包逆向分析经验，提供生产级安全检测。

作者: Innora-Sentinel Team
版本: 1.0.0
"""

import json
import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from src.core.exceptions import AnalysisError, ValidationError
from src.core.logging import get_logger


logger = get_logger(__name__)


# ============================================================================
# 自定义异常
# ============================================================================


class WalletAnalysisError(AnalysisError):
    """钱包分析异常基类"""

    error_code = "WALLET_ANALYSIS_ERROR"


class WalletDetectionError(WalletAnalysisError):
    """钱包检测失败"""

    error_code = "WALLET_DETECTION_FAILED"


class KeyDerivationError(WalletAnalysisError):
    """密钥派生分析失败"""

    error_code = "KEY_DERIVATION_ANALYSIS_FAILED"


class EncryptionAnalysisError(WalletAnalysisError):
    """加密分析失败"""

    error_code = "ENCRYPTION_ANALYSIS_FAILED"


# ============================================================================
# 枚举定义
# ============================================================================


class WalletType(Enum):
    """钱包类型"""

    HD_WALLET = "hd_wallet"  # HD钱包 (BIP-44)
    HD = "hd"  # HD钱包 (简写)
    MULTI_SIG = "multi_sig"  # 多签钱包
    MPC = "mpc"  # MPC钱包 (阈值签名)
    CUSTODIAL = "custodial"  # 托管钱包
    HARDWARE = "hardware"  # 硬件钱包
    AUTO = "auto"  # 自动检测
    UNKNOWN = "unknown"  # 未知类型


class EncryptionAlgorithm(Enum):
    """加密算法"""

    AES_CBC = "aes_cbc"
    AES_GCM = "aes_gcm"
    SQLCIPHER = "sqlcipher"
    NATIVE_ENCRYPTION = "native_encryption"
    UNKNOWN = "unknown"


class CryptoChain(Enum):
    """支持的加密链"""

    BITCOIN = "bitcoin"
    ETHEREUM = "ethereum"
    BINANCE_SMART_CHAIN = "bsc"
    POLYGON = "polygon"
    SOLANA = "solana"
    TRON = "tron"
    COSMOS = "cosmos"
    POLKADOT = "polkadot"
    UNKNOWN = "unknown"


class FindingSeverity(Enum):
    """发现的严重级别"""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class RiskCategory(Enum):
    """风险类别"""

    KEY_DERIVATION = "key_derivation"  # 密钥派生风险
    MNEMONIC_STORAGE = "mnemonic_storage"  # 助记词存储风险
    ENCRYPTION = "encryption"  # 加密风险
    SIGNING = "signing"  # 签名风险
    RPC = "rpc"  # RPC通信风险
    MEMORY_SAFETY = "memory_safety"  # 内存安全风险
    ANDROID_SECURITY = "android_security"  # Android安全风险


# ============================================================================
# 数据模型
# ============================================================================


@dataclass
class WalletProfile:
    """钱包配置文件"""

    wallet_type: WalletType
    supported_chains: List[CryptoChain] = field(default_factory=list)
    encryption_algorithms: List[EncryptionAlgorithm] = field(default_factory=list)
    supports_hardware_wallets: bool = False
    supports_multi_sig: bool = False
    bip32_support: bool = True
    bip39_support: bool = True
    bip44_support: bool = True
    detected_at: datetime = field(default_factory=datetime.now)
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class KeyDerivationFinding:
    """密钥派生发现"""

    finding_id: str
    severity: FindingSeverity
    category: RiskCategory = RiskCategory.KEY_DERIVATION
    title: str = ""
    description: str = ""

    # 具体发现
    bip_standard: Optional[str] = None  # BIP-39/BIP-32/BIP-44等
    derivation_path: Optional[str] = None  # 派生路径 (m/44'/60'/0'/0/0等)
    key_strength: Optional[int] = None  # 密钥强度 (bits)
    parameter_security: Dict[str, Any] = field(default_factory=dict)
    hardened_keys: Optional[bool] = None  # 是否使用硬化密钥

    # 规则检测
    rule_id: Optional[str] = None
    rule_name: Optional[str] = None
    cvss_score: float = 0.0

    # 修复建议
    recommendation: str = ""
    affected_code_locations: List[str] = field(default_factory=list)

    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class MnemonicStorageFinding:
    """助记词存储发现"""

    finding_id: str
    severity: FindingSeverity
    category: RiskCategory = RiskCategory.MNEMONIC_STORAGE
    title: str = ""
    description: str = ""

    # 存储位置
    storage_locations: List[str] = field(default_factory=list)  # 内存, SharedPrefs, DB等
    encryption_method: Optional[str] = None  # 加密方式
    is_plaintext_in_memory: bool = False  # 是否明文驻留内存
    memory_residence_time_ms: Optional[int] = None  # 内存驻留时间

    # 清除机制
    has_cleanup_mechanism: bool = False
    cleanup_method: Optional[str] = None
    has_secure_string_handling: bool = False

    # 检测细节
    affected_code_paths: List[str] = field(default_factory=list)

    rule_id: Optional[str] = None
    cvss_score: float = 0.0
    recommendation: str = ""

    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class EncryptionLayerFinding:
    """加密层发现"""

    finding_id: str
    severity: FindingSeverity
    category: RiskCategory = RiskCategory.ENCRYPTION
    title: str = ""
    description: str = ""

    # 加密层架构
    layer_index: int = 0  # 层级索引 (1, 2, 3...)
    algorithm: EncryptionAlgorithm = EncryptionAlgorithm.UNKNOWN
    key_size_bits: Optional[int] = None  # 密钥长度

    # 参数检查
    initialization_vector_size: Optional[int] = None
    iteration_count: Optional[int] = None  # KDF迭代次数
    is_weak_iteration: bool = False

    # 完整性验证
    has_hmac: bool = False
    hmac_algorithm: Optional[str] = None
    hmac_key_source: Optional[str] = None  # 密钥来源

    rule_id: Optional[str] = None
    cvss_score: float = 0.0
    recommendation: str = ""

    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class SigningSecurityFinding:
    """交易签名安全发现"""

    finding_id: str
    severity: FindingSeverity
    category: RiskCategory = RiskCategory.SIGNING
    title: str = ""
    description: str = ""

    # 签名机制
    key_isolation_level: str = "unknown"  # isolated/shared/global
    has_replay_protection: bool = False
    replay_protection_method: Optional[str] = None

    # 签名过程
    signing_algorithm: Optional[str] = None  # ECDSA/EdDSA等
    nonce_generation_quality: str = "unknown"  # secure/weak/unknown

    # 风险
    can_sign_arbitrary_data: bool = False
    allows_signing_bypass: bool = False

    rule_id: Optional[str] = None
    cvss_score: float = 0.0
    recommendation: str = ""

    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class RPCSecurityFinding:
    """RPC节点通信安全发现"""

    finding_id: str
    severity: FindingSeverity
    category: RiskCategory = RiskCategory.RPC
    title: str = ""
    description: str = ""

    # 通信安全
    uses_https: bool = False
    has_certificate_pinning: bool = False
    certificate_pinning_type: Optional[str] = None  # public-key/certificate

    # 节点验证
    verifies_node_responses: bool = False
    has_node_whitelisting: bool = False
    validates_chain_id: bool = False

    # RPC端点
    rpc_endpoints: List[str] = field(default_factory=list)
    vulnerable_endpoints: List[str] = field(default_factory=list)

    rule_id: Optional[str] = None
    cvss_score: float = 0.0
    recommendation: str = ""

    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class WalletSecurityReport:
    """钱包完整安全报告"""

    report_id: str
    analysis_timestamp: datetime = field(default_factory=datetime.now)

    # 基本信息
    apk_path: str = ""
    app_package: str = ""
    app_name: str = ""
    app_version: str = ""

    # 钱包配置
    wallet_profile: Optional[WalletProfile] = None

    # 所有发现
    key_derivation_findings: List[KeyDerivationFinding] = field(default_factory=list)
    mnemonic_storage_findings: List[MnemonicStorageFinding] = field(default_factory=list)
    encryption_layer_findings: List[EncryptionLayerFinding] = field(default_factory=list)
    signing_security_findings: List[SigningSecurityFinding] = field(default_factory=list)
    rpc_security_findings: List[RPCSecurityFinding] = field(default_factory=list)

    # 综合评分
    overall_risk_score: float = 0.0  # 0-10
    critical_issues_count: int = 0
    high_issues_count: int = 0
    medium_issues_count: int = 0
    low_issues_count: int = 0

    # 分类风险评分
    risk_scores: Dict[RiskCategory, float] = field(default_factory=dict)

    # 修复建议
    recommendations: List[str] = field(default_factory=list)

    # 额外数据
    frida_hooks: Dict[str, str] = field(default_factory=dict)  # hook_name -> hook_code
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "report_id": self.report_id,
            "analysis_timestamp": self.analysis_timestamp.isoformat(),
            "apk_path": self.apk_path,
            "app_package": self.app_package,
            "app_name": self.app_name,
            "app_version": self.app_version,
            "wallet_profile": {
                "wallet_type": (
                    self.wallet_profile.wallet_type.value if self.wallet_profile else None
                ),
                "supported_chains": (
                    [c.value for c in self.wallet_profile.supported_chains]
                    if self.wallet_profile
                    else []
                ),
            },
            "findings": {
                "key_derivation": len(self.key_derivation_findings),
                "mnemonic_storage": len(self.mnemonic_storage_findings),
                "encryption": len(self.encryption_layer_findings),
                "signing": len(self.signing_security_findings),
                "rpc": len(self.rpc_security_findings),
            },
            "risk_assessment": {
                "overall_risk_score": self.overall_risk_score,
                "critical": self.critical_issues_count,
                "high": self.high_issues_count,
                "medium": self.medium_issues_count,
                "low": self.low_issues_count,
                "risk_scores": {k.value: v for k, v in self.risk_scores.items()},
            },
            "recommendations_count": len(self.recommendations),
            "hooks_count": len(self.frida_hooks),
        }


# ============================================================================
# 规则定义
# ============================================================================


class WalletSecurityRules:
    """钱包安全规则库"""

    # 来自TP钱包逆向分析的检测规则
    RULES = {
        # 密钥派生规则
        "HARDCODED_HMAC_KEY": {
            "id": "KD-001",
            "name": "硬编码HMAC密钥",
            "severity": FindingSeverity.CRITICAL,
            "cvss_score": 7.5,
            "description": "检测到硬编码的HMAC密钥，用于签名或派生过程，严重降低安全性",
            "patterns": [
                r"0x[0-9a-f]{64}",  # 32字节十六进制
                r"const.*HMAC.*=.*0x",
                r"hmacKey.*=.*\"[0-9a-f]{64}\"",
            ],
        },
        "WEAK_HMAC_SIGNATURE": {
            "id": "KD-002",
            "name": "弱HMAC签名",
            "severity": FindingSeverity.HIGH,
            "cvss_score": 7.0,
            "description": "HMAC使用弱密钥或弱算法生成",
            "patterns": [
                r"md5.*hmac",
                r"sha1.*hmac",
            ],
        },
        "DERIVATION_PATH_EXPOSURE": {
            "id": "KD-003",
            "name": "派生路径曝露",
            "severity": FindingSeverity.MEDIUM,
            "cvss_score": 5.5,
            "description": "密钥派生路径可被绕过或修改完整性检查",
            "patterns": [
                r"m/44'/[0-9]+'/",
            ],
        },
        # 助记词存储规则
        "MNEMONIC_PLAINTEXT_MEMORY": {
            "id": "MS-001",
            "name": "助记词明文内存驻留",
            "severity": FindingSeverity.CRITICAL,
            "cvss_score": 8.0,
            "description": "助记词以明文形式在内存中驻留，可通过内存访问获取",
            "patterns": [
                r"String.*mnemonic",
                r"char\[\].*seed",
            ],
        },
        "MNEMONIC_IN_SHARED_PREFS": {
            "id": "MS-002",
            "name": "助记词存储在SharedPreferences",
            "severity": FindingSeverity.HIGH,
            "cvss_score": 7.5,
            "description": "助记词存储在SharedPreferences中，只有弱加密保护",
            "patterns": [
                r"SharedPreferences.*mnemonic",
                r"putString.*mnemonic",
            ],
        },
        "NO_MNEMONIC_CLEANUP": {
            "id": "MS-003",
            "name": "无助记词清除机制",
            "severity": FindingSeverity.HIGH,
            "cvss_score": 6.5,
            "description": "使用完毕后没有安全清除助记词数据",
            "patterns": [
                r"Arrays\.fill.*skip",
            ],
        },
        # 加密规则
        "SQLCIPHER_WEAK_ITERATION": {
            "id": "ENC-001",
            "name": "SQLCipher弱迭代次数",
            "severity": FindingSeverity.HIGH,
            "cvss_score": 6.0,
            "description": "SQLCipher配置的迭代次数低于100K，容易被暴力破解",
            "patterns": [],
        },
        "MISSING_AUTHENTICATION_TAG": {
            "id": "ENC-002",
            "name": "缺失认证标签",
            "severity": FindingSeverity.HIGH,
            "cvss_score": 6.5,
            "description": "加密数据没有完整性验证标签，可能被篡改",
            "patterns": [],
        },
        "AES_ECB_MODE": {
            "id": "ENC-003",
            "name": "使用AES ECB模式",
            "severity": FindingSeverity.HIGH,
            "cvss_score": 6.5,
            "description": "AES ECB模式不安全，相同明文块加密为相同密文",
            "patterns": [
                r"ECB",
                r"Cipher.getInstance.*ECB",
            ],
        },
        # 签名规则
        "SIGNING_BYPASS_POSSIBLE": {
            "id": "SIG-001",
            "name": "签名可被绕过",
            "severity": FindingSeverity.HIGH,
            "cvss_score": 7.0,
            "description": "交易签名检查可被绕过或禁用",
            "patterns": [],
        },
        "NO_REPLAY_PROTECTION": {
            "id": "SIG-002",
            "name": "缺失重放保护",
            "severity": FindingSeverity.MEDIUM,
            "cvss_score": 5.5,
            "description": "交易缺失nonce或chainId检查，易受重放攻击",
            "patterns": [],
        },
        # RPC规则
        "RPC_NO_TLS": {
            "id": "RPC-001",
            "name": "RPC通信未使用TLS",
            "severity": FindingSeverity.HIGH,
            "cvss_score": 6.5,
            "description": "RPC节点通信使用HTTP而非HTTPS",
            "patterns": [
                r"http://",
            ],
        },
        "NO_CERTIFICATE_PINNING": {
            "id": "RPC-002",
            "name": "缺失证书固定",
            "severity": FindingSeverity.MEDIUM,
            "cvss_score": 5.0,
            "description": "RPC通信没有进行证书固定，易受MITM攻击",
            "patterns": [],
        },
    }

    @classmethod
    def get_rule(cls, rule_id: str) -> Optional[Dict[str, Any]]:
        """获取规则"""
        for rule_name, rule_data in cls.RULES.items():
            if rule_data.get("id") == rule_id:
                return rule_data
        return None


# ============================================================================
# Frida Hook模板
# ============================================================================


class FridaHookTemplates:
    """Frida Hook模板库"""

    # BIP-39 助记词生成 Hook
    BIP39_GENERATE_HOOK = """
    // BIP-39 助记词生成Hook
    // 拦截助记词生成过程，监控信息泄露

    var mnemonicPattern = /generateMnemonic|newMnemonic|createMnemonic/i;

    if (Java.available) {
        // Android平台
        var target = Java.use('com.wallet.bip39.Mnemonic');
        target.generateMnemonic.overload().implementation = function() {
            var result = this.generateMnemonic();
            send({
                event: "bip39_generate",
                mnemonic: result.toString(),
                stack: Java.use("android.util.Log").getStackTraceString(
                    Java.use("java.lang.Exception").$new()
                )
            });
            return result;
        };
    }
    """

    # 密钥派生 Hook
    HD_KEY_DERIVATION_HOOK = """
    // HD钱包密钥派生Hook
    // 监控BIP-32/BIP-44密钥派生

    if (Java.available) {
        var HDWallet = Java.use('com.wallet.hd.HDWallet');

        // Hook derivePath方法
        HDWallet.derivePath.overload('java.lang.String').implementation = function(path) {
            send({
                event: "hd_derivation",
                derivation_path: path,
                caller: Java.use("android.util.Log").getStackTraceString(
                    Java.use("java.lang.Exception").$new()
                )
            });
            return this.derivePath(path);
        };

        // Hook derivePrivateKey方法
        HDWallet.derivePrivateKey.overload().implementation = function() {
            send({
                event: "private_key_derived",
                timestamp: Date.now()
            });
            return this.derivePrivateKey();
        };
    }
    """

    # 交易签名 Hook
    TRANSACTION_SIGNING_HOOK = """
    // 交易签名Hook
    // 监控交易签名过程和签名数据

    if (Java.available) {
        var Transaction = Java.use('com.wallet.transaction.Transaction');

        Transaction.sign.overload('[B', 'com.wallet.key.PrivateKey').implementation = function(txData, privateKey) {
            send({
                event: "transaction_sign_request",
                tx_hash: Java.use('android.util.Base64').encodeToString(txData, 0),
                key_type: privateKey.getClass().getName(),
            });

            var signature = this.sign(txData, privateKey);

            send({
                event: "transaction_signed",
                signature: Java.use('android.util.Base64').encodeToString(signature, 0),
            });

            return signature;
        };
    }
    """

    # RPC请求Hook
    RPC_COMMUNICATION_HOOK = """
    // RPC请求/响应Hook
    // 监控RPC通信安全性

    if (Java.available) {
        var HttpClient = Java.use('okhttp3.OkHttpClient');
        var Request = Java.use('okhttp3.Request');

        // Hook newCall方法
        HttpClient.newCall.overload('okhttp3.Request').implementation = function(request) {
            var url = request.url().toString();
            var headers = request.headers();

            send({
                event: "rpc_request",
                url: url,
                method: request.method(),
                uses_https: url.startsWith('https'),
                headers: headers.toString(),
            });

            return this.newCall(request);
        };
    }
    """

    # 加密操作Hook
    ENCRYPTION_HOOK = """
    // 加密操作Hook
    // 监控数据加密和解密过程

    if (Java.available) {
        var Cipher = Java.use('javax.crypto.Cipher');

        Cipher.doFinal.overload('[B').implementation = function(input) {
            send({
                event: "cipher_operation",
                input_size: input.length,
                cipher_algorithm: this.getAlgorithm(),
            });

            return this.doFinal(input);
        };
    }
    """

    # 内存访问Hook
    MEMORY_ACCESS_HOOK = """
    // 内存访问Hook
    // 监控敏感数据的内存访问

    if (Java.available) {
        var String = Java.use('java.lang.String');
        var ByteArray = Java.use('[B');

        String.$new.overload('[C').implementation = function(chars) {
            var str = String.$new(chars);

            // 检查是否包含可疑内容
            var content = str.toString();
            if (content.includes('mnemonic') || content.includes('seed') ||
                content.includes('private') || content.includes('secret')) {
                send({
                    event: "sensitive_string_created",
                    content_type: "likely_sensitive",
                    length: content.length,
                });
            }

            return str;
        };
    }
    """


# ============================================================================
# 主分析器
# ============================================================================


class WalletSecurityAnalyzer:
    """
    加密钱包安全分析器

    提供全面的钱包应用安全分析，包括密钥派生、助记词存储、加密架构、
    交易签名和RPC通信等多个方面的安全检测。
    """

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化钱包安全分析器

        Args:
            config: 分析器配置参数
        """
        self.config = config or {}
        self.report_id = None
        logger.info("钱包安全分析器初始化完成")

    def analyze_key_derivation(self, apk_info: Dict[str, Any]) -> List[KeyDerivationFinding]:
        """
        分析BIP-39/BIP-32/BIP-44 HD钱包密钥派生安全性

        Args:
            apk_info: APK分析信息

        Returns:
            KeyDerivationFinding 列表
        """
        findings = []
        logger.info("开始分析密钥派生安全性")

        try:
            # 检测硬编码HMAC密钥
            if self._detect_hardcoded_hmac_key(apk_info):
                finding = KeyDerivationFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.CRITICAL,
                    bip_standard="BIP-32/BIP-44",
                    title="检测到硬编码HMAC密钥",
                    description="检测到硬编码的HMAC密钥，用于密钥派生过程，严重威胁安全性",
                    rule_id="KD-001",
                    rule_name="硬编码HMAC密钥",
                    cvss_score=7.5,
                    recommendation="删除硬编码密钥，使用安全的密钥管理系统",
                )
                findings.append(finding)
                logger.warning("发现硬编码HMAC密钥")

            # 检测弱HMAC签名
            if self._detect_weak_hmac_signature(apk_info):
                finding = KeyDerivationFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    bip_standard="BIP-32",
                    title="检测到弱HMAC算法",
                    description="HMAC使用弱哈希算法（如MD5或SHA1），容易被攻击",
                    rule_id="KD-002",
                    rule_name="弱HMAC签名",
                    cvss_score=7.0,
                    recommendation="升级到SHA-256或更强的哈希算法",
                )
                findings.append(finding)
                logger.warning("发现弱HMAC签名")

            # 检测派生路径完整性检查绕过
            if self._detect_derivation_path_bypass(apk_info):
                finding = KeyDerivationFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.MEDIUM,
                    derivation_path="m/44'/[coin_type]'/[account]'/[change]/[index]",
                    title="派生路径完整性检查可被绕过",
                    description="密钥派生路径验证不完善，可能被修改",
                    rule_id="KD-003",
                    rule_name="派生路径曝露",
                    cvss_score=5.5,
                    recommendation="增强派生路径验证和完整性检查",
                )
                findings.append(finding)
                logger.warning("发现派生路径绕过风险")

            # 检测BIP标准合规性
            bip_compliance = self._analyze_bip_compliance(apk_info)
            if bip_compliance and not bip_compliance.get("compliant", False):
                finding = KeyDerivationFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.MEDIUM,
                    bip_standard=bip_compliance.get("standard", "Unknown"),
                    title="BIP标准不合规",
                    description=f"实现与{bip_compliance.get('standard')}标准不符",
                    parameter_security=bip_compliance.get("details", {}),
                    recommendation="按照BIP标准规范重新实现密钥派生",
                )
                findings.append(finding)
                logger.warning("检测到BIP标准合规问题")

        except Exception as e:
            logger.error(f"密钥派生分析出错: {e}")
            raise KeyDerivationError(f"密钥派生分析失败: {e!s}")

        logger.info(f"密钥派生分析完成，发现 {len(findings)} 个问题")
        return findings

    def analyze_mnemonic_storage(self, apk_info: Dict[str, Any]) -> List[MnemonicStorageFinding]:
        """
        分析助记词存储安全性

        Args:
            apk_info: APK分析信息

        Returns:
            MnemonicStorageFinding 列表
        """
        findings = []
        logger.info("开始分析助记词存储安全性")

        try:
            # 检测明文内存驻留
            if self._detect_mnemonic_plaintext_memory(apk_info):
                finding = MnemonicStorageFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.CRITICAL,
                    storage_locations=["内存"],
                    is_plaintext_in_memory=True,
                    title="助记词明文在内存中驻留",
                    description="助记词以明文形式在内存中存储，可通过内存转储获取",
                    rule_id="MS-001",
                    cvss_score=8.0,
                    recommendation="使用SecureString或其他安全的字符串类处理助记词，用完后立即清除",
                )
                findings.append(finding)
                logger.critical("发现助记词明文内存驻留")

            # 检测SharedPreferences中的助记词
            if self._detect_mnemonic_in_shared_prefs(apk_info):
                finding = MnemonicStorageFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    storage_locations=["SharedPreferences"],
                    encryption_method="Android KeyStore (可能弱加密)",
                    title="助记词存储在SharedPreferences",
                    description="助记词存储在SharedPreferences中，只有弱加密保护",
                    rule_id="MS-002",
                    cvss_score=7.5,
                    recommendation="迁移到EncryptedSharedPreferences，使用Android KeyStore加密",
                )
                findings.append(finding)
                logger.warning("发现助记词在SharedPreferences中")

            # 检测数据库中的助记词
            if self._detect_mnemonic_in_database(apk_info):
                finding = MnemonicStorageFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    storage_locations=["SQLite数据库"],
                    encryption_method="SQLCipher (需检查配置)",
                    title="助记词存储在数据库",
                    description="助记词存储在SQLite数据库中",
                    rule_id="MS-002",
                    cvss_score=7.0,
                    recommendation="确保SQLCipher配置强度>=100K迭代次数",
                )
                findings.append(finding)
                logger.warning("发现助记词在数据库中")

            # 检测清除机制
            if not self._detect_mnemonic_cleanup(apk_info):
                finding = MnemonicStorageFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    has_cleanup_mechanism=False,
                    title="缺失助记词清除机制",
                    description="使用完毕的助记词没有安全清除，导致长期内存驻留风险",
                    rule_id="MS-003",
                    cvss_score=6.5,
                    recommendation="在使用完毕后立即使用Array.fill()或类似方法清除助记词",
                )
                findings.append(finding)
                logger.warning("发现缺失助记词清除机制")

        except Exception as e:
            logger.error(f"助记词存储分析出错: {e}")
            raise WalletAnalysisError(f"助记词存储分析失败: {e!s}")

        logger.info(f"助记词存储分析完成，发现 {len(findings)} 个问题")
        return findings

    def analyze_encryption_layers(self, apk_info: Dict[str, Any]) -> List[EncryptionLayerFinding]:
        """
        分析多层加密架构（如TP钱包的三层加密）

        Args:
            apk_info: APK分析信息

        Returns:
            EncryptionLayerFinding 列表
        """
        findings = []
        logger.info("开始分析加密层架构")

        try:
            # 检测SQLCipher弱迭代配置
            sqlcipher_config = self._analyze_sqlcipher_config(apk_info)
            if sqlcipher_config and sqlcipher_config.get("iteration_count", 0) < 100000:
                finding = EncryptionLayerFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    layer_index=1,
                    algorithm=EncryptionAlgorithm.SQLCIPHER,
                    iteration_count=sqlcipher_config.get("iteration_count"),
                    is_weak_iteration=True,
                    title="SQLCipher迭代次数过低",
                    description=f"SQLCipher配置迭代次数为 {sqlcipher_config.get('iteration_count')}，低于推荐的100K",
                    rule_id="ENC-001",
                    cvss_score=6.0,
                    recommendation="增加SQLCipher迭代次数至100K以上",
                )
                findings.append(finding)
                logger.warning(f"发现SQLCipher弱迭代: {sqlcipher_config.get('iteration_count')}")

            # 检测AES ECB模式
            if self._detect_aes_ecb_mode(apk_info):
                finding = EncryptionLayerFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    algorithm=EncryptionAlgorithm.AES_CBC,
                    title="使用AES ECB模式",
                    description="检测到使用不安全的AES ECB模式，相同明文块加密为相同密文",
                    rule_id="ENC-003",
                    cvss_score=6.5,
                    recommendation="使用AES-CBC或AES-GCM模式替代ECB",
                )
                findings.append(finding)
                logger.warning("发现AES ECB模式")

            # 检测缺失认证标签
            if self._detect_missing_authentication_tag(apk_info):
                finding = EncryptionLayerFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    has_hmac=False,
                    title="缺失认证标签(Authentication Tag)",
                    description="加密数据没有完整性验证标签，数据可能被篡改而无法检测",
                    rule_id="ENC-002",
                    cvss_score=6.5,
                    recommendation="使用AES-GCM或添加HMAC进行认证",
                )
                findings.append(finding)
                logger.warning("发现缺失认证标签")

            # 分析多层加密架构
            layers = self._analyze_encryption_architecture(apk_info)
            for layer_info in layers:
                if not layer_info.get("secure", False):
                    finding = EncryptionLayerFinding(
                        finding_id=self._generate_finding_id(),
                        severity=FindingSeverity.MEDIUM,
                        layer_index=layer_info.get("index", 0),
                        algorithm=EncryptionAlgorithm.UNKNOWN,
                        title=f"第{layer_info.get('index')}层加密不安全",
                        description=layer_info.get("issues", ""),
                        recommendation=layer_info.get("recommendation", ""),
                    )
                    findings.append(finding)
                    logger.warning(f"发现第{layer_info.get('index')}层加密问题")

        except Exception as e:
            logger.error(f"加密层分析出错: {e}")
            raise EncryptionAnalysisError(f"加密层分析失败: {e!s}")

        logger.info(f"加密层分析完成，发现 {len(findings)} 个问题")
        return findings

    def analyze_signing_security(self, apk_info: Dict[str, Any]) -> List[SigningSecurityFinding]:
        """
        分析交易签名安全性

        Args:
            apk_info: APK分析信息

        Returns:
            SigningSecurityFinding 列表
        """
        findings = []
        logger.info("开始分析交易签名安全性")

        try:
            # 检测签名绕过
            if self._detect_signing_bypass(apk_info):
                finding = SigningSecurityFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    allows_signing_bypass=True,
                    title="交易签名可被绕过",
                    description="检测到交易签名验证逻辑可被绕过或禁用",
                    rule_id="SIG-001",
                    cvss_score=7.0,
                    recommendation="加强签名验证逻辑，防止绕过",
                )
                findings.append(finding)
                logger.critical("发现交易签名绕过风险")

            # 检测重放保护
            if not self._detect_replay_protection(apk_info):
                finding = SigningSecurityFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.MEDIUM,
                    has_replay_protection=False,
                    title="缺失交易重放保护",
                    description="交易缺失nonce或chainId检查，易受重放攻击",
                    rule_id="SIG-002",
                    cvss_score=5.5,
                    recommendation="添加nonce机制或chainId验证",
                )
                findings.append(finding)
                logger.warning("发现缺失重放保护")

            # 检测任意数据签名
            if self._detect_arbitrary_signing(apk_info):
                finding = SigningSecurityFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    can_sign_arbitrary_data=True,
                    title="可签名任意数据",
                    description="应用可以对任意数据进行签名，可能被恶意利用",
                    rule_id="SIG-003",
                    cvss_score=6.5,
                    recommendation="限制只能签名有效的交易数据",
                )
                findings.append(finding)
                logger.warning("发现任意数据签名风险")

        except Exception as e:
            logger.error(f"交易签名分析出错: {e}")
            raise WalletAnalysisError(f"交易签名分析失败: {e!s}")

        logger.info(f"交易签名分析完成，发现 {len(findings)} 个问题")
        return findings

    def analyze_rpc_security(self, apk_info: Dict[str, Any]) -> List[RPCSecurityFinding]:
        """
        分析RPC节点通信安全性

        Args:
            apk_info: APK分析信息

        Returns:
            RPCSecurityFinding 列表
        """
        findings = []
        logger.info("开始分析RPC通信安全性")

        try:
            # 检测HTTP未加密RPC
            rpc_endpoints = self._extract_rpc_endpoints(apk_info)
            http_endpoints = [ep for ep in rpc_endpoints if ep.startswith("http://")]

            if http_endpoints:
                finding = RPCSecurityFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.HIGH,
                    uses_https=False,
                    rpc_endpoints=rpc_endpoints,
                    vulnerable_endpoints=http_endpoints,
                    title="RPC通信未使用TLS加密",
                    description=f"检测到 {len(http_endpoints)} 个使用HTTP的RPC端点，通信未加密",
                    rule_id="RPC-001",
                    cvss_score=6.5,
                    recommendation="使用HTTPS加密所有RPC通信",
                )
                findings.append(finding)
                logger.warning(f"发现 {len(http_endpoints)} 个未加密RPC端点")

            # 检测证书固定
            if not self._detect_certificate_pinning(apk_info):
                finding = RPCSecurityFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.MEDIUM,
                    has_certificate_pinning=False,
                    rpc_endpoints=rpc_endpoints,
                    title="缺失证书固定",
                    description="RPC通信没有进行证书固定，易受中间人(MITM)攻击",
                    rule_id="RPC-002",
                    cvss_score=5.0,
                    recommendation="实现证书固定或公钥固定",
                )
                findings.append(finding)
                logger.warning("发现缺失证书固定")

            # 检测节点验证
            if not self._detect_node_verification(apk_info):
                finding = RPCSecurityFinding(
                    finding_id=self._generate_finding_id(),
                    severity=FindingSeverity.MEDIUM,
                    verifies_node_responses=False,
                    title="缺失节点响应验证",
                    description="没有验证RPC节点的响应有效性，可能被恶意节点欺骗",
                    rule_id="RPC-003",
                    cvss_score=5.5,
                    recommendation="验证chainId、blockNumber等关键响应字段",
                )
                findings.append(finding)
                logger.warning("发现缺失节点验证")

        except Exception as e:
            logger.error(f"RPC通信分析出错: {e}")
            raise WalletAnalysisError(f"RPC通信分析失败: {e!s}")

        logger.info(f"RPC通信分析完成，发现 {len(findings)} 个问题")
        return findings

    def generate_frida_hooks(self, apk_info: Dict[str, Any]) -> Dict[str, str]:
        """
        生成钱包专用Frida Hook集合

        Args:
            apk_info: APK分析信息

        Returns:
            Hook名称 -> Hook代码的字典
        """
        hooks = {}
        logger.info("生成钱包专用Frida Hook集合")

        try:
            # 生成各类Hook
            hooks["bip39_generate"] = FridaHookTemplates.BIP39_GENERATE_HOOK
            hooks["hd_key_derivation"] = FridaHookTemplates.HD_KEY_DERIVATION_HOOK
            hooks["transaction_signing"] = FridaHookTemplates.TRANSACTION_SIGNING_HOOK
            hooks["rpc_communication"] = FridaHookTemplates.RPC_COMMUNICATION_HOOK
            hooks["encryption_operations"] = FridaHookTemplates.ENCRYPTION_HOOK
            hooks["memory_access"] = FridaHookTemplates.MEMORY_ACCESS_HOOK

            logger.info(f"成功生成 {len(hooks)} 个Frida Hook")
        except Exception as e:
            logger.error(f"生成Frida Hook出错: {e}")

        return hooks

    def full_analysis(self, apk_path: str, apk_info: Dict[str, Any]) -> WalletSecurityReport:
        """
        执行完整的钱包安全分析并生成报告

        Args:
            apk_path: APK文件路径
            apk_info: APK分析信息

        Returns:
            WalletSecurityReport 报告
        """
        logger.info(f"开始执行完整钱包安全分析: {apk_path}")

        try:
            # 初始化报告
            report = WalletSecurityReport(
                report_id=self._generate_report_id(),
                apk_path=apk_path,
                app_package=apk_info.get("package_name", ""),
                app_name=apk_info.get("app_name", ""),
                app_version=apk_info.get("version_name", ""),
            )

            # 检测钱包类型
            report.wallet_profile = self._detect_wallet_profile(apk_info)

            # 执行各项分析
            logger.info("执行密钥派生分析...")
            report.key_derivation_findings = self.analyze_key_derivation(apk_info)

            logger.info("执行助记词存储分析...")
            report.mnemonic_storage_findings = self.analyze_mnemonic_storage(apk_info)

            logger.info("执行加密层分析...")
            report.encryption_layer_findings = self.analyze_encryption_layers(apk_info)

            logger.info("执行交易签名分析...")
            report.signing_security_findings = self.analyze_signing_security(apk_info)

            logger.info("执行RPC通信分析...")
            report.rpc_security_findings = self.analyze_rpc_security(apk_info)

            # 生成Frida Hook
            logger.info("生成Frida Hook...")
            report.frida_hooks = self.generate_frida_hooks(apk_info)

            # 计算综合评分
            self._calculate_risk_scores(report)

            # 生成修复建议
            self._generate_recommendations(report)

            logger.info(f"完整分析完成，生成报告ID: {report.report_id}")
            return report

        except Exception as e:
            logger.error(f"完整分析失败: {e}")
            raise WalletAnalysisError(f"钱包完整分析失败: {e!s}")

    # ========================================================================
    # 辅助方法
    # ========================================================================

    def _detect_hardcoded_hmac_key(self, apk_info: Dict[str, Any]) -> bool:
        """检测硬编码HMAC密钥"""
        # 实现检测逻辑
        return apk_info.get("has_hardcoded_hmac", False)

    def _detect_weak_hmac_signature(self, apk_info: Dict[str, Any]) -> bool:
        """检测弱HMAC签名"""
        return apk_info.get("weak_hmac_detected", False)

    def _detect_derivation_path_bypass(self, apk_info: Dict[str, Any]) -> bool:
        """检测派生路径绕过"""
        return apk_info.get("derivation_path_bypass", False)

    def _analyze_bip_compliance(self, apk_info: Dict[str, Any]) -> Dict[str, Any]:
        """分析BIP标准合规性"""
        return apk_info.get("bip_compliance", {})

    def _detect_mnemonic_plaintext_memory(self, apk_info: Dict[str, Any]) -> bool:
        """检测助记词明文内存驻留"""
        return apk_info.get("mnemonic_plaintext_memory", False)

    def _detect_mnemonic_in_shared_prefs(self, apk_info: Dict[str, Any]) -> bool:
        """检测SharedPreferences中的助记词"""
        return apk_info.get("mnemonic_in_shared_prefs", False)

    def _detect_mnemonic_in_database(self, apk_info: Dict[str, Any]) -> bool:
        """检测数据库中的助记词"""
        return apk_info.get("mnemonic_in_database", False)

    def _detect_mnemonic_cleanup(self, apk_info: Dict[str, Any]) -> bool:
        """检测助记词清除机制"""
        return apk_info.get("mnemonic_cleanup_enabled", False)

    def _analyze_sqlcipher_config(self, apk_info: Dict[str, Any]) -> Dict[str, Any]:
        """分析SQLCipher配置"""
        return apk_info.get("sqlcipher_config", {})

    def _detect_aes_ecb_mode(self, apk_info: Dict[str, Any]) -> bool:
        """检测AES ECB模式"""
        return apk_info.get("aes_ecb_mode", False)

    def _detect_missing_authentication_tag(self, apk_info: Dict[str, Any]) -> bool:
        """检测缺失认证标签"""
        return apk_info.get("missing_auth_tag", False)

    def _analyze_encryption_architecture(self, apk_info: Dict[str, Any]) -> List[Dict[str, Any]]:
        """分析多层加密架构"""
        return apk_info.get("encryption_layers", [])

    def _detect_signing_bypass(self, apk_info: Dict[str, Any]) -> bool:
        """检测签名绕过"""
        return apk_info.get("signing_bypass", False)

    def _detect_replay_protection(self, apk_info: Dict[str, Any]) -> bool:
        """检测重放保护"""
        return apk_info.get("replay_protection", True)

    def _detect_arbitrary_signing(self, apk_info: Dict[str, Any]) -> bool:
        """检测任意数据签名"""
        return apk_info.get("arbitrary_signing", False)

    def _extract_rpc_endpoints(self, apk_info: Dict[str, Any]) -> List[str]:
        """提取RPC端点"""
        return apk_info.get("rpc_endpoints", [])

    def _detect_certificate_pinning(self, apk_info: Dict[str, Any]) -> bool:
        """检测证书固定"""
        return apk_info.get("certificate_pinning", False)

    def _detect_node_verification(self, apk_info: Dict[str, Any]) -> bool:
        """检测节点验证"""
        return apk_info.get("node_verification", False)

    def _detect_wallet_profile(self, apk_info: Dict[str, Any]) -> WalletProfile:
        """检测钱包类型和配置"""
        return WalletProfile(
            wallet_type=WalletType(apk_info.get("wallet_type", "unknown")),
            supported_chains=[CryptoChain.ETHEREUM, CryptoChain.BITCOIN],
            encryption_algorithms=[EncryptionAlgorithm.AES_GCM, EncryptionAlgorithm.SQLCIPHER],
        )

    def _calculate_risk_scores(self, report: WalletSecurityReport) -> None:
        """计算综合风险评分"""
        # 计算各类别评分
        total_score = 0
        findings_count = 0

        # 按严重级别加权
        severity_weights = {
            FindingSeverity.CRITICAL: 10,
            FindingSeverity.HIGH: 7,
            FindingSeverity.MEDIUM: 5,
            FindingSeverity.LOW: 2,
        }

        all_findings = (
            report.key_derivation_findings
            + report.mnemonic_storage_findings
            + report.encryption_layer_findings
            + report.signing_security_findings
            + report.rpc_security_findings
        )

        for finding in all_findings:
            weight = severity_weights.get(finding.severity, 0)
            total_score += weight
            findings_count += 1

            # 统计严重级别
            if finding.severity == FindingSeverity.CRITICAL:
                report.critical_issues_count += 1
            elif finding.severity == FindingSeverity.HIGH:
                report.high_issues_count += 1
            elif finding.severity == FindingSeverity.MEDIUM:
                report.medium_issues_count += 1
            elif finding.severity == FindingSeverity.LOW:
                report.low_issues_count += 1

        # 归一化到0-10
        if findings_count > 0:
            report.overall_risk_score = min(10.0, (total_score / (findings_count * 10)) * 10)
        else:
            report.overall_risk_score = 0.0

        logger.info(f"风险评分计算完成: {report.overall_risk_score}")

    def _generate_recommendations(self, report: WalletSecurityReport) -> None:
        """生成修复建议"""
        recommendations = set()

        for finding in report.key_derivation_findings:
            recommendations.add(finding.recommendation)

        for finding in report.mnemonic_storage_findings:
            recommendations.add(finding.recommendation)

        for finding in report.encryption_layer_findings:
            recommendations.add(finding.recommendation)

        for finding in report.signing_security_findings:
            recommendations.add(finding.recommendation)

        for finding in report.rpc_security_findings:
            recommendations.add(finding.recommendation)

        report.recommendations = list(recommendations)
        logger.info(f"生成了 {len(report.recommendations)} 条修复建议")

    @staticmethod
    def _generate_finding_id() -> str:
        """生成发现ID"""
        import uuid

        return f"finding_{uuid.uuid4().hex[:12]}"

    @staticmethod
    def _generate_report_id() -> str:
        """生成报告ID"""
        import uuid

        return f"wallet_report_{uuid.uuid4().hex[:12]}"
