"""
Crypto Extraction Orchestrator
================================

自动化加密密钥提取、参数捕获、密码学分析的完整流水线。
每个环节使用≥3 LLM交叉验证，防止幻觉导致的误判。

基于实战经验:
- TokenPocket: SQLCipher 4.x (PBKDF2-SHA512, 256K) + kethereum AES + iJiami native
- 91视频 RAT: AES-128-CBC (key: e6e3a0...4363) + MQTT C2
- 德信竞技: AES-CBC + HMAC-SHA1 + PBKDF2 native

流水线:
1. 识别加密类型 (SQLCipher / AES / RSA / 自定义)
2. 选择Hook策略 (根据保护类型)
3. 注入Hook捕获密钥
4. 多LLM验证密钥正确性
5. 解密验证 + 报告生成
"""

import json
import logging
import math
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Enums & Data Models
# ---------------------------------------------------------------------------


class CryptoType(Enum):
    """加密类型"""

    SQLCIPHER = "sqlcipher"  # SQLCipher数据库加密
    AES_CBC = "aes_cbc"  # AES-CBC
    AES_GCM = "aes_gcm"  # AES-GCM
    AES_ECB = "aes_ecb"  # AES-ECB (不安全)
    RSA = "rsa"  # RSA非对称加密
    CHACHA20 = "chacha20"  # ChaCha20-Poly1305
    CUSTOM = "custom"  # 自定义/未知加密
    NONE = "none"  # 无加密


class KeySource(Enum):
    """密钥来源"""

    HARDCODED = "hardcoded"  # 硬编码
    ANDROID_KEYSTORE = "keystore"  # Android Keystore
    SHARED_PREFS = "shared_prefs"  # SharedPreferences
    USER_INPUT = "user_input"  # 用户输入派生
    SERVER_DERIVED = "server_derived"  # 服务端派生
    RUNTIME_GENERATED = "runtime"  # 运行时生成
    UNKNOWN = "unknown"


class ValidationStatus(Enum):
    """验证状态"""

    PENDING = "pending"
    VALID = "valid"
    INVALID = "invalid"
    UNCERTAIN = "uncertain"


@dataclass
class CryptoMaterial:
    """捕获到的加密材料"""

    material_id: str
    crypto_type: CryptoType
    key_hex: str = ""
    key_length_bits: int = 0
    iv_hex: str = ""
    salt_hex: str = ""
    algorithm: str = ""
    key_source: KeySource = KeySource.UNKNOWN
    iterations: int = 0
    captured_at: float = 0.0
    context: Dict[str, Any] = field(default_factory=dict)

    # 验证状态
    validation_status: ValidationStatus = ValidationStatus.PENDING
    validation_details: Dict[str, Any] = field(default_factory=dict)
    entropy: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "material_id": self.material_id,
            "crypto_type": self.crypto_type.value,
            "key_length_bits": self.key_length_bits,
            "algorithm": self.algorithm,
            "key_source": self.key_source.value,
            "iterations": self.iterations,
            "validation_status": self.validation_status.value,
            "entropy": self.entropy,
            "has_key": bool(self.key_hex),
            "has_iv": bool(self.iv_hex),
            "has_salt": bool(self.salt_hex),
        }


@dataclass
class CryptoAnalysisResult:
    """加密分析结果"""

    # 识别的加密类型
    detected_types: List[CryptoType] = field(default_factory=list)
    # 捕获的加密材料
    materials: List[CryptoMaterial] = field(default_factory=list)
    # 各LLM的验证意见
    llm_validations: List[Dict[str, Any]] = field(default_factory=list)
    # 共识结论
    consensus: Dict[str, Any] = field(default_factory=dict)
    # 风险评估
    risk_findings: List[Dict[str, Any]] = field(default_factory=list)
    # 元数据
    elapsed_ms: float = 0.0
    models_used: List[str] = field(default_factory=list)
    agreement_rate: float = 0.0

    def to_dict(self) -> Dict[str, Any]:
        return {
            "detected_types": [t.value for t in self.detected_types],
            "materials_count": len(self.materials),
            "materials": [m.to_dict() for m in self.materials],
            "consensus": self.consensus,
            "risk_findings_count": len(self.risk_findings),
            "risk_findings": self.risk_findings,
            "models_used": self.models_used,
            "agreement_rate": self.agreement_rate,
            "elapsed_ms": self.elapsed_ms,
        }


# ---------------------------------------------------------------------------
# Crypto Detection Patterns
# ---------------------------------------------------------------------------

# 基于实战的加密特征检测
CRYPTO_INDICATORS = {
    CryptoType.SQLCIPHER: {
        "libraries": ["libsqlcipher.so", "libsqlc.so", "libsqliteX.so"],
        "classes": [
            "net.sqlcipher.database",
            "org.greenrobot.greendao",
            "io.requery.android.database",
        ],
        "functions": [
            "sqlite3_key",
            "sqlite3_key_v2",
            "PRAGMA key",
            "PRAGMA cipher",
        ],
        "keywords": ["sqlcipher", "cipher_page_size", "kdf_iter"],
    },
    CryptoType.AES_CBC: {
        "libraries": [],
        "classes": [
            "javax.crypto.Cipher",
            "javax.crypto.spec.SecretKeySpec",
            "javax.crypto.spec.IvParameterSpec",
        ],
        "functions": ["AES/CBC/PKCS5Padding", "AES/CBC/PKCS7Padding"],
        "keywords": ["aes", "cbc", "pkcs5", "pkcs7"],
    },
    CryptoType.AES_GCM: {
        "libraries": [],
        "classes": [
            "javax.crypto.Cipher",
            "javax.crypto.spec.GCMParameterSpec",
        ],
        "functions": ["AES/GCM/NoPadding"],
        "keywords": ["gcm", "aead", "authenticated"],
    },
    CryptoType.RSA: {
        "libraries": [],
        "classes": [
            "java.security.KeyPairGenerator",
            "javax.crypto.Cipher",
        ],
        "functions": ["RSA/ECB/PKCS1Padding", "RSA/ECB/OAEPPadding"],
        "keywords": ["rsa", "keypair", "public_key", "private_key"],
    },
}

# 按应用类别的加密重点
CATEGORY_CRYPTO_FOCUS = {
    "wallet": {
        "primary": [CryptoType.SQLCIPHER, CryptoType.AES_CBC, CryptoType.AES_GCM],
        "focus_areas": [
            "key_derivation_chain",
            "mnemonic_encryption",
            "transaction_signing",
            "pbkdf2_parameters",
        ],
    },
    "malware": {
        "primary": [CryptoType.AES_CBC, CryptoType.CUSTOM],
        "focus_areas": [
            "c2_encryption",
            "string_obfuscation",
            "data_exfiltration_encoding",
            "hardcoded_keys",
        ],
    },
    "gambling": {
        "primary": [CryptoType.AES_CBC, CryptoType.RSA],
        "focus_areas": [
            "api_authentication",
            "payment_encryption",
            "websocket_security",
            "token_generation",
        ],
    },
}

# 已知弱密钥模式
KNOWN_WEAK_PATTERNS = [
    {"pattern": "0" * 32, "desc": "全零密钥"},
    {"pattern": "0123456789abcdef" * 2, "desc": "递增序列密钥"},
    {"pattern": "deadbeef" * 4, "desc": "已知调试密钥"},
]


# ---------------------------------------------------------------------------
# CryptoExtractionOrchestrator
# ---------------------------------------------------------------------------


class CryptoExtractionOrchestrator:
    """
    加密提取编排器。

    自动识别加密类型、选择Hook策略、多LLM验证密钥。

    用法::

        orchestrator = CryptoExtractionOrchestrator(
            triplecheck_orchestrator=analysis_orchestrator,
        )
        result = await orchestrator.analyze(
            apk_info={"package_name": "vip.mytokenpocket", ...},
            category="wallet",
        )
    """

    def __init__(
        self,
        triplecheck_orchestrator: Optional[Any] = None,
        config: Optional[Dict[str, Any]] = None,
    ):
        self.orchestrator = triplecheck_orchestrator
        self.config = config or {}
        self._id_counter = 0

    async def analyze(
        self,
        apk_info: Dict[str, Any],
        category: str = "generic",
        captured_materials: Optional[List[Dict[str, Any]]] = None,
    ) -> CryptoAnalysisResult:
        """
        执行完整的加密分析流水线。

        Args:
            apk_info: APK分析信息 (包名、权限、类列表等)
            category: 应用类别 (wallet/malware/gambling/generic)
            captured_materials: 已捕获的加密材料 (来自Frida Hook)

        Returns:
            CryptoAnalysisResult
        """
        start_time = time.time()
        result = CryptoAnalysisResult()

        # Step 1: 识别加密类型
        result.detected_types = self._detect_crypto_types(apk_info)
        logger.info(
            "Detected crypto types: %s",
            [t.value for t in result.detected_types],
        )

        # Step 2: 处理已捕获的材料
        if captured_materials:
            for mat_data in captured_materials:
                material = self._parse_material(mat_data)
                if material:
                    result.materials.append(material)

        # Step 3: 验证每个密钥材料
        for material in result.materials:
            self._validate_material(material)

        # Step 4: 多LLM交叉验证
        if self.orchestrator and result.materials:
            await self._triplecheck_validation(result, apk_info, category)

        # Step 5: 生成风险评估
        result.risk_findings = self._assess_risks(result.detected_types, result.materials, category)

        result.elapsed_ms = (time.time() - start_time) * 1000
        return result

    def _detect_crypto_types(self, apk_info: Dict[str, Any]) -> List[CryptoType]:
        """检测APK使用的加密类型"""
        detected = []
        text = json.dumps(apk_info, default=str).lower()

        for crypto_type, indicators in CRYPTO_INDICATORS.items():
            score = 0
            # 检查库
            for lib in indicators["libraries"]:
                if lib.lower() in text:
                    score += 3
            # 检查类
            for cls in indicators["classes"]:
                if cls.lower() in text:
                    score += 2
            # 检查函数
            for func in indicators["functions"]:
                if func.lower() in text:
                    score += 2
            # 检查关键词
            for kw in indicators["keywords"]:
                if kw in text:
                    score += 1

            if score >= 3:
                detected.append(crypto_type)

        if not detected:
            detected.append(CryptoType.NONE)

        return detected

    def _parse_material(self, data: Dict[str, Any]) -> Optional[CryptoMaterial]:
        """解析捕获的加密材料"""
        self._id_counter += 1
        material_id = f"cm_{self._id_counter:04d}"

        key_hex = data.get("key_hex", "")
        if not key_hex:
            return None

        # 确定加密类型
        algo = data.get("algorithm", "").lower()
        if "sqlcipher" in algo or "sqlite" in algo:
            crypto_type = CryptoType.SQLCIPHER
        elif "aes" in algo and "gcm" in algo:
            crypto_type = CryptoType.AES_GCM
        elif "aes" in algo and "ecb" in algo:
            crypto_type = CryptoType.AES_ECB
        elif "aes" in algo:
            crypto_type = CryptoType.AES_CBC
        elif "rsa" in algo:
            crypto_type = CryptoType.RSA
        elif "chacha" in algo:
            crypto_type = CryptoType.CHACHA20
        else:
            crypto_type = CryptoType.CUSTOM

        # 确定密钥来源
        source_str = data.get("source", "").lower()
        if "hardcoded" in source_str or "const" in source_str:
            key_source = KeySource.HARDCODED
        elif "keystore" in source_str:
            key_source = KeySource.ANDROID_KEYSTORE
        elif "shared" in source_str or "prefs" in source_str:
            key_source = KeySource.SHARED_PREFS
        elif "user" in source_str or "password" in source_str:
            key_source = KeySource.USER_INPUT
        elif "server" in source_str or "remote" in source_str:
            key_source = KeySource.SERVER_DERIVED
        elif "runtime" in source_str or "generated" in source_str:
            key_source = KeySource.RUNTIME_GENERATED
        else:
            key_source = KeySource.UNKNOWN

        material = CryptoMaterial(
            material_id=material_id,
            crypto_type=crypto_type,
            key_hex=key_hex,
            key_length_bits=len(key_hex) * 4,
            iv_hex=data.get("iv_hex", ""),
            salt_hex=data.get("salt_hex", ""),
            algorithm=data.get("algorithm", ""),
            key_source=key_source,
            iterations=data.get("iterations", 0),
            captured_at=data.get("timestamp", time.time()),
            context=data.get("context", {}),
        )

        # 计算熵
        material.entropy = self._calculate_hex_entropy(key_hex)

        return material

    def _validate_material(self, material: CryptoMaterial) -> None:
        """本地验证加密材料"""
        details: Dict[str, Any] = {}
        issues: List[str] = []

        # 1) 密钥长度验证
        valid_lengths = {128, 192, 256, 512}
        if material.key_length_bits not in valid_lengths:
            if material.crypto_type != CryptoType.CUSTOM:
                issues.append(f"Unusual key length: {material.key_length_bits} bits")
        details["key_length_valid"] = material.key_length_bits in valid_lengths

        # 2) 熵验证 (高熵 = 可能是真实密钥)
        details["entropy"] = material.entropy
        if material.entropy < 0.5:
            issues.append(f"Low entropy ({material.entropy:.2f}), may be weak key")
        details["entropy_sufficient"] = material.entropy >= 0.5

        # 3) 已知弱密钥检查
        for weak in KNOWN_WEAK_PATTERNS:
            if material.key_hex.lower() == weak["pattern"]:
                issues.append(f"Known weak key pattern: {weak['desc']}")
                details["known_weak"] = True
                break
        else:
            details["known_weak"] = False

        # 4) IV验证 (如果有)
        if material.iv_hex:
            iv_entropy = self._calculate_hex_entropy(material.iv_hex)
            details["iv_entropy"] = iv_entropy
            if iv_entropy < 0.3:
                issues.append("Low IV entropy, may be static IV")

        # 5) 迭代次数验证 (SQLCipher/PBKDF2)
        if material.crypto_type == CryptoType.SQLCIPHER:
            if material.iterations > 0 and material.iterations < 100000:
                issues.append(f"Low PBKDF2 iterations: {material.iterations} (< 100K)")
            details["iterations_sufficient"] = material.iterations >= 100000

        # 判定
        if not issues:
            material.validation_status = ValidationStatus.VALID
        elif len(issues) <= 1 and material.entropy >= 0.5:
            material.validation_status = ValidationStatus.UNCERTAIN
        else:
            material.validation_status = ValidationStatus.INVALID

        material.validation_details = {
            "checks": details,
            "issues": issues,
        }

    async def _triplecheck_validation(
        self,
        result: CryptoAnalysisResult,
        apk_info: Dict[str, Any],
        category: str,
    ) -> None:
        """使用TripleCheck多LLM交叉验证密钥材料"""
        materials_summary = [m.to_dict() for m in result.materials]
        focus = CATEGORY_CRYPTO_FOCUS.get(category, {})

        content = (
            f"Validate these captured cryptographic materials:\n"
            f"App category: {category}\n"
            f"Detected crypto types: {[t.value for t in result.detected_types]}\n"
            f"Materials: {json.dumps(materials_summary, indent=2)}\n"
            f"Focus areas: {focus.get('focus_areas', [])}\n"
            f"\nFor each material, verify:\n"
            f"1. Key length matches algorithm requirements\n"
            f"2. Entropy is sufficient for a real key\n"
            f"3. Key is not a known test/debug key\n"
            f"4. Key derivation parameters are secure\n"
            f"5. IV/nonce is not reused or static\n"
        )

        try:
            triplecheck = await self.orchestrator.triplecheck(
                content=content,
                task_type="vulnerability_scan",
                analysis_type="crypto_validation",
            )
            result.models_used = [r.model_name for r in triplecheck.model_results]
            result.agreement_rate = (
                triplecheck.cross_validation.agreement_rate if triplecheck.cross_validation else 0.0
            )
            result.consensus = triplecheck.to_dict()

            # 提取LLM验证意见
            for model_result in triplecheck.model_results:
                result.llm_validations.append(
                    {
                        "model": model_result.model_name,
                        "provider": model_result.provider,
                        "confidence": model_result.confidence,
                        "findings_count": len(model_result.findings),
                    }
                )

        except Exception as e:
            logger.error("TripleCheck validation failed: %s", e)
            result.consensus = {"error": str(e)}

    def _assess_risks(
        self,
        detected_types: List[CryptoType],
        materials: List[CryptoMaterial],
        category: str,
    ) -> List[Dict[str, Any]]:
        """评估加密风险"""
        risks: List[Dict[str, Any]] = []

        # 1) 硬编码密钥风险
        hardcoded = [m for m in materials if m.key_source == KeySource.HARDCODED]
        if hardcoded:
            risks.append(
                {
                    "risk_id": "CRYPTO-001",
                    "severity": "critical",
                    "title": "Hardcoded encryption keys detected",
                    "description": (
                        f"Found {len(hardcoded)} hardcoded key(s). "
                        "Hardcoded keys can be extracted from APK."
                    ),
                    "count": len(hardcoded),
                    "recommendation": "Use Android Keystore or server-derived keys",
                }
            )

        # 2) 弱密钥风险
        weak = [
            m
            for m in materials
            if m.entropy < 0.5 or m.validation_details.get("checks", {}).get("known_weak")
        ]
        if weak:
            risks.append(
                {
                    "risk_id": "CRYPTO-002",
                    "severity": "high",
                    "title": "Weak encryption keys",
                    "description": (
                        f"Found {len(weak)} weak key(s) with low entropy or known weak patterns."
                    ),
                    "count": len(weak),
                    "recommendation": "Generate keys using CSPRNG",
                }
            )

        # 3) AES-ECB 使用
        if CryptoType.AES_ECB in detected_types:
            risks.append(
                {
                    "risk_id": "CRYPTO-003",
                    "severity": "high",
                    "title": "AES-ECB mode detected",
                    "description": "ECB mode preserves patterns in ciphertext.",
                    "recommendation": "Use AES-CBC or AES-GCM",
                }
            )

        # 4) 无加密
        if CryptoType.NONE in detected_types and category in ("wallet", "financial"):
            risks.append(
                {
                    "risk_id": "CRYPTO-004",
                    "severity": "critical",
                    "title": "No encryption detected for sensitive app",
                    "description": (f"A {category} app should use encryption for sensitive data."),
                    "recommendation": "Implement AES-256-GCM with Android Keystore",
                }
            )

        # 5) 低迭代次数
        low_iter = [
            m
            for m in materials
            if m.crypto_type == CryptoType.SQLCIPHER and 0 < m.iterations < 100000
        ]
        if low_iter:
            risks.append(
                {
                    "risk_id": "CRYPTO-005",
                    "severity": "medium",
                    "title": "Low PBKDF2 iteration count",
                    "description": (
                        f"SQLCipher uses {low_iter[0].iterations} iterations (recommended >= 256K)."
                    ),
                    "recommendation": "Increase to >= 256000 iterations",
                }
            )

        # 6) 静态IV
        static_iv = [
            m for m in materials if m.iv_hex and self._calculate_hex_entropy(m.iv_hex) < 0.3
        ]
        if static_iv:
            risks.append(
                {
                    "risk_id": "CRYPTO-006",
                    "severity": "high",
                    "title": "Static or low-entropy IV detected",
                    "description": (f"Found {len(static_iv)} material(s) with static/weak IV."),
                    "count": len(static_iv),
                    "recommendation": "Generate unique random IV for each encryption",
                }
            )

        return risks

    @staticmethod
    def _calculate_hex_entropy(hex_str: str) -> float:
        """计算十六进制字符串的Shannon熵 (归一化到0-1)"""
        if not hex_str:
            return 0.0

        # 按字节统计
        byte_counts: Dict[int, int] = {}
        clean = hex_str.replace(" ", "").lower()
        total = len(clean) // 2

        if total == 0:
            return 0.0

        for i in range(0, len(clean) - 1, 2):
            try:
                byte_val = int(clean[i : i + 2], 16)
                byte_counts[byte_val] = byte_counts.get(byte_val, 0) + 1
            except ValueError:
                continue

        if not byte_counts:
            return 0.0

        entropy = 0.0
        for count in byte_counts.values():
            prob = count / total
            if prob > 0:
                entropy -= prob * math.log2(prob)

        # 归一化到 0-1 (最大熵为 8 bits/byte)
        return min(entropy / 8.0, 1.0)

    def get_detection_patterns(self) -> Dict[str, Any]:
        """获取支持的加密检测模式"""
        return {
            ct.value: {
                "libraries": ind["libraries"],
                "classes_count": len(ind["classes"]),
                "keywords": ind["keywords"],
            }
            for ct, ind in CRYPTO_INDICATORS.items()
        }

    def get_stats(self) -> Dict[str, Any]:
        """获取编排器统计"""
        return {
            "supported_crypto_types": [t.value for t in CryptoType],
            "supported_key_sources": [s.value for s in KeySource],
            "detection_patterns": len(CRYPTO_INDICATORS),
            "category_focus_areas": list(CATEGORY_CRYPTO_FOCUS.keys()),
            "weak_patterns_count": len(KNOWN_WEAK_PATTERNS),
            "has_orchestrator": self.orchestrator is not None,
        }


__all__ = [
    "CryptoExtractionOrchestrator",
    "CryptoMaterial",
    "CryptoAnalysisResult",
    "CryptoType",
    "KeySource",
    "ValidationStatus",
]
