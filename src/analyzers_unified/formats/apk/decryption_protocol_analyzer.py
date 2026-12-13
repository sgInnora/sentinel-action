#!/usr/bin/env python3

"""
APK Decryption Protocol Analyzer - APK解密协议分析器
=================================================

综合分析APK的加密协议，自动生成解密方案。

功能:
1. 静态加密代码分析 (DEX/SO)
2. 运行时密钥捕获 (Frida Hook)
3. 加密协议识别 (自定义协议/HTTPS/Base64)
4. 解密脚本自动生成 (Python/Frida)
5. 解密流程验证

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import base64
import hashlib
import json
import logging
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple


logger = logging.getLogger("sentinel.apk_decrypt")


class EncryptionType(Enum):
    """加密类型"""

    NONE = "none"
    AES = "aes"
    DES = "des"
    RSA = "rsa"
    RC4 = "rc4"
    CHACHA20 = "chacha20"
    CUSTOM = "custom"  # 自定义加密
    HYBRID = "hybrid"  # 混合加密
    UNKNOWN = "unknown"


class EncryptionMode(Enum):
    """加密模式"""

    ECB = "ECB"
    CBC = "CBC"
    CTR = "CTR"
    GCM = "GCM"
    OFB = "OFB"
    CFB = "CFB"
    UNKNOWN = "unknown"


class KeySource(Enum):
    """密钥来源"""

    HARDCODED = "hardcoded"  # 硬编码
    DERIVED = "derived"  # 派生
    USER_INPUT = "user_input"  # 用户输入
    DEVICE_FINGERPRINT = "device"  # 设备指纹
    SERVER协商 = "server"  # 服务器协商
    UNKNOWN = "unknown"


@dataclass
class EncryptionImplementation:
    """加密实现信息"""

    # 基础信息
    encryption_type: EncryptionType
    algorithm: str
    mode: EncryptionMode = EncryptionMode.UNKNOWN
    key_length: int = 0

    # 位置信息
    class_name: str = ""
    method_name: str = ""
    file_path: str = ""

    # 密钥信息
    key_source: KeySource = KeySource.UNKNOWN
    hardcoded_key: Optional[str] = None
    key_derivation_method: str = ""

    # IV/Nonce
    iv_source: str = ""
    hardcoded_iv: Optional[str] = None

    # 证据
    evidence: List[str] = field(default_factory=list)
    confidence: float = 0.0


@dataclass
class DecryptionScript:
    """解密脚本"""

    language: str  # python/frida
    description: str
    code: str
    dependencies: List[str] = field(default_factory=list)
    usage: str = ""


@dataclass
class DecryptionAnalysisResult:
    """解密分析结果"""

    file_path: str

    # 加密实现列表
    implementations: List[EncryptionImplementation] = field(default_factory=list)

    # 密钥信息
    extracted_keys: Dict[str, Any] = field(default_factory=dict)
    key_derivation_chain: List[Dict[str, str]] = field(default_factory=list)

    # 加密协议
    protocol_type: str = "unknown"
    protocol_details: Dict[str, Any] = field(default_factory=dict)

    # Base64编码检测
    base64_encoded_data: List[str] = field(default_factory=list)

    # 自定义加密检测
    custom_encryption_methods: List[str] = field(default_factory=list)

    # 解密脚本
    decryption_scripts: List[DecryptionScript] = field(default_factory=list)

    # 风险评估
    risk_level: str = "low"
    vulnerabilities: List[str] = field(default_factory=list)

    # 建议
    recommendations: List[str] = field(default_factory=list)

    # 完整性评估
    analysis_completeness: float = 0.0


# ==================== 加密模式识别 ====================

ENCRYPTION_PATTERNS = {
    "AES": [
        r"AES",
        r"javax\.crypto\.spec\.SecretKeySpec",
        r"\.AES",
        r"\.AES\/",
    ],
    "DES": [
        r"DES",
        r"javax\.crypto\.spec\.DESKeySpec",
    ],
    "RSA": [
        r"RSA",
        r"javax\.crypto\.spec\.RSAPublicKeySpec",
        r"java\.security\.interfaces\.RSAPublicKey",
    ],
    "RC4": [
        r"RC4",
        r"ARC4",
        r"ARCFOUR",
    ],
    "ChaCha20": [
        r"ChaCha20",
        r"chacha20",
    ],
}

MODE_PATTERNS = {
    "CBC": [r"CBC", r"\.CBC"],
    "GCM": [r"GCM", r"\.GCM"],
    "CTR": [r"CTR", r"\.CTR"],
    "ECB": [r"ECB", r"\.ECB"],
    "OFB": [r"OFB", r"\.OFB"],
    "CFB": [r"CFB", r"\.CFB"],
}

# 不安全的加密组合
INSECURE_COMBINATIONS = [
    ("AES", "ECB"),
    ("DES", "ECB"),
    ("RC4", None),
    ("RSA", None),  # 无填充
]


class APKDecryptionAnalyzer:
    """
    APK解密协议分析器

    分析APK中的加密实现，识别加密协议，生成解密脚本。
    """

    def __init__(self) -> None:
        self.result: Optional[DecryptionAnalysisResult] = None
        self._captured_keys: Dict[str, Any] = {}

    def analyze(
        self,
        file_path: str,
        smali_code: Optional[Dict[str, str]] = None,
        strings: Optional[List[str]] = None,
        native_strings: Optional[List[str]] = None,
    ) -> DecryptionAnalysisResult:
        """
        分析APK的解密协议

        Args:
            file_path: APK路径
            smali_code: Smali代码字典
            strings: 字符串列表
            native_strings: Native SO字符串列表

        Returns:
            DecryptionAnalysisResult
        """
        self.result = DecryptionAnalysisResult(file_path=file_path)

        all_strings = strings or []
        if native_strings:
            all_strings.extend(native_strings)

        # 1. 静态加密代码分析
        if smali_code:
            self._analyze_encryption_code(smali_code)

        # 2. 分析字符串中的加密信息
        if all_strings:
            self._analyze_encryption_strings(all_strings)

        # 3. 检测Base64编码数据
        if strings:
            self._detect_base64_encoded(strings)

        # 4. 检测自定义加密方法
        if smali_code:
            self._detect_custom_encryption(smali_code)

        # 5. 生成解密脚本
        self._generate_decryption_scripts()

        # 6. 风险评估
        self._assess_risk()

        # 7. 生成建议
        self._generate_recommendations()

        # 8. 计算分析完整性
        self._calculate_completeness()

        return self.result

    def add_runtime_keys(self, captured_keys: Dict[str, Any]) -> None:
        """
        添加运行时捕获的密钥

        由Frida脚本调用时传入
        """
        self._captured_keys.update(captured_keys)
        if self.result:
            self.result.extracted_keys.update(captured_keys)
            # 更新实现中的密钥信息
            for impl in self.result.implementations:
                if impl.encryption_type == EncryptionType.AES:
                    if "aes_key" in captured_keys:
                        impl.hardcoded_key = captured_keys["aes_key"]
                elif impl.encryption_type == EncryptionType.RSA:
                    if "rsa_key" in captured_keys:
                        impl.hardcoded_key = captured_keys["rsa_key"]

    def _analyze_encryption_code(self, smali_code: Dict[str, str]) -> None:
        """分析加密代码"""
        for class_name, code in smali_code.items():
            code_lower = code.lower()

            # 检测加密类型
            for enc_type, patterns in ENCRYPTION_PATTERNS.items():
                for pattern in patterns:
                    if pattern.lower() in code_lower:
                        impl = self._extract_encryption_info(enc_type, class_name, code)
                        if impl:
                            self.result.implementations.append(impl)
                        break

    def _extract_encryption_info(
        self, enc_type: str, class_name: str, code: str
    ) -> Optional[EncryptionImplementation]:
        """提取加密实现信息"""
        impl = EncryptionImplementation(
            encryption_type=EncryptionType(enc_type.lower()),
            algorithm=enc_type,
            class_name=class_name,
            confidence=0.5,
        )

        # 检测加密模式
        for mode, patterns in MODE_PATTERNS.items():
            for pattern in patterns:
                if pattern.lower() in code.lower():
                    try:
                        impl.mode = EncryptionMode(mode)
                    except ValueError:
                        impl.mode = EncryptionMode.UNKNOWN
                    impl.confidence += 0.2
                    break

        # 尝试提取密钥长度
        key_length_match = re.search(r"(\d+)\s*bit", code, re.IGNORECASE)
        if key_length_match:
            impl.key_length = int(key_length_match.group(1))

        # 检测硬编码密钥
        if "SecretKeySpec" in code:
            impl.key_source = KeySource.HARDCODED
            # 尝试提取密钥
            key_match = re.search(r"new\s+byte\[\]\s*\{([^}]+)\}", code)
            if key_match:
                impl.hardcoded_key = key_match.group(1)

        return impl

    def _analyze_encryption_strings(self, strings: List[str]) -> None:
        """分析加密相关字符串"""
        # 常见加密相关字符串
        crypto_keywords = [
            "cipher",
            "encrypt",
            "decrypt",
            "crypto",
            "AES",
            "DES",
            "RSA",
            "RC4",
            "ChaCha",
            "SecretKeySpec",
            "IvParameterSpec",
            "KeyGenerator",
            "KeyPairGenerator",
            "PBKDF2",
            "bcrypt",
            "scrypt",
            "MD5",
            "SHA",
            "HMAC",
        ]

        # 收集相关字符串
        relevant_strings = []
        for s in strings:
            s_lower = s.lower()
            if any(kw.lower() in s_lower for kw in crypto_keywords):
                relevant_strings.append(s)

        # 添加到证据
        for impl in self.result.implementations:
            impl.evidence.extend(relevant_strings[:5])

        # 检测密钥派生方法
        if any("PBKDF2" in s for s in strings):
            self.result.key_derivation_chain.append(
                {"method": "PBKDF2", "description": "Password-Based Key Derivation Function 2"}
            )
        if any("bcrypt" in s.lower() for s in strings):
            self.result.key_derivation_chain.append(
                {"method": "bcrypt", "description": "Blowfish-based key derivation"}
            )

    def _detect_base64_encoded(self, strings: List[str]) -> None:
        """检测Base64编码数据"""
        base64_pattern = re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$")

        for s in strings:
            # 跳过太短的
            if len(s) < 24:
                continue
            # 跳过URL
            if s.startswith("http"):
                continue

            if base64_pattern.match(s):
                try:
                    # 验证是否能解码
                    decoded = base64.b64decode(s)
                    # 检查是否是合理的二进制数据
                    if len(decoded) > 8:
                        self.result.base64_encoded_data.append(s[:100])
                except Exception:
                    pass

    def _detect_custom_encryption(self, smali_code: Dict[str, str]) -> None:
        """检测自定义加密方法"""
        # 检测可能的自定义加密
        custom_patterns = [
            (r"encrypt\s*\(", "Custom encrypt method"),
            (r"decrypt\s*\(", "Custom decrypt method"),
            (r"xor\s*\(", "XOR encryption"),
            (r"\.encrypt", "Custom encryption call"),
            (r"\.decrypt", "Custom decryption call"),
        ]

        for class_name, code in smali_code.items():
            for pattern, description in custom_patterns:
                if re.search(pattern, code, re.IGNORECASE):
                    if description not in self.result.custom_encryption_methods:
                        self.result.custom_encryption_methods.append(
                            f"{description} in {class_name}"
                        )

    def _generate_decryption_scripts(self) -> None:
        """生成解密脚本"""
        if not self.result.implementations:
            return

        # 按加密类型生成脚本
        for impl in self.result.implementations:
            if impl.encryption_type == EncryptionType.AES:
                script = self._generate_aes_script(impl)
                if script:
                    self.result.decryption_scripts.append(script)

            elif impl.encryption_type == EncryptionType.RSA:
                script = self._generate_rsa_script(impl)
                if script:
                    self.result.decryption_scripts.append(script)

        # 生成通用Python解密脚本
        if self.result.implementations:
            script = self._generate_generic_python_script()
            self.result.decryption_scripts.append(script)

    def _generate_aes_script(self, impl: EncryptionImplementation) -> Optional[DecryptionScript]:
        """生成AES解密脚本"""
        key = impl.hardcoded_key or "<CAPTURED_KEY>"
        iv = impl.hardcoded_iv or "<CAPTURED_IV>"
        mode = impl.mode.value if impl.mode != EncryptionMode.UNKNOWN else "CBC"

        code = f'''#!/usr/bin/env python3
"""
AES Decryption Script
Generated by Innora-Sentinel
"""

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import base64

# 从Frida捕获的密钥和IV
AES_KEY = bytes.fromhex("{key}")
AES_IV = bytes.fromhex("{iv}")

def decrypt_aes(encrypted_data: str) -> bytes:
    """
    解密AES数据

    Args:
        encrypted_data: Base64编码的加密数据

    Returns:
        解密后的明文
    """
    # Base64解码
    cipher_text = base64.b64decode(encrypted_data)

    # 创建Cipher
    if "{mode}" == "GCM":
        cipher = AES.new(AES_KEY, AES.MODE_GCM, AES_IV)
        # GCM模式不需要unpad
        plain_text = cipher.decrypt(cipher_text[:-16])  # 去除auth tag
        cipher.verify(cipher_text[-16:])  # 验证auth tag
    else:
        cipher = AES.new(AES_KEY, AES.MODE_{mode}, AES_IV)
        plain_text = unpad(cipher.decrypt(cipher_text), AES.block_size)

    return plain_text

# 使用示例
if __name__ == "__main__":
    encrypted = input("Enter Base64 encrypted data: ")
    try:
        result = decrypt_aes(encrypted)
        print(f"Decrypted: {{result.decode('utf-8')}}")
    except Exception as e:
        print(f"Decryption error: {{e}}")
'''

        return DecryptionScript(
            language="python",
            description=f"AES-{mode} 解密脚本",
            code=code,
            dependencies=["pycryptodome"],
            usage="pip install pycryptodome",
        )

    def _generate_rsa_script(self, impl: EncryptionImplementation) -> Optional[DecryptionScript]:
        """生成RSA解密脚本"""
        code = '''#!/usr/bin/env python3
"""
RSA Decryption Script
Generated by Innora-Sentinel
"""

from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5
import base64

# RSA私钥 (PEM格式)
RSA_PRIVATE_KEY = """-----BEGIN RSA PRIVATE KEY-----
YOUR_PRIVATE_KEY_HERE
-----END RSA PRIVATE KEY-----"""

def decrypt_rsa(encrypted_data: str, use_oaep: bool = True) -> bytes:
    """
    解密RSA数据

    Args:
        encrypted_data: Base64编码的加密数据
        use_oaep: 是否使用OAEP填充 (否则使用PKCS1v15)

    Returns:
        解密后的明文
    """
    key = RSA.import_key(RSA_PRIVATE_KEY)
    cipher_text = base64.b64decode(encrypted_data)

    if use_oaep:
        cipher = PKCS1_OAEP.new(key)
    else:
        cipher = PKCS1_v1_5.new(key)

    plain_text = cipher.decrypt(cipher_text)
    return plain_text

# 使用示例
if __name__ == "__main__":
    encrypted = input("Enter Base64 encrypted data: ")
    try:
        result = decrypt_rsa(encrypted)
        print(f"Decrypted: {result.decode('utf-8')}")
    except Exception as e:
        print(f"Decryption error: {e}")
'''

        return DecryptionScript(
            language="python",
            description="RSA 解密脚本",
            code=code,
            dependencies=["pycryptodome"],
            usage="pip install pycryptodome",
        )

    def _generate_generic_python_script(self) -> DecryptionScript:
        """生成通用解密脚本"""
        code = '''#!/usr/bin/env python3
"""
APK Generic Decryption Script
Generated by Innora-Sentinel
"""

import base64
import json
from typing import Dict, Any, Optional

class APKDecryptor:
    """APK通用解密器"""

    def __init__(self, keys: Dict[str, Any]):
        self.keys = keys

    def decrypt(self, encrypted_data: str, method: str = "AES") -> Optional[bytes]:
        """
        根据加密方法解密数据

        Args:
            encrypted_data: Base64编码的加密数据
            method: 加密方法 (AES/DES/RC4/RSA)

        Returns:
            解密后的数据
        """
        from Crypto.Cipher import AES, DES
        from Crypto.PublicKey import RSA
        from Crypto.Cipher import PKCS1_OAEP, PKCS1_v1_5

        data = base64.b64decode(encrypted_data)

        if method == "AES":
            key = self.keys.get("aes_key")
            iv = self.keys.get("aes_iv")
            if key and iv:
                cipher = AES.new(key, AES.MODE_CBC, iv)
                from Crypto.Util.Padding import unpad
                return unpad(cipher.decrypt(data), AES.block_size)

        elif method == "DES":
            key = self.keys.get("des_key")
            iv = self.keys.get("des_iv")
            if key and iv:
                cipher = DES.new(key, DES.MODE_CBC, iv)
                from Crypto.Util.Padding import unpad
                return unpad(cipher.decrypt(data), DES.block_size)

        elif method == "RSA":
            private_key = self.keys.get("rsa_private_key")
            if private_key:
                key = RSA.import_key(private_key)
                cipher = PKCS1_OAEP.new(key)
                return cipher.decrypt(data)

        return None

# Frida捕获的密钥 (自动填充)
CAPTURED_KEYS = {
    # "aes_key": bytes.fromhex("..."),
    # "aes_iv": bytes.fromhex("..."),
    # "des_key": bytes.fromhex("..."),
    # "rsa_private_key": "-----BEGIN RSA..."
}

if __name__ == "__main__":
    decryptor = APKDecryptor(CAPTURED_KEYS)

    # 解密示例
    # encrypted = "..."
    # result = decryptor.decrypt(encrypted, "AES")
    # print(result)
'''

        return DecryptionScript(
            language="python",
            description="通用APK解密脚本",
            code=code,
            dependencies=["pycryptodome"],
            usage="pip install pycryptodome",
        )

    def _assess_risk(self) -> None:
        """风险评估"""
        risks = []

        # 检查不安全组合
        for impl in self.result.implementations:
            enc = impl.encryption_type.value.upper()
            mode = impl.mode.value.upper() if impl.mode != EncryptionMode.UNKNOWN else None

            for insecure_enc, insecure_mode in INSECURE_COMBINATIONS:
                if enc == insecure_enc:
                    if insecure_mode is None or mode == insecure_mode:
                        risks.append(f"不安全的加密组合: {enc}")

            # 检查硬编码密钥
            if impl.key_source == KeySource.HARDCODED and impl.hardcoded_key:
                risks.append("使用硬编码密钥 - 安全风险")

        # 检查无加密
        if not self.result.implementations:
            risks.append("未检测到加密实现")

        self.result.vulnerabilities = risks

        # 风险等级
        if len(risks) >= 3:
            self.result.risk_level = "critical"
        elif len(risks) == 2:
            self.result.risk_level = "high"
        elif len(risks) == 1:
            self.result.risk_level = "medium"
        else:
            self.result.risk_level = "low"

    def _generate_recommendations(self) -> None:
        """生成建议"""
        recommendations = []

        for impl in self.result.implementations:
            # 加密类型建议
            if impl.encryption_type == EncryptionType.RC4:
                recommendations.append("停止使用RC4，改用AES或ChaCha20")

            # 模式建议
            if impl.mode == EncryptionMode.ECB:
                recommendations.append("ECB模式不安全，建议改用GCM或CBC")

            # 密钥建议
            if impl.key_source == KeySource.HARDCODED:
                recommendations.append("避免硬编码密钥，考虑服务器协商或用户派生")

        # 无实现时的建议
        if not self.result.implementations:
            recommendations.append("建议运行时分析以发现动态加密")

        self.result.recommendations = recommendations

    def _calculate_completeness(self) -> None:
        """计算分析完整性"""
        score = 0.0

        if self.result.implementations:
            score += 0.3
        if self.result.extracted_keys:
            score += 0.2
        if self.result.base64_encoded_data:
            score += 0.15
        if self.result.decryption_scripts:
            score += 0.2
        if self.result.key_derivation_chain:
            score += 0.15

        self.result.analysis_completeness = score


# ==================== 便捷函数 ====================


def analyze_apk_decryption(
    file_path: str,
    smali_code: Optional[Dict[str, str]] = None,
    strings: Optional[List[str]] = None,
    native_strings: Optional[List[str]] = None,
    runtime_keys: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    便捷函数：分析APK解密协议

    Args:
        file_path: APK路径
        smali_code: Smali代码
        strings: 字符串列表
        native_strings: Native字符串
        runtime_keys: 运行时捕获的密钥

    Returns:
        分析结果字典
    """
    analyzer = APKDecryptionAnalyzer()
    result = analyzer.analyze(file_path, smali_code, strings, native_strings)

    if runtime_keys:
        analyzer.add_runtime_keys(runtime_keys)

    return {
        "file_path": result.file_path,
        "implementations": [
            {
                "type": impl.encryption_type.value,
                "algorithm": impl.algorithm,
                "mode": impl.mode.value if impl.mode != EncryptionMode.UNKNOWN else "unknown",
                "key_length": impl.key_length,
                "key_source": impl.key_source.value,
                "class_name": impl.class_name,
                "confidence": impl.confidence,
            }
            for impl in result.implementations
        ],
        "extracted_keys": result.extracted_keys,
        "key_derivation_chain": result.key_derivation_chain,
        "base64_encoded_data": result.base64_encoded_data[:10],  # 限制数量
        "custom_encryption_methods": result.custom_encryption_methods,
        "decryption_scripts": [
            {
                "language": s.language,
                "description": s.description,
                "dependencies": s.dependencies,
                "usage": s.usage,
            }
            for s in result.decryption_scripts
        ],
        "risk_level": result.risk_level,
        "vulnerabilities": result.vulnerabilities,
        "recommendations": result.recommendations,
        "analysis_completeness": result.analysis_completeness,
    }


if __name__ == "__main__":
    # 示例使用
    result = analyze_apk_decryption(
        file_path="sample.apk",
        strings=[
            "AES/CBC/PKCS5Padding",
            "SecretKeySpec",
            "IvParameterSpec",
            "PBKDF2WithHmacSHA256",
        ],
    )

    print(json.dumps(result, indent=2, ensure_ascii=False))
