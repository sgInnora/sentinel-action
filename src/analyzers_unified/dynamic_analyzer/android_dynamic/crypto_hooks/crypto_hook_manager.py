#!/usr/bin/env python3

"""
加密API监控增强模块
=================

提供深度加密操作监控和分析功能，包括：
- 加密算法检测和安全性评估
- 密钥生成和管理监控
- 加密强度分析
- 常见加密漏洞检测
- 硬编码密钥检测
- 弱加密算法识别
- 随机数生成质量评估
"""

import asyncio
import hashlib
import json
import logging
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Dict, List, Optional, Set


logger = logging.getLogger(__name__)


class CryptoStrength(Enum):
    """加密强度评级"""

    WEAK = "weak"  # 弱加密
    MODERATE = "moderate"  # 中等强度
    STRONG = "strong"  # 强加密
    UNKNOWN = "unknown"  # 未知


class CryptoVulnerability(Enum):
    """加密漏洞类型"""

    WEAK_ALGORITHM = "weak_algorithm"  # 弱加密算法
    HARDCODED_KEY = "hardcoded_key"  # 硬编码密钥
    WEAK_KEY_SIZE = "weak_key_size"  # 密钥长度不足
    WEAK_RANDOM = "weak_random"  # 弱随机数
    ECB_MODE = "ecb_mode"  # ECB模式
    NO_SALT = "no_salt"  # 无盐值
    WEAK_HASH = "weak_hash"  # 弱哈希算法
    INSUFFICIENT_ITERATIONS = "insufficient_iterations"  # 迭代次数不足


@dataclass
class CryptoOperation:
    """加密操作记录"""

    operation_id: str
    operation_type: str  # encrypt, decrypt, hash, keygen, etc.
    algorithm: str
    key_size: int
    mode: Optional[str] = None
    padding: Optional[str] = None
    iv_length: Optional[int] = None
    salt_length: Optional[int] = None
    iterations: Optional[int] = None
    timestamp: datetime = field(default_factory=datetime.now)
    thread_id: Optional[int] = None
    caller_method: Optional[str] = None
    stack_trace: Optional[str] = None
    strength: CryptoStrength = CryptoStrength.UNKNOWN
    vulnerabilities: List[CryptoVulnerability] = field(default_factory=list)
    data_size: int = 0
    execution_time: float = 0.0
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class CryptoKeyInfo:
    """密钥信息"""

    key_id: str
    algorithm: str
    key_size: int
    key_type: str  # symmetric, asymmetric, hash
    is_hardcoded: bool
    source_location: Optional[str] = None
    usage_count: int = 0
    first_seen: datetime = field(default_factory=datetime.now)
    last_used: datetime = field(default_factory=datetime.now)
    strength: CryptoStrength = CryptoStrength.UNKNOWN
    metadata: Dict[str, Any] = field(default_factory=dict)


class CryptoHookManager:
    """加密Hook管理器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化加密Hook管理器

        Args:
            config: 配置选项
        """
        self.config = config or {}

        # 加密操作记录
        self.operations: List[CryptoOperation] = []
        self.keys_registry: Dict[str, CryptoKeyInfo] = {}

        # 监控统计
        self.operation_counts = defaultdict(int)
        self.algorithm_usage = defaultdict(int)
        self.vulnerability_counts = defaultdict(int)

        # 安全配置
        self.weak_algorithms = {"DES", "RC4", "MD5", "SHA1", "3DES"}
        self.strong_algorithms = {"AES", "ChaCha20", "SHA256", "SHA384", "SHA512", "RSA", "ECDSA"}
        self.minimum_key_sizes = {"AES": 128, "RSA": 2048, "ECDSA": 256, "DH": 2048}

        # 回调函数
        self.operation_callbacks: List[Callable] = []
        self.vulnerability_callbacks: List[Callable] = []

        logger.info("加密Hook管理器初始化完成")

    def generate_crypto_hook_script(self) -> str:
        """生成加密监控Hook脚本"""
        script_template = """
// 加密操作深度监控脚本
// 生成时间: {timestamp}

Java.perform(function() {{
    console.log("🔐 加密监控Hook已加载");

    var cryptoHookManager = {{
        operations: [],
        keyRegistry: {{}},
        sessionId: "{session_id}",

        // 记录加密操作
        recordOperation: function(opData) {{
            this.operations.push(opData);

            // 分析安全性
            var analysis = this.analyzeOperation(opData);
            opData.strength = analysis.strength;
            opData.vulnerabilities = analysis.vulnerabilities;

            // 发送数据
            send({{
                type: "crypto_operation",
                session_id: this.sessionId,
                operation: opData,
                analysis: analysis,
                timestamp: new Date().toISOString()
            }});
        }},

        // 分析加密操作安全性
        analyzeOperation: function(opData) {{
            var vulnerabilities = [];
            var strength = "unknown";

            // 检查弱算法
            var weakAlgorithms = ["DES", "RC4", "MD5", "SHA1", "3DES"];
            if (weakAlgorithms.indexOf(opData.algorithm) !== -1) {{
                vulnerabilities.push("weak_algorithm");
                strength = "weak";
            }}

            // 检查密钥长度
            if (opData.algorithm === "AES" && opData.key_size < 128) {{
                vulnerabilities.push("weak_key_size");
                strength = "weak";
            }} else if (opData.algorithm === "RSA" && opData.key_size < 2048) {{
                vulnerabilities.push("weak_key_size");
                strength = "weak";
            }}

            // 检查ECB模式
            if (opData.mode === "ECB") {{
                vulnerabilities.push("ecb_mode");
                if (strength !== "weak") strength = "moderate";
            }}

            // 检查迭代次数
            if (opData.iterations && opData.iterations < 10000) {{
                vulnerabilities.push("insufficient_iterations");
                if (strength !== "weak") strength = "moderate";
            }}

            // 如果没有发现问题，判定为强加密
            if (vulnerabilities.length === 0) {{
                var strongAlgorithms = ["AES", "ChaCha20", "SHA256", "SHA384", "SHA512"];
                if (strongAlgorithms.indexOf(opData.algorithm) !== -1) {{
                    strength = "strong";
                }}
            }}

            return {{
                strength: strength,
                vulnerabilities: vulnerabilities,
                risk_score: this.calculateRiskScore(vulnerabilities),
                recommendations: this.generateRecommendations(vulnerabilities)
            }};
        }},

        // 计算风险评分
        calculateRiskScore: function(vulnerabilities) {{
            var baseScore = 0;
            var weightMap = {{
                "weak_algorithm": 8,
                "hardcoded_key": 9,
                "weak_key_size": 7,
                "weak_random": 6,
                "ecb_mode": 5,
                "no_salt": 4,
                "weak_hash": 6,
                "insufficient_iterations": 3
            }};

            for (var i = 0; i < vulnerabilities.length; i++) {{
                baseScore += weightMap[vulnerabilities[i]] || 2;
            }}

            return Math.min(baseScore, 10);
        }},

        // 生成安全建议
        generateRecommendations: function(vulnerabilities) {{
            var recommendations = [];

            if (vulnerabilities.indexOf("weak_algorithm") !== -1) {{
                recommendations.push("使用强加密算法如AES-256、ChaCha20等");
            }}
            if (vulnerabilities.indexOf("weak_key_size") !== -1) {{
                recommendations.push("增加密钥长度：AES至少128位，RSA至少2048位");
            }}
            if (vulnerabilities.indexOf("ecb_mode") !== -1) {{
                recommendations.push("避免使用ECB模式，推荐CBC、GCM模式");
            }}
            if (vulnerabilities.indexOf("insufficient_iterations") !== -1) {{
                recommendations.push("增加PBKDF2迭代次数至少10000次");
            }}

            return recommendations;
        }}
    }};

    // =============== 对称加密监控 ===============

    // Cipher类监控
    try {{
        var Cipher = Java.use("javax.crypto.Cipher");

        // getInstance监控
        Cipher.getInstance.overload("java.lang.String").implementation = function(algorithm) {{
            var startTime = Date.now();
            var result = this.getInstance(algorithm);

            // 解析算法信息
            var algInfo = this.parseAlgorithm(algorithm);

            cryptoHookManager.recordOperation({{
                operation_id: "cipher_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation_type: "cipher_init",
                algorithm: algInfo.algorithm,
                mode: algInfo.mode,
                padding: algInfo.padding,
                key_size: 0,
                thread_id: Process.getCurrentThreadId(),
                caller_method: "Cipher.getInstance",
                execution_time: Date.now() - startTime,
                metadata: {{
                    full_algorithm: algorithm,
                    cipher_instance: result.toString()
                }}
            }});

            return result;
        }};

        // doFinal监控
        Cipher.doFinal.overload("[B").implementation = function(input) {{
            var startTime = Date.now();
            var result = this.doFinal(input);

            var algorithm = this.getAlgorithm();
            var mode = this.getMode ? this.getMode() : "unknown";

            cryptoHookManager.recordOperation({{
                operation_id: "cipher_op_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation_type: this.getOpmode() === 1 ? "encrypt" : "decrypt",
                algorithm: algorithm,
                mode: mode,
                data_size: input.length,
                output_size: result.length,
                thread_id: Process.getCurrentThreadId(),
                caller_method: "Cipher.doFinal",
                execution_time: Date.now() - startTime,
                metadata: {{
                    opmode: this.getOpmode(),
                    provider: this.getProvider().getName()
                }}
            }});

            return result;
        }};

        // 添加算法解析辅助方法
        Cipher.parseAlgorithm = function(algorithm) {{
            var parts = algorithm.split("/");
            return {{
                algorithm: parts[0] || "unknown",
                mode: parts[1] || "unknown",
                padding: parts[2] || "unknown"
            }};
        }};

    }} catch (e) {{
        console.log("Cipher hook失败: " + e.message);
    }}

    // =============== 密钥生成监控 ===============

    // KeyGenerator监控
    try {{
        var KeyGenerator = Java.use("javax.crypto.KeyGenerator");

        KeyGenerator.generateKey.implementation = function() {{
            var startTime = Date.now();
            var algorithm = this.getAlgorithm();

            var result = this.generateKey();
            var keySize = result.getEncoded().length * 8;

            cryptoHookManager.recordOperation({{
                operation_id: "keygen_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation_type: "key_generation",
                algorithm: algorithm,
                key_size: keySize,
                thread_id: Process.getCurrentThreadId(),
                caller_method: "KeyGenerator.generateKey",
                execution_time: Date.now() - startTime,
                metadata: {{
                    key_format: result.getFormat(),
                    provider: this.getProvider().getName()
                }}
            }});

            return result;
        }};

    }} catch (e) {{
        console.log("KeyGenerator hook失败: " + e.message);
    }}

    // =============== 哈希算法监控 ===============

    // MessageDigest监控
    try {{
        var MessageDigest = Java.use("java.security.MessageDigest");

        MessageDigest.digest.overload("[B").implementation = function(input) {{
            var startTime = Date.now();
            var algorithm = this.getAlgorithm();

            var result = this.digest(input);

            cryptoHookManager.recordOperation({{
                operation_id: "hash_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation_type: "hash",
                algorithm: algorithm,
                data_size: input.length,
                key_size: result.length * 8,
                thread_id: Process.getCurrentThreadId(),
                caller_method: "MessageDigest.digest",
                execution_time: Date.now() - startTime,
                metadata: {{
                    provider: this.getProvider().getName(),
                    input_hash: this.bytesToHex(input.slice(0, Math.min(16, input.length)))
                }}
            }});

            return result;
        }};

        // 添加字节转十六进制辅助方法
        MessageDigest.bytesToHex = function(bytes) {{
            var hex = "";
            for (var i = 0; i < bytes.length; i++) {{
                hex += ("0" + (bytes[i] & 0xFF).toString(16)).slice(-2);
            }}
            return hex;
        }};

    }} catch (e) {{
        console.log("MessageDigest hook失败: " + e.message);
    }}

    // =============== MAC监控 ===============

    // Mac类监控
    try {{
        var Mac = Java.use("javax.crypto.Mac");

        Mac.doFinal.overload("[B").implementation = function(input) {{
            var startTime = Date.now();
            var algorithm = this.getAlgorithm();

            var result = this.doFinal(input);

            cryptoHookManager.recordOperation({{
                operation_id: "mac_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation_type: "mac",
                algorithm: algorithm,
                data_size: input.length,
                key_size: result.length * 8,
                thread_id: Process.getCurrentThreadId(),
                caller_method: "Mac.doFinal",
                execution_time: Date.now() - startTime,
                metadata: {{
                    provider: this.getProvider().getName()
                }}
            }});

            return result;
        }};

    }} catch (e) {{
        console.log("Mac hook失败: " + e.message);
    }}

    // =============== 随机数生成监控 ===============

    // SecureRandom监控
    try {{
        var SecureRandom = Java.use("java.security.SecureRandom");

        SecureRandom.nextBytes.implementation = function(bytes) {{
            var startTime = Date.now();

            this.nextBytes(bytes);

            cryptoHookManager.recordOperation({{
                operation_id: "random_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation_type: "random_generation",
                algorithm: this.getAlgorithm(),
                data_size: bytes.length,
                thread_id: Process.getCurrentThreadId(),
                caller_method: "SecureRandom.nextBytes",
                execution_time: Date.now() - startTime,
                metadata: {{
                    provider: this.getProvider().getName(),
                    entropy_estimate: this.estimateEntropy(bytes)
                }}
            }});
        }};

        // 添加熵估算方法
        SecureRandom.estimateEntropy = function(bytes) {{
            var counts = {{}};
            for (var i = 0; i < bytes.length; i++) {{
                var b = bytes[i] & 0xFF;
                counts[b] = (counts[b] || 0) + 1;
            }}

            var entropy = 0;
            var total = bytes.length;
            for (var b in counts) {{
                var p = counts[b] / total;
                entropy -= p * Math.log2(p);
            }}

            return entropy;
        }};

    }} catch (e) {{
        console.log("SecureRandom hook失败: " + e.message);
    }}

    // =============== PBKDF2监控 ===============

    // SecretKeyFactory监控
    try {{
        var SecretKeyFactory = Java.use("javax.crypto.spec.SecretKeyFactory");
        var PBEKeySpec = Java.use("javax.crypto.spec.PBEKeySpec");

        SecretKeyFactory.generateSecret.implementation = function(keySpec) {{
            var startTime = Date.now();
            var algorithm = this.getAlgorithm();

            var iterations = 0;
            var saltLength = 0;
            var keyLength = 0;

            // 检查是否为PBEKeySpec
            try {{
                if (keySpec.$className === "javax.crypto.spec.PBEKeySpec") {{
                    iterations = keySpec.getIterationCount();
                    var salt = keySpec.getSalt();
                    saltLength = salt ? salt.length : 0;
                    keyLength = keySpec.getKeyLength();
                }}
            }} catch (e) {{
                // 忽略类型检查错误
            }}

            var result = this.generateSecret(keySpec);

            cryptoHookManager.recordOperation({{
                operation_id: "pbkdf2_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation_type: "key_derivation",
                algorithm: algorithm,
                key_size: keyLength,
                iterations: iterations,
                salt_length: saltLength,
                thread_id: Process.getCurrentThreadId(),
                caller_method: "SecretKeyFactory.generateSecret",
                execution_time: Date.now() - startTime,
                metadata: {{
                    provider: this.getProvider().getName(),
                    spec_type: keySpec.$className
                }}
            }});

            return result;
        }};

    }} catch (e) {{
        console.log("SecretKeyFactory hook失败: " + e.message);
    }}

    // =============== 硬编码密钥检测 ===============

    // SecretKeySpec监控
    try {{
        var SecretKeySpec = Java.use("javax.crypto.spec.SecretKeySpec");

        SecretKeySpec.$init.overload("[B", "java.lang.String").implementation = function(key, algorithm) {{
            var keyHex = "";
            for (var i = 0; i < Math.min(key.length, 32); i++) {{
                keyHex += ("0" + (key[i] & 0xFF).toString(16)).slice(-2);
            }}

            // 检测可能的硬编码密钥模式
            var isHardcoded = this.detectHardcodedKey(keyHex, key.length);

            cryptoHookManager.recordOperation({{
                operation_id: "keyspec_" + Date.now() + "_" + Math.random().toString(36).substr(2, 9),
                operation_type: "key_creation",
                algorithm: algorithm,
                key_size: key.length * 8,
                thread_id: Process.getCurrentThreadId(),
                caller_method: "SecretKeySpec.<init>",
                metadata: {{
                    key_preview: keyHex.substring(0, 16) + "...",
                    is_hardcoded: isHardcoded,
                    key_pattern: this.analyzeKeyPattern(key)
                }}
            }});

            if (isHardcoded) {{
                send({{
                    type: "crypto_vulnerability",
                    vulnerability_type: "hardcoded_key",
                    algorithm: algorithm,
                    key_size: key.length * 8,
                    severity: "high",
                    timestamp: new Date().toISOString()
                }});
            }}

            return this.$init(key, algorithm);
        }};

        // 硬编码密钥检测方法
        SecretKeySpec.detectHardcodedKey = function(keyHex, keyLength) {{
            // 检查常见模式
            var patterns = [
                /^0+$/,                    // 全零
                /^f+$/,                    // 全FF
                /^(.)\\1+$/,               // 重复字符
                /^(0123456789abcdef)+$/,   // 顺序模式
                /^(fedcba9876543210)+$/    // 逆序模式
            ];

            for (var i = 0; i < patterns.length; i++) {{
                if (patterns[i].test(keyHex)) {{
                    return true;
                }}
            }}

            // 检查熵值
            var entropy = this.calculateEntropy(keyHex);
            return entropy < 3.5; // 低熵值可能表示硬编码
        }};

        // 密钥模式分析
        SecretKeySpec.analyzeKeyPattern = function(key) {{
            var patterns = [];

            // 检查重复字节
            var repeats = 0;
            for (var i = 1; i < key.length; i++) {{
                if (key[i] === key[i-1]) repeats++;
            }}

            if (repeats > key.length * 0.7) {{
                patterns.push("high_repetition");
            }}

            // 检查递增/递减序列
            var increasing = 0, decreasing = 0;
            for (var i = 1; i < key.length; i++) {{
                if (key[i] > key[i-1]) increasing++;
                if (key[i] < key[i-1]) decreasing++;
            }}

            if (increasing > key.length * 0.8) patterns.push("increasing_sequence");
            if (decreasing > key.length * 0.8) patterns.push("decreasing_sequence");

            return patterns;
        }};

        // 熵值计算
        SecretKeySpec.calculateEntropy = function(hexString) {{
            var counts = {{}};
            for (var i = 0; i < hexString.length; i++) {{
                var c = hexString[i];
                counts[c] = (counts[c] || 0) + 1;
            }}

            var entropy = 0;
            var total = hexString.length;
            for (var c in counts) {{
                var p = counts[c] / total;
                entropy -= p * Math.log2(p);
            }}

            return entropy;
        }};

    }} catch (e) {{
        console.log("SecretKeySpec hook失败: " + e.message);
    }}

    console.log("🔐 加密监控Hook设置完成");
}});
        """

        return script_template.format(
            timestamp=datetime.now().isoformat(), session_id=f"crypto_session_{int(time.time())}"
        )

    def analyze_crypto_operation(self, operation_data: Dict[str, Any]) -> Dict[str, Any]:
        """分析加密操作的安全性"""
        operation = CryptoOperation(**operation_data["operation"])

        # 评估算法强度
        if operation.algorithm in self.weak_algorithms:
            operation.strength = CryptoStrength.WEAK
            operation.vulnerabilities.append(CryptoVulnerability.WEAK_ALGORITHM)
        elif operation.algorithm in self.strong_algorithms:
            operation.strength = CryptoStrength.STRONG
        else:
            operation.strength = CryptoStrength.MODERATE

        # 检查密钥长度
        min_size = self.minimum_key_sizes.get(operation.algorithm, 0)
        if min_size > 0 and operation.key_size < min_size:
            operation.vulnerabilities.append(CryptoVulnerability.WEAK_KEY_SIZE)
            operation.strength = CryptoStrength.WEAK

        # 检查加密模式
        if operation.mode == "ECB":
            operation.vulnerabilities.append(CryptoVulnerability.ECB_MODE)

        # 检查迭代次数
        if operation.iterations and operation.iterations < 10000:
            operation.vulnerabilities.append(CryptoVulnerability.INSUFFICIENT_ITERATIONS)

        # 记录操作
        self.operations.append(operation)
        self.operation_counts[operation.operation_type] += 1
        self.algorithm_usage[operation.algorithm] += 1

        # 统计漏洞
        for vuln in operation.vulnerabilities:
            self.vulnerability_counts[vuln] += 1

        # 调用回调函数
        for callback in self.operation_callbacks:
            try:
                callback(operation)
            except Exception as e:
                logger.error(f"操作回调执行失败: {e}")

        # 如果发现漏洞，触发漏洞回调
        if operation.vulnerabilities:
            for callback in self.vulnerability_callbacks:
                try:
                    callback(operation)
                except Exception as e:
                    logger.error(f"漏洞回调执行失败: {e}")

        return {
            "operation_id": operation.operation_id,
            "strength": operation.strength.value,
            "vulnerabilities": [v.value for v in operation.vulnerabilities],
            "risk_score": self._calculate_risk_score(operation.vulnerabilities),
            "recommendations": self._generate_recommendations(operation.vulnerabilities),
        }

    def _calculate_risk_score(self, vulnerabilities: List[CryptoVulnerability]) -> int:
        """计算风险评分 (0-10)"""
        score_map = {
            CryptoVulnerability.WEAK_ALGORITHM: 8,
            CryptoVulnerability.HARDCODED_KEY: 9,
            CryptoVulnerability.WEAK_KEY_SIZE: 7,
            CryptoVulnerability.WEAK_RANDOM: 6,
            CryptoVulnerability.ECB_MODE: 5,
            CryptoVulnerability.NO_SALT: 4,
            CryptoVulnerability.WEAK_HASH: 6,
            CryptoVulnerability.INSUFFICIENT_ITERATIONS: 3,
        }

        total_score = sum(score_map.get(vuln, 2) for vuln in vulnerabilities)
        return min(total_score, 10)

    def _generate_recommendations(self, vulnerabilities: List[CryptoVulnerability]) -> List[str]:
        """生成安全建议"""
        recommendations = []

        if CryptoVulnerability.WEAK_ALGORITHM in vulnerabilities:
            recommendations.append("使用强加密算法如AES-256、ChaCha20等")

        if CryptoVulnerability.WEAK_KEY_SIZE in vulnerabilities:
            recommendations.append("增加密钥长度：AES至少128位，RSA至少2048位")

        if CryptoVulnerability.ECB_MODE in vulnerabilities:
            recommendations.append("避免使用ECB模式，推荐CBC、GCM模式")

        if CryptoVulnerability.HARDCODED_KEY in vulnerabilities:
            recommendations.append("避免硬编码密钥，使用安全的密钥管理方案")

        if CryptoVulnerability.INSUFFICIENT_ITERATIONS in vulnerabilities:
            recommendations.append("增加PBKDF2迭代次数至少10000次")

        if CryptoVulnerability.WEAK_RANDOM in vulnerabilities:
            recommendations.append("使用SecureRandom生成高质量随机数")

        return recommendations

    def get_crypto_analysis_report(self) -> Dict[str, Any]:
        """获取加密分析报告"""
        total_operations = len(self.operations)

        if total_operations == 0:
            return {"summary": "暂无加密操作数据", "total_operations": 0}

        # 统计强度分布
        strength_counts = defaultdict(int)
        for op in self.operations:
            strength_counts[op.strength.value] += 1

        # 计算安全评分
        weak_operations = strength_counts["weak"]
        security_score = max(0, 100 - (weak_operations / total_operations * 100))

        # 最常用算法
        top_algorithms = sorted(self.algorithm_usage.items(), key=lambda x: x[1], reverse=True)[:5]

        # 最常见漏洞
        top_vulnerabilities = sorted(
            self.vulnerability_counts.items(), key=lambda x: x[1], reverse=True
        )[:5]

        return {
            "summary": {
                "total_operations": total_operations,
                "security_score": round(security_score, 1),
                "risk_level": self._get_risk_level(security_score),
                "vulnerable_operations": sum(1 for op in self.operations if op.vulnerabilities),
            },
            "strength_distribution": dict(strength_counts),
            "algorithm_usage": dict(top_algorithms),
            "top_vulnerabilities": [
                {"type": vuln.value, "count": count} for vuln, count in top_vulnerabilities
            ],
            "operation_types": dict(self.operation_counts),
            "recommendations": self._get_general_recommendations(),
        }

    def _get_risk_level(self, security_score: float) -> str:
        """获取风险等级"""
        if security_score >= 80:
            return "低风险"
        if security_score >= 60:
            return "中风险"
        if security_score >= 40:
            return "高风险"
        return "极高风险"

    def _get_general_recommendations(self) -> List[str]:
        """获取通用安全建议"""
        recommendations = [
            "使用业界认可的强加密算法（AES-256、RSA-2048+、ECDSA-256+）",
            "避免使用弱加密算法（DES、3DES、RC4、MD5、SHA1）",
            "使用安全的加密模式（避免ECB，推荐GCM、CBC）",
            "实施适当的密钥管理策略，避免硬编码密钥",
            "为密码派生函数使用足够的迭代次数（PBKDF2 > 10000次）",
            "使用SecureRandom生成高质量随机数和盐值",
            "定期审计和更新加密实现",
        ]
        return recommendations

    def add_operation_callback(self, callback: Callable[[CryptoOperation], None]) -> None:
        """添加操作回调"""
        self.operation_callbacks.append(callback)

    def add_vulnerability_callback(self, callback: Callable[[CryptoOperation], None]) -> None:
        """添加漏洞回调"""
        self.vulnerability_callbacks.append(callback)

    def export_operations(self, file_path: str) -> bool:
        """导出操作记录"""
        try:
            data = {
                "metadata": {
                    "export_time": datetime.now().isoformat(),
                    "total_operations": len(self.operations),
                    "config": self.config,
                },
                "operations": [
                    {
                        "operation_id": op.operation_id,
                        "operation_type": op.operation_type,
                        "algorithm": op.algorithm,
                        "key_size": op.key_size,
                        "mode": op.mode,
                        "padding": op.padding,
                        "timestamp": op.timestamp.isoformat(),
                        "strength": op.strength.value,
                        "vulnerabilities": [v.value for v in op.vulnerabilities],
                        "execution_time": op.execution_time,
                        "metadata": op.metadata,
                    }
                    for op in self.operations
                ],
                "statistics": {
                    "operation_counts": dict(self.operation_counts),
                    "algorithm_usage": dict(self.algorithm_usage),
                    "vulnerability_counts": {
                        k.value: v for k, v in self.vulnerability_counts.items()
                    },
                },
            }

            with open(file_path, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.info(f"加密操作记录导出成功: {file_path}")
            return True

        except Exception as e:
            logger.error(f"导出操作记录失败: {e}")
            return False
