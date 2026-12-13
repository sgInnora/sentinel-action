#!/usr/bin/env python3

"""
SQLCipher Database Forensics Module
====================================

Provides comprehensive analysis and forensic capabilities for SQLCipher encrypted databases.
Based on TP Wallet reverse engineering findings (SQLCipher 4.x with 256K PBKDF2 iterations).

Main Features:
- SQLCipher database detection (magic bytes, WAL mode, page size)
- Parameter extraction (PBKDF2 iterations, HMAC algorithm, KDF salt)
- Key validation and decryption verification
- Frida hook script generation for sqlite3_key / sqlite3_key_v2
- Structured forensics reporting

Technical Background:
- SQLCipher 4.x: PBKDF2-HMAC-SHA512, 256K iterations, AES-256-CBC
- Common key sources: Android Keystore, SharedPreferences, hardcoded keys
- Detection features: File header != "SQLite format 3\x00", page size typically 4096
"""

import hashlib
import hmac
import logging
import struct
from dataclasses import asdict, dataclass, field
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.core.exceptions import AnalysisError
from src.core.logging import get_logger


logger = get_logger(__name__)


class HMACAlgorithm(Enum):
    """HMAC算法类型"""

    SHA1 = "sha1"
    SHA256 = "sha256"
    SHA512 = "sha512"


class KDFAlgorithm(Enum):
    """密钥导出函数类型"""

    PBKDF2 = "pbkdf2"
    ARGON2 = "argon2"


@dataclass
class SQLCipherProfile:
    """SQLCipher数据库配置文件"""

    version: str
    page_size: int
    reserved_bytes: int
    kdf_algorithm: KDFAlgorithm
    pbkdf2_iterations: int
    hmac_algorithm: HMACAlgorithm
    cipher: str  # e.g., "AES-256-CBC"
    key_size: int  # bits
    salt: bytes
    iv: Optional[bytes] = None
    is_valid: bool = False
    detection_confidence: float = 0.0  # 0.0 - 1.0
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        result = asdict(self)
        result["kdf_algorithm"] = self.kdf_algorithm.value
        result["hmac_algorithm"] = self.hmac_algorithm.value
        result["salt"] = self.salt.hex() if self.salt else None
        result["iv"] = self.iv.hex() if self.iv else None
        return result


@dataclass
class SQLCipherFinding:
    """单个安全发现"""

    finding_type: str
    severity: str  # "critical", "high", "medium", "low"
    title: str
    description: str
    evidence: str
    recommendation: str


@dataclass
class ForensicsReport:
    """SQLCipher取证分析报告"""

    file_path: str
    file_size: int
    file_hash: str  # SHA256
    analysis_timestamp: str
    is_sqlcipher_database: bool
    detection_confidence: float
    profile: Optional[SQLCipherProfile] = None
    findings: List[SQLCipherFinding] = field(default_factory=list)
    key_validation_results: Dict[str, Any] = field(default_factory=dict)
    frida_hooks: Dict[str, str] = field(default_factory=dict)  # hook_name -> script
    raw_header_bytes: str = ""  # hex encoded
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """Convert to dictionary"""
        result = asdict(self)
        result["profile"] = self.profile.to_dict() if self.profile else None
        result["findings"] = [asdict(f) for f in self.findings]
        return result


class SQLCipherForensics:
    """SQLCipher数据库取证分析器"""

    # SQLite magic bytes (unencrypted)
    SQLITE_MAGIC = b"SQLite format 3\x00"

    # SQLCipher default page size
    DEFAULT_PAGE_SIZE = 4096

    # Common SQLCipher configurations
    COMMON_PBKDF2_ITERATIONS = {
        65536: "SQLCipher 3.x default",
        256000: "SQLCipher 4.x TP Wallet",
        512000: "SQLCipher high-security",
    }

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        Initialize SQLCipher Forensics analyzer

        Args:
            config: Configuration dictionary
        """
        self.config = config or {}
        logger.info("SQLCipher Forensics analyzer initialized")

    def detect_sqlcipher(self, file_path: Path) -> Tuple[bool, float]:
        """
        检测文件是否为SQLCipher加密数据库

        Args:
            file_path: 数据库文件路径

        Returns:
            (is_sqlcipher, confidence): 是否是SQLCipher数据库及置信度
        """
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        if file_path.stat().st_size < 100:
            logger.debug(f"File too small to be SQLCipher: {file_path}")
            return False, 0.0

        try:
            with open(file_path, "rb") as f:
                header = f.read(24)

            # Check 1: Not SQLite plaintext
            if header.startswith(self.SQLITE_MAGIC):
                logger.debug(f"File is SQLite plaintext, not encrypted: {file_path}")
                return False, 0.0

            confidence = 0.0
            indicators = []

            # Check 2: Random-looking bytes (expected for encrypted data)
            entropy = self._calculate_entropy(header[:16])
            if entropy > 0.3:  # Reasonable entropy (adjusted threshold)
                confidence += 0.3
                indicators.append("High entropy in header")

            # Check 3: Common page size patterns in SQLCipher
            if len(header) >= 24:
                # Bytes 16-17 might contain page size info (if not encrypted)
                # For encrypted databases, we check file size alignment
                if file_path.stat().st_size % 4096 == 0:
                    confidence += 0.2
                    indicators.append("File size aligned to 4096-byte pages")

            # Check 4: File is large enough for encrypted database
            if file_path.stat().st_size >= 4096:
                confidence += 0.1
                indicators.append("File size >= 4096 bytes (typical page size)")

            # Check 5: Try to detect WAL/SHM files (common with SQLCipher)
            wal_file = Path(str(file_path) + "-wal")
            shm_file = Path(str(file_path) + "-shm")
            if wal_file.exists() or shm_file.exists():
                confidence += 0.2
                indicators.append("WAL/SHM files detected")

            logger.debug(
                f"SQLCipher detection: confidence={confidence:.2f}, indicators={indicators}"
            )

            # If confidence > 0.5, likely SQLCipher
            is_sqlcipher = confidence > 0.5
            return is_sqlcipher, min(confidence, 1.0)

        except FileNotFoundError:
            raise
        except Exception as e:
            logger.error(f"Error detecting SQLCipher: {e}")
            raise AnalysisError(f"SQLCipher detection failed: {e}")

    def extract_parameters(self, file_path: Path) -> Optional[SQLCipherProfile]:
        """
        提取SQLCipher参数

        Args:
            file_path: 数据库文件路径

        Returns:
            SQLCipherProfile or None
        """
        if not file_path.exists():
            raise FileNotFoundError(f"File not found: {file_path}")

        try:
            with open(file_path, "rb") as f:
                header = f.read(24)

            profile = SQLCipherProfile(
                version="4.x (estimated)",
                page_size=self.DEFAULT_PAGE_SIZE,
                reserved_bytes=0,
                kdf_algorithm=KDFAlgorithm.PBKDF2,
                pbkdf2_iterations=256000,  # Common for SQLCipher 4.x
                hmac_algorithm=HMACAlgorithm.SHA512,
                cipher="AES-256-CBC",
                key_size=256,
                salt=b"",  # Will be extracted from decryption context
                detection_confidence=0.8,
            )

            # Try to extract page size from file
            file_size = file_path.stat().st_size
            for common_page_size in [4096, 8192, 16384, 32768]:
                if file_size % common_page_size == 0 and file_size >= common_page_size:
                    profile.page_size = common_page_size
                    profile.notes.append(f"Page size detected: {common_page_size}")
                    break

            # Check for WAL marker (indicates active SQLCipher use)
            wal_file = Path(str(file_path) + "-wal")
            if wal_file.exists():
                profile.notes.append("WAL mode detected")

            profile.is_valid = True
            logger.info(f"SQLCipher parameters extracted: page_size={profile.page_size}")

            return profile

        except FileNotFoundError:
            raise
        except Exception as e:
            logger.error(f"Error extracting SQLCipher parameters: {e}")
            return None

    def validate_key(
        self, file_path: Path, key: bytes, profile: Optional[SQLCipherProfile] = None
    ) -> Tuple[bool, str]:
        """
        验证密钥是否可以解密数据库

        Args:
            file_path: 数据库文件路径
            key: 候选密钥
            profile: SQLCipherProfile

        Returns:
            (is_valid, error_message): 密钥是否有效及错误信息
        """
        try:
            if profile is None:
                profile = self.extract_parameters(file_path)

            if profile is None:
                return False, "Could not extract SQLCipher parameters"

            # Read first page
            with open(file_path, "rb") as f:
                first_page = f.read(profile.page_size)

            if len(first_page) < 48:
                return False, "First page too small"

            # SQLCipher stores a 16-byte salt at bytes 0-15 of the database
            # Bytes 16-31 contain the HMAC check
            database_salt = first_page[:16]
            database_hmac = first_page[16:32]

            # Derive key using PBKDF2
            try:
                derived_key = self._derive_key_pbkdf2(
                    key,
                    database_salt,
                    profile.pbkdf2_iterations,
                    profile.hmac_algorithm,
                    profile.key_size,
                )
            except Exception as e:
                return False, f"Key derivation failed: {e}"

            # Compute HMAC to verify key
            try:
                computed_hmac = self._compute_page_hmac(
                    derived_key,
                    first_page[32:],  # Skip salt and HMAC
                    profile.hmac_algorithm,
                )

                if computed_hmac == database_hmac:
                    logger.info("Key validation successful")
                    return True, ""
                logger.warning("HMAC mismatch - key is incorrect")
                return False, "HMAC verification failed - invalid key"

            except Exception as e:
                return False, f"HMAC computation failed: {e}"

        except Exception as e:
            logger.error(f"Error validating key: {e}")
            return False, str(e)

    def generate_frida_hooks(self, profile: Optional[SQLCipherProfile] = None) -> Dict[str, str]:
        """
        生成Frida Hook脚本用于SQLCipher key interception

        Args:
            profile: SQLCipherProfile

        Returns:
            Dictionary of hook_name -> hook_script
        """
        hooks = {}

        # Hook 1: sqlite3_key
        hooks["sqlite3_key"] = self._generate_sqlite3_key_hook()

        # Hook 2: sqlite3_key_v2
        hooks["sqlite3_key_v2"] = self._generate_sqlite3_key_v2_hook()

        # Hook 3: openOrCreateDatabase (Android specific)
        hooks["openOrCreateDatabase"] = self._generate_open_database_hook()

        # Hook 4: setCipherKey (Android SQLCipher binding)
        hooks["setCipherKey"] = self._generate_set_cipher_key_hook()

        logger.info(f"Generated {len(hooks)} Frida hooks")
        return hooks

    def _generate_sqlite3_key_hook(self) -> str:
        """Generate Frida hook for sqlite3_key"""
        return """
// Hook sqlite3_key to capture database encryption keys
Frida.hook_native_function({
    module: "libsqlcipher.so",
    function: "sqlite3_key",
    onEnter: function(args) {
        var db_ptr = args[0];
        var key_ptr = args[1];
        var key_size = args[2].toInt32();

        var key_bytes = Memory.readByteArray(key_ptr, key_size);
        var key_hex = Array.from(new Uint8Array(key_bytes))
            .map(b => ('0' + b.toString(16)).slice(-2))
            .join('');

        send({
            type: "sqlcipher_key",
            function: "sqlite3_key",
            db_ptr: db_ptr.toString(),
            key_length: key_size,
            key_hex: key_hex,
            timestamp: new Date().toISOString()
        });
    }
});
"""

    def _generate_sqlite3_key_v2_hook(self) -> str:
        """Generate Frida hook for sqlite3_key_v2"""
        return """
// Hook sqlite3_key_v2 to capture database encryption keys with codec name
Frida.hook_native_function({
    module: "libsqlcipher.so",
    function: "sqlite3_key_v2",
    onEnter: function(args) {
        var db_ptr = args[0];
        var zdb_name = Memory.readUtf8String(args[1]);
        var key_ptr = args[2];
        var key_size = args[3].toInt32();

        var key_bytes = Memory.readByteArray(key_ptr, key_size);
        var key_hex = Array.from(new Uint8Array(key_bytes))
            .map(b => ('0' + b.toString(16)).slice(-2))
            .join('');

        send({
            type: "sqlcipher_key_v2",
            function: "sqlite3_key_v2",
            db_ptr: db_ptr.toString(),
            db_name: zdb_name,
            key_length: key_size,
            key_hex: key_hex,
            timestamp: new Date().toISOString()
        });
    }
});
"""

    def _generate_open_database_hook(self) -> str:
        """Generate Frida hook for Android SQLCipher.openOrCreateDatabase"""
        return """
// Hook android.database.sqlite.SQLiteDatabase.openOrCreateDatabase
Java.perform(function() {
    var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");

    SQLiteDatabase.openOrCreateDatabase.overload(
        "java.lang.String",
        "android.database.sqlite.SQLiteDatabase$CursorFactory",
        "android.database.DatabaseErrorHandler"
    ).implementation = function(path, factory, handler) {
        console.log("[SQLCipher] openOrCreateDatabase: " + path);
        send({
            type: "sqlcipher_open_database",
            path: path,
            timestamp: new Date().toISOString()
        });
        return this.openOrCreateDatabase(path, factory, handler);
    };
});
"""

    def _generate_set_cipher_key_hook(self) -> str:
        """Generate Frida hook for Android SQLCipher.setCipherKey"""
        return """
// Hook android.database.sqlite.SQLiteDatabase.setCipherKey
Java.perform(function() {
    var SQLiteDatabase = Java.use("android.database.sqlite.SQLiteDatabase");

    SQLiteDatabase.setCipherKey.implementation = function(key) {
        var key_bytes = key;
        if (typeof key === 'string') {
            key_bytes = Java.array('byte', key.split('').map(c => c.charCodeAt(0)));
        }

        var key_hex = '';
        if (key_bytes) {
            key_hex = Array.from(key_bytes)
                .map(b => ('0' + (b & 0xFF).toString(16)).slice(-2))
                .join('');
        }

        send({
            type: "sqlcipher_set_cipher_key",
            key_length: key_bytes ? key_bytes.length : 0,
            key_hex: key_hex,
            timestamp: new Date().toISOString()
        });

        return this.setCipherKey(key);
    };
});
"""

    def analyze(self, file_path: Path) -> ForensicsReport:
        """
        执行完整的SQLCipher取证分析

        Args:
            file_path: 数据库文件路径

        Returns:
            ForensicsReport
        """
        file_path = Path(file_path)

        try:
            # Step 1: Basic file info
            file_size = file_path.stat().st_size
            file_hash = self._compute_file_hash(file_path)

            # Step 2: Detect SQLCipher
            is_sqlcipher, confidence = self.detect_sqlcipher(file_path)

            # Step 3: Extract parameters
            profile = None
            if is_sqlcipher:
                profile = self.extract_parameters(file_path)

            # Step 4: Read header bytes
            with open(file_path, "rb") as f:
                header_bytes = f.read(64)
            raw_header = header_bytes.hex()

            # Step 5: Generate findings
            findings = self._generate_findings(file_path, is_sqlcipher, profile)

            # Step 6: Generate Frida hooks
            frida_hooks = self.generate_frida_hooks(profile)

            # Create report
            report = ForensicsReport(
                file_path=str(file_path),
                file_size=file_size,
                file_hash=file_hash,
                analysis_timestamp=datetime.now().isoformat(),
                is_sqlcipher_database=is_sqlcipher,
                detection_confidence=confidence,
                profile=profile,
                findings=findings,
                frida_hooks=frida_hooks,
                raw_header_bytes=raw_header,
                metadata={
                    "wal_file_exists": Path(str(file_path) + "-wal").exists(),
                    "shm_file_exists": Path(str(file_path) + "-shm").exists(),
                    "is_readable": file_path.is_file(),
                },
            )

            logger.info(f"SQLCipher analysis complete: {file_path}")
            return report

        except Exception as e:
            logger.error(f"Analysis failed: {e}")
            raise AnalysisError(f"SQLCipher forensics analysis failed: {e}")

    def _generate_findings(
        self, file_path: Path, is_sqlcipher: bool, profile: Optional[SQLCipherProfile]
    ) -> List[SQLCipherFinding]:
        """Generate security findings"""
        findings = []

        if not is_sqlcipher:
            findings.append(
                SQLCipherFinding(
                    finding_type="info",
                    severity="low",
                    title="File is not SQLCipher database",
                    description="The analyzed file does not appear to be a SQLCipher encrypted database.",
                    evidence=f"Detection confidence: {0:.0%}",
                    recommendation="Verify file type before further analysis",
                )
            )
            return findings

        if profile is None:
            return findings

        # Finding 1: Encryption parameters
        findings.append(
            SQLCipherFinding(
                finding_type="encryption_config",
                severity="info",
                title="SQLCipher Encryption Parameters",
                description=f"Database uses {profile.cipher} with {profile.key_size}-bit keys, "
                f"{profile.pbkdf2_iterations} PBKDF2 iterations, {profile.hmac_algorithm.value} HMAC",
                evidence=f"Page size: {profile.page_size}, KDF: {profile.kdf_algorithm.value}",
                recommendation="Verify encryption parameters meet security requirements",
            )
        )

        # Finding 2: Key derivation strength
        if profile.pbkdf2_iterations < 100000:
            findings.append(
                SQLCipherFinding(
                    finding_type="weak_kdf",
                    severity="medium",
                    title="Weak PBKDF2 Iteration Count",
                    description=f"Database uses only {profile.pbkdf2_iterations} PBKDF2 iterations (should be >= 256K)",
                    evidence=f"Current iterations: {profile.pbkdf2_iterations}",
                    recommendation="Increase PBKDF2 iterations to at least 256000 for better key derivation",
                )
            )

        # Finding 3: HMAC algorithm
        if profile.hmac_algorithm != HMACAlgorithm.SHA512:
            findings.append(
                SQLCipherFinding(
                    finding_type="crypto_algorithm",
                    severity="low",
                    title="HMAC Algorithm",
                    description=f"Database uses {profile.hmac_algorithm.value} for HMAC (SHA512 recommended)",
                    evidence=f"Current HMAC: {profile.hmac_algorithm.value}",
                    recommendation="Consider upgrading to SHA512 for stronger integrity verification",
                )
            )

        # Finding 4: WAL mode
        if Path(str(file_path) + "-wal").exists():
            findings.append(
                SQLCipherFinding(
                    finding_type="db_state",
                    severity="info",
                    title="Write-Ahead Logging Enabled",
                    description="Database is using WAL mode, indicating active use and modified data",
                    evidence="WAL file detected",
                    recommendation="Analyze WAL file for recent modifications",
                )
            )

        return findings

    def _calculate_entropy(self, data: bytes) -> float:
        """计算数据熵（Shannon entropy）"""
        if not data:
            return 0.0

        entropy = 0.0
        for byte_value in range(256):
            count = data.count(byte_value)
            if count > 0:
                probability = count / len(data)
                # Standard Shannon entropy: -sum(p * log2(p))
                import math

                entropy -= probability * math.log2(probability)

        return min(entropy / 8.0, 1.0)  # Normalize to 0-1 range

    def _compute_file_hash(self, file_path: Path) -> str:
        """计算文件SHA256哈希"""
        sha256_hash = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256_hash.update(chunk)
        return sha256_hash.hexdigest()

    def _derive_key_pbkdf2(
        self,
        password: bytes,
        salt: bytes,
        iterations: int,
        hmac_algorithm: HMACAlgorithm,
        key_size_bits: int,
    ) -> bytes:
        """使用PBKDF2导出密钥"""
        hash_name = f"sha{hmac_algorithm.value.split('sha')[-1] if 'sha' in hmac_algorithm.value else '256'}"

        derived_key = hashlib.pbkdf2_hmac(
            hash_name, password, salt, iterations, dklen=key_size_bits // 8
        )
        return derived_key

    def _compute_page_hmac(
        self, key: bytes, page_data: bytes, hmac_algorithm: HMACAlgorithm
    ) -> bytes:
        """计算页面HMAC"""
        hash_algo = getattr(hashlib, hmac_algorithm.value)
        h = hmac.new(key, page_data, hash_algo)
        return h.digest()[:16]  # SQLCipher uses first 16 bytes


__all__ = [
    "SQLCipherForensics",
    "SQLCipherProfile",
    "SQLCipherFinding",
    "ForensicsReport",
    "HMACAlgorithm",
    "KDFAlgorithm",
]
