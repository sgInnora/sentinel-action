#!/usr/bin/env python3

"""
Cryptoscope Integration - Cryptoscope集成模块
============================================

集成Cryptoscope加密检测工具到Sentinel：
1. 熵分析
2. 算法检测
3. 密文分析
4. Crypto-BOM生成

作者: Planning Engine v4.1
日期: 2026-02-18
版本: 1.0-beta
"""

import json
import logging
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger("sentinel.cryptoscope")


# Cryptoscope路径
DEFAULT_CRYPTOSCOPE_BIN = "/Users/anwu/Documents/code/tools/cryptoscope/cryptoscope"


@dataclass
class EntropyResult:
    """熵分析结果"""

    file_path: str
    size: int
    shannon_entropy: float
    chi_square: float
    mean_byte: float
    serial_correlation: float
    classification: str  # text, structured_data, encrypted, random


@dataclass
class AlgorithmDetection:
    """算法检测结果"""

    name: str
    category: str  # symmetric, asymmetric, hash, etc.
    security_level: str  # secure, legacy, broken, deprecated
    oid: Optional[str] = None
    confidence: float = 1.0


class CryptoscopeIntegration:
    """
    Cryptoscope集成类

    通过subprocess调用cryptoscope CLI
    """

    def __init__(self, binary_path: str = DEFAULT_CRYPTOSCOPE_BIN) -> None:
        self.binary_path = binary_path
        self._verify_binary()

    def _verify_binary(self) -> None:
        """验证cryptoscope可用"""
        if not Path(self.binary_path).exists():
            logger.warning(f"Cryptoscope not found at {self.binary_path}")
            # 尝试从PATH查找
            try:
                result = subprocess.run(
                    ["which", "cryptoscope"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if result.returncode == 0:
                    self.binary_path = result.stdout.strip()
                    logger.info(f"Found cryptoscope at: {self.binary_path}")
            except Exception:
                pass

    def _run_command(self, args: List[str], timeout: int = 180) -> Dict[str, Any]:
        """运行cryptoscope命令"""
        try:
            result = subprocess.run(
                [self.binary_path] + args,
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            return {
                "success": result.returncode == 0,
                "stdout": result.stdout,
                "stderr": result.stderr,
            }
        except subprocess.TimeoutExpired:
            return {"success": False, "error": "Command timeout"}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def analyze_entropy(self, file_path: str) -> Optional[EntropyResult]:
        """
        熵分析

        Args:
            file_path: 文件路径

        Returns:
            EntropyResult
        """
        logger.info(f"Analyzing entropy: {file_path}")

        result = self._run_command(["entropy", file_path])

        if not result.get("success"):
            logger.error(f"Entropy analysis failed: {result.get('error')}")
            return None

        # 解析输出
        output = result.get("stdout", "")
        return self._parse_entropy_output(file_path, output)

    def _parse_entropy_output(self, file_path: str, output: str) -> EntropyResult:
        """解析熵分析输出"""
        entropy = EntropyResult(
            file_path=file_path,
            size=0,
            shannon_entropy=0.0,
            chi_square=0.0,
            mean_byte=0.0,
            serial_correlation=0.0,
            classification="unknown",
        )

        for line in output.split("\n"):
            line = line.strip()
            if "Size:" in line:
                entropy.size = int(line.split(":")[1].strip().split()[0])
            elif "Shannon Entropy:" in line:
                entropy.shannon_entropy = float(line.split(":")[1].strip().split()[0])
            elif "Chi-Square:" in line:
                entropy.chi_square = float(line.split(":")[1].strip().split()[0])
            elif "Mean Byte Value:" in line:
                entropy.mean_byte = float(line.split(":")[1].strip().split()[0])
            elif "Serial Correlation:" in line:
                entropy.serial_correlation = float(line.split(":")[1].strip().split()[0])
            elif "Classification:" in line:
                entropy.classification = line.split(":")[1].strip()

        return entropy

    def detect_algorithms(
        self, file_path: str, min_confidence: float = 0.5
    ) -> List[AlgorithmDetection]:
        """
        检测加密算法

        Args:
            file_path: 文件路径
            min_confidence: 最小置信度

        Returns:
            算法检测列表
        """
        logger.info(f"Detecting algorithms: {file_path}")

        result = self._run_command(
            ["scan", file_path, "--format", "json", "--min-confidence", str(min_confidence)]
        )

        if not result.get("success"):
            logger.error(f"Algorithm detection failed: {result.get('error')}")
            return []

        try:
            # 解析JSON输出
            data = json.loads(result.get("stdout", "{}"))
            return self._parse_detection_output(data)
        except json.JSONDecodeError:
            logger.error("Failed to parse JSON output")
            return []

    def _parse_detection_output(self, data: Dict) -> List[AlgorithmDetection]:
        """解析检测输出"""
        detections = []

        # 提取检测结果
        findings = data.get("findings", [])
        for finding in findings:
            detection = AlgorithmDetection(
                name=finding.get("name", "Unknown"),
                category=finding.get("category", "unknown"),
                security_level=finding.get("security_level", "unknown"),
                oid=finding.get("oid"),
                confidence=finding.get("confidence", 1.0),
            )
            detections.append(detection)

        return detections

    def analyze_ciphertext(self, file_path: str) -> Dict[str, Any]:
        """
        密文分析

        Args:
            file_path: 文件路径

        Returns:
            密文分析结果
        """
        logger.info(f"Analyzing ciphertext: {file_path}")

        result = self._run_command(["analyze-ciphertext", file_path])

        if not result.get("success"):
            logger.error(f"Ciphertext analysis failed: {result.get('error')}")
            return {}

        # 解析输出
        output = result.get("stdout", "")
        return self._parse_ciphertext_output(output)

    def _parse_ciphertext_output(self, output: str) -> Dict[str, Any]:
        """解析密文分析输出"""
        analysis = {
            "format": "unknown",
            "block_size": 0,
            "mode": "unknown",
            "has_ecb_pattern": False,
            "padding": "unknown",
            "confidence": 0.0,
            "details": [],
        }

        for line in output.split("\n"):
            line = line.strip()
            if "Format:" in line:
                analysis["format"] = line.split(":")[1].strip()
            elif "Block Size:" in line:
                try:
                    analysis["block_size"] = int(line.split(":")[1].strip().split()[0])
                except Exception:
                    pass
            elif "Mode:" in line:
                analysis["mode"] = line.split(":")[1].strip()
            elif "ECB Pattern:" in line:
                analysis["has_ecb_pattern"] = "Yes" in line or "detected" in line.lower()
            elif "Padding:" in line:
                analysis["padding"] = line.split(":")[1].strip()
            elif "Confidence:" in line:
                try:
                    analysis["confidence"] = float(line.split(":")[1].strip().replace("%", ""))
                except Exception:
                    pass

        return analysis

    def reverse_binary(self, file_path: str) -> List[Dict[str, Any]]:
        """
        二进制逆向分析

        Args:
            file_path: 二进制文件路径

        Returns:
            逆向分析结果列表
        """
        logger.info(f"Reversing binary: {file_path}")

        result = self._run_command(["reverse-binary", file_path, "--format", "json"])

        if not result.get("success"):
            logger.error(f"Binary reverse failed: {result.get('error')}")
            return []

        try:
            data = json.loads(result.get("stdout", "{}"))
            return data.get("findings", [])
        except json.JSONDecodeError:
            return []

    def generate_crypto_bom(
        self, path: str, output_path: Optional[str] = None, quantum: bool = False
    ) -> Dict[str, Any]:
        """
        生成Crypto-BOM

        Args:
            path: 扫描路径
            output_path: 输出路径
            quantum: 是否包含量子风险评估

        Returns:
            BOM数据
        """
        logger.info(f"Generating Crypto-BOM: {path}")

        args = ["bom", path, "--format", "json"]
        if output_path:
            args.extend(["--output", output_path])
        if quantum:
            args.append("--quantum-assessment")

        result = self._run_command(args)

        if not result.get("success"):
            logger.error(f"BOM generation failed: {result.get('error')}")
            return {}

        try:
            return json.loads(result.get("stdout", "{}"))
        except json.JSONDecodeError:
            return {}

    def full_analysis(self, file_path: str) -> Dict[str, Any]:
        """
        完整分析

        Args:
            file_path: 文件路径

        Returns:
            完整分析结果
        """
        logger.info(f"Full analysis: {file_path}")

        result = {
            "file_path": file_path,
            "entropy": None,
            "algorithms": [],
            "ciphertext_analysis": {},
            "binary_reversing": [],
        }

        # 熵分析
        entropy = self.analyze_entropy(file_path)
        if entropy:
            result["entropy"] = {
                "shannon": entropy.shannon_entropy,
                "chi_square": entropy.chi_square,
                "classification": entropy.classification,
            }

        # 算法检测
        algorithms = self.detect_algorithms(file_path)
        result["algorithms"] = [
            {
                "name": a.name,
                "category": a.category,
                "security": a.security_level,
            }
            for a in algorithms
        ]

        # 密文分析（如果是加密数据）
        if entropy and entropy.shannon_entropy > 7.0:
            cipher_analysis = self.analyze_ciphertext(file_path)
            if cipher_analysis:
                result["ciphertext_analysis"] = cipher_analysis

        # 二进制逆向（如果是二进制）
        if file_path.endswith((".bin", ".so", ".dylib", ".exe")):
            reversing = self.reverse_binary(file_path)
            result["binary_reversing"] = reversing

        return result


# ==================== 便捷函数 ====================


def analyze_with_cryptoscope(
    file_path: str,
    binary_path: str = DEFAULT_CRYPTOSCOPE_BIN,
) -> Dict[str, Any]:
    """
    便捷函数：使用Cryptoscope分析文件

    Args:
        file_path: 文件路径
        binary_path: cryptoscope二进制路径

    Returns:
        分析结果
    """
    cryptoscope = CryptoscopeIntegration(binary_path)
    return cryptoscope.full_analysis(file_path)


def quick_entropy_check(
    file_path: str,
    binary_path: str = DEFAULT_CRYPTOSCOPE_BIN,
) -> Optional[EntropyResult]:
    """
    快速熵检查

    Args:
        file_path: 文件路径
        binary_path: cryptoscope二进制路径

    Returns:
        熵结果
    """
    cryptoscope = CryptoscopeIntegration(binary_path)
    return cryptoscope.analyze_entropy(file_path)


def crypto_bom(
    path: str,
    output: Optional[str] = None,
    quantum: bool = False,
    binary_path: str = DEFAULT_CRYPTOSCOPE_BIN,
) -> Dict[str, Any]:
    """
    生成Crypto-BOM

    Args:
        path: 扫描路径
        output: 输出文件
        quantum: 量子风险评估
        binary_path: cryptoscope二进制路径

    Returns:
        BOM数据
    """
    cryptoscope = CryptoscopeIntegration(binary_path)
    return cryptoscope.generate_crypto_bom(path, output, quantum)


if __name__ == "__main__":
    # 测试

    # 1. 熵分析
    print("=== Entropy Analysis ===")
    entropy = quick_entropy_check("/Users/anwu/Documents/code/tools/cryptoscope/sanity_check.bin")
    if entropy:
        print(f"Entropy: {entropy.shannon_entropy:.4f}")
        print(f"Classification: {entropy.classification}")

    # 2. 完整分析
    print("\n=== Full Analysis ===")
    result = analyze_with_cryptoscope(
        "/Users/anwu/Documents/code/tools/cryptoscope/sanity_check.bin"
    )
    print(json.dumps(result, indent=2, ensure_ascii=False))
