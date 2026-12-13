#!/usr/bin/env python3

"""
增强算法还原模块
================

集成现有分析器能力，提供：
- 自定义算法模式识别
- 混淆代码还原
- 算法重构和优化
- 多层次算法理解
"""

import ast
import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 添加项目根目录到路径
project_root = Path(__file__).parent.parent.parent.parent
sys.path.insert(0, str(project_root))

# 导入现有分析器
from src.analyzers_unified.binary.core.optimized_decompiler import (
    CodeOptimizer,
    OptimizedDecompiler,
)
from src.infrastructure.ai_clients.llm_code.auto_reverse_engineer import (
    AlgorithmType,
    AutoReverseEngineer,
    FunctionAnalysis,
)
from src.infrastructure.ai_clients.llm_code.code_similarity import (
    CodeSimilarityAnalyzer,
    SimilarityAlgorithm,
)


logger = logging.getLogger(__name__)


class CustomAlgorithmType(Enum):
    """自定义算法类型"""

    OBFUSCATION = "obfuscation"  # 混淆算法
    ANTI_DEBUG = "anti_debug"  # 反调试算法
    ENCRYPTION_CUSTOM = "encryption_custom"  # 自定义加密
    PACKING = "packing"  # 加壳算法
    VM_PROTECTION = "vm_protection"  # 虚拟机保护
    CONTROL_FLOW = "control_flow"  # 控制流混淆
    DATA_ENCODING = "data_encoding"  # 数据编码
    STRING_ENCRYPTION = "string_encryption"  # 字符串加密
    API_HIDING = "api_hiding"  # API隐藏
    CHECKSUM = "checksum"  # 校验和算法
    CUSTOM_PROTOCOL = "custom_protocol"  # 自定义协议
    UNKNOWN_CUSTOM = "unknown_custom"  # 未知自定义


@dataclass
class AlgorithmPattern:
    """算法模式"""

    pattern_id: str
    name: str
    algorithm_type: Union[AlgorithmType, CustomAlgorithmType]
    pattern_signatures: List[str]  # 代码模式签名
    control_flow_features: List[str]  # 控制流特征
    data_flow_features: List[str]  # 数据流特征
    api_patterns: List[str]  # API调用模式
    confidence_threshold: float
    description: str
    example_code: Optional[str] = None


@dataclass
class RestorationResult:
    """算法还原结果"""

    original_code: str
    restored_code: str
    algorithm_types: List[Union[AlgorithmType, CustomAlgorithmType]]
    restoration_steps: List[Dict[str, Any]]
    confidence: float
    patterns_found: List[AlgorithmPattern]
    deobfuscation_applied: List[str]
    reconstruction_suggestions: List[str]
    performance_metrics: Dict[str, float]
    warnings: List[str] = field(default_factory=list)


class EnhancedAlgorithmRestorer:
    """增强算法还原器"""

    def __init__(self, output_path: Optional[str] = None) -> None:
        """初始化增强算法还原器

        Args:
            output_path: 输出路径，可选
        """
        self.output_path = Path(output_path) if output_path else Path.cwd()

        # 初始化基础分析器
        self.decompiler = OptimizedDecompiler()
        self.reverse_engineer = AutoReverseEngineer()
        self.similarity_analyzer = CodeSimilarityAnalyzer()
        self.code_optimizer = CodeOptimizer()

        # 加载算法模式库
        self.algorithm_patterns = self._load_algorithm_patterns()

        # 自定义算法检测器
        self.custom_detectors = {
            CustomAlgorithmType.OBFUSCATION: self._detect_obfuscation,
            CustomAlgorithmType.ANTI_DEBUG: self._detect_anti_debug,
            CustomAlgorithmType.ENCRYPTION_CUSTOM: self._detect_custom_encryption,
            CustomAlgorithmType.PACKING: self._detect_packing,
            CustomAlgorithmType.VM_PROTECTION: self._detect_vm_protection,
            CustomAlgorithmType.CONTROL_FLOW: self._detect_control_flow_obfuscation,
            CustomAlgorithmType.DATA_ENCODING: self._detect_data_encoding,
            CustomAlgorithmType.STRING_ENCRYPTION: self._detect_string_encryption,
            CustomAlgorithmType.API_HIDING: self._detect_api_hiding,
            CustomAlgorithmType.CHECKSUM: self._detect_checksum_algorithm,
        }

        # 还原策略
        self.restoration_strategies = {
            CustomAlgorithmType.OBFUSCATION: self._restore_obfuscated_code,
            CustomAlgorithmType.CONTROL_FLOW: self._restore_control_flow,
            CustomAlgorithmType.STRING_ENCRYPTION: self._restore_encrypted_strings,
            CustomAlgorithmType.DATA_ENCODING: self._restore_encoded_data,
            CustomAlgorithmType.API_HIDING: self._restore_hidden_apis,
        }

        # 统计信息
        self.statistics = {
            "total_restorations": 0,
            "successful_restorations": 0,
            "algorithm_type_counts": defaultdict(int),
            "average_confidence": 0.0,
            "average_processing_time": 0.0,
        }

        logger.info("增强算法还原器初始化完成")

    def _load_algorithm_patterns(self) -> List[AlgorithmPattern]:
        """加载算法模式库"""
        patterns = []

        # 混淆模式
        patterns.extend(
            [
                AlgorithmPattern(
                    pattern_id="obf_001",
                    name="变量名混淆",
                    algorithm_type=CustomAlgorithmType.OBFUSCATION,
                    pattern_signatures=[
                        r"[a-zA-Z_]\w{20,}",  # 超长变量名
                        r"[lI1O0]{8,}",  # 混淆字符
                        r"_0x[a-f0-9]+",  # 十六进制变量名
                    ],
                    control_flow_features=[],
                    data_flow_features=["大量无意义变量赋值"],
                    api_patterns=[],
                    confidence_threshold=0.7,
                    description="使用混淆的变量名和函数名",
                ),
                AlgorithmPattern(
                    pattern_id="obf_002",
                    name="控制流平坦化",
                    algorithm_type=CustomAlgorithmType.CONTROL_FLOW,
                    pattern_signatures=[
                        r"switch\s*\(\s*state\s*\)",
                        r"while\s*\(\s*1\s*\)",
                        r"state\s*=\s*\d+",
                    ],
                    control_flow_features=["大型switch语句", "状态机模式"],
                    data_flow_features=["状态变量频繁更新"],
                    api_patterns=[],
                    confidence_threshold=0.8,
                    description="控制流被平坦化为状态机",
                ),
            ]
        )

        # 反调试模式
        patterns.extend(
            [
                AlgorithmPattern(
                    pattern_id="anti_001",
                    name="时间检测反调试",
                    algorithm_type=CustomAlgorithmType.ANTI_DEBUG,
                    pattern_signatures=[
                        r"time|clock|GetTickCount",
                        r"rdtsc",
                        r"QueryPerformanceCounter",
                    ],
                    control_flow_features=["时间差检测"],
                    data_flow_features=["时间戳比较"],
                    api_patterns=["GetTickCount", "time", "clock_gettime"],
                    confidence_threshold=0.75,
                    description="通过时间差检测调试器",
                ),
                AlgorithmPattern(
                    pattern_id="anti_002",
                    name="调试器检测",
                    algorithm_type=CustomAlgorithmType.ANTI_DEBUG,
                    pattern_signatures=[
                        r"IsDebuggerPresent",
                        r"CheckRemoteDebuggerPresent",
                        r"ptrace\s*\(\s*PTRACE_TRACEME",
                    ],
                    control_flow_features=["调试器检测分支"],
                    data_flow_features=["调试状态标志"],
                    api_patterns=["IsDebuggerPresent", "ptrace", "sysctl"],
                    confidence_threshold=0.9,
                    description="直接检测调试器存在",
                ),
            ]
        )

        # 自定义加密模式
        patterns.extend(
            [
                AlgorithmPattern(
                    pattern_id="enc_001",
                    name="XOR加密",
                    algorithm_type=CustomAlgorithmType.ENCRYPTION_CUSTOM,
                    pattern_signatures=[r"\^=", r"xor\s+\w+,\s*\w+", r"for.*\^.*in\s+range"],
                    control_flow_features=["循环XOR操作"],
                    data_flow_features=["字节级XOR运算"],
                    api_patterns=[],
                    confidence_threshold=0.7,
                    description="简单XOR加密算法",
                ),
                AlgorithmPattern(
                    pattern_id="enc_002",
                    name="自定义流密码",
                    algorithm_type=CustomAlgorithmType.ENCRYPTION_CUSTOM,
                    pattern_signatures=[
                        r"keystream",
                        r"lfsr|linear_feedback",
                        r"prng|pseudorandom",
                    ],
                    control_flow_features=["密钥流生成循环"],
                    data_flow_features=["伪随机数生成"],
                    api_patterns=[],
                    confidence_threshold=0.8,
                    description="自定义流密码实现",
                ),
            ]
        )

        # 字符串加密模式
        patterns.append(
            AlgorithmPattern(
                pattern_id="str_001",
                name="字符串动态解密",
                algorithm_type=CustomAlgorithmType.STRING_ENCRYPTION,
                pattern_signatures=[
                    r"decrypt_string|decryptStr",
                    r"\\x[0-9a-f]{2}",  # 十六进制字符串
                    r"base64\.b64decode",
                ],
                control_flow_features=["字符串解密函数调用"],
                data_flow_features=["加密字符串数组"],
                api_patterns=["base64", "decrypt"],
                confidence_threshold=0.75,
                description="运行时动态解密字符串",
            )
        )

        return patterns

    async def restore_algorithm(
        self, code: str, file_path: Optional[str] = None, language: str = "C"
    ) -> RestorationResult:
        """还原算法

        Args:
            code: 待还原的代码
            file_path: 可选的文件路径（用于反编译）
            language: 编程语言

        Returns:
            算法还原结果
        """
        start_time = time.time()
        restoration_steps = []

        try:
            # 步骤1: 反编译优化（如果有二进制文件）
            if file_path and os.path.exists(file_path):
                logger.info(f"步骤1: 反编译二进制文件 {file_path}")
                decompiled_result = self.decompiler.decompile(file_path)
                if decompiled_result.get("functions"):
                    # 合并所有函数代码
                    decompiled_code = "\n\n".join(
                        func_data.get("decompiled_code", "")
                        for func_data in decompiled_result["functions"].values()
                    )
                    if decompiled_code:
                        code = decompiled_code
                        restoration_steps.append(
                            {
                                "step": "decompilation",
                                "description": "二进制反编译优化",
                                "functions_found": len(decompiled_result["functions"]),
                            }
                        )

            # 步骤2: 检测算法类型
            logger.info("步骤2: 检测算法类型")
            detected_algorithms = await self._detect_algorithms(code)
            custom_algorithms = await self._detect_custom_algorithms(code)
            all_algorithms = detected_algorithms + custom_algorithms

            restoration_steps.append(
                {
                    "step": "algorithm_detection",
                    "description": "算法类型检测",
                    "standard_algorithms": len(detected_algorithms),
                    "custom_algorithms": len(custom_algorithms),
                    "types": [algo.value for algo in all_algorithms],
                }
            )

            # 步骤3: 模式匹配
            logger.info("步骤3: 算法模式匹配")
            patterns_found = await self._match_patterns(code)
            restoration_steps.append(
                {
                    "step": "pattern_matching",
                    "description": "算法模式识别",
                    "patterns_found": len(patterns_found),
                    "pattern_ids": [p.pattern_id for p in patterns_found],
                }
            )

            # 步骤4: 代码还原
            logger.info("步骤4: 执行代码还原")
            restored_code = code
            deobfuscation_applied = []

            for algo_type in custom_algorithms:
                if algo_type in self.restoration_strategies:
                    strategy = self.restoration_strategies[algo_type]
                    restored_code, techniques = await strategy(restored_code, patterns_found)
                    deobfuscation_applied.extend(techniques)
                    restoration_steps.append(
                        {
                            "step": f"restore_{algo_type.value}",
                            "description": f"还原{algo_type.value}",
                            "techniques_applied": techniques,
                        }
                    )

            # 步骤5: 代码优化
            logger.info("步骤5: 代码优化")
            optimized_code = self.code_optimizer.optimize_code(restored_code)
            if optimized_code != restored_code:
                restored_code = optimized_code
                restoration_steps.append(
                    {"step": "code_optimization", "description": "代码结构优化"}
                )

            # 步骤6: 生成重构建议
            logger.info("步骤6: 生成重构建议")
            reconstruction_suggestions = await self._generate_reconstruction_suggestions(
                restored_code, all_algorithms, patterns_found
            )

            # 计算置信度
            confidence = await self._calculate_confidence(
                code, restored_code, patterns_found, deobfuscation_applied
            )

            processing_time = time.time() - start_time

            # 性能指标
            performance_metrics = {
                "processing_time": processing_time,
                "code_size_reduction": len(code) - len(restored_code),
                "readability_improvement": self._calculate_readability_score(restored_code)
                - self._calculate_readability_score(code),
                "patterns_matched": len(patterns_found),
                "restoration_techniques": len(deobfuscation_applied),
            }

            # 创建结果
            result = RestorationResult(
                original_code=code,
                restored_code=restored_code,
                algorithm_types=all_algorithms,
                restoration_steps=restoration_steps,
                confidence=confidence,
                patterns_found=patterns_found,
                deobfuscation_applied=deobfuscation_applied,
                reconstruction_suggestions=reconstruction_suggestions,
                performance_metrics=performance_metrics,
            )

            # 更新统计
            self._update_statistics(result)

            logger.info(f"算法还原完成，置信度: {confidence:.2f}, 耗时: {processing_time:.2f}s")

            return result

        except Exception as e:
            logger.error(f"算法还原失败: {e}")
            return RestorationResult(
                original_code=code,
                restored_code=code,
                algorithm_types=[],
                restoration_steps=restoration_steps,
                confidence=0.0,
                patterns_found=[],
                deobfuscation_applied=[],
                reconstruction_suggestions=[],
                performance_metrics={"processing_time": time.time() - start_time},
                warnings=[f"还原失败: {e!s}"],
            )

    async def _detect_algorithms(self, code: str) -> List[AlgorithmType]:
        """检测标准算法类型"""
        # 使用AutoReverseEngineer分析
        from src.infrastructure.ai_clients.llm_code.code_llm_manager import CodeLanguage

        try:
            analysis_result = await self.reverse_engineer.analyze_code(code, CodeLanguage.C)

            algorithms = []
            for func in analysis_result.code_structure.functions:
                algorithms.extend(func.algorithms_used)

            return list(set(algorithms))
        except Exception as e:
            logger.error(f"标准算法检测失败: {e}")
            return []

    async def _detect_custom_algorithms(self, code: str) -> List[CustomAlgorithmType]:
        """检测自定义算法类型"""
        detected = []

        for algo_type, detector in self.custom_detectors.items():
            if await detector(code):
                detected.append(algo_type)
                logger.info(f"检测到自定义算法: {algo_type.value}")

        return detected

    async def _detect_obfuscation(self, code: str) -> bool:
        """检测混淆"""
        indicators = [
            # 变量名混淆
            len(re.findall(r"_0x[a-f0-9]+", code)) > 5,
            len(re.findall(r"[a-zA-Z_]\w{30,}", code)) > 3,
            # 无意义字符
            bool(re.search(r"[lI1O0]{10,}", code)),
            # 大量数字常量
            len(re.findall(r"\b\d{8,}\b", code)) > 10,
            # 奇怪的运算
            code.count("~") > 10,
            code.count("^") > 20,
        ]

        return sum(indicators) >= 2

    async def _detect_anti_debug(self, code: str) -> bool:
        """检测反调试"""
        anti_debug_apis = [
            "IsDebuggerPresent",
            "CheckRemoteDebuggerPresent",
            "NtQueryInformationProcess",
            "ptrace",
            "sysctl",
            "GetTickCount",
            "QueryPerformanceCounter",
            "rdtsc",
            "__debugbreak",
            "int3",
            "DebugBreak",
        ]

        for api in anti_debug_apis:
            if api in code:
                return True

        # 检测时间检测模式
        if re.search(r"time.*time.*if.*>", code, re.IGNORECASE):
            return True

        return False

    async def _detect_custom_encryption(self, code: str) -> bool:
        """检测自定义加密"""
        indicators = [
            # XOR操作
            code.count("^=") > 3 or code.count(" ^ ") > 5,
            # 循环加密模式
            bool(re.search(r"for.*in.*range.*\^", code)),
            # S盒或置换表
            bool(re.search(r"sbox|s_box|substitution", code, re.IGNORECASE)),
            # 密钥相关
            bool(re.search(r"key|cipher|encrypt|decrypt", code, re.IGNORECASE)),
        ]

        return sum(indicators) >= 2

    async def _detect_packing(self, code: str) -> bool:
        """检测加壳"""
        packing_indicators = [
            "UPX",
            "ASPack",
            "PECompact",
            "Themida",
            "VirtualAlloc",
            "VirtualProtect",
            "WriteProcessMemory",
            "LoadLibraryA",
            "GetProcAddress",
        ]

        return any(indicator in code for indicator in packing_indicators)

    async def _detect_vm_protection(self, code: str) -> bool:
        """检测虚拟机保护"""
        vm_indicators = [
            "vm_",
            "virtual_machine",
            "bytecode",
            "opcode",
            "vm_handler",
            "vm_dispatcher",
        ]

        return any(indicator in code.lower() for indicator in vm_indicators)

    async def _detect_control_flow_obfuscation(self, code: str) -> bool:
        """检测控制流混淆"""
        # 检测控制流平坦化
        if re.search(r"switch\s*\(\s*state\s*\)", code) and code.count("case") > 10:
            return True

        # 检测不透明谓词
        if re.search(r"if\s*\(\s*\d+\s*[<>]=?\s*\d+\s*\)", code):
            constant_conditions = re.findall(r"if\s*\(\s*(\d+)\s*([<>]=?)\s*(\d+)\s*\)", code)
            if len(constant_conditions) > 3:
                return True

        return False

    async def _detect_data_encoding(self, code: str) -> bool:
        """检测数据编码"""
        encoding_indicators = [
            "base64",
            "b64decode",
            "b64encode",
            "hex",
            "unhexlify",
            "hexlify",
            "rot13",
            "encode",
            "decode",
        ]

        return any(indicator in code.lower() for indicator in encoding_indicators)

    async def _detect_string_encryption(self, code: str) -> bool:
        """检测字符串加密"""
        # 检测加密字符串数组
        if re.search(r"\\x[0-9a-f]{2}", code) and code.count("\\x") > 10:
            return True

        # 检测字符串解密函数
        if re.search(r"decrypt.*string|string.*decrypt", code, re.IGNORECASE):
            return True

        return False

    async def _detect_api_hiding(self, code: str) -> bool:
        """检测API隐藏"""
        api_hiding_indicators = [
            "GetProcAddress",
            "dlsym",
            "LoadLibrary",
            "GetModuleHandle",
            "resolve_api",
            "dynamic_api",
        ]

        return any(indicator in code for indicator in api_hiding_indicators)

    async def _detect_checksum_algorithm(self, code: str) -> bool:
        """检测校验和算法"""
        checksum_indicators = [
            "crc",
            "checksum",
            "hash",
            "md5",
            "sha",
            "adler",
            "fletcher",
            "verify",
            "integrity",
        ]

        return any(indicator in code.lower() for indicator in checksum_indicators)

    async def _match_patterns(self, code: str) -> List[AlgorithmPattern]:
        """匹配算法模式"""
        matched_patterns = []

        for pattern in self.algorithm_patterns:
            score = 0.0
            max_score = 0.0

            # 检查代码签名
            if pattern.pattern_signatures:
                max_score += 1.0
                signature_matches = sum(
                    1 for sig in pattern.pattern_signatures if re.search(sig, code)
                )
                score += signature_matches / len(pattern.pattern_signatures)

            # 检查API模式
            if pattern.api_patterns:
                max_score += 0.5
                api_matches = sum(1 for api in pattern.api_patterns if api in code)
                score += (api_matches / len(pattern.api_patterns)) * 0.5

            # 归一化分数
            if max_score > 0:
                confidence = score / max_score
                if confidence >= pattern.confidence_threshold:
                    matched_patterns.append(pattern)
                    logger.debug(f"匹配到模式: {pattern.name} (置信度: {confidence:.2f})")

        return matched_patterns

    async def _restore_obfuscated_code(
        self, code: str, patterns: List[AlgorithmPattern]
    ) -> Tuple[str, List[str]]:
        """还原混淆代码"""
        restored = code
        techniques = []

        # 1. 还原变量名
        # 收集所有混淆的变量名
        obfuscated_vars = re.findall(r"_0x[a-f0-9]+", restored)
        obfuscated_vars.extend(re.findall(r"[a-zA-Z_]\w{30,}", restored))

        # 为每个变量生成有意义的名称
        var_mapping = {}
        for i, var in enumerate(set(obfuscated_vars)):
            if var.startswith("_0x"):
                new_name = f"var_{i}"
            else:
                new_name = f"obj_{i}"
            var_mapping[var] = new_name

        # 替换变量名
        for old_name, new_name in var_mapping.items():
            restored = re.sub(r"\b" + re.escape(old_name) + r"\b", new_name, restored)

        if var_mapping:
            techniques.append(f"变量名还原: {len(var_mapping)}个")

        # 2. 简化复杂表达式
        # 简化多重否定
        restored = re.sub(r"!\s*!\s*([^!]+)", r"\1", restored)

        # 简化常量表达式
        restored = re.sub(r"\(\s*1\s*\)", "1", restored)
        restored = re.sub(r"\(\s*0\s*\)", "0", restored)

        techniques.append("表达式简化")

        # 3. 移除无用代码
        # 移除永远不执行的代码
        restored = re.sub(r"if\s*\(\s*0\s*\)\s*{[^}]*}", "", restored)

        techniques.append("死代码消除")

        return restored, techniques

    async def _restore_control_flow(
        self, code: str, patterns: List[AlgorithmPattern]
    ) -> Tuple[str, List[str]]:
        """还原控制流"""
        restored = code
        techniques = []

        # 检测控制流平坦化
        if re.search(r"switch\s*\(\s*state\s*\)", code):
            # 尝试重构控制流
            # 这里需要更复杂的分析，简化示例
            techniques.append("控制流重构")

            # 标记需要手动分析的部分
            restored = f"/* 控制流平坦化检测 - 需要深度分析 */\n{restored}"

        # 移除不透明谓词
        # 查找总是为真或假的条件
        restored = re.sub(r"if\s*\(\s*1\s*\)\s*{", "{", restored)
        restored = re.sub(r"if\s*\(\s*0\s*\)\s*{[^}]*}\s*else\s*{", "{", restored)

        if re.search(r"if\s*\(\s*[01]\s*\)", code):
            techniques.append("不透明谓词移除")

        return restored, techniques

    async def _restore_encrypted_strings(
        self, code: str, patterns: List[AlgorithmPattern]
    ) -> Tuple[str, List[str]]:
        """还原加密字符串"""
        restored = code
        techniques = []

        # 查找十六进制字符串
        hex_strings = re.findall(r"(?:\\x[0-9a-f]{2})+", code)

        for hex_str in hex_strings:
            try:
                # 尝试解码
                bytes_data = bytes.fromhex(hex_str.replace("\\x", ""))
                decoded = bytes_data.decode("utf-8", errors="ignore")
                if decoded and decoded.isprintable():
                    restored = restored.replace(hex_str, f'"{decoded}"')
                    techniques.append(f"十六进制字符串解密: {hex_str[:20]}...")
            except Exception:
                pass

        # 查找Base64编码
        import base64

        b64_pattern = r"[A-Za-z0-9+/]{20,}={0,2}"
        b64_strings = re.findall(b64_pattern, code)

        for b64_str in b64_strings:
            try:
                decoded = base64.b64decode(b64_str).decode("utf-8", errors="ignore")
                if decoded and decoded.isprintable():
                    restored = restored.replace(b64_str, f'"{decoded}"')
                    techniques.append("Base64字符串解密")
            except Exception:
                pass

        return restored, techniques

    async def _restore_encoded_data(
        self, code: str, patterns: List[AlgorithmPattern]
    ) -> Tuple[str, List[str]]:
        """还原编码数据"""
        restored = code
        techniques = []

        # ROT13解码
        if "rot13" in code.lower():
            import codecs

            rot13_strings = re.findall(r'"([^"]+)"', code)
            for s in rot13_strings:
                try:
                    decoded = codecs.decode(s, "rot13")
                    if decoded != s:
                        restored = restored.replace(f'"{s}"', f'"{decoded}"')
                        techniques.append("ROT13解码")
                except Exception:
                    pass

        return restored, techniques

    async def _restore_hidden_apis(
        self, code: str, patterns: List[AlgorithmPattern]
    ) -> Tuple[str, List[str]]:
        """还原隐藏的API"""
        restored = code
        techniques = []

        # 查找GetProcAddress调用
        api_calls = re.findall(r'GetProcAddress\s*\([^,]+,\s*"([^"]+)"\)', code)

        if api_calls:
            # 添加注释说明动态加载的API
            comment = "/* 动态加载的API函数:\n"
            for api in set(api_calls):
                comment += f" * - {api}\n"
            comment += " */\n"

            restored = comment + restored
            techniques.append(f"API动态加载分析: {len(set(api_calls))}个API")

        return restored, techniques

    async def _generate_reconstruction_suggestions(
        self,
        code: str,
        algorithms: List[Union[AlgorithmType, CustomAlgorithmType]],
        patterns: List[AlgorithmPattern],
    ) -> List[str]:
        """生成重构建议"""
        suggestions = []

        # 基于检测到的算法类型
        if CustomAlgorithmType.OBFUSCATION in algorithms:
            suggestions.append("建议: 使用更具描述性的变量名和函数名")
            suggestions.append("建议: 添加代码注释说明业务逻辑")

        if CustomAlgorithmType.CONTROL_FLOW in algorithms:
            suggestions.append("建议: 重构控制流，使用标准的if-else和循环结构")
            suggestions.append("建议: 提取复杂逻辑到独立函数")

        if CustomAlgorithmType.STRING_ENCRYPTION in algorithms:
            suggestions.append("建议: 考虑使用资源文件存储字符串常量")
            suggestions.append("建议: 评估字符串加密的必要性")

        if CustomAlgorithmType.ANTI_DEBUG in algorithms:
            suggestions.append("建议: 将反调试代码集中管理")
            suggestions.append("建议: 考虑使用条件编译控制反调试功能")

        # 基于代码复杂度
        lines = code.split("\n")
        if len(lines) > 100:
            suggestions.append("建议: 将长函数拆分为多个小函数")

        # 基于嵌套深度
        max_indent = max((len(line) - len(line.lstrip()) for line in lines), default=0)
        if max_indent > 20:  # 假设4空格缩进，5层嵌套
            suggestions.append("建议: 减少嵌套深度，使用早期返回或提取方法")

        return suggestions

    async def _calculate_confidence(
        self,
        original_code: str,
        restored_code: str,
        patterns: List[AlgorithmPattern],
        techniques: List[str],
    ) -> float:
        """计算还原置信度"""
        confidence = 0.5  # 基础置信度

        # 基于模式匹配
        if patterns:
            pattern_confidence = sum(p.confidence_threshold for p in patterns) / len(patterns)
            confidence += pattern_confidence * 0.2

        # 基于还原技术
        if techniques:
            technique_confidence = min(len(techniques) * 0.1, 0.3)
            confidence += technique_confidence

        # 基于代码改变程度
        if original_code != restored_code:
            change_ratio = len(restored_code) / len(original_code)
            if 0.5 < change_ratio < 1.5:  # 合理的改变范围
                confidence += 0.1

        # 基于可读性改善
        readability_improvement = self._calculate_readability_score(
            restored_code
        ) - self._calculate_readability_score(original_code)
        if readability_improvement > 0:
            confidence += min(readability_improvement * 0.2, 0.2)

        return min(confidence, 1.0)

    def _calculate_readability_score(self, code: str) -> float:
        """计算代码可读性分数"""
        score = 0.5

        lines = code.split("\n")

        # 平均行长度
        avg_line_length = sum(len(line) for line in lines) / max(len(lines), 1)
        if avg_line_length < 80:
            score += 0.1

        # 变量名质量
        identifiers = re.findall(r"\b[a-zA-Z_]\w*\b", code)
        if identifiers:
            avg_identifier_length = sum(len(id) for id in identifiers) / len(identifiers)
            if 4 < avg_identifier_length < 20:
                score += 0.1

        # 注释密度
        comment_lines = sum(1 for line in lines if "//" in line or "/*" in line)
        comment_ratio = comment_lines / max(len(lines), 1)
        if comment_ratio > 0.1:
            score += 0.1

        # 函数长度
        function_count = code.count("def ") + code.count("function ") + code.count("func ")
        if function_count > 0:
            avg_function_length = len(lines) / function_count
            if avg_function_length < 50:
                score += 0.1

        # 嵌套深度
        max_indent = max((len(line) - len(line.lstrip()) for line in lines), default=0)
        if max_indent < 16:  # 假设4空格缩进，4层嵌套
            score += 0.1

        return min(score, 1.0)

    def _update_statistics(self, result: RestorationResult) -> None:
        """更新统计信息"""
        self.statistics["total_restorations"] += 1

        if result.confidence > 0.5:
            self.statistics["successful_restorations"] += 1

        # 更新算法类型统计
        for algo_type in result.algorithm_types:
            self.statistics["algorithm_type_counts"][algo_type.value] += 1

        # 更新平均指标
        n = self.statistics["total_restorations"]

        # 平均置信度
        self.statistics["average_confidence"] = (
            self.statistics["average_confidence"] * (n - 1) + result.confidence
        ) / n

        # 平均处理时间
        self.statistics["average_processing_time"] = (
            self.statistics["average_processing_time"] * (n - 1)
            + result.performance_metrics["processing_time"]
        ) / n

    def get_statistics(self) -> Dict[str, Any]:
        """获取统计信息"""
        stats = self.statistics.copy()

        # 计算成功率
        if stats["total_restorations"] > 0:
            stats["success_rate"] = stats["successful_restorations"] / stats["total_restorations"]
        else:
            stats["success_rate"] = 0.0

        # 算法类型分布
        stats["algorithm_distribution"] = dict(stats["algorithm_type_counts"])

        return stats

    def restore_algorithms(self, file_path: str) -> Dict[str, Any]:
        """从文件还原算法（兼容性方法）

        Args:
            file_path: 二进制文件路径

        Returns:
            包含算法还原结果的字典
        """
        # 检查参数类型，提供方法重载功能
        if isinstance(file_path, list):
            # 如果传入的是列表，调用原方法
            return self.restore_algorithms_batch(file_path)

        # 单文件处理
        try:
            # 读取文件内容
            with open(file_path, "rb") as f:
                data = f.read()

            # 尝试解码为文本
            try:
                code = data.decode("utf-8")
            except Exception:
                # 如果不是文本，转换为十六进制表示
                code = data.hex()

            # 执行算法还原
            result = asyncio.run(self.restore_algorithm(code, file_path))

            # 返回结果字典
            return {
                "algorithms": [
                    {
                        "type": algo_type.value if hasattr(algo_type, "value") else str(algo_type),
                        "confidence": result.confidence,
                        "patterns": result.patterns_found,
                        "code": result.restored_code,
                    }
                    for algo_type in result.algorithm_types
                ],
                "success": True,
                "file_path": file_path,
                "warnings": result.warnings,
                "restoration_steps": result.restoration_steps,
            }

        except Exception as e:
            logger.error(f"Failed to restore algorithms from {file_path}: {e}")
            return {"algorithms": [], "success": False, "error": str(e), "file_path": file_path}

    def restore_algorithms_batch(self, algorithms: List[Dict[str, Any]]) -> List[RestorationResult]:
        """批量还原多个算法（原方法重命名）

        Args:
            algorithms: 算法列表，每个包含code和可选的file_path

        Returns:
            还原结果列表
        """
        results = []
        for algo_info in algorithms:
            code = algo_info.get("code", "")
            file_path = algo_info.get("file_path")
            try:
                # 使用asyncio.run执行异步函数
                result = asyncio.run(self.restore_algorithm(code, file_path))
                results.append(result)
            except Exception as e:
                logger.error(f"Failed to restore algorithm: {e}")
                # 创建一个失败的结果
                results.append(
                    RestorationResult(
                        original_code=code,
                        restored_code=code,
                        algorithm_types=[],
                        restoration_steps=[],
                        confidence=0.0,
                        patterns_found=[],
                        deobfuscation_applied=[],
                        reconstruction_suggestions=[],
                        performance_metrics={},
                        warnings=[f"Restoration failed: {e!s}"],
                    )
                )
        return results

    def analyze_code_patterns(self, code: str) -> Dict[str, Any]:
        """分析代码模式

        Args:
            code: 要分析的代码

        Returns:
            包含模式分析结果的字典
        """
        patterns = {
            "control_flow_patterns": [],
            "data_flow_patterns": [],
            "api_usage_patterns": [],
            "obfuscation_patterns": [],
            "encryption_patterns": [],
        }

        # 控制流模式
        if re.search(r"(goto|switch.*case)", code):
            patterns["control_flow_patterns"].append("complex_control_flow")
        if re.search(r"while.*while|for.*for", code):
            patterns["control_flow_patterns"].append("nested_loops")

        # 数据流模式
        if re.search(r"(\^=|\|=|&=|<<=|>>=)", code):
            patterns["data_flow_patterns"].append("bitwise_operations")
        if re.search(r"_0x[a-f0-9]+", code):
            patterns["data_flow_patterns"].append("obfuscated_variables")

        # API使用模式
        if re.search(r"IsDebuggerPresent|CheckRemoteDebugger", code):
            patterns["api_usage_patterns"].append("anti_debug_apis")
        if re.search(r"Crypt\w+|Encrypt|Decrypt", code):
            patterns["api_usage_patterns"].append("crypto_apis")

        # 混淆模式
        if re.search(r"\\x[0-9a-f]{2}", code):
            patterns["obfuscation_patterns"].append("hex_encoded_strings")
        if re.search(r"[a-zA-Z0-9+/]{20,}={0,2}", code):
            patterns["obfuscation_patterns"].append("base64_encoded_data")

        # 加密模式
        if re.search(r"(AES|DES|RSA|RC4)", code):
            patterns["encryption_patterns"].append("standard_crypto")
        if re.search(r"xor|XOR", code):
            patterns["encryption_patterns"].append("xor_encryption")

        return patterns

    def extract_algorithm_features(self, code: str) -> Dict[str, List[str]]:
        """提取算法特征

        Args:
            code: 要分析的代码

        Returns:
            算法特征字典
        """
        features = {
            "mathematical_operations": [],
            "cryptographic_features": [],
            "control_flow_features": [],
            "data_manipulation_features": [],
            "api_features": [],
        }

        # 数学运算特征
        math_ops = re.findall(r"(\+\+|--|[+\-*/%^&|])", code)
        features["mathematical_operations"] = list(set(math_ops))

        # 加密特征
        crypto_patterns = [
            (r"(sbox|s_box|substitution)", "substitution_box"),
            (r"(pbox|p_box|permutation)", "permutation_box"),
            (r"(round|rounds)", "round_function"),
            (r"(key_schedule|key_expansion)", "key_scheduling"),
            (r"(IV|initialization_vector)", "initialization_vector"),
        ]
        for pattern, feature in crypto_patterns:
            if re.search(pattern, code, re.IGNORECASE):
                features["cryptographic_features"].append(feature)

        # 控制流特征
        if "for" in code or "while" in code:
            features["control_flow_features"].append("loops")
        if "if" in code or "switch" in code:
            features["control_flow_features"].append("conditionals")
        if "goto" in code:
            features["control_flow_features"].append("goto_statements")

        # 数据操作特征
        if re.search(r"<<|>>", code):
            features["data_manipulation_features"].append("bit_shifting")
        if re.search(r"&|\||\^", code):
            features["data_manipulation_features"].append("bitwise_operations")
        if re.search(r"memcpy|strcpy|memmove", code):
            features["data_manipulation_features"].append("memory_operations")

        # API特征
        api_calls = re.findall(r"[A-Z][a-zA-Z0-9]*\(", code)
        features["api_features"] = list(set(api_calls))

        return features

    def identify_encryption_methods(self, code: str) -> List[Dict[str, Any]]:
        """识别加密方法

        Args:
            code: 要分析的代码

        Returns:
            识别到的加密方法列表
        """
        encryption_methods = []

        # 标准加密算法
        standard_algos = {
            "AES": r"(AES|aes|Rijndael)",
            "DES": r"(DES|des|TripleDES|3DES)",
            "RSA": r"(RSA|rsa|modexp)",
            "RC4": r"(RC4|rc4|ARCFOUR)",
            "SHA": r"(SHA|sha|SHA1|SHA256|SHA512)",
            "MD5": r"(MD5|md5|MessageDigest)",
            "HMAC": r"(HMAC|hmac)",
            "ChaCha20": r"(ChaCha|chacha20)",
            "Blowfish": r"(Blowfish|blowfish)",
        }

        for algo_name, pattern in standard_algos.items():
            if re.search(pattern, code):
                encryption_methods.append(
                    {
                        "type": "standard",
                        "algorithm": algo_name,
                        "confidence": 0.9,
                        "indicators": re.findall(pattern, code),
                    }
                )

        # 自定义加密识别
        if re.search(r"xor|XOR|\^", code):
            encryption_methods.append(
                {
                    "type": "custom",
                    "algorithm": "XOR",
                    "confidence": 0.7,
                    "indicators": ["XOR operations detected"],
                }
            )

        # 查找S-Box特征
        if re.search(r"(sbox|s_box|substitution_table)", code, re.IGNORECASE):
            encryption_methods.append(
                {
                    "type": "custom",
                    "algorithm": "Substitution Cipher",
                    "confidence": 0.6,
                    "indicators": ["S-Box pattern detected"],
                }
            )

        # 查找密钥调度
        if re.search(r"(key_schedule|key_expansion|round_key)", code, re.IGNORECASE):
            encryption_methods.append(
                {
                    "type": "block_cipher",
                    "algorithm": "Unknown Block Cipher",
                    "confidence": 0.5,
                    "indicators": ["Key scheduling detected"],
                }
            )

        return encryption_methods

    def restore_hashing_algorithms(self, code: str) -> Dict[str, Any]:
        """还原哈希算法

        Args:
            code: 包含哈希算法的代码

        Returns:
            还原的哈希算法信息
        """
        hash_info = {
            "detected_algorithms": [],
            "hash_functions": [],
            "restored_implementations": {},
            "constants_found": [],
        }

        # 检测常见哈希算法
        hash_patterns = {
            "MD5": {
                "constants": [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476],
                "rounds": 64,
                "block_size": 64,
            },
            "SHA1": {
                "constants": [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0],
                "rounds": 80,
                "block_size": 64,
            },
            "SHA256": {
                "constants": [0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A],
                "rounds": 64,
                "block_size": 64,
            },
        }

        # 搜索哈希常量
        hex_constants = re.findall(r"0x[0-9a-fA-F]{8}", code)
        for const in hex_constants:
            hash_info["constants_found"].append(const)

        # 识别哈希算法
        for algo_name, algo_info in hash_patterns.items():
            found_constants = 0
            for const in algo_info["constants"]:
                if f"0x{const:08X}" in code or f"0x{const:08x}" in code:
                    found_constants += 1

            if found_constants >= 2:
                hash_info["detected_algorithms"].append(
                    {
                        "algorithm": algo_name,
                        "confidence": found_constants / len(algo_info["constants"]),
                        "constants_matched": found_constants,
                    }
                )

        # 查找哈希函数实现
        func_patterns = [
            (r"def\s+(\w*hash\w*)\s*\(", "python"),
            (r"function\s+(\w*hash\w*)\s*\(", "javascript"),
            (r"(\w*hash\w*)\s*\([^)]*\)\s*{", "c/c++"),
        ]

        for pattern, lang in func_patterns:
            matches = re.findall(pattern, code, re.IGNORECASE)
            for match in matches:
                hash_info["hash_functions"].append({"name": match, "language": lang})

        # 尝试还原简单的哈希实现
        if "xor" in code.lower() or "^" in code:
            hash_info["restored_implementations"]["simple_xor_hash"] = """
def simple_xor_hash(data):
    hash_value = 0
    for byte in data:
        hash_value ^= byte
    return hash_value
"""

        return hash_info

    # 别名方法，保持向后兼容性
    def detect_encryption_algorithms(self, code: str) -> List[Dict[str, Any]]:
        """检测加密算法（identify_encryption_methods的别名）"""
        return self.identify_encryption_methods(code)

    def identify_hash_algorithms(self, code: str) -> Dict[str, Any]:
        """识别哈希算法（restore_hashing_algorithms的别名）"""
        return self.restore_hashing_algorithms(code)

    def identify_crypto(self, code: str) -> List[Dict[str, Any]]:
        """识别加密算法

        Args:
            code: 要分析的代码

        Returns:
            加密算法识别结果列表
        """
        return self.identify_encryption_methods(code)

    def detect_obfuscation(self, code: str) -> Dict[str, Any]:
        """检测代码混淆

        Args:
            code: 要分析的代码

        Returns:
            混淆检测结果
        """
        result = {
            "is_obfuscated": False,
            "obfuscation_techniques": [],
            "confidence": 0.0,
            "details": {},
        }

        # 变量名混淆检测
        if re.search(r"_0x[a-f0-9]+", code):
            result["is_obfuscated"] = True
            result["obfuscation_techniques"].append("hex_variable_names")
            result["confidence"] += 0.3

        # 字符串混淆检测
        if re.search(r"\\x[0-9a-f]{2}", code):
            result["is_obfuscated"] = True
            result["obfuscation_techniques"].append("hex_encoded_strings")
            result["confidence"] += 0.2

        # 控制流混淆检测
        if re.search(r"goto\s+\w+;", code) or re.search(r"switch.*default.*switch", code):
            result["is_obfuscated"] = True
            result["obfuscation_techniques"].append("control_flow_obfuscation")
            result["confidence"] += 0.3

        # Base64编码检测
        if re.search(r"[a-zA-Z0-9+/]{20,}={0,2}", code):
            result["is_obfuscated"] = True
            result["obfuscation_techniques"].append("base64_encoding")
            result["confidence"] += 0.2

        result["confidence"] = min(result["confidence"], 1.0)
        return result

    def generate_report(self, analysis_results: Dict[str, Any]) -> Dict[str, Any]:
        """生成分析报告

        Args:
            analysis_results: 分析结果

        Returns:
            格式化的报告
        """
        report = {
            "summary": {
                "total_algorithms": len(analysis_results.get("algorithms", [])),
                "success": analysis_results.get("success", False),
                "confidence": 0.0,
            },
            "algorithms": [],
            "recommendations": [],
            "metadata": {
                "analysis_time": analysis_results.get("analysis_time", 0),
                "file_path": analysis_results.get("file_path", ""),
                "warnings": analysis_results.get("warnings", []),
            },
        }

        # 处理算法列表
        for algo in analysis_results.get("algorithms", []):
            report["algorithms"].append(
                {
                    "type": algo.get("type", "unknown"),
                    "confidence": algo.get("confidence", 0.0),
                    "description": self._get_algorithm_description(algo.get("type", "")),
                    "patterns": algo.get("patterns", []),
                }
            )
            report["summary"]["confidence"] += algo.get("confidence", 0.0)

        # 计算平均置信度
        if report["algorithms"]:
            report["summary"]["confidence"] /= len(report["algorithms"])

        # 生成建议
        if report["summary"]["confidence"] < 0.5:
            report["recommendations"].append("低置信度结果，建议手动验证")
        if any("obfuscation" in algo["type"] for algo in report["algorithms"]):
            report["recommendations"].append("检测到代码混淆，建议使用反混淆工具")
        if any("crypto" in algo["type"] for algo in report["algorithms"]):
            report["recommendations"].append("检测到加密算法，注意密钥管理安全")

        return report

    def _get_algorithm_description(self, algo_type: str) -> str:
        """获取算法类型描述"""
        descriptions = {
            "obfuscation": "代码混淆技术，用于隐藏程序逻辑",
            "anti_debug": "反调试技术，用于阻止调试器分析",
            "encryption_custom": "自定义加密算法",
            "packing": "加壳技术，用于压缩和保护代码",
            "vm_protection": "虚拟机保护，使用自定义指令集",
            "control_flow": "控制流混淆，打乱程序执行顺序",
            "data_encoding": "数据编码技术",
            "string_encryption": "字符串加密保护",
            "AES": "AES对称加密算法",
            "DES": "DES对称加密算法",
            "RSA": "RSA非对称加密算法",
            "RC4": "RC4流加密算法",
            "SHA": "SHA哈希算法",
            "MD5": "MD5哈希算法",
        }
        return descriptions.get(algo_type, "未知算法类型")

    def generate_algorithm_report(self, analysis_results: Dict[str, Any]) -> str:
        """生成算法分析报告

        Args:
            analysis_results: 分析结果字典

        Returns:
            格式化的报告文本
        """
        report = []
        report.append("=" * 80)
        report.append("算法分析报告")
        report.append("=" * 80)
        report.append(f"生成时间: {time.strftime('%Y-%m-%d %H:%M:%S')}")
        report.append("")

        # 检测到的算法类型
        if "algorithm_types" in analysis_results:
            report.append("检测到的算法类型:")
            for algo_type in analysis_results["algorithm_types"]:
                report.append(f"  - {algo_type}")
            report.append("")

        # 置信度
        if "confidence" in analysis_results:
            report.append(f"总体置信度: {analysis_results['confidence']:.2%}")
            report.append("")

        # 代码模式
        if "patterns" in analysis_results:
            report.append("识别的代码模式:")
            patterns = analysis_results["patterns"]
            for pattern_type, pattern_list in patterns.items():
                if pattern_list:
                    report.append(f"  {pattern_type}:")
                    for pattern in pattern_list:
                        report.append(f"    - {pattern}")
            report.append("")

        # 加密方法
        if "encryption_methods" in analysis_results:
            report.append("识别的加密方法:")
            for method in analysis_results["encryption_methods"]:
                report.append(f"  - {method['algorithm']} (置信度: {method['confidence']:.2%})")
                if "indicators" in method:
                    report.append(f"    指标: {', '.join(method['indicators'])}")
            report.append("")

        # 哈希算法
        if "hash_algorithms" in analysis_results:
            report.append("检测到的哈希算法:")
            hash_info = analysis_results["hash_algorithms"]
            for algo in hash_info.get("detected_algorithms", []):
                report.append(f"  - {algo['algorithm']} (置信度: {algo['confidence']:.2%})")
            report.append("")

        # 还原建议
        if "suggestions" in analysis_results:
            report.append("还原建议:")
            for suggestion in analysis_results["suggestions"]:
                report.append(f"  - {suggestion}")
            report.append("")

        # 警告
        if "warnings" in analysis_results:
            report.append("警告:")
            for warning in analysis_results["warnings"]:
                report.append(f"  ⚠️  {warning}")
            report.append("")

        report.append("=" * 80)
        return "\n".join(report)


# 便捷函数
async def restore_algorithm(code: str, file_path: Optional[str] = None) -> Dict[str, Any]:
    """便捷的算法还原函数

    Args:
        code: 待还原的代码
        file_path: 可选的二进制文件路径

    Returns:
        还原结果字典
    """
    restorer = EnhancedAlgorithmRestorer()
    result = await restorer.restore_algorithm(code, file_path)

    return {
        "restored_code": result.restored_code,
        "algorithm_types": [algo.value for algo in result.algorithm_types],
        "confidence": result.confidence,
        "patterns_found": [p.name for p in result.patterns_found],
        "deobfuscation_applied": result.deobfuscation_applied,
        "suggestions": result.reconstruction_suggestions,
        "performance": result.performance_metrics,
        "warnings": result.warnings,
    }


if __name__ == "__main__":
    # 测试示例
    import asyncio

    test_code = """
    int _0x4a8f9d(_0x2e5a1b* _0x1f3c8e) {
        int _0x5d2e1a = 0;
        if (IsDebuggerPresent()) {
            return -1;
        }

        for (int _0x3a7b2c = 0; _0x3a7b2c < _0x1f3c8e->_0x8e4f1d; _0x3a7b2c++) {
            _0x5d2e1a ^= _0x1f3c8e->_0x9c3d2e[_0x3a7b2c];
        }

        char* _0x7f2a3b = "\\x48\\x65\\x6c\\x6c\\x6f";

        switch (state) {
            case 0: state = 5; break;
            case 5: state = 3; break;
            case 3: state = 7; break;
        }

        return _0x5d2e1a;
    }
    """

    async def test() -> None:
        result = await restore_algorithm(test_code)
        print("还原结果:")
        print(f"算法类型: {result['algorithm_types']}")
        print(f"置信度: {result['confidence']:.2f}")
        print(f"应用的技术: {result['deobfuscation_applied']}")
        print(f"\n还原后代码:\n{result['restored_code']}")
        print("\n重构建议:")
        for suggestion in result["suggestions"]:
            print(f"- {suggestion}")

    asyncio.run(test())
