"""
二进制特征向量化模型
提供多种二进制数据的特征提取和向量化功能。
"""

import hashlib
import logging
import re
from dataclasses import dataclass
from enum import Enum
from typing import Dict, List, Optional, Tuple, Union

import numpy as np


# 设置日志
logger = logging.getLogger(__name__)


class BinaryFeatureType(Enum):
    """二进制特征类型枚举"""

    BYTE_NGRAM = "byte_ngram"  # 字节n-gram
    OPCODE_SEQUENCE = "opcode_sequence"  # 操作码序列
    FUNCTION_CALL = "function_call"  # 函数调用图
    CONTROL_FLOW = "control_flow"  # 控制流图
    API_USAGE = "api_usage"  # API使用模式
    STRING_PATTERN = "string_pattern"  # 字符串模式
    HYBRID = "hybrid"  # 混合特征


@dataclass
class BinaryEmbeddingConfig:
    """二进制嵌入配置"""

    feature_types: List[BinaryFeatureType]  # 使用的特征类型列表
    embedding_dim: int = 768  # 嵌入维度
    ngram_sizes: List[int] = (2, 3, 4)  # n-gram大小
    max_features: int = 10000  # 最大特征数
    normalize: bool = True  # 是否归一化向量
    weight_schema: Dict[BinaryFeatureType, float] = None  # 特征类型权重

    def __post_init__(self) -> None:
        """初始化后检查并设置默认权重"""
        if self.weight_schema is None:
            self.weight_schema = {
                feature_type: 1.0 / len(self.feature_types) for feature_type in self.feature_types
            }


class BinaryEmbedder:
    """二进制数据嵌入器类"""

    def __init__(self, config: BinaryEmbeddingConfig) -> None:
        """
        初始化二进制数据嵌入器

        Args:
            config: 嵌入配置
        """
        self.config = config
        self._feature_extractors = {
            BinaryFeatureType.BYTE_NGRAM: self._extract_byte_ngrams,
            BinaryFeatureType.OPCODE_SEQUENCE: self._extract_opcode_sequences,
            BinaryFeatureType.FUNCTION_CALL: self._extract_function_calls,
            BinaryFeatureType.CONTROL_FLOW: self._extract_control_flow,
            BinaryFeatureType.API_USAGE: self._extract_api_usage,
            BinaryFeatureType.STRING_PATTERN: self._extract_string_patterns,
        }
        self._embedding_cache = {}
        logger.info(f"初始化二进制嵌入器，配置：{config}")

    def embed_binary(
        self, binary_data: bytes, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> np.ndarray:
        """
        将二进制数据嵌入到向量空间

        Args:
            binary_data: 二进制数据
            disassembly: 反汇编代码（可选）
            metadata: 额外元数据（可选）

        Returns:
            嵌入向量
        """
        # 计算数据哈希作为缓存键
        data_hash = hashlib.md5(binary_data, usedforsecurity=False).hexdigest()
        if data_hash in self._embedding_cache:
            return self._embedding_cache[data_hash]

        # 提取所有配置的特征
        feature_vectors = []

        for feature_type in self.config.feature_types:
            if feature_type == BinaryFeatureType.HYBRID:
                # 混合特征模式使用所有特征并按权重组合
                hybrid_vector = self._create_hybrid_embedding(binary_data, disassembly, metadata)
                feature_vectors.append(hybrid_vector)
            else:
                # 提取单个特征类型
                extractor = self._feature_extractors.get(feature_type)
                if extractor is None:
                    logger.warning(f"未知的特征类型: {feature_type}")
                    continue

                feature_vector = extractor(binary_data, disassembly, metadata)
                if feature_vector is not None:
                    # 应用该特征类型的权重
                    weight = self.config.weight_schema.get(feature_type, 1.0)
                    feature_vectors.append(feature_vector * weight)

        if not feature_vectors:
            logger.warning("没有有效的特征向量生成")
            # 返回零向量
            result = np.zeros(self.config.embedding_dim)
        else:
            # 合并所有特征向量
            result = np.mean(feature_vectors, axis=0)

            # 确保维度正确
            if result.shape[0] != self.config.embedding_dim:
                result = self._resize_vector(result, self.config.embedding_dim)

            # 归一化
            if self.config.normalize:
                result = self._normalize_vector(result)

        # 缓存结果
        self._embedding_cache[data_hash] = result
        return result

    def embed_batch(
        self,
        binary_data_list: List[bytes],
        disassembly_list: Optional[List[str]] = None,
        metadata_list: Optional[List[Dict]] = None,
    ) -> np.ndarray:
        """
        批量嵌入二进制数据

        Args:
            binary_data_list: 二进制数据列表
            disassembly_list: 反汇编代码列表（可选）
            metadata_list: 元数据列表（可选）

        Returns:
            嵌入向量批次
        """
        # 准备参数
        if disassembly_list is None:
            disassembly_list = [None] * len(binary_data_list)
        if metadata_list is None:
            metadata_list = [None] * len(binary_data_list)

        # 生成所有嵌入
        embeddings = []
        for i, binary_data in enumerate(binary_data_list):
            embedding = self.embed_binary(
                binary_data,
                disassembly_list[i] if i < len(disassembly_list) else None,
                metadata_list[i] if i < len(metadata_list) else None,
            )
            embeddings.append(embedding)

        return np.array(embeddings)

    def _extract_byte_ngrams(
        self, binary_data: bytes, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> np.ndarray:
        """
        提取字节n-gram特征

        Args:
            binary_data: 二进制数据
            disassembly: 反汇编代码（未使用）
            metadata: 额外元数据（未使用）

        Returns:
            特征向量
        """
        # 将二进制数据转换为十六进制字符串
        hex_data = binary_data.hex()

        # 提取ngram
        ngrams = []
        for n in self.config.ngram_sizes:
            ngrams.extend([hex_data[i : i + n * 2] for i in range(0, len(hex_data) - n * 2 + 1, 2)])

        # 只保留最频繁的ngram
        ngram_freq = {}
        for ngram in ngrams:
            ngram_freq[ngram] = ngram_freq.get(ngram, 0) + 1

        top_ngrams = sorted(ngram_freq.items(), key=lambda x: x[1], reverse=True)
        top_ngrams = top_ngrams[: self.config.max_features]

        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)
        for i, (ngram, freq) in enumerate(top_ngrams):
            if i >= self.config.embedding_dim:
                break
            # 使用ngram的哈希作为索引
            idx = int(hashlib.md5(ngram.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[idx] = freq

        return self._normalize_vector(vector)

    def _extract_opcode_sequences(
        self, binary_data: bytes, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> Optional[np.ndarray]:
        """
        提取操作码序列特征

        Args:
            binary_data: 二进制数据
            disassembly: 反汇编代码
            metadata: 额外元数据

        Returns:
            特征向量
        """
        if disassembly is None:
            logger.warning("提取操作码序列需要反汇编代码")
            return None

        # 从反汇编中提取操作码
        opcodes = []

        # 正则表达式匹配常见的操作码格式
        opcode_pattern = r"^\s*[0-9a-f]+:\s+[0-9a-f\s]+\s+([a-z][a-z0-9.]*).*$"

        for line in disassembly.splitlines():
            match = re.match(opcode_pattern, line)
            if match:
                opcodes.append(match.group(1))

        if not opcodes:
            logger.warning("无法从反汇编中提取操作码")
            return None

        # 生成操作码序列的n-gram
        opcode_ngrams = []
        for n in range(1, 4):  # 1-gram, 2-gram, 3-gram
            opcode_ngrams.extend(
                [" ".join(opcodes[i : i + n]) for i in range(len(opcodes) - n + 1)]
            )

        # 计算频率
        ngram_freq = {}
        for ngram in opcode_ngrams:
            ngram_freq[ngram] = ngram_freq.get(ngram, 0) + 1

        # 选择最常见的n-gram
        top_ngrams = sorted(ngram_freq.items(), key=lambda x: x[1], reverse=True)
        top_ngrams = top_ngrams[: self.config.max_features]

        # 创建特征向量
        vector = np.zeros(self.config.embedding_dim)
        for i, (ngram, freq) in enumerate(top_ngrams):
            if i >= self.config.embedding_dim:
                break
            # 使用ngram的哈希作为索引
            idx = int(hashlib.md5(ngram.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[idx] = freq

        return self._normalize_vector(vector)

    def _extract_function_calls(
        self, binary_data: bytes, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> Optional[np.ndarray]:
        """从反汇编代码中提取函数调用特征"""
        if disassembly is None and metadata is None:
            logger.warning("提取函数调用需要反汇编代码或元数据")
            return None

        # 如果元数据中包含函数调用信息，直接使用
        if metadata and "function_calls" in metadata:
            function_calls = metadata["function_calls"]
        # 否则从反汇编中提取
        elif disassembly:
            # 匹配函数调用，如 "call func_name" 或 "jmp func_name"
            call_pattern = r"\b(?:call|jmp)\s+([a-zA-Z_][a-zA-Z0-9_]*)"
            function_calls = re.findall(call_pattern, disassembly)
        else:
            return None

        if not function_calls:
            logger.warning("未找到函数调用")
            return None

        # 创建基于函数名称的特征向量
        vector = np.zeros(self.config.embedding_dim)

        # 对每个函数调用计算哈希
        for func_name in function_calls:
            # 函数名的哈希作为索引
            idx = int(hashlib.md5(func_name.encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[idx] += 1

        return self._normalize_vector(vector)

    def _extract_control_flow(
        self, binary_data: bytes, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> Optional[np.ndarray]:
        """提取控制流图特征"""
        # 需要反汇编或控制流元数据
        if disassembly is None and (metadata is None or "control_flow" not in metadata):
            logger.warning("提取控制流需要反汇编代码或元数据")
            return None

        # 从元数据中获取控制流信息
        if metadata and "control_flow" in metadata:
            control_flow_info = metadata["control_flow"]
            # 假设控制流信息是边的列表 [(from_block, to_block, type), ...]
            edges = control_flow_info.get("edges", [])
            nodes = control_flow_info.get("nodes", [])
        else:
            # 从反汇编中简单提取跳转指令
            jump_pattern = r"\b(?:j[a-z]+|call|ret)\b"
            jumps = re.findall(jump_pattern, disassembly)

            # 简单估计控制流复杂度
            edges = []
            nodes = set()

            # 扫描反汇编获取基本块
            block_pattern = r"^([0-9a-f]+):"
            blocks = re.findall(block_pattern, disassembly, re.MULTILINE)

            nodes = set(blocks)

            # 扫描跳转指令
            jump_addr_pattern = r"\b(?:j[a-z]+|call)\s+([0-9a-f]+)\b"
            jump_edges = re.findall(jump_addr_pattern, disassembly)

            # 构建简化的边集合
            current_block = None
            for line in disassembly.splitlines():
                block_match = re.match(block_pattern, line)
                if block_match:
                    current_block = block_match.group(1)
                    continue

                if current_block:
                    jump_match = re.search(jump_addr_pattern, line)
                    if jump_match:
                        target = jump_match.group(1)
                        edges.append((current_block, target, "jump"))

        if not nodes and not edges:
            logger.warning("未找到控制流信息")
            return None

        # 基于控制流创建特征
        # 我们计算一些简单的图度量
        vector = np.zeros(self.config.embedding_dim)

        # 计算一些基本图指标
        num_nodes = len(nodes)
        num_edges = len(edges)

        if num_nodes == 0:
            logger.warning("控制流图中没有节点")
            return None

        # 计算每种跳转类型的频率
        jump_types = {}
        for _, _, jump_type in edges:
            jump_types[jump_type] = jump_types.get(jump_type, 0) + 1

        # 计算平均出度
        out_degrees = {}
        for from_block, _, _ in edges:
            out_degrees[from_block] = out_degrees.get(from_block, 0) + 1

        avg_out_degree = sum(out_degrees.values()) / num_nodes if num_nodes > 0 else 0

        # 填充向量的不同部分
        features = [
            num_nodes,
            num_edges,
            avg_out_degree,
            num_edges / num_nodes if num_nodes > 0 else 0,
        ]

        # 为每种跳转类型添加特征
        for jump_type, count in jump_types.items():
            features.append(count)
            features.append(count / num_edges if num_edges > 0 else 0)

        # 根据块地址的分布添加特征
        if nodes:
            block_addrs = [int(addr, 16) if isinstance(addr, str) else addr for addr in nodes]
            features.extend(
                [
                    min(block_addrs),
                    max(block_addrs),
                    max(block_addrs) - min(block_addrs),  # 地址范围
                    np.median(block_addrs) if block_addrs else 0,
                ]
            )

        # 只使用前embedding_dim个特征，或者循环填充
        for i, feature in enumerate(features):
            vector[i % self.config.embedding_dim] += feature

        return self._normalize_vector(vector)

    def _extract_api_usage(
        self, binary_data: bytes, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> Optional[np.ndarray]:
        """提取API使用模式特征"""
        # 需要元数据中包含API调用信息
        if metadata is None or ("api_calls" not in metadata and "imports" not in metadata):
            # 尝试从反汇编中提取
            if disassembly is None:
                logger.warning("提取API使用需要元数据或反汇编")
                return None

            # 简单的导入函数匹配模式
            import_pattern = r"(?:IMPORT|call|jmp)\s+([A-Za-z0-9_.]+)"
            api_calls = re.findall(import_pattern, disassembly)
        else:
            # 从元数据获取API调用
            api_calls = metadata.get("api_calls", []) or metadata.get("imports", [])

        if not api_calls:
            logger.warning("未找到API调用")
            return None

        # 创建API调用向量
        vector = np.zeros(self.config.embedding_dim)

        # 对每个API调用计算特征
        for api in api_calls:
            # API名称哈希作为索引
            idx = int(hashlib.md5(str(api).encode()).hexdigest(), 16) % self.config.embedding_dim  # nosec B324
            vector[idx] += 1

            # 如果是常见的危险API，增加权重
            dangerous_apis = {
                "strcpy",
                "memcpy",
                "gets",
                "scanf",
                "system",
                "exec",
                "popen",
                "CreateProcess",
                "ShellExecute",
            }

            for dangerous in dangerous_apis:
                if dangerous in str(api).lower():
                    vector[idx] += 2  # 额外加权
                    break

        return self._normalize_vector(vector)

    def _extract_string_patterns(
        self, binary_data: bytes, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> np.ndarray:
        """提取字符串模式特征"""
        # 从二进制数据中提取ASCII和Unicode字符串
        ascii_strings = self._extract_ascii_strings(binary_data)
        unicode_strings = self._extract_unicode_strings(binary_data)

        all_strings = ascii_strings + unicode_strings

        # 如果元数据中包含字符串信息，也添加进来
        if metadata and "strings" in metadata:
            all_strings.extend(metadata["strings"])

        # 创建字符串特征向量
        vector = np.zeros(self.config.embedding_dim)

        if not all_strings:
            logger.warning("未找到字符串")
            return vector

        # 计算字符串特征
        for s in all_strings:
            # 字符串哈希作为索引
            idx = (
                int(hashlib.md5(s.encode("utf-8", errors="ignore")).hexdigest(), 16)
                % self.config.embedding_dim
            )  # nosec B324
            vector[idx] += 1

            # 分析字符串内容
            s_lower = s.lower()

            # 检测可能的文件路径
            if "/" in s or "\\" in s or re.search(r"\.[a-zA-Z0-9]{2,4}$", s):
                file_idx = (idx + 1) % self.config.embedding_dim
                vector[file_idx] += 0.5

            # 检测URL
            if re.search(r"https?://|www\.", s_lower):
                url_idx = (idx + 2) % self.config.embedding_dim
                vector[url_idx] += 0.5

            # 检测IP地址
            if re.search(r"\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b", s):
                ip_idx = (idx + 3) % self.config.embedding_dim
                vector[ip_idx] += 0.5

            # 检测格式字符串
            if "%" in s and any(c in s for c in "sdixXufeEgGpoac"):
                format_idx = (idx + 4) % self.config.embedding_dim
                vector[format_idx] += 0.5

            # 检测命令注入相关字符串
            command_patterns = ["cmd", "exec", "system", "bash", "sh ", "powershell"]
            if any(pattern in s_lower for pattern in command_patterns):
                cmd_idx = (idx + 5) % self.config.embedding_dim
                vector[cmd_idx] += 1

        return self._normalize_vector(vector)

    def _extract_ascii_strings(self, binary_data: bytes, min_length: int = 4) -> List[str]:
        """从二进制数据中提取ASCII字符串"""
        result = []
        current_string = ""

        for byte in binary_data:
            # 可打印ASCII字符
            if 32 <= byte <= 126:
                current_string += chr(byte)
            else:
                if len(current_string) >= min_length:
                    result.append(current_string)
                current_string = ""

        # 检查最后一个字符串
        if len(current_string) >= min_length:
            result.append(current_string)

        return result

    def _extract_unicode_strings(self, binary_data: bytes, min_length: int = 4) -> List[str]:
        """从二进制数据中提取Unicode字符串"""
        result = []

        # 尝试以UTF-16解码
        try:
            # 处理可能的BOM
            if len(binary_data) >= 2:
                if binary_data[:2] == b"\xff\xfe":  # UTF-16LE
                    text = binary_data[2:].decode("utf-16le", errors="ignore")
                elif binary_data[:2] == b"\xfe\xff":  # UTF-16BE
                    text = binary_data[2:].decode("utf-16be", errors="ignore")
                else:
                    # 尝试两种编码
                    text_le = binary_data.decode("utf-16le", errors="ignore")
                    text_be = binary_data.decode("utf-16be", errors="ignore")
                    # 选择产生更少替换字符的编码
                    text = text_le if text_le.count("\ufffd") < text_be.count("\ufffd") else text_be
            else:
                return []

            # 提取有效字符串
            for match in re.finditer(r"[^\x00-\x1F\x7F-\x9F]{" + str(min_length) + r",}", text):
                result.append(match.group(0))

        except Exception as e:
            logger.warning(f"Unicode字符串提取错误: {e}")

        return result

    def _create_hybrid_embedding(
        self, binary_data: bytes, disassembly: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> np.ndarray:
        """创建混合特征嵌入"""
        vectors = []

        # 提取所有类型的特征
        for feature_type, extractor in self._feature_extractors.items():
            try:
                vector = extractor(binary_data, disassembly, metadata)
                if vector is not None:
                    # 应用特征类型权重
                    weight = self.config.weight_schema.get(feature_type, 1.0)
                    vectors.append(vector * weight)
            except Exception as e:
                logger.warning(f"提取特征 {feature_type.value} 时出错: {e}")

        if not vectors:
            logger.warning("无法创建混合嵌入，没有有效的特征向量")
            return np.zeros(self.config.embedding_dim)

        # 加权平均所有特征向量
        result = np.mean(vectors, axis=0)

        # 确保向量维度正确
        if result.shape[0] != self.config.embedding_dim:
            result = self._resize_vector(result, self.config.embedding_dim)

        return self._normalize_vector(result)

    def _normalize_vector(self, vector: np.ndarray) -> np.ndarray:
        """归一化向量"""
        if not self.config.normalize:
            return vector

        norm = np.linalg.norm(vector)
        if norm > 0:
            return vector / norm
        return vector

    def _resize_vector(self, vector: np.ndarray, target_dim: int) -> np.ndarray:
        """调整向量维度"""
        current_dim = vector.shape[0]

        if current_dim == target_dim:
            return vector

        if current_dim > target_dim:
            # 降维：取前 target_dim 个元素
            return vector[:target_dim]
        # 升维：填充零
        result = np.zeros(target_dim)
        result[:current_dim] = vector
        return result
