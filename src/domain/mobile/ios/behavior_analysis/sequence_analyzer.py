#!/usr/bin/env python3

"""
行为序列分析器

此模块实现了基于深度学习的iOS应用行为序列分析功能。
通过对应用运行时行为序列进行建模和学习，能够识别异常行为和潜在风险。

参考研究实现了LSTM和Transformer模型用于序列分析。

作者: Innora安全研究团队
日期: 2025-04-12
"""

import json
import logging
import os
import pickle
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np


# 尝试导入深度学习库
try:
    import tensorflow as tf
    import tensorflow.keras.backend as K
    from tensorflow.keras.layers import (
        LSTM,
        Dense,
        Dropout,
        Embedding,
        GlobalAveragePooling1D,
        Input,
        LayerNormalization,
        MultiHeadAttention,
    )
    from tensorflow.keras.models import Model, load_model
    from tensorflow.keras.preprocessing.sequence import pad_sequences

    TENSORFLOW_AVAILABLE = True
except ImportError:
    TENSORFLOW_AVAILABLE = False
    logging.warning("TensorFlow未安装，某些高级特性将不可用")

# 配置日志
logging.basicConfig(
    level=logging.INFO, format="%(asctime)s - %(name)s - %(levelname)s - %(message)s"
)
logger = logging.getLogger("SequenceAnalyzer")


class SequenceTokenizer:
    """序列标记化工具，将事件序列转换为可训练的数字序列"""

    def __init__(self, max_vocab_size: int = 10000) -> None:
        """
        初始化标记器

        参数:
            max_vocab_size: 最大词汇表大小
        """
        self.event_to_index = {"<PAD>": 0, "<UNK>": 1}  # 特殊标记
        self.index_to_event = {0: "<PAD>", 1: "<UNK>"}  # 反向映射
        self.max_vocab_size = max_vocab_size
        self.event_counts = {}  # 事件出现次数

    def fit(self, event_sequences: List[List[str]]) -> None:
        """
        根据事件序列构建词汇表

        参数:
            event_sequences: 事件序列列表，每个序列是事件字符串列表
        """
        # 计算每个事件的出现次数
        for sequence in event_sequences:
            for event in sequence:
                if event not in self.event_counts:
                    self.event_counts[event] = 0
                self.event_counts[event] += 1

        # 按出现次数排序并选择前max_vocab_size个事件
        sorted_events = sorted(self.event_counts.items(), key=lambda x: x[1], reverse=True)[
            : self.max_vocab_size - 2
        ]  # 减去2是因为已有<PAD>和<UNK>

        # 重建索引映射
        idx = 2  # 从2开始，因为0和1已被占用
        for event, _ in sorted_events:
            self.event_to_index[event] = idx
            self.index_to_event[idx] = event
            idx += 1

        logger.info(f"词汇表构建完成，共{len(self.event_to_index)}个事件")

    def transform(
        self, event_sequences: List[List[str]], max_length: Optional[int] = None
    ) -> np.ndarray:
        """
        将事件序列转换为数字序列

        参数:
            event_sequences: 事件序列列表
            max_length: 最大序列长度，超过会被截断，不足会被填充

        返回:
            数字序列数组
        """
        # 转换事件为索引
        sequences = []
        for sequence in event_sequences:
            seq = [self.event_to_index.get(event, 1) for event in sequence]  # 未知事件用<UNK>标记
            sequences.append(seq)

        # 如果指定了最大长度，进行填充或截断
        if max_length is not None:
            sequences = pad_sequences(
                sequences,
                maxlen=max_length,
                padding="post",  # 在序列后填充
                truncating="post",  # 从序列尾截断
                value=0,  # 用<PAD>填充
            )

        return np.array(sequences)

    def inverse_transform(self, sequences: np.ndarray) -> List[List[str]]:
        """
        将数字序列转换回事件序列

        参数:
            sequences: 数字序列数组

        返回:
            事件序列列表
        """
        event_sequences = []
        for sequence in sequences:
            events = [self.index_to_event.get(idx, "<UNK>") for idx in sequence if idx != 0]
            event_sequences.append(events)
        return event_sequences

    def save(self, path: str) -> None:
        """
        保存标记器

        参数:
            path: 保存路径
        """
        data = {
            "event_to_index": self.event_to_index,
            "index_to_event": self.index_to_event,
            "max_vocab_size": self.max_vocab_size,
            "event_counts": self.event_counts,
        }
        with open(path, "wb") as f:
            pickle.dump(data, f)

    @classmethod
    def load(cls, path: str) -> "SequenceTokenizer":
        """
        加载标记器

        参数:
            path: 加载路径

        返回:
            加载的标记器
        """
        with open(path, "rb") as f:
            data = pickle.load(f)

        tokenizer = cls(max_vocab_size=data["max_vocab_size"])
        tokenizer.event_to_index = data["event_to_index"]
        tokenizer.index_to_event = data["index_to_event"]
        tokenizer.event_counts = data["event_counts"]

        return tokenizer


class EventSequenceExtractor:
    """事件序列提取器，从行为数据中提取事件序列"""

    def __init__(self, include_params: bool = True) -> None:
        """
        初始化提取器

        参数:
            include_params: 是否在事件中包含参数信息
        """
        self.include_params = include_params

    def extract_from_behavior_data(self, behavior_data: Dict) -> List[str]:
        """
        从行为数据中提取事件序列

        参数:
            behavior_data: 行为数据字典，如Frida监控输出

        返回:
            事件序列列表
        """
        events = []

        # 提取网络事件
        if "network" in behavior_data:
            network = behavior_data["network"]

            # HTTP请求
            for request in network.get("http_requests", []):
                method = request.get("method", "GET")
                url = request.get("url", "")
                if self.include_params:
                    events.append(f"HTTP_{method}_{self._clean_url(url)}")
                else:
                    events.append(f"HTTP_{method}")

            # Socket连接
            for conn in network.get("socket_connections", []):
                if "ip" in conn and "port" in conn:
                    if self.include_params:
                        events.append(f"SOCKET_CONNECT_{conn['ip']}:{conn['port']}")
                    else:
                        events.append("SOCKET_CONNECT")

        # 提取隐私事件
        if "privacy" in behavior_data:
            privacy = behavior_data["privacy"]

            # 敏感API访问
            for api in privacy.get("sensitive_apis", []):
                api_name = api.get("api", "")
                if api_name:
                    if self.include_params and "details" in api:
                        params = self._extract_key_params(api.get("details", {}))
                        events.append(f"API_{api_name}_{params}")
                    else:
                        events.append(f"API_{api_name}")

            # 权限访问
            for permission in privacy.get("permissions_accessed", []):
                events.append(f"PERMISSION_{permission}")

            # 设备标识符访问
            for identifier in privacy.get("device_identifiers", []):
                id_type = identifier.get("type", "")
                if id_type:
                    events.append(f"IDENTIFIER_{id_type}")

            # 剪贴板访问
            if privacy.get("clipboard_access", False):
                events.append("CLIPBOARD_ACCESS")

            # 钥匙串访问
            for keychain_op in privacy.get("keychain_access", []):
                operation = keychain_op.get("operation", "")
                if operation:
                    events.append(f"KEYCHAIN_{operation}")

        # 提取加密事件
        if "crypto" in behavior_data:
            crypto = behavior_data["crypto"]

            # 加密算法使用
            for algo in crypto.get("algorithms_used", []):
                if isinstance(algo, dict) and "algorithm" in algo:
                    events.append(f"CRYPTO_{algo['algorithm']}")
                elif isinstance(algo, str):
                    events.append(f"CRYPTO_{algo}")

            # 密钥派生
            for kdf in crypto.get("key_derivation", []):
                if isinstance(kdf, dict) and "algorithm" in kdf:
                    events.append(f"KDF_{kdf['algorithm']}")

            # 随机数生成
            for rng in crypto.get("random_generation", []):
                if isinstance(rng, dict) and "source" in rng:
                    events.append(f"RNG_{rng['source']}")

            # 证书操作
            for cert_op in crypto.get("certificate_operations", []):
                if isinstance(cert_op, dict) and "operation" in cert_op:
                    events.append(f"CERT_{cert_op['operation']}")

        # 提取文件系统事件
        if "filesystem" in behavior_data:
            fs = behavior_data["filesystem"]

            # 文件访问
            for file_path in fs.get("accessed_files", []):
                if self.include_params:
                    events.append(f"FILE_READ_{self._clean_path(file_path)}")
                else:
                    events.append("FILE_READ")

            # 文件写入
            for file_path in fs.get("written_files", {}).keys():
                if self.include_params:
                    events.append(f"FILE_WRITE_{self._clean_path(file_path)}")
                else:
                    events.append("FILE_WRITE")

            # 目录创建
            for dir_path in fs.get("created_directories", []):
                if self.include_params:
                    events.append(f"DIR_CREATE_{self._clean_path(dir_path)}")
                else:
                    events.append("DIR_CREATE")

            # 数据库操作
            for db_op in fs.get("database_operations", []):
                if isinstance(db_op, dict) and "operation" in db_op:
                    events.append(f"DB_{db_op['operation']}")

        # 提取动态代码事件
        if "dynamic_code" in behavior_data:
            dynamic = behavior_data["dynamic_code"]

            # 动态库加载
            for lib in dynamic.get("dynamic_libraries", []):
                if isinstance(lib, dict) and "path" in lib:
                    if self.include_params:
                        events.append(f"DYLIB_LOAD_{self._clean_path(lib['path'])}")
                    else:
                        events.append("DYLIB_LOAD")
                elif isinstance(lib, str):
                    if self.include_params:
                        events.append(f"DYLIB_LOAD_{self._clean_path(lib)}")
                    else:
                        events.append("DYLIB_LOAD")

            # JavaScript执行
            for js in dynamic.get("javascript_execution", []):
                events.append("JS_EXEC")

            # 方法swizzling
            for swizzle in dynamic.get("method_swizzling", []):
                events.append("METHOD_SWIZZLING")

            # 运行时修改
            for mod in dynamic.get("runtime_modifications", []):
                if isinstance(mod, dict) and "operation" in mod:
                    events.append(f"RUNTIME_MOD_{mod['operation']}")
                else:
                    events.append("RUNTIME_MOD")

            # 越狱检测
            if dynamic.get("jailbreak_detection", False):
                events.append("JAILBREAK_DETECTION")

        return events

    def _clean_url(self, url: str) -> str:
        """
        清理URL，保留主要部分

        参数:
            url: 原始URL

        返回:
            清理后的URL
        """
        try:
            from urllib.parse import urlparse

            parsed = urlparse(url)
            # 只保留主机名和路径主要部分
            path = parsed.path
            if len(path) > 20:
                path = path[:20] + "..."
            return f"{parsed.netloc}{path}"
        except Exception:
            return url[:30] if len(url) > 30 else url

    def _clean_path(self, path: str) -> str:
        """
        清理文件路径，保留主要部分

        参数:
            path: 原始路径

        返回:
            清理后的路径
        """
        # 只保留路径的最后两部分
        parts = path.split("/")
        if len(parts) > 2:
            return "/".join(parts[-2:])
        return path

    def _extract_key_params(self, details: Dict) -> str:
        """
        从详情字典中提取关键参数

        参数:
            details: 详情字典

        返回:
            参数字符串
        """
        # 只提取少量关键参数，避免序列过于特殊化
        if not details:
            return ""

        key_params = []
        for key in ["type", "permission", "dataType", "source", "operation"]:
            if key in details:
                key_params.append(f"{key}={details[key]}")

        if key_params:
            return "_".join(key_params)

        # 如果没有关键参数，返回空字符串
        return ""


class SequenceModelFactory:
    """序列模型工厂，用于创建和训练不同类型的序列模型"""

    @staticmethod
    def create_lstm_model(
        vocab_size: int,
        max_length: int,
        embedding_dim: int = 128,
        lstm_units: int = 64,
        dropout_rate: float = 0.2,
        num_classes: int = 2,  # 二分类: 正常/异常
    ) -> Model:
        """
        创建LSTM序列分类模型

        参数:
            vocab_size: 词汇表大小
            max_length: 序列最大长度
            embedding_dim: 嵌入维度
            lstm_units: LSTM单元数
            dropout_rate: Dropout比率
            num_classes: 类别数

        返回:
            LSTM模型
        """
        if not TENSORFLOW_AVAILABLE:
            raise ImportError("需要TensorFlow库才能创建LSTM模型")

        # 构建模型
        inputs = Input(shape=(max_length,))
        x = Embedding(vocab_size, embedding_dim, mask_zero=True)(inputs)
        x = LSTM(lstm_units, return_sequences=True)(x)
        x = Dropout(dropout_rate)(x)
        x = LSTM(lstm_units)(x)
        x = Dropout(dropout_rate)(x)

        if num_classes == 2:
            outputs = Dense(1, activation="sigmoid")(x)
            loss = "binary_crossentropy"
        else:
            outputs = Dense(num_classes, activation="softmax")(x)
            loss = "sparse_categorical_crossentropy"

        model = Model(inputs=inputs, outputs=outputs)
        model.compile(optimizer="adam", loss=loss, metrics=["accuracy"])

        return model

    @staticmethod
    def create_transformer_model(
        vocab_size: int,
        max_length: int,
        embedding_dim: int = 128,
        num_heads: int = 8,
        ff_dim: int = 512,
        num_transformer_blocks: int = 1,
        dropout_rate: float = 0.1,
        num_classes: int = 2,
    ) -> Model:
        """
        创建Transformer序列分类模型

        参数:
            vocab_size: 词汇表大小
            max_length: 序列最大长度
            embedding_dim: 嵌入维度
            num_heads: 注意力头数
            ff_dim: 前馈网络维度
            num_transformer_blocks: Transformer块数
            dropout_rate: Dropout比率
            num_classes: 类别数

        返回:
            Transformer模型
        """
        if not TENSORFLOW_AVAILABLE:
            raise ImportError("需要TensorFlow库才能创建Transformer模型")

        # 构建模型
        inputs = Input(shape=(max_length,))
        x = Embedding(vocab_size, embedding_dim, mask_zero=True)(inputs)

        # Transformer块
        for _ in range(num_transformer_blocks):
            # 多头自注意力
            attention_output = MultiHeadAttention(
                num_heads=num_heads, key_dim=embedding_dim // num_heads
            )(x, x, x)
            attention_output = Dropout(dropout_rate)(attention_output)
            x = LayerNormalization(epsilon=1e-6)(x + attention_output)

            # 前馈网络
            ff_output = Dense(ff_dim, activation="relu")(x)
            ff_output = Dense(embedding_dim)(ff_output)
            ff_output = Dropout(dropout_rate)(ff_output)
            x = LayerNormalization(epsilon=1e-6)(x + ff_output)

        # 全局池化
        x = GlobalAveragePooling1D()(x)

        if num_classes == 2:
            outputs = Dense(1, activation="sigmoid")(x)
            loss = "binary_crossentropy"
        else:
            outputs = Dense(num_classes, activation="softmax")(x)
            loss = "sparse_categorical_crossentropy"

        model = Model(inputs=inputs, outputs=outputs)
        model.compile(optimizer="adam", loss=loss, metrics=["accuracy"])

        return model


class SequenceAnalyzer:
    """序列分析器，完成行为序列的分析和异常检测"""

    def __init__(
        self,
        model_type: str = "lstm",
        model_path: Optional[str] = None,
        tokenizer_path: Optional[str] = None,
        max_length: int = 100,
        embedding_dim: int = 128,
        vocab_size: int = 10000,
        num_classes: int = 2,
    ):
        """
        初始化序列分析器

        参数:
            model_type: 模型类型，'lstm'或'transformer'
            model_path: 模型路径，如果有则加载现有模型
            tokenizer_path: 标记器路径，如果有则加载现有标记器
            max_length: 最大序列长度
            embedding_dim: 嵌入维度
            vocab_size: 词汇表大小
            num_classes: 类别数
        """
        self.model_type = model_type
        self.max_length = max_length
        self.embedding_dim = embedding_dim
        self.vocab_size = vocab_size
        self.num_classes = num_classes

        # 创建或加载标记器
        if tokenizer_path and os.path.exists(tokenizer_path):
            self.tokenizer = SequenceTokenizer.load(tokenizer_path)
            logger.info(f"已加载标记器: {tokenizer_path}")
        else:
            self.tokenizer = SequenceTokenizer(max_vocab_size=vocab_size)
            logger.info("已创建新标记器")

        # 创建或加载模型
        if TENSORFLOW_AVAILABLE:
            if model_path and os.path.exists(model_path):
                self.model = load_model(model_path)
                logger.info(f"已加载模型: {model_path}")
            else:
                self.model = self._create_model()
                logger.info(f"已创建新{model_type}模型")
        else:
            self.model = None
            logger.warning("TensorFlow未安装，模型不可用")

        # 事件提取器
        self.extractor = EventSequenceExtractor(include_params=True)

    def _create_model(self) -> Model:
        """
        创建模型

        返回:
            序列模型
        """
        if self.model_type == "lstm":
            return SequenceModelFactory.create_lstm_model(
                vocab_size=self.vocab_size,
                max_length=self.max_length,
                embedding_dim=self.embedding_dim,
                num_classes=self.num_classes,
            )
        if self.model_type == "transformer":
            return SequenceModelFactory.create_transformer_model(
                vocab_size=self.vocab_size,
                max_length=self.max_length,
                embedding_dim=self.embedding_dim,
                num_classes=self.num_classes,
            )
        raise ValueError(f"不支持的模型类型: {self.model_type}")

    def fit(
        self,
        event_sequences: List[List[str]],
        labels: np.ndarray,
        epochs: int = 10,
        batch_size: int = 32,
        validation_split: float = 0.2,
    ) -> Dict:
        """
        训练模型

        参数:
            event_sequences: 事件序列列表
            labels: 标签数组
            epochs: 训练轮数
            batch_size: 批次大小
            validation_split: 验证集比例

        返回:
            训练历史
        """
        if not TENSORFLOW_AVAILABLE:
            raise ImportError("需要TensorFlow库才能训练模型")

        # 构建词汇表
        self.tokenizer.fit(event_sequences)

        # 转换为数字序列
        X = self.tokenizer.transform(event_sequences, max_length=self.max_length)
        y = labels

        # 训练模型
        history = self.model.fit(
            X, y, epochs=epochs, batch_size=batch_size, validation_split=validation_split, verbose=1
        )

        return history.history

    def predict(self, event_sequences: List[List[str]]) -> np.ndarray:
        """
        预测序列类别

        参数:
            event_sequences: 事件序列列表

        返回:
            预测结果数组
        """
        if not TENSORFLOW_AVAILABLE or self.model is None:
            raise ImportError("模型不可用")

        # 转换为数字序列
        X = self.tokenizer.transform(event_sequences, max_length=self.max_length)

        # 预测
        predictions = self.model.predict(X)

        # 二分类时返回概率，多分类时返回类别
        if self.num_classes == 2:
            return predictions.flatten()
        return np.argmax(predictions, axis=1)

    def analyze_behavior_data(self, behavior_data: Dict) -> Dict[str, Any]:
        """
        分析行为数据

        参数:
            behavior_data: 行为数据字典

        返回:
            分析结果字典
        """
        # 提取事件序列
        events = self.extractor.extract_from_behavior_data(behavior_data)

        # 如果序列为空，返回空结果
        if not events:
            return {
                "sequence_length": 0,
                "events": [],
                "prediction": None,
                "is_anomalous": False,
                "confidence": 0.0,
                "analysis_time": datetime.now().isoformat(),
            }

        # 预测结果
        prediction = None
        confidence = 0.0
        is_anomalous = False

        if TENSORFLOW_AVAILABLE and self.model is not None:
            try:
                # 预测
                pred = self.predict([events])

                if self.num_classes == 2:
                    # 二分类，pred是概率数组
                    confidence = float(pred[0])
                    is_anomalous = confidence > 0.5
                    prediction = "异常" if is_anomalous else "正常"
                else:
                    # 多分类，pred是类别索引数组
                    class_idx = int(pred[0])
                    prediction = f"类别_{class_idx}"
                    is_anomalous = class_idx != 0  # 假设0是正常类
                    confidence = 1.0  # 多分类置信度暂不提供
            except Exception as e:
                logger.error(f"预测过程中出错: {e!s}")
                prediction = "无法预测"
        else:
            prediction = "模型不可用"

        # 构建结果
        return {
            "sequence_length": len(events),
            "events": events,
            "prediction": prediction,
            "is_anomalous": is_anomalous,
            "confidence": confidence,
            "analysis_time": datetime.now().isoformat(),
        }

    def save(self, model_path: str, tokenizer_path: str) -> None:
        """
        保存模型和标记器

        参数:
            model_path: 模型保存路径
            tokenizer_path: 标记器保存路径
        """
        # 保存模型
        if TENSORFLOW_AVAILABLE and self.model is not None:
            self.model.save(model_path)
            logger.info(f"模型已保存到: {model_path}")

        # 保存标记器
        self.tokenizer.save(tokenizer_path)
        logger.info(f"标记器已保存到: {tokenizer_path}")


def create_training_data_from_directory(
    directory: str, label_mapping: Dict[str, int] = None
) -> Tuple[List[List[str]], np.ndarray]:
    """
    从目录中读取分析结果，创建训练数据

    参数:
        directory: 结果文件目录
        label_mapping: 标签映射，如果为None，则自动从文件名推断

    返回:
        事件序列列表和标签数组
    """
    event_sequences = []
    labels = []

    # 默认标签映射
    if label_mapping is None:
        label_mapping = {"normal": 0, "anomalous": 1}

    # 遍历目录下的所有JSON文件
    for file_name in os.listdir(directory):
        if not file_name.endswith(".json"):
            continue

        file_path = os.path.join(directory, file_name)

        # 从文件名推断标签
        label = None
        for key in label_mapping:
            if key in file_name.lower():
                label = label_mapping[key]
                break

        # 如果无法推断标签，跳过该文件
        if label is None:
            logger.warning(f"无法从文件名推断标签: {file_name}")
            continue

        # 读取行为数据
        try:
            with open(file_path, encoding="utf-8") as f:
                behavior_data = json.load(f)

            # 提取事件序列
            extractor = EventSequenceExtractor(include_params=True)
            events = extractor.extract_from_behavior_data(behavior_data)

            if events:
                event_sequences.append(events)
                labels.append(label)
        except Exception as e:
            logger.error(f"处理文件时出错: {file_path}, {e!s}")

    return event_sequences, np.array(labels)


def main() -> None:
    """主函数，用于命令行调用"""
    import argparse

    parser = argparse.ArgumentParser(description="iOS应用行为序列分析工具")

    # 子命令
    subparsers = parser.add_subparsers(dest="command", help="命令")

    # 训练命令
    train_parser = subparsers.add_parser("train", help="训练模型")
    train_parser.add_argument("--data-dir", "-d", required=True, help="训练数据目录")
    train_parser.add_argument(
        "--model-type", "-m", choices=["lstm", "transformer"], default="lstm", help="模型类型"
    )
    train_parser.add_argument("--epochs", "-e", type=int, default=10, help="训练轮数")
    train_parser.add_argument("--batch-size", "-b", type=int, default=32, help="批次大小")
    train_parser.add_argument("--output-dir", "-o", default="models", help="模型输出目录")

    # 分析命令
    analyze_parser = subparsers.add_parser("analyze", help="分析行为数据")
    analyze_parser.add_argument("--input", "-i", required=True, help="行为数据文件")
    analyze_parser.add_argument("--model", "-m", required=True, help="模型文件")
    analyze_parser.add_argument("--tokenizer", "-t", required=True, help="标记器文件")
    analyze_parser.add_argument("--output", "-o", help="输出文件")

    args = parser.parse_args()

    # 执行命令
    if args.command == "train":
        # 创建输出目录
        os.makedirs(args.output_dir, exist_ok=True)

        # 加载训练数据
        event_sequences, labels = create_training_data_from_directory(args.data_dir)

        if len(event_sequences) == 0:
            logger.error("没有找到训练数据")
            return

        logger.info(f"加载了{len(event_sequences)}个训练样本")

        # 创建分析器
        analyzer = SequenceAnalyzer(model_type=args.model_type)

        # 训练模型
        history = analyzer.fit(
            event_sequences=event_sequences,
            labels=labels,
            epochs=args.epochs,
            batch_size=args.batch_size,
        )

        # 保存模型和标记器
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        model_path = os.path.join(args.output_dir, f"{args.model_type}_model_{timestamp}.h5")
        tokenizer_path = os.path.join(args.output_dir, f"tokenizer_{timestamp}.pkl")

        analyzer.save(model_path, tokenizer_path)

        # 保存训练历史
        history_path = os.path.join(args.output_dir, f"history_{timestamp}.json")
        with open(history_path, "w", encoding="utf-8") as f:
            json.dump(history, f, indent=2)

        logger.info(f"训练完成，模型保存到: {model_path}")

    elif args.command == "analyze":
        # 加载行为数据
        with open(args.input, encoding="utf-8") as f:
            behavior_data = json.load(f)

        # 创建分析器
        analyzer = SequenceAnalyzer(model_path=args.model, tokenizer_path=args.tokenizer)

        # 分析数据
        result = analyzer.analyze_behavior_data(behavior_data)

        # 输出结果
        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                json.dump(result, f, indent=2)
            logger.info(f"分析结果已保存到: {args.output}")
        else:
            print(json.dumps(result, indent=2))

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
