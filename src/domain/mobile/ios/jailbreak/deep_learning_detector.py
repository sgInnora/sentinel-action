#!/usr/bin/env python3
"""
深度学习驱动的越狱检测器

实现深度学习模型来识别越狱模式，提供更准确的检测能力：
- 基于序列的行为分析
- 图神经网络检测异常联系
- 卷积神经网络检测代码模式
- 集成学习提高准确率
- 自动特征提取
- 持续学习能力

作者: Claude
日期: 2025-07-17
版本: 1.0.0
"""

import json
import logging
import os
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import joblib
import numpy as np
import pandas as pd
import torch
import torch.nn as nn
import torch.nn.functional as F
from sklearn.preprocessing import StandardScaler
from torch.utils.data import DataLoader, Dataset


try:
    import tensorflow as tf
    from tensorflow.keras import layers, models

    HAS_TF = True
except ImportError:
    HAS_TF = False

try:
    import mlx.core as mx
    import mlx.nn as mlx_nn

    HAS_MLX = True
except ImportError:
    HAS_MLX = False


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class JailbreakSequence:
    """越狱行为序列"""

    api_calls: List[str]
    file_operations: List[str]
    network_events: List[str]
    timestamp: float
    label: Optional[bool] = None  # 是否为越狱
    confidence: float = 0.0


@dataclass
class CodePattern:
    """代码模式"""

    pattern_type: str
    pattern_data: np.ndarray
    context: Dict[str, Any]
    is_jailbreak: Optional[bool] = None
    similarity_score: float = 0.0


class BehaviorSequenceDataset(Dataset):
    """行为序列数据集"""

    def __init__(self, sequences: List[JailbreakSequence], max_length: int = 1000) -> None:
        self.sequences = sequences
        self.max_length = max_length
        self.scaler = StandardScaler()
        self._prepare_data()

    def _prepare_data(self) -> None:
        """准备数据"""
        # 创建词汇表
        all_events = []
        for seq in self.sequences:
            all_events.extend(seq.api_calls)
            all_events.extend(seq.file_operations)
            all_events.extend(seq.network_events)

        unique_events = list(set(all_events))
        self.vocab = {event: idx for idx, event in enumerate(unique_events)}
        self.vocab["<PAD>"] = len(self.vocab)
        self.vocab["<UNK>"] = len(self.vocab)

    def __len__(self) -> Any:
        return len(self.sequences)

    def __getitem__(self, idx: Any) -> Any:
        sequence = self.sequences[idx]

        # 合并所有事件
        all_events = sequence.api_calls + sequence.file_operations + sequence.network_events

        # 转换为索引
        indices = [self.vocab.get(event, self.vocab["<UNK>"]) for event in all_events]

        # 填充或截断
        if len(indices) < self.max_length:
            indices.extend([self.vocab["<PAD>"]] * (self.max_length - len(indices)))
        else:
            indices = indices[: self.max_length]

        label = 1 if sequence.label else 0

        return torch.tensor(indices, dtype=torch.long), torch.tensor(label, dtype=torch.float)


class LSTMBehaviorAnalyzer(nn.Module):
    """基于LSTM的行为分析器"""

    def __init__(self, vocab_size: int, embedding_dim: int = 128, hidden_dim: int = 256) -> None:
        super().__init__()
        self.embedding = nn.Embedding(vocab_size, embedding_dim)
        self.lstm = nn.LSTM(
            embedding_dim,
            hidden_dim,
            num_layers=2,
            batch_first=True,
            dropout=0.2,
            bidirectional=True,
        )
        self.fc1 = nn.Linear(hidden_dim * 2, 128)
        self.fc2 = nn.Linear(128, 64)
        self.fc3 = nn.Linear(64, 1)
        self.dropout = nn.Dropout(0.3)

    def forward(self, x: Any) -> Any:
        # 嵌入
        embedded = self.embedding(x)

        # LSTM处理
        lstm_out, (hidden, cell) = self.lstm(embedded)

        # 使用最后一个时间步的输出
        final_hidden = torch.cat([hidden[-2], hidden[-1]], dim=1)

        # 全连接层
        x = F.relu(self.fc1(final_hidden))
        x = self.dropout(x)
        x = F.relu(self.fc2(x))
        x = self.dropout(x)
        x = torch.sigmoid(self.fc3(x))

        return x


class GraphNeuralNetworkDetector(nn.Module):
    """图神经网络检测器"""

    def __init__(self, node_features: int, hidden_dim: int = 128) -> None:
        super().__init__()
        self.conv1 = nn.Linear(node_features, hidden_dim)
        self.conv2 = nn.Linear(hidden_dim, hidden_dim)
        self.conv3 = nn.Linear(hidden_dim, 64)
        self.fc1 = nn.Linear(64, 32)
        self.fc2 = nn.Linear(32, 1)
        self.dropout = nn.Dropout(0.2)

    def forward(self, node_features: Any, edge_index: Any) -> Any:
        # 图卷积
        x = F.relu(self.conv1(node_features))
        x = self.dropout(x)
        x = F.relu(self.conv2(x))
        x = self.dropout(x)
        x = F.relu(self.conv3(x))

        # 全局池化
        x = torch.mean(x, dim=0, keepdim=True)

        # 分类
        x = F.relu(self.fc1(x))
        x = torch.sigmoid(self.fc2(x))

        return x


class ConvPatternDetector(nn.Module):
    """卷积模式检测器"""

    def __init__(self, input_channels: int = 1, pattern_length: int = 1024) -> None:
        super().__init__()
        self.conv1 = nn.Conv1d(input_channels, 32, kernel_size=5, stride=1, padding=2)
        self.conv2 = nn.Conv1d(32, 64, kernel_size=5, stride=1, padding=2)
        self.conv3 = nn.Conv1d(64, 128, kernel_size=5, stride=1, padding=2)
        self.pool = nn.MaxPool1d(2)
        self.dropout = nn.Dropout(0.3)

        # 计算展平后的维度
        conv_output_length = pattern_length // 8  # 3次池化
        self.fc1 = nn.Linear(128 * conv_output_length, 256)
        self.fc2 = nn.Linear(256, 128)
        self.fc3 = nn.Linear(128, 1)

    def forward(self, x: Any) -> Any:
        # 添加通道维度
        if len(x.shape) == 2:
            x = x.unsqueeze(1)

        # 卷积层
        x = F.relu(self.conv1(x))
        x = self.pool(x)
        x = F.relu(self.conv2(x))
        x = self.pool(x)
        x = F.relu(self.conv3(x))
        x = self.pool(x)

        # 展平
        x = x.view(x.size(0), -1)

        # 全连接层
        x = F.relu(self.fc1(x))
        x = self.dropout(x)
        x = F.relu(self.fc2(x))
        x = self.dropout(x)
        x = torch.sigmoid(self.fc3(x))

        return x


class DeepLearningJailbreakDetector:
    """深度学习越狱检测器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化深度学习检测器

        参数:
            config: 配置字典
        """
        self.config = config or {}
        self.models_dir = config.get("models_dir", "./models")
        Path(self.models_dir).mkdir(parents=True, exist_ok=True)

        # 初始化模型
        self.behavior_analyzer = None
        self.pattern_detector = None
        self.graph_detector = None
        self.ensemble_model = None

        # 特征提取器
        self.feature_extractor = FeatureExtractor()

        # 加载预训练模型
        self._load_models()

        # 训练历史
        self.training_history = []

        # 检测缓存
        self.detection_cache = {}

    def _load_models(self) -> None:
        """加载预训练模型"""
        try:
            # 加载行为分析器
            behavior_model_path = os.path.join(self.models_dir, "behavior_analyzer.pth")
            if os.path.exists(behavior_model_path):
                checkpoint = torch.load(behavior_model_path, map_location="cpu")
                vocab_size = checkpoint["vocab_size"]
                self.behavior_analyzer = LSTMBehaviorAnalyzer(vocab_size)
                self.behavior_analyzer.load_state_dict(checkpoint["model_state_dict"])
                self.behavior_analyzer.eval()
                logger.info("加载行为分析器成功")

            # 加载模式检测器
            pattern_model_path = os.path.join(self.models_dir, "pattern_detector.pth")
            if os.path.exists(pattern_model_path):
                self.pattern_detector = ConvPatternDetector()
                self.pattern_detector.load_state_dict(
                    torch.load(pattern_model_path, map_location="cpu")
                )
                self.pattern_detector.eval()
                logger.info("加载模式检测器成功")

            # 加载图检测器
            graph_model_path = os.path.join(self.models_dir, "graph_detector.pth")
            if os.path.exists(graph_model_path):
                checkpoint = torch.load(graph_model_path, map_location="cpu")
                node_features = checkpoint["node_features"]
                self.graph_detector = GraphNeuralNetworkDetector(node_features)
                self.graph_detector.load_state_dict(checkpoint["model_state_dict"])
                self.graph_detector.eval()
                logger.info("加载图检测器成功")

            # 加载集成模型
            ensemble_model_path = os.path.join(self.models_dir, "ensemble_model.h5")
            if os.path.exists(ensemble_model_path) and HAS_TF:
                self.ensemble_model = tf.keras.models.load_model(ensemble_model_path)
                logger.info("加载集成模型成功")

        except Exception as e:
            logger.warning(f"加载模型失败: {e}")

    def detect_with_deep_learning(
        self,
        app_path: str,
        sequence_data: Optional[JailbreakSequence] = None,
        code_patterns: Optional[List[CodePattern]] = None,
        graph_data: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        使用深度学习进行越狱检测

        参数:
            app_path: 应用路径
            sequence_data: 行为序列数据
            code_patterns: 代码模式数据
            graph_data: 图数据

        返回:
            检测结果字典
        """
        result = {
            "is_jailbroken": False,
            "confidence": 0.0,
            "dl_scores": {},
            "detected_patterns": [],
            "anomaly_scores": {},
            "predictions": {},
            "timestamp": time.time(),
        }

        try:
            # 1. 行为序列分析
            if sequence_data and self.behavior_analyzer:
                behavior_score = self._analyze_behavior_sequence(sequence_data)
                result["dl_scores"]["behavior"] = behavior_score
                result["predictions"]["behavior"] = behavior_score > 0.5

            # 2. 代码模式检测
            if code_patterns and self.pattern_detector:
                pattern_scores = self._detect_code_patterns(code_patterns)
                result["dl_scores"]["patterns"] = pattern_scores
                result["detected_patterns"] = self._extract_detected_patterns(
                    code_patterns, pattern_scores
                )

            # 3. 图神经网络分析
            if graph_data and self.graph_detector:
                graph_score = self._analyze_with_graph_network(graph_data)
                result["dl_scores"]["graph"] = graph_score
                result["predictions"]["graph"] = graph_score > 0.5

            # 4. 异常检测
            anomaly_scores = self._detect_anomalies(app_path)
            result["anomaly_scores"] = anomaly_scores

            # 5. 集成预测
            if self.ensemble_model and result["dl_scores"]:
                ensemble_prediction = self._ensemble_predict(result["dl_scores"])
                result["confidence"] = ensemble_prediction
                result["is_jailbroken"] = ensemble_prediction > 0.6
            else:
                # 如果没有集成模型，使用简单平均
                if result["dl_scores"]:
                    avg_score = np.mean(list(result["dl_scores"].values()))
                    result["confidence"] = avg_score
                    result["is_jailbroken"] = avg_score > 0.5

            # 6. 生成解释
            result["explanation"] = self._generate_explanation(result)

        except Exception as e:
            logger.error(f"深度学习检测失败: {e}")
            import traceback

            logger.error(traceback.format_exc())
            result["error"] = str(e)

        return result

    def _analyze_behavior_sequence(self, sequence: JailbreakSequence) -> float:
        """分析行为序列"""
        try:
            # 准备数据
            dataset = BehaviorSequenceDataset([sequence])
            data_loader = DataLoader(dataset, batch_size=1, shuffle=False)

            # 预测
            with torch.no_grad():
                for inputs, _ in data_loader:
                    output = self.behavior_analyzer(inputs)
                    return output.item()
        except Exception as e:
            logger.error(f"行为序列分析失败: {e}")
            return 0.0

    def _detect_code_patterns(self, patterns: List[CodePattern]) -> Dict[str, float]:
        """检测代码模式"""
        pattern_scores = {}

        try:
            for i, pattern in enumerate(patterns):
                # 准备输入数据
                pattern_tensor = torch.tensor(pattern.pattern_data, dtype=torch.float32)
                if len(pattern_tensor.shape) == 1:
                    pattern_tensor = pattern_tensor.unsqueeze(0)

                # 预测
                with torch.no_grad():
                    score = self.pattern_detector(pattern_tensor)
                    pattern_scores[f"pattern_{i}"] = score.item()
        except Exception as e:
            logger.error(f"模式检测失败: {e}")

        return pattern_scores

    def _analyze_with_graph_network(self, graph_data: Dict[str, Any]) -> float:
        """使用图神经网络分析"""
        try:
            # 提取节点特征和边索引
            node_features = torch.tensor(graph_data["node_features"], dtype=torch.float32)
            edge_index = torch.tensor(graph_data["edge_index"], dtype=torch.long)

            # 预测
            with torch.no_grad():
                score = self.graph_detector(node_features, edge_index)
                return score.item()
        except Exception as e:
            logger.error(f"图网络分析失败: {e}")
            return 0.0

    def _detect_anomalies(self, app_path: str) -> Dict[str, float]:
        """异常检测"""
        anomaly_scores = {}

        try:
            # 提取特征
            features = self.feature_extractor.extract_features(app_path)

            # 使用隔离森林进行异常检测
            from sklearn.ensemble import IsolationForest

            iso_forest = IsolationForest(random_state=42)

            # 准备数据
            feature_matrix = []
            for feature_type, feature_values in features.items():
                if isinstance(feature_values, (list, np.ndarray)):
                    feature_matrix.append(feature_values)

            if feature_matrix:
                feature_matrix = np.array(feature_matrix).T
                scores = iso_forest.fit_predict(feature_matrix)
                anomaly_scores["isolation_forest"] = (scores == -1).mean()

            # 使用自编码器进行异常检测
            if hasattr(self, "autoencoder") and self.autoencoder:
                reconstruction_error = self._autoencoder_anomaly_detection(features)
                anomaly_scores["autoencoder"] = reconstruction_error

        except Exception as e:
            logger.error(f"异常检测失败: {e}")

        return anomaly_scores

    def _ensemble_predict(self, dl_scores: Dict[str, float]) -> float:
        """集成预测"""
        try:
            # 准备输入特征
            features = []
            for score_type in ["behavior", "patterns", "graph"]:
                if score_type in dl_scores:
                    if isinstance(dl_scores[score_type], dict):
                        features.extend(list(dl_scores[score_type].values()))
                    else:
                        features.append(dl_scores[score_type])

            if not features:
                return 0.0

            # 使用集成模型预测
            features = np.array(features).reshape(1, -1)
            prediction = self.ensemble_model.predict(features)[0][0]

            return float(prediction)
        except Exception as e:
            logger.error(f"集成预测失败: {e}")
            return 0.0

    def _extract_detected_patterns(
        self, patterns: List[CodePattern], scores: Dict[str, float]
    ) -> List[Dict[str, Any]]:
        """提取检测到的模式"""
        detected_patterns = []

        for i, pattern in enumerate(patterns):
            score_key = f"pattern_{i}"
            if score_key in scores and scores[score_key] > 0.7:
                detected_patterns.append(
                    {
                        "type": pattern.pattern_type,
                        "confidence": scores[score_key],
                        "context": pattern.context,
                    }
                )

        return detected_patterns

    def _generate_explanation(self, result: Dict[str, Any]) -> str:
        """生成检测结果解释"""
        explanations = []

        if result["is_jailbroken"]:
            explanations.append(f"检测到越狱行为，置信度: {result['confidence']:.2%}")

            # 行为分析解释
            if "behavior" in result["dl_scores"]:
                score = result["dl_scores"]["behavior"]
                if score > 0.7:
                    explanations.append(f"- 异常行为序列检测: 高风险 ({score:.2%})")
                elif score > 0.4:
                    explanations.append(f"- 异常行为序列检测: 中风险 ({score:.2%})")

            # 模式检测解释
            if result["detected_patterns"]:
                explanations.append(f"- 发现 {len(result['detected_patterns'])} 个可疑代码模式")
                for pattern in result["detected_patterns"][:3]:
                    explanations.append(
                        f"  * {pattern['type']} (置信度: {pattern['confidence']:.2%})"
                    )

            # 图分析解释
            if "graph" in result["dl_scores"]:
                score = result["dl_scores"]["graph"]
                if score > 0.7:
                    explanations.append(f"- 异常连接模式: 检测到异常 ({score:.2%})")

            # 异常检测解释
            if result["anomaly_scores"]:
                for method, score in result["anomaly_scores"].items():
                    if score > 0.5:
                        explanations.append(f"- {method} 异常检测: 异常 ({score:.2%})")
        else:
            explanations.append("未检测到明显的越狱行为")

        return "\n".join(explanations)

    def train_model(
        self,
        training_data: Dict[str, Any],
        model_type: str = "all",
        epochs: int = 10,
        batch_size: int = 32,
        learning_rate: float = 0.001,
    ) -> Dict[str, Any]:
        """
        训练深度学习模型

        参数:
            training_data: 训练数据
            model_type: 要训练的模型类型
            epochs: 训练轮数
            batch_size: 批次大小
            learning_rate: 学习率

        返回:
            训练结果
        """
        result = {"success": False, "metrics": {}, "history": {}, "errors": []}

        try:
            if model_type in ["behavior", "all"] and "sequences" in training_data:
                # 训练行为分析器
                behavior_result = self._train_behavior_analyzer(
                    training_data["sequences"],
                    epochs=epochs,
                    batch_size=batch_size,
                    learning_rate=learning_rate,
                )
                result["metrics"]["behavior"] = behavior_result["metrics"]
                result["history"]["behavior"] = behavior_result["history"]

            if model_type in ["pattern", "all"] and "patterns" in training_data:
                # 训练模式检测器
                pattern_result = self._train_pattern_detector(
                    training_data["patterns"],
                    epochs=epochs,
                    batch_size=batch_size,
                    learning_rate=learning_rate,
                )
                result["metrics"]["pattern"] = pattern_result["metrics"]
                result["history"]["pattern"] = pattern_result["history"]

            if model_type in ["graph", "all"] and "graphs" in training_data:
                # 训练图检测器
                graph_result = self._train_graph_detector(
                    training_data["graphs"],
                    epochs=epochs,
                    batch_size=batch_size,
                    learning_rate=learning_rate,
                )
                result["metrics"]["graph"] = graph_result["metrics"]
                result["history"]["graph"] = graph_result["history"]

            if model_type in ["ensemble", "all"] and "ensemble_data" in training_data:
                # 训练集成模型
                ensemble_result = self._train_ensemble_model(
                    training_data["ensemble_data"], epochs=epochs, batch_size=batch_size
                )
                result["metrics"]["ensemble"] = ensemble_result["metrics"]
                result["history"]["ensemble"] = ensemble_result["history"]

            result["success"] = True

        except Exception as e:
            logger.error(f"模型训练失败: {e}")
            result["errors"].append(str(e))

        return result

    def _train_behavior_analyzer(
        self, sequences: List[JailbreakSequence], epochs: int, batch_size: int, learning_rate: float
    ) -> Dict[str, Any]:
        """训练行为分析器"""
        result = {"metrics": {}, "history": {"loss": [], "accuracy": []}}

        try:
            # 准备数据集
            dataset = BehaviorSequenceDataset(sequences)
            train_size = int(0.8 * len(dataset))
            val_size = len(dataset) - train_size
            train_dataset, val_dataset = torch.utils.data.random_split(
                dataset, [train_size, val_size]
            )

            train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
            val_loader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False)

            # 初始化模型
            vocab_size = len(dataset.vocab)
            self.behavior_analyzer = LSTMBehaviorAnalyzer(vocab_size)

            # 优化器和损失函数
            optimizer = torch.optim.Adam(self.behavior_analyzer.parameters(), lr=learning_rate)
            criterion = nn.BCELoss()

            # 训练循环
            for epoch in range(epochs):
                train_loss = 0.0
                train_correct = 0
                train_total = 0

                self.behavior_analyzer.train()
                for inputs, labels in train_loader:
                    optimizer.zero_grad()
                    outputs = self.behavior_analyzer(inputs).squeeze()
                    loss = criterion(outputs, labels)
                    loss.backward()
                    optimizer.step()

                    train_loss += loss.item()
                    predictions = (outputs > 0.5).float()
                    train_correct += (predictions == labels).sum().item()
                    train_total += labels.size(0)

                # 验证
                val_loss = 0.0
                val_correct = 0
                val_total = 0

                self.behavior_analyzer.eval()
                with torch.no_grad():
                    for inputs, labels in val_loader:
                        outputs = self.behavior_analyzer(inputs).squeeze()
                        loss = criterion(outputs, labels)

                        val_loss += loss.item()
                        predictions = (outputs > 0.5).float()
                        val_correct += (predictions == labels).sum().item()
                        val_total += labels.size(0)

                # 记录历史
                train_acc = train_correct / train_total
                val_acc = val_correct / val_total
                result["history"]["loss"].append(val_loss / len(val_loader))
                result["history"]["accuracy"].append(val_acc)

                logger.info(
                    f"Epoch {epoch + 1}/{epochs} - Train Loss: {train_loss / len(train_loader):.4f}, "
                    f"Train Acc: {train_acc:.4f}, Val Loss: {val_loss / len(val_loader):.4f}, "
                    f"Val Acc: {val_acc:.4f}"
                )

            # 保存模型
            model_path = os.path.join(self.models_dir, "behavior_analyzer.pth")
            torch.save(
                {
                    "model_state_dict": self.behavior_analyzer.state_dict(),
                    "vocab_size": vocab_size,
                    "vocab": dataset.vocab,
                },
                model_path,
            )

            # 最终指标
            result["metrics"]["accuracy"] = val_acc
            result["metrics"]["loss"] = val_loss / len(val_loader)

        except Exception as e:
            logger.error(f"训练行为分析器失败: {e}")
            result["error"] = str(e)

        return result

    def _train_pattern_detector(
        self, patterns: List[CodePattern], epochs: int, batch_size: int, learning_rate: float
    ) -> Dict[str, Any]:
        """训练模式检测器"""
        result = {"metrics": {}, "history": {"loss": [], "accuracy": []}}

        try:
            # 准备数据
            X = []
            y = []
            for pattern in patterns:
                X.append(pattern.pattern_data)
                y.append(1 if pattern.is_jailbreak else 0)

            X = np.array(X)
            y = np.array(y)

            # 划分数据集
            from sklearn.model_selection import train_test_split

            X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42)

            # 转换为张量
            X_train = torch.tensor(X_train, dtype=torch.float32)
            y_train = torch.tensor(y_train, dtype=torch.float32)
            X_val = torch.tensor(X_val, dtype=torch.float32)
            y_val = torch.tensor(y_val, dtype=torch.float32)

            # 创建数据加载器
            train_dataset = torch.utils.data.TensorDataset(X_train, y_train)
            val_dataset = torch.utils.data.TensorDataset(X_val, y_val)
            train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)
            val_loader = DataLoader(val_dataset, batch_size=batch_size, shuffle=False)

            # 初始化模型
            self.pattern_detector = ConvPatternDetector(pattern_length=X.shape[1])

            # 优化器和损失函数
            optimizer = torch.optim.Adam(self.pattern_detector.parameters(), lr=learning_rate)
            criterion = nn.BCELoss()

            # 训练循环
            for epoch in range(epochs):
                train_loss = 0.0
                train_correct = 0
                train_total = 0

                self.pattern_detector.train()
                for inputs, labels in train_loader:
                    optimizer.zero_grad()
                    outputs = self.pattern_detector(inputs).squeeze()
                    loss = criterion(outputs, labels)
                    loss.backward()
                    optimizer.step()

                    train_loss += loss.item()
                    predictions = (outputs > 0.5).float()
                    train_correct += (predictions == labels).sum().item()
                    train_total += labels.size(0)

                # 验证
                val_loss = 0.0
                val_correct = 0
                val_total = 0

                self.pattern_detector.eval()
                with torch.no_grad():
                    for inputs, labels in val_loader:
                        outputs = self.pattern_detector(inputs).squeeze()
                        loss = criterion(outputs, labels)

                        val_loss += loss.item()
                        predictions = (outputs > 0.5).float()
                        val_correct += (predictions == labels).sum().item()
                        val_total += labels.size(0)

                # 记录历史
                train_acc = train_correct / train_total
                val_acc = val_correct / val_total
                result["history"]["loss"].append(val_loss / len(val_loader))
                result["history"]["accuracy"].append(val_acc)

                logger.info(
                    f"Epoch {epoch + 1}/{epochs} - Train Loss: {train_loss / len(train_loader):.4f}, "
                    f"Train Acc: {train_acc:.4f}, Val Loss: {val_loss / len(val_loader):.4f}, "
                    f"Val Acc: {val_acc:.4f}"
                )

            # 保存模型
            model_path = os.path.join(self.models_dir, "pattern_detector.pth")
            torch.save(self.pattern_detector.state_dict(), model_path)

            # 最终指标
            result["metrics"]["accuracy"] = val_acc
            result["metrics"]["loss"] = val_loss / len(val_loader)

        except Exception as e:
            logger.error(f"训练模式检测器失败: {e}")
            result["error"] = str(e)

        return result

    def _train_ensemble_model(
        self, ensemble_data: Dict[str, Any], epochs: int, batch_size: int
    ) -> Dict[str, Any]:
        """训练集成模型"""
        result = {"metrics": {}, "history": {"loss": [], "accuracy": []}}

        try:
            # 准备数据
            X = ensemble_data["features"]
            y = ensemble_data["labels"]

            # 划分数据集
            from sklearn.model_selection import train_test_split

            X_train, X_val, y_train, y_val = train_test_split(X, y, test_size=0.2, random_state=42)

            # 构建模型
            input_dim = X_train.shape[1]
            model = models.Sequential(
                [
                    layers.Dense(64, activation="relu", input_shape=(input_dim,)),
                    layers.Dropout(0.3),
                    layers.Dense(32, activation="relu"),
                    layers.Dropout(0.3),
                    layers.Dense(16, activation="relu"),
                    layers.Dense(1, activation="sigmoid"),
                ]
            )

            model.compile(optimizer="adam", loss="binary_crossentropy", metrics=["accuracy"])

            # 训练模型
            history = model.fit(
                X_train,
                y_train,
                epochs=epochs,
                batch_size=batch_size,
                validation_data=(X_val, y_val),
                verbose=1,
            )

            # 保存模型
            model_path = os.path.join(self.models_dir, "ensemble_model.h5")
            model.save(model_path)

            self.ensemble_model = model

            # 记录结果
            result["history"]["loss"] = history.history["val_loss"]
            result["history"]["accuracy"] = history.history["val_accuracy"]
            result["metrics"]["accuracy"] = history.history["val_accuracy"][-1]
            result["metrics"]["loss"] = history.history["val_loss"][-1]

        except Exception as e:
            logger.error(f"训练集成模型失败: {e}")
            result["error"] = str(e)

        return result

    def incremental_learning(
        self, new_data: Dict[str, Any], model_type: str = "all"
    ) -> Dict[str, Any]:
        """
        增量学习

        参数:
            new_data: 新数据
            model_type: 模型类型

        返回:
            学习结果
        """
        result = {"success": False, "models_updated": [], "metrics": {}, "timestamp": time.time()}

        try:
            # 合并新数据与历史数据
            combined_data = self._merge_training_data(new_data)

            # 重新训练或微调模型
            training_result = self.train_model(
                combined_data,
                model_type=model_type,
                epochs=5,  # 增量学习使用较少的轮数
                learning_rate=0.0001,  # 使用较小的学习率
            )

            if training_result["success"]:
                result["success"] = True
                result["metrics"] = training_result["metrics"]

                # 记录更新的模型
                if "behavior" in training_result["metrics"]:
                    result["models_updated"].append("behavior_analyzer")
                if "pattern" in training_result["metrics"]:
                    result["models_updated"].append("pattern_detector")
                if "graph" in training_result["metrics"]:
                    result["models_updated"].append("graph_detector")
                if "ensemble" in training_result["metrics"]:
                    result["models_updated"].append("ensemble_model")

            # 更新训练历史
            self.training_history.append(
                {
                    "timestamp": result["timestamp"],
                    "data_size": len(new_data),
                    "metrics": result["metrics"],
                }
            )

        except Exception as e:
            logger.error(f"增量学习失败: {e}")
            result["error"] = str(e)

        return result

    def _merge_training_data(self, new_data: Dict[str, Any]) -> Dict[str, Any]:
        """合并训练数据"""
        # 这里应该实现数据合并逻辑
        # 结合历史数据和新数据
        return new_data

    def explain_prediction(
        self, prediction_result: Dict[str, Any], app_path: str
    ) -> Dict[str, Any]:
        """
        解释预测结果

        参数:
            prediction_result: 预测结果
            app_path: 应用路径

        返回:
            解释结果
        """
        explanation = {
            "prediction": prediction_result["is_jailbroken"],
            "confidence": prediction_result["confidence"],
            "contributing_factors": [],
            "feature_importance": {},
            "visualization_data": {},
            "recommendations": [],
        }

        try:
            # 1. 分析贡献因素
            if prediction_result["dl_scores"]:
                for score_type, score in prediction_result["dl_scores"].items():
                    if score > 0.7:
                        explanation["contributing_factors"].append(
                            {"factor": score_type, "score": score, "impact": "high"}
                        )
                    elif score > 0.4:
                        explanation["contributing_factors"].append(
                            {"factor": score_type, "score": score, "impact": "medium"}
                        )

            # 2. 特征重要性分析
            feature_importance = self._calculate_feature_importance(prediction_result)
            explanation["feature_importance"] = feature_importance

            # 3. 生成可视化数据
            explanation["visualization_data"] = {
                "scores_radar": self._generate_radar_chart_data(prediction_result["dl_scores"]),
                "pattern_heatmap": self._generate_pattern_heatmap(
                    prediction_result.get("detected_patterns", [])
                ),
                "timeline": self._generate_timeline_data(prediction_result),
            }

            # 4. 生成建议
            if prediction_result["is_jailbroken"]:
                explanation["recommendations"].extend(
                    [
                        "立即审查应用的安全配置",
                        "检查是否有未授权的代码修改",
                        "更新越狱检测机制",
                        "考虑实施额外的运行时保护",
                    ]
                )
            else:
                explanation["recommendations"].extend(
                    ["继续监控应用行为", "定期更新检测模型", "保持警惕新型越狱技术"]
                )

        except Exception as e:
            logger.error(f"生成解释失败: {e}")
            explanation["error"] = str(e)

        return explanation

    def _calculate_feature_importance(self, prediction_result: Dict[str, Any]) -> Dict[str, float]:
        """计算特征重要性"""
        importance = {}

        try:
            # 使用SHAP或其他解释方法
            # 这里使用简单的方法作为示例
            total_score = sum(prediction_result["dl_scores"].values())

            for score_type, score in prediction_result["dl_scores"].items():
                importance[score_type] = score / total_score if total_score > 0 else 0.0

        except Exception as e:
            logger.error(f"计算特征重要性失败: {e}")

        return importance

    def _generate_radar_chart_data(self, scores: Dict[str, float]) -> Dict[str, Any]:
        """生成雷达图数据"""
        return {"labels": list(scores.keys()), "values": list(scores.values())}

    def _generate_pattern_heatmap(self, patterns: List[Dict[str, Any]]) -> Dict[str, Any]:
        """生成模式热图数据"""
        heatmap_data = {"patterns": [], "confidences": []}

        for pattern in patterns:
            heatmap_data["patterns"].append(pattern["type"])
            heatmap_data["confidences"].append(pattern["confidence"])

        return heatmap_data

    def _generate_timeline_data(self, prediction_result: Dict[str, Any]) -> List[Dict[str, Any]]:
        """生成时间线数据"""
        timeline = []

        # 这里应该包含实际的时间序列数据
        # 示例数据
        timeline.append(
            {
                "timestamp": prediction_result["timestamp"],
                "event": "detection_completed",
                "score": prediction_result["confidence"],
            }
        )

        return timeline

    def cleanup(self) -> None:
        """清理资源"""
        try:
            # 清理模型
            self.behavior_analyzer = None
            self.pattern_detector = None
            self.graph_detector = None
            self.ensemble_model = None

            # 清理缓存
            self.detection_cache.clear()

            logger.info("深度学习检测器资源已清理")

        except Exception as e:
            logger.warning(f"清理资源时出错: {e}")


class FeatureExtractor:
    """特征提取器"""

    def extract_features(self, app_path: str) -> Dict[str, Any]:
        """
        提取应用特征

        参数:
            app_path: 应用路径

        返回:
            特征字典
        """
        features = {}

        try:
            # 这里应该实现实际的特征提取逻辑
            # 例如：静态特征、动态特征、统计特征等

            # 示例特征
            features["static_features"] = self._extract_static_features(app_path)
            features["behavioral_features"] = self._extract_behavioral_features(app_path)
            features["statistical_features"] = self._extract_statistical_features(app_path)

        except Exception as e:
            logger.error(f"特征提取失败: {e}")

        return features

    def _extract_static_features(self, app_path: str) -> List[float]:
        """提取静态特征"""
        # 示例实现
        return [0.5, 0.7, 0.3, 0.9, 0.2]

    def _extract_behavioral_features(self, app_path: str) -> List[float]:
        """提取行为特征"""
        # 示例实现
        return [0.8, 0.1, 0.6, 0.4, 0.7]

    def _extract_statistical_features(self, app_path: str) -> List[float]:
        """提取统计特征"""
        # 示例实现
        return [0.3, 0.5, 0.8, 0.2, 0.9]


# 使用示例
if __name__ == "__main__":
    # 创建深度学习检测器
    dl_detector = DeepLearningJailbreakDetector()

    # 准备测试数据
    test_sequence = JailbreakSequence(
        api_calls=["open", "stat", "dlopen"],
        file_operations=["read_cydia", "write_system"],
        network_events=["connect_repo", "download_package"],
        timestamp=time.time(),
        label=True,
    )

    test_pattern = CodePattern(
        pattern_type="hook_function",
        pattern_data=np.random.rand(1024),
        context={"function": "MSHookFunction"},
        is_jailbreak=True,
    )

    # 执行检测
    result = dl_detector.detect_with_deep_learning(
        app_path="/path/to/app", sequence_data=test_sequence, code_patterns=[test_pattern]
    )

    # 显示结果
    print("\n===== 深度学习检测结果 =====")
    print(f"是否越狱: {result['is_jailbroken']}")
    print(f"置信度: {result['confidence']:.2%}")
    print("\nDL分数:")
    for score_type, score in result["dl_scores"].items():
        print(f"  {score_type}: {score:.2%}")

    print(f"\n解释:\n{result['explanation']}")

    # 解释预测
    explanation = dl_detector.explain_prediction(result, "/path/to/app")
    print("\n贡献因素:")
    for factor in explanation["contributing_factors"]:
        print(f"  - {factor['factor']}: {factor['score']:.2%} ({factor['impact']})")

    # 清理资源
    dl_detector.cleanup()
