#!/usr/bin/env python3
"""
机器学习驱动的沙盒异常检测器

使用机器学习技术检测iOS应用沙盒中的异常行为和模式
包含训练、预测和模型管理功能

作者: Claude
日期: 2025-07-16
版本: 1.0.0
"""

import hashlib
import json
import logging
import os
import pickle
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

import numpy as np
from sklearn.ensemble import IsolationForest, RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class FileFeatures:
    """文件特征数据类"""

    path: str
    size: int
    permissions: int
    extension: str
    content_hash: str
    created_time: float
    modified_time: float
    accessed_time: float
    entropy: float
    has_sensitive_data: bool
    is_encrypted: bool
    file_type: str
    protection_class: str

    def to_vector(self) -> np.ndarray:
        """转换为特征向量"""
        # 数值特征
        numeric_features = [
            self.size,
            self.permissions,
            self.created_time,
            self.modified_time,
            self.accessed_time,
            self.entropy,
            int(self.has_sensitive_data),
            int(self.is_encrypted),
        ]

        # 分类特征编码
        extension_hash = hash(self.extension) % 100
        file_type_hash = hash(self.file_type) % 50
        protection_class_hash = hash(self.protection_class) % 10

        categorical_features = [extension_hash, file_type_hash, protection_class_hash]

        return np.array(numeric_features + categorical_features)


@dataclass
class BehaviorPattern:
    """行为模式数据类"""

    pattern_id: str
    timestamp: float
    action_type: str  # file_access, network_request, api_call, etc.
    target: str
    source: str
    context: Dict[str, Any] = field(default_factory=dict)
    risk_score: float = 0.0
    is_anomaly: bool = False

    def to_vector(self) -> np.ndarray:
        """转换为特征向量"""
        # 基础特征
        features = [
            self.timestamp,
            hash(self.action_type) % 20,
            hash(self.target) % 100,
            hash(self.source) % 100,
            self.risk_score,
        ]

        # 上下文特征
        context_features = [
            self.context.get("frequency", 0),
            self.context.get("duration", 0),
            self.context.get("data_size", 0),
            int(self.context.get("is_encrypted", False)),
            int(self.context.get("is_privileged", False)),
        ]

        return np.array(features + context_features)


class MLAnomalyDetector:
    """机器学习异常检测器"""

    def __init__(self, config: Optional[Dict[str, Any]] = None) -> None:
        """
        初始化检测器

        参数:
            config: 配置字典
        """
        self.config = config or {}

        # 模型存储路径
        self.model_dir = Path(self.config.get("model_dir", "./models/sandbox_anomaly"))
        self.model_dir.mkdir(parents=True, exist_ok=True)

        # 异常检测模型
        self.file_anomaly_detector = IsolationForest(
            contamination=self.config.get("contamination", 0.1), random_state=42
        )

        self.behavior_anomaly_detector = IsolationForest(
            contamination=self.config.get("contamination", 0.05), random_state=42
        )

        # 风险分类模型
        self.risk_classifier = RandomForestClassifier(n_estimators=100, random_state=42)

        # 特征标准化器
        self.file_scaler = StandardScaler()
        self.behavior_scaler = StandardScaler()

        # 文本向量化器（用于路径和内容分析）
        self.path_vectorizer = TfidfVectorizer(ngram_range=(1, 3), max_features=1000)

        # 已训练标志
        self.is_trained = False

        # 加载已有模型
        self._load_models()

    def train_file_anomaly_detector(self, training_data: List[FileFeatures]) -> None:
        """
        训练文件异常检测模型

        参数:
            training_data: 训练数据列表
        """
        logger.info(f"开始训练文件异常检测模型，样本数: {len(training_data)}")

        # 提取特征向量
        feature_vectors = np.array([f.to_vector() for f in training_data])

        # 标准化特征
        feature_vectors_scaled = self.file_scaler.fit_transform(feature_vectors)

        # 训练模型
        self.file_anomaly_detector.fit(feature_vectors_scaled)

        # 路径向量化
        paths = [f.path for f in training_data]
        self.path_vectorizer.fit(paths)

        logger.info("文件异常检测模型训练完成")

    def train_behavior_anomaly_detector(self, training_data: List[BehaviorPattern]) -> None:
        """
        训练行为异常检测模型

        参数:
            training_data: 训练数据列表
        """
        logger.info(f"开始训练行为异常检测模型，样本数: {len(training_data)}")

        # 提取特征向量
        feature_vectors = np.array([b.to_vector() for b in training_data])

        # 标准化特征
        feature_vectors_scaled = self.behavior_scaler.fit_transform(feature_vectors)

        # 训练模型
        self.behavior_anomaly_detector.fit(feature_vectors_scaled)

        logger.info("行为异常检测模型训练完成")

    def train_risk_classifier(self, training_data: List[Tuple[FileFeatures, str]]) -> None:
        """
        训练风险分类模型

        参数:
            training_data: (文件特征, 风险级别)元组列表
        """
        logger.info(f"开始训练风险分类模型，样本数: {len(training_data)}")

        # 准备训练数据
        X = np.array([features.to_vector() for features, _ in training_data])
        y = [risk_level for _, risk_level in training_data]

        # 标准化特征
        X_scaled = self.file_scaler.transform(X)

        # 分割数据集
        X_train, X_test, y_train, y_test = train_test_split(
            X_scaled, y, test_size=0.2, random_state=42
        )

        # 训练模型
        self.risk_classifier.fit(X_train, y_train)

        # 评估模型
        y_pred = self.risk_classifier.predict(X_test)
        accuracy = self.risk_classifier.score(X_test, y_test)

        logger.info(f"风险分类模型训练完成，准确率: {accuracy:.2f}")

        # 打印分类报告
        report = classification_report(y_test, y_pred)
        logger.debug(f"分类报告:\n{report}")

    def detect_file_anomaly(self, file_features: FileFeatures) -> Dict[str, Any]:
        """
        检测文件异常

        参数:
            file_features: 文件特征

        返回:
            异常检测结果
        """
        # 提取特征向量
        feature_vector = file_features.to_vector().reshape(1, -1)
        feature_vector_scaled = self.file_scaler.transform(feature_vector)

        # 异常检测
        anomaly_score = self.file_anomaly_detector.decision_function(feature_vector_scaled)[0]
        is_anomaly = self.file_anomaly_detector.predict(feature_vector_scaled)[0] == -1

        # 风险分类
        risk_level = self.risk_classifier.predict(feature_vector_scaled)[0]
        risk_proba = self.risk_classifier.predict_proba(feature_vector_scaled)[0]

        # 路径异常检测
        path_anomaly = self._detect_path_anomaly(file_features.path)

        result = {
            "is_anomaly": is_anomaly,
            "anomaly_score": float(anomaly_score),
            "risk_level": risk_level,
            "risk_probabilities": {
                level: float(prob) for level, prob in zip(self.risk_classifier.classes_, risk_proba)
            },
            "path_anomaly": path_anomaly,
            "feature_analysis": self._analyze_file_features(file_features),
            "recommendations": self._generate_file_recommendations(
                file_features, is_anomaly, risk_level
            ),
        }

        return result

    def detect_behavior_anomaly(self, behavior_pattern: BehaviorPattern) -> Dict[str, Any]:
        """
        检测行为异常

        参数:
            behavior_pattern: 行为模式

        返回:
            异常检测结果
        """
        # 提取特征向量
        feature_vector = behavior_pattern.to_vector().reshape(1, -1)
        feature_vector_scaled = self.behavior_scaler.transform(feature_vector)

        # 异常检测
        anomaly_score = self.behavior_anomaly_detector.decision_function(feature_vector_scaled)[0]
        is_anomaly = self.behavior_anomaly_detector.predict(feature_vector_scaled)[0] == -1

        # 行为序列分析
        sequence_anomaly = self._detect_sequence_anomaly(behavior_pattern)

        # 时间模式分析
        temporal_anomaly = self._detect_temporal_anomaly(behavior_pattern)

        result = {
            "is_anomaly": is_anomaly,
            "anomaly_score": float(anomaly_score),
            "sequence_anomaly": sequence_anomaly,
            "temporal_anomaly": temporal_anomaly,
            "behavior_analysis": self._analyze_behavior_pattern(behavior_pattern),
            "risk_assessment": self._assess_behavior_risk(behavior_pattern, is_anomaly),
            "recommendations": self._generate_behavior_recommendations(
                behavior_pattern, is_anomaly
            ),
        }

        return result

    def batch_detect(
        self, files: List[FileFeatures], behaviors: List[BehaviorPattern]
    ) -> Dict[str, Any]:
        """
        批量检测异常

        参数:
            files: 文件特征列表
            behaviors: 行为模式列表

        返回:
            批量检测结果
        """
        logger.info(f"开始批量异常检测: {len(files)}个文件, {len(behaviors)}个行为")

        # 文件异常检测
        file_anomalies = []
        for file_features in files:
            result = self.detect_file_anomaly(file_features)
            if result["is_anomaly"]:
                file_anomalies.append({"file": file_features, "result": result})

        # 行为异常检测
        behavior_anomalies = []
        for behavior_pattern in behaviors:
            result = self.detect_behavior_anomaly(behavior_pattern)
            if result["is_anomaly"]:
                behavior_anomalies.append({"behavior": behavior_pattern, "result": result})

        # 关联分析
        correlation_analysis = self._analyze_correlations(file_anomalies, behavior_anomalies)

        # 生成报告
        summary = {
            "total_files": len(files),
            "file_anomalies": len(file_anomalies),
            "total_behaviors": len(behaviors),
            "behavior_anomalies": len(behavior_anomalies),
            "risk_summary": self._summarize_risks(file_anomalies, behavior_anomalies),
            "correlation_analysis": correlation_analysis,
            "top_threats": self._identify_top_threats(file_anomalies, behavior_anomalies),
            "recommendations": self._generate_summary_recommendations(
                file_anomalies, behavior_anomalies
            ),
        }

        return {
            "summary": summary,
            "file_anomalies": file_anomalies,
            "behavior_anomalies": behavior_anomalies,
        }

    def update_models(self, new_data: Dict[str, List[Any]]) -> None:
        """
        更新模型（在线学习）

        参数:
            new_data: 新的训练数据
        """
        logger.info("开始更新模型")

        # 更新文件异常检测模型
        if "files" in new_data:
            self.train_file_anomaly_detector(new_data["files"])

        # 更新行为异常检测模型
        if "behaviors" in new_data:
            self.train_behavior_anomaly_detector(new_data["behaviors"])

        # 更新风险分类模型
        if "labeled_files" in new_data:
            self.train_risk_classifier(new_data["labeled_files"])

        # 保存更新后的模型
        self._save_models()

        logger.info("模型更新完成")

    def _detect_path_anomaly(self, path: str) -> Dict[str, Any]:
        """检测路径异常"""
        anomaly_indicators = {
            "hidden_file": path.startswith("."),
            "system_path": any(sys_dir in path for sys_dir in ["/System", "/usr", "/private"]),
            "temp_file": any(tmp in path for tmp in ["tmp", "temp", "cache"]),
            "backup_file": any(bak in path for bak in [".bak", ".old", "~"]),
            "suspicious_extension": any(ext in path.lower() for ext in [".exe", ".dll", ".so"]),
        }

        # 路径深度异常
        path_depth = len(path.split("/"))
        anomaly_indicators["deep_nesting"] = path_depth > 10

        # 路径向量化异常
        if hasattr(self, "path_vectorizer"):
            try:
                path_vector = self.path_vectorizer.transform([path])
                # 这里可以使用额外的异常检测逻辑
            except Exception:
                pass

        return {
            "indicators": anomaly_indicators,
            "anomaly_count": sum(anomaly_indicators.values()),
            "is_anomalous": sum(anomaly_indicators.values()) >= 2,
        }

    def _detect_sequence_anomaly(self, behavior: BehaviorPattern) -> Dict[str, Any]:
        """检测行为序列异常"""
        # 这里应该实现序列分析逻辑
        # 暂时返回简化结果
        return {"is_anomalous": False, "sequence_score": 0.0, "pattern_type": "normal"}

    def _detect_temporal_anomaly(self, behavior: BehaviorPattern) -> Dict[str, Any]:
        """检测时间模式异常"""
        current_hour = datetime.fromtimestamp(behavior.timestamp).hour

        anomaly_indicators = {
            "unusual_hour": current_hour < 6 or current_hour > 22,
            "weekend": datetime.fromtimestamp(behavior.timestamp).weekday() >= 5,
            "high_frequency": behavior.context.get("frequency", 0) > 100,
        }

        return {
            "indicators": anomaly_indicators,
            "is_anomalous": sum(anomaly_indicators.values()) >= 2,
        }

    def _analyze_file_features(self, file_features: FileFeatures) -> Dict[str, Any]:
        """分析文件特征"""
        analysis = {
            "size_category": self._categorize_file_size(file_features.size),
            "permission_analysis": self._analyze_permissions(file_features.permissions),
            "entropy_analysis": self._analyze_entropy(file_features.entropy),
            "time_analysis": self._analyze_file_times(file_features),
            "protection_analysis": {
                "class": file_features.protection_class,
                "is_secure": file_features.protection_class in ["Complete", "CompleteUnlessOpen"],
            },
        }

        return analysis

    def _analyze_behavior_pattern(self, behavior: BehaviorPattern) -> Dict[str, Any]:
        """分析行为模式"""
        analysis = {
            "action_category": self._categorize_action(behavior.action_type),
            "risk_indicators": self._identify_risk_indicators(behavior),
            "context_analysis": self._analyze_behavior_context(behavior.context),
            "target_analysis": self._analyze_target(behavior.target),
        }

        return analysis

    def _categorize_file_size(self, size: int) -> str:
        """文件大小分类"""
        if size < 1024:  # < 1KB
            return "tiny"
        if size < 1024 * 100:  # < 100KB
            return "small"
        if size < 1024 * 1024:  # < 1MB
            return "medium"
        if size < 1024 * 1024 * 10:  # < 10MB
            return "large"
        return "very_large"

    def _analyze_permissions(self, permissions: int) -> Dict[str, bool]:
        """分析文件权限"""
        return {
            "owner_read": bool(permissions & 0o400),
            "owner_write": bool(permissions & 0o200),
            "owner_execute": bool(permissions & 0o100),
            "group_read": bool(permissions & 0o040),
            "group_write": bool(permissions & 0o020),
            "group_execute": bool(permissions & 0o010),
            "other_read": bool(permissions & 0o004),
            "other_write": bool(permissions & 0o002),
            "other_execute": bool(permissions & 0o001),
            "is_writable_by_others": bool(permissions & 0o002),
            "is_executable": bool(permissions & 0o111),
        }

    def _analyze_entropy(self, entropy: float) -> Dict[str, Any]:
        """分析熵值"""
        return {
            "value": entropy,
            "category": "low" if entropy < 4 else "medium" if entropy < 7 else "high",
            "is_likely_encrypted": entropy > 7.5,
            "is_likely_compressed": 6.5 < entropy < 7.5,
        }

    def _analyze_file_times(self, file_features: FileFeatures) -> Dict[str, Any]:
        """分析文件时间"""
        current_time = datetime.now().timestamp()

        return {
            "age_days": (current_time - file_features.created_time) / 86400,
            "last_modified_days": (current_time - file_features.modified_time) / 86400,
            "last_accessed_days": (current_time - file_features.accessed_time) / 86400,
            "is_recently_created": (current_time - file_features.created_time) < 86400,
            "is_recently_modified": (current_time - file_features.modified_time) < 86400,
            "is_frequently_accessed": (current_time - file_features.accessed_time) < 3600,
        }

    def _categorize_action(self, action_type: str) -> str:
        """行为分类"""
        categories = {
            "file_access": ["read", "write", "create", "delete"],
            "network": ["connect", "send", "receive", "dns"],
            "system": ["exec", "fork", "signal", "ioctl"],
            "crypto": ["encrypt", "decrypt", "hash", "sign"],
            "privilege": ["setuid", "setgid", "capability"],
        }

        for category, actions in categories.items():
            if any(action in action_type.lower() for action in actions):
                return category

        return "other"

    def _identify_risk_indicators(self, behavior: BehaviorPattern) -> List[str]:
        """识别风险指标"""
        indicators = []

        # 高风险行为
        high_risk_actions = ["exec", "fork", "setuid", "keychain", "network", "crypto"]

        for action in high_risk_actions:
            if action in behavior.action_type.lower():
                indicators.append(f"high_risk_action_{action}")

        # 上下文风险
        if behavior.context.get("is_privileged", False):
            indicators.append("privileged_access")

        if behavior.context.get("data_size", 0) > 1024 * 1024:  # > 1MB
            indicators.append("large_data_transfer")

        return indicators

    def _analyze_behavior_context(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """分析行为上下文"""
        return {
            "frequency_level": "high" if context.get("frequency", 0) > 100 else "normal",
            "duration_level": "long" if context.get("duration", 0) > 60 else "normal",
            "has_encryption": context.get("is_encrypted", False),
            "has_privilege": context.get("is_privileged", False),
            "data_volume": self._categorize_file_size(context.get("data_size", 0)),
        }

    def _analyze_target(self, target: str) -> Dict[str, Any]:
        """分析目标"""
        sensitive_patterns = [
            "password",
            "token",
            "key",
            "secret",
            "credential",
            "wallet",
            "payment",
            "card",
            "bank",
            "ssn",
        ]

        return {
            "is_sensitive": any(pattern in target.lower() for pattern in sensitive_patterns),
            "is_system": target.startswith("/System") or target.startswith("/usr"),
            "is_temp": "tmp" in target or "temp" in target or "cache" in target,
            "is_config": any(ext in target for ext in [".conf", ".config", ".ini", ".plist"]),
        }

    def _assess_behavior_risk(self, behavior: BehaviorPattern, is_anomaly: bool) -> Dict[str, Any]:
        """评估行为风险"""
        risk_score = behavior.risk_score

        # 根据异常检测结果调整风险分数
        if is_anomaly:
            risk_score *= 1.5

        # 根据行为类型调整
        category = self._categorize_action(behavior.action_type)
        category_multipliers = {
            "privilege": 2.0,
            "crypto": 1.8,
            "network": 1.5,
            "system": 1.5,
            "file_access": 1.0,
            "other": 0.8,
        }

        risk_score *= category_multipliers.get(category, 1.0)

        # 根据目标敏感性调整
        target_analysis = self._analyze_target(behavior.target)
        if target_analysis["is_sensitive"]:
            risk_score *= 2.0
        if target_analysis["is_system"]:
            risk_score *= 1.5

        # 确定风险级别
        if risk_score > 8:
            risk_level = "critical"
        elif risk_score > 6:
            risk_level = "high"
        elif risk_score > 4:
            risk_level = "medium"
        elif risk_score > 2:
            risk_level = "low"
        else:
            risk_level = "minimal"

        return {
            "risk_score": float(risk_score),
            "risk_level": risk_level,
            "contributing_factors": self._identify_risk_factors(behavior, is_anomaly),
        }

    def _identify_risk_factors(self, behavior: BehaviorPattern, is_anomaly: bool) -> List[str]:
        """识别风险因素"""
        factors = []

        if is_anomaly:
            factors.append("anomalous_behavior")

        if behavior.context.get("is_privileged", False):
            factors.append("privileged_operation")

        target_analysis = self._analyze_target(behavior.target)
        if target_analysis["is_sensitive"]:
            factors.append("sensitive_target")

        if target_analysis["is_system"]:
            factors.append("system_target")

        if behavior.context.get("frequency", 0) > 100:
            factors.append("high_frequency")

        return factors

    def _generate_file_recommendations(
        self, file_features: FileFeatures, is_anomaly: bool, risk_level: str
    ) -> List[str]:
        """生成文件相关建议"""
        recommendations = []

        if is_anomaly:
            recommendations.append(f"立即审查异常文件: {file_features.path}")

        if risk_level in ["high", "critical"]:
            recommendations.append(f"对高风险文件 {file_features.path} 进行深度分析")

        if file_features.has_sensitive_data and not file_features.is_encrypted:
            recommendations.append(f"加密包含敏感数据的文件: {file_features.path}")

        permissions_analysis = self._analyze_permissions(file_features.permissions)
        if permissions_analysis["is_writable_by_others"]:
            recommendations.append(f"修复文件权限问题: {file_features.path}")

        if file_features.protection_class not in ["Complete", "CompleteUnlessOpen"]:
            recommendations.append(f"提升文件保护级别: {file_features.path}")

        return recommendations

    def _generate_behavior_recommendations(
        self, behavior: BehaviorPattern, is_anomaly: bool
    ) -> List[str]:
        """生成行为相关建议"""
        recommendations = []

        if is_anomaly:
            recommendations.append(f"调查异常行为: {behavior.action_type} -> {behavior.target}")

        risk_assessment = self._assess_behavior_risk(behavior, is_anomaly)
        if risk_assessment["risk_level"] in ["high", "critical"]:
            recommendations.append("实施额外的安全监控")
            recommendations.append("考虑限制相关权限")

        if behavior.context.get("is_privileged", False):
            recommendations.append("审查特权操作的必要性")

        target_analysis = self._analyze_target(behavior.target)
        if target_analysis["is_sensitive"]:
            recommendations.append("加强对敏感资源的访问控制")

        return recommendations

    def _analyze_correlations(
        self, file_anomalies: List[Dict[str, Any]], behavior_anomalies: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """分析文件和行为异常的关联性"""
        correlations = {"related_pairs": [], "patterns": [], "risk_clusters": []}

        # 查找相关的文件和行为异常
        for file_anomaly in file_anomalies:
            file_path = file_anomaly["file"].path

            for behavior_anomaly in behavior_anomalies:
                behavior_target = behavior_anomaly["behavior"].target

                if file_path in behavior_target or behavior_target in file_path:
                    correlations["related_pairs"].append(
                        {
                            "file": file_path,
                            "behavior": behavior_anomaly["behavior"].action_type,
                            "correlation_strength": 0.8,
                        }
                    )

        # 识别模式
        if len(correlations["related_pairs"]) > 3:
            correlations["patterns"].append("multiple_correlated_anomalies")

        return correlations

    def _summarize_risks(
        self, file_anomalies: List[Dict[str, Any]], behavior_anomalies: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """总结风险"""
        risk_counts = defaultdict(int)

        # 统计文件风险
        for anomaly in file_anomalies:
            risk_level = anomaly["result"]["risk_level"]
            risk_counts[risk_level] += 1

        # 统计行为风险
        for anomaly in behavior_anomalies:
            risk_assessment = anomaly["result"]["risk_assessment"]
            risk_level = risk_assessment["risk_level"]
            risk_counts[risk_level] += 1

        return dict(risk_counts)

    def _identify_top_threats(
        self, file_anomalies: List[Dict[str, Any]], behavior_anomalies: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        """识别主要威胁"""
        threats = []

        # 高风险文件
        for anomaly in file_anomalies:
            if anomaly["result"]["risk_level"] in ["high", "critical"]:
                threats.append(
                    {
                        "type": "file",
                        "target": anomaly["file"].path,
                        "risk_level": anomaly["result"]["risk_level"],
                        "description": f"高风险文件: {anomaly['file'].path}",
                    }
                )

        # 高风险行为
        for anomaly in behavior_anomalies:
            risk_assessment = anomaly["result"]["risk_assessment"]
            if risk_assessment["risk_level"] in ["high", "critical"]:
                threats.append(
                    {
                        "type": "behavior",
                        "action": anomaly["behavior"].action_type,
                        "target": anomaly["behavior"].target,
                        "risk_level": risk_assessment["risk_level"],
                        "description": f"高风险行为: {anomaly['behavior'].action_type}",
                    }
                )

        # 按风险级别排序
        threats.sort(key=lambda x: {"critical": 0, "high": 1}.get(x["risk_level"], 2))

        return threats[:10]  # 返回前10个威胁

    def _generate_summary_recommendations(
        self, file_anomalies: List[Dict[str, Any]], behavior_anomalies: List[Dict[str, Any]]
    ) -> List[str]:
        """生成总体建议"""
        recommendations = []

        # 基于异常数量
        total_anomalies = len(file_anomalies) + len(behavior_anomalies)
        if total_anomalies > 10:
            recommendations.append("发现大量异常，建议进行全面安全审计")

        # 基于风险级别
        risk_summary = self._summarize_risks(file_anomalies, behavior_anomalies)
        if risk_summary.get("critical", 0) > 0:
            recommendations.append("立即处理关键风险项目")

        if risk_summary.get("high", 0) > 3:
            recommendations.append("优先处理高风险异常")

        # 基于关联性
        if len(file_anomalies) > 0 and len(behavior_anomalies) > 0:
            recommendations.append("分析文件和行为异常之间的关联性")

        # 通用建议
        recommendations.extend(
            ["更新机器学习模型以提高检测准确性", "实施持续监控和实时警报", "定期审查和更新安全策略"]
        )

        return recommendations

    def _save_models(self) -> None:
        """保存模型到磁盘"""
        try:
            # 保存异常检测模型
            with open(self.model_dir / "file_anomaly_detector.pkl", "wb") as f:
                pickle.dump(self.file_anomaly_detector, f)

            with open(self.model_dir / "behavior_anomaly_detector.pkl", "wb") as f:
                pickle.dump(self.behavior_anomaly_detector, f)

            # 保存分类模型
            with open(self.model_dir / "risk_classifier.pkl", "wb") as f:
                pickle.dump(self.risk_classifier, f)

            # 保存标准化器
            with open(self.model_dir / "file_scaler.pkl", "wb") as f:
                pickle.dump(self.file_scaler, f)

            with open(self.model_dir / "behavior_scaler.pkl", "wb") as f:
                pickle.dump(self.behavior_scaler, f)

            # 保存向量化器
            with open(self.model_dir / "path_vectorizer.pkl", "wb") as f:
                pickle.dump(self.path_vectorizer, f)

            # 保存元数据
            metadata = {
                "version": "1.0.0",
                "last_updated": datetime.now().isoformat(),
                "is_trained": self.is_trained,
            }

            with open(self.model_dir / "metadata.json", "w", encoding="utf-8") as f:
                json.dump(metadata, f)

            logger.info("模型保存成功")

        except Exception as e:
            logger.error(f"保存模型时出错: {e}")

    def _load_models(self) -> None:
        """从磁盘加载模型"""
        try:
            # 检查模型文件是否存在
            model_files = [
                "file_anomaly_detector.pkl",
                "behavior_anomaly_detector.pkl",
                "risk_classifier.pkl",
                "file_scaler.pkl",
                "behavior_scaler.pkl",
                "path_vectorizer.pkl",
            ]

            if all((self.model_dir / f).exists() for f in model_files):
                # 加载模型
                with open(self.model_dir / "file_anomaly_detector.pkl", "rb") as f:
                    self.file_anomaly_detector = pickle.load(f)

                with open(self.model_dir / "behavior_anomaly_detector.pkl", "rb") as f:
                    self.behavior_anomaly_detector = pickle.load(f)

                with open(self.model_dir / "risk_classifier.pkl", "rb") as f:
                    self.risk_classifier = pickle.load(f)

                with open(self.model_dir / "file_scaler.pkl", "rb") as f:
                    self.file_scaler = pickle.load(f)

                with open(self.model_dir / "behavior_scaler.pkl", "rb") as f:
                    self.behavior_scaler = pickle.load(f)

                with open(self.model_dir / "path_vectorizer.pkl", "rb") as f:
                    self.path_vectorizer = pickle.load(f)

                # 加载元数据
                with open(self.model_dir / "metadata.json", encoding="utf-8") as f:
                    metadata = json.load(f)
                    self.is_trained = metadata.get("is_trained", False)

                logger.info("模型加载成功")
            else:
                logger.info("未找到已保存的模型，使用默认配置")

        except Exception as e:
            logger.warning(f"加载模型时出错: {e}，使用默认配置")
