"""
优化的Ollama模型微调器
------------------

提供高效的Ollama模型微调功能，支持增量微调和质量评估。
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class ModelMetrics:
    """模型评估指标"""

    model_name: str
    """模型名称"""

    accuracy: float = 0.0
    """准确率"""

    precision: float = 0.0
    """精确率"""

    recall: float = 0.0
    """召回率"""

    f1_score: float = 0.0
    """F1分数"""

    response_time: float = 0.0
    """平均响应时间(秒)"""

    token_efficiency: float = 0.0
    """每秒处理的token数"""

    memory_usage: int = 0
    """内存使用(MB)"""

    vulnerability_detection_rate: float = 0.0
    """漏洞检测率"""

    created_at: float = 0.0
    """创建时间戳"""

    data_version: str = ""
    """训练数据版本"""

    parent_model: str = ""
    """父模型名称"""

    trainable_params: int = 0
    """可训练参数数量"""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "model_name": self.model_name,
            "accuracy": self.accuracy,
            "precision": self.precision,
            "recall": self.recall,
            "f1_score": self.f1_score,
            "response_time": self.response_time,
            "token_efficiency": self.token_efficiency,
            "memory_usage": self.memory_usage,
            "vulnerability_detection_rate": self.vulnerability_detection_rate,
            "created_at": self.created_at,
            "data_version": self.data_version,
            "parent_model": self.parent_model,
            "trainable_params": self.trainable_params,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ModelMetrics":
        """从字典创建"""
        return cls(
            model_name=data.get("model_name", ""),
            accuracy=data.get("accuracy", 0.0),
            precision=data.get("precision", 0.0),
            recall=data.get("recall", 0.0),
            f1_score=data.get("f1_score", 0.0),
            response_time=data.get("response_time", 0.0),
            token_efficiency=data.get("token_efficiency", 0.0),
            memory_usage=data.get("memory_usage", 0),
            vulnerability_detection_rate=data.get("vulnerability_detection_rate", 0.0),
            created_at=data.get("created_at", 0.0),
            data_version=data.get("data_version", ""),
            parent_model=data.get("parent_model", ""),
            trainable_params=data.get("trainable_params", 0),
        )

    def is_better_than(self, other: "ModelMetrics") -> bool:
        """
        判断当前模型是否优于另一个模型

        Args:
            other: 另一个模型的指标

        Returns:
            是否更好
        """
        # 计算综合得分（加权平均）
        weights = {
            "accuracy": 0.2,
            "precision": 0.15,
            "recall": 0.15,
            "f1_score": 0.2,
            "response_time": 0.1,  # 响应时间越短越好
            "vulnerability_detection_rate": 0.2,
        }

        # 标准化响应时间（越短越好，转换为0-1分数）
        self_resp_score = 1.0 / max(0.1, self.response_time)  # 避免除零
        other_resp_score = 1.0 / max(0.1, other.response_time)

        # 标准化
        max_resp_score = max(self_resp_score, other_resp_score)
        if max_resp_score > 0:
            self_resp_score = self_resp_score / max_resp_score
            other_resp_score = other_resp_score / max_resp_score

        # 计算得分
        self_score = (
            weights["accuracy"] * self.accuracy
            + weights["precision"] * self.precision
            + weights["recall"] * self.recall
            + weights["f1_score"] * self.f1_score
            + weights["response_time"] * self_resp_score
            + weights["vulnerability_detection_rate"] * self.vulnerability_detection_rate
        )

        other_score = (
            weights["accuracy"] * other.accuracy
            + weights["precision"] * other.precision
            + weights["recall"] * other.recall
            + weights["f1_score"] * other.f1_score
            + weights["response_time"] * other_resp_score
            + weights["vulnerability_detection_rate"] * other.vulnerability_detection_rate
        )

        return self_score > other_score


class OptimizedModelTuner:
    """优化的模型微调器，提供高效的Ollama模型微调功能"""

    def __init__(
        self,
        base_model: str = "qwen2.5-coder",
        models_dir: Optional[str] = None,
        ollama_path: Optional[str] = None,
        max_kept_models: int = 5,
        enable_incremental: bool = True,
        quality_threshold: float = 0.75,
    ):
        """
        初始化模型微调器

        Args:
            base_model: 基础模型名称
            models_dir: 模型存储目录
            ollama_path: Ollama可执行文件路径
            max_kept_models: 最大保留模型数量
            enable_incremental: 是否启用增量微调
            quality_threshold: 模型质量阈值（0-1）
        """
        self.base_model = base_model
        self.models_dir = models_dir or os.path.join(os.path.expanduser("~"), ".ollama-models")
        self.ollama_path = ollama_path or "ollama"  # 默认Ollama已在PATH中
        self.max_kept_models = max_kept_models
        self.enable_incremental = enable_incremental
        self.quality_threshold = quality_threshold

        # 创建目录
        os.makedirs(self.models_dir, exist_ok=True)

        # 记录模型历史
        self.history_file = os.path.join(self.models_dir, "tuning_history.json")
        self.tuning_history = self._load_history()

        # 模型注册表
        self.model_registry = os.path.join(self.models_dir, "model_registry.json")
        self.models = self._load_registry()

        # 验证集
        self.validation_dir = os.path.join(self.models_dir, "validation")
        os.makedirs(self.validation_dir, exist_ok=True)

        logger.info(f"模型微调器初始化完成，基础模型: {base_model}")

    def _load_history(self) -> List[Dict[str, Any]]:
        """
        加载微调历史

        Returns:
            微调历史列表
        """
        if os.path.exists(self.history_file):
            try:
                with open(self.history_file, encoding="utf-8") as f:
                    return json.load(f)
            except Exception as e:
                logger.error(f"加载微调历史失败: {e}")

        return []

    def _save_history(self) -> None:
        """保存微调历史"""
        try:
            with open(self.history_file, "w", encoding="utf-8") as f:
                json.dump(self.tuning_history, f, indent=2, ensure_ascii=False)
        except Exception as e:
            logger.error(f"保存微调历史失败: {e}")

    def _load_registry(self) -> Dict[str, ModelMetrics]:
        """
        加载模型注册表

        Returns:
            模型注册表
        """
        models = {}

        if os.path.exists(self.model_registry):
            try:
                with open(self.model_registry, encoding="utf-8") as f:
                    data = json.load(f)

                    for model_name, metrics in data.items():
                        models[model_name] = ModelMetrics.from_dict(metrics)

                logger.info(f"已加载 {len(models)} 个模型记录")
            except Exception as e:
                logger.error(f"加载模型注册表失败: {e}")

        return models

    def _save_registry(self) -> None:
        """保存模型注册表"""
        try:
            data = {name: model.to_dict() for name, model in self.models.items()}

            with open(self.model_registry, "w", encoding="utf-8") as f:
                json.dump(data, f, indent=2, ensure_ascii=False)

            logger.info(f"已保存 {len(self.models)} 个模型记录")
        except Exception as e:
            logger.error(f"保存模型注册表失败: {e}")

    def _generate_model_name(self, prefix: str = "sentinel") -> str:
        """
        生成模型名称

        Args:
            prefix: 名称前缀

        Returns:
            模型名称
        """
        timestamp = int(time.time())
        random_suffix = hashlib.md5(str(timestamp).encode()).hexdigest()[:6]  # nosec B324
        return f"{prefix}-{timestamp}-{random_suffix}"

    def _find_best_model(self) -> Optional[str]:
        """
        查找最佳模型

        Returns:
            最佳模型名称
        """
        if not self.models:
            return None

        # 按创建时间排序
        sorted_models = sorted(
            [(name, metrics) for name, metrics in self.models.items()],
            key=lambda x: x[1].created_at,
            reverse=True,
        )

        # 寻找最好的模型
        best_model = None
        best_metrics = None

        for name, metrics in sorted_models:
            if metrics.accuracy >= self.quality_threshold:
                if best_metrics is None or metrics.is_better_than(best_metrics):
                    best_model = name
                    best_metrics = metrics

        return best_model

    def _clean_old_models(self) -> int:
        """
        清理旧模型

        Returns:
            清理的模型数量
        """
        if len(self.models) <= self.max_kept_models:
            return 0

        # 按创建时间排序
        sorted_models = sorted(
            [(name, metrics) for name, metrics in self.models.items()],
            key=lambda x: x[1].created_at,
        )

        # 需要移除的模型数量
        to_remove = len(sorted_models) - self.max_kept_models

        # 移除旧模型
        removed = 0
        for i in range(to_remove):
            model_name = sorted_models[i][0]

            try:
                # 删除Ollama模型
                subprocess.run(
                    [self.ollama_path, "rm", model_name],
                    capture_output=True,
                    text=True,
                    check=False,
                )

                # 从注册表中删除
                if model_name in self.models:
                    del self.models[model_name]

                removed += 1
                logger.info(f"已删除旧模型: {model_name}")
            except Exception as e:
                logger.error(f"删除模型 {model_name} 失败: {e}")

        # 保存更新后的注册表
        self._save_registry()

        return removed

    def prepare_training_data(
        self, dataset_path: str, validation_split: float = 0.2
    ) -> Tuple[str, str]:
        """
        准备训练数据和验证数据

        Args:
            dataset_path: 数据集路径
            validation_split: 验证集比例

        Returns:
            (训练集路径, 验证集路径)
        """
        # 读取数据集
        with open(dataset_path, encoding="utf-8") as f:
            lines = f.readlines()

        # 洗牌
        import random

        random.shuffle(lines)

        # 计算分割点
        split_point = int(len(lines) * (1 - validation_split))

        # 分割数据
        train_data = lines[:split_point]
        valid_data = lines[split_point:]

        # 创建临时文件
        train_path = os.path.join(self.models_dir, f"train_{int(time.time())}.jsonl")
        valid_path = os.path.join(self.validation_dir, f"valid_{int(time.time())}.jsonl")

        # 保存文件
        with open(train_path, "w", encoding="utf-8") as f:
            f.writelines(train_data)

        with open(valid_path, "w", encoding="utf-8") as f:
            f.writelines(valid_data)

        logger.info(f"数据集已分割: 训练集 {len(train_data)} 条, 验证集 {len(valid_data)} 条")

        return train_path, valid_path

    def _calculate_data_version(self, dataset_path: str) -> str:
        """
        计算数据集版本哈希

        Args:
            dataset_path: 数据集路径

        Returns:
            版本哈希
        """
        # 使用文件内容哈希
        hasher = hashlib.md5(usedforsecurity=False)

        with open(dataset_path, "rb") as f:
            # 处理大文件
            for chunk in iter(lambda: f.read(4096), b""):
                hasher.update(chunk)

        return hasher.hexdigest()

    def get_model_info(self, model_name: str) -> Dict[str, Any]:
        """
        获取模型信息

        Args:
            model_name: 模型名称

        Returns:
            模型信息
        """
        # 使用Ollama API获取模型信息
        try:
            result = subprocess.run(
                [self.ollama_path, "show", model_name, "--json"],
                capture_output=True,
                text=True,
                check=True,
            )

            # 解析JSON结果
            return json.loads(result.stdout)
        except Exception as e:
            logger.error(f"获取模型信息失败: {e}")
            return {}

    def create_modelfile(
        self,
        train_data_path: str,
        base_model: Optional[str] = None,
        parent_model: Optional[str] = None,
    ) -> str:
        """
        创建Modelfile

        Args:
            train_data_path: 训练数据路径
            base_model: 基础模型名称
            parent_model: 父模型名称（用于增量微调）

        Returns:
            Modelfile路径
        """
        # 确定基础模型
        model_base = base_model or self.base_model

        # 增量微调时，使用父模型
        if self.enable_incremental and parent_model:
            model_base = parent_model

        # 创建临时Modelfile
        with tempfile.NamedTemporaryFile(mode="w", suffix=".modelfile", delete=False) as f:
            modelfile_path = f.name

            # 写入Modelfile内容
            system_prompt = "你是Innora Sentinel的安全分析专家，专注于二进制和代码分析。请提供精确、专业的分析结果，特别关注内存安全漏洞和潜在的安全问题。"
            tpl = "{{if .System}}{{.System}}\n\n{{end}}<query>{{.Prompt}}</query>\n<answer>{{.Response}}</answer>"
            f.write(
                f"FROM {model_base}\n\n"
                f"# 性能参数\n"
                f"PARAMETER temperature 0.1\n"
                f"PARAMETER num_ctx 8192\n"
                f'PARAMETER stop "\\n<query>"\n'
                f"PARAMETER mirostat 0\n\n"
                f"# 系统提示词\n"
                f'SYSTEM """{system_prompt}"""\n\n'
                f"# 模板设置\n"
                f'TEMPLATE """{tpl}"""\n\n'
                f"# 训练数据\n"
                f"TRAINING_DATA {train_data_path}\n"
            )

        logger.info(f"已创建Modelfile: {modelfile_path}")
        return modelfile_path

    def tune_model(self, dataset_path: str, validation_split: float = 0.2) -> Dict[str, Any]:
        """
        微调模型

        Args:
            dataset_path: 数据集路径
            validation_split: 验证集比例

        Returns:
            微调结果
        """
        start_time = time.time()

        try:
            # 准备数据
            train_path, valid_path = self.prepare_training_data(dataset_path, validation_split)

            # 生成模型名称
            model_name = self._generate_model_name()

            # 获取数据版本
            data_version = self._calculate_data_version(dataset_path)

            # 决定基础模型
            parent_model = None
            if self.enable_incremental:
                parent_model = self._find_best_model()
                if parent_model:
                    logger.info(f"使用增量微调，父模型: {parent_model}")

            # 创建Modelfile
            modelfile_path = self.create_modelfile(train_path, parent_model=parent_model)

            # 使用Ollama创建模型
            logger.info(f"开始微调模型: {model_name}")
            result = subprocess.run(
                [self.ollama_path, "create", model_name, "-f", modelfile_path],
                capture_output=True,
                text=True,
                check=True,
            )

            logger.info(f"模型创建输出:\n{result.stdout}")

            # 评估模型质量
            metrics = self.evaluate_model(model_name, valid_path)

            # 记录创建信息
            metrics.created_at = time.time()
            metrics.data_version = data_version
            metrics.parent_model = parent_model or self.base_model

            # 获取更多模型信息
            model_info = self.get_model_info(model_name)
            if "parameters" in model_info:
                metrics.trainable_params = model_info.get("parameters", 0)

            # 添加到注册表
            self.models[model_name] = metrics
            self._save_registry()

            # 记录微调历史
            tuning_record = {
                "model_name": model_name,
                "timestamp": time.time(),
                "dataset": dataset_path,
                "data_version": data_version,
                "parent_model": parent_model or self.base_model,
                "metrics": metrics.to_dict(),
                "duration": time.time() - start_time,
            }

            self.tuning_history.append(tuning_record)
            self._save_history()

            # 清理旧模型
            cleaned = self._clean_old_models()
            if cleaned > 0:
                logger.info(f"已清理 {cleaned} 个旧模型")

            # 清理临时文件
            os.unlink(modelfile_path)

            # 返回结果
            return {
                "success": True,
                "model_name": model_name,
                "metrics": metrics.to_dict(),
                "duration": time.time() - start_time,
                "cleaned_models": cleaned,
            }

        except Exception as e:
            logger.exception(f"模型微调失败: {e}")
            return {"success": False, "error": str(e), "duration": time.time() - start_time}

    def evaluate_model(self, model_name: str, validation_data: str) -> ModelMetrics:
        """
        评估模型质量

        Args:
            model_name: 模型名称
            validation_data: 验证数据集路径

        Returns:
            模型指标
        """
        metrics = ModelMetrics(model_name=model_name)

        try:
            # 加载验证数据
            with open(validation_data, encoding="utf-8") as f:
                valid_samples = [json.loads(line) for line in f]

            if not valid_samples:
                logger.warning(f"验证数据为空: {validation_data}")
                return metrics

            # 准备评估指标
            total_samples = len(valid_samples)
            correct = 0
            true_positives = 0
            false_positives = 0
            false_negatives = 0
            vulnerability_detected = 0
            total_response_time = 0

            # 定义关键词
            vulnerability_keywords = [
                "buffer overflow",
                "stack overflow",
                "heap overflow",
                "use after free",
                "double free",
                "memory leak",
                "null pointer",
                "segmentation fault",
                "integer overflow",
            ]

            # 批量评估
            for sample in valid_samples[: min(20, total_samples)]:  # 限制样本数量
                prompt = sample.get("prompt", "")
                expected = sample.get("completion", "")

                if not prompt or not expected:
                    continue

                # 使用Ollama生成响应
                start_time = time.time()
                try:
                    result = subprocess.run(
                        [self.ollama_path, "run", model_name, prompt, "--raw"],
                        capture_output=True,
                        text=True,
                        timeout=10,  # 设置超时
                        check=False,
                    )

                    response = result.stdout
                    response_time = time.time() - start_time
                    total_response_time += response_time

                    # 简单的相似度检查
                    similarity = self._calculate_similarity(response, expected)

                    # 判断是否正确
                    if similarity > 0.7:
                        correct += 1

                    # 检查漏洞关键词
                    expected_has_vuln = any(
                        kw.lower() in expected.lower() for kw in vulnerability_keywords
                    )
                    response_has_vuln = any(
                        kw.lower() in response.lower() for kw in vulnerability_keywords
                    )

                    # 更新指标
                    if expected_has_vuln and response_has_vuln:
                        true_positives += 1
                        vulnerability_detected += 1
                    elif not expected_has_vuln and response_has_vuln:
                        false_positives += 1
                    elif expected_has_vuln and not response_has_vuln:
                        false_negatives += 1

                except subprocess.TimeoutExpired:
                    logger.warning(f"模型 {model_name} 评估超时")
                    total_response_time += 10  # 记录超时时间

                except Exception as e:
                    logger.error(f"评估样本时出错: {e}")

            # 计算指标
            processed_samples = min(20, total_samples)
            metrics.accuracy = correct / processed_samples if processed_samples > 0 else 0

            # 计算精确率和召回率
            if true_positives + false_positives > 0:
                metrics.precision = true_positives / (true_positives + false_positives)

            if true_positives + false_negatives > 0:
                metrics.recall = true_positives / (true_positives + false_negatives)

            # 计算F1分数
            if metrics.precision + metrics.recall > 0:
                metrics.f1_score = (
                    2 * (metrics.precision * metrics.recall) / (metrics.precision + metrics.recall)
                )

            # 计算平均响应时间
            metrics.response_time = (
                total_response_time / processed_samples if processed_samples > 0 else 0
            )

            # 计算漏洞检测率
            vuln_samples = sum(
                1
                for sample in valid_samples[:processed_samples]
                if any(
                    kw.lower() in sample.get("completion", "").lower()
                    for kw in vulnerability_keywords
                )
            )

            if vuln_samples > 0:
                metrics.vulnerability_detection_rate = vulnerability_detected / vuln_samples

            logger.info(
                f"模型 {model_name} 评估完成: 准确率={metrics.accuracy:.2f}, F1={metrics.f1_score:.2f}"
            )

            return metrics

        except Exception as e:
            logger.exception(f"模型评估失败: {e}")
            return metrics

    def _calculate_similarity(self, text1: str, text2: str) -> float:
        """
        计算文本相似度

        Args:
            text1: 第一个文本
            text2: 第二个文本

        Returns:
            相似度 [0, 1]
        """
        # 简化为Jaccard相似度
        if not text1 or not text2:
            return 0.0

        # 分词
        words1 = set(re.findall(r"\w+", text1.lower()))
        words2 = set(re.findall(r"\w+", text2.lower()))

        # 计算交集和并集
        intersection = len(words1.intersection(words2))
        union = len(words1.union(words2))

        if union == 0:
            return 0.0

        return intersection / union

    def get_best_model(self) -> Optional[str]:
        """
        获取最佳模型

        Returns:
            最佳模型名称
        """
        return self._find_best_model()

    def list_models(self) -> List[Dict[str, Any]]:
        """
        列出所有模型

        Returns:
            模型列表
        """
        models_list = []

        for name, metrics in self.models.items():
            models_list.append(
                {
                    "name": name,
                    "metrics": metrics.to_dict(),
                    "created_at": time.strftime(
                        "%Y-%m-%d %H:%M:%S", time.localtime(metrics.created_at)
                    ),
                }
            )

        # 按创建时间排序
        return sorted(models_list, key=lambda x: x["metrics"]["created_at"], reverse=True)

    def delete_model(self, model_name: str) -> bool:
        """
        删除模型

        Args:
            model_name: 模型名称

        Returns:
            是否成功
        """
        try:
            # 删除Ollama模型
            subprocess.run(
                [self.ollama_path, "rm", model_name], capture_output=True, text=True, check=False
            )

            # 从注册表中删除
            if model_name in self.models:
                del self.models[model_name]
                self._save_registry()

            logger.info(f"已删除模型: {model_name}")
            return True
        except Exception as e:
            logger.error(f"删除模型失败: {e}")
            return False

    def export_model(self, model_name: str, output_dir: str) -> Optional[str]:
        """
        导出模型

        Args:
            model_name: 模型名称
            output_dir: 输出目录

        Returns:
            导出文件路径
        """
        try:
            os.makedirs(output_dir, exist_ok=True)

            # 获取Ollama模型路径
            model_path = os.path.join(os.path.expanduser("~"), ".ollama", "models", model_name)

            if not os.path.exists(model_path):
                logger.error(f"模型路径不存在: {model_path}")
                return None

            # 导出文件路径
            output_path = os.path.join(output_dir, f"{model_name}.tar.gz")

            # 创建tar归档
            import tarfile

            with tarfile.open(output_path, "w:gz") as tar:
                tar.add(model_path, arcname=os.path.basename(model_path))

            logger.info(f"模型已导出: {output_path}")
            return output_path
        except Exception as e:
            logger.exception(f"导出模型失败: {e}")
            return None
