"""
向量维度降低组件
--------------

提供多种维度降低方法，以优化向量化性能和存储效率。
"""

import logging
import os
import pickle
import time
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple, Union

import numpy as np


# 尝试导入可选依赖
try:
    from sklearn.decomposition import PCA, TruncatedSVD
    from sklearn.random_projection import GaussianRandomProjection

    SKLEARN_AVAILABLE = True
except ImportError:
    SKLEARN_AVAILABLE = False

try:
    import umap

    UMAP_AVAILABLE = True
except ImportError:
    UMAP_AVAILABLE = False

try:
    import torch

    TORCH_AVAILABLE = True
except ImportError:
    TORCH_AVAILABLE = False

# 配置日志
logger = logging.getLogger(__name__)


class DimensionReductionMethod(Enum):
    """维度降低方法"""

    PCA = "pca"
    """主成分分析"""

    SVD = "svd"
    """奇异值分解"""

    RANDOM_PROJECTION = "random_projection"
    """随机投影"""

    UMAP = "umap"
    """统一流形近似和投影"""

    AUTOENCODER = "autoencoder"
    """自编码器"""


class DimensionReducer:
    """向量维度降低器"""

    def __init__(
        self,
        method: DimensionReductionMethod = DimensionReductionMethod.PCA,
        target_dimensions: int = 100,
        models_dir: Optional[str] = None,
        random_state: int = 42,
    ):
        """
        初始化维度降低器

        Args:
            method: 维度降低方法
            target_dimensions: 目标维度
            models_dir: 模型存储目录
            random_state: 随机种子
        """
        self.method = method
        self.target_dimensions = target_dimensions
        self.models_dir = models_dir
        self.random_state = random_state

        # 确保模型目录存在
        if models_dir:
            os.makedirs(models_dir, exist_ok=True)

        # 初始化模型
        self.model = None
        self._init_model()

        # 性能统计
        self.stats = {
            "transformed_vectors": 0,
            "total_transform_time": 0.0,
            "total_fit_time": 0.0,
            "original_dimensions": 0,
            "current_dimensions": 0,
        }

    def _init_model(self) -> None:
        """初始化降维模型"""
        if self.method == DimensionReductionMethod.PCA:
            if not SKLEARN_AVAILABLE:
                raise ImportError("使用PCA需要安装scikit-learn库")

            self.model = PCA(n_components=self.target_dimensions, random_state=self.random_state)

        elif self.method == DimensionReductionMethod.SVD:
            if not SKLEARN_AVAILABLE:
                raise ImportError("使用SVD需要安装scikit-learn库")

            self.model = TruncatedSVD(
                n_components=self.target_dimensions, random_state=self.random_state
            )

        elif self.method == DimensionReductionMethod.RANDOM_PROJECTION:
            if not SKLEARN_AVAILABLE:
                raise ImportError("使用随机投影需要安装scikit-learn库")

            self.model = GaussianRandomProjection(
                n_components=self.target_dimensions, random_state=self.random_state
            )

        elif self.method == DimensionReductionMethod.UMAP:
            if not UMAP_AVAILABLE:
                raise ImportError("使用UMAP需要安装umap-learn库")

            self.model = umap.UMAP(
                n_components=self.target_dimensions, random_state=self.random_state
            )

        elif self.method == DimensionReductionMethod.AUTOENCODER:
            if not TORCH_AVAILABLE:
                raise ImportError("使用自编码器需要安装PyTorch库")

            # 创建自编码器模型
            self.model = self._create_autoencoder()

        else:
            raise ValueError(f"不支持的降维方法: {self.method}")

    def _create_autoencoder(self) -> Any:
        """
        创建自编码器模型

        Returns:
            自编码器模型
        """
        import torch
        import torch.nn as nn

        class Autoencoder(nn.Module):
            def __init__(self, input_dim: int, hidden_dim: int) -> None:
                super().__init__()

                # 编码器
                self.encoder = nn.Sequential(
                    nn.Linear(input_dim, hidden_dim * 4),
                    nn.ReLU(),
                    nn.Linear(hidden_dim * 4, hidden_dim * 2),
                    nn.ReLU(),
                    nn.Linear(hidden_dim * 2, hidden_dim),
                )

                # 解码器
                self.decoder = nn.Sequential(
                    nn.Linear(hidden_dim, hidden_dim * 2),
                    nn.ReLU(),
                    nn.Linear(hidden_dim * 2, hidden_dim * 4),
                    nn.ReLU(),
                    nn.Linear(hidden_dim * 4, input_dim),
                )

                self.input_dim = input_dim
                self.hidden_dim = hidden_dim

            def forward(self, x: Any) -> Any:
                # 编码
                encoded = self.encoder(x)
                # 解码
                decoded = self.decoder(encoded)
                return decoded

            def encode(self, x: Any) -> Any:
                return self.encoder(x)

        # 注意：此处并未真正初始化模型
        # 因为我们还不知道输入维度，将在fit时初始化
        return {
            "model_class": Autoencoder,
            "hidden_dim": self.target_dimensions,
            "model": None,
            "optimizer": None,
            "is_trained": False,
        }

    def fit(self, vectors: np.ndarray) -> "DimensionReducer":
        """
        训练降维模型

        Args:
            vectors: 向量数组 [n_samples, n_features]

        Returns:
            自身实例（支持链式调用）
        """
        if vectors.shape[0] == 0:
            raise ValueError("输入向量为空")

        if vectors.shape[1] <= self.target_dimensions:
            logger.warning(
                f"输入维度 ({vectors.shape[1]}) 小于等于目标维度 ({self.target_dimensions})，跳过训练"
            )
            self.stats["original_dimensions"] = vectors.shape[1]
            self.stats["current_dimensions"] = vectors.shape[1]
            return self

        # 记录原始维度
        self.stats["original_dimensions"] = vectors.shape[1]

        # 检查向量数量
        if vectors.shape[0] < 2:
            logger.warning("输入样本数量过少，无法正常训练降维模型")
            self.stats["current_dimensions"] = vectors.shape[1]
            return self

        start_time = time.time()

        try:
            if self.method == DimensionReductionMethod.AUTOENCODER:
                # 使用PyTorch自编码器
                self._fit_autoencoder(vectors)
            else:
                # 使用scikit-learn或UMAP模型
                self.model.fit(vectors)

            # 更新当前维度
            self.stats["current_dimensions"] = self.target_dimensions

            # 更新统计信息
            self.stats["total_fit_time"] += time.time() - start_time

            logger.info(
                f"降维模型训练完成: {self.method.value}, "
                f"从 {vectors.shape[1]} 维降至 {self.target_dimensions} 维, "
                f"耗时 {time.time() - start_time:.2f} 秒"
            )

            # 保存模型
            if self.models_dir:
                self.save()

            return self

        except Exception as e:
            logger.error(f"降维模型训练失败: {e}")
            self.stats["current_dimensions"] = vectors.shape[1]
            return self

    def _fit_autoencoder(self, vectors: np.ndarray) -> None:
        """
        训练自编码器模型

        Args:
            vectors: 向量数组 [n_samples, n_features]
        """
        import torch
        import torch.nn as nn
        import torch.optim as optim
        from torch.utils.data import DataLoader, TensorDataset

        # 获取输入维度
        input_dim = vectors.shape[1]
        hidden_dim = self.target_dimensions

        # 创建模型
        model_info = self.model
        model = model_info["model_class"](input_dim, hidden_dim)
        model.train()

        # 创建优化器
        optimizer = optim.Adam(model.parameters(), lr=0.001)
        criterion = nn.MSELoss()

        # 准备数据
        X = torch.tensor(vectors, dtype=torch.float32)
        dataset = TensorDataset(X)
        dataloader = DataLoader(dataset, batch_size=64, shuffle=True)

        # 训练模型
        epochs = 50
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        model.to(device)

        for epoch in range(epochs):
            total_loss = 0
            for (data,) in dataloader:
                data = data.to(device)

                # 前向传播
                outputs = model(data)
                loss = criterion(outputs, data)

                # 反向传播和优化
                optimizer.zero_grad()
                loss.backward()
                optimizer.step()

                total_loss += loss.item()

            # 打印进度
            if (epoch + 1) % 10 == 0:
                logger.debug(
                    f"自编码器训练 Epoch {epoch + 1}/{epochs}, 损失: {total_loss / len(dataloader):.6f}"
                )

        # 更新模型信息
        model_info["model"] = model
        model_info["optimizer"] = optimizer
        model_info["is_trained"] = True

    def transform(self, vectors: np.ndarray) -> np.ndarray:
        """
        转换向量到低维空间

        Args:
            vectors: 向量数组 [n_samples, n_features]

        Returns:
            降维后的向量数组 [n_samples, target_dimensions]
        """
        if vectors.shape[0] == 0:
            return np.array([])

        # 如果未训练过模型，直接返回原始向量
        if not self.model or self.stats["current_dimensions"] == 0:
            logger.warning("模型未训练，返回原始向量")
            return vectors

        # 如果原始维度已经小于等于目标维度，直接返回
        if vectors.shape[1] <= self.target_dimensions:
            return vectors

        # 如果维度不匹配，返回原始向量
        if vectors.shape[1] != self.stats["original_dimensions"]:
            logger.warning(
                f"输入向量维度 ({vectors.shape[1]}) 与模型训练时的维度 ({self.stats['original_dimensions']}) 不匹配"
            )
            return vectors

        start_time = time.time()

        try:
            if self.method == DimensionReductionMethod.AUTOENCODER:
                # 使用PyTorch自编码器
                reduced = self._transform_autoencoder(vectors)
            else:
                # 使用scikit-learn或UMAP模型
                reduced = self.model.transform(vectors)

            # 更新统计信息
            self.stats["transformed_vectors"] += vectors.shape[0]
            self.stats["total_transform_time"] += time.time() - start_time

            return reduced

        except Exception as e:
            logger.error(f"向量降维失败: {e}")
            return vectors

    def _transform_autoencoder(self, vectors: np.ndarray) -> np.ndarray:
        """
        使用自编码器转换向量

        Args:
            vectors: 向量数组 [n_samples, n_features]

        Returns:
            降维后的向量数组 [n_samples, target_dimensions]
        """
        import torch

        model_info = self.model

        # 检查模型是否已训练
        if not model_info["is_trained"] or model_info["model"] is None:
            raise ValueError("自编码器未训练")

        # 准备数据
        X = torch.tensor(vectors, dtype=torch.float32)

        # 转换
        model = model_info["model"]
        model.eval()

        with torch.no_grad():
            device = next(model.parameters()).device
            X = X.to(device)
            encoded = model.encode(X)

        return encoded.cpu().numpy()

    def fit_transform(self, vectors: np.ndarray) -> np.ndarray:
        """
        训练模型并转换向量

        Args:
            vectors: 向量数组 [n_samples, n_features]

        Returns:
            降维后的向量数组 [n_samples, target_dimensions]
        """
        self.fit(vectors)
        return self.transform(vectors)

    def inverse_transform(self, reduced_vectors: np.ndarray) -> np.ndarray:
        """
        将降维向量转换回原始维度（如果支持）

        Args:
            reduced_vectors: 降维向量数组 [n_samples, target_dimensions]

        Returns:
            原始维度向量数组 [n_samples, original_dimensions]
        """
        if reduced_vectors.shape[0] == 0:
            return np.array([])

        # 如果未训练过模型，直接返回原始向量
        if not self.model or self.stats["current_dimensions"] == 0:
            logger.warning("模型未训练，无法进行逆变换")
            return reduced_vectors

        # 检查维度是否匹配
        if reduced_vectors.shape[1] != self.target_dimensions:
            logger.warning(
                f"输入向量维度 ({reduced_vectors.shape[1]}) 与目标维度 ({self.target_dimensions}) 不匹配"
            )
            return reduced_vectors

        start_time = time.time()

        try:
            if self.method in [DimensionReductionMethod.PCA, DimensionReductionMethod.SVD]:
                # PCA和SVD支持逆变换
                original = self.model.inverse_transform(reduced_vectors)
                return original

            if self.method == DimensionReductionMethod.AUTOENCODER:
                # 使用自编码器解码
                return self._inverse_transform_autoencoder(reduced_vectors)

            # 其他方法不支持逆变换
            logger.warning(f"降维方法 {self.method.value} 不支持逆变换")
            return reduced_vectors

        except Exception as e:
            logger.error(f"向量逆变换失败: {e}")
            return reduced_vectors

    def _inverse_transform_autoencoder(self, reduced_vectors: np.ndarray) -> np.ndarray:
        """
        使用自编码器解码向量

        Args:
            reduced_vectors: 降维向量数组 [n_samples, target_dimensions]

        Returns:
            原始维度向量数组 [n_samples, original_dimensions]
        """
        import torch

        model_info = self.model

        # 检查模型是否已训练
        if not model_info["is_trained"] or model_info["model"] is None:
            raise ValueError("自编码器未训练")

        # 准备数据
        X = torch.tensor(reduced_vectors, dtype=torch.float32)

        # 解码
        model = model_info["model"]
        model.eval()

        with torch.no_grad():
            device = next(model.parameters()).device
            X = X.to(device)
            # 这里我们需要手动调用解码器，因为forward是完整的编码-解码过程
            decoded = model.decoder(X)

        return decoded.cpu().numpy()

    def save(self, file_path: Optional[str] = None) -> str:
        """
        保存模型

        Args:
            file_path: 文件路径（可选）

        Returns:
            保存的文件路径
        """
        if not file_path and not self.models_dir:
            raise ValueError("未指定保存路径和模型目录")

        # 如果未指定文件路径，使用默认路径
        if not file_path:
            file_path = os.path.join(
                self.models_dir,
                f"dimension_reducer_{self.method.value}_{self.target_dimensions}.pkl",
            )

        # 保存模型
        try:
            if self.method == DimensionReductionMethod.AUTOENCODER:
                import torch

                # 对于自编码器，我们需要特殊处理
                model_info = self.model

                if model_info["is_trained"] and model_info["model"] is not None:
                    # 保存模型权重
                    weights_path = os.path.splitext(file_path)[0] + "_weights.pt"
                    torch.save(model_info["model"].state_dict(), weights_path)

                    # 更新模型信息用于保存
                    save_info = {
                        "model_class": model_info["model_class"],
                        "hidden_dim": model_info["hidden_dim"],
                        "input_dim": model_info["model"].input_dim,
                        "weights_path": weights_path,
                        "is_trained": model_info["is_trained"],
                    }

                    with open(file_path, "wb") as f:
                        pickle.dump(save_info, f)
                else:
                    logger.warning("自编码器未训练，无法保存")
                    return ""
            else:
                # 对于其他模型，直接保存
                with open(file_path, "wb") as f:
                    pickle.dump(self.model, f)

            logger.info(f"已保存降维模型到: {file_path}")
            return file_path

        except Exception as e:
            logger.error(f"保存模型失败: {e}")
            return ""

    def load(self, file_path: Optional[str] = None) -> bool:
        """
        加载模型

        Args:
            file_path: 文件路径（可选）

        Returns:
            是否成功加载
        """
        if not file_path and not self.models_dir:
            logger.error("未指定加载路径和模型目录")
            return False

        # 如果未指定文件路径，使用默认路径
        if not file_path:
            file_path = os.path.join(
                self.models_dir,
                f"dimension_reducer_{self.method.value}_{self.target_dimensions}.pkl",
            )

        # 检查文件是否存在
        if not os.path.exists(file_path):
            logger.error(f"模型文件不存在: {file_path}")
            return False

        # 加载模型
        try:
            if self.method == DimensionReductionMethod.AUTOENCODER:
                import torch

                # 加载模型信息
                with open(file_path, "rb") as f:
                    model_info = pickle.load(f)

                # 重建模型
                model_class = model_info["model_class"]
                hidden_dim = model_info["hidden_dim"]
                input_dim = model_info["input_dim"]
                weights_path = model_info["weights_path"]

                # 创建模型实例
                model = model_class(input_dim, hidden_dim)

                # 加载权重
                if os.path.exists(weights_path):
                    model.load_state_dict(torch.load(weights_path))
                    model.eval()
                else:
                    logger.error(f"模型权重文件不存在: {weights_path}")
                    return False

                # 更新模型信息
                self.model = {
                    "model_class": model_class,
                    "hidden_dim": hidden_dim,
                    "model": model,
                    "optimizer": None,
                    "is_trained": model_info["is_trained"],
                }

                # 更新统计信息
                self.stats["original_dimensions"] = input_dim
                self.stats["current_dimensions"] = hidden_dim

            else:
                # 对于其他模型，直接加载
                with open(file_path, "rb") as f:
                    self.model = pickle.load(f)

                # 更新统计信息
                self.stats["original_dimensions"] = getattr(self.model, "n_features_in_", 0)
                self.stats["current_dimensions"] = self.target_dimensions

            logger.info(f"已加载降维模型: {file_path}")
            return True

        except Exception as e:
            logger.error(f"加载模型失败: {e}")
            return False

    def get_stats(self) -> Dict[str, Any]:
        """
        获取性能统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()

        # 添加额外计算的指标
        if stats["transformed_vectors"] > 0 and stats["total_transform_time"] > 0:
            stats["avg_transform_time"] = (
                stats["total_transform_time"] / stats["transformed_vectors"]
            )
            stats["vectors_per_second"] = (
                stats["transformed_vectors"] / stats["total_transform_time"]
            )
        else:
            stats["avg_transform_time"] = 0
            stats["vectors_per_second"] = 0

        # 添加降维率
        if stats["original_dimensions"] > 0:
            stats["dimension_reduction_ratio"] = (
                stats["current_dimensions"] / stats["original_dimensions"]
            )
        else:
            stats["dimension_reduction_ratio"] = 1.0

        return stats


def reduce_vector_dimensions(
    vectors: np.ndarray,
    target_dimensions: int,
    method: DimensionReductionMethod = DimensionReductionMethod.PCA,
) -> np.ndarray:
    """
    简便的向量降维函数

    Args:
        vectors: 向量数组 [n_samples, n_features]
        target_dimensions: 目标维度
        method: 降维方法

    Returns:
        降维后的向量数组 [n_samples, target_dimensions]
    """
    # 初始化降维器
    reducer = DimensionReducer(method=method, target_dimensions=target_dimensions)

    # 训练并转换
    return reducer.fit_transform(vectors)
