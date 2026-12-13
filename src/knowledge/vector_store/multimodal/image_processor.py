"""
图像处理器
提供图像内容的处理、特征提取和向量化功能。
"""

import base64
import hashlib
import io
import logging
import os
from dataclasses import dataclass
from typing import Any, BinaryIO, Dict, List, Optional, Tuple, Union

import numpy as np
from PIL import Image, ImageEnhance, ImageFilter, ImageOps, UnidentifiedImageError

from .content_types import ContentType, ImageMetadata, create_metadata


# 设置日志
logger = logging.getLogger(__name__)


@dataclass
class ImageFeatures:
    """图像特征容器"""

    embedding: np.ndarray  # 图像嵌入向量
    histogram: np.ndarray  # 颜色直方图
    dominant_colors: List[Tuple[int, ...]]  # 主要颜色列表
    edge_histogram: Optional[np.ndarray] = None  # 边缘直方图
    metadata: Dict[str, Any] = None  # 提取的元数据


class ImageProcessor:
    """图像处理器类"""

    def __init__(
        self, embedding_dim: int = 512, cache_dir: Optional[str] = None, use_gpu: bool = False
    ):
        """
        初始化图像处理器

        Args:
            embedding_dim: 嵌入向量维度
            cache_dir: 缓存目录（可选）
            use_gpu: 是否使用GPU加速（如果可用）
        """
        self.embedding_dim = embedding_dim
        self.cache_dir = cache_dir
        self.use_gpu = use_gpu

        # 创建缓存目录（如果不存在）
        if self.cache_dir and not os.path.exists(self.cache_dir):
            os.makedirs(self.cache_dir, exist_ok=True)

        # 特征缓存
        self._feature_cache = {}

        # 检查是否可以导入高级图像处理库
        # 这些库是可选的，只有在安装了它们时才会使用
        self._has_cv2 = False
        self._has_tf = False

        try:
            import cv2

            self._has_cv2 = True
            self._cv2 = cv2
            logger.info("已加载 OpenCV 库，将用于高级图像处理")
        except ImportError:
            logger.warning("未找到 OpenCV，将使用基本图像处理")

        try:
            import tensorflow as tf

            self._has_tf = True
            self._tf = tf

            # 配置TensorFlow
            if not use_gpu:
                tf.config.set_visible_devices([], "GPU")
                logger.info("已禁用 TensorFlow GPU 支持")
            else:
                # 检查GPU是否可用
                gpus = tf.config.list_physical_devices("GPU")
                if gpus:
                    logger.info(f"已启用 TensorFlow GPU 支持，发现 {len(gpus)} 个 GPU 设备")
                else:
                    logger.warning("未发现 GPU 设备，将使用 CPU")

            logger.info("已加载 TensorFlow 库，将用于图像嵌入")
        except ImportError:
            logger.warning("未找到 TensorFlow，将使用替代方法进行图像嵌入")

    def process_image(
        self,
        image_data: Union[str, bytes, BinaryIO, Image.Image],
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Tuple[ImageMetadata, ImageFeatures]:
        """
        处理图像并提取特征

        Args:
            image_data: 图像数据（文件路径、字节数据、文件对象或PIL图像）
            metadata: 可选的元数据

        Returns:
            图像元数据和特征
        """
        # 加载图像
        image = self._load_image(image_data)
        if image is None:
            raise ValueError("无法加载图像")

        # 生成图像ID（如果未提供）
        image_id = metadata.get("id") if metadata else None
        if not image_id:
            # 使用图像内容的哈希值作为ID
            image_hash = self._compute_image_hash(image)
            image_id = f"img_{image_hash}"

        # 提取元数据
        extracted_metadata = self._extract_metadata(image)

        # 合并提供的元数据和提取的元数据
        if metadata:
            combined_metadata = {**extracted_metadata, **metadata}
        else:
            combined_metadata = extracted_metadata

        # 创建元数据对象
        image_metadata = create_metadata(
            content_type=ContentType.IMAGE, id=image_id, **combined_metadata
        )

        # 检查缓存
        cache_key = f"img_{image_id}"
        if cache_key in self._feature_cache:
            return image_metadata, self._feature_cache[cache_key]

        # 提取特征
        features = self._extract_features(image)
        features.metadata = extracted_metadata

        # 缓存特征
        self._feature_cache[cache_key] = features

        return image_metadata, features

    def compute_similarity(
        self, features1: ImageFeatures, features2: ImageFeatures, method: str = "combined"
    ) -> float:
        """
        计算两个图像的相似度

        Args:
            features1: 第一个图像的特征
            features2: 第二个图像的特征
            method: 相似度计算方法
                "embedding" - 仅使用嵌入向量
                "histogram" - 仅使用颜色直方图
                "combined" - 综合多种特征

        Returns:
            相似度分数（0-1，1表示完全相同）
        """
        if method == "embedding":
            # 使用余弦相似度计算嵌入向量的相似度
            similarity = self._cosine_similarity(features1.embedding, features2.embedding)

        elif method == "histogram":
            # 使用直方图交集计算颜色相似度
            similarity = self._histogram_intersection(features1.histogram, features2.histogram)

        elif method == "combined":
            # 结合多种特征计算综合相似度
            embedding_sim = self._cosine_similarity(features1.embedding, features2.embedding)
            histogram_sim = self._histogram_intersection(features1.histogram, features2.histogram)

            # 如果有边缘直方图，也考虑边缘相似度
            if features1.edge_histogram is not None and features2.edge_histogram is not None:
                edge_sim = self._histogram_intersection(
                    features1.edge_histogram, features2.edge_histogram
                )
                similarity = 0.5 * embedding_sim + 0.3 * histogram_sim + 0.2 * edge_sim
            else:
                similarity = 0.7 * embedding_sim + 0.3 * histogram_sim

        else:
            raise ValueError(f"未知的相似度计算方法: {method}")

        return similarity

    def preprocess_image(
        self, image: Image.Image, target_size: Tuple[int, int] = (224, 224), normalize: bool = True
    ) -> np.ndarray:
        """
        预处理图像用于特征提取

        Args:
            image: PIL图像对象
            target_size: 目标尺寸（宽度，高度）
            normalize: 是否归一化像素值

        Returns:
            预处理后的图像数组
        """
        # 确保图像是RGB模式
        if image.mode != "RGB":
            image = image.convert("RGB")

        # 调整大小
        image = image.resize(target_size, Image.Resampling.LANCZOS)

        # 转换为NumPy数组
        img_array = np.array(image)

        # 如果使用OpenCV，尝试进行更多处理
        if self._has_cv2:
            # 转换为OpenCV格式（BGR）
            img_array = img_array[:, :, ::-1].copy()

            # 应用一些增强
            img_array = self._cv2.GaussianBlur(img_array, (3, 3), 0)
            img_array = self._cv2.bilateralFilter(img_array, 9, 75, 75)

            # 转换回RGB
            img_array = img_array[:, :, ::-1]

        # 归一化
        if normalize:
            img_array = img_array.astype(np.float32) / 255.0

        return img_array

    def _load_image(
        self, image_data: Union[str, bytes, BinaryIO, Image.Image]
    ) -> Optional[Image.Image]:
        """
        加载图像

        Args:
            image_data: 图像数据（文件路径、字节数据、文件对象或PIL图像）

        Returns:
            PIL图像对象或None
        """
        try:
            if isinstance(image_data, Image.Image):
                # 如果已经是PIL图像
                return image_data

            if isinstance(image_data, str):
                # 文件路径
                if os.path.exists(image_data):
                    return Image.open(image_data)
                # 也可能是Base64编码的图像
                if image_data.startswith(("data:image", "base64:")):
                    # 移除Base64前缀
                    if "base64," in image_data:
                        b64_data = image_data.split("base64,")[1]
                    else:
                        b64_data = image_data.replace("base64:", "")

                    # 解码Base64
                    img_bytes = base64.b64decode(b64_data)
                    return Image.open(io.BytesIO(img_bytes))

            elif isinstance(image_data, bytes):
                # 字节数据
                return Image.open(io.BytesIO(image_data))

            elif hasattr(image_data, "read"):
                # 文件对象
                return Image.open(image_data)

            # 其他情况
            raise ValueError("不支持的图像数据格式")

        except (OSError, UnidentifiedImageError, ValueError) as e:
            logger.error(f"加载图像失败: {e}")
            return None

    def _extract_metadata(self, image: Image.Image) -> Dict[str, Any]:
        """
        从图像中提取元数据

        Args:
            image: PIL图像对象

        Returns:
            元数据字典
        """
        metadata = {}

        # 基本属性
        metadata["width"] = image.width
        metadata["height"] = image.height
        metadata["format"] = image.format or "unknown"
        metadata["color_mode"] = image.mode

        # 尝试提取更多元数据
        try:
            exif_data = image.getexif()
            if exif_data:
                # EXIF标签
                exif = {}
                for tag_id, value in exif_data.items():
                    tag = self._get_exif_tag_name(tag_id)
                    if tag:
                        exif[tag] = str(value)

                if exif:
                    metadata["exif"] = exif

            # 尝试提取DPI信息
            if "dpi" in image.info:
                metadata["dpi"] = image.info["dpi"][0]

        except Exception as e:
            logger.warning(f"提取元数据时出错: {e}")

        # 如果可以使用OpenCV，尝试提取更多特征
        if self._has_cv2:
            try:
                # 转换为OpenCV格式
                img_array = np.array(image.convert("RGB"))
                img_array = img_array[:, :, ::-1].copy()  # RGB to BGR

                # 尝试检测脸部
                face_cascade = self._cv2.CascadeClassifier(
                    self._cv2.data.haarcascades + "haarcascade_frontalface_default.xml"
                )
                faces = face_cascade.detectMultiScale(img_array, 1.1, 4)

                if len(faces) > 0:
                    metadata["faces_detected"] = len(faces)
                    face_regions = []
                    for x, y, w, h in faces:
                        face_regions.append(
                            {"x": int(x), "y": int(y), "width": int(w), "height": int(h)}
                        )
                    metadata["face_regions"] = face_regions

            except Exception as e:
                logger.warning(f"OpenCV特征提取出错: {e}")

        return metadata

    def _extract_features(self, image: Image.Image) -> ImageFeatures:
        """
        从图像中提取特征

        Args:
            image: PIL图像对象

        Returns:
            图像特征
        """
        # 计算颜色直方图
        histogram = self._compute_color_histogram(image)

        # 提取主要颜色
        dominant_colors = self._extract_dominant_colors(image)

        # 计算边缘直方图（如果可用OpenCV）
        edge_histogram = None
        if self._has_cv2:
            edge_histogram = self._compute_edge_histogram(image)

        # 计算嵌入向量
        embedding = self._compute_embedding(image)

        # 创建特征对象
        features = ImageFeatures(
            embedding=embedding,
            histogram=histogram,
            dominant_colors=dominant_colors,
            edge_histogram=edge_histogram,
        )

        return features

    def _compute_color_histogram(self, image: Image.Image) -> np.ndarray:
        """
        计算图像的颜色直方图

        Args:
            image: PIL图像对象

        Returns:
            颜色直方图
        """
        # 确保图像是RGB模式
        if image.mode != "RGB":
            image = image.convert("RGB")

        # 调整大小以提高性能
        img_resized = image.resize((64, 64), Image.Resampling.LANCZOS)

        if self._has_cv2:
            # 使用OpenCV计算直方图
            img_array = np.array(img_resized)
            img_array = img_array[:, :, ::-1].copy()  # RGB to BGR

            hist = []
            for i in range(3):
                channel_hist = self._cv2.calcHist([img_array], [i], None, [16], [0, 256])
                channel_hist = channel_hist.flatten() / channel_hist.sum()
                hist.extend(channel_hist)

            return np.array(hist)
        # 使用PIL计算简单的直方图
        r, g, b = img_resized.split()
        r_hist = np.array(r.histogram()) / 64**2
        g_hist = np.array(g.histogram()) / 64**2
        b_hist = np.array(b.histogram()) / 64**2

        # 合并并重采样到64个bin
        combined_hist = np.concatenate((r_hist, g_hist, b_hist))

        # 重采样到16个bin每通道
        resampled = np.zeros(16 * 3)
        for i in range(3):
            for j in range(16):
                start = i * 256 + j * 16
                end = start + 16
                resampled[i * 16 + j] = combined_hist[start:end].sum()

        return resampled

    def _extract_dominant_colors(
        self, image: Image.Image, n_colors: int = 5
    ) -> List[Tuple[int, ...]]:
        """
        提取图像中的主要颜色

        Args:
            image: PIL图像对象
            n_colors: 要提取的颜色数量

        Returns:
            主要颜色列表
        """
        # 调整大小以提高性能
        img_resized = image.resize((64, 64), Image.Resampling.LANCZOS)

        if self._has_cv2:
            try:
                # 使用K-means聚类提取主要颜色
                img_array = np.array(img_resized)
                pixels = img_array.reshape(-1, 3)

                # 转换为浮点类型
                pixels = np.float32(pixels)

                # 定义终止条件
                criteria = (self._cv2.TERM_CRITERIA_EPS + self._cv2.TERM_CRITERIA_MAX_ITER, 10, 1.0)

                # 应用K-means
                _, labels, centers = self._cv2.kmeans(
                    pixels, n_colors, None, criteria, 10, self._cv2.KMEANS_RANDOM_CENTERS
                )

                # 将中心转换为整数色值
                centers = np.uint8(centers)

                # 获取标签计数以确定颜色的流行度
                unique_labels, counts = np.unique(labels, return_counts=True)

                # 将centers和counts组合并排序
                colors = [
                    (tuple(map(int, centers[label])), count)
                    for label, count in zip(unique_labels, counts)
                ]
                colors.sort(key=lambda x: x[1], reverse=True)

                # 仅保留颜色值
                dominant_colors = [color for color, _ in colors]

                return dominant_colors
            except Exception as e:
                logger.warning(f"使用K-means提取主要颜色失败: {e}")
                # 返回空的颜色列表
                return []
        else:
            # 简单方法：采样图像中的像素
            img_array = np.array(img_resized)
            pixels = img_array.reshape(-1, 3)

            # 对像素进行均匀采样
            sampled_indices = np.linspace(0, len(pixels) - 1, n_colors, dtype=int)
            dominant_colors = [tuple(map(int, pixels[i])) for i in sampled_indices]

            return dominant_colors

    def _compute_edge_histogram(self, image: Image.Image) -> np.ndarray:
        """
        计算图像的边缘直方图

        Args:
            image: PIL图像对象

        Returns:
            边缘直方图
        """
        if not self._has_cv2:
            return None

        try:
            # 调整大小
            img_resized = image.resize((64, 64), Image.Resampling.LANCZOS)

            # 转换为灰度图
            if img_resized.mode != "L":
                img_gray = img_resized.convert("L")
            else:
                img_gray = img_resized

            # 转换为NumPy数组
            img_array = np.array(img_gray)

            # 使用Canny边缘检测
            edges = self._cv2.Canny(img_array, 100, 200)

            # 计算边缘方向直方图
            # 首先计算梯度
            gradient_x = self._cv2.Sobel(img_array, self._cv2.CV_64F, 1, 0, ksize=3)
            gradient_y = self._cv2.Sobel(img_array, self._cv2.CV_64F, 0, 1, ksize=3)

            # 计算梯度方向
            gradient_magnitude = np.sqrt(gradient_x**2 + gradient_y**2)
            gradient_direction = np.arctan2(gradient_y, gradient_x) * 180 / np.pi

            # 创建方向直方图
            # 将角度范围(-180°, 180°)划分为8个bin
            hist, _ = np.histogram(gradient_direction[edges > 0], bins=8, range=(-180, 180))

            # 归一化
            if hist.sum() > 0:
                hist = hist / hist.sum()

            return hist

        except Exception as e:
            logger.warning(f"计算边缘直方图失败: {e}")
            return None

    def _compute_embedding(self, image: Image.Image) -> np.ndarray:
        """
        为图像计算嵌入向量

        Args:
            image: PIL图像对象

        Returns:
            嵌入向量
        """
        # 如果有TensorFlow，使用预训练模型
        if self._has_tf:
            try:
                # 预处理图像
                img_array = self.preprocess_image(image, target_size=(224, 224))
                img_array = np.expand_dims(img_array, axis=0)

                # 加载预训练模型
                model = self._get_embedding_model()

                # 计算嵌入
                embedding = model.predict(img_array)[0]

                # 确保维度正确
                if embedding.shape[0] != self.embedding_dim:
                    # 裁剪或填充
                    if embedding.shape[0] > self.embedding_dim:
                        embedding = embedding[: self.embedding_dim]
                    else:
                        padding = np.zeros(self.embedding_dim)
                        padding[: embedding.shape[0]] = embedding
                        embedding = padding

                return embedding

            except Exception as e:
                logger.warning(f"使用TensorFlow计算嵌入失败: {e}")

        # 回退方法：使用简单特征作为嵌入
        # 这种方法的质量远低于深度学习模型，但可以作为回退方案
        img_resized = image.resize((64, 64), Image.Resampling.LANCZOS)

        # 提取各种简单特征
        features = []

        # 1. 颜色直方图特征
        histogram = self._compute_color_histogram(image)
        features.extend(histogram)

        # 2. 图像统计特征
        img_array = np.array(img_resized.convert("RGB"))

        # 每个通道的均值和标准差
        for channel in range(3):
            channel_data = img_array[:, :, channel].flatten()
            features.append(channel_data.mean() / 255.0)
            features.append(channel_data.std() / 255.0)

        # 3. 图像纹理特征
        # 使用PIL的滤波器提取纹理
        img_blur = img_resized.filter(ImageFilter.BLUR)
        img_contour = img_resized.filter(ImageFilter.CONTOUR)
        img_detail = img_resized.filter(ImageFilter.DETAIL)
        img_enhance = img_resized.filter(ImageFilter.EDGE_ENHANCE)

        # 添加滤波后图像的简单统计量
        for filtered_img in [img_blur, img_contour, img_detail, img_enhance]:
            filtered_array = np.array(filtered_img.convert("RGB"))
            for channel in range(3):
                channel_data = filtered_array[:, :, channel].flatten()
                features.append(channel_data.mean() / 255.0)

        # 创建最终嵌入向量
        embedding = np.array(features)

        # 规范化维度
        if embedding.shape[0] != self.embedding_dim:
            embedding = self._resize_vector(embedding, self.embedding_dim)

        # 归一化
        norm = np.linalg.norm(embedding)
        if norm > 0:
            embedding = embedding / norm

        return embedding

    def _get_embedding_model(self) -> None:
        """获取图像嵌入模型"""
        if not self._has_tf:
            return None

        # 使用TensorFlow模型（如果可用）
        try:
            # 尝试从tf.keras.applications加载预训练模型
            if not hasattr(self, "_embedding_model"):
                # 使用MobileNetV2模型
                base_model = self._tf.keras.applications.MobileNetV2(
                    input_shape=(224, 224, 3), include_top=False, weights="imagenet"
                )

                # 创建嵌入模型
                global_average_layer = self._tf.keras.layers.GlobalAveragePooling2D()

                # 添加一个全连接层以适应所需的嵌入维度
                if self.embedding_dim != 1280:  # MobileNetV2默认特征维度
                    feature_layer = self._tf.keras.layers.Dense(self.embedding_dim)
                    self._embedding_model = self._tf.keras.Sequential(
                        [base_model, global_average_layer, feature_layer]
                    )
                else:
                    self._embedding_model = self._tf.keras.Sequential(
                        [base_model, global_average_layer]
                    )

                # 编译模型
                self._embedding_model.compile(optimizer="adam", loss="mse")

            return self._embedding_model

        except Exception as e:
            logger.error(f"加载TensorFlow嵌入模型失败: {e}")
            return None

    def _compute_image_hash(self, image: Image.Image) -> str:
        """
        计算图像的哈希值

        Args:
            image: PIL图像对象

        Returns:
            哈希字符串
        """
        # 调整大小以保持一致性
        img_resized = image.resize((64, 64), Image.Resampling.LANCZOS).convert("RGB")

        # 转换为字节
        img_bytes = io.BytesIO()
        img_resized.save(img_bytes, format="PNG")

        # 计算哈希
        hasher = hashlib.md5(usedforsecurity=False)
        hasher.update(img_bytes.getvalue())

        return hasher.hexdigest()

    def _resize_vector(self, vector: np.ndarray, target_dim: int) -> np.ndarray:
        """
        调整向量维度

        Args:
            vector: 输入向量
            target_dim: 目标维度

        Returns:
            调整后的向量
        """
        current_dim = vector.shape[0]

        if current_dim == target_dim:
            return vector

        if current_dim > target_dim:
            # 截断
            return vector[:target_dim]
        # 填充
        result = np.zeros(target_dim)
        result[:current_dim] = vector
        return result

    def _cosine_similarity(self, v1: np.ndarray, v2: np.ndarray) -> float:
        """
        计算两个向量的余弦相似度

        Args:
            v1: 第一个向量
            v2: 第二个向量

        Returns:
            余弦相似度（0-1）
        """
        # 确保维度相同
        if v1.shape != v2.shape:
            # 调整为相同的维度
            dim = min(v1.shape[0], v2.shape[0])
            v1 = v1[:dim]
            v2 = v2[:dim]

        norm1 = np.linalg.norm(v1)
        norm2 = np.linalg.norm(v2)

        if norm1 == 0 or norm2 == 0:
            return 0.0

        return np.dot(v1, v2) / (norm1 * norm2)

    def _histogram_intersection(self, h1: np.ndarray, h2: np.ndarray) -> float:
        """
        计算两个直方图的交集

        Args:
            h1: 第一个直方图
            h2: 第二个直方图

        Returns:
            直方图交集（0-1）
        """
        # 确保维度相同
        if h1.shape != h2.shape:
            # 调整为相同的维度
            dim = min(h1.shape[0], h2.shape[0])
            h1 = h1[:dim]
            h2 = h2[:dim]

        # 计算交集
        minima = np.minimum(h1, h2)
        intersection = np.sum(minima)

        # 归一化
        h1_sum = np.sum(h1)
        h2_sum = np.sum(h2)

        if h1_sum == 0 or h2_sum == 0:
            return 0.0

        return intersection / max(h1_sum, h2_sum)

    def _get_exif_tag_name(self, tag_id: int) -> Optional[str]:
        """
        获取EXIF标签名称

        Args:
            tag_id: EXIF标签ID

        Returns:
            标签名称或None
        """
        # EXIF标签名称映射
        # 这只是一些常见标签的子集
        exif_tags = {
            271: "Make",
            272: "Model",
            274: "Orientation",
            282: "XResolution",
            283: "YResolution",
            296: "ResolutionUnit",
            305: "Software",
            306: "DateTime",
            36867: "DateTimeOriginal",
            36868: "DateTimeDigitized",
            37377: "ShutterSpeedValue",
            37378: "ApertureValue",
            37380: "ExposureBiasValue",
            37381: "MaxApertureValue",
            37383: "MeteringMode",
            37384: "LightSource",
            37385: "Flash",
            37386: "FocalLength",
            37521: "SubsecTimeOriginal",
            41729: "SceneType",
            41985: "CustomRendered",
            41986: "ExposureMode",
            41987: "WhiteBalance",
            41990: "SceneCaptureType",
            41991: "GainControl",
            41992: "Contrast",
            41993: "Saturation",
            41994: "Sharpness",
        }

        return exif_tags.get(tag_id)
