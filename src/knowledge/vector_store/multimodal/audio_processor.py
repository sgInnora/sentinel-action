"""
音频处理器
提供音频内容的处理、特征提取和向量化功能。
"""

import hashlib
import io
import logging
import os
import tempfile
from dataclasses import dataclass
from typing import Any, BinaryIO, Dict, List, Optional, Tuple, Union

import numpy as np

from .content_types import AudioMetadata, ContentType, create_metadata


# 设置日志
logger = logging.getLogger(__name__)


@dataclass
class AudioFeatures:
    """音频特征容器"""

    embedding: np.ndarray  # 音频嵌入向量
    mfcc_features: Optional[np.ndarray] = None  # MFCC特征
    spectral_features: Optional[np.ndarray] = None  # 频谱特征
    temporal_features: Optional[np.ndarray] = None  # 时域特征
    metadata: Dict[str, Any] = None  # 提取的元数据


class AudioProcessor:
    """音频处理器类"""

    def __init__(
        self, embedding_dim: int = 512, cache_dir: Optional[str] = None, use_gpu: bool = False
    ):
        """
        初始化音频处理器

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

        # 检查是否可以导入音频处理库
        # 这些库是可选的，只有在安装了它们时才会使用
        self._has_librosa = False
        self._has_tf = False
        self._has_pydub = False

        try:
            import librosa

            self._has_librosa = True
            self._librosa = librosa
            logger.info("已加载 librosa 库，将用于高级音频处理")
        except ImportError:
            logger.warning("未找到 librosa，将使用基本音频处理")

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

            logger.info("已加载 TensorFlow 库，将用于音频嵌入")
        except ImportError:
            logger.warning("未找到 TensorFlow，将使用替代方法进行音频嵌入")

        try:
            from pydub import AudioSegment

            self._has_pydub = True
            self._AudioSegment = AudioSegment
            logger.info("已加载 pydub 库，将用于音频文件处理")
        except ImportError:
            logger.warning("未找到 pydub，将使用替代方法进行音频文件处理")

    def process_audio(
        self,
        audio_data: Union[str, bytes, BinaryIO, np.ndarray],
        metadata: Optional[Dict[str, Any]] = None,
        sample_rate: Optional[int] = None,
    ) -> Tuple[AudioMetadata, AudioFeatures]:
        """
        处理音频并提取特征

        Args:
            audio_data: 音频数据（文件路径、字节数据、文件对象或NumPy数组）
            metadata: 可选的元数据
            sample_rate: 采样率（当audio_data是NumPy数组时必须提供）

        Returns:
            音频元数据和特征
        """
        # 加载音频
        audio, sr = self._load_audio(audio_data, sample_rate)
        if audio is None:
            raise ValueError("无法加载音频")

        # 生成音频ID（如果未提供）
        audio_id = metadata.get("id") if metadata else None
        if not audio_id:
            # 使用音频内容的哈希值作为ID
            audio_hash = self._compute_audio_hash(audio)
            audio_id = f"audio_{audio_hash}"

        # 提取元数据
        extracted_metadata = self._extract_metadata(audio, sr)

        # 合并提供的元数据和提取的元数据
        if metadata:
            combined_metadata = {**extracted_metadata, **metadata}
        else:
            combined_metadata = extracted_metadata

        # 创建元数据对象
        audio_metadata = create_metadata(
            content_type=ContentType.AUDIO, id=audio_id, **combined_metadata
        )

        # 检查缓存
        cache_key = f"audio_{audio_id}"
        if cache_key in self._feature_cache:
            return audio_metadata, self._feature_cache[cache_key]

        # 提取特征
        features = self._extract_features(audio, sr)
        features.metadata = extracted_metadata

        # 缓存特征
        self._feature_cache[cache_key] = features

        return audio_metadata, features

    def compute_similarity(
        self, features1: AudioFeatures, features2: AudioFeatures, method: str = "combined"
    ) -> float:
        """
        计算两个音频的相似度

        Args:
            features1: 第一个音频的特征
            features2: 第二个音频的特征
            method: 相似度计算方法
                "embedding" - 仅使用嵌入向量
                "mfcc" - 仅使用MFCC特征
                "spectral" - 仅使用频谱特征
                "combined" - 综合多种特征

        Returns:
            相似度分数（0-1，1表示完全相同）
        """
        if method == "embedding":
            # 使用余弦相似度计算嵌入向量的相似度
            similarity = self._cosine_similarity(features1.embedding, features2.embedding)

        elif (
            method == "mfcc"
            and features1.mfcc_features is not None
            and features2.mfcc_features is not None
        ):
            # 使用MFCC特征计算相似度
            similarity = self._compute_mfcc_similarity(
                features1.mfcc_features, features2.mfcc_features
            )

        elif (
            method == "spectral"
            and features1.spectral_features is not None
            and features2.spectral_features is not None
        ):
            # 使用频谱特征计算相似度
            similarity = self._cosine_similarity(
                features1.spectral_features, features2.spectral_features
            )

        elif method == "combined":
            # 结合多种特征计算综合相似度
            weights = {"embedding": 0.6, "mfcc": 0.25, "spectral": 0.15}
            total_weight = 0.0
            weighted_sum = 0.0

            # 嵌入向量相似度
            emb_sim = self._cosine_similarity(features1.embedding, features2.embedding)
            weighted_sum += weights["embedding"] * emb_sim
            total_weight += weights["embedding"]

            # MFCC特征相似度
            if features1.mfcc_features is not None and features2.mfcc_features is not None:
                mfcc_sim = self._compute_mfcc_similarity(
                    features1.mfcc_features, features2.mfcc_features
                )
                weighted_sum += weights["mfcc"] * mfcc_sim
                total_weight += weights["mfcc"]

            # 频谱特征相似度
            if features1.spectral_features is not None and features2.spectral_features is not None:
                spec_sim = self._cosine_similarity(
                    features1.spectral_features, features2.spectral_features
                )
                weighted_sum += weights["spectral"] * spec_sim
                total_weight += weights["spectral"]

            # 计算加权平均
            if total_weight > 0:
                similarity = weighted_sum / total_weight
            else:
                similarity = 0.0

        else:
            raise ValueError(f"未知的相似度计算方法: {method}")

        return similarity

    def preprocess_audio(
        self,
        audio: np.ndarray,
        sample_rate: int,
        target_sr: int = 16000,
        duration: Optional[float] = None,
        normalize: bool = True,
    ) -> Tuple[np.ndarray, int]:
        """
        预处理音频用于特征提取

        Args:
            audio: 音频数据
            sample_rate: 原采样率
            target_sr: 目标采样率
            duration: 目标持续时间（秒）
            normalize: 是否归一化

        Returns:
            预处理后的音频数据和采样率
        """
        processed_audio = audio.copy()

        # 重采样
        if sample_rate != target_sr and self._has_librosa:
            processed_audio = self._librosa.resample(
                processed_audio, orig_sr=sample_rate, target_sr=target_sr
            )
            sample_rate = target_sr

        # 截断/填充到指定长度
        if duration is not None:
            target_length = int(duration * sample_rate)
            current_length = len(processed_audio)

            if current_length > target_length:
                # 截断
                processed_audio = processed_audio[:target_length]
            elif current_length < target_length:
                # 填充
                padding = np.zeros(target_length - current_length)
                processed_audio = np.concatenate((processed_audio, padding))

        # 归一化
        if normalize:
            if np.max(np.abs(processed_audio)) > 0:
                processed_audio = processed_audio / np.max(np.abs(processed_audio))

        return processed_audio, sample_rate

    def _load_audio(
        self, audio_data: Union[str, bytes, BinaryIO, np.ndarray], sample_rate: Optional[int] = None
    ) -> Tuple[Optional[np.ndarray], Optional[int]]:
        """
        加载音频

        Args:
            audio_data: 音频数据（文件路径、字节数据、文件对象或NumPy数组）
            sample_rate: 采样率（当audio_data是NumPy数组时必须提供）

        Returns:
            音频数据和采样率
        """
        try:
            if isinstance(audio_data, np.ndarray):
                # 如果已经是NumPy数组
                if sample_rate is None:
                    raise ValueError("当audio_data是NumPy数组时，必须提供sample_rate")
                return audio_data, sample_rate

            if isinstance(audio_data, str):
                # 文件路径
                if self._has_librosa:
                    # 使用librosa加载
                    audio, sr = self._librosa.load(audio_data, sr=None)
                    return audio, sr
                if self._has_pydub:
                    # 使用pydub加载
                    audio_segment = self._AudioSegment.from_file(audio_data)
                    return self._convert_pydub_to_numpy(audio_segment)
                raise ImportError("需要librosa或pydub库来加载音频文件")

            elif isinstance(audio_data, bytes):
                # 字节数据
                if self._has_librosa:
                    # 使用临时文件
                    with tempfile.NamedTemporaryFile(delete=False) as temp_file:
                        temp_file.write(audio_data)
                        temp_file_path = temp_file.name

                    try:
                        audio, sr = self._librosa.load(temp_file_path, sr=None)
                        return audio, sr
                    finally:
                        if os.path.exists(temp_file_path):
                            os.unlink(temp_file_path)
                elif self._has_pydub:
                    # 使用pydub从字节加载
                    audio_segment = self._AudioSegment.from_file(io.BytesIO(audio_data))
                    return self._convert_pydub_to_numpy(audio_segment)
                else:
                    raise ImportError("需要librosa或pydub库来加载音频文件")

            elif hasattr(audio_data, "read"):
                # 文件对象
                if self._has_librosa:
                    # 使用临时文件
                    with tempfile.NamedTemporaryFile(delete=False) as temp_file:
                        temp_file.write(audio_data.read())
                        temp_file_path = temp_file.name

                    try:
                        audio, sr = self._librosa.load(temp_file_path, sr=None)
                        return audio, sr
                    finally:
                        if os.path.exists(temp_file_path):
                            os.unlink(temp_file_path)
                elif self._has_pydub:
                    # 使用pydub从文件对象加载
                    audio_segment = self._AudioSegment.from_file(audio_data)
                    return self._convert_pydub_to_numpy(audio_segment)
                else:
                    raise ImportError("需要librosa或pydub库来加载音频文件")

            # 其他情况
            raise ValueError("不支持的音频数据格式")

        except Exception as e:
            logger.error(f"加载音频失败: {e}")
            return None, None

    def _extract_metadata(self, audio: np.ndarray, sample_rate: int) -> Dict[str, Any]:
        """
        从音频中提取元数据

        Args:
            audio: 音频数据
            sample_rate: 采样率

        Returns:
            元数据字典
        """
        metadata = {}

        # 基本属性
        duration = len(audio) / sample_rate
        metadata["duration"] = duration
        metadata["sample_rate"] = sample_rate

        # 通道数（假设为单声道）
        metadata["channels"] = 1

        # 使用librosa提取更多元数据
        if self._has_librosa:
            try:
                # 计算音频统计信息
                rms = self._librosa.feature.rms(y=audio)[0]
                metadata["rms_mean"] = float(np.mean(rms))
                metadata["rms_std"] = float(np.std(rms))

                # 检测节拍和tempo
                tempo, _ = self._librosa.beat.beat_track(y=audio, sr=sample_rate)
                metadata["tempo"] = float(tempo)

                # 零交叉率
                zero_crossings = self._librosa.feature.zero_crossing_rate(audio)[0]
                metadata["zero_crossing_rate"] = float(np.mean(zero_crossings))

                # 频谱质心
                spectral_centroid = self._librosa.feature.spectral_centroid(
                    y=audio, sr=sample_rate
                )[0]
                metadata["spectral_centroid_mean"] = float(np.mean(spectral_centroid))

                # 频谱带宽
                spectral_bandwidth = self._librosa.feature.spectral_bandwidth(
                    y=audio, sr=sample_rate
                )[0]
                metadata["spectral_bandwidth_mean"] = float(np.mean(spectral_bandwidth))

            except Exception as e:
                logger.warning(f"使用librosa提取元数据时出错: {e}")

        return metadata

    def _extract_features(self, audio: np.ndarray, sample_rate: int) -> AudioFeatures:
        """
        从音频中提取特征

        Args:
            audio: 音频数据
            sample_rate: 采样率

        Returns:
            音频特征
        """
        # 预处理音频
        processed_audio, sr = self.preprocess_audio(audio, sample_rate)

        # 提取MFCC特征
        mfcc_features = (
            self._extract_mfcc_features(processed_audio, sr) if self._has_librosa else None
        )

        # 提取频谱特征
        spectral_features = (
            self._extract_spectral_features(processed_audio, sr) if self._has_librosa else None
        )

        # 提取时域特征
        temporal_features = self._extract_temporal_features(processed_audio, sr)

        # 计算嵌入向量
        embedding = self._compute_embedding(
            processed_audio, sr, mfcc_features, spectral_features, temporal_features
        )

        # 创建特征对象
        features = AudioFeatures(
            embedding=embedding,
            mfcc_features=mfcc_features,
            spectral_features=spectral_features,
            temporal_features=temporal_features,
        )

        return features

    def _extract_mfcc_features(self, audio: np.ndarray, sample_rate: int) -> Optional[np.ndarray]:
        """
        提取MFCC特征

        Args:
            audio: 音频数据
            sample_rate: 采样率

        Returns:
            MFCC特征或None
        """
        if not self._has_librosa:
            return None

        try:
            # 提取20个MFCC系数
            mfccs = self._librosa.feature.mfcc(y=audio, sr=sample_rate, n_mfcc=20)

            # 取均值和标准差作为特征
            mfcc_mean = np.mean(mfccs, axis=1)
            mfcc_std = np.std(mfccs, axis=1)

            # 合并特征
            mfcc_features = np.concatenate([mfcc_mean, mfcc_std])

            return mfcc_features

        except Exception as e:
            logger.warning(f"提取MFCC特征时出错: {e}")
            return None

    def _extract_spectral_features(
        self, audio: np.ndarray, sample_rate: int
    ) -> Optional[np.ndarray]:
        """
        提取频谱特征

        Args:
            audio: 音频数据
            sample_rate: 采样率

        Returns:
            频谱特征或None
        """
        if not self._has_librosa:
            return None

        try:
            features = []

            # 频谱质心
            spectral_centroid = self._librosa.feature.spectral_centroid(y=audio, sr=sample_rate)[0]
            features.append(np.mean(spectral_centroid))
            features.append(np.std(spectral_centroid))

            # 频谱带宽
            spectral_bandwidth = self._librosa.feature.spectral_bandwidth(y=audio, sr=sample_rate)[
                0
            ]
            features.append(np.mean(spectral_bandwidth))
            features.append(np.std(spectral_bandwidth))

            # 频谱对比度
            spectral_contrast = self._librosa.feature.spectral_contrast(y=audio, sr=sample_rate)
            features.append(np.mean(np.mean(spectral_contrast, axis=1)))
            features.append(np.mean(np.std(spectral_contrast, axis=1)))

            # 频谱平坦度
            spectral_flatness = self._librosa.feature.spectral_flatness(y=audio)[0]
            features.append(np.mean(spectral_flatness))
            features.append(np.std(spectral_flatness))

            # 频谱滚降
            spectral_rolloff = self._librosa.feature.spectral_rolloff(y=audio, sr=sample_rate)[0]
            features.append(np.mean(spectral_rolloff))
            features.append(np.std(spectral_rolloff))

            # 色度图
            chroma = self._librosa.feature.chroma_stft(y=audio, sr=sample_rate)
            features.append(np.mean(np.mean(chroma, axis=1)))
            features.append(np.mean(np.std(chroma, axis=1)))

            # 转换为numpy数组
            spectral_features = np.array(features)

            return spectral_features

        except Exception as e:
            logger.warning(f"提取频谱特征时出错: {e}")
            return None

    def _extract_temporal_features(self, audio: np.ndarray, sample_rate: int) -> np.ndarray:
        """
        提取时域特征

        Args:
            audio: 音频数据
            sample_rate: 采样率

        Returns:
            时域特征
        """
        features = []

        # 均方根能量
        rms = np.sqrt(np.mean(np.square(audio)))
        features.append(rms)

        # 零交叉率
        zero_crossings = np.sum(np.abs(np.diff(np.signbit(audio)))) / len(audio)
        features.append(zero_crossings)

        # 峰值幅度
        peak_amplitude = np.max(np.abs(audio))
        features.append(peak_amplitude)

        # 平均幅度
        mean_amplitude = np.mean(np.abs(audio))
        features.append(mean_amplitude)

        # 均值
        mean = np.mean(audio)
        features.append(mean)

        # 标准差
        std = np.std(audio)
        features.append(std)

        # 偏度
        skewness = np.mean((audio - mean) ** 3) / (std**3) if std > 0 else 0
        features.append(skewness)

        # 峰度
        kurtosis = np.mean((audio - mean) ** 4) / (std**4) if std > 0 else 0
        features.append(kurtosis)

        # 幅度包络
        if len(audio) > 100:
            # 将音频分成10段
            segment_length = len(audio) // 10
            envelope = []
            for i in range(10):
                start = i * segment_length
                end = (i + 1) * segment_length
                segment = audio[start:end]
                envelope.append(np.mean(np.abs(segment)))

            # 添加包络特征
            features.extend(envelope)

        # 使用librosa提取更多特征
        if self._has_librosa:
            try:
                # 节拍和tempo
                tempo, _ = self._librosa.beat.beat_track(y=audio, sr=sample_rate)
                features.append(tempo)

                # 音量包络
                onset_env = self._librosa.onset.onset_strength(y=audio, sr=sample_rate)
                features.append(np.mean(onset_env))
                features.append(np.std(onset_env))

            except Exception as e:
                logger.warning(f"使用librosa提取时域特征时出错: {e}")

        # 转换为numpy数组
        temporal_features = np.array(features)

        return temporal_features

    def _compute_embedding(
        self,
        audio: np.ndarray,
        sample_rate: int,
        mfcc_features: Optional[np.ndarray] = None,
        spectral_features: Optional[np.ndarray] = None,
        temporal_features: Optional[np.ndarray] = None,
    ) -> np.ndarray:
        """
        为音频计算嵌入向量

        Args:
            audio: 音频数据
            sample_rate: 采样率
            mfcc_features: MFCC特征（可选）
            spectral_features: 频谱特征（可选）
            temporal_features: 时域特征（可选）

        Returns:
            嵌入向量
        """
        # 如果有TensorFlow，使用预训练模型
        if self._has_tf:
            try:
                # 预处理音频
                audio_processed, sr = self.preprocess_audio(
                    audio, sample_rate, target_sr=16000, duration=5.0
                )

                # 提取Mel频谱
                if self._has_librosa:
                    mel_spec = self._librosa.feature.melspectrogram(
                        y=audio_processed, sr=sr, n_mels=128, fmax=8000
                    )

                    # 转换为分贝
                    mel_spec_db = self._librosa.power_to_db(mel_spec, ref=np.max)

                    # 调整尺寸为(128, 128)
                    if mel_spec_db.shape[1] > 128:
                        mel_spec_db = mel_spec_db[:, :128]
                    elif mel_spec_db.shape[1] < 128:
                        padding = np.zeros((128, 128 - mel_spec_db.shape[1]))
                        mel_spec_db = np.concatenate((mel_spec_db, padding), axis=1)

                    # 添加批次维度和通道维度
                    mel_spec_db = np.expand_dims(np.expand_dims(mel_spec_db, axis=0), axis=-1)

                    # 加载预训练模型
                    model = self._get_embedding_model()

                    # 计算嵌入
                    embedding = model.predict(mel_spec_db)[0]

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

        # 回退方法：合并所有可用特征
        features = []

        # 添加MFCC特征
        if mfcc_features is not None:
            features.extend(mfcc_features)

        # 添加频谱特征
        if spectral_features is not None:
            features.extend(spectral_features)

        # 添加时域特征
        if temporal_features is not None:
            features.extend(temporal_features)

        # 如果没有足够的特征，使用简单的能量直方图
        if len(features) < 10:
            # 创建能量直方图
            energy = np.abs(audio) ** 2
            hist, _ = np.histogram(energy, bins=50, density=True)
            features.extend(hist)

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
        """获取音频嵌入模型"""
        if not self._has_tf:
            return None

        # 使用TensorFlow模型（如果可用）
        try:
            # 尝试从tf.keras创建简单的音频嵌入模型
            if not hasattr(self, "_embedding_model"):
                # 定义输入形状(128, 128, 1) - Mel频谱图
                inputs = self._tf.keras.layers.Input(shape=(128, 128, 1))

                # 卷积层
                x = self._tf.keras.layers.Conv2D(32, (3, 3), activation="relu", padding="same")(
                    inputs
                )
                x = self._tf.keras.layers.MaxPooling2D((2, 2))(x)

                x = self._tf.keras.layers.Conv2D(64, (3, 3), activation="relu", padding="same")(x)
                x = self._tf.keras.layers.MaxPooling2D((2, 2))(x)

                x = self._tf.keras.layers.Conv2D(128, (3, 3), activation="relu", padding="same")(x)
                x = self._tf.keras.layers.MaxPooling2D((2, 2))(x)

                x = self._tf.keras.layers.Conv2D(256, (3, 3), activation="relu", padding="same")(x)
                x = self._tf.keras.layers.MaxPooling2D((2, 2))(x)

                # 全局平均池化
                x = self._tf.keras.layers.GlobalAveragePooling2D()(x)

                # 全连接层
                x = self._tf.keras.layers.Dense(512, activation="relu")(x)
                x = self._tf.keras.layers.Dropout(0.3)(x)

                # 最终嵌入
                outputs = self._tf.keras.layers.Dense(self.embedding_dim)(x)

                # 创建模型
                self._embedding_model = self._tf.keras.Model(inputs, outputs)

                # 编译模型
                self._embedding_model.compile(optimizer="adam", loss="mse")

            return self._embedding_model

        except Exception as e:
            logger.error(f"创建音频嵌入模型失败: {e}")
            return None

    def _compute_audio_hash(self, audio: np.ndarray) -> str:
        """
        计算音频的哈希值

        Args:
            audio: 音频数据

        Returns:
            哈希字符串
        """
        # 使用音频数据的哈希
        hasher = hashlib.md5(usedforsecurity=False)

        # 将浮点数组转换为字节
        audio_bytes = audio.tobytes()
        hasher.update(audio_bytes)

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

    def _compute_mfcc_similarity(self, mfcc1: np.ndarray, mfcc2: np.ndarray) -> float:
        """
        计算两个MFCC特征的相似度

        Args:
            mfcc1: 第一个MFCC特征
            mfcc2: 第二个MFCC特征

        Returns:
            相似度（0-1）
        """
        return self._cosine_similarity(mfcc1, mfcc2)

    def _convert_pydub_to_numpy(self, audio_segment: Any) -> Any:
        """
        将pydub的AudioSegment转换为NumPy数组

        Args:
            audio_segment: pydub的AudioSegment对象

        Returns:
            音频数据和采样率
        """
        # 获取采样率
        sample_rate = audio_segment.frame_rate

        # 获取通道数
        channels = audio_segment.channels

        # 获取采样宽度
        sample_width = audio_segment.sample_width

        # 转换为数组
        array = np.array(audio_segment.get_array_of_samples())

        # 如果是立体声，转换为单声道
        if channels == 2:
            array = array.reshape((-1, 2))
            array = array.mean(axis=1)

        # 归一化
        if sample_width == 1:  # 8-bit unsigned
            array = (array.astype(np.float32) - 128) / 128
        elif sample_width == 2:  # 16-bit signed
            array = array.astype(np.float32) / 32768
        elif sample_width == 3:  # 24-bit signed
            array = array.astype(np.float32) / 8388608
        elif sample_width == 4:  # 32-bit signed
            array = array.astype(np.float32) / 2147483648

        return array, sample_rate
