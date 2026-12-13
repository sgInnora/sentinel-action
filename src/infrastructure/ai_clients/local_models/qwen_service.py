#!/usr/bin/env python3
"""
本地Qwen模型部署服务
-----------------

提供本地Qwen模型的加载、推理和管理服务，减少对远程API的依赖，
提高性能并降低成本。支持模型量化、批处理和流式输出等功能。

设计原则:
1. 高性能: 通过模型优化和资源管理，提供高效的推理服务
2. 灵活性: 支持不同规模的模型和部署环境
3. 兼容性: 提供与远程API兼容的接口，便于集成
4. 可扩展: 支持后续添加更多模型和功能

作者: Claude
日期: 2025-05-20
"""

import gc
import json
import logging
import os
import re
import threading
import time
from collections.abc import AsyncIterator, Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple, Union


# 尝试导入需要的库
try:
    import torch
    import transformers
    from accelerate import infer_auto_device_map, init_empty_weights
    from huggingface_hub import snapshot_download
    from transformers import AutoModelForCausalLM, AutoTokenizer

    HAS_DEPENDENCIES = True
except ImportError:
    HAS_DEPENDENCIES = False
    logging.warning("未找到必要的依赖库。请安装: torch, transformers, accelerate, huggingface_hub")

# 配置日志
logger = logging.getLogger(__name__)


@dataclass
class QwenModelConfig:
    """Qwen模型配置"""

    model_name_or_path: str
    """模型名称或路径"""

    model_size: str = "7b"
    """模型大小"""

    device: str = "auto"
    """运行设备: auto, cpu, cuda, mps等"""

    dtype: str = "float16"
    """模型数据类型: float16, float32, bfloat16等"""

    load_in_8bit: bool = False
    """是否以8位精度加载"""

    load_in_4bit: bool = False
    """是否以4位精度加载"""

    use_flash_attention: bool = True
    """是否使用Flash Attention"""

    use_bettertransformer: bool = False
    """是否使用BetterTransformer"""

    max_memory_per_gpu: Optional[Dict[str, str]] = None
    """每个GPU的最大内存使用"""

    memory_efficient_loading: bool = True
    """是否使用内存高效的加载方式"""

    cache_dir: Optional[str] = None
    """模型缓存目录"""

    use_cache: bool = True
    """是否启用KV缓存"""

    trust_remote_code: bool = True
    """是否信任远程代码"""

    default_params: Dict[str, Any] = field(
        default_factory=lambda: {
            "max_new_tokens": 512,
            "temperature": 0.7,
            "top_p": 0.9,
            "repetition_penalty": 1.1,
            "do_sample": True,
        }
    )
    """默认生成参数"""

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "model_name_or_path": self.model_name_or_path,
            "model_size": self.model_size,
            "device": self.device,
            "dtype": self.dtype,
            "load_in_8bit": self.load_in_8bit,
            "load_in_4bit": self.load_in_4bit,
            "use_flash_attention": self.use_flash_attention,
            "use_bettertransformer": self.use_bettertransformer,
            "memory_efficient_loading": self.memory_efficient_loading,
            "use_cache": self.use_cache,
            "trust_remote_code": self.trust_remote_code,
            "default_params": self.default_params,
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "QwenModelConfig":
        """从字典创建配置"""
        return cls(**data)

    @classmethod
    def from_json(cls, json_file: str) -> "QwenModelConfig":
        """从JSON文件加载配置"""
        with open(json_file, encoding="utf-8") as f:
            data = json.load(f)
        return cls.from_dict(data)

    def save_to_json(self, json_file: str) -> None:
        """保存配置到JSON文件"""
        with open(json_file, "w", encoding="utf-8") as f:
            json.dump(self.to_dict(), f, indent=2, ensure_ascii=False)


class QwenService:
    """Qwen本地模型服务"""

    def __init__(self, config: Optional[QwenModelConfig] = None) -> None:
        """
        初始化Qwen服务

        Args:
            config: 模型配置
        """
        # 检查依赖
        if not HAS_DEPENDENCIES:
            raise ImportError(
                "缺少必要的依赖库。请安装: torch, transformers, accelerate, huggingface_hub"
            )

        # 设置配置
        self.config = config or QwenModelConfig(model_name_or_path="Qwen/Qwen-7B-Chat")

        # 模型和分词器
        self.model = None
        self.tokenizer = None

        # 加载状态
        self.is_loaded = False
        self.loading_lock = threading.RLock()
        self.error = None

        # 资源使用情况
        self.resource_usage = {"gpu_memory": 0, "cpu_memory": 0, "last_usage_time": 0}

        # 统计信息
        self.stats = {
            "total_requests": 0,
            "total_tokens_generated": 0,
            "total_tokens_input": 0,
            "avg_generation_time": 0.0,
            "start_time": time.time(),
        }

        logger.info(f"已创建Qwen服务实例，模型: {self.config.model_name_or_path}")

    def load(self, force_reload: bool = False) -> bool:
        """
        加载模型

        Args:
            force_reload: 是否强制重新加载

        Returns:
            是否成功加载
        """
        with self.loading_lock:
            # 如果已加载且不强制重新加载，直接返回
            if self.is_loaded and not force_reload:
                return True

            # 如果之前已加载，先释放资源
            if self.model is not None:
                self._unload_model()

            # 重置错误
            self.error = None

            try:
                loading_start_time = time.time()
                logger.info(f"开始加载模型: {self.config.model_name_or_path}")

                # 设置数据类型
                dtype_map = {
                    "float16": torch.float16,
                    "float32": torch.float32,
                    "bfloat16": torch.bfloat16 if hasattr(torch, "bfloat16") else torch.float16,
                }
                dtype = dtype_map.get(self.config.dtype, torch.float16)

                # 设置设备
                if self.config.device == "auto":
                    if torch.cuda.is_available():
                        device = "cuda"
                    elif hasattr(torch, "mps") and torch.mps.is_available():
                        device = "mps"
                    else:
                        device = "cpu"
                else:
                    device = self.config.device

                # 加载分词器
                logger.info("加载分词器...")
                self.tokenizer = AutoTokenizer.from_pretrained(
                    self.config.model_name_or_path,
                    trust_remote_code=self.config.trust_remote_code,
                    cache_dir=self.config.cache_dir,
                )

                # 设置模型加载参数
                model_kwargs = {
                    "trust_remote_code": self.config.trust_remote_code,
                    "cache_dir": self.config.cache_dir,
                    "use_cache": self.config.use_cache,
                }

                # 量化选项
                if self.config.load_in_8bit:
                    model_kwargs["load_in_8bit"] = True
                    model_kwargs["device_map"] = "auto"
                elif self.config.load_in_4bit:
                    model_kwargs["load_in_4bit"] = True
                    model_kwargs["device_map"] = "auto"
                else:
                    model_kwargs["torch_dtype"] = dtype

                    # 设置设备
                    if device == "cpu":
                        model_kwargs["device_map"] = None
                    elif self.config.memory_efficient_loading:
                        # 使用高效内存加载
                        model_kwargs["device_map"] = "auto"

                        # 设置每个GPU的最大内存
                        if self.config.max_memory_per_gpu:
                            model_kwargs["max_memory"] = self.config.max_memory_per_gpu
                    else:
                        model_kwargs["device_map"] = None

                # Flash Attention
                if self.config.use_flash_attention and hasattr(
                    transformers, "LlamaFlashAttention2"
                ):
                    model_kwargs["attn_implementation"] = "flash_attention_2"

                # 加载模型
                logger.info(
                    f"加载模型，设备: {device}, 数据类型: {self.config.dtype}, 参数: {model_kwargs}"
                )

                self.model = AutoModelForCausalLM.from_pretrained(
                    self.config.model_name_or_path, **model_kwargs
                )

                # 如果需要手动移动到设备
                if device != "cpu" and model_kwargs.get("device_map") is None:
                    self.model = self.model.to(device)

                # 应用BetterTransformer优化
                if self.config.use_bettertransformer and hasattr(transformers, "BetterTransformer"):
                    logger.info("应用BetterTransformer优化...")
                    self.model = transformers.BetterTransformer.transform(self.model)

                # 设置模型为评估模式
                self.model.eval()

                # 更新加载状态
                self.is_loaded = True
                loading_time = time.time() - loading_start_time

                # 更新资源使用情况
                self._update_resource_usage()

                logger.info(f"模型加载完成，耗时: {loading_time:.2f}秒")
                return True

            except Exception as e:
                self.error = e
                logger.error(f"模型加载失败: {e}", exc_info=True)
                return False

    def _unload_model(self) -> None:
        """卸载模型，释放资源"""
        logger.info("卸载模型，释放资源...")

        # 释放模型
        if hasattr(self.model, "cpu"):
            self.model.cpu()
        self.model = None
        self.tokenizer = None

        # 手动触发垃圾回收
        gc.collect()
        if torch.cuda.is_available():
            torch.cuda.empty_cache()

        # 更新状态
        self.is_loaded = False

        logger.info("模型资源已释放")

    def _update_resource_usage(self) -> None:
        """更新资源使用情况"""
        # 更新使用时间
        self.resource_usage["last_usage_time"] = time.time()

        # 计算CPU内存使用
        import psutil

        process = psutil.Process(os.getpid())
        self.resource_usage["cpu_memory"] = process.memory_info().rss / (1024 * 1024)  # MB

        # 计算GPU内存使用
        if torch.cuda.is_available() and self.model is not None:
            gpu_memory = 0
            for i in range(torch.cuda.device_count()):
                gpu_memory += torch.cuda.memory_allocated(i) / (1024 * 1024)  # MB
            self.resource_usage["gpu_memory"] = gpu_memory

    def _prepare_inputs(
        self, prompt: str, system_prompt: Optional[str] = None
    ) -> Dict[str, torch.Tensor]:
        """
        准备模型输入

        Args:
            prompt: 用户提示
            system_prompt: 系统提示

        Returns:
            模型输入
        """
        if not self.is_loaded:
            if not self.load():
                raise RuntimeError(f"模型加载失败: {self.error}")

        # 准备输入
        if system_prompt:
            # 判断模型类型，构建对应格式的提示
            if "qwen" in self.config.model_name_or_path.lower():
                # Qwen格式
                chat_prompt = f"<|im_start|>system\n{system_prompt}<|im_end|>\n<|im_start|>user\n{prompt}<|im_end|>\n<|im_start|>assistant\n"
            else:
                # 通用格式
                chat_prompt = f"System: {system_prompt}\nUser: {prompt}\nAssistant:"
        else:
            # 没有系统提示
            if "qwen" in self.config.model_name_or_path.lower():
                chat_prompt = f"<|im_start|>user\n{prompt}<|im_end|>\n<|im_start|>assistant\n"
            else:
                chat_prompt = f"User: {prompt}\nAssistant:"

        # 编码
        inputs = self.tokenizer(chat_prompt, return_tensors="pt")

        # 移动到正确的设备
        device = next(self.model.parameters()).device
        inputs = {k: v.to(device) for k, v in inputs.items()}

        # 更新统计信息
        self.stats["total_tokens_input"] += inputs["input_ids"].numel()

        return inputs

    def generate(self, prompt: str, system_prompt: Optional[str] = None, **kwargs: Any) -> str:
        """
        生成文本

        Args:
            prompt: 用户提示
            system_prompt: 系统提示
            **kwargs: 生成参数

        Returns:
            生成的文本
        """
        if not self.is_loaded:
            if not self.load():
                raise RuntimeError(f"模型加载失败: {self.error}")

        # 更新统计信息
        self.stats["total_requests"] += 1

        # 准备输入
        inputs = self._prepare_inputs(prompt, system_prompt)

        # 合并参数
        gen_kwargs = self.config.default_params.copy()
        gen_kwargs.update(kwargs)

        # 移除流式参数
        gen_kwargs.pop("stream", None)

        try:
            # 记录开始时间
            start_time = time.time()

            # 生成输出
            with torch.no_grad():
                output = self.model.generate(**inputs, **gen_kwargs)

            # 计算生成时间
            generation_time = time.time() - start_time

            # 解码输出
            response = self.tokenizer.decode(
                output[0][inputs["input_ids"].shape[1] :], skip_special_tokens=True
            )

            # 清理响应
            response = self._clean_response(response)

            # 更新统计信息
            tokens_generated = output.shape[1] - inputs["input_ids"].shape[1]
            self.stats["total_tokens_generated"] += tokens_generated

            # 更新平均生成时间
            alpha = 0.05  # 平滑因子
            self.stats["avg_generation_time"] = (1 - alpha) * self.stats[
                "avg_generation_time"
            ] + alpha * generation_time

            # 更新资源使用情况
            self._update_resource_usage()

            return response

        except Exception as e:
            logger.error(f"生成失败: {e}", exc_info=True)
            raise

    def generate_stream(
        self, prompt: str, system_prompt: Optional[str] = None, **kwargs: Any
    ) -> Iterator[str]:
        """
        流式生成文本

        Args:
            prompt: 用户提示
            system_prompt: 系统提示
            **kwargs: 生成参数

        Returns:
            生成的文本迭代器
        """
        if not self.is_loaded:
            if not self.load():
                raise RuntimeError(f"模型加载失败: {self.error}")

        # 更新统计信息
        self.stats["total_requests"] += 1

        # 准备输入
        inputs = self._prepare_inputs(prompt, system_prompt)

        # 合并参数
        gen_kwargs = self.config.default_params.copy()
        gen_kwargs.update(kwargs)

        # 强制流式参数
        gen_kwargs["stream"] = True

        try:
            # 记录开始时间
            start_time = time.time()
            tokens_generated = 0

            # 创建流式生成器
            streamer = transformers.TextIteratorStreamer(
                self.tokenizer, skip_special_tokens=True, skip_prompt=True
            )
            gen_kwargs["streamer"] = streamer

            # 在线程中运行生成
            thread = threading.Thread(target=self._generate_in_thread, args=(inputs, gen_kwargs))
            thread.start()

            # 流式输出
            generated_text = ""
            for new_text in streamer:
                generated_text += new_text
                tokens_generated += 1
                yield new_text

            # 等待线程完成
            thread.join()

            # 计算生成时间
            generation_time = time.time() - start_time

            # 更新统计信息
            self.stats["total_tokens_generated"] += tokens_generated

            # 更新平均生成时间
            alpha = 0.05  # 平滑因子
            self.stats["avg_generation_time"] = (1 - alpha) * self.stats[
                "avg_generation_time"
            ] + alpha * generation_time

            # 更新资源使用情况
            self._update_resource_usage()

        except Exception as e:
            logger.error(f"流式生成失败: {e}", exc_info=True)
            raise

    def _generate_in_thread(
        self, inputs: Dict[str, torch.Tensor], gen_kwargs: Dict[str, Any]
    ) -> None:
        """在线程中运行生成，用于流式输出"""
        try:
            with torch.no_grad():
                self.model.generate(**inputs, **gen_kwargs)
        except Exception as e:
            logger.error(f"线程中生成失败: {e}", exc_info=True)

    def _clean_response(self, text: str) -> str:
        """清理响应文本"""
        # 移除常见的特殊标记
        patterns = [
            r"<\|im_end\|>.*",
            r"<\|endoftext\|>.*",
        ]

        for pattern in patterns:
            text = re.sub(pattern, "", text)

        return text.strip()

    def generate_batch(
        self, prompts: List[str], system_prompt: Optional[str] = None, **kwargs: Any
    ) -> List[str]:
        """
        批量生成文本

        Args:
            prompts: 用户提示列表
            system_prompt: 系统提示
            **kwargs: 生成参数

        Returns:
            生成的文本列表
        """
        if not prompts:
            return []

        # 单个提示直接调用generate
        if len(prompts) == 1:
            return [self.generate(prompts[0], system_prompt, **kwargs)]

        # 批量处理
        results = []
        for prompt in prompts:
            results.append(self.generate(prompt, system_prompt, **kwargs))

        return results

    async def generate_async(
        self, prompt: str, system_prompt: Optional[str] = None, **kwargs: Any
    ) -> str:
        """
        异步生成文本

        Args:
            prompt: 用户提示
            system_prompt: 系统提示
            **kwargs: 生成参数

        Returns:
            生成的文本
        """
        import asyncio

        # 在线程池中运行同步函数
        return await asyncio.to_thread(
            self.generate, prompt=prompt, system_prompt=system_prompt, **kwargs
        )

    async def generate_stream_async(
        self, prompt: str, system_prompt: Optional[str] = None, **kwargs: Any
    ) -> AsyncIterator[str]:
        """
        异步流式生成文本

        Args:
            prompt: 用户提示
            system_prompt: 系统提示
            **kwargs: 生成参数

        Returns:
            异步生成的文本迭代器
        """
        import asyncio

        # 创建同步流式生成器
        stream_generator = self.generate_stream(
            prompt=prompt, system_prompt=system_prompt, **kwargs
        )

        # 转为异步迭代器
        for token in stream_generator:
            yield token
            await asyncio.sleep(0)  # 让出控制权给事件循环

    async def generate_batch_async(
        self, prompts: List[str], system_prompt: Optional[str] = None, **kwargs: Any
    ) -> List[str]:
        """
        异步批量生成文本

        Args:
            prompts: 用户提示列表
            system_prompt: 系统提示
            **kwargs: 生成参数

        Returns:
            生成的文本列表
        """
        import asyncio

        # 创建任务列表
        tasks = [self.generate_async(prompt, system_prompt, **kwargs) for prompt in prompts]

        # 并发执行
        return await asyncio.gather(*tasks)

    def get_model_info(self) -> Dict[str, Any]:
        """
        获取模型信息

        Returns:
            模型信息字典
        """
        result = {
            "model_name": self.config.model_name_or_path,
            "model_size": self.config.model_size,
            "is_loaded": self.is_loaded,
            "device": self.config.device,
            "dtype": self.config.dtype,
            "quantization": None,
        }

        # 量化信息
        if self.config.load_in_8bit:
            result["quantization"] = "int8"
        elif self.config.load_in_4bit:
            result["quantization"] = "int4"

        # 如果已加载，添加更多信息
        if self.is_loaded and self.model:
            param_count = sum(p.numel() for p in self.model.parameters())
            result["parameter_count"] = param_count

            if hasattr(self.model, "config"):
                result["model_config"] = {
                    k: v
                    for k, v in vars(self.model.config).items()
                    if not k.startswith("_") and isinstance(v, (str, int, float, bool))
                }

        return result

    def get_stats(self) -> Dict[str, Any]:
        """
        获取统计信息

        Returns:
            统计信息字典
        """
        stats = self.stats.copy()
        stats.update(
            {
                "uptime_seconds": time.time() - stats["start_time"],
                "resource_usage": self.resource_usage,
                "tokens_per_second": (
                    stats["total_tokens_generated"] / max(1.0, stats["avg_generation_time"])
                    if stats["avg_generation_time"] > 0
                    else 0
                ),
            }
        )
        return stats

    def __call__(self, prompt: str, system_prompt: Optional[str] = None, **kwargs: Any) -> str:
        """便捷调用方法"""
        return self.generate(prompt, system_prompt, **kwargs)


def create_qwen_model(
    model_name_or_path: str = "Qwen/Qwen-7B-Chat",
    model_size: str = "7b",
    device: str = "auto",
    dtype: str = "float16",
    load_in_8bit: bool = False,
) -> QwenService:
    """
    创建Qwen模型的便捷函数

    Args:
        model_name_or_path: 模型名称或路径
        model_size: 模型大小
        device: 设备
        dtype: 数据类型
        load_in_8bit: 是否以8位精度加载

    Returns:
        Qwen服务实例
    """
    config = QwenModelConfig(
        model_name_or_path=model_name_or_path,
        model_size=model_size,
        device=device,
        dtype=dtype,
        load_in_8bit=load_in_8bit,
    )

    service = QwenService(config)
    service.load()

    return service


# 使用示例
if __name__ == "__main__":
    import argparse

    # 解析命令行参数
    parser = argparse.ArgumentParser(description="Qwen本地模型服务")
    parser.add_argument("--model", type=str, default="Qwen/Qwen-7B-Chat", help="模型名称或路径")
    parser.add_argument("--size", type=str, default="7b", help="模型大小(1.8b, 7b, 14b, 72b)")
    parser.add_argument("--device", type=str, default="auto", help="设备(auto, cpu, cuda, mps)")
    parser.add_argument(
        "--dtype", type=str, default="float16", help="数据类型(float16, float32, bfloat16)"
    )
    parser.add_argument("--8bit", dest="eight_bit", action="store_true", help="使用8位量化")
    parser.add_argument("--4bit", dest="four_bit", action="store_true", help="使用4位量化")
    parser.add_argument(
        "--no-flash-attn", dest="no_flash_attn", action="store_true", help="禁用Flash Attention"
    )
    parser.add_argument("--prompt", type=str, default="你好，请介绍一下自己", help="测试提示")
    parser.add_argument("--stream", action="store_true", help="使用流式输出")

    args = parser.parse_args()

    # 创建配置
    config = QwenModelConfig(
        model_name_or_path=args.model,
        model_size=args.size,
        device=args.device,
        dtype=args.dtype,
        load_in_8bit=args.eight_bit,
        load_in_4bit=args.four_bit,
        use_flash_attention=not args.no_flash_attn,
    )

    # 创建服务
    service = QwenService(config)

    # 加载模型
    print(f"正在加载模型: {args.model}...")
    if not service.load():
        print(f"模型加载失败: {service.error}")
        exit(1)

    # 打印模型信息
    model_info = service.get_model_info()
    print("\n模型信息:")
    for key, value in model_info.items():
        print(f"  {key}: {value}")

    # 生成文本
    print(f"\n提示: {args.prompt}")
    print("\n生成文本:")

    if args.stream:
        # 流式生成
        for token in service.generate_stream(args.prompt):
            print(token, end="", flush=True)
        print("\n")
    else:
        # 一次性生成
        start_time = time.time()
        response = service.generate(args.prompt)
        generation_time = time.time() - start_time

        print(response)
        print(f"\n生成耗时: {generation_time:.2f}秒")

    # 打印统计信息
    stats = service.get_stats()
    print("\n统计信息:")
    print(f"  总请求数: {stats['total_requests']}")
    print(f"  总生成令牌数: {stats['total_tokens_generated']}")
    print(f"  总输入令牌数: {stats['total_tokens_input']}")
    print(f"  平均生成时间: {stats['avg_generation_time']:.2f}秒")
    print(f"  每秒令牌数: {stats['tokens_per_second']:.2f}")

    # 资源使用
    print("\n资源使用:")
    print(f"  GPU内存: {stats['resource_usage']['gpu_memory']:.2f} MB")
    print(f"  CPU内存: {stats['resource_usage']['cpu_memory']:.2f} MB")
