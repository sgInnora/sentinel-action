#!/usr/bin/env python3
"""
学习系统初始化
----------

初始化学习系统，加载配置，导入初始样本。
"""

import argparse
import json
import logging
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict


# 添加项目根目录到路径
script_dir = os.path.dirname(os.path.abspath(__file__))
src_dir = os.path.dirname(os.path.dirname(script_dir))
sys.path.insert(0, os.path.dirname(src_dir))

# 导入学习系统组件
from src.infrastructure.ai_clients.learning.learning_manager import LearningManager, LearningMode
from src.infrastructure.ai_clients.learning.samples.sample_manager import SampleManager


# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(os.path.join("logs", "learning_init.log")),
    ],
)

logger = logging.getLogger("learning_init")


def load_config(config_path: str) -> Dict[str, Any]:
    """
    加载配置

    Args:
        config_path: 配置文件路径

    Returns:
        配置字典
    """
    try:
        with open(config_path, encoding="utf-8") as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"加载配置失败: {e}")
        return {}


def initialize_sample_manager(config: Dict[str, Any]) -> SampleManager:
    """
    初始化样本管理器

    Args:
        config: 配置

    Returns:
        样本管理器
    """
    # 获取配置
    sample_config = config.get("sample_management", {})
    learning_config = config.get("learning_system", {})

    # 创建样本管理器
    data_dir = learning_config.get("data_dir", "data/learning")
    samples_dir = os.path.join(data_dir, "samples")

    sm = SampleManager(
        samples_dir=samples_dir,
        max_samples_per_category=sample_config.get("max_samples_per_category", 100),
        enable_augmentation=sample_config.get("enable_augmentation", True),
    )

    # 导入初始样本
    initial_dir = sample_config.get("initial_samples_dir", "src/ai/learning/samples/initial")

    if os.path.exists(initial_dir):
        logger.info(f"导入初始样本: {initial_dir}")
        success, failed = sm.import_from_directory(initial_dir)
        logger.info(f"导入结果: 成功={success}, 失败={failed}")

    # 显示样本统计
    for category in sm.categories:
        samples = sm.list_samples(category)
        logger.info(f"类别 {category}: {len(samples)}个样本")

    return sm


def initialize_learning_manager(config: Dict[str, Any]) -> LearningManager:
    """
    初始化学习管理器

    Args:
        config: 配置

    Returns:
        学习管理器
    """
    # 获取配置
    learning_config = config.get("learning_system", {})
    tuning_config = config.get("model_tuning", {})
    claude_config = config.get("claude", {})

    # 设置学习模式
    mode_str = learning_config.get("mode", "hybrid").lower()
    if mode_str == "passive":
        mode = LearningMode.PASSIVE
    elif mode_str == "active":
        mode = LearningMode.ACTIVE
    else:
        mode = LearningMode.HYBRID

    # 创建学习管理器
    data_dir = learning_config.get("data_dir", "data/learning")
    model_dir = learning_config.get("model_base_dir", "models/ollama")

    # 确保目录存在
    os.makedirs(data_dir, exist_ok=True)
    os.makedirs(model_dir, exist_ok=True)

    # 获取 API 密钥
    claude_api_key = os.environ.get("ANTHROPIC_API_KEY")

    # 获取 Ollama 配置
    ollama_config = tuning_config.get("ollama", {})
    ollama_base_url = ollama_config.get("base_url", "http://localhost:11434")
    ollama_model = ollama_config.get("base_model", "qwen2.5-coder")

    # 创建管理器
    lm = LearningManager(
        data_dir=data_dir,
        model_base_dir=model_dir,
        claude_api_key=claude_api_key,
        ollama_base_url=ollama_base_url,
        ollama_model=ollama_model,
        learning_mode=mode,
        enable_model_tuning=tuning_config.get("enabled", True),
        tuning_interval_days=tuning_config.get("tuning_interval_days", 1.0),
    )

    # 获取并显示状态
    status = lm.get_learning_status()
    logger.info(f"学习模式: {status.get('mode')}")
    logger.info(f"模型微调: {'启用' if status.get('model_tuning_enabled') else '禁用'}")
    logger.info(f"上次微调时间: {time.ctime(status.get('last_tuning_time', 0))}")

    return lm


def perform_initial_tuning(lm: LearningManager, config: Dict[str, Any]) -> bool:
    """
    执行初始微调

    Args:
        lm: 学习管理器
        config: 配置

    Returns:
        是否成功
    """
    # 获取配置
    tuning_config = config.get("model_tuning", {})

    # 检查是否启用
    if not tuning_config.get("enabled", True):
        logger.info("模型微调已禁用，跳过初始微调")
        return False

    # 获取样本数量
    min_samples = tuning_config.get("min_samples_for_tuning", 3)

    # 执行微调
    logger.info(f"执行初始微调，使用 {min_samples} 个样本")
    success = lm.fine_tune_from_history(sample_count=min_samples)

    if success:
        logger.info("初始微调成功")
    else:
        logger.warning("初始微调失败")

    return success


def main() -> int:
    """主函数"""
    # 命令行参数
    parser = argparse.ArgumentParser(description="初始化学习系统")
    parser.add_argument(
        "--config", default="api_unified/core/learning/config.json", help="配置文件路径"
    )
    parser.add_argument("--skip-tuning", action="store_true", help="跳过初始微调")

    args = parser.parse_args()

    # 加载配置
    config = load_config(args.config)

    if not config:
        logger.error(f"无法加载配置文件: {args.config}")
        return 1

    # 检查是否启用
    learning_config = config.get("learning_system", {})
    if not learning_config.get("enabled", True):
        logger.info("学习系统已禁用，退出初始化")
        return 0

    # 初始化样本管理器
    sm = initialize_sample_manager(config)

    # 初始化学习管理器
    lm = initialize_learning_manager(config)

    # 执行初始微调
    if not args.skip_tuning:
        deployment_config = config.get("deployment", {})
        if deployment_config.get("auto_initialize", True):
            perform_initial_tuning(lm, config)
        else:
            logger.info("自动初始化已禁用，跳过初始微调")
    else:
        logger.info("已指定跳过初始微调")

    logger.info("学习系统初始化完成")
    return 0


if __name__ == "__main__":
    sys.exit(main())
