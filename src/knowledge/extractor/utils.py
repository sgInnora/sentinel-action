"""
知识提取工具函数
-------------

提供知识提取的辅助工具和实用函数。
"""

import json
import logging
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple, Union

from .chunker import ChunkingStrategy
from .enhanced_extractor import EnhancedKnowledgeExtractor, EnhancedKnowledgeItem
from .knowledge_extractor import KnowledgeExtractor, KnowledgeItem


# 配置日志
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def extract_from_file(
    extractor: Union[KnowledgeExtractor, EnhancedKnowledgeExtractor],
    file_path: str,
    source: Optional[str] = None,
    category: Optional[str] = None,
    tags: Optional[List[str]] = None,
    chunking: Optional[ChunkingStrategy] = None,
    encoding: str = "utf-8",
) -> List[Union[KnowledgeItem, EnhancedKnowledgeItem]]:
    """
    从文件中提取知识

    Args:
        extractor: 知识提取器
        file_path: 文件路径
        source: 知识来源 (默认为文件名)
        category: 知识类别 (默认根据文件类型推断)
        tags: 标签列表
        chunking: 分块策略
        encoding: 文件编码

    Returns:
        知识条目列表
    """
    try:
        # 检查文件是否存在
        if not os.path.exists(file_path):
            raise FileNotFoundError(f"文件不存在: {file_path}")

        # 确定来源
        if source is None:
            source = os.path.basename(file_path)

        # 提取文件扩展名
        file_ext = os.path.splitext(file_path)[1].lower()

        # 根据文件类型确定分类
        if category is None:
            if file_ext in [".py", ".js", ".java", ".c", ".cpp", ".go", ".rs"]:
                category = "code"
            elif file_ext in [".txt", ".md", ".rst", ".tex"]:
                category = "document"
            elif file_ext in [".json", ".xml", ".yaml", ".yml", ".csv"]:
                category = "data"
            elif file_ext in [".log", ".out"]:
                category = "log"
            else:
                category = "general"

        # 根据文件类型自动生成标签
        auto_tags = []
        if file_ext:
            auto_tags.append(f"file:{file_ext[1:]}")  # 移除前导点号

        # 合并用户标签和自动标签
        combined_tags = list(set((tags or []) + auto_tags))

        # 读取文件内容
        with open(file_path, encoding=encoding) as f:
            text = f.read()

        # 提取知识
        metadata = {
            "file_path": file_path,
            "file_size": os.path.getsize(file_path),
            "file_type": file_ext[1:] if file_ext else "",
        }

        # 使用适当的提取器
        if isinstance(extractor, EnhancedKnowledgeExtractor):
            items = extractor.extract_from_text(
                text=text,
                source=source,
                category=category,
                metadata=metadata,
                chunking=chunking,
                tags=combined_tags,
                extract_entities=True,
                extract_context=True,
            )
        else:
            items = extractor.extract_from_text(
                text=text,
                source=source,
                category=category,
                metadata=metadata,
                chunking=chunking,
                tags=combined_tags,
            )

        logger.info(f"从文件 {file_path} 提取了 {len(items)} 个知识条目")
        return items

    except Exception as e:
        logger.error(f"从文件提取知识失败: {e!s}")
        return []


def extract_from_directory(
    extractor: Union[KnowledgeExtractor, EnhancedKnowledgeExtractor],
    dir_path: str,
    recursive: bool = True,
    file_extensions: Optional[List[str]] = None,
    source_prefix: str = "",
    category_map: Optional[Dict[str, str]] = None,
    exclude_dirs: Optional[List[str]] = None,
    max_files: Optional[int] = None,
    add_to_kb: bool = True,
) -> Dict[str, Any]:
    """
    从目录中提取知识

    Args:
        extractor: 知识提取器
        dir_path: 目录路径
        recursive: 是否递归处理子目录
        file_extensions: 要处理的文件扩展名 (如 ['.py', '.txt'])
        source_prefix: 来源前缀
        category_map: 扩展名到类别的映射 (如 {'.py': 'code'})
        exclude_dirs: 要排除的目录名
        max_files: 最大处理文件数
        add_to_kb: 是否添加到知识库

    Returns:
        结果统计字典
    """
    try:
        # 检查目录是否存在
        if not os.path.isdir(dir_path):
            raise NotADirectoryError(f"目录不存在: {dir_path}")

        # 初始化统计
        stats = {
            "total_files": 0,
            "processed_files": 0,
            "extracted_items": 0,
            "added_to_kb": 0,
            "errors": 0,
            "file_types": {},
        }

        # 设置默认文件扩展名
        if file_extensions is None:
            file_extensions = [
                ".py",
                ".js",
                ".java",
                ".c",
                ".cpp",
                ".txt",
                ".md",
                ".json",
                ".yaml",
                ".xml",
            ]

        # 设置排除目录
        if exclude_dirs is None:
            exclude_dirs = ["node_modules", "venv", ".git", "__pycache__", ".vscode"]

        # 设置默认类别映射
        if category_map is None:
            category_map = {
                ".py": "python_code",
                ".js": "javascript_code",
                ".java": "java_code",
                ".c": "c_code",
                ".cpp": "cpp_code",
                ".go": "go_code",
                ".rs": "rust_code",
                ".txt": "text",
                ".md": "markdown",
                ".rst": "restructured_text",
                ".json": "json_data",
                ".yaml": "yaml_data",
                ".yml": "yaml_data",
                ".xml": "xml_data",
                ".csv": "csv_data",
                ".log": "log_data",
            }

        # 收集要处理的文件
        files_to_process = []

        for root, dirs, files in os.walk(dir_path):
            # 排除指定目录
            dirs[:] = [d for d in dirs if d not in exclude_dirs]

            for file in files:
                file_path = os.path.join(root, file)
                file_ext = os.path.splitext(file)[1].lower()

                # 只处理指定扩展名的文件
                if file_ext in file_extensions:
                    files_to_process.append(file_path)

                    # 更新统计
                    stats["total_files"] += 1
                    stats["file_types"][file_ext] = stats["file_types"].get(file_ext, 0) + 1

            # 如果不递归，只处理顶层目录
            if not recursive:
                break

            # 如果达到最大文件数，停止收集
            if max_files and len(files_to_process) >= max_files:
                files_to_process = files_to_process[:max_files]
                break

        # 处理文件
        for file_path in files_to_process:
            try:
                rel_path = os.path.relpath(file_path, dir_path)
                file_ext = os.path.splitext(file_path)[1].lower()

                # 确定来源
                source = f"{source_prefix}{rel_path}" if source_prefix else rel_path

                # 确定类别
                category = category_map.get(file_ext, "general")

                # 提取知识
                items = extract_from_file(
                    extractor=extractor, file_path=file_path, source=source, category=category
                )

                stats["processed_files"] += 1
                stats["extracted_items"] += len(items)

                # 添加到知识库
                if add_to_kb and items:
                    if isinstance(extractor, EnhancedKnowledgeExtractor):
                        item_ids = extractor.add_to_knowledge_base(items)
                    else:
                        item_ids = extractor.add_to_knowledge_base(items)

                    stats["added_to_kb"] += len(item_ids)

            except Exception as e:
                logger.error(f"处理文件 {file_path} 时出错: {e!s}")
                stats["errors"] += 1

        logger.info(
            f"从目录 {dir_path} 中处理了 {stats['processed_files']} 个文件，提取了 {stats['extracted_items']} 个知识条目"
        )
        return stats

    except Exception as e:
        logger.error(f"从目录提取知识失败: {e!s}")
        return {"error": str(e)}


def compare_extractors(
    text: str,
    basic_extractor: KnowledgeExtractor,
    enhanced_extractor: EnhancedKnowledgeExtractor,
    source: str = "comparison_test",
    category: str = "test",
) -> Dict[str, Any]:
    """
    比较基本提取器和增强提取器的性能

    Args:
        text: 要处理的文本
        basic_extractor: 基本知识提取器
        enhanced_extractor: 增强知识提取器
        source: 知识来源
        category: 知识类别

    Returns:
        比较结果字典
    """
    # 重置统计信息
    basic_extractor.stats = {"extracted_items": 0, "total_chunks": 0, "processing_time": 0.0}

    enhanced_extractor.stats = {"extracted_items": 0, "total_chunks": 0, "processing_time": 0.0}

    enhanced_extractor.enhanced_stats = {
        "extracted_entities": 0,
        "duplicates_avoided": 0,
        "low_quality_filtered": 0,
    }

    # 使用基本提取器
    basic_start = time.time()
    basic_items = basic_extractor.extract_from_text(text=text, source=source, category=category)
    basic_time = time.time() - basic_start

    # 使用增强提取器
    enhanced_start = time.time()
    enhanced_items = enhanced_extractor.extract_from_text(
        text=text,
        source=source,
        category=category,
        extract_entities=True,
        extract_context=True,
        calculate_relatedness=True,
        remove_duplicates=True,
    )
    enhanced_time = time.time() - enhanced_start

    # 获取统计信息
    basic_stats = basic_extractor.get_stats()
    enhanced_stats = enhanced_extractor.get_enhanced_stats()

    # 计算覆盖率变化
    basic_chunk_count = basic_stats["total_chunks"]
    basic_item_count = len(basic_items)
    enhanced_item_count = len(enhanced_items)

    coverage_change = (
        (enhanced_item_count / basic_chunk_count) - (basic_item_count / basic_chunk_count)
    ) * 100

    # 收集实体统计
    entity_types = {}
    total_entities = 0

    for item in enhanced_items:
        for entity in item.entities:
            entity_types[entity.type] = entity_types.get(entity.type, 0) + 1
            total_entities += 1

    # 计算内容重复率
    basic_contents = set(item.content for item in basic_items)
    basic_dup_rate = 1.0 - (len(basic_contents) / len(basic_items)) if basic_items else 0

    enhanced_contents = set(item.content for item in enhanced_items)
    enhanced_dup_rate = (
        1.0 - (len(enhanced_contents) / len(enhanced_items)) if enhanced_items else 0
    )

    # 构建比较结果
    return {
        "basic": {
            "item_count": basic_item_count,
            "chunk_count": basic_chunk_count,
            "processing_time": basic_time,
            "duplication_rate": basic_dup_rate,
            "stats": basic_stats,
        },
        "enhanced": {
            "item_count": enhanced_item_count,
            "chunk_count": enhanced_stats["total_chunks"],
            "processing_time": enhanced_time,
            "entity_count": total_entities,
            "entity_types": entity_types,
            "duplication_rate": enhanced_dup_rate,
            "filtered_low_quality": enhanced_stats["low_quality_filtered"],
            "duplicates_avoided": enhanced_stats["duplicates_avoided"],
            "stats": enhanced_stats,
        },
        "comparison": {
            "item_count_diff": enhanced_item_count - basic_item_count,
            "item_count_diff_percent": (
                ((enhanced_item_count / basic_item_count) - 1) * 100
                if basic_item_count
                else float("inf")
            ),
            "coverage_change_percent": coverage_change,
            "processing_time_ratio": enhanced_time / basic_time if basic_time > 0 else float("inf"),
            "duplication_improvement": basic_dup_rate - enhanced_dup_rate,
        },
    }
