"""
知识图谱构建模块
提供从二进制分析结果构建知识图谱的功能
"""

import hashlib
import json
import logging
import os
import re
import uuid
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from .entity_model import Entity, EntityType, Relationship, RelationshipType
from .graph_store import KnowledgeGraphStore


logger = logging.getLogger(__name__)


class KnowledgeGraphBuilder:
    """知识图谱构建器，负责从二进制分析数据构建知识图谱"""

    def __init__(self, graph_store: KnowledgeGraphStore) -> None:
        """
        初始化知识图谱构建器

        Args:
            graph_store: 知识图谱存储
        """
        self.graph_store = graph_store
        self.entity_cache = {}  # 缓存已创建的实体ID
        logger.info("初始化知识图谱构建器")

    def build_from_binary_analysis(
        self,
        binary_metadata: Dict[str, Any],
        analysis_results: Dict[str, Any],
        clear_existing: bool = False,
    ) -> Dict[str, int]:
        """
        从二进制分析结果构建知识图谱

        Args:
            binary_metadata: 二进制文件元数据
            analysis_results: 分析结果
            clear_existing: 是否清除现有数据

        Returns:
            构建统计信息
        """
        if clear_existing:
            self.graph_store.clear()
            self.entity_cache = {}

        # 统计信息
        stats = {
            "entities_created": 0,
            "relationships_created": 0,
            "binary_files": 0,
            "functions": 0,
            "sections": 0,
            "strings": 0,
            "imports": 0,
            "vulnerabilities": 0,
        }

        # 1. 创建二进制文件实体
        binary_id = self._create_binary_entity(binary_metadata, stats)

        # 2. 处理各类分析结果
        if "sections" in analysis_results:
            self._process_sections(binary_id, analysis_results["sections"], stats)

        if "functions" in analysis_results:
            self._process_functions(binary_id, analysis_results["functions"], stats)

        if "strings" in analysis_results:
            self._process_strings(binary_id, analysis_results["strings"], stats)

        if "imports" in analysis_results:
            self._process_imports(binary_id, analysis_results["imports"], stats)

        if "vulnerabilities" in analysis_results:
            self._process_vulnerabilities(binary_id, analysis_results["vulnerabilities"], stats)

        if "libraries" in analysis_results:
            self._process_libraries(binary_id, analysis_results["libraries"], stats)

        if "api_calls" in analysis_results:
            self._process_api_calls(binary_id, analysis_results["api_calls"], stats)

        if "xrefs" in analysis_results:
            self._process_cross_references(binary_id, analysis_results["xrefs"], stats)

        # 3. 创建额外的关系
        self._create_additional_relationships(analysis_results, stats)

        logger.info(f"知识图谱构建完成: {stats}")
        return stats

    def _create_binary_entity(self, metadata: Dict[str, Any], stats: Dict[str, int]) -> str:
        """
        创建二进制文件实体

        Args:
            metadata: 二进制元数据
            stats: 统计信息

        Returns:
            实体ID
        """
        # 检查必要的元数据
        file_name = metadata.get("file_name", "unknown_binary")
        file_path = metadata.get("file_path", "")
        file_type = metadata.get("file_type", "")

        # 计算实体缓存键（文件路径哈希）
        cache_key = f"binary:{hashlib.md5(file_path.encode('utf-8')).hexdigest()}"  # nosec B324

        # 检查缓存
        if cache_key in self.entity_cache:
            return self.entity_cache[cache_key]

        # 创建实体
        entity_id = self.graph_store.add_entity(
            name=file_name,
            entity_type=EntityType.BINARY_FILE,
            properties={
                "file_path": file_path,
                "file_type": file_type,
                "size": metadata.get("size", 0),
                "md5": metadata.get("md5", ""),
                "sha1": metadata.get("sha1", ""),
                "sha256": metadata.get("sha256", ""),
                "architecture": metadata.get("architecture", ""),
                "bits": metadata.get("bits", ""),
                "endianness": metadata.get("endianness", ""),
                "entry_point": metadata.get("entry_point", ""),
                "file_format": metadata.get("file_format", ""),
                "compiler": metadata.get("compiler", ""),
                "packer": metadata.get("packer", ""),
                "description": metadata.get("description", ""),
            },
        )

        # 更新缓存
        self.entity_cache[cache_key] = entity_id

        # 更新统计信息
        stats["binary_files"] += 1
        stats["entities_created"] += 1

        return entity_id

    def _process_sections(
        self, binary_id: str, sections: Dict[str, Any], stats: Dict[str, int]
    ) -> None:
        """
        处理文件节区信息

        Args:
            binary_id: 二进制文件实体ID
            sections: 节区信息
            stats: 统计信息
        """
        for section_name, section_info in sections.items():
            # 创建节区实体
            section_id = self.graph_store.add_entity(
                name=section_name,
                entity_type=EntityType.SECTION,
                properties={
                    "address": section_info.get("address", ""),
                    "size": section_info.get("size", 0),
                    "virtual_address": section_info.get("virtual_address", ""),
                    "virtual_size": section_info.get("virtual_size", 0),
                    "permissions": section_info.get("permissions", ""),
                    "entropy": section_info.get("entropy", 0.0),
                    "is_executable": section_info.get("is_executable", False),
                    "is_readable": section_info.get("is_readable", False),
                    "is_writable": section_info.get("is_writable", False),
                    "description": section_info.get("description", ""),
                },
            )

            # 创建关系（二进制文件包含节区）
            self.graph_store.add_relationship(
                source_id=binary_id,
                target_id=section_id,
                relationship_type=RelationshipType.CONTAINS,
                properties={
                    "relationship_type": "section",
                    "source_type": "binary_file",
                    "target_type": "section",
                },
            )

            # 将节区ID添加到缓存
            self.entity_cache[f"section:{binary_id}:{section_name}"] = section_id

            # 更新统计信息
            stats["sections"] += 1
            stats["entities_created"] += 1
            stats["relationships_created"] += 1

    def _process_functions(
        self, binary_id: str, functions: Dict[str, Any], stats: Dict[str, int]
    ) -> None:
        """
        处理函数信息

        Args:
            binary_id: 二进制文件实体ID
            functions: 函数信息
            stats: 统计信息
        """
        for func_name, func_info in functions.items():
            # 创建函数实体
            func_id = self.graph_store.add_entity(
                name=func_name,
                entity_type=EntityType.FUNCTION,
                properties={
                    "address": func_info.get("address", ""),
                    "size": func_info.get("size", 0),
                    "cyclomatic_complexity": func_info.get("complexity", 0),
                    "instruction_count": func_info.get("instruction_count", 0),
                    "is_imported": func_info.get("is_imported", False),
                    "is_exported": func_info.get("is_exported", False),
                    "is_library": func_info.get("is_library", False),
                    "signature": func_info.get("signature", ""),
                    "section_name": func_info.get("section", ""),
                    "description": func_info.get("description", ""),
                },
            )

            # 创建关系（二进制文件包含函数）
            self.graph_store.add_relationship(
                source_id=binary_id,
                target_id=func_id,
                relationship_type=RelationshipType.CONTAINS,
                properties={
                    "relationship_type": "function",
                    "source_type": "binary_file",
                    "target_type": "function",
                },
            )

            # 如果函数属于某个节区，创建关系
            section_name = func_info.get("section", "")
            if section_name:
                section_id = self.entity_cache.get(f"section:{binary_id}:{section_name}")
                if section_id:
                    self.graph_store.add_relationship(
                        source_id=section_id,
                        target_id=func_id,
                        relationship_type=RelationshipType.CONTAINS,
                        properties={
                            "relationship_type": "function_in_section",
                            "source_type": "section",
                            "target_type": "function",
                        },
                    )
                    stats["relationships_created"] += 1

            # 处理函数调用的其他函数
            if "calls" in func_info:
                for called_func in func_info["calls"]:
                    # 将调用缓存起来，等所有函数都创建好再处理
                    self.entity_cache[f"call:{func_id}:{called_func}"] = True

            # 处理使用的字符串
            if "strings" in func_info:
                for string_value in func_info["strings"]:
                    # 将引用缓存起来，等所有字符串都创建好再处理
                    self.entity_cache[
                        f"string_ref:{func_id}:{hashlib.md5(string_value.encode('utf-8')).hexdigest()}"
                    ] = string_value  # nosec B324

            # 将函数ID添加到缓存
            self.entity_cache[f"function:{binary_id}:{func_name}"] = func_id
            self.entity_cache[f"function:{binary_id}:{func_info.get('address', '')}"] = func_id

            # 更新统计信息
            stats["functions"] += 1
            stats["entities_created"] += 1
            stats["relationships_created"] += 1

    def _process_strings(self, binary_id: str, strings: List[str], stats: Dict[str, int]) -> None:
        """
        处理字符串信息

        Args:
            binary_id: 二进制文件实体ID
            strings: 字符串列表
            stats: 统计信息
        """
        # 先对字符串进行去重和预处理
        unique_strings = set()
        for string in strings:
            # 跳过空字符串或只有特殊字符的字符串
            if not string or len(string.strip()) < 3:
                continue

            # 适当截断过长的字符串用于命名
            display_string = string[:50] + "..." if len(string) > 50 else string
            unique_strings.add((display_string, string))

        # 处理每个唯一的字符串
        for display_string, full_string in unique_strings:
            # 创建字符串实体
            string_id = self.graph_store.add_entity(
                name=display_string,
                entity_type=EntityType.STRING,
                properties={
                    "value": full_string,
                    "length": len(full_string),
                    "is_ascii": all(ord(c) < 128 for c in full_string),
                    "is_path": "/" in full_string or "\\" in full_string,
                    "is_url": "http" in full_string.lower() or "www." in full_string.lower(),
                    "is_email": "@" in full_string and "." in full_string,
                },
            )

            # 创建关系（二进制文件包含字符串）
            self.graph_store.add_relationship(
                source_id=binary_id,
                target_id=string_id,
                relationship_type=RelationshipType.CONTAINS,
                properties={
                    "relationship_type": "string",
                    "source_type": "binary_file",
                    "target_type": "string",
                },
            )

            # 将字符串ID添加到缓存
            string_hash = hashlib.md5(full_string.encode("utf-8")).hexdigest()  # nosec B324
            self.entity_cache[f"string:{binary_id}:{string_hash}"] = string_id

            # 更新统计信息
            stats["strings"] += 1
            stats["entities_created"] += 1
            stats["relationships_created"] += 1

    def _process_imports(
        self, binary_id: str, imports: List[Dict[str, Any]], stats: Dict[str, int]
    ) -> None:
        """
        处理导入信息

        Args:
            binary_id: 二进制文件实体ID
            imports: 导入列表
            stats: 统计信息
        """
        for import_info in imports:
            # 检查导入信息格式
            if isinstance(import_info, str):
                import_name = import_info
                import_data = {}
            elif isinstance(import_info, dict):
                import_name = import_info.get("name", "")
                import_data = import_info
            else:
                continue

            if not import_name:
                continue

            # 创建API实体
            api_id = self.graph_store.add_entity(
                name=import_name,
                entity_type=EntityType.API,
                properties={
                    "address": import_data.get("address", ""),
                    "library": import_data.get("library", ""),
                    "ordinal": import_data.get("ordinal", 0),
                    "type": import_data.get("type", "function"),
                    "is_forwarded": import_data.get("is_forwarded", False),
                    "description": import_data.get("description", ""),
                },
            )

            # 创建关系（二进制文件导入API）
            self.graph_store.add_relationship(
                source_id=binary_id,
                target_id=api_id,
                relationship_type=RelationshipType.IMPORTS,
                properties={
                    "relationship_type": "api_import",
                    "source_type": "binary_file",
                    "target_type": "api",
                },
            )

            # 如果API属于某个库，创建或关联库实体
            library_name = import_data.get("library", "")
            if library_name:
                # 检查库是否已存在
                library_id = self.entity_cache.get(f"library:{library_name}")

                if not library_id:
                    # 创建库实体
                    library_id = self.graph_store.add_entity(
                        name=library_name,
                        entity_type=EntityType.LIBRARY,
                        properties={"description": f"Library containing {import_name}"},
                    )

                    # 缓存库ID
                    self.entity_cache[f"library:{library_name}"] = library_id
                    stats["entities_created"] += 1

                # 创建关系（库定义API）
                self.graph_store.add_relationship(
                    source_id=library_id,
                    target_id=api_id,
                    relationship_type=RelationshipType.DEFINED_IN,
                    properties={
                        "relationship_type": "api_in_library",
                        "source_type": "api",
                        "target_type": "library",
                    },
                )

                # 创建关系（二进制文件依赖库）
                if not self.entity_cache.get(f"depends:{binary_id}:{library_id}"):
                    self.graph_store.add_relationship(
                        source_id=binary_id,
                        target_id=library_id,
                        relationship_type=RelationshipType.DEPENDS_ON,
                        properties={
                            "relationship_type": "library_dependency",
                            "source_type": "binary_file",
                            "target_type": "library",
                        },
                    )

                    # 缓存依赖关系
                    self.entity_cache[f"depends:{binary_id}:{library_id}"] = True
                    stats["relationships_created"] += 1

            # 将API ID添加到缓存
            self.entity_cache[f"api:{import_name}"] = api_id

            # 更新统计信息
            stats["imports"] += 1
            stats["entities_created"] += 1
            stats["relationships_created"] += 1

    def _process_vulnerabilities(
        self, binary_id: str, vulnerabilities: List[Dict[str, Any]], stats: Dict[str, int]
    ) -> None:
        """
        处理漏洞信息

        Args:
            binary_id: 二进制文件实体ID
            vulnerabilities: 漏洞列表
            stats: 统计信息
        """
        for vuln_info in vulnerabilities:
            vuln_name = vuln_info.get("name", "Unknown Vulnerability")
            vuln_type = vuln_info.get("type", "")

            # 创建漏洞实体
            vuln_id = self.graph_store.add_entity(
                name=vuln_name,
                entity_type=EntityType.VULNERABILITY,
                properties={
                    "type": vuln_type,
                    "cve_id": vuln_info.get("cve_id", ""),
                    "severity": vuln_info.get("severity", ""),
                    "description": vuln_info.get("description", ""),
                    "details": vuln_info.get("details", ""),
                    "mitigation": vuln_info.get("mitigation", ""),
                    "confidence": vuln_info.get("confidence", ""),
                },
            )

            # 创建关系（二进制文件存在漏洞）
            self.graph_store.add_relationship(
                source_id=binary_id,
                target_id=vuln_id,
                relationship_type=RelationshipType.HAS_VULNERABILITY,
                properties={
                    "relationship_type": "vulnerability",
                    "source_type": "binary_file",
                    "target_type": "vulnerability",
                },
            )

            # 如果漏洞与特定函数相关，创建关系
            if "function" in vuln_info:
                func_name = vuln_info["function"]
                func_id = self.entity_cache.get(f"function:{binary_id}:{func_name}")

                if func_id:
                    self.graph_store.add_relationship(
                        source_id=func_id,
                        target_id=vuln_id,
                        relationship_type=RelationshipType.HAS_VULNERABILITY,
                        properties={
                            "relationship_type": "function_vulnerability",
                            "source_type": "function",
                            "target_type": "vulnerability",
                        },
                    )
                    stats["relationships_created"] += 1

            # 将漏洞ID添加到缓存
            self.entity_cache[f"vulnerability:{vuln_name}"] = vuln_id

            # 更新统计信息
            stats["vulnerabilities"] += 1
            stats["entities_created"] += 1
            stats["relationships_created"] += 1

    def _process_libraries(
        self, binary_id: str, libraries: List[Dict[str, Any]], stats: Dict[str, int]
    ) -> None:
        """
        处理库信息

        Args:
            binary_id: 二进制文件实体ID
            libraries: 库列表
            stats: 统计信息
        """
        for lib_info in libraries:
            # 检查库信息格式
            if isinstance(lib_info, str):
                lib_name = lib_info
                lib_data = {}
            elif isinstance(lib_info, dict):
                lib_name = lib_info.get("name", "")
                lib_data = lib_info
            else:
                continue

            if not lib_name:
                continue

            # 检查库是否已存在
            library_id = self.entity_cache.get(f"library:{lib_name}")

            if not library_id:
                # 创建库实体
                library_id = self.graph_store.add_entity(
                    name=lib_name,
                    entity_type=EntityType.LIBRARY,
                    properties={
                        "version": lib_data.get("version", ""),
                        "path": lib_data.get("path", ""),
                        "description": lib_data.get("description", ""),
                    },
                )

                # 缓存库ID
                self.entity_cache[f"library:{lib_name}"] = library_id
                stats["entities_created"] += 1

            # 创建关系（二进制文件依赖库）
            if not self.entity_cache.get(f"depends:{binary_id}:{library_id}"):
                self.graph_store.add_relationship(
                    source_id=binary_id,
                    target_id=library_id,
                    relationship_type=RelationshipType.DEPENDS_ON,
                    properties={
                        "relationship_type": "library_dependency",
                        "source_type": "binary_file",
                        "target_type": "library",
                    },
                )

                # 缓存依赖关系
                self.entity_cache[f"depends:{binary_id}:{library_id}"] = True
                stats["relationships_created"] += 1

    def _process_api_calls(
        self, binary_id: str, api_calls: Dict[str, List[str]], stats: Dict[str, int]
    ) -> None:
        """
        处理API调用信息

        Args:
            binary_id: 二进制文件实体ID
            api_calls: API调用信息
            stats: 统计信息
        """
        for func_name, apis in api_calls.items():
            # 获取函数ID
            func_id = self.entity_cache.get(f"function:{binary_id}:{func_name}")
            if not func_id:
                continue

            # 处理每个API调用
            for api_name in apis:
                # 获取API ID
                api_id = self.entity_cache.get(f"api:{api_name}")

                if not api_id:
                    # 如果API不存在，创建它
                    api_id = self.graph_store.add_entity(
                        name=api_name,
                        entity_type=EntityType.API,
                        properties={"description": f"API called by {func_name}"},
                    )

                    # 缓存API ID
                    self.entity_cache[f"api:{api_name}"] = api_id
                    stats["entities_created"] += 1

                # 创建关系（函数调用API）
                self.graph_store.add_relationship(
                    source_id=func_id,
                    target_id=api_id,
                    relationship_type=RelationshipType.CALLS,
                    properties={
                        "relationship_type": "api_call",
                        "source_type": "function",
                        "target_type": "api",
                    },
                )

                stats["relationships_created"] += 1

    def _process_cross_references(
        self, binary_id: str, xrefs: Dict[str, List[str]], stats: Dict[str, int]
    ) -> None:
        """
        处理交叉引用信息

        Args:
            binary_id: 二进制文件实体ID
            xrefs: 交叉引用信息
            stats: 统计信息
        """
        for source_addr, target_addrs in xrefs.items():
            # 尝试找到源地址对应的函数
            source_func_id = None
            for key, value in self.entity_cache.items():
                if key.startswith(f"function:{binary_id}:") and source_addr in key:
                    source_func_id = value
                    break

            if not source_func_id:
                continue

            # 处理每个目标地址
            for target_addr in target_addrs:
                # 尝试找到目标地址对应的函数
                target_func_id = None
                for key, value in self.entity_cache.items():
                    if key.startswith(f"function:{binary_id}:") and target_addr in key:
                        target_func_id = value
                        break

                if not target_func_id:
                    continue

                # 创建关系（函数调用函数）
                self.graph_store.add_relationship(
                    source_id=source_func_id,
                    target_id=target_func_id,
                    relationship_type=RelationshipType.CALLS,
                    properties={
                        "relationship_type": "function_call",
                        "source_type": "function",
                        "target_type": "function",
                        "source_address": source_addr,
                        "target_address": target_addr,
                    },
                )

                stats["relationships_created"] += 1

    def _create_additional_relationships(
        self, analysis_results: Dict[str, Any], stats: Dict[str, int]
    ) -> None:
        """
        创建额外的关系，特别是之前缓存的调用关系

        Args:
            analysis_results: 分析结果
            stats: 统计信息
        """
        # 处理函数调用关系
        call_refs = [
            (k, v) for k, v in self.entity_cache.items() if k.startswith("call:") and v is True
        ]
        for key, _ in call_refs:
            parts = key.split(":", 2)
            if len(parts) != 3:
                continue

            source_func_id = parts[1]
            target_func_name = parts[2]

            # 查找目标函数ID
            target_func_id = None
            for entity_key, entity_id in self.entity_cache.items():
                if entity_key.endswith(f":{target_func_name}") and "function:" in entity_key:
                    target_func_id = entity_id
                    break

            if target_func_id and source_func_id != target_func_id:
                # 创建关系（函数调用函数）
                self.graph_store.add_relationship(
                    source_id=source_func_id,
                    target_id=target_func_id,
                    relationship_type=RelationshipType.CALLS,
                    properties={
                        "relationship_type": "function_call",
                        "source_type": "function",
                        "target_type": "function",
                    },
                )

                stats["relationships_created"] += 1

        # 处理字符串引用关系
        string_refs = [(k, v) for k, v in self.entity_cache.items() if k.startswith("string_ref:")]
        for key, string_value in string_refs:
            parts = key.split(":", 2)
            if len(parts) != 3:
                continue

            func_id = parts[1]
            string_hash = parts[2]

            # 查找字符串ID
            for entity_key, entity_id in self.entity_cache.items():
                if entity_key.endswith(f":{string_hash}") and "string:" in entity_key:
                    # 创建关系（函数引用字符串）
                    self.graph_store.add_relationship(
                        source_id=func_id,
                        target_id=entity_id,
                        relationship_type=RelationshipType.REFERENCES,
                        properties={
                            "relationship_type": "string_reference",
                            "source_type": "function",
                            "target_type": "string",
                        },
                    )

                    stats["relationships_created"] += 1
                    break
