"""APK 核心分析输入 schema（共享）— 从 tools_core_apk.py 拆分（T6，Cycle 6）。"""

from __future__ import annotations


#!/usr/bin/env python3
"""
Core APK Analysis Tools (iter68 R2-01)\n=====================================\n\n9 tools: init_workspace, analyze_manifest, analyze_native_libs,\nanalyze_dex, detect_packer, decompile_apk, generate_apk_profile,\nscan_hardcoded_secrets, verify_apk_signature
"""

import hashlib
import json
import logging
import math
import os
import re
import shlex
import shutil
import stat
import struct
import subprocess
import tempfile
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)
from src.utils.safe_extract import safe_extract_member


logger = logging.getLogger(__name__)

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# _generic_packer_heuristics 在重构中迁出到 tools_packer_detection.py;
# 此处 re-export 维持 facade 兼容 (外部/测试仍可从 tools_core_apk 导入)
# scan_hardcoded_secrets 原生于 tools_apk_signature; 此处 re-export 维持 facade 兼容
# (外部/E2E 测试从 tools_core_apk 导入, 同 _generic_packer_heuristics 模式)。无循环依赖。
from .tools_apk_signature import scan_hardcoded_secrets  # noqa: F401
from .tools_packer_detection import (
    _generic_packer_heuristics,  # noqa: F401
    _summarize_native_analysis,  # native lib 分析 summary; line ~1216 调用, 缺此 import 致 NameError
)
from .tools_shared import SharedWorkspace, _estimate_obfuscation_level


# =============================================================================
# Backend Activation Flags (R36 pattern — module-level conditional imports)
# =============================================================================

try:
    from src.analyzers_unified.formats.apk.core.manifest_parser import ManifestParser

    _HAS_MANIFEST_PARSER = True
except ImportError:
    _HAS_MANIFEST_PARSER = False

try:
    from src.analyzers_unified.formats.apk.native_code_analyzer import NativeCodeAnalyzer

    _HAS_NATIVE_CODE_ANALYZER = True
except ImportError:
    _HAS_NATIVE_CODE_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.dex_deep_analyzer import DexDeepAnalyzer

    _HAS_DEX_DEEP_ANALYZER = True
except ImportError:
    _HAS_DEX_DEEP_ANALYZER = False

try:
    from src.analyzers_unified.formats.apk.apk_analyzer import APKAnalyzer

    _HAS_CORE_APK_ANALYZER = True
except ImportError:
    _HAS_CORE_APK_ANALYZER = False

try:
    from src.analyzers_unified.formats.flutter_analyzer import FlutterAnalyzer

    _HAS_FLUTTER_ANALYZER = True
except ImportError:
    _HAS_FLUTTER_ANALYZER = False

# =============================================================================
# Input Schemas
# =============================================================================


class InitWorkspaceInput(BaseModel):
    """工作区初始化输入参数"""

    apk_path: str = Field(description="APK文件路径")
    task_id: Optional[str] = Field(default=None, description="任务ID")


class ManifestAnalysisInput(BaseModel):
    """AndroidManifest分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    analyze_components: bool = Field(default=True, description="是否分析导出组件")
    check_network_security: bool = Field(default=True, description="是否检查网络安全配置")


class NativeLibAnalysisInput(BaseModel):
    """原生库分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    lib_patterns: Optional[List[str]] = Field(default=None, description="要分析的库文件模式列表")
    analyze_exports: bool = Field(default=True, description="是否分析导出符号")
    analyze_imports: bool = Field(default=True, description="是否分析导入符号")
    detect_crypto: bool = Field(default=True, description="是否检测加密函数")


class DexAnalysisInput(BaseModel):
    """DEX文件分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    dex_files: Optional[List[str]] = Field(default=None, description="指定DEX文件列表")
    analyze_strings: bool = Field(default=True, description="是否分析字符串")
    analyze_classes: bool = Field(default=True, description="是否分析类结构")
    detect_reflection: bool = Field(default=True, description="是否检测反射调用")


class EncryptionAnalysisInput(BaseModel):
    """加密分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    target_classes: Optional[List[str]] = Field(default=None, description="目标类列表")
    detect_hardcoded_keys: bool = Field(default=True, description="是否检测硬编码密钥")
    analyze_ssl: bool = Field(default=True, description="是否分析SSL/TLS配置")


class WeChatProtocolInput(BaseModel):
    """微信协议检测输入参数"""

    apk_path: str = Field(description="APK文件路径")
    analyze_mmtls: bool = Field(default=True, description="是否分析MMTLS协议")
    detect_protobuf: bool = Field(default=True, description="是否检测Protobuf使用")


# =============================================================================
# LangGraph Tools
# =============================================================================
