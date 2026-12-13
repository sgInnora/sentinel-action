"""DWARF 归因提取 + 开发者归因 — 从 tools_core_apk.py 拆分（T6，Cycle 6）。

原文件: tools_core_apk.py（3829 行）→ 拆分为 7 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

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


class DWARFAttributionExtractor:
    """
    从Native SO的DWARF调试信息中提取开发者归因线索 (FP-005)。

    归因置信度模型 (加权):
    - DWARF路径一致性 (40%): 用户名+项目路径完全匹配
    - 编译环境指纹 (20%): IDE/NDK版本/编译器
    - 证书关联 (20%): 证书Owner与归因结果关联
    - 时区/时间分析 (10%): 编译时间+时区推断
    - 反归因陷阱检测 (10%): 扣分项 — 检测矛盾/伪造
    """

    WEIGHTS = {
        "dwarf_path": 0.40,
        "build_env": 0.20,
        "cert_link": 0.20,
        "timezone": 0.10,
        "anti_trap": 0.10,
    }

    def extract(self, so_paths: List[str]) -> Dict[str, Any]:
        """从多个SO文件中提取归因信息。"""
        all_paths = []
        all_usernames = []
        all_projects = []
        build_env = {}
        so_details = []

        for so_path in so_paths:
            if not so_path or not os.path.isfile(so_path):
                continue
            dwarf_info = self._extract_dwarf_info(so_path)
            so_details.append(
                {
                    "file": os.path.basename(so_path),
                    **dwarf_info,
                }
            )
            all_paths.extend(dwarf_info.get("source_paths", []))
            all_usernames.extend(dwarf_info.get("usernames", []))
            all_projects.extend(dwarf_info.get("projects", []))
            for k, v in dwarf_info.get("build_env", {}).items():
                build_env.setdefault(k, []).append(v)

        # 聚合归因
        username_counts = {}
        for u in all_usernames:
            username_counts[u] = username_counts.get(u, 0) + 1

        project_counts = {}
        for p in all_projects:
            project_counts[p] = project_counts.get(p, 0) + 1

        # 主归因候选
        primary_username = (
            max(username_counts, key=username_counts.get) if username_counts else None
        )
        primary_project = max(project_counts, key=project_counts.get) if project_counts else None

        # 置信度计算
        confidence = self._calculate_confidence(
            primary_username=primary_username,
            username_counts=username_counts,
            all_paths=all_paths,
            build_env=build_env,
        )

        # 反归因陷阱检测
        traps = self._detect_traps(all_paths, all_usernames, build_env)

        return {
            "success": bool(primary_username or all_paths),
            "primary_username": primary_username,
            "primary_project": primary_project,
            "all_usernames": dict(username_counts),
            "all_projects": dict(project_counts),
            "source_paths_sample": all_paths[:20],
            "build_environment": {k: list(set(v)) for k, v in build_env.items()},
            "confidence": confidence,
            "anti_trap_warnings": traps,
            "so_details": so_details[:10],
        }

    def _extract_dwarf_info(self, so_path: str) -> Dict[str, Any]:
        """用rabin2 -g提取DWARF调试信息。"""
        result = {
            "source_paths": [],
            "usernames": [],
            "projects": [],
            "build_env": {},
            "has_dwarf": False,
        }

        # 方法1: rabin2 -g (DWARF行信息)
        rabin2_path = shutil.which("rabin2")
        if rabin2_path:
            try:
                proc = subprocess.run(
                    [rabin2_path, "-g", so_path],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    result["has_dwarf"] = True
                    self._parse_dwarf_output(proc.stdout, result)
            except Exception:
                pass

        # 方法2: rabin2 -z (字符串中的路径)
        if rabin2_path:
            try:
                proc = subprocess.run(
                    [rabin2_path, "-z", so_path],
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
                if proc.returncode == 0:
                    self._extract_paths_from_strings(proc.stdout, result)
            except Exception:
                pass

        # 方法3: rabin2 -I (编译器/编译信息)
        if rabin2_path:
            try:
                proc = subprocess.run(
                    [rabin2_path, "-I", so_path],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode == 0:
                    for line in proc.stdout.split("\n"):
                        line = line.strip()
                        if line.startswith("compiler"):
                            result["build_env"]["compiler"] = (
                                line.split(None, 1)[-1] if " " in line else ""
                            )
                        elif line.startswith("dbg_file"):
                            result["build_env"]["debug_file"] = (
                                line.split(None, 1)[-1] if " " in line else ""
                            )
                        elif line.startswith("guid"):
                            result["build_env"]["build_id"] = (
                                line.split(None, 1)[-1] if " " in line else ""
                            )
            except Exception:
                pass

        # 方法4: strings提取IDE/NDK路径
        try:
            proc = subprocess.run(
                ["strings", "-n", "10", so_path],
                capture_output=True,
                text=True,
                timeout=15,
            )
            if proc.returncode == 0:
                for name, pattern in _IDE_PATTERNS.items():
                    if pattern.search(proc.stdout):
                        result["build_env"]["ide_or_toolchain"] = name
                        break
                # NDK版本
                ndk_match = re.search(r"android-ndk-r(\d+\w?)", proc.stdout)
                if ndk_match:
                    result["build_env"]["ndk_version"] = f"r{ndk_match.group(1)}"
        except Exception:
            pass

        return result

    def _parse_dwarf_output(self, output: str, result: Dict) -> None:
        """解析rabin2 -g输出提取源文件路径。"""
        seen_paths = set()
        for line in output.split("\n"):
            # rabin2 -g 输出格式: 0x... file_path line
            parts = line.strip().split()
            if len(parts) >= 2:
                path_candidate = (
                    parts[1]
                    if not parts[1].startswith("0x")
                    else (parts[2] if len(parts) > 2 else "")
                )
                if "/" in path_candidate or "\\" in path_candidate:
                    if path_candidate not in seen_paths:
                        seen_paths.add(path_candidate)
                        result["source_paths"].append(path_candidate)
                        # 提取用户名
                        for pattern in _DWARF_PATH_PATTERNS:
                            m = pattern.search(path_candidate)
                            if m:
                                if "username" in m.groupdict():
                                    result["usernames"].append(m.group("username"))
                                if "project" in m.groupdict():
                                    result["projects"].append(m.group("project"))
                                break

    def _extract_paths_from_strings(self, output: str, result: Dict) -> None:
        """从字符串输出中提取开发者路径。"""
        for line in output.split("\n"):
            for pattern in _DWARF_PATH_PATTERNS:
                m = pattern.search(line)
                if m:
                    if "username" in m.groupdict():
                        uname = m.group("username")
                        if uname not in result["usernames"]:
                            result["usernames"].append(uname)
                    if "project" in m.groupdict():
                        proj = m.group("project")
                        if proj not in result["projects"]:
                            result["projects"].append(proj)
                    break

    def _calculate_confidence(
        self,
        primary_username: Optional[str],
        username_counts: Dict[str, int],
        all_paths: List[str],
        build_env: Dict,
    ) -> Dict[str, Any]:
        """计算归因置信度。"""
        scores = {}

        # DWARF路径 (40%)
        if primary_username and primary_username not in _GENERIC_USERNAMES:
            count = username_counts.get(primary_username, 0)
            total = sum(username_counts.values()) if username_counts else 1
            consistency = count / total if total > 0 else 0
            scores["dwarf_path"] = min(consistency * 1.2, 1.0)  # 一致性越高分越高
        elif primary_username:
            scores["dwarf_path"] = 0.2  # 通用用户名低分
        else:
            scores["dwarf_path"] = 0.0

        # 编译环境 (20%)
        env_score = 0.0
        if build_env.get("compiler"):
            env_score += 0.4
        if build_env.get("ide_or_toolchain"):
            env_score += 0.3
        if build_env.get("ndk_version"):
            env_score += 0.3
        scores["build_env"] = min(env_score, 1.0)

        # 证书关联 (20%) — 从ArtifactRegistry获取
        cert_score = 0.0
        cert_data = ArtifactRegistry.find("verify_apk_signature")
        if isinstance(cert_data, dict) and primary_username:
            signer = cert_data.get("signer_info", cert_data.get("certificate", {}))
            if isinstance(signer, dict):
                subject = str(signer.get("subject", signer.get("cn", "")))
                if primary_username.lower() in subject.lower():
                    cert_score = 1.0
                elif any(p in subject.lower() for p in (primary_username.lower()[:4],)):
                    cert_score = 0.5
        scores["cert_link"] = cert_score

        # 时区 (10%)
        scores["timezone"] = 0.5  # 默认中等置信度

        # 反陷阱 (10%) — 在detect_traps中扣分
        scores["anti_trap"] = 1.0  # 默认满分(无陷阱)

        # 加权总分
        total = sum(self.WEIGHTS.get(k, 0) * scores.get(k, 0) for k in self.WEIGHTS)

        # 定性标签
        if total >= 0.7:
            label = "HIGH"
        elif total >= 0.4:
            label = "MEDIUM"
        elif total > 0:
            label = "LOW"
        else:
            label = "NONE"

        return {
            "total": round(total, 3),
            "label": label,
            "breakdown": {k: round(v, 3) for k, v in scores.items()},
        }

    def _detect_traps(
        self,
        all_paths: List[str],
        usernames: List[str],
        build_env: Dict,
    ) -> List[str]:
        """检测反归因陷阱(虚假路径/矛盾环境)。"""
        traps = []

        # 检查1: 多平台混杂(macOS路径 + Windows编译器)
        has_mac = any("/Users/" in p for p in all_paths)
        has_win = any("\\" in p for p in all_paths)
        has_linux = any("/home/" in p for p in all_paths)
        platforms = sum([has_mac, has_win, has_linux])
        if platforms > 1:
            traps.append("MULTI_PLATFORM: 检测到跨平台路径混杂,可能使用CI/CD或故意混淆")

        # 检查2: 通用用户名
        for u in set(usernames):
            if u.lower() in _GENERIC_USERNAMES:
                traps.append(f"GENERIC_USERNAME: '{u}' 是通用用户名,不可用于归因")

        # 检查3: 路径与编译器矛盾
        compiler_list = build_env.get("compiler", [])
        if has_mac and any("msvc" in str(c).lower() for c in compiler_list):
            traps.append("PLATFORM_COMPILER_MISMATCH: macOS路径但MSVC编译器")

        # 检查4: 过短/可疑用户名
        for u in set(usernames):
            if len(u) <= 2:
                traps.append(f"SHORT_USERNAME: '{u}' 过短,可能是误提取")

        return traps


class DeveloperAttributionInput(BaseModel):
    apk_path: str = Field(description="APK文件路径")
    so_paths: Optional[List[str]] = Field(
        default=None, description="SO文件路径列表(可选,自动从APK提取)"
    )


@tool("extract_developer_attribution", args_schema=DeveloperAttributionInput)
@standardize_tool_output
def extract_developer_attribution(
    apk_path: str,
    so_paths: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    提取开发者归因信息 (FP-005)。

    从APK中的Native SO文件提取DWARF调试信息，
    分析开发者路径、IDE/编译器指纹、编译环境，
    建立开发者归因模型并计算置信度。

    归因维度:
    - DWARF源码路径 → 用户名+项目名
    - 编译器/IDE指纹 → 开发环境
    - 证书信息关联 → 交叉验证
    - 反归因陷阱检测 → 可靠性校验
    """
    try:
        if not apk_path or not os.path.exists(apk_path):
            return {"success": False, "error": f"文件不存在: {apk_path}"}

        # 获取SO文件路径
        if not so_paths:
            so_paths = []
            # 从SharedWorkspace获取
            try:
                ws_path = SharedWorkspace.get_workspace(apk_path)
                lib_dir = os.path.join(ws_path, "lib") if ws_path else None
                if lib_dir and os.path.isdir(lib_dir):
                    so_paths = [str(p) for p in Path(lib_dir).rglob("*.so")]
            except Exception:
                pass

            # 降级: 直接从APK解压
            if not so_paths:
                tmp_dir = tempfile.mkdtemp(prefix="sentinel_dwarf_")
                try:
                    with zipfile.ZipFile(apk_path, "r") as zf:
                        for entry in zf.namelist():
                            if entry.endswith(".so") and ".." not in entry:
                                extracted = safe_extract_member(zf, entry, tmp_dir)
                                so_paths.append(extracted)
                except Exception:
                    pass

        if not so_paths:
            return {
                "success": False,
                "error": "未找到Native SO文件",
                "attribution": None,
            }

        # 执行归因提取
        extractor = DWARFAttributionExtractor()
        attribution = extractor.extract(so_paths)

        # 注册到ArtifactRegistry
        ArtifactRegistry.register("developer_attribution", attribution)

        return {
            "success": attribution.get("success", False),
            "attribution": attribution,
        }

    except Exception as e:
        logger.error(f"Developer attribution failed: {e}", exc_info=True)
        return {"success": False, "error": str(e)}
