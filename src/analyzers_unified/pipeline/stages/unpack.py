"""
UnpackStage - APK/二进制解包
==============================

Stage 1: 解包分析目标，提取内部二进制文件。
"""

from __future__ import annotations

import os
import shutil
import tempfile
import zipfile
from pathlib import Path
from typing import List

from src.utils.safe_extract import safe_extract_apk, safe_extract_zip

from ..context import PipelineContext, TargetType
from .base import BasePipelineStage


class UnpackStage(BasePipelineStage):
    name = "unpack"
    description = "Unpack APK/archive and identify binary files"
    required = True

    async def execute(self, context: PipelineContext) -> PipelineContext:
        target = Path(context.target_path)
        if not target.exists():
            raise FileNotFoundError(f"Target not found: {target}")

        context.target_type = self._detect_type(target)

        if context.target_type == TargetType.APK:
            context = await self._unpack_apk(context, target)
        elif context.target_type in (
            TargetType.ELF,
            TargetType.PE,
            TargetType.MACHO,
            TargetType.SO,
        ):
            context.binary_files = [str(target)]
        else:
            context.binary_files = [str(target)]

        self.logger.info(
            f"Detected {context.target_type.value}, {len(context.binary_files)} binary files"
        )
        return context

    def _detect_type(self, target: Path) -> TargetType:
        """检测文件类型。"""
        suffix = target.suffix.lower()
        if suffix == ".apk":
            return TargetType.APK
        if suffix == ".so":
            return TargetType.SO
        if suffix in (".exe", ".dll"):
            return TargetType.PE

        # 读取 magic bytes
        try:
            with open(target, "rb") as f:
                magic = f.read(4)
            if magic[:4] == b"\x7fELF":
                return TargetType.ELF
            if magic[:2] == b"MZ":
                return TargetType.PE
            if magic[:4] in (
                b"\xfe\xed\xfa\xce",
                b"\xfe\xed\xfa\xcf",
                b"\xce\xfa\xed\xfe",
                b"\xcf\xfa\xed\xfe",
            ):
                return TargetType.MACHO
            if magic[:4] == b"PK\x03\x04":
                return TargetType.APK
        except OSError:
            pass

        return TargetType.BINARY

    async def _unpack_apk(self, context: PipelineContext, apk_path: Path) -> PipelineContext:
        """解包 APK 文件。"""
        output_dir = context.config.output_dir or tempfile.mkdtemp(prefix="sentinel_")
        unpack_dir = os.path.join(output_dir, "unpacked")
        os.makedirs(unpack_dir, exist_ok=True)
        context.unpacked_dir = unpack_dir

        # 注册临时目录供 Pipeline 统一清理（仅当 output_dir 是临时创建的）
        if not context.config.output_dir:
            context.register_temp_dir(output_dir)

        try:
            safe_extract_apk(str(apk_path), str(unpack_dir))
        except zipfile.BadZipFile:
            raise ValueError(f"Invalid APK/ZIP: {apk_path}")

        # 提取 .so 文件
        so_files: List[str] = []
        for root, _dirs, files in os.walk(unpack_dir):
            for fname in files:
                fpath = os.path.join(root, fname)
                if fname.endswith(".so"):
                    so_files.append(fpath)

        context.binary_files = so_files

        # 解析 AndroidManifest（简化版，真实情况用 androguard）
        manifest_path = os.path.join(unpack_dir, "AndroidManifest.xml")
        if os.path.exists(manifest_path):
            context.manifest_info = {"path": manifest_path, "exists": True}

        return context

    def _get_result_summary(self, context: PipelineContext) -> str:
        return f"Type: {context.target_type.value}, Binaries: {len(context.binary_files)}"
