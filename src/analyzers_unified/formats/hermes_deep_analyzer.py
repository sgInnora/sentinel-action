"""Hermes bytecode (HBC) 深度分析器 — C-M14-FULL。

基于 hermes-dec（P1sec, MASTG-TOOL-0104）的完整反编译解析:
- HBCReader.read_whole_file 全量解析（字符串表/函数表/正则表）
- 字符串表明文提取: URL / secret 候选 / 模块名
- 与 react_native_analyzer 的头部启发式（_extract_hbc_strings 只扫
  前 10KB）互补: 本模块处理完整 bundle。

反欺骗铁律: hermes-dec 不可用或解析失败时 backend_status=unavailable,
不伪造结果。
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

# hermes-dec 对开发版本 bytecode 会打 WARNING 但仍解析——这是已知行为
_HBC_URL_PREFIXES = ("http://", "https://", "ws://", "wss://")
_SECRET_RE = re.compile(r"(api[_-]?key|secret|token|password|credential|private[_-]?key)", re.I)
_MAX_URLS = 200
_MAX_SECRETS = 100
_MAX_MODULES = 200


@dataclass
class HermesDeepResult:
    """HBC 深度分析结果。"""

    backend_status: str = "unavailable"
    hbc_version: Optional[int] = None
    string_count: int = 0
    function_count: int = 0
    urls: List[str] = field(default_factory=list)
    secret_candidates: List[str] = field(default_factory=list)
    modules: List[str] = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "backend_status": self.backend_status,
            "hbc_version": self.hbc_version,
            "string_count": self.string_count,
            "function_count": self.function_count,
            "urls": self.urls,
            "secret_candidates": self.secret_candidates,
            "modules": self.modules,
            "error": self.error,
        }


class HermesDeepAnalyzer:
    """hermes-dec 驱动的 HBC 完整解析。"""

    def analyze(self, bundle_path: str) -> HermesDeepResult:
        result = HermesDeepResult()
        path = Path(bundle_path)
        if not path.is_file():
            result.error = f"bundle not found: {bundle_path}"
            return result

        try:
            from hermes_dec.parsers.hbc_file_parser import HBCReader
        except ImportError as e:
            result.error = f"hermes-dec not installed: {e}"
            return result

        try:
            with open(path, "rb") as f:
                reader = HBCReader()
                reader.read_whole_file(f)

            result.backend_status = "real"
            result.hbc_version = getattr(reader.header, "version", None)
            strings = [s for s in reader.strings if isinstance(s, str)]
            result.string_count = len(strings)
            result.function_count = len(reader.function_headers)

            result.urls = sorted(s for s in strings if s.startswith(_HBC_URL_PREFIXES))[:_MAX_URLS]
            result.secret_candidates = [s for s in strings if _SECRET_RE.search(s)][:_MAX_SECRETS]
            result.modules = [
                s for s in strings if s.startswith("node_modules/") or "react-native" in s
            ][:_MAX_MODULES]
        except Exception as e:  # noqa: BLE001 — 解析失败必须诚实上报
            result.backend_status = "unavailable"
            result.error = f"hermes-dec parse failed: {e}"
            logger.warning("HermesDeepAnalyzer: %s", result.error)

        return result
