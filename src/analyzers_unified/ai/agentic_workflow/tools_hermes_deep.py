"""Hermes bytecode 深度分析工具 — C-M14-FULL。

薄封装 formats/hermes_deep_analyzer.py 引擎（hermes-dec 完整反编译）。
与 react_native_analyzer 的头部启发式互补: 本工具处理完整 bundle 的
字符串表/函数表/URL/secret 候选提取。
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

from langchain_core.tools import StructuredTool
from pydantic import BaseModel, Field

from src.analyzers_unified.ai.agentic_workflow.tool_output import standardize_tool_output
from src.analyzers_unified.formats.hermes_deep_analyzer import HermesDeepAnalyzer


logger = logging.getLogger(__name__)


class AnalyzeHermesDeepInput(BaseModel):
    """analyze_hermes_deep 输入 schema。"""

    apk_path: str = Field(
        description="APK 路径（含 assets/index.android.bundle）或裸 .bundle 文件路径"
    )
    bundle_path: Optional[str] = Field(
        default=None,
        description="可选: bundle 在 APK 内的路径（默认自动探测 index.android.bundle）",
    )


def _analyze_hermes_deep(apk_path: str, bundle_path: Optional[str] = None) -> str:
    """对 RN Hermes bytecode 做完整反编译级分析。

    hermes-dec 不可用或解析失败时 backend_status=unavailable（不伪造）。
    """
    analyzer = HermesDeepAnalyzer()
    path = Path(apk_path)

    # 裸 bundle 直接分析; APK(zip) 先提取 bundle
    if path.suffix == ".bundle" or (path.is_file() and path.read_bytes()[:1] != b"P"):
        result = analyzer.analyze(str(path))
    else:
        import zipfile

        try:
            with zipfile.ZipFile(path) as zf:
                candidates = [
                    n for n in zf.namelist() if n.endswith(".bundle") or "index.android.bundle" in n
                ]
                if bundle_path:
                    candidates = [n for n in candidates if n == bundle_path] or candidates
                if not candidates:
                    return json.dumps(
                        {
                            "status": "no_bundle",
                            "message": f"No Hermes bundle found in {apk_path}",
                            "backend_status": "real",
                        }
                    )
                import tempfile

                with tempfile.NamedTemporaryFile(suffix=".bundle", delete=False) as tmp:
                    tmp.write(zf.read(candidates[0]))
                    tmp_path = tmp.name
                try:
                    result = analyzer.analyze(tmp_path)
                finally:
                    Path(tmp_path).unlink(missing_ok=True)
        except zipfile.BadZipFile:
            return json.dumps(
                {
                    "status": "error",
                    "message": f"Not a valid APK/ZIP or bundle: {apk_path}",
                    "backend_status": "real",
                }
            )

    payload = result.to_dict()
    payload["status"] = "success" if result.backend_status == "real" else "error"
    return json.dumps(payload, ensure_ascii=False)


try:
    from langchain_core.tools import tool as _lc_tool
except ImportError:  # pragma: no cover
    _lc_tool = None


@_lc_tool("analyze_hermes_deep", args_schema=AnalyzeHermesDeepInput)
@standardize_tool_output
def analyze_hermes_deep(apk_path: str, bundle_path: Optional[str] = None) -> str:
    """Hermes bytecode (HBC) 深度分析: hermes-dec 完整反编译提取
    字符串表/URL/secret 候选/模块名/函数统计。"""
    return _analyze_hermes_deep(apk_path, bundle_path)


analyze_hermes_deep_tool = analyze_hermes_deep
