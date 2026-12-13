#!/usr/bin/env python3
"""
sentinel-reverse: 自主穷尽式AI逆向分析CLI
==========================================

自动检测二进制格式，ai0day 云端推理 (主) + MLX (后备) + MPS GPU 嵌入，
对目标进行无限迭代逆向分析。无需编写脚本。

用法:
    sentinel-reverse /path/to/binary
    sentinel-reverse /path/to/binary --mode exhaustive
    sentinel-reverse /path/to/binary --resume
    sentinel-reverse --list-models
"""

import argparse
import asyncio
import gc
import importlib
import importlib.machinery
import importlib.util
import json
import logging
import os
import struct
import sys
import time
import traceback
from datetime import datetime
from pathlib import Path
from typing import Any, Optional


# ============================================================
# 模块加载（绕过循环导入）
# ============================================================
_project_root = str(Path(__file__).resolve().parents[3])
if _project_root not in sys.path:
    sys.path.insert(0, _project_root)


def _load_mod(name: str, filepath: str) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, filepath)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _ensure_packages() -> None:
    """预注册父包 namespace，避免循环导入"""
    for pkg in [
        "src",
        "src.analyzers_unified",
        "src.analyzers_unified.ai",
        "src.analyzers_unified.workflow",
        "src.analyzers_unified.core",
    ]:
        if pkg not in sys.modules:
            m = importlib.util.module_from_spec(
                importlib.machinery.ModuleSpec(pkg, None, is_package=True)
            )
            m.__path__ = [os.path.join(_project_root, pkg.replace(".", "/"))]
            sys.modules[pkg] = m


def _load_analysis_modules() -> Any:
    """加载分析引擎模块"""
    _ensure_packages()
    core = os.path.join(_project_root, "src", "analyzers_unified", "core")
    wf = os.path.join(_project_root, "src", "analyzers_unified", "workflow")
    ai = os.path.join(_project_root, "src", "analyzers_unified", "ai")

    _load_mod("src.analyzers_unified.core.interfaces", os.path.join(core, "interfaces.py"))
    _load_mod(
        "src.analyzers_unified.core.models_extended", os.path.join(core, "models_extended.py")
    )
    _load_mod("src.analyzers_unified.workflow.uir", os.path.join(wf, "uir.py"))

    engine_mod = _load_mod(
        "src.analyzers_unified.ai.mlx_reverse_engine", os.path.join(ai, "mlx_reverse_engine.py")
    )
    mps_mod = _load_mod(
        "src.analyzers_unified.ai.mps_accelerator", os.path.join(ai, "mps_accelerator.py")
    )
    iter_mod = _load_mod(
        "src.analyzers_unified.ai.iterative_analyzer", os.path.join(ai, "iterative_analyzer.py")
    )

    return engine_mod, mps_mod, iter_mod


# ============================================================
# 二进制格式检测
# ============================================================
BINARY_FORMATS = {
    b"\x7fELF": "ELF",
    b"MZ": "PE",
    b"\xfe\xed\xfa\xce": "Mach-O (32-bit)",
    b"\xfe\xed\xfa\xcf": "Mach-O (64-bit)",
    b"\xce\xfa\xed\xfe": "Mach-O (32-bit LE)",
    b"\xcf\xfa\xed\xfe": "Mach-O (64-bit LE)",
    b"\xca\xfe\xba\xbe": "Mach-O (Universal)",
    b"PK": "ZIP/APK/JAR",
    b"dex\n": "DEX",
}


def detect_binary_format(filepath: str) -> dict:
    """检测二进制文件格式"""
    with open(filepath, "rb") as f:
        header = f.read(16)
        f.seek(0, 2)
        file_size = f.tell()

    fmt = "Unknown"
    for magic, name in BINARY_FORMATS.items():
        if header[: len(magic)] == magic:
            fmt = name
            break

    # APK 进一步检测
    is_apk = False
    if fmt == "ZIP/APK/JAR":
        ext = Path(filepath).suffix.lower()
        if ext == ".apk":
            is_apk = True
            fmt = "APK (Android)"
        elif ext in (".jar", ".aar"):
            fmt = f"JAR ({ext})"

    # PE 进一步检测
    is_dotnet = False
    if fmt == "PE" and len(header) >= 4:
        with open(filepath, "rb") as f:
            f.seek(0x3C)
            pe_off_bytes = f.read(4)
            if len(pe_off_bytes) == 4:
                pe_off = struct.unpack("<I", pe_off_bytes)[0]
                f.seek(pe_off)
                pe_sig = f.read(4)
                if pe_sig == b"PE\x00\x00":
                    # 检查 .NET CLR header
                    f.seek(pe_off + 4 + 20)  # Optional header offset
                    oh_magic = f.read(2)
                    if oh_magic == b"\x0b\x02":  # PE32+
                        fmt = "PE32+ (64-bit)"
                    elif oh_magic == b"\x0b\x01":
                        fmt = "PE32 (32-bit)"

    # 架构推断
    arch = "unknown"
    if "64-bit" in fmt or "PE32+" in fmt:
        arch = "x86_64"
    elif "32-bit" in fmt or "PE32" in fmt:
        arch = "x86"
    elif "Mach-O" in fmt:
        arch = "arm64" if "64" in fmt else "arm"
    elif fmt in ("ELF",):
        if header[4] == 2:  # EI_CLASS = 64-bit
            arch = "x86_64"
        else:
            arch = "x86"

    return {
        "format": fmt,
        "arch": arch,
        "size": file_size,
        "size_mb": round(file_size / 1024 / 1024, 2),
        "is_apk": is_apk,
        "is_dotnet": is_dotnet,
        "extension": Path(filepath).suffix.lower(),
        "filename": Path(filepath).name,
    }


# ============================================================
# 分析模式定义
# ============================================================
ANALYSIS_MODES = {
    "quick": {
        "description": "快速扫描 - 仅反编译+函数名识别",
        "confidence_threshold": 0.70,
        "max_rounds": 2,
        "max_functions": 50,
        "temperature": 0.1,
        "max_tokens": 2048,
    },
    "standard": {
        "description": "标准分析 - 反编译+漏洞+算法检测",
        "confidence_threshold": 0.80,
        "max_rounds": 5,
        "max_functions": 200,
        "temperature": 0.2,
        "max_tokens": 4096,
    },
    "exhaustive": {
        "description": "穷尽分析 - 全量GPU资源无限迭代",
        "confidence_threshold": 0.92,
        "max_rounds": 15,
        "max_functions": 9999,
        "temperature": 0.15,
        "max_tokens": 8192,
    },
    "security": {
        "description": "安全审计 - 聚焦漏洞和加密算法",
        "confidence_threshold": 0.85,
        "max_rounds": 8,
        "max_functions": 500,
        "temperature": 0.2,
        "max_tokens": 4096,
    },
}

# ============================================================
# 模型发现
# ============================================================
DEFAULT_MODEL_SEARCH_PATHS = [
    "~/models",
    "~/mlx-models",
    "~/.cache/huggingface/hub",
    "/opt/models",
]


def discover_models() -> list:
    """搜索本地可用的MLX模型"""
    models = []
    for base in DEFAULT_MODEL_SEARCH_PATHS:
        base = os.path.expanduser(base)
        if not os.path.isdir(base):
            continue
        for entry in os.listdir(base):
            model_dir = os.path.join(base, entry)
            # MLX 模型的标志: 有 weights/ 或 *.safetensors
            if os.path.isdir(model_dir):
                has_weights = any(
                    f.endswith(".safetensors") or f == "weights" for f in os.listdir(model_dir)
                )
                has_config = os.path.exists(os.path.join(model_dir, "config.json"))
                if has_weights and has_config:
                    # 读取 config 获取模型信息
                    try:
                        with open(os.path.join(model_dir, "config.json")) as f:
                            cfg = json.load(f)
                        size_gb = sum(
                            os.path.getsize(os.path.join(model_dir, f))
                            for f in os.listdir(model_dir)
                            if f.endswith(".safetensors")
                        ) / (1024**3)
                        models.append(
                            {
                                "path": model_dir,
                                "name": entry,
                                "type": cfg.get("model_type", "unknown"),
                                "vocab_size": cfg.get("vocab_size", 0),
                                "hidden_size": cfg.get("hidden_size", 0),
                                "size_gb": round(size_gb, 1),
                            }
                        )
                    except Exception:
                        models.append(
                            {
                                "path": model_dir,
                                "name": entry,
                                "type": "unknown",
                                "size_gb": 0,
                            }
                        )
    return models


# ============================================================
# GPU 内存管理
# ============================================================
def release_mps_memory() -> None:
    """释放 PyTorch MPS GPU 内存"""
    try:
        import torch

        if torch.backends.mps.is_available():
            torch.mps.empty_cache()
            torch.mps.synchronize()
    except Exception:
        pass
    gc.collect()


def release_mlx_memory() -> None:
    """释放 MLX GPU 内存"""
    try:
        import mlx.core as mx

        mx.clear_memory_cache()
    except Exception:
        pass
    gc.collect()


# ============================================================
# 断点管理
# ============================================================
class CheckpointManager:
    """分析断点管理器"""

    def __init__(self, output_dir: str, target_name: str) -> None:
        self.checkpoint_file = os.path.join(output_dir, f".checkpoint_{target_name}.json")

    def save(self, phase: int, data: dict) -> None:
        os.makedirs(os.path.dirname(self.checkpoint_file), exist_ok=True)
        payload = {
            "phase": phase,
            "timestamp": datetime.now().isoformat(),
            "data": data,
        }
        with open(self.checkpoint_file, "w", encoding="utf-8") as f:
            json.dump(payload, f, indent=2, ensure_ascii=False, default=str)

    def load(self) -> Optional[dict]:
        if not os.path.exists(self.checkpoint_file):
            return None
        try:
            with open(self.checkpoint_file, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return None

    def clear(self) -> None:
        if os.path.exists(self.checkpoint_file):
            os.remove(self.checkpoint_file)

    @property
    def exists(self) -> bool:
        return os.path.exists(self.checkpoint_file)


# ============================================================
# r2pipe 二进制提取
# ============================================================
def extract_binary_info(binary_path: str, logger: Any) -> dict:
    """用 radare2 提取二进制信息"""
    import r2pipe

    logger.info(f"[Phase 1] r2pipe 分析: {binary_path}")
    r2 = r2pipe.open(binary_path, flags=["-2"])

    info = {}
    info["binary_info"] = r2.cmdj("iIj") or {}
    info["sections"] = r2.cmdj("iSj") or []
    info["imports"] = r2.cmdj("iij") or []
    info["exports"] = r2.cmdj("iEj") or []
    info["entry_points"] = r2.cmdj("iej") or []

    logger.info(f"  Sections: {len(info['sections'])}, Imports: {len(info['imports'])}")

    # 函数分析
    r2_analysis = "aaa" if os.path.getsize(binary_path) < 10_000_000 else "aa"
    logger.info(f"  函数分析 ({r2_analysis})...")
    r2.cmd(r2_analysis)
    functions_raw = r2.cmdj("aflj") or []
    logger.info(f"  发现 {len(functions_raw)} 个函数")

    functions = []
    for func in functions_raw:
        fname = func.get("name", f"fcn_{len(functions)}")
        # radare2 版本兼容: 新版用 addr, 旧版用 offset
        faddr = func.get("addr") or func.get("offset") or 0
        fsize = func.get("size", 0) or func.get("realsz", 0)
        if fsize < 4 or fsize > 100000:
            continue

        disasm = r2.cmd(f"pdf @ {faddr}") or ""
        if not disasm.strip():
            disasm = r2.cmd(f"pd {min(fsize // 2, 200)} @ {faddr}") or ""

        functions.append(
            {
                "name": fname,
                "address": faddr,
                "size": fsize,
                "nargs": func.get("nargs", 0),
                "nbbs": func.get("nbbs", 0),
                "cc": func.get("cc", 0),
                "disasm": disasm[:12000],
            }
        )

    info["functions"] = functions
    logger.info(f"  有效函数: {len(functions)}")

    strings_raw = r2.cmdj("izj") or []
    info["strings"] = [
        {"vaddr": s.get("vaddr", 0), "string": s.get("string", ""), "section": s.get("section", "")}
        for s in strings_raw
        if len(s.get("string", "")) > 3
    ]
    logger.info(f"  字符串: {len(info['strings'])}")

    r2.quit()
    return info


# ============================================================
# .NET Bundle 提取
# ============================================================
def extract_dotnet_bundle(binary_path: str, logger: Any) -> dict:
    """从 PE overlay 提取 .NET Single-File Bundle"""
    logger.info("[Phase 2] .NET Bundle 检测...")
    data = open(binary_path, "rb").read()
    size = len(data)
    bundle_info = {"is_dotnet_bundle": False, "files": [], "configs": {}}

    for scan_offset in range(size - 2000, max(size - 50000, 0), -1):
        if scan_offset + 12 > size:
            continue
        major, minor = struct.unpack("<II", data[scan_offset : scan_offset + 8])
        if major in (6, 7, 8, 9) and minor == 0:
            num_files = struct.unpack("<i", data[scan_offset + 8 : scan_offset + 12])[0]
            if 5 < num_files < 300:
                str_start = scan_offset + 12
                if str_start >= size:
                    continue
                str_len = data[str_start]
                if str_len > 100:
                    continue
                try:
                    bundle_id = data[str_start + 1 : str_start + 1 + str_len].decode("utf-8")
                except Exception:
                    continue
                if not bundle_id.isprintable() or len(bundle_id) < 5:
                    continue

                logger.info(f"  Bundle: v{major}.{minor}, {num_files} files, ID={bundle_id}")
                bundle_info["is_dotnet_bundle"] = True
                bundle_info["version"] = f"{major}.{minor}"
                bundle_info["bundle_id"] = bundle_id
                bundle_info["num_files"] = num_files

                pos = str_start + 1 + str_len
                type_names = {
                    0: "Unknown",
                    1: "Assembly",
                    2: "NativeBinary",
                    3: "DepsJson",
                    4: "RuntimeConfigJson",
                    5: "Symbols",
                }
                for _ in range(num_files):
                    if pos + 25 > size:
                        break
                    f_offset, f_size, f_compressed = struct.unpack("<QQQ", data[pos : pos + 24])
                    f_type = data[pos + 24]
                    pos += 25
                    name_len = data[pos]
                    pos += 1
                    if name_len & 0x80:
                        name_len = (name_len & 0x7F) | (data[pos] << 7)
                        pos += 1
                    f_name = data[pos : pos + name_len].decode("utf-8", errors="replace")
                    pos += name_len
                    entry = {
                        "name": f_name,
                        "offset": f_offset,
                        "size": f_size,
                        "compressed_size": f_compressed,
                        "type": type_names.get(f_type, f"Type{f_type}"),
                    }
                    bundle_info["files"].append(entry)
                    if f_type in (3, 4) and f_size < 500000 and f_compressed == 0:
                        try:
                            content = data[f_offset : f_offset + f_size].decode("utf-8")
                            bundle_info["configs"][f_name] = json.loads(content)
                        except Exception:
                            pass
                break

    logger.info(f"  嵌入文件: {len(bundle_info['files'])}")
    return bundle_info


# ============================================================
# 报告生成
# ============================================================
def generate_report(
    binary_path: str,
    binary_fmt: dict,
    binary_info: dict,
    bundle_info: dict,
    clusters: list,
    analysis_results: list,
    predictions: list,
    engine_stats: dict,
    accel_stats: dict,
    analyzer_stats: dict,
    mode_config: dict,
) -> str:
    """生成 Markdown 逆向分析报告"""
    bi = binary_info.get("binary_info", {})
    lines = [
        f"# {binary_fmt['filename']} AI 逆向分析报告",
        "",
        f"**生成时间**: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"**目标文件**: `{binary_path}`",
        f"**文件格式**: {binary_fmt['format']} ({binary_fmt['arch']})",
        f"**文件大小**: {binary_fmt['size_mb']} MB",
        f"**分析模式**: {mode_config.get('description', 'standard')}",
        "**分析引擎**: ai0day 云端 (无限 token) + MPS GPU 嵌入 (Apple Silicon)",
        "",
        "## 1. 二进制概览",
        "",
        "| 属性 | 值 |",
        "|------|-----|",
        f"| 架构 | {bi.get('arch', binary_fmt['arch'])} {bi.get('bits', '')}bit |",
        f"| 格式 | {bi.get('bintype', binary_fmt['format'])} |",
        f"| OS | {bi.get('os', 'N/A')} ({bi.get('subsys', '')}) |",
        f"| 编译时间 | {bi.get('compiled', 'N/A')} |",
        f"| NX | {bi.get('nx', False)} | Canary | {bi.get('canary', False)} |",
        f"| 函数数 | {len(binary_info.get('functions', []))} |",
        f"| 导入数 | {len(binary_info.get('imports', []))} |",
        f"| 字符串数 | {len(binary_info.get('strings', []))} |",
        "",
    ]

    # Sections
    sections = binary_info.get("sections", [])
    if sections:
        lines += [
            "### 1.1 段 (Sections)",
            "",
            "| 名称 | 地址 | 大小 | 权限 |",
            "|------|------|------|------|",
        ]
        for s in sections:
            lines.append(
                f"| {s.get('name', '')} | 0x{s.get('vaddr', 0):x} | {s.get('vsize', 0):,} | {s.get('perm', '')} |"
            )
        lines.append("")

    # Imports (grouped)
    imports = binary_info.get("imports", [])
    if imports:
        lines += ["### 1.2 关键导入", ""]
        groups = {}
        for imp in imports:
            lib = imp.get("libname", "unknown")
            groups.setdefault(lib, []).append(imp.get("name", ""))
        for lib, names in sorted(groups.items()):
            lines.append(f"**{lib}** ({len(names)}): `{'`, `'.join(names[:15])}`")
        lines.append("")

    # .NET Bundle
    if bundle_info.get("is_dotnet_bundle"):
        lines += [
            "## 2. .NET Bundle",
            "",
            f"- 版本: {bundle_info.get('version', 'N/A')}",
            f"- ID: {bundle_info.get('bundle_id', 'N/A')}",
            f"- 文件数: {bundle_info.get('num_files', 0)}",
            "",
        ]
        for cfg_name, cfg_content in bundle_info.get("configs", {}).items():
            lines += [
                f"### `{cfg_name}`",
                "```json",
                json.dumps(cfg_content, indent=2)[:3000],
                "```",
                "",
            ]

    # MPS 嵌入
    lines += [
        "## 3. MPS GPU 嵌入分析",
        "",
        f"- 设备: {accel_stats.get('device', 'N/A')}",
        f"- 嵌入维度: {accel_stats.get('embedding_dim', 0)}",
        f"- 总嵌入数: {accel_stats.get('total_embeddings', 0)}",
        f"- 聚类数: {len(clusters)}",
        "",
    ]

    # 函数名预测
    if predictions:
        lines += [
            "### 3.1 函数名预测",
            "",
            "| 原名 | 预测名 | 类别 | 置信度 |",
            "|------|--------|------|--------|",
        ]
        for p in predictions[:50]:
            lines.append(
                f"| `{p['original_name']}` | `{p['predicted_name']}` | {p['category']} | {p['confidence']} |"
            )
        lines.append("")

    # AI 分析结果
    lines += ["## 4. AI 迭代逆向分析", ""]
    successful = [r for r in analysis_results if "error" not in r]
    sorted_results = sorted(successful, key=lambda x: x.get("final_confidence", 0), reverse=True)

    for i, r in enumerate(sorted_results):
        lines += [
            f"### 4.{i + 1} `{r['function']}` @ {r['address']}",
            "",
            f"- 策略: {r.get('strategy', 'N/A')} | 轮数: {r['total_rounds']} | 置信度: {r['final_confidence']}",
            f"- 停止: {r['stop_reason']} | Token: {r.get('total_tokens', 0)} | 耗时: {r.get('elapsed_sec', 0)}s",
            "",
        ]
        if r.get("rounds_detail"):
            lines += [
                "| 轮 | 任务 | 置信度 | Delta | 耗时ms |",
                "|---|------|--------|-------|--------|",
            ]
            for rd in r["rounds_detail"]:
                lines.append(
                    f"| {rd['round']} | {rd['task']} | {rd['confidence']} | {rd['delta']:+.4f} | {rd['elapsed_ms']} |"
                )
            lines.append("")
        if r.get("final_output"):
            lines += ["```", r["final_output"][:6000], "```", ""]

    # 错误
    errors = [r for r in analysis_results if "error" in r]
    if errors:
        lines += [f"### 分析失败 ({len(errors)})", ""]
        for e in errors:
            lines.append(f"- `{e['function']}` @ {e['address']}: {e['error']}")
        lines.append("")

    # 关键字符串
    strings = binary_info.get("strings", [])
    keywords = [
        "http",
        "key",
        "token",
        "pass",
        "secret",
        "api",
        "config",
        "error",
        "file",
        "load",
        "init",
        "debug",
        "cert",
        "url",
        "encrypt",
        "crypt",
        "dll",
        "runtime",
        "dotnet",
    ]
    interesting = [
        s
        for s in strings
        if len(s["string"]) > 5 and any(kw in s["string"].lower() for kw in keywords)
    ]
    if interesting:
        lines += [f"## 5. 关键字符串 ({len(interesting)}/{len(strings)})", ""]
        for s in interesting[:100]:
            lines.append(f"- `0x{s['vaddr']:x}`: `{s['string'][:120]}`")
        lines.append("")

    # 统计摘要
    avg_conf = sum(r.get("final_confidence", 0) for r in successful) / max(len(successful), 1)
    total_tokens = sum(r.get("total_tokens", 0) for r in successful)
    total_time = sum(r.get("elapsed_sec", 0) for r in successful)
    lines += [
        "## 6. 统计摘要",
        "",
        "| 指标 | 值 |",
        "|------|-----|",
        f"| 分析函数 | {len(successful)} |",
        f"| 失败函数 | {len(errors)} |",
        f"| 平均置信度 | {avg_conf:.4f} |",
        f"| 总 Token | {total_tokens:,} |",
        f"| 总耗时 | {total_time:.1f}s |",
        "",
    ]

    return "\n".join(lines)


# ============================================================
# 核心分析流程
# ============================================================
class SentinelReverseEngine:
    """自主逆向分析引擎"""

    def __init__(
        self,
        target: str,
        model_path: str,
        output_dir: str,
        mode: str = "standard",
        resume: bool = False,
    ):
        self.target = os.path.abspath(target)
        self.model_path = model_path
        self.output_dir = output_dir
        self.mode = mode
        self.mode_config = ANALYSIS_MODES.get(mode, ANALYSIS_MODES["standard"])
        self.resume = resume

        target_name = Path(target).stem
        self.checkpoint = CheckpointManager(output_dir, target_name)

        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.report_file = os.path.join(output_dir, f"{target_name}_reverse_{ts}.md")
        self.json_file = self.report_file.replace(".md", ".json")

        self.logger = logging.getLogger("sentinel-reverse")
        self._engine_mod = None
        self._mps_mod = None
        self._iter_mod = None

    def _load_modules(self) -> None:
        """延迟加载分析模块"""
        if self._engine_mod is None:
            self._engine_mod, self._mps_mod, self._iter_mod = _load_analysis_modules()

    async def run(self) -> Any:
        """执行完整分析流程"""
        self._load_modules()

        MLXReverseEngine = self._engine_mod.MLXReverseEngine
        FunctionContext = self._engine_mod.FunctionContext
        MPSAccelerator = self._mps_mod.MPSAccelerator
        IterativeAnalyzer = self._iter_mod.IterativeAnalyzer

        mc = self.mode_config
        self.logger.info("=" * 70)
        self.logger.info("  Innora-Sentinel 自主逆向分析引擎 v0.4.0-ai0day")
        self.logger.info(f"  模式: {self.mode} - {mc['description']}")
        self.logger.info("=" * 70)
        self.logger.info(f"目标: {self.target}")
        self.logger.info(f"模型: ai0day 云端 (主) / {self.model_path} (后备)")
        self.logger.info(f"输出: {self.output_dir}")
        self.logger.info("")

        os.makedirs(self.output_dir, exist_ok=True)

        # 格式检测
        binary_fmt = detect_binary_format(self.target)
        self.logger.info(
            f"[检测] 格式={binary_fmt['format']}, 架构={binary_fmt['arch']}, 大小={binary_fmt['size_mb']}MB"
        )

        # 断点恢复
        checkpoint_data = {}
        resume_phase = 0
        if self.resume and self.checkpoint.exists:
            cp = self.checkpoint.load()
            if cp:
                resume_phase = cp.get("phase", 0)
                checkpoint_data = cp.get("data", {})
                self.logger.info(f"[恢复] 从 Phase {resume_phase} 恢复 ({cp.get('timestamp', '')})")

        total_start = time.time()

        # ── Phase 1: r2 提取 ──
        if resume_phase >= 2 and "binary_info" in checkpoint_data:
            self.logger.info("[Phase 1] 从断点恢复")
            binary_info = checkpoint_data["binary_info"]
        else:
            binary_info = extract_binary_info(self.target, self.logger)
            self.checkpoint.save(1, {"binary_info": binary_info})

        # ── Phase 2: 格式特定提取 ──
        bundle_info = {"is_dotnet_bundle": False, "files": [], "configs": {}}
        if resume_phase >= 3 and "bundle_info" in checkpoint_data:
            self.logger.info("[Phase 2] 从断点恢复")
            bundle_info = checkpoint_data["bundle_info"]
        else:
            if binary_fmt["format"].startswith("PE"):
                bundle_info = extract_dotnet_bundle(self.target, self.logger)
            else:
                self.logger.info("[Phase 2] 非PE格式，跳过.NET检测")
            self.checkpoint.save(2, {"binary_info": binary_info, "bundle_info": bundle_info})

        # ── Phase 3: MPS GPU 嵌入 ──
        functions = binary_info.get("functions", [])
        if resume_phase >= 4 and "embeddings_clusters" in checkpoint_data:
            self.logger.info("[Phase 3] 从断点恢复")
            clusters = checkpoint_data["embeddings_clusters"]
            predictions = checkpoint_data.get("predictions", [])
            accel_stats = checkpoint_data.get("accel_stats", {})
        else:
            self.logger.info(f"\n[Phase 3] MPS GPU 嵌入计算 ({len(functions)} 函数)...")
            accelerator = MPSAccelerator(embedding_dim=256)
            stats = accelerator.get_stats()
            self.logger.info(f"  设备: {stats['device']}, MPS: {stats['mps_available']}")

            # 嵌入计算
            embeddings_list = []
            clusters = []
            if functions:
                batch = [(f["address"], f["disasm"]) for f in functions]
                embeddings_list = accelerator.batch_compute_embeddings(batch)
                self.logger.info(f"  嵌入向量: {len(embeddings_list)} (dim=256)")

                # 相似性聚类
                for idx, emb in enumerate(embeddings_list):
                    matches = accelerator.find_similar_functions(
                        emb.embedding, embeddings_list, top_k=5, threshold=0.85
                    )
                    matches = [m for m in matches if m.target_address != emb.address]
                    if matches:
                        clusters.append(
                            {
                                "source": functions[idx]["name"],
                                "source_addr": functions[idx]["address"],
                                "similar": [
                                    {
                                        "addr": m.target_address,
                                        "score": round(m.similarity_score, 4),
                                    }
                                    for m in matches
                                ],
                            }
                        )
                self.logger.info(f"  相似聚类: {len(clusters)} 组")

            # 函数名预测（MPS 阶段）
            predictions = []
            unnamed = [
                (i, f, embeddings_list[i])
                for i, f in enumerate(functions)
                if embeddings_list
                and (f["name"].startswith("fcn.") or f["name"].startswith("sub_"))
            ]
            if unnamed:
                self.logger.info(f"[Phase 3b] 预测 {len(unnamed)} 个函数名...")
                for idx, func, emb in unnamed:
                    pred = accelerator.predict_function_name(emb.embedding, address=func["address"])
                    predictions.append(
                        {
                            "original_name": func["name"],
                            "address": f"0x{func['address']:x}",
                            "predicted_name": pred.predicted_name,
                            "category": pred.category,
                            "confidence": round(pred.confidence, 4),
                        }
                    )
                self.logger.info(f"  预测完成: {len(predictions)}")

            accel_stats = accelerator.get_stats()
            self.checkpoint.save(
                3,
                {
                    "binary_info": binary_info,
                    "bundle_info": bundle_info,
                    "embeddings_clusters": clusters,
                    "predictions": predictions,
                    "accel_stats": accel_stats,
                },
            )

            # 释放 MPS GPU
            self.logger.info("\n  [GPU] 释放 MPS → 准备 MLX...")
            del accelerator
            embeddings_list = None
            release_mps_memory()
            self.logger.info("  [GPU] MPS 已释放")

        # ── Phase 4: MLX AI 迭代分析 ──
        resume_func_idx = 0
        existing_results = []
        if resume_phase >= 4 and "analysis_results" in checkpoint_data:
            existing_results = checkpoint_data["analysis_results"]
            resume_func_idx = checkpoint_data.get("completed_functions", 0)

        max_funcs = min(len(functions), mc["max_functions"])
        if resume_func_idx >= max_funcs:
            self.logger.info(f"[Phase 4] 所有 {max_funcs} 个函数已完成")
            analysis_results = existing_results
            engine_stats = checkpoint_data.get("engine_stats", {})
            analyzer_stats = checkpoint_data.get("analyzer_stats", {})
        else:
            # 引擎选择: ai0day 云端 (主) → 本地 MLX (后备)
            engine = None
            engine_backend = "none"
            try:
                from src.analyzers_unified.ai.ai0day_reverse_engine import AI0DayReverseEngine

                _ai0day = AI0DayReverseEngine(
                    max_tokens=mc["max_tokens"],
                    temperature=mc["temperature"],
                    cache_size=500,
                )
                if _ai0day.load_model():
                    engine = _ai0day
                    engine_backend = "ai0day"
                    self.logger.info(
                        "\n[Phase 4] ai0day 云端引擎就绪 (无限 token, 模型路由: "
                        "decompile→code / vuln→vuln_triage / 其他→reverse_analysis)"
                    )
            except Exception as e:
                self.logger.warning(f"ai0day 引擎不可用: {e}")

            if engine is None:
                self.logger.info("\n[Phase 4] 加载本地 MLX 模型 (后备)...")
                engine = MLXReverseEngine(
                    model_path=self.model_path,
                    max_tokens=mc["max_tokens"],
                    temperature=mc["temperature"],
                    cache_size=500,
                )
                engine_backend = "local_mlx" if engine.load_model() else "failed"
            if engine_backend == "failed":
                self.logger.error("无可用引擎 (ai0day + MLX 均不可用)")
                raise RuntimeError("no engine available")

            analyzer = IterativeAnalyzer(
                engine=engine,
                confidence_threshold=mc["confidence_threshold"],
                max_rounds=mc["max_rounds"],
                min_improvement=0.01,
            )

            self.logger.info(f"[Phase 4] 分析 {max_funcs} 函数 (从 #{resume_func_idx + 1} 开始)")
            self.logger.info(f"  阈值={mc['confidence_threshold']}, 最大轮={mc['max_rounds']}")

            analysis_results = list(existing_results)
            for idx, func in enumerate(functions[:max_funcs]):
                if idx < resume_func_idx:
                    continue

                func_start = time.time()
                fname = func["name"]
                faddr = func["address"]

                self.logger.info(
                    f"\n  [{idx + 1}/{max_funcs}] {fname} @ 0x{faddr:x} ({func['size']}B, {func['nbbs']}bb)"
                )

                func_ctx = FunctionContext(
                    address=faddr,
                    name=fname,
                    assembly=func["disasm"],
                    size=func["size"],
                    arch=binary_fmt.get("arch", "x86_64"),
                )

                # 策略选择
                cc = func.get("cc", 0)
                if self.mode == "security":
                    strategy = "security_audit"
                elif self.mode == "exhaustive" or cc > 15 or func["size"] > 500:
                    strategy = "full_reverse"
                elif any(kw in fname.lower() for kw in ("crypt", "encrypt", "hash", "aes", "rsa")):
                    strategy = "security_audit"
                else:
                    strategy = "quick_decompile"

                try:
                    result = await analyzer.analyze(func_ctx, strategy=strategy)
                    elapsed = time.time() - func_start

                    entry = {
                        "function": fname,
                        "address": f"0x{faddr:x}",
                        "size": func["size"],
                        "blocks": func["nbbs"],
                        "cyclomatic_complexity": cc,
                        "strategy": strategy,
                        "total_rounds": result.total_rounds,
                        "stop_reason": result.stop_reason.value,
                        "final_confidence": round(result.final_confidence, 4),
                        "final_output": result.final_output,
                        "improvement_rate": round(result.improvement_rate, 4),
                        "total_tokens": result.total_tokens,
                        "elapsed_sec": round(elapsed, 2),
                        "rounds_detail": [
                            {
                                "round": r.round_num,
                                "task": r.task.value,
                                "confidence": round(r.cumulative_confidence, 4),
                                "delta": round(r.delta_confidence, 4),
                                "elapsed_ms": round(r.elapsed_ms, 1),
                            }
                            for r in result.rounds
                        ],
                    }
                    analysis_results.append(entry)
                    self.logger.info(
                        f"    => {result.total_rounds}轮, 置信={result.final_confidence:.3f}, "
                        f"停止={result.stop_reason.value}, {elapsed:.1f}s"
                    )
                except Exception as e:
                    self.logger.error(f"    => 失败: {e}")
                    analysis_results.append(
                        {
                            "function": fname,
                            "address": f"0x{faddr:x}",
                            "error": str(e),
                        }
                    )

                # 增量保存
                self.checkpoint.save(
                    4,
                    {
                        "completed_functions": idx + 1,
                        "analysis_results": analysis_results,
                    },
                )

            engine_stats = engine.get_stats()
            analyzer_stats = analyzer.get_stats()

            # 释放 MLX
            self.logger.info("\n  [GPU] 卸载 MLX 模型...")
            engine.unload_model()
            release_mlx_memory()

        # ── Phase 5: 报告生成 ──
        self.logger.info("\n[Phase 5] 生成报告...")

        report = generate_report(
            self.target,
            binary_fmt,
            binary_info,
            bundle_info,
            clusters,
            analysis_results,
            predictions,
            engine_stats,
            accel_stats,
            analyzer_stats,
            self.mode_config,
        )
        with open(self.report_file, "w", encoding="utf-8") as f:
            f.write(report)
        self.logger.info(f"  Markdown: {self.report_file}")

        # JSON
        raw = {
            "meta": {
                "tool": "sentinel-reverse",
                "version": "3.0",
                "mode": self.mode,
                "target": self.target,
                "format": binary_fmt,
                "timestamp": datetime.now().isoformat(),
            },
            "binary_info_summary": {
                "info": binary_info.get("binary_info", {}),
                "sections": binary_info.get("sections", []),
                "imports_count": len(binary_info.get("imports", [])),
                "functions_count": len(functions),
                "strings_count": len(binary_info.get("strings", [])),
            },
            "bundle_info": bundle_info,
            "analysis_results": analysis_results,
            "predictions": predictions,
            "clusters_count": len(clusters),
            "engine_stats": engine_stats,
            "accelerator_stats": accel_stats,
            "analyzer_stats": analyzer_stats,
        }
        with open(self.json_file, "w", encoding="utf-8") as f:
            json.dump(raw, f, indent=2, ensure_ascii=False, default=str)
        self.logger.info(f"  JSON: {self.json_file}")

        self.checkpoint.clear()

        total_elapsed = time.time() - total_start
        self.logger.info(f"\n{'=' * 70}")
        self.logger.info(f"  完成! 耗时 {total_elapsed:.1f}s ({total_elapsed / 60:.1f}min)")
        self.logger.info(f"  报告: {self.report_file}")
        self.logger.info(f"{'=' * 70}")

        return self.report_file


# ============================================================
# CLI 入口
# ============================================================
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-reverse",
        description="Innora-Sentinel 自主穷尽式AI逆向分析CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
示例:
  sentinel-reverse /path/to/binary                    # 标准分析
  sentinel-reverse /path/to/binary -m exhaustive      # 穷尽模式
  sentinel-reverse /path/to/binary -m security        # 安全审计
  sentinel-reverse /path/to/binary --resume            # 从断点恢复
  sentinel-reverse --detect /path/to/binary            # 仅检测格式
  sentinel-reverse --list-models                       # 列出可用模型

分析模式:
  quick       快速扫描 (2轮, 阈值0.70)
  standard    标准分析 (5轮, 阈值0.80)  [默认]
  exhaustive  穷尽模式 (15轮, 阈值0.92)
  security    安全审计 (8轮, 阈值0.85)
        """,
    )

    parser.add_argument("target", nargs="?", help="目标二进制文件路径")
    parser.add_argument(
        "-m",
        "--mode",
        choices=list(ANALYSIS_MODES.keys()),
        default="standard",
        help="分析模式 (默认: standard)",
    )
    parser.add_argument(
        "--model", default=None, help="本地 MLX 模型路径 (后备引擎; 主引擎 ai0day 云端无需本地模型)"
    )
    parser.add_argument("-o", "--output", default=None, help="输出目录 (默认: ./reverse_results)")
    parser.add_argument("--resume", action="store_true", help="从上次断点恢复分析")
    parser.add_argument("--detect", action="store_true", help="仅检测二进制格式，不分析")
    parser.add_argument("--list-models", action="store_true", help="列出本地可用的MLX模型")
    parser.add_argument("--confidence", type=float, default=None, help="覆盖置信度阈值")
    parser.add_argument("--max-rounds", type=int, default=None, help="覆盖最大迭代轮数")
    parser.add_argument("--max-functions", type=int, default=None, help="覆盖最大分析函数数")
    parser.add_argument("-v", "--verbose", action="store_true", help="详细日志")
    parser.add_argument("-q", "--quiet", action="store_true", help="仅显示错误")

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # 日志级别
    log_level = logging.INFO
    if args.verbose:
        log_level = logging.DEBUG
    elif args.quiet:
        log_level = logging.ERROR

    logging.basicConfig(
        level=log_level,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )
    logger = logging.getLogger("sentinel-reverse")

    # 列出模型: ai0day (主) + 本地 MLX (后备)
    if args.list_models:
        try:
            from src.analyzers_unified.ai.ai0day_reverse_engine import discover_ai0day_models

            ai0day_models = discover_ai0day_models()
        except Exception:
            ai0day_models = []
        if ai0day_models:
            print(f"\nai0day 云端模型 ({len(ai0day_models)} 个, 无限 token, 主引擎):\n")
            for m in ai0day_models:
                print(f"  {m['id']}")
            print()
        else:
            print("\n⚠ ai0day 网关不可达 (ocx 127.0.0.1:10100) — 仅本地 MLX 可用\n")
        models = discover_models()
        if models:
            print(f"本地 MLX 模型 ({len(models)} 个, 后备引擎):\n")
            for m in models:
                size_str = f"{m.get('size_gb', 0):.1f}GB" if m.get("size_gb") else "N/A"
                print(f"  {m['name']}")
                print(f"    路径: {m['path']}")
                print(f"    类型: {m.get('type', 'unknown')} | 大小: {size_str}")
                print()
        elif not ai0day_models:
            print("未找到任何可用模型 (ai0day 网关不可达 + 无本地 MLX 模型)")
            sys.exit(1)
        sys.exit(0)

    # 格式检测
    if args.detect:
        if not args.target:
            parser.error("--detect 需要指定目标文件")
        fmt = detect_binary_format(args.target)
        print(json.dumps(fmt, indent=2, ensure_ascii=False))
        sys.exit(0)

    # 分析
    if not args.target:
        parser.error("请指定目标二进制文件")

    if not os.path.isfile(args.target):
        logger.error(f"文件不存在: {args.target}")
        sys.exit(1)

    # 模型路径: ai0day 可用时不需要本地模型
    ai0day_ok = False
    try:
        from src.analyzers_unified.ai.ai0day_reverse_engine import AI0DayReverseEngine

        _probe = AI0DayReverseEngine()
        ai0day_ok = _probe.is_available
    except Exception:
        pass

    model_path = args.model or os.path.expanduser("~/.models/qwen3-32b-abliterated-mlx-4bit")
    if not ai0day_ok and not os.path.isdir(model_path):
        # 尝试发现本地 MLX 模型 (仅 ai0day 不可用时)
        models = discover_models()
        if models:
            model_path = models[0]["path"]
            logger.info(f"ai0day 不可用, 自动选择本地模型: {model_path}")
        else:
            logger.error(f"ai0day 网关不可达且本地模型不存在: {model_path}")
            logger.error("修复: 1) 启动 ocx 网关 (ai0day 主引擎) 2) 或 --model 指定本地 MLX 路径")
            sys.exit(1)
    elif ai0day_ok:
        logger.info("引擎: ai0day 云端 (无限 token, 任务特化模型路由)")

    # 输出目录
    output_dir = args.output or os.path.join(os.getcwd(), "reverse_results")

    # 覆盖参数
    mode = args.mode
    if args.confidence is not None:
        ANALYSIS_MODES[mode]["confidence_threshold"] = args.confidence
    if args.max_rounds is not None:
        ANALYSIS_MODES[mode]["max_rounds"] = args.max_rounds
    if args.max_functions is not None:
        ANALYSIS_MODES[mode]["max_functions"] = args.max_functions

    # 启动分析
    engine = SentinelReverseEngine(
        target=args.target,
        model_path=model_path,
        output_dir=output_dir,
        mode=mode,
        resume=args.resume,
    )

    try:
        report_file = asyncio.run(engine.run())
        print(f"\n分析完成: {report_file}")
    except KeyboardInterrupt:
        logger.info("\n用户中断，已保存断点。使用 --resume 恢复。")
        sys.exit(130)
    except Exception as e:
        logger.error(f"分析失败: {e}")
        logger.error(traceback.format_exc())
        logger.info("已保存断点。使用 --resume 恢复。")
        sys.exit(1)


if __name__ == "__main__":
    main()
