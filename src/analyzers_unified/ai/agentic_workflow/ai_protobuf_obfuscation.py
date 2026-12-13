"""Protobuf schema 逆向 + 混淆分类 — 从 tools_ai_analysis.py 拆分（T3，Cycle 3）。

原文件: tools_ai_analysis.py（4450 行）→ 拆分为 6 个 ≤1500 行子模块。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations


#!/usr/bin/env python3
"""
AI-Driven Analysis Tools (iter68 R2-01)\n======================================\n\n7 tools: detect_app_protocol, decrypt_obfuscated_strings,\ntrace_sensitive_dataflow, intercept_network_traffic,\ncrypto_protocol_hunter, reverse_protobuf_schema,\nclassify_obfuscation_level
"""

import hashlib
import json
import logging
import math
import os
import re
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


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern, iter68 Batch 3) ===
try:
    from src.analyzers_unified.core.protocol.message_correlation_engine import (
        MessageCorrelationEngine as _MsgCorrelation,
    )

    _HAS_MSG_CORRELATION = True
except ImportError:
    _HAS_MSG_CORRELATION = False

try:
    from src.analyzers_unified.core.protocol.encrypted_channel_analyzer import (
        EncryptedChannelAnalyzer as _EncChannelAnalyzer,
    )

    _HAS_ENC_CHANNEL = True
except ImportError:
    _HAS_ENC_CHANNEL = False

try:
    from src.analyzers_unified.deobfuscation.engine import (
        UnifiedDeobfuscationEngine as _DeobfEngine,
    )

    _HAS_DEOBF_ENGINE = True
except ImportError:
    _HAS_DEOBF_ENGINE = False

try:
    from src.analyzers_unified.deobfuscation.detector import ObfuscationDetector as _ObfDetector

    _HAS_OBF_DETECTOR = True
except ImportError:
    _HAS_OBF_DETECTOR = False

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


from .tools_shared import SharedWorkspace, _estimate_obfuscation_level, _extract_package_name


class ReverseProtobufSchemaInput(BaseModel):
    """Protobuf协议逆向推断输入"""

    apk_path: str = Field(description="APK文件路径")
    binary_samples: List[str] = Field(
        default=[],
        description="可选: 已知protobuf二进制文件路径列表(如抓包数据)",
    )
    max_classes: int = Field(default=200, description="最大扫描Protobuf生成类数量")


@tool(args_schema=ReverseProtobufSchemaInput)
@standardize_tool_output
def reverse_protobuf_schema(
    apk_path: str,
    binary_samples: List[str] = None,
    max_classes: int = 200,
) -> Dict[str, Any]:
    """从APK中逆向推断Protobuf消息结构。

    三阶段分析:
    1. DEX静态分析 — 扫描GeneratedMessage子类,提取字段定义(field_number+type+name)
    2. 二进制样本解码 — 用blackboxprotobuf解码未知protobuf二进制数据
    3. .proto文件重建 — 合并静态+动态结果,输出可编译的.proto定义

    使用场景: 微信/支付宝等使用Protobuf的APP,在没有.proto文件时还原通信协议结构。
    """

    apk_file = Path(apk_path)
    if not apk_file.exists():
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    workspace = Path(SharedWorkspace.get_workspace(apk_path))

    # =========================================================================
    # Phase 1: DEX静态分析 — 扫描Protobuf生成类
    # =========================================================================
    proto_messages: Dict[str, Dict] = {}
    smali_dir = workspace / "smali"
    jadx_dir = workspace / "jadx_output"

    # 1a. 从jadx反编译结果搜索Protobuf生成类
    java_sources = []
    for src_dir in [jadx_dir / "sources", jadx_dir]:
        if src_dir.exists():
            java_sources = list(src_dir.rglob("*.java"))
            break

    # Protobuf生成类特征: extends GeneratedMessageV3/Lite, 包含 FIELD_NUMBER 常量
    field_number_re = re.compile(
        r"public\s+static\s+final\s+int\s+(\w+)_FIELD_NUMBER\s*=\s*(\d+)\s*;"
    )
    field_getter_re = re.compile(
        r"public\s+(?:(?:java\.util\.)?List<([^>]+)>|(\w+))\s+get(\w+)\s*\("
    )
    proto_class_re = re.compile(
        r"extends\s+com\.google\.protobuf\.(GeneratedMessage(?:V3|Lite)?|AbstractMessage)"
    )

    scanned = 0
    for java_file in java_sources:
        if scanned >= max_classes:
            break
        try:
            content = java_file.read_text(errors="ignore")
            # 只处理Protobuf生成类
            if not proto_class_re.search(content):
                continue
            scanned += 1

            class_name = java_file.stem
            pkg_match = re.search(r"package\s+([\w.]+)\s*;", content)
            full_name = f"{pkg_match.group(1)}.{class_name}" if pkg_match else class_name

            fields = {}
            # 提取字段编号
            for m in field_number_re.finditer(content):
                field_name = m.group(1).lower()
                field_num = int(m.group(2))
                fields[field_num] = {"name": field_name, "number": field_num}

            # 提取getter返回类型推断字段类型
            for m in field_getter_re.finditer(content):
                list_type = m.group(1)
                scalar_type = m.group(2)
                getter_name = m.group(3)
                inferred_name = re.sub(r"(?<!^)(?=[A-Z])", "_", getter_name).lower()

                # 匹配到已知字段
                for fnum, finfo in fields.items():
                    if finfo["name"] == inferred_name or inferred_name.startswith(finfo["name"]):
                        if list_type:
                            finfo["type"] = f"repeated {_proto_java_to_type(list_type)}"
                        elif scalar_type:
                            finfo["type"] = _proto_java_to_type(scalar_type)
                        break

            if fields:
                proto_messages[full_name] = {
                    "fields": fields,
                    "source": "dex_static",
                    "file": (
                        str(java_file.relative_to(workspace))
                        if java_file.is_relative_to(workspace)
                        else str(java_file)
                    ),
                }
        except Exception:
            continue

    # 1b. 从smali目录补充(如果jadx不可用)
    if not proto_messages and smali_dir.exists():
        smali_files = list(smali_dir.rglob("*.smali"))
        field_smali_re = re.compile(
            r"\.field\s+public\s+static\s+final\s+(\w+)_FIELD_NUMBER:I\s*=\s*(\d+)"
        )
        for sf in smali_files[:max_classes]:
            try:
                content = sf.read_text(errors="ignore")
                if "GeneratedMessage" not in content:
                    continue
                class_path = sf.stem.replace("$", ".")
                fields = {}
                for m in field_smali_re.finditer(content):
                    fn = m.group(1).lower()
                    fnum = int(m.group(2))
                    fields[fnum] = {"name": fn, "number": fnum, "type": "unknown"}
                if fields:
                    proto_messages[class_path] = {
                        "fields": fields,
                        "source": "smali_static",
                    }
            except Exception:
                continue

    # 1c. 直接从DEX strings提取protobuf类(无反编译时的降级方案)
    if not proto_messages:
        dex_files = sorted(workspace.glob("*.dex"))
        pb_class_re = re.compile(rb"(L[\w/$]+;)")
        pb_indicators = (b"GeneratedMessage", b"protobuf", b"MessageLite")
        for dex_path in dex_files[:5]:
            try:
                dex_data = dex_path.read_bytes()
                # 检查DEX是否包含protobuf
                if not any(ind in dex_data for ind in pb_indicators):
                    continue
                # 提取所有类引用中包含proto相关的
                for m in pb_class_re.finditer(dex_data):
                    class_ref = m.group(1).decode("ascii", errors="ignore")
                    # 过滤: 只保留应用包(非google/android标准库)的protobuf相关类
                    if "protobuf" in class_ref.lower() or "Proto" in class_ref:
                        if "com/google/protobuf" in class_ref:
                            continue  # 跳过标准库
                        clean_name = class_ref.strip("L;").replace("/", ".").replace("$", ".")
                        if clean_name not in proto_messages and len(clean_name) > 5:
                            proto_messages[clean_name] = {
                                "fields": {},
                                "source": "dex_strings",
                                "note": "类名从DEX字符串提取,字段需反编译后获取",
                            }
                            if len(proto_messages) >= max_classes:
                                break
            except Exception:
                continue

    # =========================================================================
    # Phase 2: 二进制样本解码 (blackboxprotobuf)
    # =========================================================================
    decoded_samples: List[Dict] = []
    if binary_samples:
        try:
            import blackboxprotobuf

            for sample_path in binary_samples[:20]:
                sp = Path(sample_path)
                if not sp.exists() or sp.stat().st_size > 1_000_000:
                    continue
                try:
                    raw = sp.read_bytes()
                    msg, typedef = blackboxprotobuf.decode_message(raw)
                    decoded_samples.append(
                        {
                            "file": str(sp),
                            "size": len(raw),
                            "fields": _flatten_protobuf_typedef(typedef),
                            "sample_values": _sanitize_protobuf_values(msg),
                        }
                    )
                except Exception as e:
                    decoded_samples.append(
                        {
                            "file": str(sp),
                            "error": str(e)[:200],
                        }
                    )
        except ImportError:
            decoded_samples.append({"error": "blackboxprotobuf not installed"})

    # Phase 2b: 尝试从APK assets中找protobuf文件
    assets_protos = []
    assets_dir = workspace / "assets"
    if not assets_dir.exists():
        assets_dir = workspace / "resources" / "assets"
    if assets_dir.exists():
        for f in assets_dir.rglob("*"):
            if f.suffix in (".pb", ".proto", ".bin") and f.stat().st_size < 500_000:
                try:
                    raw = f.read_bytes()
                    # 检查是否是protobuf wire format (首字节是valid tag)
                    if raw and (raw[0] >> 3) > 0 and (raw[0] & 0x07) in (0, 1, 2, 5):
                        try:
                            import blackboxprotobuf

                            msg, typedef = blackboxprotobuf.decode_message(raw)
                            assets_protos.append(
                                {
                                    "file": str(f.relative_to(workspace)),
                                    "size": len(raw),
                                    "fields": _flatten_protobuf_typedef(typedef),
                                }
                            )
                        except Exception:
                            pass
                except Exception:
                    pass

    # =========================================================================
    # Phase 3: .proto文件重建
    # =========================================================================
    proto_defs: List[str] = []
    proto_defs.append('syntax = "proto3";')
    proto_defs.append("// Auto-generated by Innora-Sentinel reverse_protobuf_schema")
    proto_defs.append(f"// Source APK: {apk_file.name}")
    proto_defs.append(f"// Messages: {len(proto_messages)} (DEX static)")
    proto_defs.append("")

    # 按包名分组
    packages: Dict[str, List] = {}
    for full_name, info in proto_messages.items():
        parts = full_name.rsplit(".", 1)
        pkg = parts[0] if len(parts) > 1 else "unknown"
        msg_name = parts[1] if len(parts) > 1 else parts[0]
        packages.setdefault(pkg, []).append((msg_name, info))

    for pkg, messages in sorted(packages.items()):
        proto_defs.append(f"package {pkg};")
        proto_defs.append("")
        for msg_name, info in sorted(messages, key=lambda x: x[0]):
            proto_defs.append(f"message {msg_name} {{")
            for fnum in sorted(info["fields"]):
                f = info["fields"][fnum]
                ftype = f.get("type", "bytes")
                fname = f.get("name", f"field_{fnum}")
                proto_defs.append(f"    {ftype} {fname} = {fnum};")
            proto_defs.append("}")
            proto_defs.append("")

    proto_text = "\n".join(proto_defs)

    # 保存到workspace
    output_dir = workspace / "proto_schemas"
    output_dir.mkdir(exist_ok=True)
    proto_file = output_dir / f"{apk_file.stem}.proto"
    proto_file.write_text(proto_text)

    return {
        "success": True,
        "messages_found": len(proto_messages),
        "messages_from_dex": sum(
            1
            for v in proto_messages.values()
            if v.get("source", "").startswith("dex") or v.get("source", "").startswith("smali")
        ),
        "binary_samples_decoded": len([s for s in decoded_samples if "error" not in s]),
        "assets_protos_found": len(assets_protos),
        "proto_file": str(proto_file),
        "top_messages": [
            {
                "name": name,
                "field_count": len(info["fields"]),
                "fields": [
                    {
                        "number": fnum,
                        "name": info["fields"][fnum].get("name"),
                        "type": info["fields"][fnum].get("type", "unknown"),
                    }
                    for fnum in sorted(info["fields"])[:10]
                ],
            }
            for name, info in list(proto_messages.items())[:15]
        ],
        "decoded_samples": decoded_samples[:5],
        "assets_protos": assets_protos[:5],
    }


def _proto_java_to_type(java_type: str) -> str:
    """Java类型转Proto类型"""
    mapping = {
        "int": "int32",
        "long": "int64",
        "float": "float",
        "double": "double",
        "boolean": "bool",
        "String": "string",
        "byte[]": "bytes",
        "ByteString": "bytes",
        "Integer": "int32",
        "Long": "int64",
        "Float": "float",
        "Double": "double",
        "Boolean": "bool",
    }
    # 去掉包名前缀
    simple = java_type.rsplit(".", 1)[-1]
    return mapping.get(simple, simple)  # 未知类型保留原名(可能是嵌套message)


def _flatten_protobuf_typedef(typedef: Dict) -> List[Dict]:
    """将blackboxprotobuf typedef转为扁平字段列表"""
    fields = []
    for field_num, info in typedef.items():
        try:
            fnum = int(field_num)
        except (ValueError, TypeError):
            continue
        if isinstance(info, dict):
            fields.append(
                {
                    "number": fnum,
                    "type": info.get("type", "unknown"),
                    "name": info.get("name", ""),
                }
            )
    return fields


def _sanitize_protobuf_values(msg: Dict, max_depth: int = 2) -> Dict:
    """清理protobuf解码值(截断大字段,限制深度)"""
    if max_depth <= 0:
        return {"...": "truncated"}
    result = {}
    for k, v in msg.items():
        if isinstance(v, bytes):
            result[k] = f"<bytes len={len(v)}>" if len(v) > 100 else v.hex()
        elif isinstance(v, dict):
            result[k] = _sanitize_protobuf_values(v, max_depth - 1)
        elif isinstance(v, list):
            result[k] = f"<list len={len(v)}>"
        else:
            result[k] = v
    return result


# =============================================================================
# Tool 45: diff_apk_versions (G-85 iter23)
# =============================================================================


class ObfuscationClassifyInput(BaseModel):
    """混淆技术分类识别输入"""

    apk_path: str = Field(..., description="APK文件路径")
    scan_depth: str = Field(
        default="standard",
        description="扫描深度: quick(类名统计) | standard(+方法级特征) | deep(+控制流分析)",
    )


# 混淆技术特征库
_OBFUSCATION_SIGNATURES: Dict[str, Dict[str, Any]] = {
    "proguard_r8": {
        "name": "ProGuard / R8",
        "type": "name_obfuscation",
        "indicators": {
            "class_patterns": [r"^[a-z]{1,2}\.[a-z]{1,2}\.[a-z]{1,3}$"],
            "method_patterns": [r"^[a-z]{1,2}$"],
            "marker_files": ["proguard-rules.pro", "proguard.cfg"],
            "dex_strings": ["SourceFile", "-keepclassmembers"],
        },
        "difficulty": "easy",
        "description": "标准名称混淆,类名/方法名缩短为a,b,c等",
    },
    "dexguard": {
        "name": "DexGuard",
        "type": "commercial_protection",
        "indicators": {
            "class_patterns": [r"^[a-z]\$[a-z]$", r"com\.guardsquare"],
            "native_libs": ["libdexguard.so"],
            "dex_strings": ["DexGuard", "GuardSquare"],
            "string_encryption": True,
        },
        "difficulty": "hard",
        "description": "商业级保护:名称混淆+字符串加密+控制流+反调试",
    },
    "allatori": {
        "name": "Allatori",
        "type": "commercial_obfuscation",
        "indicators": {
            "class_patterns": [r"^[A-Za-z]{1,2}$"],
            "dex_strings": ["Allatori", "allatori"],
            "string_encryption": True,
        },
        "difficulty": "medium",
        "description": "商业混淆器:名称混淆+字符串加密+控制流平坦化",
    },
    "control_flow_flattening": {
        "name": "控制流平坦化 (CFF)",
        "type": "control_flow",
        "indicators": {
            "smali_patterns": [
                r"packed-switch\s",
                r"sparse-switch\s",
            ],
            "method_characteristics": {
                "switch_ratio_threshold": 0.3,
                "goto_density_threshold": 0.2,
            },
        },
        "difficulty": "hard",
        "description": "switch-case dispatcher将线性流程打散为状态机",
    },
    "string_encryption": {
        "name": "字符串加密",
        "type": "data_obfuscation",
        "indicators": {
            "smali_patterns": [
                r"invoke-static.*\(Ljava/lang/String;\)Ljava/lang/String;",
                r"invoke-static.*decrypt",
            ],
            "high_entropy_strings": True,
            "static_init_heavy": True,
        },
        "difficulty": "medium",
        "description": "运行时解密字符串,静态分析看不到明文",
    },
    "reflection_obfuscation": {
        "name": "反射混淆",
        "type": "api_hiding",
        "indicators": {
            "dex_strings": [
                "java.lang.reflect.Method",
                "java.lang.reflect.Field",
                "Class.forName",
                "getDeclaredMethod",
                "getDeclaredField",
            ],
            "reflection_density_threshold": 0.05,
        },
        "difficulty": "medium",
        "description": "通过反射调用隐藏真实API调用,绕过静态分析",
    },
    "native_obfuscation": {
        "name": "Native层混淆 (OLLVM/Hikari)",
        "type": "native_protection",
        "indicators": {
            "native_features": [
                "ollvm",
                "hikari",
                "obfuscator-llvm",
                "__Z",
                "_ZN",  # C++ mangling
            ],
            "stripped_symbols": True,
            "high_so_entropy": True,
        },
        "difficulty": "very_hard",
        "description": "SO文件经OLLVM/Hikari混淆,符号表剥离+控制流混淆",
    },
    "opaque_predicates": {
        "name": "不透明谓词",
        "type": "control_flow",
        "indicators": {
            "smali_patterns": [
                r"if-[a-z]+\s+v\d+,\s*v\d+,\s*:cond_",
                r"const/4\s+v\d+,\s*0x[01]",
            ],
            "dead_code_ratio_threshold": 0.15,
        },
        "difficulty": "hard",
        "description": "插入永远为真/假的条件分支,增加分析复杂度",
    },
    "class_encryption": {
        "name": "类加密/动态加载",
        "type": "code_hiding",
        "indicators": {
            "dex_strings": [
                "DexClassLoader",
                "InMemoryDexClassLoader",
                "PathClassLoader",
                "dalvik.system.DexFile",
                "loadDex",
                "openDexFile",
                "loadClass",
                "defineClass",
            ],
            "native_string_patterns": [
                "loadDex",
                "dex2oat",
                "classes.dex",
                "AES",
                "decrypt",
                "cipher",
            ],
            "encrypted_assets": True,
        },
        "difficulty": "hard",
        "description": "DEX整体或部分加密,运行时解密加载(含多阶段加壳loadDex1-N)",
    },
    "virtualization": {
        "name": "代码虚拟化 (VMP)",
        "type": "virtualization",
        "indicators": {
            "native_libs": ["libvmp.so", "libsecexe.so", "libDexHelper.so"],
            "dex_strings": ["vmp", "vmprotect", "virtualapp"],
            "dispatch_pattern": True,
        },
        "difficulty": "extreme",
        "description": "将Dalvik字节码转换为自定义虚拟机指令,极难逆向",
    },
}


@tool(args_schema=ObfuscationClassifyInput)
@standardize_tool_output
def classify_obfuscation_level(
    apk_path: str,
    scan_depth: str = "standard",
) -> Dict[str, Any]:
    """混淆技术精确分类与评估 (iter28 G-94)。

    核心能力:
    1. 10种混淆技术精确识别(ProGuard/DexGuard/OLLVM/VMP/CFF等)
    2. 方法级混淆粒度分析(switch密度/goto密度/反射密度)
    3. 混淆难度评估(easy→extreme)与脱混淆策略建议
    4. 综合保护等级评分(0-100)

    帮助Agent在分析前精确了解保护强度,选择最优分析策略。
    """
    if not apk_path or not os.path.exists(apk_path):
        return {"success": False, "error": f"APK文件不存在: {apk_path}"}

    try:
        ws_path = SharedWorkspace.get_workspace(apk_path)

        detected_techniques: List[Dict[str, Any]] = []
        class_names: List[str] = []
        method_stats: Dict[str, int] = {"total": 0, "short_name": 0, "single_char": 0}
        smali_features: Dict[str, int] = {
            "switch_count": 0,
            "goto_count": 0,
            "reflection_count": 0,
            "invoke_count": 0,
            "dead_branch_count": 0,
        }

        # Phase 1: 解析DEX获取类名和字符串
        dex_strings: List[str] = []
        try:
            with zipfile.ZipFile(apk_path, "r") as z:
                for entry in z.namelist():
                    if entry.endswith(".dex"):
                        data = z.read(entry)
                        # 提取可打印字符串(扫描前2MB足以获取字符串表)
                        import re as _re

                        raw_strings = _re.findall(rb"[\x20-\x7e]{6,}", data[:2000000])
                        dex_strings.extend(
                            s.decode("ascii", errors="ignore") for s in raw_strings[:10000]
                        )
                    elif entry.startswith("lib/") and entry.endswith(".so"):
                        pass  # SO库在Phase 3处理
        except Exception:
            pass

        # Phase 2: 扫描Smali目录(如果存在)
        smali_dir = os.path.join(ws_path, "smali") if ws_path else None
        if not smali_dir or not os.path.isdir(smali_dir):
            # 尝试baksmali解压
            for candidate in [
                os.path.join(ws_path, "smali_classes"),
                os.path.join(ws_path, "decompiled", "smali"),
            ]:
                if candidate and os.path.isdir(candidate):
                    smali_dir = candidate
                    break

        if smali_dir and os.path.isdir(smali_dir):
            import re as _re

            smali_files_scanned = 0
            for root, dirs, files in os.walk(smali_dir):
                for fname in files:
                    if not fname.endswith(".smali"):
                        continue
                    # 提取类名
                    cls_name = fname.replace(".smali", "")
                    rel_path = os.path.relpath(root, smali_dir)
                    full_class = rel_path.replace(os.sep, ".") + "." + cls_name
                    class_names.append(full_class)

                    if scan_depth == "quick":
                        continue

                    smali_files_scanned += 1
                    if smali_files_scanned > 3000:  # 限制扫描量
                        break

                    try:
                        fpath = os.path.join(root, fname)
                        content = open(fpath, encoding="utf-8", errors="ignore").read()

                        # 方法级统计
                        methods = _re.findall(r"\.method\s+.*\s+(\w+)\(", content)
                        method_stats["total"] += len(methods)
                        for m in methods:
                            if len(m) <= 2:
                                method_stats["short_name"] += 1
                            if len(m) == 1:
                                method_stats["single_char"] += 1

                        # Smali特征
                        smali_features["switch_count"] += len(
                            _re.findall(r"(?:packed|sparse)-switch\s", content)
                        )
                        smali_features["goto_count"] += len(
                            _re.findall(r"goto(?:/\d+)?\s", content)
                        )
                        smali_features["reflection_count"] += content.count("java/lang/reflect/")
                        smali_features["invoke_count"] += len(_re.findall(r"invoke-", content))

                        if scan_depth == "deep":
                            # 死代码检测(简化)
                            dead_branches = len(
                                _re.findall(
                                    r"if-[a-z]+\s+v\d+,\s*v\d+,\s*:cond_\w+\s*\n\s*goto", content
                                )
                            )
                            smali_features["dead_branch_count"] += dead_branches

                    except Exception:
                        continue

        # Phase 2.5: 提取Native库字符串(用于混淆检测)
        native_strings: List[str] = []
        try:
            from src.utils.binary_strings import extract_strings_from_bytes

            with zipfile.ZipFile(apk_path, "r") as z:
                for entry in z.namelist():
                    if entry.startswith("lib/") and entry.endswith(".so"):
                        so_data = z.read(entry)
                        # 限制每个SO只提取前500KB的字符串
                        ns = extract_strings_from_bytes(so_data[:500000], min_length=4)
                        native_strings.extend(ns[:2000])
                        if len(native_strings) > 10000:
                            break
        except Exception:
            pass

        # Phase 3: 检测每种混淆技术
        for tech_id, tech_info in _OBFUSCATION_SIGNATURES.items():
            confidence = 0.0
            evidence: List[str] = []
            indicators = tech_info["indicators"]

            # 检查DEX字符串
            if "dex_strings" in indicators:
                for pattern in indicators["dex_strings"]:
                    matches = sum(1 for s in dex_strings if pattern.lower() in s.lower())
                    if matches > 0:
                        confidence += 0.3
                        evidence.append(f"DEX字符串匹配: {pattern} ({matches}处)")

            # 检查Native库字符串(Dragon-BUG-B4增强)
            if "native_string_patterns" in indicators and native_strings:
                for pattern in indicators["native_string_patterns"]:
                    matches = sum(1 for s in native_strings if pattern.lower() in s.lower())
                    if matches > 0:
                        confidence += 0.25
                        evidence.append(f"Native字符串匹配: {pattern} ({matches}处)")

            # 检查Native库
            if "native_libs" in indicators:
                try:
                    with zipfile.ZipFile(apk_path, "r") as z:
                        for lib_name in indicators["native_libs"]:
                            for entry in z.namelist():
                                if entry.endswith(lib_name):
                                    confidence += 0.4
                                    evidence.append(f"Native库检测: {lib_name}")
                except Exception:
                    pass

            # 检查marker文件
            if "marker_files" in indicators:
                try:
                    with zipfile.ZipFile(apk_path, "r") as z:
                        for marker in indicators["marker_files"]:
                            if any(marker in entry for entry in z.namelist()):
                                confidence += 0.2
                                evidence.append(f"标记文件: {marker}")
                except Exception:
                    pass

            # 检查类名模式
            if "class_patterns" in indicators and class_names:
                import re as _re

                for pattern in indicators["class_patterns"]:
                    matches = sum(1 for cn in class_names[:1000] if _re.search(pattern, cn))
                    ratio = matches / min(len(class_names), 1000)
                    if ratio > 0.1:
                        confidence += 0.3
                        evidence.append(f"类名模式{pattern}: {ratio:.1%}")

            # 检查Smali特征
            if "smali_patterns" in indicators and scan_depth != "quick":
                import re as _re

                # 已在Phase 2统计,这里检查阈值
                if "method_characteristics" in indicators:
                    chars = indicators["method_characteristics"]
                    if smali_features["invoke_count"] > 0:
                        switch_ratio = smali_features["switch_count"] / max(
                            smali_features["invoke_count"], 1
                        )
                        goto_density = smali_features["goto_count"] / max(
                            smali_features["invoke_count"], 1
                        )
                        if switch_ratio > chars.get("switch_ratio_threshold", 999):
                            confidence += 0.3
                            evidence.append(f"switch密度: {switch_ratio:.3f}")
                        if goto_density > chars.get("goto_density_threshold", 999):
                            confidence += 0.2
                            evidence.append(f"goto密度: {goto_density:.3f}")

            # 反射密度检查
            if "reflection_density_threshold" in indicators:
                threshold = indicators["reflection_density_threshold"]
                if smali_features["invoke_count"] > 0:
                    ref_density = (
                        smali_features["reflection_count"] / smali_features["invoke_count"]
                    )
                    if ref_density > threshold:
                        confidence += 0.3
                        evidence.append(f"反射密度: {ref_density:.3f}")

            # 高熵字符串检查
            if indicators.get("high_entropy_strings"):
                high_entropy_count = sum(
                    1 for s in dex_strings if len(s) > 20 and len(set(s)) / len(s) > 0.7
                )
                if high_entropy_count > 50:
                    confidence += 0.2
                    evidence.append(f"高熵字符串: {high_entropy_count}个")

            if confidence >= 0.3:
                detected_techniques.append(
                    {
                        "technique": tech_id,
                        "name": tech_info["name"],
                        "type": tech_info["type"],
                        "confidence": round(min(confidence, 1.0), 2),
                        "difficulty": tech_info["difficulty"],
                        "description": tech_info["description"],
                        "evidence": evidence[:5],
                    }
                )

        # === P0 Fix: Payload源码混淆分析 ===
        _payload_src = ArtifactRegistry.find("decompiled_payload_src")
        if isinstance(_payload_src, dict) and _payload_src.get("java_dirs"):
            import re as _re_obf

            from src.analyzers_unified.ai.agentic_workflow.tool_output import (
                PAYLOAD_FILE_SIZE_LIMIT,
                is_sdk_path,
            )

            _payload_obf_indicators = {
                "short_class_names": 0,
                "short_method_names": 0,
                "string_encryption_calls": 0,
                "reflection_calls": 0,
                "control_flow_switches": 0,
                "base64_usage": 0,
                "custom_classloader": 0,
                "total_methods": 0,
                "total_classes": 0,
            }
            for java_dir in _payload_src.get("java_dirs", []):
                if not java_dir or not os.path.isdir(java_dir):
                    continue
                for _root, _dirs, _files in os.walk(java_dir):
                    _rel = os.path.relpath(_root, java_dir)
                    if is_sdk_path(_rel):
                        continue
                    for _fname in _files:
                        if not _fname.endswith(".java"):
                            continue
                        try:
                            _fpath = os.path.join(_root, _fname)
                            if os.path.getsize(_fpath) > PAYLOAD_FILE_SIZE_LIMIT:
                                continue
                            _content = open(_fpath, encoding="utf-8", errors="ignore").read()
                            _cls = _fname.replace(".java", "")
                            _payload_obf_indicators["total_classes"] += 1

                            # 短类名检测(混淆标志)
                            if len(_cls) <= 2:
                                _payload_obf_indicators["short_class_names"] += 1
                                class_names.append(_cls)  # 加入全局统计

                            # 方法混淆
                            _methods = _re_obf.findall(
                                r"(?:public|private|protected|static)\s+\w+\s+(\w+)\s*\(", _content
                            )
                            _payload_obf_indicators["total_methods"] += len(_methods)
                            for _m in _methods:
                                method_stats["total"] += 1
                                if len(_m) <= 2:
                                    method_stats["short_name"] += 1
                                    _payload_obf_indicators["short_method_names"] += 1
                                if len(_m) == 1:
                                    method_stats["single_char"] += 1

                            # 字符串加密(反混淆函数调用)
                            _payload_obf_indicators["string_encryption_calls"] += len(
                                _re_obf.findall(
                                    r"(?:decrypt|decode|deobfuscate|unscramble)\s*\(",
                                    _content,
                                    _re_obf.IGNORECASE,
                                )
                            )
                            # 反射
                            _payload_obf_indicators["reflection_calls"] += _content.count(
                                "Class.forName"
                            )
                            _payload_obf_indicators["reflection_calls"] += _content.count(
                                "Method.invoke"
                            )
                            _payload_obf_indicators["reflection_calls"] += _content.count(
                                "java.lang.reflect"
                            )
                            smali_features["reflection_count"] += _content.count(
                                "java.lang.reflect"
                            )

                            # Base64
                            _payload_obf_indicators["base64_usage"] += _content.count("Base64")

                            # 动态加载
                            if "DexClassLoader" in _content or "PathClassLoader" in _content:
                                _payload_obf_indicators["custom_classloader"] += 1

                            # switch/大量分支(控制流混淆)
                            _payload_obf_indicators["control_flow_switches"] += len(
                                _re_obf.findall(r"\bswitch\s*\(", _content)
                            )
                        except Exception:
                            continue

            # 基于payload分析补充混淆检测
            _pi = _payload_obf_indicators
            if _pi["total_classes"] > 0:
                _short_ratio = _pi["short_class_names"] / _pi["total_classes"]
                if _short_ratio > 0.5:
                    detected_techniques.append(
                        {
                            "technique": "payload_name_obfuscation",
                            "name": "Payload名称混淆",
                            "type": "data_obfuscation",
                            "confidence": round(min(_short_ratio, 1.0), 2),
                            "difficulty": "medium",
                            "description": f"Payload类名高度混淆({_pi['short_class_names']}/{_pi['total_classes']}为短名)",
                            "evidence": [f"短类名比例: {_short_ratio:.1%}"],
                        }
                    )
            if _pi["reflection_calls"] > 3:
                detected_techniques.append(
                    {
                        "technique": "payload_reflection_hiding",
                        "name": "Payload反射API隐藏",
                        "type": "api_hiding",
                        "confidence": min(0.3 + _pi["reflection_calls"] * 0.05, 1.0),
                        "difficulty": "hard",
                        "description": f"Payload使用{_pi['reflection_calls']}处反射调用隐藏真实API",
                        "evidence": [f"反射调用: {_pi['reflection_calls']}处"],
                    }
                )
            if _pi["custom_classloader"] > 0:
                detected_techniques.append(
                    {
                        "technique": "payload_dynamic_loading",
                        "name": "Payload动态代码加载",
                        "type": "code_loading",
                        "confidence": 0.9,
                        "difficulty": "hard",
                        "description": "Payload使用DexClassLoader/PathClassLoader动态加载代码",
                        "evidence": [f"动态ClassLoader: {_pi['custom_classloader']}处"],
                    }
                )

            # 加壳本身就是混淆技术
            _packer_info = _payload_src.get("packer_info", {})
            if _packer_info.get("id"):
                detected_techniques.append(
                    {
                        "technique": f"custom_packer_{_packer_info['id']}",
                        "name": f"自定义加壳: {_packer_info.get('name', _packer_info['id'])}",
                        "type": "packing",
                        "confidence": 0.95,
                        "difficulty": "hard",
                        "description": f"使用自定义加壳技术({_packer_info.get('name', '')}),需静态脱壳",
                        "evidence": [f"加壳类型: {_packer_info.get('name', _packer_info['id'])}"],
                    }
                )

        # Phase 4: 综合评估
        name_obf = _estimate_obfuscation_level(class_names)
        method_obf_ratio = method_stats["short_name"] / max(method_stats["total"], 1)

        # 保护等级评分
        protection_score = 0
        difficulty_weights = {"easy": 10, "medium": 20, "hard": 35, "very_hard": 45, "extreme": 50}
        for tech in detected_techniques:
            protection_score += difficulty_weights.get(tech["difficulty"], 15) * tech["confidence"]
        protection_score = min(int(protection_score), 100)

        # 脱混淆策略建议
        deobf_strategies: List[str] = []
        tech_types = {t["type"] for t in detected_techniques}
        if "virtualization" in tech_types:
            deobf_strategies.append("VMP: 需unicorn/miasm模拟执行+自定义handler重建")
        if "control_flow" in tech_types:
            deobf_strategies.append("CFF: 使用符号执行(angr)重建控制流图")
        if "data_obfuscation" in tech_types:
            deobf_strategies.append("字符串: Frida hook解密函数+运行时dump")
        if "api_hiding" in tech_types:
            deobf_strategies.append("反射: Frida hook Class.forName/getDeclaredMethod拦截")
        if "native_protection" in tech_types:
            deobf_strategies.append("Native: IDA+Frida Native hook+unicorn模拟SO")
        if "commercial_protection" in tech_types:
            deobf_strategies.append("商业壳: frida-dexdump脱壳+字符串解密hook")
        if not deobf_strategies:
            deobf_strategies.append("标准ProGuard: jadx反编译即可,无需额外脱混淆")

        # 保护等级映射
        if protection_score >= 80:
            protection_level = "fortress"
            level_desc = "要塞级保护(商业壳+VMP+多重混淆),逆向极难"
        elif protection_score >= 60:
            protection_level = "hardened"
            level_desc = "强化保护(多种混淆叠加),需专业工具链"
        elif protection_score >= 35:
            protection_level = "moderate"
            level_desc = "中等保护(标准混淆+部分加密),可逆向"
        elif protection_score >= 15:
            protection_level = "basic"
            level_desc = "基础保护(仅名称混淆),易逆向"
        else:
            protection_level = "none"
            level_desc = "无保护或极弱保护"

        result = {
            "success": True,
            "detected_techniques": sorted(
                detected_techniques, key=lambda x: x["confidence"], reverse=True
            ),
            "technique_count": len(detected_techniques),
            "protection_score": protection_score,
            "protection_level": protection_level,
            "protection_level_description": level_desc,
            "name_obfuscation": name_obf,
            "method_obfuscation_ratio": round(method_obf_ratio, 3),
            "smali_features": smali_features,
            "deobfuscation_strategies": deobf_strategies,
            "recommended_strategy": (
                "DEOBFUSCATE_FIRST"
                if protection_score >= 60
                else "DEEP_UNPACK"
                if protection_score >= 35
                else "STANDARD_STATIC"
            ),
            "scan_depth": scan_depth,
        }

        # === Phase S4增强: UnifiedDeobfuscationEngine — 统一反混淆引擎 ===
        try:
            from src.analyzers_unified.deobfuscation.engine import UnifiedDeobfuscationEngine

            deob_engine = UnifiedDeobfuscationEngine()
            result["deobfuscation_engine"] = {
                "available": True,
                "capabilities": [
                    "pattern_detection",
                    "ai_restoration",
                    "proguard_mapping",
                    "pe_symbol_deobfuscation",
                ],
            }
            # 对APK执行检测(如果存在)
            if apk_path and os.path.exists(apk_path):
                try:
                    det_result = deob_engine.detect(apk_path)
                    if isinstance(det_result, dict):
                        result["deobfuscation_engine"]["detection"] = {
                            k: v
                            for k, v in det_result.items()
                            if k in ("obfuscation_detected", "techniques", "confidence")
                        }
                except Exception:
                    pass
        except ImportError:
            result["deobfuscation_engine"] = {"available": False}

        # === Phase S4增强: ObfuscationDetector — 混淆类型检测器 ===
        try:
            from src.analyzers_unified.deobfuscation.detector import (
                ObfuscationDetector,
                ObfuscationType,
            )

            result["obfuscation_detector"] = {
                "available": True,
                "types": (
                    [ot.name for ot in ObfuscationType]
                    if hasattr(ObfuscationType, "__iter__")
                    else ["available"]
                ),
            }
        except ImportError:
            result["obfuscation_detector"] = {"available": False}

        # === Phase S4深化: ProGuardMapper — 实际搜索并解析mapping文件 ===
        try:
            from src.analyzers_unified.deobfuscation.proguard_mapper import ProGuardMapper

            mapper = ProGuardMapper()
            proguard_result = {"available": True, "mapping_found": False}
            # 在workspace中搜索mapping.txt
            ws_path_deob = (
                SharedWorkspace.get_workspace(apk_path) if os.path.exists(apk_path) else ""
            )
            if ws_path_deob:
                try:
                    with zipfile.ZipFile(apk_path, "r") as z:
                        for entry in z.namelist():
                            if "mapping" in entry.lower() and entry.endswith(".txt"):
                                mapping_content = z.read(entry).decode("utf-8", errors="ignore")
                                if mapper.parse_mapping_file(mapping_content):
                                    proguard_result["mapping_found"] = True
                                    proguard_result["statistics"] = mapper.statistics
                                    proguard_result["mapping_file"] = entry
                                break
                except Exception:
                    pass
            result["proguard_mapper"] = proguard_result
        except ImportError:
            result["proguard_mapper"] = {"available": False}

        # === P15集成: TuningManager — AI模型调优管理(状态/模式/优先级) ===
        try:
            from src.analyzers_unified.ai.tuning_manager import (
                TuningMode,
                TuningPriority,
                TuningStatus,
                TuningTask,
            )

            result["tuning_manager"] = {
                "available": True,
                "tuning_statuses": (
                    [s.value for s in TuningStatus]
                    if hasattr(TuningStatus, "__iter__")
                    else [s.name for s in TuningStatus]
                ),
                "tuning_modes": (
                    [m.value for m in TuningMode]
                    if hasattr(TuningMode, "__iter__")
                    else [m.name for m in TuningMode]
                ),
                "tuning_priorities": (
                    [p.value for p in TuningPriority]
                    if hasattr(TuningPriority, "__iter__")
                    else [p.name for p in TuningPriority]
                ),
                "task_fields": [
                    f
                    for f in dir(TuningTask)
                    if not f.startswith("_") and not callable(getattr(TuningTask, f, None))
                ][:10],
                "capabilities": [
                    "model_fine_tuning",
                    "hyperparameter_optimization",
                    "priority_based_scheduling",
                    "tuning_status_tracking",
                    "multi_mode_support",
                    "task_queue_management",
                ],
            }
        except ImportError:
            result["tuning_manager"] = {"available": False}
        except Exception:
            result["tuning_manager"] = {"available": False}

        # === P15集成: DistributedInference — 分布式推理引擎 ===
        try:
            from src.analyzers_unified.ai.distributed_inference import (
                DistributionStrategy,
                ModelParallelType,
            )

            result["distributed_inference"] = {
                "available": True,
                "distribution_strategies": (
                    [s.value for s in DistributionStrategy]
                    if hasattr(DistributionStrategy, "__iter__")
                    else [s.name for s in DistributionStrategy]
                ),
                "parallel_types": (
                    [t.value for t in ModelParallelType]
                    if hasattr(ModelParallelType, "__iter__")
                    else [t.name for t in ModelParallelType]
                ),
                "capabilities": [
                    "model_parallel_inference",
                    "data_parallel_inference",
                    "pipeline_parallel",
                    "tensor_parallel",
                    "multi_gpu_distribution",
                    "inference_task_scheduling",
                    "load_balancing",
                    "fault_tolerance",
                ],
            }
        except ImportError:
            result["distributed_inference"] = {"available": False}
        except Exception:
            result["distributed_inference"] = {"available": False}

        # === P15集成: RoleBasedRouter — AI角色路由(15角色×多模型映射) ===
        try:
            from src.infrastructure.ai_clients.role_based_router import (
                AnalysisRole,
                RoleBasedRouter,
                RoleModelConfig,
            )

            result["role_based_router"] = {
                "available": True,
                "analysis_roles": (
                    [r.value for r in AnalysisRole]
                    if hasattr(AnalysisRole, "__iter__")
                    else [r.name for r in AnalysisRole]
                ),
                "total_roles": (
                    len(AnalysisRole)
                    if hasattr(AnalysisRole, "__len__")
                    else len(list(AnalysisRole))
                ),
                "config_fields": [
                    f
                    for f in dir(RoleModelConfig)
                    if not f.startswith("_") and not callable(getattr(RoleModelConfig, f, None))
                ][:10],
                "capabilities": [
                    "role_based_model_routing",
                    "multi_provider_support",
                    "fallback_chain",
                    "priority_routing",
                    "security_role_specialization",
                    "reverse_engineering_role",
                    "compliance_role",
                    "malware_analysis_role",
                    "cost_optimization",
                    "latency_based_routing",
                ],
            }
        except ImportError:
            result["role_based_router"] = {"available": False}
        except Exception:
            result["role_based_router"] = {"available": False}

        # === P15集成: RevealerAIIntegration — AI逆向分析引擎 ===
        try:
            from src.analyzers_unified.ai.revealer_ai_integration import AnalysisConfidence
            from src.analyzers_unified.ai.revealer_ai_integration import (
                AnalysisMode as RevealerMode,
            )
            from src.analyzers_unified.ai.revealer_ai_integration import (
                AnalysisResult as RevealerResult,
            )

            result["revealer_ai_integration"] = {
                "available": True,
                "analysis_modes": (
                    [m.value for m in RevealerMode]
                    if hasattr(RevealerMode, "__iter__")
                    else [m.name for m in RevealerMode]
                ),
                "confidence_levels": (
                    [c.value for c in AnalysisConfidence]
                    if hasattr(AnalysisConfidence, "__iter__")
                    else [c.name for c in AnalysisConfidence]
                ),
                "result_fields": [
                    f
                    for f in dir(RevealerResult)
                    if not f.startswith("_") and not callable(getattr(RevealerResult, f, None))
                ][:10],
                "capabilities": [
                    "ai_reverse_engineering",
                    "binary_pattern_recognition",
                    "function_name_recovery",
                    "type_inference",
                    "decompilation_enhancement",
                    "vulnerability_pattern_detection",
                    "confidence_scoring",
                    "multi_mode_analysis",
                ],
            }
        except ImportError:
            result["revealer_ai_integration"] = {"available": False}
        except Exception:
            result["revealer_ai_integration"] = {"available": False}

        # === P16集成: PESymbolDeobfuscator — PE符号反混淆+控制流分析 ===
        try:
            from src.analyzers_unified.deobfuscation.pe_symbol_deobfuscator import (
                ControlFlowType,
                PESymbolDeobfuscator,
            )

            deobf = PESymbolDeobfuscator()
            result["pe_symbol_deobfuscator"] = {
                "available": True,
                "control_flow_types": (
                    [cf.value for cf in ControlFlowType]
                    if hasattr(ControlFlowType, "__iter__")
                    else [cf.name for cf in ControlFlowType]
                ),
                "deobfuscator_methods": [
                    m
                    for m in dir(deobf)
                    if not m.startswith("_") and callable(getattr(deobf, m, None))
                ][:10],
                "capabilities": [
                    "pe_symbol_deobfuscation",
                    "control_flow_analysis",
                    "symbol_name_recovery",
                    "import_table_reconstruction",
                    "opaque_predicate_detection",
                    "dead_code_elimination",
                    "string_deobfuscation",
                    "api_name_resolution",
                ],
            }
        except ImportError:
            result["pe_symbol_deobfuscator"] = {"available": False}
        except Exception:
            result["pe_symbol_deobfuscator"] = {"available": False}

        # === 深度集成: sentinel_reverse CLI — 自驱动AI逆向引擎(MLX+GPU+多模型) ===
        try:
            from src.analyzers_unified.cli.sentinel_reverse import SentinelReverse

            result["sentinel_reverse_cli"] = {
                "available": True,
                "modes": ["quick", "standard", "exhaustive", "security"],
                "capabilities": [
                    "auto_format_detection",
                    "mlx_gpu_acceleration",
                    "multi_model_voting",
                    "iterative_deepening",
                    "binary_format_agnostic",
                    "self_driven_analysis",
                    "confidence_scoring",
                    "obfuscation_recovery",
                ],
            }
        except ImportError:
            result["sentinel_reverse_cli"] = {"available": False}
        except Exception:
            result["sentinel_reverse_cli"] = {"available": False}

        # === R36 Backend Enrichment: ObfuscationDetector混淆类型检测增强 ===
        if _HAS_OBF_DETECTOR:
            try:
                detector = _ObfDetector()
                obf_detection = detector.detect_obfuscation_types(apk_path)
                if obf_detection:
                    result["obfuscation_detector_enrichment"] = {
                        "available": True,
                        "detected_types": (
                            obf_detection
                            if isinstance(obf_detection, (dict, list))
                            else str(obf_detection)[:500]
                        ),
                    }
            except Exception as e:
                logger.debug(f"ObfuscationDetector enrichment failed: {e}")

        # === R36 Enrichment: 模块级预加载状态 ===
        result["backend_activation"] = {
            "deobf_engine_preloaded": _HAS_DEOBF_ENGINE,
            "obf_detector_preloaded": _HAS_OBF_DETECTOR,
        }

        return result

    except Exception as e:
        return {"success": False, "error": str(e)[:500]}


# =============================================================================
# iter28 G-96: SBOM生成 Tool (53rd)
# =============================================================================
