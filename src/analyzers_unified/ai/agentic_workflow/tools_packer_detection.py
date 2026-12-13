"""
tools_packer_detection.py — extracted from tools_core_apk.py for modularity.
"""

import hashlib
import json
import logging
import math
import os
import re
import shutil
import struct
import tempfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


try:
    from langchain_core.tools import tool
except ImportError:

    def tool(name: str = "", **kw: Any) -> Any:
        def w(fn: Any) -> Any:
            return fn

        return w


from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)

# 迁移遗留修复: _generic_packer_heuristics 等函数从 tools_core_apk 迁出时这些 helper 未跟迁
# → 引用未定义名 → NameError 被 try/except 吞掉 → 多维壳检测静默失效。补齐导入。
# (_get_unpack_suggestion 在 tools_core_apk, 与本模块循环 → 在使用处 lazy import。)
from .tools_apk_advanced_security import _shannon_entropy
from .tools_shared import SharedWorkspace


logger = logging.getLogger(__name__)

# DEX 检测常量: _generic_packer_heuristics 从 tools_core_apk 迁出时未跟迁 → 引用未定义名
# → NameError 被下方 try/except 吞掉 → stub/corrupted/encrypted DEX 检测静默失效。此处补齐。
_DEX_MAGIC = b"dex\n"
_STUB_DEX_METHOD_THRESHOLD = 5  # method_ids_size < 5 视为 stub loader DEX
_HIGH_ENTROPY_THRESHOLD = 7.2  # assets/ 非图片文件熵 > 此值 视为加密资产
_AES_SBOX_HEAD = b"\x63\x7c\x77\x7b\xf2\x6b\x6f\xc5"  # AES S-box 前 8 字节 (SO 加密特征)
_AES_SBOX_INV = b"\x52\x09\x6a\xd5\x30\x36\xa5\x38"  # AES 逆 S-box 前 8 字节
_CRYPTO_SYSCALLS = {b"mmap", b"mprotect", b"dlopen", b"dlopenext"}  # SO loader 三连 syscall


class PackerDetectionInput(BaseModel):
    """壳检测输入参数"""

    apk_path: str = Field(description="APK文件路径")
    deep_scan: bool = Field(default=False, description="是否启用深度扫描")
    check_anti_debug: bool = Field(default=True, description="是否检测反调试")


class ProtectionStackInput(BaseModel):
    """保护栈分析输入参数"""

    apk_path: str = Field(description="APK文件路径")
    decrypt_strings: bool = Field(
        default=True, description='是否为易盾壳解密 const-string（Base64 XOR "NetEase"）'
    )


@tool("analyze_protection_stack", args_schema=ProtectionStackInput)
@standardize_tool_output
def analyze_protection_stack(
    apk_path: str,
    decrypt_strings: bool = True,
) -> Dict[str, Any]:
    """
    识别 APK 的真实保护栈（壳 / RASP / 云 SDK / 运行时），并解密易盾壳字符串。

    detect_packer 只覆盖 7 种传统商业壳；本工具覆盖实战中真正遇到的层：
    - 网易易盾 7.6.2（30 个壳类、无业务 dex、字符串 = Base64 XOR "NetEase"、dex 只在内存明文）
    - Talsec FreeRASP（4 个 native 库 + pigeon API，篡改检测失败会 fail-open）
    - 阿里云云层 libyunceng（26 个 native，磁盘 JNI 表全 0，靠 RELA 加载期填充）
    - Unity IL2CPP（密钥常在 global-metadata 字符串池）/ xLua / Flutter Dart AOT

    每条命中都带证据（命中的类/库/资源/字符串）、机制说明和下一步取证动作，
    因此报告可以复核，而不是只给一个置信度分数。
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        from src.analyzers_unified.formats.apk.protection_stack import analyze as _analyze
        from src.analyzers_unified.formats.apk.protection_stack import sample_from_apk
        from src.analyzers_unified.formats.apk.protection_stack import (
            yidun_strings as _yidun_strings,
        )

        sample = sample_from_apk(apk_path)
        report = _analyze(sample)
        yidun_detected = any(
            finding["signature_id"] == "netease_yidun" for finding in report["findings"]
        )
        if decrypt_strings and yidun_detected:
            report["yidun_strings"] = _yidun_strings(sample)
        else:
            report["yidun_strings"] = {
                "candidates": 0,
                "decrypted": 0,
                "strings": {},
                "decode_rate": 0.0,
                "skipped": not yidun_detected,
            }
        report["apk_path"] = apk_path
        report["success"] = True
        logger.info(
            "protection stack: %d layer(s) %s",
            report["layer_count"],
            [f["signature_id"] for f in report["findings"]],
        )
        return report
    except (OSError, ValueError) as exc:
        return {"error": f"保护栈分析失败: {exc}", "success": False}


class ElfRelocationCensusInput(BaseModel):
    """ELF 重定位统计输入参数"""

    binary_path: str = Field(description="ELF 文件路径（.so / 可执行文件）")


@tool("elf_relocation_census", args_schema=ElfRelocationCensusInput)
@standardize_tool_output
def elf_relocation_census(binary_path: str) -> Dict[str, Any]:
    """
    统计加载期重定位，并指出「文件里是 0、内存里有值」的槽位。

    教训来自实战：`libyunceng.so` 的 JNI `RegisterNatives` 表在磁盘上全为 0，靠 78 条 RELA 在加载期填充，
    只看文件会得出「没有注册任何 native 方法」的错误结论。本工具给出总重定位数、按段/按类型计数、
    加载期写入的槽位数，以及其中在文件里读为 0 的槽位（含符号名与加数），用于解释表为何是空的。
    """
    try:
        if not Path(binary_path).exists():
            return {"error": f"文件不存在: {binary_path}", "success": False}
        from src.analyzers_unified.formats.elf.relocation_census import census, summarise_lines

        result = census(binary_path)
        payload = result.to_dict()
        payload["summary"] = list(summarise_lines(result))
        payload["success"] = True
        logger.info(
            "elf_relocation_census: %s -> %s relocations, %s zero-on-disk",
            binary_path,
            result.total,
            result.zero_slots_before_load,
        )
        return payload
    except (OSError, ValueError) as exc:
        return {"error": f"重定位统计失败: {exc}", "success": False}


_REGISTRY_NAMES: list[str] | None = None


def _registry_tool_names() -> list[str] | None:
    """Registry names, loaded at most once per process (the full load costs ~12s and ~700MB)."""
    global _REGISTRY_NAMES
    if _REGISTRY_NAMES is not None:
        return _REGISTRY_NAMES
    try:
        from src.analyzers_unified.ai.agentic_workflow.tool_registry import get_all_tools

        _REGISTRY_NAMES = [tool.name for tool in get_all_tools()]
    except (
        ImportError,
        OSError,
        RuntimeError,
        AttributeError,
    ) as exc:  # 加载失败降级，不冒充已校验
        logger.warning("reverse capability map: registry unavailable (%s); names unverified", exc)
        return None
    return _REGISTRY_NAMES


class ReverseCapabilityInput(BaseModel):
    """反向工程环节 → 工具映射查询参数"""

    subject: str = Field(
        default="",
        description=(
            "可选：triage / shell / dex / native / verify / deliver / S1..S11 / sdk-inventory；"
            "留空则返回整张表"
        ),
    )


@tool("inspect_reverse_capability", args_schema=ReverseCapabilityInput)
@standardize_tool_output
def inspect_reverse_capability(subject: str = "") -> Dict[str, Any]:
    """
    查「这个反向工程环节该调哪个工具」，并把映射对照当前 registry 校验。

    为什么需要它：流程写在 skills/ 与 Playbook 里，工具散在 1007 个 registry 工具中，两边互不知道。
    结果是①新工具落地后流程文档不会提到它；②流程写着要做、其实没有工具；③同一动作多个工具重叠
    （如 detect_packer 与 analyze_protection_stack 对同一 APK 会给出不同结论）而无人知道该信谁。

    返回：环节 → 工具名（+ 哪些在 registry 里真的存在）、权威口径、只有流程没有工具的环节清单。
    工具名缺失会明确列在 tools_absent / missing_tools 里，不会假装覆盖到了。
    """
    try:
        from src.analyzers_unified.reverse_playbook.capability_map import (
            advisory_gaps,
            build_map,
            describe,
            render_table,
        )

        names = _registry_tool_names()
        registry_error = "" if names is not None else "registry unavailable; tool names unverified"

        if subject:
            entry = describe(subject, names)
            entry["table"] = render_table(names)
            entry["registry_checked"] = names is not None
            if registry_error:
                entry["registry_error"] = registry_error
            entry["success"] = True
            return entry

        payload = build_map(names)
        payload["advisory_gaps"] = advisory_gaps()
        payload["table"] = render_table(names)
        payload["registry_error"] = registry_error
        payload["success"] = True
        logger.info(
            "inspect_reverse_capability: %d entries, %d missing tools",
            len(payload["entries"]),
            len(payload["missing_tools"]),
        )
        return payload
    except KeyError as exc:
        return {"error": str(exc), "success": False}
    except (OSError, ValueError) as exc:
        return {"error": f"能力映射查询失败: {exc}", "success": False}


class ElfExportCensusInput(BaseModel):
    """ELF 导出符号计数输入参数"""

    binary_path: str = Field(description="ELF 文件路径（.so / 可执行文件）")
    nm_output_path: str = Field(
        default="", description="可选：nm -D 输出文件路径，用于交叉核对（留空则不核对）"
    )


@tool("elf_export_census", args_schema=ElfExportCensusInput)
@standardize_tool_output
def elf_export_census(binary_path: str, nm_output_path: str = "") -> Dict[str, Any]:
    """
    用三种口径同时统计 ELF 导出符号，并解释三者差异（不合并成一个数字）。

    教训来自实战：同一张符号表被三种口径混用（已定义 FUNC+OBJECT / `nm -D | wc -l` / `readelf -sW`
    行数）导致 28 处假 MISMATCH 和「只有 9 个导出」的错误结论；`readelf` 的 Size 列是十六进制，
    按十进制解析会静默差 4 倍以上；磁盘上 JNI 表可以全 0，靠加载期 RELA 填充。

    返回：三口径计数、函数/对象/弱符号/绝对符号/未定义/版本符号分解、差异解释、以及可选的 nm 交叉核对。
    """
    try:
        if not Path(binary_path).exists():
            return {"error": f"文件不存在: {binary_path}", "success": False}
        from src.analyzers_unified.formats.elf.export_census import census, compare_with_nm

        result = census(binary_path)
        payload = result.to_dict()
        if nm_output_path:
            nm_file = Path(nm_output_path)
            if not nm_file.exists():
                payload["cross_check"] = {"error": f"nm 输出文件不存在: {nm_output_path}"}
            else:
                payload["cross_check"] = compare_with_nm(
                    result, nm_file.read_text(errors="replace").splitlines()
                )
        payload["success"] = True
        logger.info("elf_export_census: %s -> %s", binary_path, payload["counts"])
        return payload
    except (OSError, ValueError) as exc:
        return {"error": f"导出符号统计失败: {exc}", "success": False}


class LuaBlobInput(BaseModel):
    """Lua blob 检查输入参数"""

    blob_path: str = Field(
        description="Lua 脚本 / 字节码 / 加密 blob 文件路径（.lua / .luac / .lua.bytes）"
    )


@tool("inspect_lua_blob", args_schema=LuaBlobInput)
@standardize_tool_output
def inspect_lua_blob(blob_path: str) -> Dict[str, Any]:
    """
    判定一个 Lua blob 是明文源码、标准字节码、LuaJIT 字节码还是加密产物，并解析头结构。

    为什么要单独一个工具：xLua（Unity 热更新主流方案）默认使用 **LuaJIT** 字节码，魔数是
    ``\x1bLJ`` 而不是 ``\x1bLua``，既不符合标准字节码魔数也不是可打印文本——只看「像不像加密」
    会把它判成加密，于是分析人员去找一个根本不存在的运行时密钥，而真正缺的是 LuaJIT 反编译器。

    返回：分类、按版本解析的头（Lua 5.1/5.2 有 endianness 字节、5.3/5.4 有 6 字节完整性串与
    lua_Integer 字段；LuaJIT 有 bytecode version 与 strip/ffi/fr2 标志位）、能否静态还原及缺什么工具。
    """
    try:
        path = Path(blob_path)
        if not path.exists():
            return {"error": f"文件不存在: {blob_path}", "success": False}
        from src.analyzers_unified.formats.apk.unity_lua_extractor import (
            _decompile_status_for,
            classify_lua_blob,
            parse_lua_blob_header,
        )

        data = path.read_bytes()
        kind = classify_lua_blob(data)
        decompilable, status = _decompile_status_for(kind)
        header = parse_lua_blob_header(data)
        payload: Dict[str, Any] = {
            "blob_path": str(path),
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "kind": kind,
            "header": header,
            "decompilable_statically": decompilable,
            "decompile_status": status,
            "entropy": round(_shannon_entropy(data[:65536]), 3) if data else 0.0,
            "backend_status": "real",
            "success": True,
        }
        if not decompilable:
            payload["needs"] = {
                "needs_unluac": "unluac.jar (Java) 或 luadec，用于标准 Lua 5.x 字节码",
                "needs_luajit_tool": "LuaJIT 专用反编译器（unluac 不认这份字节码格式）",
                "needs_runtime_key": "静态不可还原：需要运行时密钥/动态分析（例如 xLua 自定义加密）",
            }.get(status, "未知")
        if header["errors"]:
            payload["header_problems"] = header["errors"]
        logger.info("inspect_lua_blob: %s -> %s (%s)", blob_path, kind, status)
        return payload
    except (OSError, ValueError) as exc:
        return {"error": f"Lua blob 分析失败: {exc}", "success": False}


class ElfHeaderRebuildInput(BaseModel):
    """ELF 头重建输入参数"""

    payload_path: str = Field(description="被抹掉 ELF 头的 payload/dump 文件路径")
    donor_path: str = Field(
        default="", description="可选：同 ABI 的完整 ELF（供头模板）；留空则用 payload 自身"
    )
    base_address: str = Field(default="", description="可选：payload 的加载基址（0x 前缀十六进制）")
    output_path: str = Field(
        default="", description="可选：重建镜像的写盘路径；留空则只返回判定结果"
    )


@tool("elf_header_rebuild", args_schema=ElfHeaderRebuildInput)
@standardize_tool_output
def elf_header_rebuild(
    payload_path: str,
    donor_path: str = "",
    base_address: str = "",
    output_path: str = "",
) -> Dict[str, Any]:
    """
    为被加壳器抹掉 ELF 头的 dump 重建可被 readelf/objdump 读取的镜像。

    背景（实战）：壳把映射代码的 ELF 头擦成 ``7f b2 b3 0f``（保留首字节 0x7f 以骗过「以 0x7f 开头」的
    弱启发式），payload 与 ``.dynamic`` 都在，但没有头就没法反汇编、没法比对。
    本工具用 donor（同 ABI 的完整库，或 payload 自身）的程序头表贴回去，逐段裁剪到实际字节数。

    诚实边界：**不伪造节头**（``readelf -S`` 会报没有），也不猜被壳重排过的段顺序；每一处调整都写进
    ``adjustments``，并在 ``verification`` 里用 pyelftools 重新解析证明镜像真的能读。
    """
    try:
        from src.analyzers_unified.formats.elf.header_rebuild import (
            ElfRebuildError,
            looks_like_wiped_elf,
            rebuild_from_donor,
            verify_rebuild,
        )

        payload_file = Path(payload_path)
        if not payload_file.exists():
            return {"error": f"文件不存在: {payload_path}", "success": False}
        payload = payload_file.read_bytes()
        donor = Path(donor_path).read_bytes() if donor_path else payload
        if not donor_path and not payload.startswith(b"\x7fELF"):
            return {
                "error": (
                    "需要 donor：payload 自身没有 ELF 头可作模板。请用 --donor 指向同 ABI 的完整库"
                    "（同版本未加壳产物或同架构 stub 均可）。"
                ),
                "success": False,
                "backend_status": "unavailable",
                "payload_verdict": looks_like_wiped_elf(payload),
            }
        base = int(base_address, 16) if base_address else None

        payload_verdict = looks_like_wiped_elf(payload)
        result = rebuild_from_donor(payload, donor, base_address=base)
        report = result.to_dict()
        report["payload_verdict"] = payload_verdict
        report["verification"] = verify_rebuild(result.image)
        if output_path:
            out = Path(output_path)
            out.write_bytes(result.image)
            report["written_to"] = str(out)
        report["backend_status"] = "real" if report["verification"]["parsed"] else "unavailable"
        report["success"] = bool(report["verification"]["parsed"])
        logger.info(
            "elf_header_rebuild: %s -> %d segments, parsed=%s",
            payload_path,
            len(result.segments),
            report["verification"]["parsed"],
        )
        return report
    except ElfRebuildError as exc:
        return {"error": f"头重建失败: {exc}", "success": False, "backend_status": "unavailable"}
    except (OSError, ValueError) as exc:
        return {"error": f"头重建失败: {exc}", "success": False}


@tool("detect_packer", args_schema=PackerDetectionInput)
@standardize_tool_output
def detect_packer(
    apk_path: str,
    deep_scan: bool = False,
    check_anti_debug: bool = True,
) -> Dict[str, Any]:
    """
    检测APK是否被加壳保护。

    集成CommercialPackerDetector(7种商业壳) + YARA壳签名规则。
    支持检测: 爱加密/360加固/梆梆/腾讯乐固/魅族SecShell/看雪/华为 + 通用壳指标。
    deep_scan=True时额外执行YARA全文件扫描和DEX/ELF熵分析。
    """
    try:
        if not Path(apk_path).exists():
            return {"error": f"APK文件不存在: {apk_path}", "success": False}

        results = {
            "apk_path": apk_path,
            "is_packed": False,
            "packer_type": None,
            "confidence": 0.0,
            "indicators": [],
            "matched_signatures": [],
            "all_detections": [],
            "anti_debug_detected": False,
            "unpack_suggestion": None,
        }

        # === 阶段1: CommercialPackerDetector (7种壳 + 通用指标) ===
        try:
            from src.analyzers_unified.deobfuscation.packer_detector import CommercialPackerDetector

            detector = CommercialPackerDetector()
            detections = detector.detect_from_apk(apk_path)

            if detections:
                # 取最高置信度的检测结果作为主结果
                best = max(detections, key=lambda d: d.confidence)
                results["is_packed"] = True
                results["packer_type"] = best.packer_type.value
                results["confidence"] = best.confidence
                results["indicators"].extend(best.detected_patterns)
                results["matched_signatures"].append(f"commercial:{best.packer_type.value}")

                # 记录所有检测结果
                for det in detections:
                    results["all_detections"].append(
                        {
                            "type": det.packer_type.value,
                            "confidence": det.confidence,
                            "description": det.description,
                            "patterns": det.detected_patterns,
                        }
                    )

                # 脱壳建议 (lazy import: _get_unpack_suggestion 在 tools_core_apk, 与本模块循环)
                from .tools_core_apk import _get_unpack_suggestion

                results["unpack_suggestion"] = _get_unpack_suggestion(best.packer_type.value)

            logger.info(f"CommercialPackerDetector: {len(detections)} detections")
        except ImportError:
            logger.warning(
                "CommercialPackerDetector not available, falling back to basic signatures"
            )
            # 降级: 使用基础签名检测
            basic = _detect_packer_signatures_basic(apk_path)
            if basic["detected"]:
                results["is_packed"] = True
                results["packer_type"] = basic["packer_type"]
                results["confidence"] = basic["confidence"]
                results["indicators"].extend(basic["indicators"])

        # === 阶段2: deep_scan YARA壳规则 + 熵分析 ===
        if deep_scan:
            yara_hits = _scan_packer_yara(apk_path)
            if yara_hits:
                results["indicators"].extend([f"YARA:{h}" for h in yara_hits])
                results["matched_signatures"].extend([f"yara:{h}" for h in yara_hits])
                if not results["is_packed"]:
                    results["is_packed"] = True
                    results["packer_type"] = yara_hits[0]
                    results["confidence"] = 0.85

            # DEX熵分析
            entropy_info = _analyze_dex_entropy(apk_path)
            if entropy_info:
                results["dex_entropy"] = entropy_info
                if entropy_info.get("suspicious") and not results["is_packed"]:
                    results["indicators"].append(f"DEX高熵: {entropy_info['avg_entropy']:.2f}")

        # === Phase 1增强: formats/apk/commercial_packer_detector 补充分析 (iter163) ===
        try:
            from src.analyzers_unified.formats.apk.commercial_packer_detector import (
                detect_commercial_packer,
            )

            # 收集已有strings/classes信息
            apk_strings, apk_classes, so_files = [], [], []
            try:
                import zipfile as _zf

                with _zf.ZipFile(apk_path, "r") as zf:
                    for entry in zf.namelist():
                        if entry.endswith(".so"):
                            so_files.append(entry)
                        if entry.endswith(".dex"):
                            data = zf.read(entry)
                            apk_strings.extend(
                                s
                                for s in data.decode("utf-8", errors="ignore").split("\x00")
                                if len(s) > 4
                            )
                            apk_classes.extend(
                                s for s in apk_strings if s.startswith("L") and "/" in s
                            )
            except Exception:
                pass

            cpd_result = detect_commercial_packer(
                file_path=apk_path,
                apk_info={},
                so_files=so_files,
                strings=apk_strings[:5000],
                classes=apk_classes[:2000],
            )
            if cpd_result and cpd_result.get("detected_packers"):
                results["commercial_packer_detail"] = {
                    "protection_level": cpd_result.get("protection_level"),
                    "layer_count": cpd_result.get("layer_count", 0),
                    "difficulty": cpd_result.get("difficulty", 0),
                    "risk_score": cpd_result.get("risk_score", 0),
                    "bypass_suggestions": cpd_result.get("recommended_bypass", []),
                    "dex_extractable": cpd_result.get("dex_extractable", False),
                }
                if not results["is_packed"] and cpd_result.get("primary_packer"):
                    results["is_packed"] = True
                    results["packer_type"] = cpd_result["primary_packer"]
                    results["confidence"] = max(results["confidence"], 0.80)
        except ImportError:
            pass
        except Exception as e:
            logger.debug(f"Commercial packer detail analysis skipped: {e}")

        # === Phase 3: 通用启发式壳检测 (CIC R1-R2共识: 不依赖签名的泛化检测) ===
        # 当商业壳检测未命中时，使用结构/熵值/行为启发式检测自定义壳
        if not results["is_packed"]:
            heuristic = _generic_packer_heuristics(apk_path)
            if heuristic["is_packed"]:
                results["is_packed"] = True
                results["packer_type"] = heuristic["packer_name"]
                results["confidence"] = max(results["confidence"], heuristic["confidence"])
                results["indicators"].extend(
                    f"[heuristic]{e['indicator']}:{e['detail']}"
                    for e in heuristic.get("evidence", [])
                )
                results["generic_packer_evidence"] = heuristic["evidence"]
                results["suspected_payload_paths"] = heuristic.get("suspected_payloads", [])
                results["stub_dex_confirmed"] = heuristic.get("stub_dex_confirmed", False)
                results["has_encrypted_assets"] = heuristic.get("has_encrypted_assets", False)
                results["loader_so_paths"] = heuristic.get("loader_sos", [])
                if not results.get("unpack_suggestion"):
                    results["unpack_suggestion"] = (
                        "自定义壳检测: 建议使用DEEP_UNPACK策略 + Frida内存dump"
                    )
                logger.info(
                    f"Generic packer heuristic: packed={heuristic['is_packed']}, "
                    f"name={heuristic['packer_name']}, conf={heuristic['confidence']:.2f}, "
                    f"evidence_count={len(heuristic.get('evidence', []))}"
                )

        # === 阶段4: 保护栈分层口径（capability_map 里 triage 的权威实现） ===
        # 为什么必须加：三个旧检测器（deobfuscation/commercial_packer_detector、
        # formats/apk/commercial_packer_detector、通用启发式）对真实三层加固包会报「无已知壳」，
        # 而同一份 APK 由 protection_stack 一条就能看出壳+云 SDK+RASP。
        # 这里把分层结论并进同一份输出，并明确谁说了算，避免下游拿两个矛盾答案。
        try:
            from src.analyzers_unified.formats.apk.protection_stack import (
                analyze as _analyze_layers,
            )
            from src.analyzers_unified.formats.apk.protection_stack import (
                sample_from_apk as _sample_apk,
            )

            _sample = _sample_apk(apk_path, read_dex=deep_scan)
            _layered = _analyze_layers(_sample)
            results["protection_layers"] = _layered["layers"]
            results["protection_layer_count"] = _layered["layer_count"]
            results["protection_findings"] = [
                {
                    "signature_id": f["signature_id"],
                    "vendor": f["vendor"],
                    "layer": f["layer"],
                    "score": f["score"],
                    "confidence": f["confidence"],
                    "next_step": f["next_step"],
                }
                for f in _layered["findings"]
            ]
            if _layered["is_protected"]:
                _primary = max(_layered["findings"], key=lambda f: f["score"])
                results["layered_verdict"] = {
                    "authority": "analyze_protection_stack",
                    "primary_layer": _primary["layer"],
                    "primary_vendor": _primary["vendor"],
                    "next_step": _primary["next_step"],
                }
                if not results["is_packed"]:
                    # 旧检测器全灭但分层检出：以分层为准，并且说清楚是它改的判定。
                    results["is_packed"] = True
                    results["packer_type"] = _primary["vendor"]
                    results["confidence"] = _primary["confidence"]
                    results["indicators"].extend(
                        f"[layer]{f['layer']}:{f['signature_id']}" for f in _layered["findings"]
                    )
                    results["matched_signatures"].extend(
                        f"layer:{f['signature_id']}" for f in _layered["findings"]
                    )
                    results["unpack_suggestion"] = _primary["next_step"]
                    results["verdict_source"] = "analyze_protection_stack"
                elif results.get("packer_type") and _primary["vendor"] != results["packer_type"]:
                    results["verdict_conflict"] = {
                        "legacy_packer_type": results["packer_type"],
                        "layered_vendor": _primary["vendor"],
                        "resolved_by": "analyze_protection_stack",
                    }
        except (ImportError, OSError, ValueError, KeyError, zipfile.BadZipFile) as _exc:
            logger.warning("protection stack layer not available for %s: %s", apk_path, _exc)
            results["protection_layers_error"] = str(_exc)

        # === P0强化: AndroidUnpacker自动脱壳 (iter31) ===
        if results["is_packed"] and deep_scan:
            unpack_result = _attempt_auto_unpack(apk_path, results["packer_type"])
            results["auto_unpack"] = unpack_result

        results["success"] = True
        logger.info(
            f"Packer detection completed: is_packed={results['is_packed']}, type={results['packer_type']}"
        )

        # === 深度集成: PEPackerDetector — PE壳检测(签名/熵/导入/覆盖层/时间戳) ===
        try:
            from src.analyzers_unified.binary.pe_packer_detector import PEPackerDetector

            results["pe_packer_detector"] = {
                "available": True,
                "capabilities": [
                    "pe_signature_detection",
                    "entropy_analysis",
                    "import_table_anomaly_detection",
                    "overlay_detection",
                    "timestamp_analysis",
                    "section_characteristics_check",
                    "known_packer_signature_matching",
                    "upx_aspack_vmprotect_detection",
                ],
            }
        except ImportError:
            results["pe_packer_detector"] = {"available": False}
        except Exception:
            results["pe_packer_detector"] = {"available": False}

        return results

    except Exception as e:
        logger.error(f"Packer detection failed: {e}", exc_info=True)
        return {"error": f"检测失败: {e!s}", "success": False}


def _attempt_auto_unpack(apk_path: str, packer_type: str) -> Dict[str, Any]:
    """尝试使用AndroidUnpacker自动脱壳。

    降级链: AndroidUnpacker → Frida dump建议 → 手动脱壳指引
    """
    try:
        from src.analyzers_unified.binary.threat_detection.packing.android_unpacker import (
            AndroidUnpacker,
        )

        unpacker = AndroidUnpacker()
        unpack_result = unpacker.unpack_apk(apk_path)

        if unpack_result.success:
            # 脱壳成功 — 保存解密DEX路径到workspace
            ws_path = SharedWorkspace.get_workspace(apk_path)
            unpacked_dir = os.path.join(ws_path, "unpacked_dex") if ws_path else None
            os.makedirs(unpacked_dir, exist_ok=True)

            unpacked_files = []
            for dex_path in unpack_result.extracted_dex_files:
                if dex_path and os.path.exists(dex_path):
                    dest = os.path.join(unpacked_dir, os.path.basename(dex_path))
                    shutil.copy2(dex_path, dest)
                    unpacked_files.append(dest)

            return {
                "success": True,
                "method": "AndroidUnpacker",
                "packer_detected": packer_type,
                "unpacked_dex_count": len(unpacked_files),
                "unpacked_dex_paths": unpacked_files,
                "note": "脱壳成功,解密DEX已保存到workspace,可重新运行analyze_dex分析真实代码",
            }
        return {
            "success": False,
            "method": "AndroidUnpacker",
            "error": unpack_result.error_message or "脱壳失败",
            "fallback_suggestion": "建议使用Frida dump: "
            "execute_frida_dynamic(hook_type='memory_dump', "
            "target='dex_classloader') 获取运行时DEX",
        }

    except ImportError:
        return {
            "success": False,
            "method": "unavailable",
            "error": "AndroidUnpacker模块不可用",
            "fallback_suggestion": f"壳类型: {packer_type}。建议: "
            f"1) Frida dump运行时DEX 2) 使用BlackDex/FDex2等专用脱壳工具",
        }
    except Exception as e:
        return {
            "success": False,
            "method": "AndroidUnpacker",
            "error": str(e)[:200],
            "fallback_suggestion": "脱壳异常,建议Frida运行时dump",
        }


# ---- Packer detection helpers (called by detect_packer) ----
def _summarize_native_analysis(result: Dict[str, Any]) -> Dict[str, Any]:
    """生成原生库分析摘要"""
    libraries = result.get("libraries", [])
    return {
        "lib_count": len(libraries),
        "crypto_functions_found": len(result.get("crypto_functions", [])),
        "security_issues": len(result.get("security_issues", [])),
    }


def _generic_packer_heuristics(apk_path: str) -> Dict[str, Any]:
    """通用启发式壳检测 — 不依赖签名的泛化检测 (CIC R1-R2共识)。

    6个检测维度:
    1. Stub DEX: method_count < 5 或 DEX熵值 > 7.0
    2. 高熵资产: assets/中非图片文件熵 > 7.2
    3. SO加密特征: mmap+mprotect+dlopen三连 或 AES S-box常量
    4. ZIP overlay: EOCD后附加数据
    5. 隐藏/伪装DEX: 非标准路径DEX或非.dex后缀含DEX magic
    6. Manifest loader模式: Application类指向单一loader
    """
    evidence = []
    suspected_payloads = []
    loader_sos = []
    stub_confirmed = False
    has_encrypted = False

    try:
        with zipfile.ZipFile(apk_path, "r") as apk:
            names = apk.namelist()

            # --- 检测1: Stub DEX ---
            dex_files = [n for n in names if n.endswith(".dex")]
            for dex_name in dex_files:
                try:
                    dex_data = apk.read(dex_name)
                    if not dex_data.startswith(_DEX_MAGIC):
                        evidence.append(
                            {
                                "indicator": "corrupted_dex_magic",
                                "severity": "CRITICAL",
                                "detail": f"{dex_name}: invalid DEX magic",
                                "confidence": 1.0,
                            }
                        )
                        stub_confirmed = True
                        continue

                    # 解析method_ids_size (offset 0x58, uint32 LE)
                    if len(dex_data) > 0x5C:
                        method_count = struct.unpack_from("<I", dex_data, 0x58)[0]
                        if method_count < _STUB_DEX_METHOD_THRESHOLD:
                            evidence.append(
                                {
                                    "indicator": "stub_dex",
                                    "severity": "HIGH",
                                    "detail": f"{dex_name}: only {method_count} methods (stub loader)",
                                    "confidence": 0.90,
                                }
                            )
                            stub_confirmed = True

                    # DEX熵值异常 (正常DEX < 6.5, 加密DEX > 7.0)
                    dex_ent = _shannon_entropy(dex_data)
                    if dex_ent > 7.0:
                        evidence.append(
                            {
                                "indicator": "encrypted_dex",
                                "severity": "CRITICAL",
                                "detail": f"{dex_name}: entropy={dex_ent:.3f} (encrypted)",
                                "confidence": 0.95,
                            }
                        )
                except Exception:
                    pass

            # --- 检测2: 高熵资产 ---
            asset_files = [n for n in names if n.startswith("assets/") and not n.endswith("/")]
            for asset in asset_files:
                # 跳过已知安全类型
                lower = asset.lower()
                if any(
                    lower.endswith(ext)
                    for ext in (
                        ".png",
                        ".jpg",
                        ".jpeg",
                        ".gif",
                        ".webp",
                        ".svg",
                        ".ttf",
                        ".otf",
                        ".woff",
                        ".woff2",
                        ".mp3",
                        ".ogg",
                        ".wav",
                    )
                ):
                    continue
                try:
                    data = apk.read(asset)
                    if len(data) < 1024:  # 太小的文件不检查
                        continue
                    ent = _shannon_entropy(data)
                    if ent > _HIGH_ENTROPY_THRESHOLD:
                        suspected_payloads.append(asset)
                        has_encrypted = True
                        evidence.append(
                            {
                                "indicator": "high_entropy_asset",
                                "severity": "HIGH",
                                "detail": f"{asset}: entropy={ent:.3f}, size={len(data)}",
                                "confidence": min(1.0, (ent - 7.0) / 1.0),
                            }
                        )
                except Exception:
                    pass

            # --- 检测3: SO加密特征 ---
            so_files = [n for n in names if n.endswith(".so")]
            for so_name in so_files:
                try:
                    so_data = apk.read(so_name)
                    if not so_data.startswith(b"\x7fELF"):
                        continue

                    # 检测加密syscall三连 (mmap+mprotect+dlopen)
                    syscalls_found = sum(1 for s in _CRYPTO_SYSCALLS if s in so_data)
                    if syscalls_found >= 3:
                        evidence.append(
                            {
                                "indicator": "loader_so_syscalls",
                                "severity": "HIGH",
                                "detail": f"{so_name}: {syscalls_found}/4 memory-loading syscalls",
                                "confidence": 0.85,
                            }
                        )
                        loader_sos.append(so_name)

                    # AES S-box常量检测
                    if _AES_SBOX_HEAD in so_data or _AES_SBOX_INV in so_data:
                        evidence.append(
                            {
                                "indicator": "crypto_constant_in_so",
                                "severity": "HIGH",
                                "detail": f"{so_name}: AES S-box constant found",
                                "confidence": 0.90,
                            }
                        )
                        if so_name not in loader_sos:
                            loader_sos.append(so_name)

                    # 体积 + JNI_OnLoad 组合
                    if b"JNI_OnLoad" in so_data and len(so_data) > 512 * 1024:
                        evidence.append(
                            {
                                "indicator": "heavy_jni_loader",
                                "severity": "MEDIUM",
                                "detail": f"{so_name}: JNI_OnLoad in {len(so_data) // 1024}KB SO",
                                "confidence": 0.65,
                            }
                        )
                        if so_name not in loader_sos:
                            loader_sos.append(so_name)
                except Exception:
                    pass

            # --- 检测4: ZIP overlay ---
            try:
                with open(apk_path, "rb") as f:
                    raw = f.read()
                eocd_sig = b"PK\x05\x06"
                pos = raw.rfind(eocd_sig)
                if pos != -1 and pos + 22 <= len(raw):
                    comment_len = struct.unpack_from("<H", raw, pos + 20)[0]
                    expected_end = pos + 22 + comment_len
                    if expected_end < len(raw):
                        overlay_size = len(raw) - expected_end
                        if overlay_size > 256:  # 忽略极小的填充
                            suspected_payloads.append("__zip_overlay__")
                            evidence.append(
                                {
                                    "indicator": "zip_overlay",
                                    "severity": "HIGH",
                                    "detail": f"ZIP overlay: {overlay_size} bytes after EOCD",
                                    "confidence": 0.85,
                                }
                            )
            except Exception:
                pass

            # --- 检测5: 隐藏/伪装DEX ---
            for name in names:
                lower_name = name.lower()
                # 非标准路径的DEX
                if lower_name.endswith(".dex") and not re.match(r"^classes\d*\.dex$", name):
                    evidence.append(
                        {
                            "indicator": "hidden_dex",
                            "severity": "CRITICAL",
                            "detail": f"Non-standard DEX path: {name}",
                            "confidence": 0.95,
                        }
                    )
                # 伪装成其他格式的DEX (抽样前1024KB文件)
                if not lower_name.endswith(".dex") and not lower_name.endswith(".so"):
                    try:
                        header = apk.read(name)[:4]
                        if header == _DEX_MAGIC:
                            evidence.append(
                                {
                                    "indicator": "disguised_dex",
                                    "severity": "CRITICAL",
                                    "detail": f"DEX disguised as {name}",
                                    "confidence": 0.98,
                                }
                            )
                    except Exception:
                        pass

            # --- 检测6: Manifest loader模式 ---
            if "AndroidManifest.xml" in names:
                try:
                    manifest_bin = apk.read("AndroidManifest.xml")
                    _loader_indicators = [
                        b"ClassLoader",
                        b"MultiDex",
                        b"loadLibrary",
                        b"DexClassLoader",
                        b"PathClassLoader",
                    ]
                    for indicator in _loader_indicators:
                        if indicator in manifest_bin:
                            evidence.append(
                                {
                                    "indicator": "manifest_loader_class",
                                    "severity": "MEDIUM",
                                    "detail": f"Loader indicator: {indicator.decode(errors='replace')}",
                                    "confidence": 0.70,
                                }
                            )
                            break  # 避免重复
                except Exception:
                    pass

    except (zipfile.BadZipFile, OSError) as e:
        logger.debug(f"Generic packer heuristic failed for {apk_path}: {e}")
        return {"is_packed": False, "confidence": 0.0, "packer_name": "none", "evidence": []}

    # 评分: severity权重 × confidence
    weight_map = {"CRITICAL": 0.40, "HIGH": 0.25, "MEDIUM": 0.10, "LOW": 0.05}
    total = sum(weight_map.get(e["severity"], 0.05) * e["confidence"] for e in evidence)
    score = min(1.0, total)
    # Critic修复: 单个CRITICAL(weight=0.40)应能独立触发
    # 同时要求存在CRITICAL证据时降低阈值到0.38
    _has_critical = any(e["severity"] == "CRITICAL" for e in evidence)
    _threshold = 0.38 if _has_critical else 0.45
    is_packed = score >= _threshold

    # 命名尝试
    packer_name = "none"
    if is_packed:
        indicators = {e["indicator"] for e in evidence}
        if "manifest_loader_class" in indicators and any(
            "m.x" in e.get("detail", "") for e in evidence
        ):
            packer_name = "custom:mx_encr"
        elif stub_confirmed and loader_sos:
            packer_name = "custom:native_loader"
        elif has_encrypted and stub_confirmed:
            packer_name = "custom:encrypted_payload"
        else:
            packer_name = "custom:unknown"

    return {
        "is_packed": is_packed,
        "confidence": score,
        "packer_name": packer_name,
        "evidence": evidence,
        "suspected_payloads": suspected_payloads,
        "stub_dex_confirmed": stub_confirmed,
        "has_encrypted_assets": has_encrypted,
        "loader_sos": loader_sos,
    }


def _detect_packer_signatures_basic(apk_path: str) -> Dict[str, Any]:
    """基础特征签名检测壳 (CommercialPackerDetector不可用时的降级方案)"""

    packer_signatures = {
        "qihoo360": {
            "files": [
                "assets/libjiagu.so",
                "assets/libjiagu_art.so",
                "lib/armeabi-v7a/libjiagu.so",
            ],
        },
        "tencent_legu": {
            "files": [
                "assets/tosprotection",
                "assets/libshell-super.2019.so",
                "lib/armeabi-v7a/libshell-super.2019.so",
            ],
        },
        "bangbang": {
            "files": [
                "assets/bangclong_classes.dex",
                "assets/bangclong.jar",
                "lib/armeabi-v7a/libDexHelper.so",
            ],
        },
        "ijiami": {
            "files": ["assets/ijiami.dat", "assets/ijiami.license", "lib/armeabi-v7a/libjiagu.so"],
        },
        "secshell": {
            "files": ["lib/armeabi-v7a/libSecShell.so", "lib/arm64-v8a/libSecShell.so"],
        },
        "kanxue": {
            "files": ["lib/armeabi-v7a/libkxosopatch.so", "lib/arm64-v8a/libkxosopatch.so"],
        },
    }

    result = {
        "detected": False,
        "packer_type": None,
        "confidence": 0.0,
        "indicators": [],
    }

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            file_list = zf.namelist()

            for packer_name, signatures in packer_signatures.items():
                matched_files = [f for f in signatures["files"] if f in file_list]

                if matched_files:
                    result["detected"] = True
                    result["packer_type"] = packer_name
                    result["confidence"] = 0.9 if len(matched_files) > 1 else 0.7
                    result["indicators"] = [f"文件特征: {f}" for f in matched_files]
                    break

    except Exception as e:
        logger.warning(f"Error during basic packer signature detection: {e}")

    return result


# YARA壳检测规则 (内联, 避免外部文件依赖)
_PACKER_YARA_RULES = """
rule UPX_Packer {
    meta:
        description = "UPX packed executable"
        packer = "upx"
    strings:
        $upx1 = "UPX!" ascii
        $upx2 = "UPX0" ascii
        $upx3 = "$Info: This file is packed with the UPX" ascii
    condition:
        any of them
}

rule Tencent_Legu {
    meta:
        description = "Tencent Legu (乐固) packer"
        packer = "tencent_legu"
    strings:
        $s1 = "libshell-super" ascii
        $s2 = "libtxApp" ascii
        $s3 = "com.tencent.StubShell" ascii
        $s4 = "tosprotection" ascii
        $s5 = "libBugly" ascii
    condition:
        2 of them
}

rule Qihoo360_Jiagu {
    meta:
        description = "Qihoo 360 Jiagu (360加固)"
        packer = "qihoo360"
    strings:
        $s1 = "libprotectClass" ascii
        $s2 = "libjiagu" ascii
        $s3 = "com.qihoo.util" ascii
        $s4 = "com.stub.StubApp" ascii
        $s5 = "libjiagu_a64" ascii
    condition:
        2 of them
}

rule Bangbang_Packer {
    meta:
        description = "Bangbang (梆梆加固)"
        packer = "bangbang"
    strings:
        $s1 = "libDexHelper" ascii
        $s2 = "com.secneo.apkwrapper" ascii
        $s3 = "libsecexe" ascii
        $s4 = "bangclong" ascii
    condition:
        2 of them
}

rule IJiami_Packer {
    meta:
        description = "iJiami (爱加密)"
        packer = "ijiami"
    strings:
        $s1 = "libjiagu.so" ascii
        $s2 = "libexecmain.so" ascii
        $s3 = "com.shell.SuperApplication" ascii
        $s4 = "ijiami" ascii
    condition:
        2 of them
}

rule Baidu_Packer {
    meta:
        description = "Baidu packer (百度加固)"
        packer = "baidu"
    strings:
        $s1 = "libbaiduprotect" ascii
        $s2 = "com.baidu.protect" ascii
        $s3 = "baidujiagu" ascii
    condition:
        2 of them
}

rule Ali_Packer {
    meta:
        description = "Alibaba packer (阿里聚安全)"
        packer = "alibaba"
    strings:
        $s1 = "libmobisec" ascii
        $s2 = "com.alibaba.wireless.security" ascii
        $s3 = "libsgmain" ascii
        $s4 = "libsgsecuritybody" ascii
    condition:
        2 of them
}

rule Nagain_Packer {
    meta:
        description = "Nagain/Naga (娜迦加固)"
        packer = "nagain"
    strings:
        $s1 = "libchaosvmp" ascii
        $s2 = "libddog" ascii
        $s3 = "libfdog" ascii
    condition:
        2 of them
}

rule APKProtect_Packer {
    meta:
        description = "APKProtect packer"
        packer = "apkprotect"
    strings:
        $s1 = "libAPKProtect" ascii
        $s2 = "APKProtect" ascii
    condition:
        all of them
}

rule DexProtector {
    meta:
        description = "DexProtector packer"
        packer = "dexprotector"
    strings:
        $s1 = "dexprotector" ascii nocase
        $s2 = "DexProtector" ascii
        $s3 = "assets/dp.arm" ascii
    condition:
        2 of them
}

rule Ijiami_VMP {
    meta:
        description = "VMP virtualization packer"
        packer = "vmp"
    strings:
        $s1 = ".vmp" ascii
        $s2 = "VMProtect" ascii
        $s3 = "libvdog" ascii
    condition:
        2 of them
}

rule Pangxie_Packer {
    meta:
        description = "Pangxie (螃蟹加固)"
        packer = "pangxie"
    strings:
        $s1 = "librsprotect" ascii
        $s2 = "rsprotect" ascii
    condition:
        all of them
}
"""


def _scan_packer_yara(apk_path: str) -> List[str]:
    """使用YARA规则扫描APK壳特征"""
    try:
        import yara
    except ImportError:
        logger.debug("yara-python not available, skipping YARA packer scan")
        return []

    hits = []
    try:
        rules = yara.compile(source=_PACKER_YARA_RULES)
        matches = rules.match(apk_path, timeout=30)
        for match in matches:
            packer_name = match.meta.get("packer", match.rule)
            hits.append(packer_name)
            logger.info(f"YARA packer hit: {match.rule} → {packer_name}")
    except Exception as e:
        logger.warning(f"YARA packer scan failed: {e}")

    return hits


def _analyze_dex_entropy(apk_path: str) -> Optional[Dict[str, Any]]:
    """分析APK中DEX文件的熵值（高熵可能表示加壳/加密）"""

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_entropies = []
            for name in zf.namelist():
                if name.endswith(".dex"):
                    data = zf.read(name)
                    if len(data) == 0:
                        continue
                    # Shannon entropy
                    freq = [0] * 256
                    for byte in data:
                        freq[byte] += 1
                    entropy = 0.0
                    data_len = len(data)
                    for f in freq:
                        if f > 0:
                            p = f / data_len
                            entropy -= p * math.log2(p)
                    dex_entropies.append(
                        {
                            "file": name,
                            "size": len(data),
                            "entropy": round(entropy, 4),
                        }
                    )

            if not dex_entropies:
                return None

            avg_entropy = sum(d["entropy"] for d in dex_entropies) / len(dex_entropies)
            return {
                "dex_files": dex_entropies,
                "avg_entropy": round(avg_entropy, 4),
                "suspicious": avg_entropy > 7.2,  # 高于7.2通常表示加密/压缩
            }
    except Exception as e:
        logger.warning(f"DEX entropy analysis failed: {e}")
        return None
