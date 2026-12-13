"""Unity xLua/tolua Lua 脚本提取器 (UnityPy AssetBundle → TextAsset).

实现 top20 gap #20 的提取层。Unity 手游 (xLua/tolua) 把 Lua 脚本打包进
UnityFS AssetBundle (常见扩展名 .lua.bytes / .luabytes), TextAsset 内即 Lua。

诚实边界 (backend_status 三态, 反欺骗铁律):
  - 检测 (detection)      : 文件名/魔数, static
  - 提取 (extraction)     : UnityPy 真实解析 UnityFS bundle 取 TextAsset 字节, real
  - 反编译 (decompilation): **unavailable** — 标准 Lua 字节码需 unluac.jar (未集成);
    自定义加密 (如 DXGAME 头) 需运行时密钥/动态分析, 静态不可还原。绝不伪造还原。

真机验证: dx_dexin.apk (com.dx Unity il2cpp + libxlua.so) 的 .luabytes 经本模块
UnityPy 提取出 TextAsset, 内层 Lua 为自定义 DXGAME 加密 → 正确归类 encrypted。
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


# 标准 Lua 5.x 字节码魔数
LUA_BYTECODE_MAGIC = b"\x1bLua"
# LuaJIT 字节码魔数 (xLua 默认后端; 首四字节 ESC L J <version>)
LUAJIT_MAGIC = b"\x1bLJ"
# Lua 5.x chunk 头在版本/格式字节之后的固定校验串
LUA_CHUNK_TAIL = b"\x19\x93\r\n\x1a\n"
# LuaJIT 头 flags 位
LUAJIT_FLAGS = {"strip": 0x01, "ffi": 0x02, "fr2": 0x04}
# Lua 源码常见关键字 (用于 source 判定佐证)
_LUA_KEYWORDS = (b"function", b"local", b"require", b"return", b"end", b"then")


@dataclass
class LuaScript:
    name: str
    size: int
    sha256: str
    kind: str  # source | bytecode | luajit | encrypted | empty
    decompilable: bool  # 是否可静态还原 (仅 source=True; bytecode/encrypted=False)
    decompile_status: str  # available | needs_unluac | needs_luajit_tool | needs_runtime_key | n/a
    extracted_path: Optional[str] = None


@dataclass
class UnityLuaReport:
    target: str
    unitypy_available: bool = True
    total_text_assets: int = 0
    scripts: list[LuaScript] = field(default_factory=list)
    source_count: int = 0
    bytecode_count: int = 0
    luajit_count: int = 0
    encrypted_count: int = 0
    backend_status: str = "real"  # 提取后端 (UnityPy 真实解析)
    decompilation_status: str = "unavailable"  # 反编译能力 (诚实: 未集成 unluac/无运行时密钥)
    notes: str = ""
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "unitypy_available": self.unitypy_available,
            "total_text_assets": self.total_text_assets,
            "scripts": [
                {
                    "name": s.name,
                    "size": s.size,
                    "sha256": s.sha256,
                    "kind": s.kind,
                    "decompilable": s.decompilable,
                    "decompile_status": s.decompile_status,
                    "extracted_path": s.extracted_path,
                }
                for s in self.scripts
            ],
            "source_count": self.source_count,
            "bytecode_count": self.bytecode_count,
            "luajit_count": self.luajit_count,
            "encrypted_count": self.encrypted_count,
            "backend_status": self.backend_status,
            "decompilation_status": self.decompilation_status,
            "notes": self.notes,
            "error": self.error,
        }


def parse_lua_blob_header(data: bytes) -> dict[str, Any]:
    """解析 Lua blob 头, 返回可核验的结构而不是「看起来像什么」。

    支持 Lua 5.1-5.4 chunk 头与 LuaJIT (xLua 默认后端) 头。任何越界/不匹配都写进
    ``errors`` 而**不抛异常**: 样本是被分析对象, 畸形头是常态而不是程序错误。

    关键区分: LuaJIT 字节码既不是 ``\\x1bLua`` 也不可打印, 只看「像不像字节码」会把它
    误判成加密 blob。xLua 项目默认就是 LuaJIT, 所以这个区分决定后续能不能给出正确的
    「需要什么工具」结论。
    """
    result: dict[str, Any] = {
        "format": "empty" if not data else "unknown",
        "version": None,
        "format_version": None,
        "endianness": None,
        "sizes": {},
        "luajit": {},
        "errors": [],
    }
    if not data:
        return result

    if data[:3] == LUAJIT_MAGIC:
        result["format"] = "luajit"
        result["version"] = data[3] if len(data) > 3 else None
        # LuaJIT 在版本字节之后是 uleb128 flags
        flags = 0
        shift = 0
        index = 4
        while index < len(data) and index < 9:
            byte = data[index]
            flags |= (byte & 0x7F) << shift
            shift += 7
            index += 1
            if not byte & 0x80:
                break
        else:
            if index >= len(data):
                result["errors"].append("luajit flags truncated")
        result["luajit"] = {
            "version": result["version"],
            "flags": flags,
            **{name: bool(flags & bit) for name, bit in LUAJIT_FLAGS.items()},
        }
        if result["version"] != 2:
            result["errors"].append(f"unexpected luajit bytecode version {result['version']}")
        return result

    if data[:4] == LUA_BYTECODE_MAGIC:
        result["format"] = "lua"
        if len(data) < 12:
            result["errors"].append("chunk header truncated")
            return result
        version = data[4]
        result["version"] = version
        result["format_version"] = data[5]
        if version in (0x51, 0x52):
            # 5.1/5.2: version, format, endianness, then five size bytes.
            endian = data[6] if len(data) > 6 else None
            result["endianness"] = (
                {1: "little", 0: "big"}.get(endian) if endian is not None else None
            )
            if result["endianness"] is None:
                result["errors"].append(f"invalid endianness byte {endian}")
            names = ("int", "size_t", "instruction", "lua_Number", "integral")
            base = 7
        elif version in (0x53, 0x54):
            # 5.3/5.4: version, format, six integrity bytes, then the sizes (no endianness byte).
            if data[6:12] != LUA_CHUNK_TAIL:
                result["errors"].append("chunk integrity bytes missing")
            names = ("int", "size_t", "instruction", "lua_Integer", "lua_Number", "integral")
            base = 12
        else:
            result["errors"].append(f"unknown lua version byte 0x{version:02x}")
            return result
        for position, name in enumerate(names):
            offset = base + position
            if offset < len(data):
                result["sizes"][name] = data[offset]
            else:
                result["errors"].append(f"size byte {name} truncated")
        return result

    head = data[:512]
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    if head and printable / len(head) >= 0.90:
        result["format"] = "source"
    return result


def classify_lua_blob(data: bytes) -> str:
    """静态判定 Lua blob 类别: source | bytecode | luajit | encrypted | empty。

    - empty:     空字节
    - bytecode:  标准 Lua 5.x 字节码 (魔数 \\x1bLua)
    - luajit:    LuaJIT 字节码 (魔数 \\x1bLJ, xLua 默认后端)
    - source:    可打印文本且含 Lua 关键字 (明文源码)
    - encrypted: 其余 (自定义编码/加密, 如 xLua 自定义头 DXGAME)
    """
    if not data:
        return "empty"
    if data[:3] == LUAJIT_MAGIC:
        return "luajit"
    if data[:4] == LUA_BYTECODE_MAGIC:
        return "bytecode"
    head = data[:512]
    printable = sum(1 for b in head if 32 <= b < 127 or b in (9, 10, 13))
    ratio = printable / len(head)
    if ratio >= 0.90:
        low = data[:4096].lower()
        if any(kw in low for kw in _LUA_KEYWORDS):
            return "source"
        # 高可打印但无 Lua 关键字: 可能是其它文本资产, 仍按 source 处理(明文)
        return "source"
    return "encrypted"


def _decompile_status_for(kind: str) -> tuple[bool, str]:
    """返回 (是否可静态还原, 状态码) — 诚实标注, 不伪造。"""
    if kind == "source":
        return True, "available"  # 已是明文源码
    if kind == "bytecode":
        return False, "needs_unluac"  # 标准字节码需 unluac.jar (未集成)
    if kind == "luajit":
        # LuaJIT 字节码需要 LuaJIT 专用反编译器 (unluac 不认这份字节码格式)。
        return False, "needs_luajit_tool"
    if kind == "encrypted":
        return False, "needs_runtime_key"  # 自定义加密需运行时密钥/动态分析
    return False, "n/a"


def _read_text_asset(obj: Any) -> tuple[str, bytes]:
    """从 UnityPy TextAsset 对象读取 (name, raw_bytes), 兼容多版本 API。"""
    data = obj.read()
    name = getattr(data, "m_Name", None) or getattr(data, "name", None) or "unnamed"
    script = getattr(data, "m_Script", None)
    if script is None:
        script = getattr(data, "script", b"")
    if isinstance(script, str):
        raw = script.encode("utf-8", "surrogateescape")
    else:
        raw = bytes(script) if script else b""
    return str(name), raw


def extract_unity_lua_scripts(
    target: str | Path,
    output_dir: Optional[str | Path] = None,
    max_scripts: int = 2000,
) -> UnityLuaReport:
    """从 Unity AssetBundle (UnityFS) 提取 Lua TextAsset 并分类。

    Args:
        target: AssetBundle 文件 (.luabytes/.lua.bytes/.bundle) 或资产文件/目录。
        output_dir: 若给定, 把提取的脚本字节写入该目录 (供后续分析)。
        max_scripts: 提取上限 (防超大 bundle 内存膨胀)。
    """
    target = Path(target)
    report = UnityLuaReport(target=str(target))

    try:
        import UnityPy  # noqa: N813
    except ImportError:
        report.unitypy_available = False
        report.backend_status = "unavailable"
        report.error = "UnityPy 未安装 (pip install UnityPy); 无法解析 AssetBundle"
        return report

    if not target.exists():
        report.error = f"target 不存在: {target}"
        report.backend_status = "unavailable"
        return report

    out_path = Path(output_dir) if output_dir else None
    if out_path:
        out_path.mkdir(parents=True, exist_ok=True)

    try:
        env = UnityPy.load(str(target))
    except Exception as e:
        report.error = f"UnityPy 解析失败: {e}"
        report.backend_status = "unavailable"
        return report

    for obj in env.objects:
        if obj.type.name != "TextAsset":
            continue
        report.total_text_assets += 1
        if len(report.scripts) >= max_scripts:
            report.notes = f"达到 max_scripts={max_scripts} 上限, 部分未提取"
            break
        try:
            name, raw = _read_text_asset(obj)
        except Exception as e:  # 单个资产失败不影响整体
            report.notes = (report.notes + f"; read 失败: {e}").strip("; ")
            continue

        kind = classify_lua_blob(raw)
        decompilable, dstatus = _decompile_status_for(kind)
        sha = hashlib.sha256(raw).hexdigest()

        extracted_path = None
        if out_path and raw:
            safe = name.replace("/", "_").replace("\\", "_") or sha[:16]
            fp = out_path / f"{safe}.luabin"
            fp.write_bytes(raw)
            extracted_path = str(fp)

        report.scripts.append(
            LuaScript(
                name=name,
                size=len(raw),
                sha256=sha,
                kind=kind,
                decompilable=decompilable,
                decompile_status=dstatus,
                extracted_path=extracted_path,
            )
        )
        if kind == "source":
            report.source_count += 1
        elif kind == "bytecode":
            report.bytecode_count += 1
        elif kind == "encrypted":
            report.encrypted_count += 1

    # 诚实总结
    parts = []
    if report.bytecode_count:
        parts.append(f"{report.bytecode_count} 标准字节码 (反编译需 unluac.jar, 未集成)")
    if report.encrypted_count:
        parts.append(f"{report.encrypted_count} 自定义加密 (需运行时密钥/动态分析)")
    if report.source_count:
        parts.append(f"{report.source_count} 明文源码 (已可读)")
    if parts:
        report.notes = ("; ".join(parts) + (f"; {report.notes}" if report.notes else "")).strip(
            "; "
        )
    return report


__all__ = [
    "LuaScript",
    "UnityLuaReport",
    "classify_lua_blob",
    "extract_unity_lua_scripts",
    "LUA_BYTECODE_MAGIC",
]
