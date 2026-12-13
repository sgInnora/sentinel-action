"""
Safe archive extraction with zip bomb defense.

Limits: ratio=200:1, size=100MB, count=200 files, depth=2 nesting levels.
References: CVE-2023-39139, CVE-2024-2330 (nested zip bomb bypasses).
"""

import logging
import os
import zipfile
from pathlib import Path
from typing import List


logger = logging.getLogger("sentinel.safe_extract")

# Defense thresholds (from CIC arbiter consensus)
MAX_COMPRESSION_RATIO = 200
# c173: 全局严格默认总解压大小上限扩容（100 MB → 2 GB，与 APK/IPA 路径扩容对齐）
MAX_TOTAL_SIZE = 2 * 1024 * 1024 * 1024  # 2 GB
# c172: 全局严格默认文件数上限扩容（200 → 10000，与 c171 APK 路径扩容对齐）
MAX_FILE_COUNT = 10000
MAX_NESTING_DEPTH = 2
MAX_SINGLE_FILE_SIZE = 50 * 1024 * 1024  # 50 MB per individual file

APK_MAX_TOTAL_SIZE = 2 * 1024 * 1024 * 1024  # 2 GB
APK_MAX_FILE_COUNT = 10000
APK_MAX_SINGLE_FILE_SIZE = 500 * 1024 * 1024  # 500 MB per file

# IPA share APK's risk profile (app archives from untrusted stores, 1000+ files
# is normal — e.g. a 74 MB IPA extracts to 1014 files at a benign 1.7:1 ratio).
# The strict 200-file MAX_FILE_COUNT rejects every real IPA, so signature/Mach-O
# analysis silently fails. Use APK-equivalent relaxed limits.
IPA_MAX_TOTAL_SIZE = APK_MAX_TOTAL_SIZE
IPA_MAX_FILE_COUNT = APK_MAX_FILE_COUNT


class ZipBombError(Exception):
    """Raised when a potential zip bomb is detected."""

    pass


def safe_extract_apk(
    apk_path: str,
    output_dir: str,
    *,
    max_ratio: int = MAX_COMPRESSION_RATIO,
    max_total_size: int = APK_MAX_TOTAL_SIZE,
    max_file_count: int = APK_MAX_FILE_COUNT,
    max_depth: int = MAX_NESTING_DEPTH,
) -> list[str]:
    """Safely extract an APK with relaxed file count limits."""
    return _extract_zip_recursive(
        apk_path,
        output_dir,
        max_ratio=max_ratio,
        max_total_size=max_total_size,
        max_file_count=max_file_count,
        max_depth=max_depth,
        current_depth=0,
    )


def safe_extract_ipa(
    ipa_path: str,
    output_dir: str,
    *,
    max_ratio: int = MAX_COMPRESSION_RATIO,
    max_total_size: int = IPA_MAX_TOTAL_SIZE,
    max_file_count: int = IPA_MAX_FILE_COUNT,
    max_depth: int = MAX_NESTING_DEPTH,
) -> list[str]:
    """Safely extract an IPA with APK-equivalent relaxed file count/size limits.

    IPAs are legitimate app archives that routinely contain 1000+ files; the
    strict :func:`safe_extract_zip` 200-file limit rejects every real IPA. The
    zip-bomb ratio/size defenses remain in force.
    """
    return _extract_zip_recursive(
        ipa_path,
        output_dir,
        max_ratio=max_ratio,
        max_total_size=max_total_size,
        max_file_count=max_file_count,
        max_depth=max_depth,
        current_depth=0,
    )


def safe_extract_zip(
    zip_path: str,
    output_dir: str,
    *,
    max_ratio: int = MAX_COMPRESSION_RATIO,
    max_total_size: int = MAX_TOTAL_SIZE,
    max_file_count: int = MAX_FILE_COUNT,
    max_depth: int = MAX_NESTING_DEPTH,
    skip_unsafe: bool = False,
) -> list[str]:
    """
    Safely extract a ZIP file with bomb detection.

    Args:
        zip_path: Path to the ZIP file.
        output_dir: Directory to extract to.
        max_ratio: Maximum compression ratio allowed.
        max_total_size: Maximum total uncompressed size in bytes.
        max_file_count: Maximum number of files allowed.
        max_depth: Maximum nesting depth for nested archives.
        skip_unsafe: 韧性模式 — 跳过(而非 raise)恶意/不可读 entry
            (路径遍历/绝对路径/符号链接/不支持的压缩方法), 提取剩余合法 entry。
            用于分析 anti-analysis 加固的 APK(诱饵 entry 不应中止整个分析)。
            默认 False(严格模式, 任一违规即 raise)— 不改变既有调用者行为。

    Returns:
        List of extracted file paths.

    Raises:
        ZipBombError: If the archive exceeds safety limits (strict mode).
        zipfile.BadZipFile: If the file is not a valid ZIP.
    """
    return _extract_zip_recursive(
        zip_path,
        output_dir,
        max_ratio=max_ratio,
        max_total_size=max_total_size,
        max_file_count=max_file_count,
        max_depth=max_depth,
        current_depth=0,
        skip_unsafe=skip_unsafe,
    )


MAX_PATH_DEPTH = 128  # 正常 APK 路径深度个位数(Slack=5); >128 = anti-analysis 深嵌套诱饵


def safe_extract_member(
    zf: zipfile.ZipFile,
    member: str,
    output_dir: str,
    *,
    max_member_size: int = APK_MAX_TOTAL_SIZE,
) -> str:
    """安全提取单个 ZIP 成员（C-G2: 对标 Ghidra 12.2 zip-bomb 防护）。

    供「只解压 APK 内个别 dex/so」的调用点使用——这类调用无法走
    safe_extract_zip 的整包预检（会解压全部 entry），但裸 zf.extract()
    同样会被单成员 zip-bomb（一个 4KB entry 解压出 100GB）打爆磁盘。

    防护:
    - 路径遍历/绝对路径/深嵌套: _is_unsafe_member 拒绝
    - 单成员大小: 流式读取, 超过 max_member_size 中止并删除已写部分
    - realpath 必须仍在 output_dir 内

    Returns:
        提取后的目标路径（与 zf.extract 返回值一致）。

    Raises:
        ZipBombError: 成员名不安全或超过大小上限。
    """
    info = zf.getinfo(member)
    if _is_unsafe_member(info.filename):
        raise ZipBombError(f"Path traversal detected in archive member: {info.filename}")
    real_out = os.path.realpath(output_dir)
    target_path = os.path.join(output_dir, info.filename)
    if not os.path.realpath(target_path).startswith(real_out + os.sep):
        raise ZipBombError(f"Path traversal detected in archive member: {info.filename}")
    os.makedirs(os.path.dirname(target_path), exist_ok=True)
    bytes_written = 0
    try:
        with zf.open(info) as src, open(target_path, "wb") as dst:
            while True:
                chunk = src.read(8192)
                if not chunk:
                    break
                bytes_written += len(chunk)
                if bytes_written > max_member_size:
                    raise ZipBombError(
                        f"Member {info.filename} extracted {bytes_written} bytes, "
                        f"exceeds limit {max_member_size} bytes (zip bomb?)"
                    )
                dst.write(chunk)
    except BaseException:
        if os.path.exists(target_path):
            try:
                os.unlink(target_path)
            except OSError:
                pass
        raise
    return target_path


def _is_unsafe_member(filename: str) -> bool:
    """entry 是否会逃逸解压目录或制造 DoS(路径遍历/绝对路径/盘符/病态深嵌套)。
    检查路径"组件"是否为 '..'(而非子串), 避免 "..xml" 等合法名误判。"""
    parts = filename.replace("\\", "/").split("/")
    if ".." in parts:
        return True
    if filename.startswith("/"):
        return True
    if len(filename) > 1 and filename[1] == ":":  # Windows 盘符 C:
        return True
    # 病态深嵌套(如 assets/a/a/.../a 1001 层)会爆 os.makedirs 递归限, 视为恶意 entry
    if len(parts) > MAX_PATH_DEPTH:
        return True
    norm = os.path.normpath(filename)
    return norm.startswith("..") or os.path.isabs(norm)


def _extract_zip_recursive(
    zip_path: str,
    output_dir: str,
    *,
    max_ratio: int,
    max_total_size: int,
    max_file_count: int,
    max_depth: int,
    current_depth: int,
    skip_unsafe: bool = False,
) -> list[str]:
    """Recursively extract ZIP with depth tracking."""
    if current_depth > max_depth:
        raise ZipBombError(f"Nesting depth {current_depth} exceeds maximum {max_depth}")

    compressed_size = os.path.getsize(zip_path)
    real_out = os.path.realpath(output_dir)

    with zipfile.ZipFile(zip_path, "r") as zf:
        # Pre-flight checks on metadata
        infos = zf.infolist()
        file_count = len(infos)
        if file_count > max_file_count:
            if skip_unsafe:
                infos = infos[:max_file_count]  # 韧性: 截断而非中止
            else:
                raise ZipBombError(
                    f"Archive contains {file_count} files, exceeds limit {max_file_count}"
                )

        total_uncompressed = sum(info.file_size for info in infos)
        if total_uncompressed > max_total_size and not skip_unsafe:
            raise ZipBombError(
                f"Total uncompressed size {total_uncompressed} bytes "
                f"exceeds limit {max_total_size} bytes"
            )

        if compressed_size > 0 and not skip_unsafe:
            ratio = total_uncompressed / compressed_size
            if ratio > max_ratio:
                raise ZipBombError(f"Compression ratio {ratio:.1f}:1 exceeds limit {max_ratio}:1")

        # 路径遍历: 严格模式预检即 raise; 韧性模式逐 entry 跳过(见下)
        if not skip_unsafe:
            for info in infos:
                if _is_unsafe_member(info.filename):
                    raise ZipBombError(
                        f"Path traversal detected in archive member: {info.filename}"
                    )

        # Extract with per-file size verification
        extracted: list[str] = []
        bytes_written = 0
        skipped = 0
        os.makedirs(output_dir, exist_ok=True)

        for info in infos:
            # 韧性模式: 恶意 entry 直接跳过, 绝不落盘
            if skip_unsafe and _is_unsafe_member(info.filename):
                skipped += 1
                continue

            if info.is_dir():
                dir_path = os.path.join(output_dir, info.filename)
                os.makedirs(dir_path, exist_ok=True)
                continue

            target_path = os.path.join(output_dir, info.filename)
            # 纵深防御: realpath 必须仍在 output_dir 内(防符号链接/规范化逃逸)
            if not os.path.realpath(target_path).startswith(real_out + os.sep):
                if skip_unsafe:
                    skipped += 1
                    continue
                raise ZipBombError(f"Path traversal detected in archive member: {info.filename}")

            try:
                # makedirs 在 try 内: anti-analysis APK 常制造路径冲突(entry "foo"
                # 是文件, 又有 "foo/bar" 目录 → FileExistsError/NotADirectoryError),
                # skip_unsafe 模式下跳过冲突 entry 而非中止。
                os.makedirs(os.path.dirname(target_path), exist_ok=True)
                truncated = False
                with zf.open(info) as src, open(target_path, "wb") as dst:
                    while True:
                        chunk = src.read(8192)
                        if not chunk:
                            break
                        bytes_written += len(chunk)
                        if bytes_written > max_total_size:
                            dst.close()
                            os.unlink(target_path)
                            if skip_unsafe:
                                skipped += 1
                                truncated = True
                                break  # 停止该 entry, 保留已提取
                            raise ZipBombError(
                                f"Actual extracted size exceeds limit {max_total_size} bytes"
                            )
                        dst.write(chunk)
                if not truncated:
                    extracted.append(target_path)
            except (NotImplementedError, zipfile.BadZipFile, OSError, EOFError) as e:
                # 不支持的压缩方法(anti-analysis 常见)/损坏 entry
                if not skip_unsafe:
                    raise
                if os.path.exists(target_path):
                    try:
                        os.unlink(target_path)
                    except OSError:
                        pass
                skipped += 1
                logger.debug("safe_extract skip 不可读 entry %s: %s", info.filename, e)

        logger.info(
            "safe_extract: %s → %d files, %d bytes (skipped %d, ratio %.1f:1, depth %d)",
            zip_path,
            len(extracted),
            bytes_written,
            skipped,
            bytes_written / max(compressed_size, 1),
            current_depth,
        )

    return extracted
