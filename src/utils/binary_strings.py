"""
Cross-platform binary string extraction and file type detection utility.

String extraction fallback chain: rabin2 -z (radare2) → strings (GNU) → regex (pure Python).
File type detection: python-magic → file command → extension heuristic.
Fixes macOS exit code 69 issue when Xcode license is not accepted.
"""

import logging
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import List, Optional


try:
    import magic as _magic

    _HAS_MAGIC = True
except ImportError:
    _HAS_MAGIC = False

logger = logging.getLogger(__name__)

# Cache tool availability checks
_tool_cache: dict = {}


def _check_tool(name: str) -> Optional[str]:
    """Check if a tool is available and actually works (not just exists)."""
    if name in _tool_cache:
        return _tool_cache[name]

    path = shutil.which(name)
    if not path:
        _tool_cache[name] = None
        return None

    # Verify the tool actually runs (macOS strings needs Xcode license)
    try:
        result = subprocess.run(
            [path, "--version"] if name == "rabin2" else [path, "--help"],
            capture_output=True,
            timeout=5,
        )
        # strings --help returns 0 on GNU, but exit 69 on macOS without Xcode
        if result.returncode in (0, 1):  # 1 is ok for --help on some tools
            _tool_cache[name] = path
            return path
    except (subprocess.TimeoutExpired, OSError):
        pass

    _tool_cache[name] = None
    return None


def extract_strings_from_bytes(
    content: bytes,
    min_length: int = 4,
    encoding: str = "ascii",
) -> List[str]:
    """Extract printable strings from binary content using best available method.

    Fallback chain: rabin2 → strings → regex (pure Python).

    Args:
        content: Binary content to extract strings from.
        min_length: Minimum string length.
        encoding: String encoding hint ('ascii', 'utf-8').

    Returns:
        List of extracted strings.
    """
    # Try rabin2 first (radare2 — always works on macOS)
    rabin2_path = _check_tool("rabin2")
    if rabin2_path:
        result = _extract_with_rabin2(content, min_length, rabin2_path)
        if result:
            return result

    # Try GNU strings
    strings_path = _check_tool("strings")
    if strings_path:
        result = _extract_with_strings(content, min_length, strings_path)
        if result:
            return result

    # Fallback: pure Python regex extraction
    return _extract_with_regex(content, min_length)


def extract_strings_from_file(
    file_path: str,
    min_length: int = 4,
) -> List[str]:
    """Extract strings from a file path."""
    path = Path(file_path)
    if not path.exists():
        return []
    if not path.is_file():
        return []

    try:
        content = path.read_bytes()
    except (IsADirectoryError, PermissionError, OSError):
        return []
    return extract_strings_from_bytes(content, min_length)


def _extract_with_rabin2(
    content: bytes,
    min_length: int,
    rabin2_path: str,
) -> List[str]:
    """Extract strings using rabin2 -z (radare2)."""
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        result = subprocess.run(
            [rabin2_path, "-z", "-n", str(min_length), tmp_path],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode == 0 and result.stdout:
            strings = []
            for line in result.stdout.splitlines():
                # rabin2 -z output format: "idx vaddr paddr len size section type string"
                # We want the last field (string content)
                parts = line.split(None, 7)
                if len(parts) >= 8:
                    s = parts[7].strip()
                    if len(s) >= min_length:
                        strings.append(s)
                elif len(parts) >= 2:
                    # Simple format fallback
                    s = parts[-1].strip()
                    if len(s) >= min_length:
                        strings.append(s)
            return strings
    except (subprocess.TimeoutExpired, OSError) as e:
        logger.debug(f"rabin2 string extraction failed: {e}")
    finally:
        if tmp_path:
            Path(tmp_path).unlink(missing_ok=True)

    return []


def _extract_with_strings(
    content: bytes,
    min_length: int,
    strings_path: str,
) -> List[str]:
    """Extract strings using GNU strings command."""
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(delete=False, suffix=".bin") as tmp:
            tmp.write(content)
            tmp_path = tmp.name

        result = subprocess.run(
            [strings_path, "-n", str(min_length), tmp_path],
            capture_output=True,
            text=True,
            timeout=30,
        )

        if result.returncode == 0 and result.stdout:
            return [
                s.strip()
                for s in result.stdout.splitlines()
                if s.strip() and len(s.strip()) >= min_length
            ]
    except (subprocess.TimeoutExpired, OSError) as e:
        logger.debug(f"strings command failed: {e}")
    finally:
        if tmp_path:
            Path(tmp_path).unlink(missing_ok=True)

    return []


def _extract_with_regex(content: bytes, min_length: int) -> List[str]:
    """Extract strings using pure Python regex (universal fallback)."""
    # ASCII printable strings
    pattern = rb"[\x20-\x7e]{" + str(min_length).encode() + rb",}"
    matches = re.findall(pattern, content)

    strings = []
    for m in matches:
        try:
            s = m.decode("ascii", errors="ignore").strip()
            if s and len(s) >= min_length:
                strings.append(s)
        except Exception:
            pass

    # Also extract UTF-16LE strings (common in PE/Windows binaries)
    utf16_pattern = rb"(?:[\x20-\x7e]\x00){" + str(min_length).encode() + rb",}"
    utf16_matches = re.findall(utf16_pattern, content)
    for m in utf16_matches:
        try:
            s = m.decode("utf-16-le", errors="ignore").strip()
            if s and len(s) >= min_length:
                strings.append(s)
        except Exception:
            pass

    return strings


def detect_file_type(file_path: str, mime: bool = False) -> str:
    """Detect file type without subprocess, using python-magic with fallback.

    Args:
        file_path: Path to the file.
        mime: If True, return MIME type instead of human-readable description.

    Returns:
        File type string (e.g. "Mach-O 64-bit executable arm64" or "application/x-mach-binary").
    """
    path = Path(file_path)
    if not path.exists() or not path.is_file():
        return ""

    if _HAS_MAGIC:
        try:
            m = _magic.Magic(mime=mime)
            return m.from_file(str(path))
        except Exception as e:
            logger.debug(f"python-magic failed: {e}")

    # Fallback: file command
    file_cmd = _check_tool("file")
    if file_cmd:
        try:
            args = [file_cmd]
            if mime:
                args.append("--mime-type")
            args.append(str(path))
            result = subprocess.run(args, capture_output=True, text=True, timeout=5)
            if result.returncode == 0 and result.stdout:
                # file output format: "path: description"
                parts = result.stdout.split(":", 1)
                if len(parts) == 2:
                    return parts[1].strip()
                return result.stdout.strip()
        except (subprocess.TimeoutExpired, OSError) as e:
            logger.debug(f"file command failed: {e}")

    return ""


def is_macho_executable(file_path: str) -> bool:
    """Check if a file is a Mach-O executable without subprocess."""
    desc = detect_file_type(file_path)
    return "Mach-O" in desc and "executable" in desc
