"""WebViewBridgeAuditor (P3-1) — static WebView misconfiguration audit, FP-aware.

Detects the JUP-CHAIN-1 class of WebView weaknesses in decompiled code:

1. ``setWebContentsDebuggingEnabled`` — remote ADB debug of the WebView. The argument
   decides severity: a literal ``true`` is a real finding (Jupiter ``io/privy/sdk/
   webview/c.java:102`` — debug on whenever the appId is allowlisted), whereas a
   release-gated form ``(!isRelease)`` / ``(BuildConfig.DEBUG)`` is INFO (Jupiter
   ``.../jupiter/pay/webview/b.java:154`` — disabled in production). This release-gating
   nuance is the differentiator over a flat regex match (masvs_platform_analyzer).
2. ``addJavascriptInterface`` — a native bridge exposed to JS (captures the interface
   name; notes whether ``@JavascriptInterface`` annotation gates the surface).
3. ``setAllowFileAccess(true)`` / ``setAllowFileAccessFromFileURLs(true)`` /
   ``setAllowUniversalAccessFromFileURLs(true)`` — file-scheme access from the WebView.
4. ``onPageStarted``/``onPageFinished`` that inject JS (``evaluateJavascript`` /
   ``loadUrl("javascript:")``) WITHOUT a host/url allowlist check — JS injected into
   whatever page loaded, including a redirected/hostile one.

Findings are ``backend_status="static"`` and pass through ``FPSuppressionEngine`` like
all pipeline findings (these WEBVIEW_* types are not currently matched by a suppression
rule — the postMessage origin-check FP class is a separate finding_type). FP-awareness
here is at the SOURCE: release-gating (debug) and url/host guards (injection) are decided
in this auditor, not deferred to suppression.

Scope: Java/Kotlin (jadx) source syntax. Smali bytecode (register/const tracking for the
debug argument) is out of scope; generic flat smali webview checks live in
``masvs_platform_analyzer``. Cross-validated against real Jupiter Mobile.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List


# setWebContentsDebuggingEnabled(<arg>) — capture the arg (1 nested-paren level) to
# decide severity. No trailing ';' required (Kotlin .kt has none).
_DEBUG = re.compile(r"setWebContentsDebuggingEnabled\s*\(\s*((?:[^()]|\([^()]*\))*?)\s*\)")
# release/debug gating idioms inside the debug arg → benign in production. Specific
# build-config/debug-flag tokens only, NOT bare 'release'/'debug' (which also appear in
# unrelated method/class names and would wrongly downgrade a real finding).
_RELEASE_GATE = re.compile(
    r"(?i)BuildConfig\.DEBUG|BuildType\.Release|\bisDebug\b|\bisRelease\b|\bdebuggable\b|"
    r"\bisProduction\b|DEBUG_MODE|\.DEBUG\b"
)
# addJavascriptInterface(<obj>, "<name>") — first arg may be a constructor call with its
# own (up to 2-level nested) parens/commas, so balance them rather than stop at first comma.
_JS_INTERFACE = re.compile(
    r"\.addJavascriptInterface\s*\((?:[^,()]|\((?:[^()]|\([^()]*\))*\))*,\s*[\"']([^\"']+)[\"']\s*\)"
)
# file-access settings set to true
_FILE_ACCESS = re.compile(
    r"\.set(AllowFileAccessFromFileURLs|AllowUniversalAccessFromFileURLs|AllowFileAccess)\s*\(\s*true\s*\)"
)
# onPageStarted / onPageFinished method declaration (any throws clause up to the body)
_ON_PAGE = re.compile(r"\bonPage(?:Started|Finished)\s*\([^)]*\)\s*(?:throws[^{]*)?\{")
# JS injection calls: evaluateJavascript ALWAYS injects (any arg); loadUrl only when the
# argument is the javascript: scheme (a normal loadUrl(url) is navigation, not injection).
_JS_INJECT = re.compile(r"\.evaluateJavascript\s*\(|\.loadUrl\s*\(\s*[\"']?\s*javascript:")
# host/url allowlist-guard: a comparison ON a url-like variable, or a host/scheme parse.
# Deliberately NOT bare .contains/.equals (those match unrelated comparisons — analytics
# tags, MIME types — and would suppress real injections). Bias: under-suppress > miss.
_HOST_GUARD = re.compile(
    r"(?i)\b(?:url|uri|host|link|origin|domain|address|scheme)\w*\s*\.\s*"
    r"(?:startswith|endswith|contains|equals|equalsignorecase|matches|gethost)"
    r"|\bgetHost\s*\(|\bUri\.parse\s*\(|\.getScheme\s*\("
)


@dataclass
class WebViewFinding:
    finding_type: str
    severity: str
    file: str
    confidence: str = "medium"
    description: str = ""
    evidence: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, object]:
        return {
            "finding_type": self.finding_type,
            "severity": self.severity,
            "confidence": self.confidence,
            "description": self.description,
            "evidence": list(self.evidence),
            "file": self.file,
            "backend_status": "static",
        }


def _method_block(text: str, open_brace_idx: int) -> str:
    """Return the {...} block starting at open_brace_idx (brace-balanced), skipping
    braces inside string/char literals and // and /* */ comments so a '}' inside a
    string constant cannot prematurely terminate (or a '{' over-extend) the block."""
    depth = 0
    i = open_brace_idx
    n = len(text)
    in_str: str | None = None  # active string/char delimiter
    while i < n:
        c = text[i]
        if in_str is not None:
            if c == "\\":
                i += 2  # skip escaped char
                continue
            if c == in_str:
                in_str = None
            i += 1
            continue
        if c in ('"', "'"):
            in_str = c
            i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            nl = text.find("\n", i)
            i = n if nl == -1 else nl
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = n if end == -1 else end + 2
            continue
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx : i + 1]
        i += 1
    return text[open_brace_idx:]


class WebViewBridgeAuditor:
    """Static WebView misconfiguration detector with release-gating / host-guard awareness."""

    def detect_in_text(self, text: str, path: str) -> List[WebViewFinding]:
        out: List[WebViewFinding] = []
        out.extend(self._detect_debug(text, path))
        out.extend(self._detect_js_interface(text, path))
        out.extend(self._detect_file_access(text, path))
        out.extend(self._detect_onpage_injection(text, path))
        return out

    def _detect_debug(self, text: str, path: str) -> List[WebViewFinding]:
        out: List[WebViewFinding] = []
        for m in _DEBUG.finditer(text):
            arg = m.group(1).strip()
            if _RELEASE_GATE.search(arg):
                out.append(
                    WebViewFinding(
                        "WEBVIEW_DEBUG_ENABLED",
                        "INFO",
                        path,
                        "high",
                        "setWebContentsDebuggingEnabled is release-gated (disabled in production builds).",
                        [f"arg={arg[:80]}"],
                    )
                )
            elif arg == "true":
                out.append(
                    WebViewFinding(
                        "WEBVIEW_DEBUG_ENABLED",
                        "HIGH",
                        path,
                        "high",
                        "WebView remote debugging unconditionally enabled — any ADB-connected "
                        "host can inspect/script the WebView (incl. sensitive content).",
                        ["setWebContentsDebuggingEnabled(true)"],
                    )
                )
            else:
                out.append(
                    WebViewFinding(
                        "WEBVIEW_DEBUG_ENABLED",
                        "MEDIUM",
                        path,
                        "medium",
                        "setWebContentsDebuggingEnabled gated by a runtime expression — verify "
                        "the gate is a real production kill-switch, not an allowlist.",
                        [f"arg={arg[:80]}"],
                    )
                )
        return out

    def _detect_js_interface(self, text: str, path: str) -> List[WebViewFinding]:
        out: List[WebViewFinding] = []
        annotated = "@JavascriptInterface" in text
        for m in _JS_INTERFACE.finditer(text):
            name = m.group(1)
            ev = [f'addJavascriptInterface(..., "{name}")']
            ev.append(
                "@JavascriptInterface annotation present in file"
                if annotated
                else "no @JavascriptInterface annotation seen in file"
            )
            out.append(
                WebViewFinding(
                    "WEBVIEW_JS_INTERFACE",
                    "HIGH",
                    path,
                    "high",
                    f"Native bridge '{name}' exposed to WebView JS; reachable by any script in a "
                    "loaded (incl. redirected/hostile) page.",
                    ev,
                )
            )
        return out

    def _detect_file_access(self, text: str, path: str) -> List[WebViewFinding]:
        out: List[WebViewFinding] = []
        for m in _FILE_ACCESS.finditer(text):
            setting = m.group(1)
            sev = "HIGH" if "Universal" in setting else "MEDIUM"
            out.append(
                WebViewFinding(
                    "WEBVIEW_FILE_ACCESS",
                    sev,
                    path,
                    "high",
                    f"WebView set{setting}(true) — enables file:// access"
                    + (
                        " with universal cross-origin reach (file→any-origin XHR)."
                        if "Universal" in setting
                        else "."
                    ),
                    [f"set{setting}(true)"],
                )
            )
        return out

    def _detect_onpage_injection(self, text: str, path: str) -> List[WebViewFinding]:
        out: List[WebViewFinding] = []
        for m in _ON_PAGE.finditer(text):
            block = _method_block(text, m.end() - 1)
            if not _JS_INJECT.search(block):
                continue  # onPage handler that doesn't inject JS — fine
            if _HOST_GUARD.search(block):
                continue  # injection guarded by a host/url allowlist check — acceptable
            out.append(
                WebViewFinding(
                    "WEBVIEW_JS_INJECTION_NO_WHITELIST",
                    "HIGH",
                    path,
                    "medium",
                    "onPageStarted/onPageFinished injects JS (evaluateJavascript/loadUrl) without a "
                    "host/url allowlist check — JS runs on whatever page loaded, incl. a redirected one.",
                    ["JS injected in onPage* handler with no host guard"],
                )
            )
        return out

    def detect_files(self, files: Dict[str, str]) -> List[Dict[str, object]]:
        """Scan a {path: source_text} map. Returns finding dicts (FP-engine compatible)."""
        out: List[Dict[str, object]] = []
        for path, text in files.items():
            for f in self.detect_in_text(text, path):
                out.append(f.to_dict())
        return out
