"""WebViewProbeRunner (P3-2) — dynamic WebView audit via certus/Frida.

Loads ``sentinel_webview_probe.js`` into a running app (certus attach, Java bridge
prepended) and turns its ``send()`` event stream into findings that DYNAMICALLY confirm
the static WEBVIEW_* findings from P3-1. Because these are genuine runtime captures, each
finding carries ``backend_status="real"`` + ``execution_proof`` (pid / timestamp / URL /
runtime class) — so the Phase-0 Dynamic Proof Gate keeps full severity, and the Phase-2
report gate (G3) counts them as real (never simulated).

``parse_messages`` is pure (no device) and is the unit-tested core. ``run`` performs the
live certus session. Cross-validation target: Jupiter ``browser/webview/b.java`` onPage*
+ evaluateJavascript localStorage injection (the JUP-CHAIN-1 static finding from P3-1).
"""

from __future__ import annotations

import logging
import os
import time
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)

_PROBE_JS = os.path.join(os.path.dirname(__file__), "frida_scripts", "sentinel_webview_probe.js")

# Both page events are *observed*, but only onPageStarted ARMS the page-load injection
# window (onPageFinished must not, else a background timer's later eval is mis-confirmed).
_PAGE_EVENTS = ("onPageStarted", "onPageFinished")
# An evaluateJavascript is a page-load injection only if it fires within this window of an
# onPageStarted — beyond it, it is an unrelated runtime eval (avoids stale-arming FPs).
_INJECTION_WINDOW_MS = 1500


def _finding(ftype: str, severity: str, msg: Dict[str, Any], pid: int, desc: str) -> Dict[str, Any]:
    return {
        "finding_type": ftype,
        "severity": severity,
        "description": desc,
        "evidence": [
            f"{k}={v}"
            for k, v in msg.items()
            if k in ("event", "url", "cls", "name", "preview", "bridgeCls")
        ],
        "backend_status": "real",  # genuine runtime capture (not static, not simulated)
        "verified": True,
        "execution_proof": {
            "tool": "webview_probe_runner",
            "pid": pid,
            "ts": msg.get("ts", 0),
            "event": msg.get("event", ""),
            "cls": msg.get("cls", ""),
            "url": msg.get("url", ""),
        },
    }


def parse_messages(messages: List[Dict[str, Any]], pid: int = 0) -> List[Dict[str, Any]]:
    """Turn the probe's send() event stream into dynamic WebView findings (pure)."""
    findings: List[Dict[str, Any]] = []
    seen: set = set()
    last_started: Optional[Dict[str, Any]] = None  # ONLY onPageStarted arms the window

    for m in messages:
        if not isinstance(m, dict) or not m.get("__sentinel_webview__"):
            continue
        ev = m.get("event", "")
        cls = m.get("cls", "")

        if ev in _PAGE_EVENTS:
            if ev == "onPageStarted":
                last_started = m
            key = (ev, cls, m.get("url", ""))
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _finding(
                    "WEBVIEW_ONPAGE_OBSERVED",
                    "INFO",
                    m,
                    pid,
                    f"WebViewClient.{ev} fired at runtime in {cls or '?'}",
                )
            )
        elif ev == "evaluateJavascript":
            preview = str(m.get("preview", ""))
            if "__SENTINEL__" in preview:
                continue  # the sentinel's own probe (defense-in-depth; JS already skips it)
            # page-load injection ONLY if within the window of an onPageStarted (not Finished,
            # not a stale arm) — the dynamic confirmation of P3-1 WEBVIEW_JS_INJECTION_NO_WHITELIST.
            confirmed = bool(
                last_started is not None
                and 0 <= (m.get("ts", 0) - last_started.get("ts", 0)) <= _INJECTION_WINDOW_MS
            )
            ftype = "WEBVIEW_JS_INJECTION_CONFIRMED" if confirmed else "WEBVIEW_RUNTIME_JS_EVAL"
            sev = "HIGH" if confirmed else "MEDIUM"
            key = (ftype, cls, preview[:60])
            if key in seen:
                continue
            seen.add(key)
            f = _finding(
                ftype,
                sev,
                m,
                pid,
                "Runtime WebView.evaluateJavascript"
                + (
                    " within page-load window of onPageStarted — JS injection confirmed dynamically"
                    if confirmed
                    else " observed at runtime"
                ),
            )
            if confirmed and last_started is not None:
                f["execution_proof"]["after_onpage_cls"] = last_started.get("cls", "")
            findings.append(f)
        elif ev == "addJavascriptInterface":
            key = ("bridge", m.get("name", ""))
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _finding(
                    "WEBVIEW_BRIDGE_EXPOSED_RUNTIME",
                    "HIGH",
                    m,
                    pid,
                    f"Native bridge '{m.get('name', '?')}' registered to a WebView at runtime",
                )
            )
        elif ev == "loadUrl":
            key = ("loadUrl", m.get("url", ""))
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                _finding(
                    "WEBVIEW_URL_LOADED",
                    "INFO",
                    m,
                    pid,
                    f"WebView.loadUrl({str(m.get('url', ''))[:80]})",
                )
            )
    return findings


class WebViewProbeRunner:
    """Run sentinel_webview_probe.js against a live app via certus and parse results."""

    def __init__(self, serial: str, package: str, probe_js_path: str = _PROBE_JS) -> None:
        self.serial = serial
        self.package = package
        self.probe_js_path = probe_js_path

    def _read_probe(self) -> str:
        with open(self.probe_js_path, encoding="utf-8") as f:
            return f.read()

    def run(self, duration: float = 20.0) -> Dict[str, Any]:
        """Attach certus, load the probe, collect events for ``duration`` s, parse.

        Returns {"ok", "pid", "findings", "raw_events", "backend_status"}. On any failure
        the result is honestly marked backend_status="unavailable" with the error — never
        simulated (anti-deception)."""
        from src.infrastructure.frida.stnel_global import (
            adb_get_process_pid,
            attach_to_process,
            load_java_bridge,
        )

        pid = adb_get_process_pid(self.serial, self.package)
        if pid is None:
            return {
                "ok": False,
                "backend_status": "unavailable",
                "error": f"{self.package} not running on {self.serial}",
                "findings": [],
            }

        events: List[Dict[str, Any]] = []
        session = None
        script = None
        try:
            session = attach_to_process(self.serial, self.package)
            src = load_java_bridge() + "\n" + self._read_probe()
            script = session.create_script(src)
            # certus ScriptMessageCallback is (message, data:bytes|None); data unused here.
            script.on("message", lambda message, _data: self._on_message(message, events))
            script.load()
            time.sleep(duration)  # collect while the app drives WebViews
        except Exception as e:  # honest failure — no simulated fallback
            logger.error(f"WebView probe run failed: {e}")
            return {
                "ok": False,
                "backend_status": "unavailable",
                "error": str(e),
                "pid": pid,
                "findings": [],
            }
        finally:
            # unload the script BEFORE detach so no pending callback races teardown (GF-B3).
            try:
                if script is not None:
                    script.unload()
            except Exception:
                pass
            try:
                if session is not None:
                    session.detach()
            except Exception:
                pass

        findings = parse_messages(events, pid)
        return {
            "ok": True,
            "pid": pid,
            "raw_events": len(events),
            "findings": findings,
            "backend_status": "real",
        }

    @staticmethod
    def _on_message(message: Dict[str, Any], sink: List[Dict[str, Any]]) -> None:
        if message.get("type") == "send":
            payload = message.get("payload")
            if isinstance(payload, dict):
                sink.append(payload)
        elif message.get("type") == "error":
            logger.warning(f"probe script error: {message.get('description')}")
