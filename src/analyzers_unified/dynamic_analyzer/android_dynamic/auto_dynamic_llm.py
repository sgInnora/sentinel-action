"""LLMUIDriver (P4-1) — accessibility-first LLM-driven Android UI automation.

DroidRun-style observe→decide→act loop, but deliberately **accessibility-first** (per the
gpt-5.5 engagement warning against over-automating screenshot/coordinate driving):

  1. observe  — AccessibilityTreeParser.dump_and_parse → to_llm_view (P3-3): a compact,
                stable-indexed list of interactable/text elements with tap centers.
  2. decide   — an LLM picks ONE action over that list (tap element <idx>, input, swipe,
                back, wait, done). The decision fn is INJECTABLE so the loop is fully
                unit-testable with a scripted decider (no device, no real LLM).
  3. act      — execute via `adb shell input`. A tap resolves the chosen element's CENTER
                from the accessibility tree (precise); raw `tap_xy` coordinates are a
                FALLBACK only and are logged as such.

Anti-deception: the loop never fabricates UI state — every step's view comes from a real
dump (or an injected one in tests); the result carries the real action history +
per-action adb return codes (execution_proof). Biometric/permission dialogs are surfaced
to the decider, not brute-forced.
"""

from __future__ import annotations

import json
import logging
import subprocess
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

from .accessibility_tree_parser import AccessibilityNode, AccessibilityTreeParser, to_llm_view


logger = logging.getLogger(__name__)

# action → required fields. "tap" is accessibility-first (target = llm_view idx).
_VALID_ACTIONS = {"tap", "input", "swipe", "back", "wait", "tap_xy", "done"}
_VALID_DIRECTIONS = {"up", "down", "left", "right"}

# Runner: (args, timeout) -> CompletedProcess-like. Injectable for tests.
Runner = Callable[[List[str], int], "subprocess.CompletedProcess[str]"]
# Decider: (goal, llm_view, history) -> action dict. Injectable (default = LLM router).
Decider = Callable[[str, List[Dict[str, Any]], List[Dict[str, Any]]], Dict[str, Any]]


def _default_runner(args: List[str], timeout: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout)


def _shell_quote(s: str) -> str:
    """POSIX single-quote a string for the ON-DEVICE shell that ``adb shell`` invokes.

    Verified on a real Pixel 9 Pro: `adb shell input text 'a;reboot'` types the literal
    text — the ``;`` is NOT interpreted — whereas an unquoted ``a;reboot`` DOES run reboot.
    So LLM-generated input text MUST be single-quoted (with embedded ' escaped) to prevent
    command injection into the device shell. Preserves spaces/apostrophes/specials verbatim."""
    return "'" + s.replace("'", "'\\''") + "'"


def _first_json_object(text: str) -> Optional[str]:
    """Return the first brace-balanced {...} object (string/escape aware), or None.
    Avoids a greedy [{..}..{..}] match swallowing two objects → JSONDecodeError."""
    start = text.find("{")
    if start < 0:
        return None
    depth = 0
    in_str: Optional[str] = None
    i = start
    while i < len(text):
        c = text[i]
        if in_str is not None:
            if c == "\\":
                i += 2
                continue
            if c == in_str:
                in_str = None
        elif c in ('"', "'"):
            in_str = c
        elif c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    return None


def parse_action(raw: str) -> Dict[str, Any]:
    """Parse an LLM response into a normalized action dict. Tolerates markdown fences and
    surrounding prose, and picks the FIRST balanced JSON object (so a chain-of-thought JSON
    followed by a final-answer JSON does not abort). Safe {'action':'done'} on any failure."""
    if not raw:
        return {"action": "done", "reason": "empty LLM response"}
    obj_text = _first_json_object(raw)
    if obj_text is None:
        return {"action": "done", "reason": "no JSON object in LLM response"}
    try:
        obj = json.loads(obj_text)
    except (json.JSONDecodeError, TypeError):
        return {"action": "done", "reason": "unparseable LLM response"}
    if not isinstance(obj, dict):
        return {"action": "done", "reason": "LLM response not an object"}
    action = str(obj.get("action", "")).lower().strip()
    if action not in _VALID_ACTIONS:
        return {"action": "done", "reason": f"unknown action {action!r}"}
    return {
        "action": action,
        "target": obj.get("target"),
        "text": obj.get("text"),
        "direction": str(obj.get("direction", "")).lower() or None,
        "x": obj.get("x"),
        "y": obj.get("y"),
        "seconds": obj.get("seconds"),
        "reason": str(obj.get("reason", "")),
    }


def build_prompt(goal: str, view: List[Dict[str, Any]], history: List[Dict[str, Any]]) -> str:
    """Accessibility-first prompt: present the element list + goal, ask for ONE action JSON."""
    lines = [
        "You are driving an Android app via its accessibility tree (NOT screenshots).",
        f"GOAL: {goal}",
        "",
        "Visible elements (choose tap targets by their idx):",
    ]
    for e in view[:60]:
        flag = "[clickable]" if e.get("clickable") else ""
        lines.append(f"  {e['idx']}: '{e.get('label', '')}' <{e.get('cls', '')}> {flag}")
    if history:
        lines.append("")
        lines.append("Recent actions: " + json.dumps(history[-5:]))
    lines += [
        "",
        "Reply with ONE action as JSON only, e.g.:",
        '  {"action":"tap","target":3,"reason":"open swap"}',
        '  {"action":"input","target":5,"text":"10","reason":"amount"}',
        '  {"action":"swipe","direction":"up"}  {"action":"back"}  {"action":"wait","seconds":2}',
        '  {"action":"done","reason":"goal reached"}',
        'Prefer tap-by-idx (accessibility). Only use {"action":"tap_xy","x":..,"y":..} if no element fits.',
        "Do NOT attempt to bypass biometric/permission dialogs — if one blocks the goal, return done with reason.",
    ]
    return "\n".join(lines)


@dataclass
class StepResult:
    step: int
    action: Dict[str, Any]
    ok: bool
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {"step": self.step, "action": self.action, "ok": self.ok, "detail": self.detail}


@dataclass
class DriveResult:
    goal: str
    steps: List[StepResult] = field(default_factory=list)
    completed: bool = False
    reason: str = ""

    @property
    def adb_actions(self) -> int:
        """Steps that actually executed a device action (non-done) and succeeded."""
        return sum(1 for s in self.steps if s.action.get("action") != "done" and s.ok)

    def to_dict(self) -> Dict[str, Any]:
        executed = self.adb_actions
        return {
            "goal": self.goal,
            "completed": self.completed,
            "reason": self.reason,
            "step_count": len(self.steps),
            "steps": [s.to_dict() for s in self.steps],
            # honest: "real" only when a device action actually ran; an immediate
            # LLM-fail/done with zero device interaction is "unavailable" (anti-deception).
            "backend_status": "real" if executed > 0 else "unavailable",
            "execution_proof": {
                "tool": "llm_ui_driver",
                "steps": len(self.steps),
                "adb_actions_ok": executed,
            },
        }


class LLMUIDriver:
    """accessibility-first LLM UI automation loop."""

    def __init__(
        self,
        serial: str,
        adb: str = "adb",
        runner: Optional[Runner] = None,
        parser: Optional[AccessibilityTreeParser] = None,
        timeout: int = 20,
    ):
        self.serial = serial
        self.adb = adb
        self._run = runner or _default_runner
        self.parser = parser or AccessibilityTreeParser(serial, adb)
        self.timeout = timeout
        self._screen: Tuple[int, int] = (1080, 2400)  # updated from each observed root

    # ── observe ─────────────────────────────────────────────────────────────
    def _observe(self) -> Tuple[Optional[AccessibilityNode], List[Dict[str, Any]]]:
        root = self.parser.dump_and_parse()
        if root is None:
            return None, []
        # screen size = max width/height in THIS dump, ASSIGNED (not accumulated) so a
        # portrait→landscape rotation yields the correct landscape dims (review fix).
        widths = [n.width for n in root.walk()]
        heights = [n.height for n in root.walk()]
        self._screen = (max(widths, default=1080) or 1080, max(heights, default=2400) or 2400)
        return root, to_llm_view(root)

    # ── act ─────────────────────────────────────────────────────────────────
    def _adb_input(self, *args: str) -> bool:
        cp = self._run([self.adb, "-s", self.serial, "shell", "input", *args], self.timeout)
        return cp.returncode == 0

    def _act(self, action: Dict[str, Any], view: List[Dict[str, Any]]) -> Tuple[bool, str]:
        a = action.get("action")
        if a == "tap":
            idx = action.get("target")
            if not isinstance(idx, int) or not (0 <= idx < len(view)):
                return False, f"tap target out of range: {idx}"
            cx, cy = view[idx]["center"]
            return (
                self._adb_input("tap", str(cx), str(cy)),
                f"tap idx={idx} @({cx},{cy}) '{view[idx].get('label', '')}'",
            )
        if a == "tap_xy":  # coordinate FALLBACK — discouraged
            try:  # LLM JSON often emits float coords — accept and round
                x, y = int(action.get("x")), int(action.get("y"))  # type: ignore[arg-type]
            except (TypeError, ValueError):
                return False, "tap_xy missing/invalid x/y"
            logger.info("tap_xy fallback (no accessibility element matched)")
            return self._adb_input("tap", str(x), str(y)), f"tap_xy @({x},{y}) [fallback]"
        if a == "input":
            idx = action.get("target")
            text = str(action.get("text") or "")
            if idx is not None:
                if not isinstance(idx, int) or not (0 <= idx < len(view)):
                    return False, f"input target out of range: {idx}"  # don't blind-type
                cx, cy = view[idx]["center"]
                self._adb_input("tap", str(cx), str(cy))  # focus the field first
            return self._adb_input("text", _shell_quote(text)), f"input {text!r} (target={idx})"
        if a == "swipe":
            d = action.get("direction")
            if d not in _VALID_DIRECTIONS:
                return False, f"bad direction {d}"
            w, h = self._screen
            cx, cy = w // 2, h // 2
            dx, dy = {
                "up": (0, -h // 3),
                "down": (0, h // 3),
                "left": (-w // 3, 0),
                "right": (w // 3, 0),
            }[d]
            return (
                self._adb_input("swipe", str(cx), str(cy), str(cx + dx), str(cy + dy), "300"),
                f"swipe {d}",
            )
        if a == "back":
            cp = self._run(
                [self.adb, "-s", self.serial, "shell", "input", "keyevent", "KEYCODE_BACK"],
                self.timeout,
            )
            return cp.returncode == 0, "back"
        if a == "wait":
            secs = action.get("seconds") or 1
            try:
                time.sleep(min(float(secs), 10.0))
            except (TypeError, ValueError):
                pass
            return True, f"wait {secs}s"
        return False, f"unhandled action {a}"

    # ── decide (default LLM) ──────────────────────────────────────────────────
    def _default_decide(
        self, goal: str, view: List[Dict[str, Any]], history: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        prompt = build_prompt(goal, view, history)
        try:
            from src.infrastructure.ai_clients.core.base import AIServiceFactory

            service = AIServiceFactory.create_service()
            raw = service.generate_response(prompt)
        except Exception as e:  # router unavailable — stop honestly, never fabricate an action
            logger.error(f"LLM decide failed: {e}")
            return {"action": "done", "reason": f"LLM unavailable: {e}"}
        return parse_action(raw if isinstance(raw, str) else str(raw))

    # ── loop ──────────────────────────────────────────────────────────────────
    def run(self, goal: str, max_steps: int = 15, decide: Optional[Decider] = None) -> DriveResult:
        decide = decide or self._default_decide
        result = DriveResult(goal=goal)
        history: List[Dict[str, Any]] = []
        for i in range(max_steps):
            _, view = self._observe()
            action = decide(goal, view, history)
            if action.get("action") == "done":
                result.completed = True
                result.reason = action.get("reason", "")
                result.steps.append(StepResult(i, action, True, "done"))
                break
            ok, detail = self._act(action, view)
            result.steps.append(StepResult(i, action, ok, detail))
            history.append(
                {"action": action.get("action"), "target": action.get("target"), "ok": ok}
            )
        else:
            result.reason = f"max_steps ({max_steps}) reached"
        return result
