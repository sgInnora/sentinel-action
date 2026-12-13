"""AccessibilityTreeParser (P3-3) — parse `uiautomator dump` XML into a queryable tree.

Produces a hierarchical ``AccessibilityNode`` tree (preserving containment, unlike the
flat list in ``core/dynamic_analysis/automated_interactor.py``) plus the query helpers
the Phase-4 ``LLMUIDriver`` needs to drive the UI:

- ``parse_dump(xml)`` → root node; ``dump_and_parse(serial)`` for a live device dump
- ``parse_bounds("[x1,y1][x2,y2]")`` and ``node.center`` (the tap target)
- ``find_by_text`` / ``find_by_resource_id`` / ``find_by_content_desc`` / ``find_all``
- ``clickable_nodes`` / ``interactable_nodes``
- ``to_llm_view(root)`` → a compact list of interactable elements for an LLM to choose
  from ("tap element N"), with a stable index, label, class and tap center.

Pure (no device) for parsing/querying; ``dump_and_parse`` is the only device-touching
entry. Cross-validated against a real Jupiter ``uiautomator dump``.
"""

from __future__ import annotations

import re
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple


# tolerate space-padded vendor variants e.g. "[0, 0][960, 2142]" (MIUI / some ONE UI)
_BOUNDS_RE = re.compile(r"\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]\s*\[\s*(-?\d+)\s*,\s*(-?\d+)\s*\]")
_BOOL_ATTRS = (
    "checkable",
    "checked",
    "clickable",
    "enabled",
    "focusable",
    "scrollable",
    "long-clickable",
    "password",
    "selected",
)


def parse_bounds(s: str) -> Tuple[int, int, int, int]:
    """Parse uiautomator bounds '[x1,y1][x2,y2]' → (x1,y1,x2,y2); (0,0,0,0) if malformed."""
    m = _BOUNDS_RE.search(s or "")
    if not m:
        return (0, 0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4)))


@dataclass
class AccessibilityNode:
    index: int = 0
    text: str = ""
    resource_id: str = ""
    cls: str = ""
    package: str = ""
    content_desc: str = ""
    bounds: Tuple[int, int, int, int] = (0, 0, 0, 0)
    clickable: bool = False
    long_clickable: bool = False
    enabled: bool = True
    focusable: bool = False
    scrollable: bool = False
    checkable: bool = False
    checked: bool = False
    selected: bool = False
    password: bool = False
    children: List[AccessibilityNode] = field(default_factory=list)

    @property
    def center(self) -> Tuple[int, int]:
        x1, y1, x2, y2 = self.bounds
        return ((x1 + x2) // 2, (y1 + y2) // 2)

    @property
    def width(self) -> int:
        return self.bounds[2] - self.bounds[0]

    @property
    def height(self) -> int:
        return self.bounds[3] - self.bounds[1]

    @property
    def has_size(self) -> bool:
        return self.width > 0 and self.height > 0

    @property
    def label(self) -> str:
        """Best human/LLM label: text → content-desc → short resource-id."""
        if self.text:
            return self.text
        if self.content_desc:
            return self.content_desc
        if self.resource_id:
            return self.resource_id.rsplit("/", 1)[-1]
        return ""

    @property
    def is_interactable(self) -> bool:
        return (
            self.enabled
            and self.has_size
            and (self.clickable or self.long_clickable or self.scrollable or self.checkable)
        )

    def walk(self) -> None:
        """Pre-order traversal yielding self then descendants."""
        yield self
        for c in self.children:
            yield from c.walk()

    def find_all(self, pred: Callable[[AccessibilityNode], bool]) -> List[AccessibilityNode]:
        return [n for n in self.walk() if pred(n)]

    def find_by_text(self, text: Optional[str], exact: bool = True) -> List[AccessibilityNode]:
        if text is None:  # None-safe: an LLM-driver may pass a null query field
            return []
        if exact:
            return self.find_all(lambda n: n.text == text)
        low = text.lower()
        return self.find_all(lambda n: low in n.text.lower())

    def find_by_resource_id(
        self, rid: Optional[str], exact: bool = True
    ) -> List[AccessibilityNode]:
        if rid is None:
            return []
        if exact:
            return self.find_all(lambda n: n.resource_id == rid)
        return self.find_all(lambda n: rid in n.resource_id)

    def find_by_content_desc(
        self, desc: Optional[str], exact: bool = True
    ) -> List[AccessibilityNode]:
        if desc is None:
            return []
        if exact:
            return self.find_all(lambda n: n.content_desc == desc)
        low = desc.lower()
        return self.find_all(lambda n: low in n.content_desc.lower())

    def clickable_nodes(self) -> List[AccessibilityNode]:
        return self.find_all(lambda n: n.clickable and n.enabled and n.has_size)

    def interactable_nodes(self) -> List[AccessibilityNode]:
        return self.find_all(lambda n: n.is_interactable)


def _node_from_element(el: ET.Element) -> AccessibilityNode:
    g = el.get
    bools = {a: (g(a, "false") == "true") for a in _BOOL_ATTRS}
    node = AccessibilityNode(
        index=int(g("index", "0") or 0),
        text=g("text", "") or "",
        resource_id=g("resource-id", "") or "",
        cls=g("class", "") or "",
        package=g("package", "") or "",
        content_desc=g("content-desc", "") or "",
        bounds=parse_bounds(g("bounds", "")),
        clickable=bools["clickable"],
        long_clickable=bools["long-clickable"],
        enabled=bools["enabled"],
        focusable=bools["focusable"],
        scrollable=bools["scrollable"],
        checkable=bools["checkable"],
        checked=bools["checked"],
        selected=bools["selected"],
        password=bools["password"],
    )
    for child in el.findall("node"):
        node.children.append(_node_from_element(child))
    return node


def parse_dump(xml: str) -> AccessibilityNode:
    """Parse a uiautomator dump XML string into an AccessibilityNode tree.

    Returns a synthetic root wrapping the <hierarchy>'s top-level <node>s (a dump may
    contain multiple windows). Raises ValueError on unparseable XML."""
    try:
        root_el = ET.fromstring(xml)
    except ET.ParseError as e:
        raise ValueError(f"invalid uiautomator dump XML: {e}") from e
    # <hierarchy> root (or already a <node>)
    if root_el.tag == "node":
        return _node_from_element(root_el)
    root = AccessibilityNode(cls="hierarchy")
    for child in root_el.findall("node"):
        root.children.append(_node_from_element(child))
    return root


def to_llm_view(root: AccessibilityNode, include_text_only: bool = True) -> List[Dict[str, object]]:
    """Compact, stable-indexed list of interactable (and optionally text-bearing) nodes for
    an LLM to choose a tap target from. Each entry: {idx, label, cls, resource_id,
    clickable, center}."""
    out: List[Dict[str, object]] = []
    for n in root.walk():
        keep = n.is_interactable or (include_text_only and n.text and n.has_size)
        if not keep:
            continue
        out.append(
            {
                "idx": len(out),
                "label": n.label,
                "cls": n.cls.rsplit(".", 1)[-1],
                "resource_id": n.resource_id.rsplit("/", 1)[-1] if n.resource_id else "",
                "clickable": n.clickable,
                "center": list(n.center),
            }
        )
    return out


class AccessibilityTreeParser:
    """Device-side helper: run `uiautomator dump`, pull, and parse (the only device entry)."""

    def __init__(self, serial: str, adb: str = "adb") -> None:
        self.serial = serial
        self.adb = adb

    def dump_and_parse(
        self, device_path: str = "/sdcard/sentinel_uidump.xml", timeout: int = 20
    ) -> Optional[AccessibilityNode]:
        """Run uiautomator dump on the device and return the parsed tree (None on failure)."""
        try:
            subprocess.run(
                [self.adb, "-s", self.serial, "shell", "uiautomator", "dump", device_path],
                capture_output=True,
                text=True,
                timeout=timeout,
                check=True,
            )
            cp = subprocess.run(
                [self.adb, "-s", self.serial, "shell", "cat", device_path],
                capture_output=True,
                text=True,
                timeout=timeout,
            )
            if cp.returncode != 0 or not cp.stdout.strip():
                return None
            return parse_dump(cp.stdout)
        except (subprocess.SubprocessError, ValueError):
            return None
