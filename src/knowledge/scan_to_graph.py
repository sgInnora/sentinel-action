"""ScanToGraph Engine — fullscan to knowledge graph."""

import json
import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .knowledge_graph.entity_model import EntityType, RelationshipType
from .knowledge_graph_system import KnowledgeGraphSystem


logger = logging.getLogger(__name__)
_IP = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b")
_DOM = re.compile(
    r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+" r"(?:com|net|org|io|ai|cn|ru)\b"
)


# CWE → MITRE ATT&CK Mobile technique mapping
_CWE_TO_MITRE = {
    "CWE-295": ("T1557", "Adversary-in-the-Middle"),
    "CWE-297": ("T1557", "Adversary-in-the-Middle"),
    "CWE-319": ("T1040", "Network Sniffing"),
    "CWE-327": ("T1600", "Weaken Encryption"),
    "CWE-312": ("T1005", "Data from Local System"),
    "CWE-200": ("T1005", "Data from Local System"),
    "CWE-287": ("T1078", "Valid Accounts"),
    "CWE-798": ("T1078", "Valid Accounts"),
    "CWE-94": ("T1059", "Command and Scripting Interpreter"),
    "CWE-927": ("T1559", "Inter-Process Communication"),
    "CWE-926": ("T1559", "Inter-Process Communication"),
    "CWE-1021": ("T1660", "Phishing for Information"),
    "CWE-862": ("T1548", "Abuse Elevation Control"),
    "CWE-269": ("T1548", "Abuse Elevation Control"),
    "CWE-119": ("T1203", "Exploitation for Client Execution"),
    "CWE-787": ("T1203", "Exploitation for Client Execution"),
    "CWE-502": ("T1059", "Command and Scripting Interpreter"),
    "CWE-79": ("T1189", "Drive-by Compromise"),
    "CWE-89": ("T1190", "Exploit Public-Facing Application"),
    "CWE-22": ("T1005", "Data from Local System"),
    "CWE-732": ("T1222", "File and Directory Permissions Modification"),
    "CWE-330": ("T1600", "Weaken Encryption"),
    "CWE-532": ("T1005", "Data from Local System"),
    "CWE-749": ("T1559", "Inter-Process Communication"),
    "CWE-693": ("T1562", "Impair Defenses"),
    "CWE-306": ("T1078", "Valid Accounts"),
    "CWE-521": ("T1110", "Brute Force"),
    "CWE-922": ("T1005", "Data from Local System"),
    "CWE-416": ("T1203", "Exploitation for Client Execution"),
}


class ScanToGraphEngine:
    def __init__(self, kg: Optional[Any] = None) -> None:
        self.kg = kg or KnowledgeGraphSystem()
        self._cache: Set[str] = set()
        self._id_map: Dict[str, str] = {}

    def ingest(self, report_path: str) -> Dict[str, int]:
        report = json.load(open(report_path))
        stats = {"entities": 0, "rels": 0, "iocs": 0}
        apk, is_new = self._ent(
            Path(report.get("apk_path", "?")).stem,
            EntityType.BINARY_FILE,
            {"path": report.get("apk_path")},
        )
        if is_new:
            stats["entities"] += 1
        try:
            details = json.load(open(str(Path(report_path).parent / "fullscan_details.json")))
        except Exception:
            details = {}
        for tool, data in details.items():
            if not isinstance(data, dict):
                continue
            for fk in (
                "findings",
                "vulnerabilities",
                "dex_findings",
                "manifest_findings",
                "code_findings",
            ):
                for f in data.get(fk) or []:
                    if not isinstance(f, dict):
                        continue
                    v, is_new = self._ent(
                        str(f.get("title", f.get("description", tool)))[:100],
                        EntityType.VULNERABILITY,
                        {"severity": f.get("severity"), "cwe": f.get("cwe", ""), "tool": tool},
                    )
                    if is_new:
                        stats["entities"] += 1
                    self._rel(apk, v, RelationshipType.HAS_VULNERABILITY)
                    stats["rels"] += 1
                    cwe = f.get("cwe", f.get("cwe_id", ""))
                    if cwe in _CWE_TO_MITRE:
                        tid, tname = _CWE_TO_MITRE[cwe]
                        te, is_new = self._ent(
                            f"{tid}: {tname}",
                            EntityType.MITRE_TECHNIQUE,
                            {"technique_id": tid},
                        )
                        if is_new:
                            stats["entities"] += 1
                        self._rel(v, te, RelationshipType.EXPLOITS)
                        stats["rels"] += 1
            blob = json.dumps(data, default=str)
            for ip in _IP.findall(blob):
                if not ip.startswith(("0.", "127.", "10.", "192.168.")):
                    e, is_new = self._ent(ip, EntityType.IP_ADDRESS, {"tool": tool})
                    if is_new:
                        stats["entities"] += 1
                        stats["iocs"] += 1
                    self._rel(apk, e, RelationshipType.COMMUNICATES_WITH)
                    stats["rels"] += 1
            for d in _DOM.findall(blob)[:10]:
                if len(d) > 5:
                    e, is_new = self._ent(d, EntityType.DOMAIN, {"tool": tool})
                    if is_new:
                        stats["entities"] += 1
                        stats["iocs"] += 1
                    self._rel(apk, e, RelationshipType.COMMUNICATES_WITH)
                    stats["rels"] += 1
            for lib in (data.get("native_libs") or data.get("libraries") or [])[:20]:
                n = lib if isinstance(lib, str) else lib.get("name", str(lib))
                e, is_new = self._ent(str(n)[:100], EntityType.LIBRARY, {"tool": tool})
                if is_new:
                    stats["entities"] += 1
                self._rel(apk, e, RelationshipType.DEPENDS_ON)
                stats["rels"] += 1
        logger.info(f"ScanToGraph: {stats}")
        return stats

    def _ent(self, name: Any, etype: Any, props: Optional[Any] = None) -> Any:
        key = f"{etype.value}:{name}"
        is_new = key not in self._cache
        if is_new:
            self._cache.add(key)
            eid = self.kg.graph_store.add_entity(name, etype, props or {})
            self._id_map[key] = eid
        return key, is_new

    def _rel(self, src_key: Any, tgt_key: Any, rtype: Any) -> None:
        src_id = self._id_map.get(src_key, "")
        tgt_id = self._id_map.get(tgt_key, "")
        if src_id and tgt_id:
            try:
                self.kg.graph_store.add_relationship(src_id, tgt_id, rtype)
            except Exception:
                pass

    def export_d3(self, output_path: str) -> Dict[str, Any]:
        """Export graph as D3.js force-directed JSON."""
        nodes = []
        edges = []
        node_ids = {}
        for key in self._cache:
            etype, name = key.split(":", 1)
            idx = len(nodes)
            node_ids[key] = idx
            nodes.append({"id": idx, "name": name, "type": etype, "group": etype})
        d3_data = {
            "nodes": nodes,
            "links": edges,
            "stats": {"nodes": len(nodes), "edges": len(edges)},
        }
        with open(output_path, "w") as f:
            json.dump(d3_data, f, indent=2, ensure_ascii=False)
        return d3_data

    def detect_campaigns(self) -> List[Dict[str, Any]]:
        """Detect potential campaigns by grouping samples sharing IOCs."""
        ioc_to_samples: Dict[str, List[str]] = {}
        for key in self._cache:
            parts = key.split(":", 1)
            if len(parts) != 2:
                continue
            etype, name = parts
            if etype in ("ip_address", "domain", "c2_server", "certificate"):
                ioc_to_samples.setdefault(name, [])

        campaigns = []
        for ioc, samples in ioc_to_samples.items():
            if len(samples) >= 2:
                campaigns.append(
                    {
                        "type": "shared_ioc",
                        "indicator": ioc,
                        "samples": samples,
                        "confidence": "high" if len(samples) >= 3 else "medium",
                    }
                )

        return campaigns
