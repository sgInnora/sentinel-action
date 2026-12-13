"""
Capa Integration Adapter for Innora-Sentinel

Integrates FLARE-CAPA for capability detection.
"""

import json
import logging
import subprocess
from dataclasses import dataclass
from typing import Dict, List, Optional


logger = logging.getLogger(__name__)


@dataclass
class CapaResult:
    """Capa analysis result"""

    rules_matched: int
    capabilities: List[Dict]
    mitre_attack: Dict[str, List[str]]
    risk_score: float


class CapaAdapter:
    """
    CAPE Integration Adapter

    Provides integration with CAPA for:
    - Capability detection
    - MITRE ATT&CK mapping
    - Risk scoring
    """

    def __init__(self, capa_path: str = "capa", rules_path: Optional[str] = None) -> None:
        self.capa_path = capa_path
        self.rules_path = rules_path

    def analyze_sample(self, sample_path: str) -> Optional[CapaResult]:
        """
        Analyze a sample with CAPA

        Args:
            sample_path: Path to sample file

        Returns:
            CapaResult if successful, None otherwise
        """
        cmd = [self.capa_path, "-j", sample_path]
        if self.rules_path:
            cmd.extend(["-r", self.rules_path])

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=300)

            if result.returncode != 0:
                logger.error(f"CAPA analysis failed: {result.stderr}")
                return None

            capa_data = json.loads(result.stdout)
            return self._parse_result(capa_data)

        except subprocess.TimeoutExpired:
            logger.error("CAPA analysis timeout")
            return None
        except json.JSONDecodeError as e:
            logger.error(f"Invalid CAPA output: {e}")
            return None
        except Exception as e:
            logger.error(f"CAPA error: {e}")
            return None

    def _parse_result(self, capa_data: Dict) -> CapaResult:
        """Parse CAPA JSON output"""
        rules = capa_data.get("rules", {})
        capabilities = []
        mitre_attack = {}
        risk_score = 0.0

        for rule_name, rule_data in rules.items():
            meta = rule_data.get("meta", {})

            # Extract capability
            capability = {
                "name": rule_name,
                "namespace": meta.get("namespace", ""),
                "attack": meta.get("att&ck", []),
                "scope": meta.get("scope", ""),
            }
            capabilities.append(capability)

            # MITRE ATT&CK mapping
            attack_info = meta.get("att&ck", [])
            for item in attack_info:
                tactic = item.get("tactic", "unknown")
                technique = item.get("technique", "")
                mitre_attack.setdefault(tactic, []).append(technique)

            # Calculate risk score
            namespace = meta.get("namespace", "")
            if "anti-analysis" in namespace:
                risk_score += 5.0
            elif "execution" in namespace:
                risk_score += 3.0
            elif "persistence" in namespace:
                risk_score += 4.0

        return CapaResult(
            rules_matched=len(rules),
            capabilities=capabilities,
            mitre_attack=mitre_attack,
            risk_score=min(risk_score, 100.0),
        )

    def map_to_sentinel_format(self, result: CapaResult) -> Dict:
        """Map CAPA result to Sentinel format"""
        return {
            "capabilities": {"count": result.rules_matched, "items": result.capabilities},
            "mitre_attack": result.mitre_attack,
            "risk_score": result.risk_score,
            "indicators": [
                {
                    "type": "capability",
                    "name": cap["name"],
                    "severity": "high" if "anti-analysis" in cap["namespace"] else "medium",
                }
                for cap in result.capabilities[:10]  # Top 10
            ],
        }


def quick_analyze(sample_path: str) -> Optional[Dict]:
    """Quick CAPA analysis"""
    adapter = CapaAdapter()
    result = adapter.analyze_sample(sample_path)
    if result:
        return adapter.map_to_sentinel_format(result)
    return None
