"""NVD CVE Lookup Client.

Enriches findings with CVE data from NVD (National Vulnerability Database).
Uses CWE→CVE mapping and local cache to minimize API calls.

NVD API 2.0: https://services.nvd.nist.gov/rest/json/cves/2.0
Rate limit: 5 requests/30s (unauthenticated), 50/30s (with API key)
"""

import json
import logging
import time
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.error import URLError
from urllib.request import Request, urlopen


logger = logging.getLogger(__name__)

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
CACHE_DIR = Path.home() / ".cache" / "sentinel" / "nvd"
CACHE_TTL = 86400 * 7  # 7 days


class NVDClient:
    """NVD CVE lookup with caching."""

    def __init__(self, api_key: Optional[str] = None, cache_dir: Optional[str] = None) -> None:
        self.api_key = api_key
        self.cache_dir = Path(cache_dir) if cache_dir else CACHE_DIR
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        self._last_request = 0.0
        self._rate_limit = 6.0 if not api_key else 0.6  # seconds between requests

    def lookup_cwe(self, cwe_id: str, max_results: int = 5) -> List[Dict[str, Any]]:
        """Find CVEs associated with a CWE.

        Returns list of dicts with: cve_id, description, cvss_v31, published, severity.
        """
        cwe_id = cwe_id.upper().strip()
        if not cwe_id.startswith("CWE-"):
            cwe_id = f"CWE-{cwe_id}"

        cached = self._read_cache(f"cwe_{cwe_id}")
        if cached is not None:
            return cached[:max_results]

        params = f"?cweId={cwe_id}&resultsPerPage={max_results}"
        data = self._api_get(params)
        if not data:
            return []

        results = self._parse_cve_response(data)
        self._write_cache(f"cwe_{cwe_id}", results)
        return results[:max_results]

    def lookup_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """Get details for a specific CVE."""
        cve_id = cve_id.upper().strip()
        cached = self._read_cache(f"cve_{cve_id}")
        if cached is not None:
            return cached[0] if cached else None

        params = f"?cveId={cve_id}"
        data = self._api_get(params)
        if not data:
            return None

        results = self._parse_cve_response(data)
        self._write_cache(f"cve_{cve_id}", results)
        return results[0] if results else None

    def fetch_modified_since(
        self,
        start_iso: str,
        end_iso: Optional[str] = None,
        max_results: int = 2000,
    ) -> List[Dict[str, Any]]:
        """Delta query: CVEs modified within [start_iso, end_iso] (NVD API v2).

        Uses the lastModStartDate/lastModEndDate parameters (ISO-8601, must be
        supplied together; NVD allows a max 120-day window). Records are
        augmented with cwe_ids (from `weaknesses`) and last_modified, which the
        knowledge-graph store uses to build CVE->CWE edges.
        """
        from datetime import UTC, datetime

        if end_iso is None:
            end_iso = datetime.now(UTC).isoformat()

        params = (
            f"?lastModStartDate={start_iso}&lastModEndDate={end_iso}&resultsPerPage={max_results}"
        )
        data = self._api_get(params)
        if not data:
            return []

        records = self._parse_cve_response(data)
        raw_by_id = {
            v.get("cve", {}).get("id", ""): v.get("cve", {})
            for v in data.get("vulnerabilities", [])
        }
        for rec in records:
            cve = raw_by_id.get(rec["cve_id"], {})
            cwes = set()
            for weakness in cve.get("weaknesses", []):
                for desc in weakness.get("description", []):
                    val = desc.get("value", "")
                    if val.startswith("CWE-"):
                        cwes.add(val)
            rec["cwe_ids"] = sorted(cwes)
            rec["last_modified"] = cve.get("lastModified", "")
        return records

    def enrich_findings(
        self, findings: List[Dict[str, Any]], max_cves_per_finding: int = 3
    ) -> List[Dict[str, Any]]:
        """Add related CVEs to findings based on their CWE IDs.

        Modifies findings in-place, adding 'related_cves' key.
        """
        seen_cwes: Dict[str, List[Dict]] = {}
        for f in findings:
            cwe = f.get("cwe_id", f.get("cwe", ""))
            if not cwe:
                continue
            if cwe not in seen_cwes:
                seen_cwes[cwe] = self.lookup_cwe(cwe, max_results=max_cves_per_finding)
            f["related_cves"] = seen_cwes[cwe]
        return findings

    def _api_get(self, params: str) -> Optional[Dict]:
        """Rate-limited GET to NVD API."""
        elapsed = time.time() - self._last_request
        if elapsed < self._rate_limit:
            time.sleep(self._rate_limit - elapsed)

        url = f"{NVD_API_URL}{params}"
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key

        try:
            req = Request(url, headers=headers)
            self._last_request = time.time()
            with urlopen(req, timeout=15) as resp:
                return json.loads(resp.read().decode())
        except (URLError, json.JSONDecodeError, TimeoutError) as e:
            logger.warning(f"NVD API error: {e}")
            return None

    def _parse_cve_response(self, data: Dict) -> List[Dict[str, Any]]:
        """Parse NVD API 2.0 response."""
        results = []
        for vuln in data.get("vulnerabilities", []):
            cve = vuln.get("cve", {})
            cve_id = cve.get("id", "")
            desc_items = cve.get("descriptions", [])
            desc = next((d["value"] for d in desc_items if d.get("lang") == "en"), "")

            # CVSS v3.1
            metrics = cve.get("metrics", {})
            cvss_data = metrics.get("cvssMetricV31", [{}])
            cvss_score = None
            severity = "unknown"
            if cvss_data:
                cd = cvss_data[0].get("cvssData", {})
                cvss_score = cd.get("baseScore")
                severity = cd.get("baseSeverity", "unknown").lower()

            results.append(
                {
                    "cve_id": cve_id,
                    "description": desc[:500],
                    "cvss_v31": cvss_score,
                    "severity": severity,
                    "published": cve.get("published", ""),
                }
            )
        return results

    def _read_cache(self, key: str) -> Optional[List]:
        path = self.cache_dir / f"{key}.json"
        if not path.exists():
            return None
        if time.time() - path.stat().st_mtime > CACHE_TTL:
            return None
        try:
            return json.loads(path.read_text())
        except (json.JSONDecodeError, OSError):
            return None

    def _write_cache(self, key: str, data: List) -> None:
        path = self.cache_dir / f"{key}.json"
        try:
            path.write_text(json.dumps(data, ensure_ascii=False))
        except OSError as e:
            logger.warning(f"Cache write failed: {e}")
