"""Scoped APK analysis service backed by the real deterministic full scan.

Security and honesty invariants:
- Never return fabricated findings when the analysis backend is unavailable.
- Every result is partitioned by authenticated tenant/user scope.
- Untrusted ``apk_id`` values cannot escape the result directory.
- Full-scan failures are persisted as honest ``failed/unavailable`` results.
"""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Dict, List, Optional


class AnalysisBackendUnavailableError(RuntimeError):
    """The real deterministic APK analysis backend cannot be loaded."""


_SAFE_COMPONENT = re.compile(r"^[A-Za-z0-9._-]+$")


def _results_root() -> Path:
    configured = os.getenv("SENTINEL_APK_RESULTS_DIR")
    if configured:
        return Path(configured).expanduser().resolve()
    return (Path(__file__).resolve().parent / "../../data/analysis_results").resolve()


def _safe_component(value: Any, *, field: str) -> str:
    text = str(value or "").strip()
    if (
        not text
        or text in {".", ".."}
        or Path(text).name != text
        or not _SAFE_COMPONENT.fullmatch(text)
    ):
        raise ValueError(f"invalid_{field}")
    return text


def _scope_key(*, user_id: Any = None, tenant_id: Any = None) -> str:
    """Return a stable, path-safe authenticated result partition."""
    if tenant_id is not None:
        return "tenant-" + _safe_component(tenant_id, field="tenant_id")
    if user_id is not None:
        return "user-" + _safe_component(user_id, field="user_id")
    raise ValueError("authenticated_scope_required")


def _scope_dir(*, user_id: Any = None, tenant_id: Any = None) -> Path:
    root = _results_root()
    scope = _scope_key(user_id=user_id, tenant_id=tenant_id)
    target = (root / scope).resolve()
    if target.parent != root:
        raise ValueError("invalid_scope_path")
    return target


def _result_file(apk_id: str, *, user_id: Any = None, tenant_id: Any = None) -> Path:
    safe_id = _safe_component(apk_id, field="apk_id")
    scope = _scope_dir(user_id=user_id, tenant_id=tenant_id)
    target = (scope / f"{safe_id}_analysis.json").resolve()
    if target.parent != scope:
        raise ValueError("invalid_result_path")
    return target


def _public_result(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Remove internal ownership metadata before API serialization."""
    result = dict(payload)
    result.pop("_scope", None)
    return result


def _write_payload(path: Path, payload: Dict[str, Any]) -> None:
    """Atomically persist a result so readers never observe partial JSON."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )
    os.replace(temp, path)


class AnalysisService:
    """Run and retrieve deterministic APK analysis under tenant/user scope."""

    @staticmethod
    async def _run_real_analysis(
        apk_file_path: str,
        output_dir: str,
        *,
        include_device_tools: bool = False,
    ) -> Dict[str, Any]:
        try:
            from src.analyzers_unified.ai.agentic_workflow.full_scan import sentinel_full_scan
        except Exception as exc:  # pragma: no cover - depends on optional runtime
            raise AnalysisBackendUnavailableError(
                f"deterministic_full_scan_import_failed: {exc}"
            ) from exc

        report = await sentinel_full_scan(
            apk_file_path,
            output_dir=output_dir,
            include_device_tools=include_device_tools,
            file_format="apk",
        )
        result: Dict[str, Any] = report.to_dict()

        # Preserve countable dynamic execution receipts without returning every
        # tool's potentially large raw payload. Security product paths validate
        # these receipts before claiming a completed hybrid analysis.
        execution_evidence: List[Dict[str, Any]] = []
        for tool_name, tool_result in report.results.items():
            data = getattr(tool_result, "data", None)
            if not isinstance(data, dict) or data.get("backend_status") != "real":
                continue
            proof = data.get("execution_proof")
            if isinstance(proof, dict):
                receipt = {"tool_name": tool_name, "execution_proof": proof}
                backend_name = data.get("backend_name") or data.get("backend")
                if backend_name:
                    receipt["backend_name"] = str(backend_name)
                execution_evidence.append(receipt)
        if execution_evidence:
            result["execution_evidence"] = execution_evidence

        # Surface deterministic product artifacts when the full scan produced them.
        for filename, key in (
            ("findings_unified.json", "findings"),
            ("vuln_lifecycle.json", "vuln_lifecycle"),
        ):
            artifact = Path(output_dir) / filename
            if artifact.is_file():
                try:
                    result[key] = json.loads(artifact.read_text(encoding="utf-8"))
                except (OSError, json.JSONDecodeError):
                    # Artifact parse failure is explicit rather than fabricated.
                    result.setdefault("artifact_warnings", []).append(
                        f"invalid_artifact:{filename}"
                    )
        return result

    @staticmethod
    async def perform_apk_analysis(
        apk_file_path: str,
        *,
        apk_id: Optional[str] = None,
        user_id: Any = None,
        tenant_id: Any = None,
    ) -> Dict[str, Any]:
        """Analyze an APK with the real full-scan backend and persist scoped result."""
        source = Path(apk_file_path).resolve()
        if not source.is_file():
            raise FileNotFoundError(f"APK file not found: {apk_file_path}")
        if source.suffix.lower() != ".apk":
            raise ValueError("apk_file_required")

        resolved_id = _safe_component(apk_id or source.name, field="apk_id")
        scope = _scope_dir(user_id=user_id, tenant_id=tenant_id)
        scope.mkdir(parents=True, exist_ok=True)
        result_path = _result_file(resolved_id, user_id=user_id, tenant_id=tenant_id)
        output_dir = scope / f"{resolved_id}_artifacts"
        output_dir.mkdir(parents=True, exist_ok=True)

        owner_meta = {
            "user_id": str(user_id) if user_id is not None else None,
            "tenant_id": str(tenant_id) if tenant_id is not None else None,
        }
        try:
            analysis = await AnalysisService._run_real_analysis(str(source), str(output_dir))
            # Do not expose the server-side upload path in API responses.
            analysis.pop("apk_path", None)
            payload: Dict[str, Any] = {
                "apk_id": resolved_id,
                "status": "completed",
                "backend_status": "real",
                "analysis_date": datetime.now(UTC).isoformat(),
                "results": analysis,
                "_scope": owner_meta,
            }
        except Exception as exc:
            payload = {
                "apk_id": resolved_id,
                "status": "failed",
                "backend_status": "unavailable",
                "analysis_date": datetime.now(UTC).isoformat(),
                "error": str(exc)[:1000],
                "results": {},
                "_scope": owner_meta,
            }
            _write_payload(result_path, payload)
            raise

        _write_payload(result_path, payload)
        return _public_result(payload)

    @staticmethod
    async def get_analysis_result(
        apk_id: str, *, user_id: Any = None, tenant_id: Any = None
    ) -> Optional[Dict[str, Any]]:
        """Get an APK result visible only inside the authenticated scope."""
        try:
            result_path = _result_file(apk_id, user_id=user_id, tenant_id=tenant_id)
        except ValueError:
            return None
        if not result_path.is_file():
            return None
        try:
            payload = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None
        if not isinstance(payload, dict):
            return None
        return _public_result(payload)

    @staticmethod
    async def get_all_analysis_results(
        *, user_id: Any = None, tenant_id: Any = None
    ) -> List[Dict[str, Any]]:
        """List results only from the authenticated tenant/user partition."""
        try:
            scope = _scope_dir(user_id=user_id, tenant_id=tenant_id)
        except ValueError:
            return []
        if not scope.is_dir():
            return []

        results: List[Dict[str, Any]] = []
        for path in sorted(scope.glob("*_analysis.json")):
            if path.parent.resolve() != scope:
                continue
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(payload, dict):
                results.append(_public_result(payload))
        return results
