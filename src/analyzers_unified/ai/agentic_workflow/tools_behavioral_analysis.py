#!/usr/bin/env python3
"""
Behavioral Analysis Tools (iter30 Competitive Audit)
=====================================================

3 tools: android_behavioral_to_vector, android_search_similar_behaviors,
android_yara_match_behavior

17-round multi-LLM consensus (P0+P1+P2):
- Android Bionic libc syscalls (open/connect/socket/sendto/execve)
- Reuses: EmbeddingManager, VectorSimilaritySearch, YaraEngine
- Model-agnostic embedding adapter (MPNET now, Nora later)
"""

import hashlib
import json
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


try:
    import numpy as np

    NUMPY_AVAILABLE = True
except ImportError:
    NUMPY_AVAILABLE = False

from src.analyzers_unified.ai.agentic_workflow.tool_output import (
    ArtifactRegistry,
    standardize_tool_output,
)


logger = logging.getLogger(__name__)

# === Backend Activation Flags (R36 pattern) ===
try:
    from src.knowledge.embeddings.embedding_manager import EmbeddingManager

    _HAS_EMBEDDING_MANAGER = True
except ImportError:
    _HAS_EMBEDDING_MANAGER = False

try:
    from src.analyzers_unified.static_analyzer.yara_engine import YaraEngine

    _HAS_YARA_ENGINE = True
except ImportError:
    _HAS_YARA_ENGINE = False

try:
    from langchain_core.tools import tool

    LANGCHAIN_AVAILABLE = True
except ImportError:
    LANGCHAIN_AVAILABLE = False

    def tool(name: Optional[Any] = None, *, args_schema: Optional[Any] = None) -> Any:
        def decorator(func: Any) -> Any:
            func.__tool_name__ = name or func.__name__
            return func

        if callable(name):
            f = name
            name = None
            return decorator(f)
        return decorator


# ---- Optional dependency imports ----

try:
    from src.knowledge.embeddings.embedding_manager import EmbeddingManager

    EMBEDDING_AVAILABLE = True
except ImportError:
    EMBEDDING_AVAILABLE = False
    logger.debug("EmbeddingManager unavailable; behavioral embedding disabled")

try:
    from src.knowledge.binary_vectorization.vector_similarity import VectorSimilaritySearch

    VECTOR_SEARCH_AVAILABLE = True
except ImportError:
    VECTOR_SEARCH_AVAILABLE = False
    logger.debug("VectorSimilaritySearch unavailable; similarity search disabled")

try:
    from src.analyzers_unified.static_analyzer.yara_engine import YaraEngine

    YARA_AVAILABLE = True
except ImportError:
    YARA_AVAILABLE = False
    logger.debug("YaraEngine unavailable; YARA behavioral matching disabled")


# ---- Android syscall mappings ----

ANDROID_SYSCALL_CATEGORIES = {
    "open": "file_access",
    "openat": "file_access",
    "connect": "network_c2",
    "socket": "network_init",
    "sendto": "data_exfil",
    "execve": "code_exec",
}

# Suspicious path patterns for Android
_SUSPICIOUS_PATHS = re.compile(
    r"(/data/local/tmp|/system/bin/su|/proc/self|/dev/ptmx"
    r"|/sdcard/\..*|/data/data/[^/]+/databases)",
    re.IGNORECASE,
)

# ATT&CK Mobile technique mapping
_ATTCK_MAP = {
    "file_access": "MA-T1005",  # Data from Local System
    "network_c2": "MA-T1041",  # C2 Communication
    "network_init": "MA-T1071",  # Application Layer Protocol
    "data_exfil": "MA-T1048",  # Exfiltration Over C2 Channel
    "code_exec": "MA-T1059",  # Command and Scripting Interpreter
}


# ---- Behavioral feature extraction ----


def _extract_features_from_trace(trace_path: str) -> tuple[list[dict], dict]:
    """Parse Frida trace log and extract Android syscall features.

    Supports two formats:
    1. JSON Lines (each line is a JSON object with 'syscall', 'args', etc.)
    2. strace-like text (e.g. ``open("/data/...", O_RDONLY) = 3``)

    Returns (features_list, stats_dict).
    """
    features: list[dict] = []
    stats = {cat: 0 for cat in set(ANDROID_SYSCALL_CATEGORIES.values())}
    stats["total"] = 0

    try:
        fh = open(trace_path, encoding="utf-8", errors="ignore")
    except (FileNotFoundError, PermissionError, OSError) as exc:
        logger.warning("Cannot open trace file %s: %s", trace_path, exc)
        return features, stats

    with fh:
        for line_no, raw_line in enumerate(fh, 1):
            line = raw_line.strip()
            if not line:
                continue

            feature = None

            # Try JSON Lines format first
            if line.startswith("{"):
                try:
                    entry = json.loads(line)
                    sc = entry.get("syscall", entry.get("api", ""))
                    if sc in ANDROID_SYSCALL_CATEGORIES:
                        cat = ANDROID_SYSCALL_CATEGORIES[sc]
                        feature = {
                            "syscall": sc,
                            "category": cat,
                            "args": entry.get("args", []),
                            "return_value": entry.get("retval", entry.get("return", "")),
                            "attck": _ATTCK_MAP.get(cat, ""),
                        }
                except json.JSONDecodeError:
                    pass

            # Fallback: strace-like text parsing
            if feature is None:
                for sc_name in ANDROID_SYSCALL_CATEGORIES:
                    pattern = rf"{sc_name}\(([^)]*)\)\s*=\s*(\S+)"
                    m = re.search(pattern, line)
                    if m:
                        cat = ANDROID_SYSCALL_CATEGORIES[sc_name]
                        raw_args = m.group(1)
                        retval = m.group(2)
                        feature = {
                            "syscall": sc_name,
                            "category": cat,
                            "args": [a.strip().strip('"') for a in raw_args.split(",")],
                            "return_value": retval,
                            "attck": _ATTCK_MAP.get(cat, ""),
                        }
                        break

            if feature is None:
                continue

            # Enrich: flag suspicious paths (cap args_str for safety)
            args_str = " ".join(str(a) for a in feature["args"])[:1024]
            if _SUSPICIOUS_PATHS.search(args_str):
                feature["suspicious"] = True

            features.append(feature)
            stats[feature["category"]] = stats.get(feature["category"], 0) + 1
            stats["total"] += 1

            # Cap at 500 features to avoid memory issues
            if len(features) >= 500:
                logger.warning(
                    "Hit 500 feature limit at line %d in %s, truncating",
                    line_no,
                    trace_path,
                )
                break

    return features, stats


def _features_to_texts(features: list[dict]) -> list[str]:
    """Convert behavioral features to embedding-friendly text representations."""
    texts = []
    for f in features:
        args_str = " ".join(str(a) for a in f.get("args", []))[:1024]
        text = f"{f['syscall']}({args_str}) [{f['category']}]"
        if f.get("suspicious"):
            text += " [SUSPICIOUS]"
        texts.append(text)
    return texts


# ---- Tool 1: android_behavioral_to_vector ----


class BehavioralToVectorInput(BaseModel):
    workspace_dir: str = Field(description="Analysis workspace directory")
    frida_trace_file: Optional[str] = Field(
        default=None, description="Path to Frida trace log. Falls back to ArtifactRegistry."
    )


@tool("android_behavioral_to_vector", args_schema=BehavioralToVectorInput)
@standardize_tool_output
def android_behavioral_to_vector(
    workspace_dir: str,
    frida_trace_file: Optional[str] = None,
) -> Dict[str, Any]:
    """Extract Android syscall features from Frida trace and vectorize them.

    Parses open/connect/socket/sendto/execve calls, generates behavior text,
    embeds via EmbeddingManager, and registers results in ArtifactRegistry.
    """
    if not EMBEDDING_AVAILABLE:
        return {"error": "EmbeddingManager not available", "features": []}

    # Resolve trace file
    trace_path = frida_trace_file
    if not trace_path:
        prev = ArtifactRegistry.find("execute_frida_dynamic")
        if prev and isinstance(prev, dict):
            trace_path = prev.get("trace_log_path") or prev.get("frida_trace_file")
        if not trace_path:
            prev2 = ArtifactRegistry.find("hook_crypto_runtime")
            if prev2 and isinstance(prev2, dict):
                trace_path = prev2.get("trace_log_path")
    if not trace_path:
        return {
            "error": "Frida trace file not specified and not found in ArtifactRegistry",
            "features": [],
        }

    # Path traversal guard: trace must be under workspace_dir
    try:
        resolved = os.path.realpath(trace_path)
        ws_resolved = os.path.realpath(workspace_dir)
        if not resolved.startswith(ws_resolved + os.sep) and resolved != ws_resolved:
            return {"error": f"Trace path outside workspace: {trace_path}", "features": []}
    except (ValueError, OSError):
        return {"error": f"Invalid trace path: {trace_path}", "features": []}

    # Extract features (open() handled inside with try/except)
    features, stats = _extract_features_from_trace(trace_path)
    if not features:
        return {"error": "No syscall features extracted from trace", "features": []}

    # Vectorize
    texts = _features_to_texts(features)
    try:
        emb_mgr = EmbeddingManager(model_name="all-MiniLM-L6-v2")
        embeddings = emb_mgr.embed_texts(texts)
    except Exception as exc:
        logger.error("EmbeddingManager failed: %s", exc)
        return {"error": f"Embedding generation failed: {exc}", "features": features}
    embedding_dim = len(embeddings[0]) if embeddings else 0

    # Register to ArtifactRegistry for downstream tools
    ArtifactRegistry.register(
        "android_behavioral_to_vector",
        {
            "features": features,
            "texts": texts,
            "embeddings": embeddings,
            "stats": stats,
            "embedding_dim": embedding_dim,
            "trace_source": os.path.basename(trace_path),
        },
    )

    result_dict = {
        "features_count": len(features),
        "embedding_dim": embedding_dim,
        "syscall_stats": stats,
        "sample_features": features[:3],
    }

    # === R36 Backend Enrichment: Embedding Manager Capabilities ===
    if _HAS_EMBEDDING_MANAGER:
        try:
            instance = EmbeddingManager(model_name="all-MiniLM-L6-v2")
            result_dict["embedding_manager_enrichment"] = {
                "available": True,
                "capabilities": [
                    "text_embedding",
                    "batch_embedding",
                    "semantic_search",
                    "similarity_computation",
                ],
                "model": "all-MiniLM-L6-v2",
            }
        except Exception as e:
            logger.debug(f"EmbeddingManager enrichment failed: {e}")

    return result_dict


# ---- Tool 2: android_search_similar_behaviors ----


class SimilarBehaviorsInput(BaseModel):
    workspace_dir: str = Field(description="Analysis workspace directory")
    query_embedding: Optional[List[float]] = Field(
        default=None, description="Query embedding vector. Falls back to ArtifactRegistry."
    )
    top_k: int = Field(default=5, description="Number of top matches to return")
    threshold: float = Field(default=0.70, description="Minimum similarity score (0-1)")


@tool("android_search_similar_behaviors", args_schema=SimilarBehaviorsInput)
@standardize_tool_output
def android_search_similar_behaviors(
    workspace_dir: str,
    query_embedding: Optional[List[float]] = None,
    top_k: int = 5,
    threshold: float = 0.70,
) -> Dict[str, Any]:
    """Search for similar behavioral patterns using vector similarity.

    Uses VectorSimilaritySearch (FAISS) to find matching behavior signatures
    from the registered behavioral corpus.
    """
    if not VECTOR_SEARCH_AVAILABLE:
        return {"error": "VectorSimilaritySearch not available", "matches": []}

    # Validate parameters
    top_k = max(1, min(top_k, 100))
    threshold = max(0.0, min(threshold, 1.0))

    # Resolve query embedding
    if not query_embedding:
        if not NUMPY_AVAILABLE:
            return {"error": "numpy not available for embedding averaging", "matches": []}
        prev = ArtifactRegistry.find("android_behavioral_to_vector")
        if prev and isinstance(prev, dict) and prev.get("embeddings"):
            all_embs = prev["embeddings"]
            if all_embs:
                avg = np.mean(all_embs, axis=0).tolist()
                query_embedding = avg
    if not query_embedding:
        return {"error": "No query embedding available", "matches": []}

    # Build corpus from ArtifactRegistry
    prev = ArtifactRegistry.find("android_behavioral_to_vector")
    if not prev or not isinstance(prev, dict) or not prev.get("embeddings"):
        return {"error": "No behavioral corpus in ArtifactRegistry", "matches": []}

    corpus_embeddings = prev["embeddings"]
    corpus_features = prev.get("features", [])

    # Build search index and search
    try:
        searcher = VectorSimilaritySearch(metric="cosine", use_faiss=True)
        metadata_list = [
            {"index": i, "syscall": f.get("syscall", ""), "category": f.get("category", "")}
            for i, f in enumerate(corpus_features)
        ]
        searcher.build_index(corpus_embeddings, metadata=metadata_list)
        results = searcher.search(query_embedding, top_k=top_k)
    except Exception as exc:
        logger.error("VectorSimilaritySearch failed: %s", exc)
        return {"error": f"Vector search failed: {exc}", "matches": []}

    # Filter by threshold
    matches = []
    for result in results:
        if result.similarity >= threshold:
            feature_idx = result.index
            feature_data = (
                corpus_features[feature_idx] if feature_idx < len(corpus_features) else {}
            )
            matches.append(
                {
                    "similarity": round(result.similarity, 4),
                    "feature": feature_data,
                    "metadata": result.metadata or {},
                }
            )

    query_hash = hashlib.sha256(json.dumps(query_embedding[:8]).encode()).hexdigest()[:12]

    return {
        "matches_count": len(matches),
        "matches": matches,
        "query_hash": query_hash,
        "corpus_size": len(corpus_embeddings),
    }


# ---- Tool 3: android_yara_match_behavior ----


class YaraMatchBehaviorInput(BaseModel):
    workspace_dir: str = Field(description="Analysis workspace directory")
    rule_namespace: str = Field(
        default="behavioral",
        description="YARA rule namespace to load",
    )


@tool("android_yara_match_behavior", args_schema=YaraMatchBehaviorInput)
@standardize_tool_output
def android_yara_match_behavior(
    workspace_dir: str,
    rule_namespace: str = "behavioral",
) -> Dict[str, Any]:
    """Match behavioral features against YARA rules.

    Loads YARA rules from workspace or default behavioral rules directory,
    scans the serialized behavioral feature text, and returns matches.
    """
    if not YARA_AVAILABLE:
        return {"error": "YaraEngine not available", "matched_rules": []}

    # Get behavioral text from ArtifactRegistry
    prev = ArtifactRegistry.find("android_behavioral_to_vector")
    if not prev or not isinstance(prev, dict) or not prev.get("texts"):
        return {"error": "No behavioral features in ArtifactRegistry", "matched_rules": []}

    behavior_texts = prev["texts"]
    combined_text = "\n".join(behavior_texts)

    # Initialize YARA engine
    engine = YaraEngine()

    # Try loading behavioral rules from multiple locations
    rule_dirs = [
        os.path.join(workspace_dir, "yara_rules", "behavioral"),
        os.path.join(workspace_dir, "yara_rules"),
        os.path.join(
            os.path.dirname(__file__),
            "..",
            "..",
            "..",
            "analyzers_unified",
            "core",
            "custom_rules",
        ),
    ]

    rules_loaded = False
    for rule_dir in rule_dirs:
        if rule_dir and os.path.isdir(rule_dir):
            try:
                for rule_file in Path(rule_dir).glob("*.yar"):
                    engine.add_rule_source(rule_namespace, str(rule_file))
                    rules_loaded = True
                for rule_file in Path(rule_dir).glob("*.yara"):
                    engine.add_rule_source(rule_namespace, str(rule_file))
                    rules_loaded = True
            except Exception as exc:
                logger.warning("Failed to load YARA rules from %s: %s", rule_dir, exc)
                continue
            if rules_loaded:
                break

    if not rules_loaded:
        return {
            "matched_rules": [],
            "total_scanned": len(behavior_texts),
            "warning": f"No YARA rules found in: {rule_dirs}",
        }

    # Scan behavioral text as bytes
    try:
        scan_result = engine.scan_data(
            combined_text.encode("utf-8"),
            namespace=rule_namespace,
        )
    except Exception as exc:
        logger.error("YARA scan failed: %s", exc)
        return {"error": f"YARA scan failed: {exc}", "matched_rules": []}

    matched_rules = []
    for match_info in scan_result.get("matches", []):
        matched_rules.append(
            {
                "rule": match_info.get("rule", ""),
                "namespace": match_info.get("namespace", rule_namespace),
                "tags": match_info.get("tags", []),
                "meta": match_info.get("meta", {}),
                "strings_matched": len(match_info.get("strings", [])),
            }
        )

    result_dict = {
        "matched_rules_count": len(matched_rules),
        "matched_rules": matched_rules,
        "total_scanned": len(behavior_texts),
        "rule_namespace": rule_namespace,
    }

    # === R36 Backend Enrichment: YARA Engine Capabilities ===
    if _HAS_YARA_ENGINE:
        try:
            instance = YaraEngine()
            result_dict["yara_engine_enrichment"] = {
                "available": True,
                "capabilities": [
                    "rule_loading",
                    "pattern_matching",
                    "multi_namespace_scanning",
                    "rule_metadata_extraction",
                ],
            }
        except Exception as e:
            logger.debug(f"YaraEngine enrichment failed: {e}")

    return result_dict
