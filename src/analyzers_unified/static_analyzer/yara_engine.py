"""
Enhanced YARA Engine for Innora-Sentinel

Features:
- Pre-compiled rules (.yc format)
- Custom modules
- Performance optimization
"""

import hashlib
import logging
import os
import pickle
import time
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

import yara


logger = logging.getLogger(__name__)


@dataclass
class YaraRule:
    """YARA rule metadata"""

    name: str
    namespace: str
    tags: List[str]
    strings: List[str]
    condition: str
    source: str  # core, custom, performance


class YaraEngine:
    """
    Enhanced YARA Engine

    Features:
    - Pre-compiled rules cache
    - Multi-namespace support
    - Custom module support
    - Performance optimization
    """

    def __init__(self, cache_dir: str = "/tmp/yara_cache", max_cache_size: int = 100) -> None:
        self.cache_dir = cache_dir
        self.max_cache_size = max_cache_size

        # Compiled rules cache
        self._compiled: Dict[str, yara.Rules] = {}
        self._cache_index: Dict[str, Dict] = {}

        # Rule sources
        self._rule_sources: Dict[str, str] = {}

        # Stats
        self.stats = {"hits": 0, "misses": 0, "compilations": 0}

        # Ensure cache directory exists
        os.makedirs(cache_dir, exist_ok=True)

    def add_rule_source(self, namespace: str, rule_path: str) -> None:
        """Add rule source"""
        self._rule_sources[namespace] = rule_path
        logger.info(f"Added rule source: {namespace} -> {rule_path}")

    def add_builtin_packers(self) -> "YaraEngine":
        """注册内置 Android 加固/混淆检测规则 (absorption #41+#23, W1-R3)。

        生产消费闭环: rules_ir/yara_asset 的干净室规则经 YaraEngine
        暴露给扫描管线 (scan_file/scan_data 自动包含 packer 检测)。

        Returns:
            self (链式调用)
        """
        from src.analyzers_unified.rules_ir.yara_asset import ASSET_PATH

        self.add_rule_source("android_packers", str(ASSET_PATH))
        return self

    def _get_cache_key(self, namespace: str) -> str:
        """Generate cache key for namespace"""
        if namespace not in self._rule_sources:
            return ""

        rule_path = self._rule_sources[namespace]
        file_stat = os.stat(rule_path)
        mtime = file_stat.st_mtime

        key_data = f"{namespace}:{rule_path}:{mtime}"
        return hashlib.md5(key_data.encode()).hexdigest()  # nosec B324

    def _load_cache(self, namespace: str) -> Optional[yara.Rules]:
        """Load compiled rules from cache"""
        cache_key = self._get_cache_key(namespace)
        if not cache_key:
            return None

        cache_file = os.path.join(self.cache_dir, f"{cache_key}.yc")

        try:
            if os.path.exists(cache_file):
                with open(cache_file, "rb") as f:
                    compiled = pickle.load(f)
                    self.stats["hits"] += 1
                    logger.debug(f"Cache hit for namespace: {namespace}")
                    return compiled
        except Exception as e:
            logger.warning(f"Failed to load cache: {e}")

        return None

    def _save_cache(self, namespace: str, compiled: yara.Rules) -> None:
        """Save compiled rules to cache"""
        cache_key = self._get_cache_key(namespace)
        if not cache_key:
            return

        cache_file = os.path.join(self.cache_dir, f"{cache_key}.yc")

        try:
            with open(cache_file, "wb") as f:
                pickle.dump(compiled, f)

            # Update index
            self._cache_index[namespace] = {
                "cache_key": cache_key,
                "compiled_at": time.time(),
                "source": self._rule_sources[namespace],
            }

            # Cleanup old caches
            self._cleanup_cache()

            logger.info(f"Saved compiled rules to cache: {namespace}")

        except Exception as e:
            logger.warning(f"Failed to save cache: {e}")

    def _cleanup_cache(self) -> None:
        """Cleanup old cache files"""
        cache_files = []
        for f in os.listdir(self.cache_dir):
            if f.endswith(".yc"):
                fpath = os.path.join(self.cache_dir, f)
                cache_files.append((fpath, os.path.getmtime(fpath)))

        if len(cache_files) > self.max_cache_size:
            # Sort by mtime and remove oldest
            cache_files.sort(key=lambda x: x[1])
            for fpath, _ in cache_files[: -self.max_cache_size]:
                try:
                    os.remove(fpath)
                except Exception:
                    pass

    def compile_rules(self, namespace: str, force: bool = False) -> Optional[yara.Rules]:
        """
        Compile rules for a namespace

        Args:
            namespace: Namespace to compile
            force: Force recompilation

        Returns:
            Compiled rules
        """
        if namespace not in self._rule_sources:
            logger.error(f"Unknown namespace: {namespace}")
            return None

        # Check cache first
        if not force:
            cached = self._load_cache(namespace)
            if cached:
                self._compiled[namespace] = cached
                return cached

        # Compile rules
        try:
            rule_path = self._rule_sources[namespace]
            compiled = yara.compile(filepath=rule_path)

            # Cache
            self._save_cache(namespace, compiled)

            # Store in memory
            self._compiled[namespace] = compiled
            self.stats["compilations"] += 1

            logger.info(f"Compiled rules for namespace: {namespace}")
            return compiled

        except yara.SyntaxError as e:
            logger.error(f"YARA syntax error in {namespace}: {e}")
            return None
        except Exception as e:
            logger.error(f"Failed to compile rules: {e}")
            return None

    def compile_all(self, force: bool = False) -> Dict[str, bool]:
        """Compile all rule sources"""
        results = {}
        for namespace in self._rule_sources:
            results[namespace] = self.compile_rules(namespace, force) is not None
        return results

    def scan_file(self, file_path: str, namespace: Optional[str] = None) -> Dict[str, Any]:
        """
        Scan a file with YARA rules

        Args:
            file_path: Path to file
            namespace: Optional namespace filter

        Returns:
            Scan results
        """
        matches = []
        rules_checked = 0

        namespaces = [namespace] if namespace else self._compiled.keys()

        for ns in namespaces:
            if ns not in self._compiled:
                self.compile_rules(ns)

            if ns in self._compiled:
                rules_checked += len(self._compiled[ns].rules)
                try:
                    result = self._compiled[ns].match(file_path)
                    for match in result:
                        matches.append(
                            {
                                "rule": match.rule,
                                "namespace": match.namespace,
                                "tags": match.tags,
                                "strings": [str(s) for s in match.strings],
                                "meta": match.meta,
                            }
                        )
                except Exception as e:
                    logger.error(f"Scan error: {e}")

        return {
            "file": file_path,
            "matches": matches,
            "match_count": len(matches),
            "rules_checked": rules_checked,
        }

    def scan_data(self, data: bytes, namespace: Optional[str] = None) -> Dict[str, Any]:
        """Scan raw data with YARA rules"""
        matches = []
        namespaces = [namespace] if namespace else self._compiled.keys()

        for ns in namespaces:
            if ns not in self._compiled:
                self.compile_rules(ns)

            if ns in self._compiled:
                try:
                    result = self._compiled[ns].match(data=data)
                    for match in result:
                        matches.append(
                            {"rule": match.rule, "namespace": match.namespace, "tags": match.tags}
                        )
                except Exception as e:
                    logger.error(f"Scan error: {e}")

        return {"matches": matches, "match_count": len(matches)}

    def get_stats(self) -> Dict[str, Any]:
        """Get engine statistics"""
        return {
            "namespaces": len(self._rule_sources),
            "compiled": len(self._compiled),
            "stats": self.stats,
        }


# Custom module example (for advanced use)
class CustomYaraModule:
    """Base class for custom YARA modules"""

    @staticmethod
    def check_condition(module_data: Dict) -> bool:
        """Check module condition"""
        return True


# Convenience function
def create_engine(rules_dir: str = "./rules", cache_dir: str = "/tmp/yara_cache") -> YaraEngine:
    """Create and configure YARA engine"""
    engine = YaraEngine(cache_dir=cache_dir)

    # Load rule files
    if os.path.exists(rules_dir):
        for filename in os.listdir(rules_dir):
            if filename.endswith((".yar", ".yara")):
                namespace = filename.replace(".yar", "").replace(".yara", "")
                rule_path = os.path.join(rules_dir, filename)
                engine.add_rule_source(namespace, rule_path)

    return engine
