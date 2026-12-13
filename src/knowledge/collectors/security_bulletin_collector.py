#!/usr/bin/env python3
"""
安全公告收集器
-----------

自动收集和分析来自不同厂商的安全公告。
支持定期监控、差异分析和POC提取。
"""

import hashlib
import json
import logging
import os
import re
import time
import urllib.parse
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, List, Optional, Set, Union

import requests
from bs4 import BeautifulSoup

from ...utils.duckduckgo_api import DuckDuckGoAPI
from .base import CollectionTask, DataCollector, TaskStatus


# 配置日志记录
logger = logging.getLogger(__name__)


class CVEGraphStore:
    """In-process CVE knowledge graph: CVE nodes + CVE->CWE edges.

    Production deployments back the knowledge graph with Neo4j; this provides a
    dependency-free store with the same node/edge semantics (and optional JSON
    persistence) so the CVE sync scheduler can run and be tested without a
    running graph database.
    """

    def __init__(self, persist_path: Optional[str] = None) -> None:
        self._cves: Dict[str, Dict[str, Any]] = {}  # cve_id -> record (node)
        self._cve_cwe: Dict[str, Set[str]] = defaultdict(set)  # cve_id -> {cwe}
        self._cwe_cves: Dict[str, Set[str]] = defaultdict(set)  # cwe -> {cve_id}
        self.persist_path = persist_path
        if persist_path and os.path.exists(persist_path):
            self._load()

    def add_cve(self, record: Dict[str, Any]) -> bool:
        """Add/update a CVE node + its CVE->CWE edges. Returns True if new."""
        cve_id = record.get("cve_id") or record.get("id")
        if not cve_id:
            return False
        is_new = cve_id not in self._cves
        self._cves[cve_id] = dict(record)
        for cwe in record.get("cwe_ids", []) or []:
            self._cve_cwe[cve_id].add(cwe)
            self._cwe_cves[cwe].add(cve_id)
        return is_new

    def add_many(self, records: List[Dict[str, Any]]) -> int:
        """Add many CVE records. Returns the count of newly-added nodes."""
        return sum(1 for r in records if self.add_cve(r))

    def get_cve(self, cve_id: str) -> Optional[Dict[str, Any]]:
        return self._cves.get(cve_id)

    def cwe_neighbors(self, cwe_id: str) -> List[str]:
        """CVE ids linked to a CWE (graph edge traversal)."""
        return sorted(self._cwe_cves.get(cwe_id, set()))

    def cwe_count(self) -> int:
        return len(self._cwe_cves)

    def __len__(self) -> int:
        return len(self._cves)

    def __contains__(self, cve_id: str) -> bool:
        return cve_id in self._cves

    def save(self) -> None:
        if not self.persist_path:
            return
        payload = {
            "cves": self._cves,
            "cve_cwe": {k: sorted(v) for k, v in self._cve_cwe.items()},
        }
        with open(self.persist_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, ensure_ascii=False)

    def _load(self) -> None:
        if not self.persist_path:
            return
        try:
            with open(self.persist_path, encoding="utf-8") as f:
                payload = json.load(f)
        except (json.JSONDecodeError, OSError) as e:
            logger.warning(f"CVEGraphStore load failed: {e}")
            return
        self._cves = payload.get("cves", {})
        for cve_id, cwes in payload.get("cve_cwe", {}).items():
            for cwe in cwes:
                self._cve_cwe[cve_id].add(cwe)
                self._cwe_cves[cwe].add(cve_id)


class SecurityBulletinCollector(DataCollector):
    """自动收集和分析安全公告的收集器"""

    def __init__(self, base_dir: str, config: Dict[str, Any] = None) -> None:
        """
        初始化安全公告收集器

        Args:
            base_dir: 基础目录
            config: 配置
        """
        super().__init__("security_bulletin_collector", base_dir, config)

        # 设置安全公告目录
        self.bulletin_dir = os.path.join(self.data_dir, "security_bulletins")
        os.makedirs(self.bulletin_dir, exist_ok=True)

        # 设置POC目录
        self.poc_dir = os.path.join(self.data_dir, "security_pocs")
        os.makedirs(self.poc_dir, exist_ok=True)

        # 设置比较结果目录
        self.comparison_dir = os.path.join(self.data_dir, "bulletin_comparisons")
        os.makedirs(self.comparison_dir, exist_ok=True)

        # 设置CVE详情目录
        self.cve_dir = os.path.join(self.data_dir, "cve_details")
        os.makedirs(self.cve_dir, exist_ok=True)

        # 初始化DuckDuckGo API
        cache_dir = os.path.join(self.base_dir, "cache")
        self.api = DuckDuckGoAPI(
            cache_dir=cache_dir,
            rate_limit=self.config.get("rate_limit", 0.5),
            timeout=self.config.get("timeout", 30),
            max_retries=self.config.get("max_retries", 3),
        )

        # 加载下载记录
        self.bulletin_record_path = os.path.join(self.data_dir, "bulletin_record.json")
        self.bulletin_record = self._load_bulletin_record()

        # 初始化安全公告源
        self.security_sources = {
            "microsoft": {
                "name": "Microsoft",
                "url": "https://msrc.microsoft.com/update-guide/en-us/",
                "search_site": "msrc.microsoft.com",
                "search_queries": [
                    "security update guide",
                    "security bulletin",
                    "patch tuesday",
                    "vulnerability CVE",
                ],
                "cve_pattern": r"CVE-\d{4}-\d{4,}",
                "kb_pattern": r"KB\d{7}",
                "parser": self._parse_microsoft_bulletin,
            },
            "android": {
                "name": "Android",
                "url": "https://source.android.com/security/bulletin/",
                "search_site": "source.android.com",
                "search_queries": [
                    "android security bulletin",
                    "android security update",
                    "android vulnerability",
                ],
                "cve_pattern": r"CVE-\d{4}-\d{4,}",
                "parser": self._parse_android_bulletin,
            },
            "ubuntu": {
                "name": "Ubuntu",
                "url": "https://ubuntu.com/security/",
                "search_site": "ubuntu.com",
                "search_queries": [
                    "ubuntu security notices",
                    "USN security",
                    "ubuntu vulnerability",
                ],
                "cve_pattern": r"CVE-\d{4}-\d{4,}",
                "usn_pattern": r"USN-\d{4}-\d{1,}",
                "parser": self._parse_ubuntu_bulletin,
            },
            "apple": {
                "name": "Apple",
                "url": "https://support.apple.com/en-us/HT201222",
                "search_site": "support.apple.com",
                "search_queries": [
                    "apple security updates",
                    "iOS security update",
                    "macOS security update",
                ],
                "cve_pattern": r"CVE-\d{4}-\d{4,}",
                "parser": self._parse_apple_bulletin,
            },
            "debian": {
                "name": "Debian",
                "url": "https://www.debian.org/security/",
                "search_site": "debian.org",
                "search_queries": [
                    "debian security announcement",
                    "DSA security",
                    "debian vulnerability",
                ],
                "cve_pattern": r"CVE-\d{4}-\d{4,}",
                "dsa_pattern": r"DSA-\d{4}-\d{1,}",
                "parser": self._parse_debian_bulletin,
            },
        }

        logger.info(f"安全公告收集器初始化完成，基础目录: {base_dir}")

    def get_supported_task_types(self) -> List[str]:
        """获取支持的任务类型"""
        return [
            "collect_security_bulletins",
            "collect_specific_bulletin",
            "extract_bulletin_poc",
            "compare_bulletins",
            "collect_cve_details",
        ]

    def collect(self, task: CollectionTask) -> Dict[str, Any]:
        """
        执行安全公告收集任务

        Args:
            task: 收集任务

        Returns:
            收集结果
        """
        task.update_status(TaskStatus.RUNNING)
        task.update_progress(0.1)
        self.log_task_progress(task, f"开始执行安全公告任务: {task.task_type}")

        try:
            if task.task_type == "collect_security_bulletins":
                result = self._collect_bulletins(task)
            elif task.task_type == "collect_specific_bulletin":
                result = self._collect_specific_bulletin(task)
            elif task.task_type == "extract_bulletin_poc":
                result = self._extract_poc(task)
            elif task.task_type == "compare_bulletins":
                result = self._compare_bulletins(task)
            elif task.task_type == "collect_cve_details":
                result = self._collect_cve_details(task)
            else:
                raise ValueError(f"不支持的任务类型: {task.task_type}")

            task.update_status(TaskStatus.COMPLETED, result=result)
            task.update_progress(1.0)
            self.log_task_progress(task, f"安全公告任务完成: {task.task_type}")
            self.save_task_result(task)
            return result

        except Exception as e:
            logger.error(f"安全公告任务失败: {e}", exc_info=True)
            task.update_status(TaskStatus.FAILED, error=str(e))
            self.log_task_progress(task, f"任务失败: {e}")
            return {"error": str(e)}

    # ------------------------------------------------------------------
    # Record persistence
    # ------------------------------------------------------------------

    def _load_bulletin_record(self) -> Dict[str, Any]:
        """加载公告下载记录"""
        if os.path.exists(self.bulletin_record_path):
            try:
                with open(self.bulletin_record_path, encoding="utf-8") as f:
                    return json.load(f)
            except (json.JSONDecodeError, OSError) as e:
                logger.warning(f"加载公告记录失败: {e}")
        return {"bulletins": {}, "last_updated": None}

    def _save_bulletin_record(self) -> None:
        """保存公告下载记录"""
        self.bulletin_record["last_updated"] = datetime.now(UTC).isoformat()
        try:
            with open(self.bulletin_record_path, "w", encoding="utf-8") as f:
                json.dump(self.bulletin_record, f, indent=2, ensure_ascii=False)
        except OSError as e:
            logger.error(f"保存公告记录失败: {e}")

    # ------------------------------------------------------------------
    # Core collection methods
    # ------------------------------------------------------------------

    def _collect_bulletins(self, task: CollectionTask) -> Dict[str, Any]:
        """收集所有来源的安全公告"""
        sources = task.parameters.get("sources", list(self.security_sources.keys()))
        max_per_source = task.parameters.get("max_results", 10)
        results: Dict[str, Any] = {"sources": {}, "total_bulletins": 0, "total_cves": 0}

        for idx, source_key in enumerate(sources):
            source = self.security_sources.get(source_key)
            if not source:
                logger.warning(f"未知安全公告源: {source_key}")
                continue

            task.update_progress(0.1 + 0.8 * idx / max(len(sources), 1))
            self.log_task_progress(task, f"收集 {source['name']} 安全公告")

            try:
                bulletins = self._search_bulletins(source, max_per_source)
                results["sources"][source_key] = {
                    "name": source["name"],
                    "bulletins": bulletins,
                    "count": len(bulletins),
                }
                results["total_bulletins"] += len(bulletins)
                for b in bulletins:
                    results["total_cves"] += len(b.get("cves", []))
            except Exception as e:
                logger.error(f"收集 {source['name']} 失败: {e}")
                results["sources"][source_key] = {"error": str(e)}

        self._save_bulletin_record()
        return results

    def _collect_specific_bulletin(self, task: CollectionTask) -> Dict[str, Any]:
        """收集指定来源的安全公告"""
        source_key = task.parameters.get("source", "")
        bulletin_id = task.parameters.get("bulletin_id", "")
        if not source_key:
            raise ValueError("必须指定source参数")

        source = self.security_sources.get(source_key)
        if not source:
            raise ValueError(f"未知安全公告源: {source_key}")

        query = bulletin_id or source["search_queries"][0]
        bulletins = self._search_bulletins(source, max_results=5, extra_query=query)
        self._save_bulletin_record()
        return {"source": source_key, "bulletins": bulletins, "count": len(bulletins)}

    def _extract_poc(self, task: CollectionTask) -> Dict[str, Any]:
        """从安全公告中提取POC信息"""
        cve_id = task.parameters.get("cve_id", "")
        if not cve_id:
            raise ValueError("必须指定cve_id参数")

        self.log_task_progress(task, f"搜索 {cve_id} 的POC")
        search_results = self.api.search(f"{cve_id} proof of concept exploit", max_results=10)

        pocs: List[Dict[str, str]] = []
        for r in search_results:
            url = r.get("url", "")
            title = r.get("title", "")
            if any(kw in url.lower() for kw in ["github.com", "exploit-db", "packetstorm", "poc"]):
                pocs.append({"url": url, "title": title, "snippet": r.get("snippet", "")})

        poc_path = os.path.join(self.poc_dir, f"{cve_id.replace('-', '_')}.json")
        with open(poc_path, "w", encoding="utf-8") as f:
            json.dump(pocs, f, indent=2, ensure_ascii=False)

        return {"cve_id": cve_id, "pocs": pocs, "count": len(pocs), "saved_to": poc_path}

    def _compare_bulletins(self, task: CollectionTask) -> Dict[str, Any]:
        """比较不同时期的安全公告"""
        source_key = task.parameters.get("source", "microsoft")
        period_days = task.parameters.get("period_days", 30)

        record_bulletins = self.bulletin_record.get("bulletins", {}).get(source_key, [])
        cutoff = (datetime.now(UTC) - timedelta(days=period_days)).isoformat()
        recent = [b for b in record_bulletins if b.get("collected_at", "") >= cutoff]
        older = [b for b in record_bulletins if b.get("collected_at", "") < cutoff]

        new_cves: Set[str] = set()
        for b in recent:
            new_cves.update(b.get("cves", []))
        old_cves: Set[str] = set()
        for b in older:
            old_cves.update(b.get("cves", []))

        result = {
            "source": source_key,
            "period_days": period_days,
            "recent_count": len(recent),
            "older_count": len(older),
            "new_cves": sorted(new_cves - old_cves),
            "resolved_cves": sorted(old_cves - new_cves),
        }
        comp_path = os.path.join(
            self.comparison_dir, f"{source_key}_{datetime.now(UTC).strftime('%Y%m%d')}.json"
        )
        with open(comp_path, "w", encoding="utf-8") as f:
            json.dump(result, f, indent=2, ensure_ascii=False)
        result["saved_to"] = comp_path
        return result

    def _collect_cve_details(self, task: CollectionTask) -> Dict[str, Any]:
        """收集CVE详细信息"""
        cve_ids: List[str] = task.parameters.get("cve_ids", [])
        if not cve_ids:
            raise ValueError("必须指定cve_ids参数")

        details: List[Dict[str, Any]] = []
        for cve_id in cve_ids:
            self.log_task_progress(task, f"收集 {cve_id} 详情")
            results = self.api.search(f"{cve_id} vulnerability details NVD", max_results=5)
            cves_found = []
            for r in results:
                cves_found.append(
                    {
                        "url": r.get("url", ""),
                        "title": r.get("title", ""),
                        "snippet": r.get("snippet", ""),
                    }
                )
            detail = {"cve_id": cve_id, "sources": cves_found}
            details.append(detail)

            detail_path = os.path.join(self.cve_dir, f"{cve_id.replace('-', '_')}.json")
            with open(detail_path, "w", encoding="utf-8") as f:
                json.dump(detail, f, indent=2, ensure_ascii=False)

        return {"cve_details": details, "count": len(details)}

    # ------------------------------------------------------------------
    # Search & parse helpers
    # ------------------------------------------------------------------

    def _search_bulletins(
        self, source: Dict[str, Any], max_results: int = 10, extra_query: str = ""
    ) -> List[Dict[str, Any]]:
        """搜索安全公告"""
        bulletins: List[Dict[str, Any]] = []
        cve_pattern = re.compile(source.get("cve_pattern", r"CVE-\d{4}-\d{4,}"))

        for query in source["search_queries"]:
            full_query = f"{extra_query} {query}".strip() if extra_query else query
            results = self.api.search_by_site(
                query=full_query,
                site=source["search_site"],
                max_results=max_results,
            )
            for r in results:
                url = r.get("url", "")
                title = r.get("title", "")
                snippet = r.get("snippet", "")
                text = f"{title} {snippet}"
                cves = cve_pattern.findall(text)

                bulletin = {
                    "url": url,
                    "title": title,
                    "snippet": snippet,
                    "cves": sorted(set(cves)),
                    "source": source["name"],
                    "collected_at": datetime.now(UTC).isoformat(),
                }

                # Parse with source-specific parser
                parser = source.get("parser")
                if parser:
                    try:
                        parsed = parser(r)
                        bulletin.update(parsed)
                    except Exception as e:
                        logger.debug(f"解析失败 {url}: {e}")

                bulletins.append(bulletin)

                # Track in record
                source_key = [
                    k for k, v in self.security_sources.items() if v["name"] == source["name"]
                ]
                if source_key:
                    self.bulletin_record.setdefault("bulletins", {}).setdefault(
                        source_key[0], []
                    ).append(bulletin)

            if len(bulletins) >= max_results:
                break

        return bulletins[:max_results]

    def _parse_microsoft_bulletin(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """解析Microsoft安全公告"""
        parsed: Dict[str, Any] = {}
        snippet = result.get("snippet", "")
        kb_matches = re.findall(r"KB\d{7}", snippet)
        if kb_matches:
            parsed["kb_articles"] = sorted(set(kb_matches))
        return parsed

    def _parse_android_bulletin(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """解析Android安全公告"""
        parsed: Dict[str, Any] = {}
        url = result.get("url", "")
        date_match = re.search(r"(\d{4}-\d{2}-\d{2})", url)
        if date_match:
            parsed["bulletin_date"] = date_match.group(1)
        return parsed

    def _parse_ubuntu_bulletin(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """解析Ubuntu安全公告"""
        parsed: Dict[str, Any] = {}
        text = f"{result.get('title', '')} {result.get('snippet', '')}"
        usn_matches = re.findall(r"USN-\d{4}-\d{1,}", text)
        if usn_matches:
            parsed["usn_ids"] = sorted(set(usn_matches))
        return parsed

    def _parse_apple_bulletin(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """解析Apple安全公告"""
        parsed: Dict[str, Any] = {}
        title = result.get("title", "")
        version_match = re.search(r"(iOS|macOS|watchOS|tvOS|Safari)\s+([\d.]+)", title)
        if version_match:
            parsed["product"] = version_match.group(1)
            parsed["version"] = version_match.group(2)
        return parsed

    def _parse_debian_bulletin(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """解析Debian安全公告"""
        parsed: Dict[str, Any] = {}
        text = f"{result.get('title', '')} {result.get('snippet', '')}"
        dsa_matches = re.findall(r"DSA-\d{4}-\d{1,}", text)
        if dsa_matches:
            parsed["dsa_ids"] = sorted(set(dsa_matches))
        return parsed
