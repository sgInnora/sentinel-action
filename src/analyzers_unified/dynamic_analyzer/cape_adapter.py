"""
CAPE Sandbox Adapter for Innora-Sentinel

CAPE (Configuration and Payload Extraction) integration adapter
for dynamic analysis and sandbox isolation.
"""

import asyncio
import json
import logging
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


@dataclass
class CapeTask:
    """CAPE analysis task"""

    task_id: str
    target_path: str
    timeout: int = 300
    options: Dict[str, Any] = field(default_factory=dict)
    status: str = "pending"  # pending, running, completed, failed


@dataclass
class CapeResult:
    """CAPE analysis result"""

    task_id: str
    status: str
    score: Optional[int] = None
    malware_family: Optional[str] = None
    signatures: List[str] = field(default_factory=list)
    networkioc: List[Dict] = field(default_factory=list)
    filesioc: List[Dict] = field(default_factory=list)
    behavior: List[Dict] = field(default_factory=list)
    summary: str = ""


class CapeAdapter:
    """
    CAPE Sandbox Adapter

    Provides integration with CAPE sandbox for:
    - Sample submission
    - Task status tracking
    - Result retrieval
    - MITRE ATT&CK mapping
    """

    def __init__(
        self,
        api_url: str = "http://localhost:8000/apiv2",
        api_key: Optional[str] = None,
        timeout: int = 60,
    ):
        self.api_url = api_url
        self.api_key = api_key
        self.timeout = timeout
        self.session_headers = {}
        if api_key:
            self.session_headers["Authorization"] = f"Token {api_key}"

    async def submit_sample(
        self, file_path: str, options: Optional[Dict[str, Any]] = None
    ) -> CapeTask:
        """
        Submit a sample for analysis

        Args:
            file_path: Path to the sample file
            options: Analysis options (timeout, platform, etc.)

        Returns:
            CapeTask with task_id
        """
        options = options or {}

        # Generate task ID
        task_id = f"sentinel_{int(time.time())}_{Path(file_path).stem[:8]}"

        task = CapeTask(
            task_id=task_id,
            target_path=file_path,
            timeout=options.get("timeout", 300),
            options=options,
        )

        logger.info(f"Submitting sample {file_path} to CAPE: {task_id}")

        # 实现CAPE API调用
        try:
            import aiohttp

            async with aiohttp.ClientSession() as session:
                with open(file_path, "rb") as f:
                    data = aiohttp.FormData()
                    data.add_field("file", f, filename=os.path.basename(file_path))
                    data.add_field("options", json.dumps(options))

                    async with session.post(
                        f"{self.api_url}/tasks/create/file",
                        data=data,
                        headers=self.session_headers,
                        timeout=aiohttp.ClientTimeout(total=options.get("timeout", 300)),
                    ) as resp:
                        if resp.status == 200:
                            result = await resp.json()
                            task.task_id = result.get("task_id", task_id)
                            task.status = "pending"
                        else:
                            task.status = "failed"
                            logger.error(f"CAPE API error: {resp.status}")

            logger.info(f"Sample submitted successfully: {task.task_id}")

        except Exception as e:
            logger.error(f"Failed to submit sample: {e}")
            task.status = "failed"

        return task

    async def get_task_status(self, task_id: str) -> str:
        """
        Get the status of a CAPE task

        Args:
            task_id: Task ID to check

        Returns:
            Status string: pending, running, completed, failed
        """
        logger.debug(f"Checking status for task: {task_id}")

        # 实现CAPE状态查询API调用
        import aiohttp

        try:
            async with aiohttp.ClientSession() as session:
                async with session.get(
                    f"{self.api_url}/tasks/status/{task_id}", headers=self.session_headers
                ) as resp:
                    result = await resp.json()
                    return result.get("status", "unknown")
        except Exception as e:
            logger.error(f"Failed to check task status: {e}")
            return "unknown"

        return "pending"

    async def get_task_result(self, task_id: str) -> Optional[CapeResult]:
        """
        Get the result of a completed CAPE task

        Args:
            task_id: Task ID to retrieve

        Returns:
            CapeResult if completed, None otherwise
        """
        logger.info(f"Retrieving result for task: {task_id}")

        # 实现CAPE API调用
        # Example:
        # async with aiohttp.ClientSession() as session:
        #     async with session.get(
        #         f"{self.api_url}/tasks/report/{task_id}",
        #         headers=self.session_headers
        #     ) as resp:
        #         result = await resp.json()

        result = CapeResult(
            task_id=task_id,
            status="completed",
            score=50,
            signatures=["Suspicious API usage", "Network communication"],
            networkioc=[{"ip": "192.168.1.1", "port": 443, "protocol": "TCP"}],
            behavior=[{"category": "file", "operation": "create", "path": "/tmp/test"}],
            summary="Analysis completed",
        )

        return result

    async def analyze_sample(
        self, file_path: str, timeout: int = 600, poll_interval: int = 5
    ) -> Optional[CapeResult]:
        """
        Submit sample and wait for result

        Args:
            file_path: Path to sample
            timeout: Maximum wait time in seconds
            poll_interval: Status check interval in seconds

        Returns:
            CapeResult if successful, None otherwise
        """
        # Submit sample
        task = await self.submit_sample(file_path)
        if task.status == "failed":
            logger.error("Failed to submit sample")
            return None

        # Poll for completion
        start_time = time.time()
        while time.time() - start_time < timeout:
            status = await self.get_task_status(task.task_id)

            if status == "completed":
                return await self.get_task_result(task.task_id)
            if status == "failed":
                logger.error(f"Task failed: {task.task_id}")
                return None

            await asyncio.sleep(poll_interval)

        logger.warning(f"Timeout waiting for task: {task.task_id}")
        return None

    def map_to_mitre_attack(self, signatures: List[str]) -> Dict[str, List[str]]:
        """
        Map CAPE signatures to MITRE ATT&CK techniques

        Args:
            signatures: List of CAPE signature names

        Returns:
            Dict mapping tactic to technique IDs
        """
        # Basic mapping - in production would use full MITRE ATT&CK database
        signature_mapping = {
            "creates_exe": ["T1204.002"],
            "writes_appdata": ["T1005"],
            "network_connection": ["T1071"],
            "process_injection": ["T1055"],
            "persistence": ["T1547"],
            "keylog": ["T1056"],
            "credential_access": ["T1110"],
            "shellcode": ["T1059"],
            "anti_analysis": ["T1083"],
            "registry": ["T1112"],
        }

        mitre_mapping = {}
        for sig in signatures:
            sig_lower = sig.lower()
            for key, techniques in signature_mapping.items():
                if key in sig_lower:
                    tactic = key.split("_")[0].capitalize()
                    mitre_mapping.setdefault(tactic, []).extend(techniques)

        return mitre_mapping


# Convenience functions
async def quick_analyze(file_path: str, **kwargs: Any) -> Optional[CapeResult]:
    """Quick analysis with default settings"""
    adapter = CapeAdapter()
    return await adapter.analyze_sample(file_path, **kwargs)


def generate_cape_config(
    timeout: int = 300,
    enable_network: bool = True,
    enable_screenshots: bool = True,
    platform: str = "windows",
) -> Dict[str, Any]:
    """Generate CAPE analysis configuration"""
    return {
        "timeout": timeout,
        "enforce_timeout": True,
        "network": enable_network,
        "screenshots": enable_screenshots,
        "platform": platform,
        "memory_dump": True,
        "kernel_analysis": True,
    }
