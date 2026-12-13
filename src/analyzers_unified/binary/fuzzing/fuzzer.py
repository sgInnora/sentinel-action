#!/usr/bin/env python3

"""
AFL++ 统一Fuzzing引擎

合并自 afl_integration_architecture.py + afl_runner.py
提供从配置、Campaign管理到Session编排的完整AFL++集成。

架构层级:
  AFLConfig -> AFLCampaign -> AFLManager -> FuzzingSession -> AFLRunner

作者: Innora Security Team
日期: 2026-02-13
"""

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


logger = logging.getLogger(__name__)


# ============================================================================
# Configuration
# ============================================================================


class AFLConfig:
    """Configuration for AFL++ fuzzer."""

    def __init__(
        self,
        afl_path: str = "afl-fuzz",
        qemu_mode: bool = False,
        persistent_mode: bool = False,
        timeout: int = 500,
        memory_limit: int = 200,
        cpu_affinity: Optional[List[int]] = None,
        input_dir: Optional[str] = None,
        output_dir: Optional[str] = None,
        dictionary: Optional[str] = None,
        extra_args: Optional[List[str]] = None,
    ):
        self.afl_path = afl_path
        self.qemu_mode = qemu_mode
        self.persistent_mode = persistent_mode
        self.timeout = timeout
        self.memory_limit = memory_limit
        self.cpu_affinity = cpu_affinity or []
        self.input_dir = input_dir
        self.output_dir = output_dir
        self.dictionary = dictionary
        self.extra_args = extra_args or []

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "afl_path": self.afl_path,
            "qemu_mode": self.qemu_mode,
            "persistent_mode": self.persistent_mode,
            "timeout": self.timeout,
            "memory_limit": self.memory_limit,
            "cpu_affinity": self.cpu_affinity,
            "input_dir": self.input_dir,
            "output_dir": self.output_dir,
            "dictionary": self.dictionary,
            "extra_args": self.extra_args,
        }

    @classmethod
    def from_dict(cls, config_dict: Dict[str, Any]) -> "AFLConfig":
        """Create configuration from dictionary."""
        return cls(
            afl_path=config_dict.get("afl_path", "afl-fuzz"),
            qemu_mode=config_dict.get("qemu_mode", False),
            persistent_mode=config_dict.get("persistent_mode", False),
            timeout=config_dict.get("timeout", 500),
            memory_limit=config_dict.get("memory_limit", 200),
            cpu_affinity=config_dict.get("cpu_affinity"),
            input_dir=config_dict.get("input_dir"),
            output_dir=config_dict.get("output_dir"),
            dictionary=config_dict.get("dictionary"),
            extra_args=config_dict.get("extra_args", []),
        )


# ============================================================================
# Constants
# ============================================================================


class FuzzerType:
    """Types of AFL++ fuzzers."""

    MASTER = "master"
    SLAVE = "slave"
    QEMU = "qemu"
    PERSISTENT = "persistent"
    CUSTOM = "custom"


class FuzzingStrategy:
    """Fuzzing strategies for AFL++."""

    DEFAULT = "default"
    FAST = "fast"
    COE = "coe"
    LIN = "lin"
    EXPLOIT = "exploit"
    EXPLORE = "explore"
    SEEK = "seek"
    RARE = "rare"


# ============================================================================
# Campaign (single fuzzing instance)
# ============================================================================


class AFLCampaign:
    """Class representing an AFL++ fuzzing campaign."""

    def __init__(
        self, config: AFLConfig, target: str, target_args: Optional[List[str]] = None
    ) -> None:
        self.config = config
        self.target = target
        self.target_args = target_args or []
        self.process = None
        self.temp_dirs = []
        self.start_time = None
        self.stats = {}
        self.is_running = False

    async def prepare(self) -> bool:
        """Prepare fuzzing campaign (directories, target verification, AFL++ check)."""
        try:
            if not self.config.input_dir:
                input_dir = tempfile.mkdtemp(prefix="afl_input_")
                self.temp_dirs.append(input_dir)
                self.config.input_dir = input_dir
                with open(os.path.join(input_dir, "test.txt"), "w") as f:
                    f.write("AAAA")

            if not self.config.output_dir:
                output_dir = tempfile.mkdtemp(prefix="afl_output_")
                self.temp_dirs.append(output_dir)
                self.config.output_dir = output_dir

            if not os.path.exists(self.target):
                logger.error(f"Target binary not found: {self.target}")
                return False

            try:
                result = await self._run_command([self.config.afl_path, "-h"])
                if "american fuzzy lop" not in result.lower():
                    logger.error(f"Invalid AFL++ installation: {self.config.afl_path}")
                    return False
            except Exception as e:
                logger.error(f"Failed to verify AFL++ installation: {e}")
                return False

            return True
        except Exception as e:
            logger.error(f"Error preparing fuzzing campaign: {e}")
            return False

    async def start(self) -> bool:
        """Start fuzzing campaign."""
        if self.is_running:
            logger.warning("Fuzzing campaign already running")
            return False

        try:
            if not await self.prepare():
                logger.error("Failed to prepare fuzzing campaign")
                return False

            cmd = [self.config.afl_path, "-i", self.config.input_dir, "-o", self.config.output_dir]
            cmd.extend(["-m", str(self.config.memory_limit)])
            cmd.extend(["-t", str(self.config.timeout)])

            if self.config.qemu_mode:
                cmd.append("-Q")
            if self.config.dictionary:
                cmd.extend(["-x", self.config.dictionary])
            if self.config.cpu_affinity:
                cpu_list = ",".join(map(str, self.config.cpu_affinity))
                cmd.extend(["-b", cpu_list])

            cmd.extend(self.config.extra_args)
            cmd.append("--")
            cmd.append(self.target)
            cmd.extend(self.target_args)

            logger.info(f"Starting AFL++ with command: {' '.join(cmd)}")

            self.process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            self.start_time = datetime.now()
            self.is_running = True
            asyncio.create_task(self._monitor_stats())

            return True
        except Exception as e:
            logger.error(f"Failed to start fuzzing campaign: {e}")
            return False

    async def stop(self) -> bool:
        """Stop fuzzing campaign."""
        if not self.is_running or not self.process:
            logger.warning("No fuzzing campaign to stop")
            return False

        try:
            self.process.terminate()
            try:
                await asyncio.wait_for(self.process.wait(), timeout=5.0)
            except TimeoutError:
                logger.warning("AFL++ process did not terminate gracefully, killing...")
                self.process.kill()
                await self.process.wait()

            self.is_running = False
            logger.info("Fuzzing campaign stopped")
            await self._update_stats()
            return True
        except Exception as e:
            logger.error(f"Error stopping fuzzing campaign: {e}")
            return False

    async def cleanup(self) -> None:
        """Clean up temporary directories."""
        try:
            if self.is_running:
                await self.stop()
            for temp_dir in self.temp_dirs:
                if os.path.exists(temp_dir):
                    shutil.rmtree(temp_dir)
            logger.info("Fuzzing campaign cleaned up")
        except Exception as e:
            logger.error(f"Error cleaning up fuzzing campaign: {e}")

    async def _run_command(self, cmd: List[str], timeout: float = 30.0) -> str:
        """Run a command and return its output."""
        process = await asyncio.create_subprocess_exec(
            *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
        )
        try:
            stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
            return stdout.decode() + stderr.decode()
        except TimeoutError:
            process.kill()
            raise TimeoutError(f"Command execution timed out: {' '.join(cmd)}")

    async def _update_stats(self) -> Dict[str, Any]:
        """Update fuzzing statistics from AFL++ output."""
        if not self.config.output_dir or not os.path.exists(self.config.output_dir):
            return {}

        try:
            stats_file = os.path.join(self.config.output_dir, "default", "fuzzer_stats")
            if not os.path.exists(stats_file):
                for root, dirs, files in os.walk(self.config.output_dir):
                    if "fuzzer_stats" in files:
                        stats_file = os.path.join(root, "fuzzer_stats")
                        break

            if not os.path.exists(stats_file):
                return {}

            stats = {}
            with open(stats_file, encoding="utf-8") as f:
                for line in f:
                    if ":" in line:
                        key, value = line.split(":", 1)
                        stats[key.strip()] = value.strip()

            if self.start_time:
                elapsed = datetime.now() - self.start_time
                stats["elapsed_time"] = str(elapsed)
                stats["elapsed_seconds"] = str(elapsed.total_seconds())

            crashes_dir = os.path.join(os.path.dirname(stats_file), "crashes")
            if os.path.exists(crashes_dir):
                crashes = [f for f in os.listdir(crashes_dir) if not f.startswith(".")]
                stats["crash_count"] = str(len(crashes))
                stats["crashes"] = crashes
            else:
                stats["crash_count"] = "0"
                stats["crashes"] = []

            unique_crashes = set()
            for crash in stats.get("crashes", []):
                crash_path = os.path.join(crashes_dir, crash)
                try:
                    with open(crash_path, "rb") as f:
                        signature = f.read(8).hex()
                    unique_crashes.add(signature)
                except Exception:
                    pass

            stats["unique_crash_count"] = str(len(unique_crashes))
            self.stats = stats
            return stats
        except Exception as e:
            logger.error(f"Error updating AFL++ stats: {e}")
            return {}

    async def _monitor_stats(self) -> None:
        """Background task to periodically update statistics."""
        try:
            while self.is_running:
                await self._update_stats()
                await asyncio.sleep(5)
        except Exception as e:
            logger.error(f"Error monitoring AFL++ stats: {e}")

    async def get_crashes(self) -> List[Dict[str, Any]]:
        """Get information about discovered crashes."""
        if not self.config.output_dir:
            return []

        await self._update_stats()

        crashes = []
        crashes_dir = os.path.join(self.config.output_dir, "default", "crashes")

        if not os.path.exists(crashes_dir):
            for root, dirs, files in os.walk(self.config.output_dir):
                if os.path.basename(root) == "crashes":
                    crashes_dir = root
                    break

        if not os.path.exists(crashes_dir):
            return []

        for filename in os.listdir(crashes_dir):
            if filename.startswith("."):
                continue

            crash_path = os.path.join(crashes_dir, filename)
            crash_info = {
                "filename": filename,
                "path": crash_path,
                "size": os.path.getsize(crash_path),
                "mtime": datetime.fromtimestamp(os.path.getmtime(crash_path)).isoformat(),
            }

            try:
                with open(crash_path, "rb") as f:
                    content = f.read(1024)
                crash_info["content_preview"] = (
                    content.hex()[:100] + "..." if len(content) > 100 else content.hex()
                )
            except Exception as e:
                crash_info["error"] = f"Failed to read crash content: {e}"

            crashes.append(crash_info)

        return crashes

    async def minimize_corpus(self) -> bool:
        """Minimize the corpus using afl-cmin."""
        if not self.config.output_dir or not os.path.exists(self.config.output_dir):
            logger.error("No output directory available for corpus minimization")
            return False

        try:
            queue_dir = os.path.join(self.config.output_dir, "default", "queue")
            if not os.path.exists(queue_dir):
                for root, dirs, files in os.walk(self.config.output_dir):
                    if os.path.basename(root) == "queue":
                        queue_dir = root
                        break

            if not os.path.exists(queue_dir):
                logger.error("Queue directory not found")
                return False

            min_dir = os.path.join(self.config.output_dir, "minimized_corpus")
            os.makedirs(min_dir, exist_ok=True)

            afl_cmin = os.path.join(os.path.dirname(self.config.afl_path), "afl-cmin")
            cmd = [afl_cmin, "-i", queue_dir, "-o", min_dir, "--", self.target]
            cmd.extend(self.target_args)

            logger.info(f"Running corpus minimization: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.error(f"Corpus minimization failed: {stderr.decode()}")
                return False

            logger.info(f"Corpus minimized: {stdout.decode()}")
            return True
        except Exception as e:
            logger.error(f"Error minimizing corpus: {e}")
            return False

    async def triage_crash(self, crash_path: str) -> Dict[str, Any]:
        """Triage a crash using afl-tmin and basic GDB analysis."""
        if not os.path.exists(crash_path):
            logger.error(f"Crash file not found: {crash_path}")
            return {"error": "Crash file not found"}

        try:
            triage_dir = os.path.join(self.config.output_dir, "triage")
            os.makedirs(triage_dir, exist_ok=True)

            afl_tmin = os.path.join(os.path.dirname(self.config.afl_path), "afl-tmin")
            min_crash_path = os.path.join(triage_dir, f"min_{os.path.basename(crash_path)}")

            cmd = [afl_tmin, "-i", crash_path, "-o", min_crash_path, "--", self.target]
            cmd.extend(self.target_args)

            logger.info(f"Minimizing crash: {' '.join(cmd)}")

            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()

            if process.returncode != 0:
                logger.warning(f"Crash minimization failed: {stderr.decode()}")
                min_crash_path = crash_path

            backtrace = await self._get_crash_backtrace(min_crash_path)

            crash_type = "unknown"
            if "SIGSEGV" in backtrace:
                crash_type = "segmentation fault"
            elif "SIGABRT" in backtrace:
                crash_type = "abort"
            elif "SIGILL" in backtrace:
                crash_type = "illegal instruction"

            exploitability = "unknown"
            if "strcpy" in backtrace or "memcpy" in backtrace:
                exploitability = "potentially exploitable"
            if "return address" in backtrace.lower() or "instruction pointer" in backtrace.lower():
                exploitability = "likely exploitable"

            return {
                "original_crash": crash_path,
                "minimized_crash": min_crash_path,
                "backtrace": backtrace,
                "crash_type": crash_type,
                "exploitability": exploitability,
                "size_original": os.path.getsize(crash_path),
                "size_minimized": (
                    os.path.getsize(min_crash_path) if os.path.exists(min_crash_path) else None
                ),
            }
        except Exception as e:
            logger.error(f"Error triaging crash: {e}")
            return {"error": f"Triage failed: {e}"}

    async def _get_crash_backtrace(self, crash_path: str) -> str:
        """Get backtrace for a crash using GDB."""
        try:
            gdb_script = tempfile.NamedTemporaryFile(delete=False, suffix=".gdb")
            gdb_script.write(b"run < " + crash_path.encode() + b"\n")
            gdb_script.write(b"bt\n")
            gdb_script.write(b"info registers\n")
            gdb_script.write(b"quit\n")
            gdb_script.close()

            cmd = ["gdb", "-batch", "-x", gdb_script.name, self.target]

            process = await asyncio.create_subprocess_exec(
                *cmd, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()
            os.unlink(gdb_script.name)

            return stdout.decode() + stderr.decode()
        except Exception as e:
            logger.error(f"Error getting crash backtrace: {e}")
            return f"Failed to get backtrace: {e}"


# ============================================================================
# Manager (multiple campaigns)
# ============================================================================


class AFLManager:
    """Manager for multiple AFL++ fuzzing campaigns."""

    def __init__(self) -> None:
        self.campaigns = {}

    async def create_campaign(
        self,
        config: AFLConfig,
        target: str,
        target_args: Optional[List[str]] = None,
        campaign_id: Optional[str] = None,
    ) -> str:
        """Create a new fuzzing campaign. Returns campaign ID."""
        if campaign_id is None:
            campaign_id = f"campaign_{len(self.campaigns) + 1}_{int(time.time())}"

        if campaign_id in self.campaigns:
            raise ValueError(f"Campaign with ID {campaign_id} already exists")

        campaign = AFLCampaign(config, target, target_args)
        self.campaigns[campaign_id] = campaign
        return campaign_id

    def get_campaign(self, campaign_id: str) -> AFLCampaign:
        """Get a fuzzing campaign by ID."""
        if campaign_id not in self.campaigns:
            raise ValueError(f"No campaign with ID {campaign_id}")
        return self.campaigns[campaign_id]

    async def start_campaign(self, campaign_id: str) -> bool:
        """Start a fuzzing campaign."""
        return await self.get_campaign(campaign_id).start()

    async def stop_campaign(self, campaign_id: str) -> bool:
        """Stop a fuzzing campaign."""
        return await self.get_campaign(campaign_id).stop()

    async def delete_campaign(self, campaign_id: str) -> bool:
        """Delete a fuzzing campaign and clean up resources."""
        if campaign_id not in self.campaigns:
            logger.warning(f"No campaign with ID {campaign_id}")
            return False

        campaign = self.campaigns[campaign_id]
        if campaign.is_running:
            await campaign.stop()
        await campaign.cleanup()
        del self.campaigns[campaign_id]
        return True

    async def get_all_campaigns(self) -> Dict[str, Dict[str, Any]]:
        """Get information about all campaigns."""
        result = {}
        for campaign_id, campaign in self.campaigns.items():
            if campaign.is_running:
                await campaign._update_stats()
            result[campaign_id] = {
                "target": campaign.target,
                "target_args": campaign.target_args,
                "is_running": campaign.is_running,
                "start_time": campaign.start_time.isoformat() if campaign.start_time else None,
                "stats": campaign.stats,
            }
        return result

    async def analyze_campaign(self, campaign_id: str) -> Dict[str, Any]:
        """Analyze results of a fuzzing campaign."""
        campaign = self.get_campaign(campaign_id)
        await campaign._update_stats()
        crashes = await campaign.get_crashes()

        return {
            "campaign_id": campaign_id,
            "target": campaign.target,
            "start_time": campaign.start_time.isoformat() if campaign.start_time else None,
            "run_time": campaign.stats.get("elapsed_time", "unknown"),
            "execs_per_sec": campaign.stats.get("execs_per_sec", "0"),
            "total_execs": campaign.stats.get("execs_done", "0"),
            "total_crashes": len(crashes),
            "unique_crashes": campaign.stats.get("unique_crash_count", "0"),
            "input_dir": campaign.config.input_dir,
            "output_dir": campaign.config.output_dir,
            "crashes": crashes,
        }

    async def close(self) -> None:
        """Clean up all campaigns and resources."""
        for campaign_id in list(self.campaigns.keys()):
            await self.delete_campaign(campaign_id)


# ============================================================================
# Session (group of related campaigns)
# ============================================================================


class FuzzingSession:
    """Session for managing a group of related fuzzing campaigns."""

    def __init__(
        self,
        session_name: str,
        target: str,
        target_args: Optional[List[str]] = None,
        input_dir: Optional[str] = None,
        output_dir: Optional[str] = None,
        timeout: int = 1000,
        memory_limit: int = 500,
        qemu_mode: bool = False,
        dictionary: Optional[str] = None,
        extra_args: Optional[List[str]] = None,
    ):
        self.session_name = session_name
        self.target = target
        self.target_args = target_args or []
        self.input_dir = input_dir
        self.output_dir = output_dir or f"output_{session_name}_{int(time.time())}"
        self.timeout = timeout
        self.memory_limit = memory_limit
        self.qemu_mode = qemu_mode
        self.dictionary = dictionary
        self.extra_args = extra_args or []

        self.temp_dirs = []
        if not self.input_dir:
            self.input_dir = tempfile.mkdtemp(prefix=f"afl_input_{session_name}_")
            self.temp_dirs.append(self.input_dir)

        os.makedirs(self.output_dir, exist_ok=True)

        self.afl_manager = AFLManager()
        self.campaigns = {}
        self.campaign_configs = {}

    async def add_campaign(
        self,
        campaign_name: str,
        fuzzer_type: str = FuzzerType.MASTER,
        strategy: str = FuzzingStrategy.DEFAULT,
        cpu_id: Optional[int] = None,
        custom_args: Optional[List[str]] = None,
    ) -> str:
        """Add a new fuzzing campaign to the session. Returns campaign ID."""
        config = self._create_config(fuzzer_type, strategy, cpu_id, custom_args)
        campaign_id = f"{self.session_name}_{campaign_name}_{int(time.time())}"

        campaign_id = await self.afl_manager.create_campaign(
            config=config, target=self.target, target_args=self.target_args, campaign_id=campaign_id
        )

        self.campaigns[campaign_name] = campaign_id
        self.campaign_configs[campaign_id] = {
            "name": campaign_name,
            "fuzzer_type": fuzzer_type,
            "strategy": strategy,
            "cpu_id": cpu_id,
            "custom_args": custom_args,
        }
        return campaign_id

    def _create_config(
        self,
        fuzzer_type: str,
        strategy: str,
        cpu_id: Optional[int],
        custom_args: Optional[List[str]],
    ) -> AFLConfig:
        """Create AFL++ configuration for a campaign."""
        extra_args = list(self.extra_args)

        if fuzzer_type == FuzzerType.SLAVE:
            extra_args.extend(["-S", f"slave_{int(time.time())}"])
        else:
            extra_args.extend(["-M", f"master_{int(time.time())}"])

        strategy_map = {
            FuzzingStrategy.FAST: "fast",
            FuzzingStrategy.COE: "coe",
            FuzzingStrategy.EXPLOIT: "exploit",
            FuzzingStrategy.EXPLORE: "explore",
        }
        if strategy in strategy_map:
            extra_args.extend(["-p", strategy_map[strategy]])

        if custom_args:
            extra_args.extend(custom_args)

        cpu_affinity = [cpu_id] if cpu_id is not None else []

        return AFLConfig(
            afl_path="afl-fuzz",
            qemu_mode=(fuzzer_type == FuzzerType.QEMU or self.qemu_mode),
            persistent_mode=(fuzzer_type == FuzzerType.PERSISTENT),
            timeout=self.timeout,
            memory_limit=self.memory_limit,
            cpu_affinity=cpu_affinity,
            input_dir=self.input_dir,
            output_dir=self.output_dir,
            dictionary=self.dictionary,
            extra_args=extra_args,
        )

    async def prepare_seed_inputs(self, seed_data: Optional[List[bytes]] = None) -> bool:
        """Prepare seed inputs for fuzzing."""
        try:
            os.makedirs(self.input_dir, exist_ok=True)

            for file in os.listdir(self.input_dir):
                file_path = os.path.join(self.input_dir, file)
                if os.path.isfile(file_path):
                    os.unlink(file_path)

            if not seed_data:
                seed_data = [b"A" * 4]

            for i, data in enumerate(seed_data):
                seed_path = os.path.join(self.input_dir, f"seed_{i:04d}")
                with open(seed_path, "wb") as f:
                    f.write(data)

            logger.info(f"Prepared {len(seed_data)} seed inputs in {self.input_dir}")
            return True
        except Exception as e:
            logger.error(f"Error preparing seed inputs: {e}")
            return False

    async def start_all_campaigns(self) -> Dict[str, bool]:
        """Start all campaigns in the session."""
        results = {}
        for name, campaign_id in self.campaigns.items():
            try:
                success = await self.afl_manager.start_campaign(campaign_id)
                results[name] = success
                logger.info(f"Started campaign {name} ({campaign_id}): {success}")
            except Exception as e:
                logger.error(f"Error starting campaign {name}: {e}")
                results[name] = False
        return results

    async def stop_all_campaigns(self) -> Dict[str, bool]:
        """Stop all campaigns in the session."""
        results = {}
        for name, campaign_id in self.campaigns.items():
            try:
                success = await self.afl_manager.stop_campaign(campaign_id)
                results[name] = success
                logger.info(f"Stopped campaign {name} ({campaign_id}): {success}")
            except Exception as e:
                logger.error(f"Error stopping campaign {name}: {e}")
                results[name] = False
        return results

    async def get_session_stats(self) -> Dict[str, Any]:
        """Get statistics for the entire fuzzing session."""
        campaign_stats = {}
        for name, campaign_id in self.campaigns.items():
            try:
                campaign = self.afl_manager.get_campaign(campaign_id)
                await campaign._update_stats()
                campaign_stats[name] = campaign.stats
            except Exception as e:
                logger.error(f"Error getting stats for campaign {name}: {e}")
                campaign_stats[name] = {"error": str(e)}

        total_execs = sum(int(stats.get("execs_done", 0)) for stats in campaign_stats.values())
        total_crashes = sum(int(stats.get("crash_count", 0)) for stats in campaign_stats.values())

        execs_per_sec_values = [
            float(stats.get("execs_per_sec", 0)) for stats in campaign_stats.values()
        ]
        avg_execs_per_sec = (
            sum(execs_per_sec_values) / len(execs_per_sec_values) if execs_per_sec_values else 0
        )

        elapsed_time = None
        for stats in campaign_stats.values():
            if "elapsed_seconds" in stats:
                seconds = float(stats["elapsed_seconds"])
                if elapsed_time is None or seconds > elapsed_time:
                    elapsed_time = seconds

        if elapsed_time is not None:
            hours, remainder = divmod(elapsed_time, 3600)
            minutes, seconds = divmod(remainder, 60)
            elapsed_str = f"{int(hours):02d}:{int(minutes):02d}:{int(seconds):02d}"
        else:
            elapsed_str = "00:00:00"

        return {
            "session_name": self.session_name,
            "target": self.target,
            "campaign_count": len(self.campaigns),
            "campaigns": list(self.campaigns.keys()),
            "total_execs": total_execs,
            "avg_execs_per_sec": avg_execs_per_sec,
            "total_crashes": total_crashes,
            "elapsed_time": elapsed_str,
            "campaign_stats": campaign_stats,
        }

    async def collect_crashes(self) -> Dict[str, List[Dict[str, Any]]]:
        """Collect crashes from all campaigns."""
        crash_collection = {}
        for name, campaign_id in self.campaigns.items():
            try:
                campaign = self.afl_manager.get_campaign(campaign_id)
                crashes = await campaign.get_crashes()
                crash_collection[name] = crashes
            except Exception as e:
                logger.error(f"Error collecting crashes from campaign {name}: {e}")
                crash_collection[name] = []
        return crash_collection

    async def analyze_session(self) -> Dict[str, Any]:
        """Perform a comprehensive analysis of the fuzzing session."""
        stats = await self.get_session_stats()
        crashes = await self.collect_crashes()

        total_crashes = sum(len(crash_list) for crash_list in crashes.values())

        unique_crash_signatures = set()
        for crash_list in crashes.values():
            for crash in crash_list:
                if "content_preview" in crash:
                    signature = crash["content_preview"][:32]
                    unique_crash_signatures.add(signature)

        unique_crashes = len(unique_crash_signatures)

        crash_analysis = {}
        for name, crash_list in crashes.items():
            if crash_list:
                try:
                    campaign = self.afl_manager.get_campaign(self.campaigns[name])
                    crash_path = crash_list[0]["path"]
                    analysis = await campaign.triage_crash(crash_path)
                    crash_analysis[name] = analysis
                except Exception as e:
                    logger.error(f"Error analyzing crash for campaign {name}: {e}")
                    crash_analysis[name] = {"error": str(e)}

        coverage = {"branches_covered": 0, "total_branches": 0, "coverage_percent": 0.0}
        try:
            for name, campaign_id in self.campaigns.items():
                campaign = self.afl_manager.get_campaign(campaign_id)
                stats_file = os.path.join(campaign.config.output_dir, "default", "fuzzer_stats")
                if os.path.exists(stats_file):
                    with open(stats_file, encoding="utf-8") as f:
                        for line in f:
                            if "bitmap_cvg" in line:
                                parts = line.split(":", 1)
                                if len(parts) == 2:
                                    try:
                                        cvg_str = parts[1].strip().rstrip("%")
                                        coverage["coverage_percent"] = float(cvg_str)
                                        break
                                    except ValueError:
                                        pass
        except Exception as e:
            logger.error(f"Error calculating coverage: {e}")

        return {
            "session_name": self.session_name,
            "target": self.target,
            "target_args": self.target_args,
            "stats": stats,
            "total_crashes": total_crashes,
            "unique_crashes": unique_crashes,
            "crash_analysis": crash_analysis,
            "coverage": coverage,
            "output_dir": self.output_dir,
        }

    async def create_report(self, report_path: Optional[str] = None) -> str:
        """Create a detailed report of the fuzzing session."""
        analysis = await self.analyze_session()
        analysis["report_time"] = datetime.now().isoformat()

        if not report_path:
            report_path = os.path.join(self.output_dir, "report.json")

        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(analysis, f, indent=2)

        logger.info(f"Fuzzing session report saved to {report_path}")
        return report_path

    async def cleanup(self) -> None:
        """Clean up all resources used by the session."""
        await self.stop_all_campaigns()

        for campaign_id in list(self.campaigns.values()):
            await self.afl_manager.delete_campaign(campaign_id)

        for temp_dir in self.temp_dirs:
            if os.path.exists(temp_dir):
                shutil.rmtree(temp_dir)

        self.campaigns = {}
        self.campaign_configs = {}
        logger.info(f"Cleaned up fuzzing session {self.session_name}")


# ============================================================================
# Runner (top-level entry point)
# ============================================================================


class AFLRunner:
    """High-level runner for AFL++ fuzzing."""

    def __init__(self, afl_path: str = "afl-fuzz") -> None:
        self.afl_path = afl_path
        self.sessions = {}

    async def verify_installation(self) -> bool:
        """Verify that AFL++ is properly installed."""
        try:
            process = await asyncio.create_subprocess_exec(
                self.afl_path, "-h", stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE
            )
            stdout, stderr = await process.communicate()
            output = stdout.decode() + stderr.decode()

            if "afl-fuzz" in output.lower() and "american fuzzy lop" in output.lower():
                logger.info("AFL++ installation verified")
                return True
            logger.error(f"Invalid AFL++ output: {output}")
            return False
        except Exception as e:
            logger.error(f"Error verifying AFL++ installation: {e}")
            return False

    async def create_session(
        self,
        session_name: str,
        target: str,
        target_args: Optional[List[str]] = None,
        input_dir: Optional[str] = None,
        output_dir: Optional[str] = None,
        timeout: int = 1000,
        memory_limit: int = 500,
        qemu_mode: bool = False,
        dictionary: Optional[str] = None,
    ) -> FuzzingSession:
        """Create a new fuzzing session."""
        if session_name in self.sessions:
            raise ValueError(f"Session with name {session_name} already exists")

        session = FuzzingSession(
            session_name=session_name,
            target=target,
            target_args=target_args,
            input_dir=input_dir,
            output_dir=output_dir,
            timeout=timeout,
            memory_limit=memory_limit,
            qemu_mode=qemu_mode,
            dictionary=dictionary,
        )

        self.sessions[session_name] = session
        return session

    def get_session(self, session_name: str) -> FuzzingSession:
        """Get a fuzzing session."""
        if session_name not in self.sessions:
            raise ValueError(f"No session with name {session_name}")
        return self.sessions[session_name]

    async def setup_multi_core_fuzzing(
        self,
        session_name: str,
        target: str,
        core_count: int = 4,
        qemu_mode: bool = False,
        input_dir: Optional[str] = None,
        output_dir: Optional[str] = None,
    ) -> FuzzingSession:
        """Set up a multi-core fuzzing session with predefined campaign configuration."""
        session = await self.create_session(
            session_name=session_name,
            target=target,
            input_dir=input_dir,
            output_dir=output_dir,
            qemu_mode=qemu_mode,
        )

        await session.prepare_seed_inputs()

        await session.add_campaign(
            campaign_name="master",
            fuzzer_type=FuzzerType.MASTER,
            strategy=FuzzingStrategy.DEFAULT,
            cpu_id=0,
        )

        strategies = [
            FuzzingStrategy.EXPLOIT,
            FuzzingStrategy.EXPLORE,
            FuzzingStrategy.FAST,
            FuzzingStrategy.COE,
        ]

        for i in range(1, min(core_count, len(strategies) + 1)):
            strategy = strategies[i - 1]
            await session.add_campaign(
                campaign_name=f"slave_{i}_{strategy}",
                fuzzer_type=FuzzerType.SLAVE,
                strategy=strategy,
                cpu_id=i,
            )

        return session

    async def run_quick_fuzzing_session(
        self, target: str, duration_seconds: int = 300, qemu_mode: bool = False, core_count: int = 2
    ) -> Dict[str, Any]:
        """Run a quick fuzzing session for a specified duration."""
        session_name = f"quick_fuzz_{int(time.time())}"

        try:
            session = await self.setup_multi_core_fuzzing(
                session_name=session_name, target=target, core_count=core_count, qemu_mode=qemu_mode
            )

            await session.start_all_campaigns()

            logger.info(f"Fuzzing for {duration_seconds} seconds...")
            await asyncio.sleep(duration_seconds)

            await session.stop_all_campaigns()

            results = await session.analyze_session()
            report_path = await session.create_report()
            results["report_path"] = report_path

            await session.cleanup()
            return results
        except Exception as e:
            logger.error(f"Error in quick fuzzing session: {e}")
            if session_name in self.sessions:
                try:
                    await self.sessions[session_name].cleanup()
                except Exception:
                    pass
                del self.sessions[session_name]
            return {"error": str(e)}

    async def close(self) -> None:
        """Clean up all sessions and resources."""
        for session_name in list(self.sessions.keys()):
            try:
                await self.sessions[session_name].cleanup()
            except Exception as e:
                logger.error(f"Error cleaning up session {session_name}: {e}")
            del self.sessions[session_name]
