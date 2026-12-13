"""
Snapshot Pool Manager for Innora-Sentinel

Manages pre-warmed VM snapshots for fast analysis startup.
"""

import asyncio
import logging
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


@dataclass
class Snapshot:
    """Represents a VM snapshot"""

    snapshot_id: str
    name: str
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    state: str = "ready"  # ready, in_use, stale
    ref_count: int = 0
    metadata: Dict[str, Any] = field(default_factory=dict)


class SnapshotPool:
    """
    Snapshot Pool Manager

    Manages pre-warmed VM snapshots with:
    - Reference counting
    - LRU eviction
    - Pre-warming mechanism
    """

    def __init__(self, max_size: int = 10, default_ttl: int = 3600, prewarm_count: int = 3) -> None:
        self.max_size = max_size
        self.default_ttl = default_ttl
        self.prewarm_count = prewarm_count

        # Snapshot storage
        self._snapshots: OrderedDict[str, Snapshot] = OrderedDict()
        self._lock = asyncio.Lock()

        # Stats
        self.stats = {
            "acquisitions": 0,
            "releases": 0,
            "evictions": 0,
            "prewarm_success": 0,
            "prewarm_failure": 0,
        }

        # Background tasks
        self._prewarm_task: Optional[asyncio.Task] = None
        self._cleanup_task: Optional[asyncio.Task] = None
        self._running = False

    async def start(self) -> None:
        """Start the snapshot pool"""
        self._running = True
        self._prewarm_task = asyncio.create_task(self._prewarm_loop())
        self._cleanup_task = asyncio.create_task(self._cleanup_loop())
        logger.info("Snapshot pool started")

    async def stop(self) -> None:
        """Stop the snapshot pool"""
        self._running = False

        if self._prewarm_task:
            self._prewarm_task.cancel()
            try:
                await self._prewarm_task
            except asyncio.CancelledError:
                pass

        if self._cleanup_task:
            self._cleanup_task.cancel()
            try:
                await self._cleanup_task
            except asyncio.CancelledError:
                pass

        logger.info("Snapshot pool stopped")

    async def register_snapshot(
        self, name: str, snapshot_id: Optional[str] = None, metadata: Optional[Dict] = None
    ) -> Snapshot:
        """
        Register a new snapshot

        Args:
            name: Snapshot name
            snapshot_id: Optional ID (generated if not provided)
            metadata: Optional metadata

        Returns:
            Created Snapshot
        """
        async with self._lock:
            snapshot_id = snapshot_id or str(uuid.uuid4())

            # Check if already exists
            if snapshot_id in self._snapshots:
                logger.warning(f"Snapshot already exists: {snapshot_id}")
                return self._snapshots[snapshot_id]

            # Evict if pool is full
            if len(self._snapshots) >= self.max_size:
                await self._evict_lru()

            snapshot = Snapshot(snapshot_id=snapshot_id, name=name, metadata=metadata or {})

            self._snapshots[snapshot_id] = snapshot
            logger.info(f"Snapshot registered: {snapshot_id}")

            return snapshot

    async def acquire(
        self, snapshot_id: Optional[str] = None, timeout: float = 30.0
    ) -> Optional[Snapshot]:
        """
        Acquire a snapshot

        Args:
            snapshot_id: Specific snapshot to acquire, or None for any available
            timeout: Wait timeout in seconds

        Returns:
            Acquired Snapshot, or None if timeout
        """
        start_time = time.time()

        while time.time() - start_time < timeout:
            async with self._lock:
                # Find available snapshot
                if snapshot_id:
                    if snapshot_id in self._snapshots:
                        snap = self._snapshots[snapshot_id]
                        if snap.state == "ready":
                            snap.state = "in_use"
                            snap.ref_count += 1
                            snap.last_used = time.time()
                            self._snapshots.move_to_end(snapshot_id)
                            self.stats["acquisitions"] += 1
                            logger.info(f"Snapshot acquired: {snapshot_id}")
                            return snap
                else:
                    # Find first available
                    for sid, snap in self._snapshots.items():
                        if snap.state == "ready":
                            snap.state = "in_use"
                            snap.ref_count += 1
                            snap.last_used = time.time()
                            self._snapshots.move_to_end(sid)
                            self.stats["acquisitions"] += 1
                            logger.info(f"Snapshot acquired: {sid}")
                            return snap

            await asyncio.sleep(1)

        logger.warning(f"Timeout acquiring snapshot: {snapshot_id}")
        return None

    async def release(self, snapshot_id: str) -> None:
        """
        Release a snapshot back to the pool

        Args:
            snapshot_id: ID of snapshot to release
        """
        async with self._lock:
            if snapshot_id not in self._snapshots:
                logger.warning(f"Unknown snapshot: {snapshot_id}")
                return

            snap = self._snapshots[snapshot_id]
            snap.ref_count = max(0, snap.ref_count - 1)

            if snap.ref_count == 0:
                snap.state = "ready"
                logger.info(f"Snapshot released: {snapshot_id}")

            self.stats["releases"] += 1

    async def _evict_lru(self) -> None:
        """Evict least recently used snapshot"""
        async with self._lock:
            if not self._snapshots:
                return

            # Find LRU ready snapshot
            for snapshot_id, snapshot in self._snapshots.items():
                if snapshot.state == "ready":
                    del self._snapshots[snapshot_id]
                    self.stats["evictions"] += 1
                    logger.info(f"Snapshot evicted: {snapshot_id}")
                    return

    async def _prewarm_loop(self) -> None:
        """Background pre-warming loop"""
        while self._running:
            try:
                ready_count = sum(1 for s in self._snapshots.values() if s.state == "ready")

                if ready_count < self.prewarm_count:
                    # Pre-warm new snapshots
                    snapshot_id = f"prewarm_{int(time.time())}"
                    await self.register_snapshot(
                        name="prewarmed", snapshot_id=snapshot_id, metadata={"prewarmed": True}
                    )
                    self.stats["prewarm_success"] += 1

                await asyncio.sleep(60)  # Check every minute

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Prewarm error: {e}")
                self.stats["prewarm_failure"] += 1
                await asyncio.sleep(10)

    async def _cleanup_loop(self) -> None:
        """Background cleanup loop"""
        while self._running:
            try:
                async with self._lock:
                    current_time = time.time()
                    stale_snapshots = []

                    for snapshot_id, snapshot in self._snapshots.items():
                        # Clean up stale snapshots
                        if snapshot.state == "ready":
                            age = current_time - snapshot.last_used
                            if age > self.default_ttl:
                                stale_snapshots.append(snapshot_id)

                    for snapshot_id in stale_snapshots:
                        del self._snapshots[snapshot_id]
                        self.stats["evictions"] += 1
                        logger.info(f"Stale snapshot removed: {snapshot_id}")

                await asyncio.sleep(300)  # Check every 5 minutes

            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error(f"Cleanup error: {e}")
                await asyncio.sleep(60)

    def get_stats(self) -> Dict[str, Any]:
        """Get pool statistics"""
        ready = sum(1 for s in self._snapshots.values() if s.state == "ready")
        in_use = sum(1 for s in self._snapshots.values() if s.state == "in_use")

        return {
            "total": len(self._snapshots),
            "ready": ready,
            "in_use": in_use,
            "max_size": self.max_size,
            "stats": self.stats,
        }

    async def list_snapshots(self) -> List[Dict[str, Any]]:
        """List all snapshots"""
        async with self._lock:
            return [
                {
                    "snapshot_id": s.snapshot_id,
                    "name": s.name,
                    "state": s.state,
                    "ref_count": s.ref_count,
                    "created_at": s.created_at,
                    "last_used": s.last_used,
                    "metadata": s.metadata,
                }
                for s in self._snapshots.values()
            ]


# Convenience function
async def quick_acquire(pool: SnapshotPool) -> Optional[Snapshot]:
    """Quick acquire any available snapshot"""
    return await pool.acquire()
