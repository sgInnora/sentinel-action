"""
R2Pool — Radare2 Connection Pool (CIC R1+R2 Consensus)
======================================================

Per-binary connection pool for r2pipe instances.
Replaces 16 independent r2pipe.open() calls with managed connections.

Design decisions (CIC 30-round):
- per-binary pool: r2pipe connections cannot switch target binaries
- Key = (binary_path, analysis_flags)
- max_size=5 per key (M3 Max can handle ~10 concurrent r2 processes)
- idle_timeout=300s (5 min) auto-cleanup
- health check via r2.cmd('?') ping
- thread-safe via threading.Lock per connection
"""

import atexit
import hashlib
import logging
import os
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from queue import Empty, Queue
from typing import Any, Dict, List, Optional, Tuple


logger = logging.getLogger(__name__)

try:
    import r2pipe

    _HAS_R2PIPE = True
except ImportError:
    _HAS_R2PIPE = False


@dataclass
class R2Connection:
    """Managed r2pipe connection with metadata."""

    r2: Any
    binary_path: str
    pool_key: str
    created_at: float = field(default_factory=time.time)
    last_used: float = field(default_factory=time.time)
    use_count: int = 0
    is_healthy: bool = True
    _lock: threading.Lock = field(default_factory=threading.Lock)

    def cmd(self, command: str) -> str:
        """Execute r2 command with thread safety."""
        with self._lock:
            self.last_used = time.time()
            self.use_count += 1
            try:
                result = self.r2.cmd(command)
                return result
            except Exception as e:
                self.is_healthy = False
                raise

    def cmdj(self, command: str) -> Any:
        """Execute r2 command returning JSON."""
        with self._lock:
            self.last_used = time.time()
            self.use_count += 1
            try:
                result = self.r2.cmdj(command)
                return result
            except Exception as e:
                self.is_healthy = False
                raise

    def quit(self) -> None:
        """Close the r2pipe connection."""
        try:
            self.r2.quit()
        except Exception:
            pass
        self.is_healthy = False


class R2Pool:
    """Per-binary connection pool for r2pipe.

    Usage:
        pool = R2Pool.get_instance()
        conn = pool.acquire("/path/to/binary")
        try:
            info = conn.cmdj("ij")
            funcs = conn.cmdj("aflj")
        finally:
            pool.release(conn)

    Or as context manager:
        with pool.connection("/path/to/binary") as conn:
            info = conn.cmdj("ij")
    """

    _instance = None
    _instance_lock = threading.Lock()

    def __init__(
        self,
        max_per_binary: int = 3,
        max_total: int = 10,
        idle_timeout: int = 300,
        analyze_on_open: bool = True,
    ):
        """Initialize the pool.

        Args:
            max_per_binary: Max connections per binary file
            max_total: Max total connections across all binaries
            idle_timeout: Seconds before idle connections are cleaned up
            analyze_on_open: Run 'aaa' analysis when opening new connections
        """
        self.max_per_binary = max_per_binary
        self.max_total = max_total
        self.idle_timeout = idle_timeout
        self.analyze_on_open = analyze_on_open

        self._available: Dict[str, Queue] = defaultdict(lambda: Queue(maxsize=max_per_binary))
        self._in_use: Dict[str, List[R2Connection]] = defaultdict(list)
        self._lock = threading.Lock()
        self._total_count = 0

        # Start cleanup thread
        self._shutdown_event = threading.Event()
        self._cleanup_thread = threading.Thread(
            target=self._cleanup_loop, daemon=True, name="r2pool-cleanup"
        )
        self._cleanup_thread.start()

        # Register atexit handler to clean up r2 processes on exit
        atexit.register(self._atexit_cleanup)
        logger.info(f"R2Pool initialized: max_per_binary={max_per_binary}, max_total={max_total}")

    @classmethod
    def get_instance(cls, **kwargs: Any) -> "R2Pool":
        """Get singleton pool instance."""
        with cls._instance_lock:
            if cls._instance is None:
                cls._instance = cls(**kwargs)
            return cls._instance

    @classmethod
    def reset_instance(cls) -> None:
        """Reset singleton (for testing)."""
        with cls._instance_lock:
            if cls._instance is not None:
                cls._instance.shutdown()
                cls._instance = None

    @staticmethod
    def _make_key(binary_path: str, flags: Optional[List[str]] = None) -> str:
        """Create pool key from binary path and flags."""
        abs_path = os.path.abspath(binary_path)
        flag_str = ",".join(sorted(flags)) if flags else ""
        return hashlib.md5(f"{abs_path}:{flag_str}".encode()).hexdigest()[:12]  # nosec B324

    def acquire(
        self, binary_path: str, flags: Optional[List[str]] = None, analyze: Optional[bool] = None
    ) -> R2Connection:
        """Acquire a connection from the pool.

        Args:
            binary_path: Path to binary file
            flags: r2pipe flags (e.g. ["-2"])
            analyze: Run analysis (default: self.analyze_on_open)

        Returns:
            R2Connection instance
        """
        if not _HAS_R2PIPE:
            raise RuntimeError("r2pipe not installed")

        if not os.path.isfile(binary_path):
            raise FileNotFoundError(f"Binary not found: {binary_path}")

        if flags is None:
            flags = ["-2"]  # Suppress stderr by default

        key = self._make_key(binary_path, flags)

        # Phase 1: Fast path — try reuse under lock (< 1ms)
        with self._lock:
            if key in self._available:
                try:
                    conn = self._available[key].get_nowait()
                    if conn.is_healthy and self._ping(conn):
                        self._in_use[key].append(conn)
                        logger.debug(f"R2Pool: reused connection for {binary_path}")
                        return conn
                    conn.quit()
                    self._total_count -= 1
                except Empty:
                    pass

            # Check if we need to evict before creating
            if self._total_count >= self.max_total:
                self._evict_oldest()

        # Phase 2: Slow path — create outside lock (5-30s for aaa)
        conn = self._create_connection(binary_path, key, flags, analyze)

        # Phase 3: Register under lock
        with self._lock:
            self._in_use[key].append(conn)
            self._total_count += 1
            return conn

    def release(self, conn: R2Connection) -> None:
        """Release connection back to pool.

        Resets seek position to entry point before returning to pool,
        so the next acquire() gets a clean state.
        """
        # Reset state before returning to pool
        try:
            conn.cmd("s entry0")  # Reset seek to entry point
        except Exception:
            conn.is_healthy = False

        with self._lock:
            key = conn.pool_key
            if key in self._in_use:
                try:
                    self._in_use[key].remove(conn)
                except ValueError:
                    pass

            if conn.is_healthy and self._ping(conn):
                try:
                    self._available[key].put_nowait(conn)
                except Exception:
                    # Pool full, close connection
                    conn.quit()
                    self._total_count -= 1
            else:
                conn.quit()
                self._total_count -= 1

    class _ConnectionContext:
        """Context manager for pool connections."""

        def __init__(
            self,
            pool: "R2Pool",
            binary_path: str,
            flags: Optional[List[str]] = None,
            analyze: Optional[bool] = None,
        ):
            self.pool = pool
            self.binary_path = binary_path
            self.flags = flags
            self.analyze = analyze
            self.conn = None

        def __enter__(self) -> R2Connection:
            self.conn = self.pool.acquire(self.binary_path, self.flags, self.analyze)
            return self.conn

        def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> bool:
            if self.conn:
                self.pool.release(self.conn)
            return False

    def connection(
        self, binary_path: str, flags: Optional[List[str]] = None, analyze: Optional[bool] = None
    ) -> _ConnectionContext:
        """Get a connection as context manager.

        Usage:
            with pool.connection("/path/to/binary") as conn:
                info = conn.cmdj("ij")
        """
        return self._ConnectionContext(self, binary_path, flags, analyze)

    def _create_connection(
        self, binary_path: str, key: str, flags: List[str], analyze: Optional[bool] = None
    ) -> R2Connection:
        """Create a new r2pipe connection."""
        r2 = r2pipe.open(binary_path, flags=flags)

        if analyze is None:
            analyze = self.analyze_on_open

        if analyze:
            r2.cmd("aaa")

        conn = R2Connection(r2=r2, binary_path=binary_path, pool_key=key)
        logger.debug(
            f"R2Pool: created new connection for {binary_path} (total={self._total_count + 1})"
        )
        return conn

    @staticmethod
    def _ping(conn: R2Connection) -> bool:
        """Check if connection is alive."""
        try:
            result = conn.r2.cmd("?V")
            return result is not None and len(result) > 0
        except Exception:
            return False

    def _evict_oldest(self) -> None:
        """Evict the oldest idle connection to make room."""
        oldest_conn = None
        oldest_key = None
        oldest_time = float("inf")

        for key, q in self._available.items():
            try:
                conn = q.get_nowait()
                if conn.last_used < oldest_time:
                    if oldest_conn:
                        # Put back the previous oldest
                        self._available[oldest_key].put_nowait(oldest_conn)
                    oldest_conn = conn
                    oldest_key = key
                    oldest_time = conn.last_used
                else:
                    q.put_nowait(conn)
            except Empty:
                continue

        if oldest_conn:
            oldest_conn.quit()
            self._total_count -= 1
            logger.debug(f"R2Pool: evicted idle connection for {oldest_conn.binary_path}")

    def _cleanup_loop(self) -> None:
        """Background thread to clean up idle connections."""
        while not self._shutdown_event.is_set():
            self._shutdown_event.wait(60)  # Check every minute, interruptible
            if self._shutdown_event.is_set():
                break
            try:
                self._cleanup_idle()
            except Exception as e:
                logger.warning(f"R2Pool cleanup error: {e}")

    def _atexit_cleanup(self) -> None:
        """Cleanup handler called at process exit to prevent zombie r2 processes."""
        try:
            self._shutdown_event.set()
            self.shutdown()
        except Exception:
            pass

    def _cleanup_idle(self) -> None:
        """Close connections idle longer than idle_timeout."""
        now = time.time()
        with self._lock:
            for key in list(self._available.keys()):
                temp = []
                while True:
                    try:
                        conn = self._available[key].get_nowait()
                        if now - conn.last_used > self.idle_timeout:
                            conn.quit()
                            self._total_count -= 1
                            logger.debug(
                                f"R2Pool: cleaned up idle connection (idle {now - conn.last_used:.0f}s)"
                            )
                        else:
                            temp.append(conn)
                    except Empty:
                        break

                for conn in temp:
                    try:
                        self._available[key].put_nowait(conn)
                    except Exception:
                        conn.quit()
                        self._total_count -= 1

    def stats(self) -> Dict[str, Any]:
        """Get pool statistics."""
        with self._lock:
            available_count = sum(self._available[k].qsize() for k in self._available)
            in_use_count = sum(len(self._in_use[k]) for k in self._in_use)
            return {
                "total_connections": self._total_count,
                "available": available_count,
                "in_use": in_use_count,
                "unique_binaries": len(
                    set(list(self._available.keys()) + list(self._in_use.keys()))
                ),
                "max_per_binary": self.max_per_binary,
                "max_total": self.max_total,
            }

    def shutdown(self) -> None:
        """Close all connections and shutdown the pool."""
        with self._lock:
            for key in list(self._available.keys()):
                while True:
                    try:
                        conn = self._available[key].get_nowait()
                        conn.quit()
                    except Empty:
                        break
            for key in list(self._in_use.keys()):
                for conn in self._in_use[key]:
                    conn.quit()
            self._available.clear()
            self._in_use.clear()
            self._total_count = 0
            logger.info("R2Pool: shutdown complete")


from contextlib import contextmanager


@contextmanager
def get_pooled_r2(
    binary_path: str, flags: Optional[List[str]] = None, analyze: bool = True
) -> None:
    """Convenience context manager for R2Pool connections.

    Acquires a pooled connection, yields it, and releases on exit.
    Falls back to direct r2pipe.open() if R2Pool initialization fails.

    Usage:
        with get_pooled_r2("/path/to/binary") as conn:
            info = conn.cmdj("ij")
            funcs = conn.cmdj("aflj")
    """
    if not _HAS_R2PIPE:
        raise RuntimeError("r2pipe not installed")

    if flags is None:
        flags = ["-2"]

    pool = R2Pool.get_instance()
    conn = pool.acquire(binary_path, flags=flags, analyze=analyze)
    try:
        yield conn
    finally:
        pool.release(conn)
