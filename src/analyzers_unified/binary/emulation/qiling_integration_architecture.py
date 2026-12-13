#!/usr/bin/env python3

"""
Qiling Integration Architecture for Rever-APK

This module defines the architecture for integrating Qiling Framework
into the Rever-APK framework for advanced binary emulation and analysis.
"""

import asyncio
import json
import logging
import os
import subprocess
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Union


logger = logging.getLogger(__name__)


class QilingConfig:
    """Configuration for Qiling emulation."""

    def __init__(
        self,
        rootfs: Optional[str] = None,
        ostype: Optional[str] = None,
        arch: Optional[str] = None,
        output: str = "default",
        console: bool = False,
        profile: Optional[str] = None,
        multithread: bool = False,
        timeout: int = 120,
        verbose: int = 0,
        log_file: Optional[str] = None,
        sandbox: bool = True,
        argv: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ):
        """
        Initialize Qiling configuration.

        Args:
            rootfs: Path to the rootfs directory
            ostype: OS type (linux, windows, macos, freebsd, uefi)
            arch: Architecture (x86, x8664, arm, arm64, mips, riscv)
            output: Output mode (default, debug, off)
            console: Whether to enable console output
            profile: Path to the profile file
            multithread: Whether to enable multithreading
            timeout: Emulation timeout in seconds
            verbose: Verbosity level (0-5)
            log_file: Path to the log file
            sandbox: Whether to enable sandbox
            argv: Command line arguments
            env: Environment variables
        """
        self.rootfs = rootfs
        self.ostype = ostype
        self.arch = arch
        self.output = output
        self.console = console
        self.profile = profile
        self.multithread = multithread
        self.timeout = timeout
        self.verbose = verbose
        self.log_file = log_file
        self.sandbox = sandbox
        self.argv = argv or []
        self.env = env or {}

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "rootfs": self.rootfs,
            "ostype": self.ostype,
            "arch": self.arch,
            "output": self.output,
            "console": self.console,
            "profile": self.profile,
            "multithread": self.multithread,
            "timeout": self.timeout,
            "verbose": self.verbose,
            "log_file": self.log_file,
            "sandbox": self.sandbox,
            "argv": self.argv,
            "env": self.env,
        }

    @classmethod
    def from_dict(cls, config_dict: Dict[str, Any]) -> "QilingConfig":
        """Create configuration from dictionary."""
        return cls(
            rootfs=config_dict.get("rootfs"),
            ostype=config_dict.get("ostype"),
            arch=config_dict.get("arch"),
            output=config_dict.get("output", "default"),
            console=config_dict.get("console", False),
            profile=config_dict.get("profile"),
            multithread=config_dict.get("multithread", False),
            timeout=config_dict.get("timeout", 120),
            verbose=config_dict.get("verbose", 0),
            log_file=config_dict.get("log_file"),
            sandbox=config_dict.get("sandbox", True),
            argv=config_dict.get("argv", []),
            env=config_dict.get("env", {}),
        )


class QilingHook:
    """Hook for Qiling emulator."""

    def __init__(
        self,
        address: int,
        hook_type: str = "code",
        callback: Optional[Callable] = None,
        user_data: Optional[Dict[str, Any]] = None,
        begin: Optional[int] = None,
        end: Optional[int] = None,
    ):
        """
        Initialize Qiling hook.

        Args:
            address: Hook address
            hook_type: Hook type (code, block, memory, etc.)
            callback: Hook callback function
            user_data: User data to pass to the callback
            begin: Start address for range hooks
            end: End address for range hooks
        """
        self.address = address
        self.hook_type = hook_type
        self.callback = callback
        self.user_data = user_data or {}
        self.begin = begin
        self.end = end
        self.handle = None  # Will be set when the hook is installed

    def to_dict(self) -> Dict[str, Any]:
        """Convert hook to dictionary."""
        return {
            "address": self.address,
            "hook_type": self.hook_type,
            "user_data": self.user_data,
            "begin": self.begin,
            "end": self.end,
        }


class QilingSession:
    """Session for Qiling emulation."""

    def __init__(self, config: QilingConfig) -> None:
        """
        Initialize Qiling session.

        Args:
            config: Qiling configuration
        """
        self.config = config
        self.ql = None
        self.is_running = False
        self.hooks = {}
        self.emulation_results = {}
        self.temp_dirs = []
        self._qiling = None  # Will hold the qiling module

    async def initialize(self) -> bool:
        """
        Initialize Qiling session by loading the qiling module.

        Returns:
            True if initialization was successful, False otherwise
        """
        try:
            # Dynamically import qiling to avoid startup errors
            import qiling

            self._qiling = qiling
            return True
        except ImportError as e:
            logger.error(f"Failed to import qiling: {e}")
            logger.error("Please install qiling with: pip install qiling")
            return False
        except Exception as e:
            logger.error(f"Error initializing Qiling: {e}")
            return False

    async def setup(self, binary_path: str) -> bool:
        """
        Set up Qiling emulator for a binary.

        Args:
            binary_path: Path to the binary file

        Returns:
            True if setup was successful, False otherwise
        """
        if not self._qiling:
            if not await self.initialize():
                raise RuntimeError("Failed to initialize Qiling")

        try:
            # Detect binary type if not specified
            if not self.config.ostype or not self.config.arch:
                ostype, arch = await self._detect_binary_type(binary_path)
                if not self.config.ostype:
                    self.config.ostype = ostype
                if not self.config.arch:
                    self.config.arch = arch

            # Create a rootfs if not specified
            if not self.config.rootfs:
                self.config.rootfs = await self._create_default_rootfs(binary_path)
                self.temp_dirs.append(self.config.rootfs)

            # Create Qiling instance
            self.ql = self._qiling.Qiling(
                [binary_path] + self.config.argv,
                self.config.rootfs,
                output=self.config.output,
                verbose=self.config.verbose,
                profile=self.config.profile,
                console=self.config.console,
                multithread=self.config.multithread,
                log_file=self.config.log_file,
            )

            # Set environment variables
            if self.config.env:
                for key, value in self.config.env.items():
                    self.ql.env[key] = value

            # Set timeout
            self.ql.timeout = self.config.timeout * 1000  # Qiling takes timeout in milliseconds

            # Set sandbox
            if not self.config.sandbox:
                self.ql.sandbox = False

            logger.info(
                f"Qiling setup completed for {binary_path} ({self.config.ostype}/{self.config.arch})"
            )
            return True
        except Exception as e:
            logger.error(f"Error setting up Qiling: {e}")
            return False

    async def _detect_binary_type(self, binary_path: str) -> Tuple[str, str]:
        """
        Detect the OS type and architecture of a binary.

        Args:
            binary_path: Path to the binary file

        Returns:
            Tuple of (ostype, arch)
        """
        # Import here to avoid dependency on non-installed modules
        if self._qiling:
            from qiling.loader.utils import QlLoaderELF, QlLoaderMacho, QlLoaderPE

            # Try to determine file type
            with open(binary_path, "rb") as f:
                header = f.read(16)

            # Check for ELF
            if header[:4] == b"\x7fELF":
                # Check architecture
                if header[4] == 1:  # 32-bit
                    if header[5] == 1:  # Little endian
                        if header[18] == 3:  # EM_386
                            return "linux", "x86"
                        if header[18] == 40:  # EM_ARM
                            return "linux", "arm"
                        if header[18] == 8:  # EM_MIPS
                            return "linux", "mips"
                    else:  # Big endian
                        if header[18] == 8:  # EM_MIPS
                            return "linux", "mips"
                elif header[4] == 2:  # 64-bit
                    if header[5] == 1:  # Little endian
                        if header[18] == 62:  # EM_X86_64
                            return "linux", "x8664"
                        if header[18] == 183:  # EM_AARCH64
                            return "linux", "arm64"
                        if header[18] == 8:  # EM_MIPS64
                            return "linux", "mips64"
                    else:  # Big endian
                        if header[18] == 8:  # EM_MIPS64
                            return "linux", "mips64"

            # Check for PE
            elif header[:2] == b"MZ":
                # Read PE header offset
                with open(binary_path, "rb") as f:
                    f.seek(0x3C)
                    pe_offset = int.from_bytes(f.read(4), byteorder="little")
                    f.seek(pe_offset)
                    if f.read(4) == b"PE\0\0":
                        f.seek(pe_offset + 4)
                        machine = int.from_bytes(f.read(2), byteorder="little")
                        if machine == 0x14C:  # IMAGE_FILE_MACHINE_I386
                            return "windows", "x86"
                        if machine == 0x8664:  # IMAGE_FILE_MACHINE_AMD64
                            return "windows", "x8664"
                        if machine == 0x1C0:  # IMAGE_FILE_MACHINE_ARM
                            return "windows", "arm"
                        if machine == 0xAA64:  # IMAGE_FILE_MACHINE_ARM64
                            return "windows", "arm64"

            # Check for Mach-O
            elif header[:4] in (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"):  # 32-bit Mach-O
                if header[:4] == b"\xce\xfa\xed\xfe":  # Little endian
                    return "macos", "x86"
                return "macos", "ppc"
            elif header[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe"):  # 64-bit Mach-O
                if header[:4] == b"\xcf\xfa\xed\xfe":  # Little endian
                    cpu_type = int.from_bytes(header[4:8], byteorder="little")
                    if cpu_type == 0x1000007:  # CPU_TYPE_X86_64
                        return "macos", "x8664"
                    if cpu_type == 0x100000C:  # CPU_TYPE_ARM64
                        return "macos", "arm64"
                else:
                    return "macos", "ppc64"

        # Default to Linux X86_64
        logger.warning(f"Could not detect binary type for {binary_path}, defaulting to linux/x8664")
        return "linux", "x8664"

    async def _create_default_rootfs(self, binary_path: str) -> str:
        """
        Create a default rootfs for a binary.

        Args:
            binary_path: Path to the binary file

        Returns:
            Path to the rootfs directory
        """
        ostype, arch = await self._detect_binary_type(binary_path)

        # Create a temporary directory
        rootfs_dir = tempfile.mkdtemp(prefix=f"qiling_{ostype}_{arch}_")

        # Create basic directory structure
        for dir_path in ["/lib", "/lib64", "/usr/lib", "/usr/bin", "/bin", "/etc", "/tmp", "/proc"]:
            os.makedirs(os.path.join(rootfs_dir, dir_path.lstrip("/")), exist_ok=True)

        # Copy the binary to rootfs
        binary_name = os.path.basename(binary_path)
        binary_path_in_rootfs = os.path.join(rootfs_dir, "bin", binary_name)
        import shutil

        shutil.copy2(binary_path, binary_path_in_rootfs)

        logger.info(f"Created default rootfs at {rootfs_dir}")
        return rootfs_dir

    async def add_hook(self, hook: QilingHook) -> int:
        """
        Add a hook to the emulator.

        Args:
            hook: Hook to add

        Returns:
            Hook ID
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        # Generate hook ID
        hook_id = len(self.hooks) + 1

        # Install hook
        if hook.hook_type == "code":
            if hook.begin is not None and hook.end is not None:
                # Range hook
                hook.handle = self.ql.hook_code(hook.callback, hook.user_data, hook.begin, hook.end)
            else:
                # Address hook
                hook.handle = self.ql.hook_address(hook.callback, hook.user_data, hook.address)

        elif hook.hook_type == "block":
            if hook.begin is not None and hook.end is not None:
                # Range hook
                hook.handle = self.ql.hook_block(
                    hook.callback, hook.user_data, hook.begin, hook.end
                )
            else:
                # Not supported for block hooks
                raise ValueError("Block hooks require begin and end addresses")

        elif hook.hook_type == "memory":
            # Memory access hook
            if hook.begin is not None and hook.end is not None:
                hook.handle = self.ql.hook_mem_read(
                    hook.callback, hook.user_data, hook.begin, hook.end
                )
            else:
                hook.handle = self.ql.hook_mem_read(hook.callback, hook.user_data)

        elif hook.hook_type == "memory_write":
            # Memory write hook
            if hook.begin is not None and hook.end is not None:
                hook.handle = self.ql.hook_mem_write(
                    hook.callback, hook.user_data, hook.begin, hook.end
                )
            else:
                hook.handle = self.ql.hook_mem_write(hook.callback, hook.user_data)

        elif hook.hook_type == "memory_fetch":
            # Memory fetch hook
            if hook.begin is not None and hook.end is not None:
                hook.handle = self.ql.hook_mem_fetch(
                    hook.callback, hook.user_data, hook.begin, hook.end
                )
            else:
                hook.handle = self.ql.hook_mem_fetch(hook.callback, hook.user_data)

        elif hook.hook_type == "insn":
            # Instruction hook (e.g., syscall)
            hook.handle = self.ql.hook_insn(hook.callback, hook.user_data, hook.address)

        else:
            raise ValueError(f"Unsupported hook type: {hook.hook_type}")

        # Store hook
        self.hooks[hook_id] = hook

        return hook_id

    async def remove_hook(self, hook_id: int) -> bool:
        """
        Remove a hook from the emulator.

        Args:
            hook_id: Hook ID

        Returns:
            True if hook was removed, False otherwise
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        if hook_id not in self.hooks:
            logger.warning(f"Hook {hook_id} not found")
            return False

        # Get hook
        hook = self.hooks[hook_id]

        # Remove hook
        self.ql.hook_del(hook.handle)

        # Remove from hooks
        del self.hooks[hook_id]

        return True

    async def run(
        self, start_address: Optional[int] = None, end_address: Optional[int] = None
    ) -> Dict[str, Any]:
        """
        Run the emulator.

        Args:
            start_address: Optional start address
            end_address: Optional end address

        Returns:
            Dictionary with emulation results
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        # Mark as running
        self.is_running = True

        try:
            # Start emulation
            start_time = datetime.now()

            if start_address is not None and end_address is not None:
                self.ql.run(begin=start_address, end=end_address)
            elif start_address is not None:
                self.ql.run(begin=start_address)
            elif end_address is not None:
                self.ql.run(end=end_address)
            else:
                self.ql.run()

            # Record end time
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()

            # Collect results
            self.emulation_results = {
                "status": "success",
                "duration": duration,
                "exit_code": getattr(self.ql, "exit_code", None),
                "exit_signal": getattr(self.ql, "exit_signal", None),
                "timeout": False,
                "start_time": start_time.isoformat(),
                "end_time": end_time.isoformat(),
                "errors": [],
            }
        except self._qiling.const.QL_TIMEOUT:
            # Timeout
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()

            self.emulation_results = {
                "status": "timeout",
                "duration": duration,
                "exit_code": None,
                "exit_signal": None,
                "timeout": True,
                "start_time": start_time.isoformat(),
                "end_time": end_time.isoformat(),
                "errors": ["Emulation timed out"],
            }
        except Exception as e:
            # Error
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()

            self.emulation_results = {
                "status": "error",
                "duration": duration,
                "exit_code": getattr(self.ql, "exit_code", None),
                "exit_signal": getattr(self.ql, "exit_signal", None),
                "timeout": False,
                "start_time": start_time.isoformat(),
                "end_time": end_time.isoformat(),
                "errors": [str(e)],
            }
        finally:
            # Mark as not running
            self.is_running = False

        return self.emulation_results

    async def stop(self) -> bool:
        """
        Stop the emulator.

        Returns:
            True if emulator was stopped, False otherwise
        """
        if not self.is_running:
            logger.warning("Emulator not running")
            return False

        try:
            # Set a flag to stop emulation
            self.ql.stop = True

            # Wait for emulation to stop
            while self.is_running:
                await asyncio.sleep(0.1)

            return True
        except Exception as e:
            logger.error(f"Error stopping emulator: {e}")
            return False

    async def get_memory_map(self) -> List[Dict[str, Any]]:
        """
        Get memory map of the emulator.

        Returns:
            List of memory regions
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        try:
            # Get memory map
            memory_map = []

            # Different Qiling versions have different ways to get memory map
            if hasattr(self.ql, "mem"):
                # Qiling >= 1.4
                for region in self.ql.mem.get_mapinfo():
                    memory_map.append(
                        {
                            "begin": region[0],
                            "end": region[1],
                            "perms": region[2],
                            "info": region[3] if len(region) > 3 else "",
                        }
                    )
            elif hasattr(self.ql, "mem"):
                # Qiling >= 1.0
                for region in self.ql.mem.map_info:
                    memory_map.append(
                        {
                            "begin": region[0],
                            "end": region[1],
                            "perms": region[2],
                            "info": region[3] if len(region) > 3 else "",
                        }
                    )
            elif hasattr(self.ql, "map_info"):
                # Qiling < 1.0
                for region in self.ql.map_info:
                    memory_map.append(
                        {
                            "begin": region[0],
                            "end": region[1],
                            "perms": region[2],
                            "info": region[3] if len(region) > 3 else "",
                        }
                    )

            return memory_map
        except Exception as e:
            logger.error(f"Error getting memory map: {e}")
            return []

    async def read_memory(self, address: int, size: int) -> bytes:
        """
        Read memory from the emulator.

        Args:
            address: Memory address
            size: Number of bytes to read

        Returns:
            Memory contents
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        try:
            # Read memory
            return self.ql.mem.read(address, size)
        except Exception as e:
            logger.error(f"Error reading memory: {e}")
            return b""

    async def write_memory(self, address: int, data: bytes) -> bool:
        """
        Write memory to the emulator.

        Args:
            address: Memory address
            data: Data to write

        Returns:
            True if memory was written, False otherwise
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        try:
            # Write memory
            self.ql.mem.write(address, data)
            return True
        except Exception as e:
            logger.error(f"Error writing memory: {e}")
            return False

    async def get_register_value(self, register: str) -> int:
        """
        Get value of a register.

        Args:
            register: Register name

        Returns:
            Register value
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        try:
            # Get register value
            return self.ql.reg.read(register)
        except Exception as e:
            logger.error(f"Error getting register value: {e}")
            return 0

    async def set_register_value(self, register: str, value: int) -> bool:
        """
        Set value of a register.

        Args:
            register: Register name
            value: Register value

        Returns:
            True if register was set, False otherwise
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        try:
            # Set register value
            self.ql.reg.write(register, value)
            return True
        except Exception as e:
            logger.error(f"Error setting register value: {e}")
            return False

    async def get_all_registers(self) -> Dict[str, int]:
        """
        Get values of all registers.

        Returns:
            Dictionary mapping register names to values
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        try:
            # Try to get all registers based on architecture
            if self.ql.arch.type == self._qiling.const.QL_ARCH.X86:
                return {
                    "eax": await self.get_register_value("eax"),
                    "ebx": await self.get_register_value("ebx"),
                    "ecx": await self.get_register_value("ecx"),
                    "edx": await self.get_register_value("edx"),
                    "esi": await self.get_register_value("esi"),
                    "edi": await self.get_register_value("edi"),
                    "ebp": await self.get_register_value("ebp"),
                    "esp": await self.get_register_value("esp"),
                    "eip": await self.get_register_value("eip"),
                    "eflags": await self.get_register_value("eflags"),
                }
            if self.ql.arch.type == self._qiling.const.QL_ARCH.X8664:
                return {
                    "rax": await self.get_register_value("rax"),
                    "rbx": await self.get_register_value("rbx"),
                    "rcx": await self.get_register_value("rcx"),
                    "rdx": await self.get_register_value("rdx"),
                    "rsi": await self.get_register_value("rsi"),
                    "rdi": await self.get_register_value("rdi"),
                    "rbp": await self.get_register_value("rbp"),
                    "rsp": await self.get_register_value("rsp"),
                    "r8": await self.get_register_value("r8"),
                    "r9": await self.get_register_value("r9"),
                    "r10": await self.get_register_value("r10"),
                    "r11": await self.get_register_value("r11"),
                    "r12": await self.get_register_value("r12"),
                    "r13": await self.get_register_value("r13"),
                    "r14": await self.get_register_value("r14"),
                    "r15": await self.get_register_value("r15"),
                    "rip": await self.get_register_value("rip"),
                    "rflags": await self.get_register_value("rflags"),
                }
            if self.ql.arch.type == self._qiling.const.QL_ARCH.ARM:
                return {
                    "r0": await self.get_register_value("r0"),
                    "r1": await self.get_register_value("r1"),
                    "r2": await self.get_register_value("r2"),
                    "r3": await self.get_register_value("r3"),
                    "r4": await self.get_register_value("r4"),
                    "r5": await self.get_register_value("r5"),
                    "r6": await self.get_register_value("r6"),
                    "r7": await self.get_register_value("r7"),
                    "r8": await self.get_register_value("r8"),
                    "r9": await self.get_register_value("r9"),
                    "r10": await self.get_register_value("r10"),
                    "r11": await self.get_register_value("r11"),
                    "r12": await self.get_register_value("r12"),
                    "sp": await self.get_register_value("sp"),
                    "lr": await self.get_register_value("lr"),
                    "pc": await self.get_register_value("pc"),
                    "cpsr": await self.get_register_value("cpsr"),
                }
            if self.ql.arch.type == self._qiling.const.QL_ARCH.ARM64:
                return {
                    "x0": await self.get_register_value("x0"),
                    "x1": await self.get_register_value("x1"),
                    "x2": await self.get_register_value("x2"),
                    "x3": await self.get_register_value("x3"),
                    "x4": await self.get_register_value("x4"),
                    "x5": await self.get_register_value("x5"),
                    "x6": await self.get_register_value("x6"),
                    "x7": await self.get_register_value("x7"),
                    "x8": await self.get_register_value("x8"),
                    "x9": await self.get_register_value("x9"),
                    "x10": await self.get_register_value("x10"),
                    "x11": await self.get_register_value("x11"),
                    "x12": await self.get_register_value("x12"),
                    "x13": await self.get_register_value("x13"),
                    "x14": await self.get_register_value("x14"),
                    "x15": await self.get_register_value("x15"),
                    "x16": await self.get_register_value("x16"),
                    "x17": await self.get_register_value("x17"),
                    "x18": await self.get_register_value("x18"),
                    "x19": await self.get_register_value("x19"),
                    "x20": await self.get_register_value("x20"),
                    "x21": await self.get_register_value("x21"),
                    "x22": await self.get_register_value("x22"),
                    "x23": await self.get_register_value("x23"),
                    "x24": await self.get_register_value("x24"),
                    "x25": await self.get_register_value("x25"),
                    "x26": await self.get_register_value("x26"),
                    "x27": await self.get_register_value("x27"),
                    "x28": await self.get_register_value("x28"),
                    "x29": await self.get_register_value("x29"),
                    "x30": await self.get_register_value("x30"),
                    "sp": await self.get_register_value("sp"),
                    "pc": await self.get_register_value("pc"),
                    "cpsr": await self.get_register_value("cpsr"),
                }
            if self.ql.arch.type == self._qiling.const.QL_ARCH.MIPS:
                return {
                    "zero": await self.get_register_value("zero"),
                    "at": await self.get_register_value("at"),
                    "v0": await self.get_register_value("v0"),
                    "v1": await self.get_register_value("v1"),
                    "a0": await self.get_register_value("a0"),
                    "a1": await self.get_register_value("a1"),
                    "a2": await self.get_register_value("a2"),
                    "a3": await self.get_register_value("a3"),
                    "t0": await self.get_register_value("t0"),
                    "t1": await self.get_register_value("t1"),
                    "t2": await self.get_register_value("t2"),
                    "t3": await self.get_register_value("t3"),
                    "t4": await self.get_register_value("t4"),
                    "t5": await self.get_register_value("t5"),
                    "t6": await self.get_register_value("t6"),
                    "t7": await self.get_register_value("t7"),
                    "s0": await self.get_register_value("s0"),
                    "s1": await self.get_register_value("s1"),
                    "s2": await self.get_register_value("s2"),
                    "s3": await self.get_register_value("s3"),
                    "s4": await self.get_register_value("s4"),
                    "s5": await self.get_register_value("s5"),
                    "s6": await self.get_register_value("s6"),
                    "s7": await self.get_register_value("s7"),
                    "t8": await self.get_register_value("t8"),
                    "t9": await self.get_register_value("t9"),
                    "k0": await self.get_register_value("k0"),
                    "k1": await self.get_register_value("k1"),
                    "gp": await self.get_register_value("gp"),
                    "sp": await self.get_register_value("sp"),
                    "fp": await self.get_register_value("fp"),
                    "ra": await self.get_register_value("ra"),
                    "pc": await self.get_register_value("pc"),
                }
            # Generic approach for other architectures
            registers = {}
            for reg in dir(self.ql.reg):
                if not reg.startswith("__") and not callable(getattr(self.ql.reg, reg)):
                    try:
                        registers[reg] = await self.get_register_value(reg)
                    except Exception:
                        pass
            return registers
        except Exception as e:
            logger.error(f"Error getting all registers: {e}")
            return {}

    async def disassemble(self, address: int, count: int = 10) -> List[Dict[str, Any]]:
        """
        Disassemble code at the specified address.

        Args:
            address: Code address
            count: Number of instructions to disassemble

        Returns:
            List of disassembled instructions
        """
        if not self.ql:
            raise RuntimeError("Qiling not set up yet")

        try:
            # Qiling doesn't have a built-in disassembler, so we use capstone
            try:
                import capstone
            except ImportError:
                logger.error("Capstone not installed, please install with: pip install capstone")
                return []

            # Set up capstone based on architecture
            if self.ql.arch.type == self._qiling.const.QL_ARCH.X86:
                cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
            elif self.ql.arch.type == self._qiling.const.QL_ARCH.X8664:
                cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
            elif self.ql.arch.type == self._qiling.const.QL_ARCH.ARM:
                cs = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_ARM)
            elif self.ql.arch.type == self._qiling.const.QL_ARCH.ARM64:
                cs = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_ARM)
            elif self.ql.arch.type == self._qiling.const.QL_ARCH.MIPS:
                cs = capstone.Cs(capstone.CS_ARCH_MIPS, capstone.CS_MODE_MIPS32)
            else:
                logger.error(f"Unsupported architecture for disassembly: {self.ql.arch.type}")
                return []

            # Read memory
            size = count * 4  # Approximate size for count instructions
            code = await self.read_memory(address, size)

            # Disassemble
            result = []
            for i, (addr, size, mnemonic, op_str) in enumerate(cs.disasm_lite(code, address)):
                result.append(
                    {"address": addr, "size": size, "mnemonic": mnemonic, "operands": op_str}
                )

                if i + 1 >= count:
                    break

            return result
        except Exception as e:
            logger.error(f"Error disassembling code: {e}")
            return []

    async def close(self) -> bool:
        """
        Close the session and clean up resources.

        Returns:
            True if session was closed successfully, False otherwise
        """
        try:
            # Stop emulation if running
            if self.is_running:
                await self.stop()

            # Clean up hooks
            for hook_id in list(self.hooks.keys()):
                await self.remove_hook(hook_id)

            # Clean up ql
            if self.ql:
                try:
                    if hasattr(self.ql, "close"):
                        self.ql.close()
                    if hasattr(self.ql, "cleanup"):
                        self.ql.cleanup()
                except Exception:
                    pass

                self.ql = None

            # Clean up temporary directories
            for temp_dir in self.temp_dirs:
                if os.path.exists(temp_dir):
                    import shutil

                    shutil.rmtree(temp_dir)

            return True
        except Exception as e:
            logger.error(f"Error closing Qiling session: {e}")
            return False


class QilingManager:
    """Manager for multiple Qiling sessions."""

    def __init__(self) -> None:
        """Initialize Qiling manager."""
        self.sessions = {}

    async def create_session(
        self, config: Optional[QilingConfig] = None, session_id: Optional[str] = None
    ) -> str:
        """
        Create a new Qiling session.

        Args:
            config: Qiling configuration
            session_id: Optional session ID, will be auto-generated if not provided

        Returns:
            Session ID
        """
        if session_id is None:
            import time

            session_id = f"session_{len(self.sessions) + 1}_{int(time.time())}"

        if session_id in self.sessions:
            raise ValueError(f"Session with ID {session_id} already exists")

        # Create default config if not provided
        if config is None:
            config = QilingConfig()

        # Create session
        session = QilingSession(config)

        # Initialize session
        if not await session.initialize():
            raise RuntimeError("Failed to initialize Qiling session")

        # Store session
        self.sessions[session_id] = session

        return session_id

    def get_session(self, session_id: str) -> QilingSession:
        """
        Get a Qiling session.

        Args:
            session_id: Session ID

        Returns:
            Qiling session
        """
        if session_id not in self.sessions:
            raise ValueError(f"No session with ID {session_id}")

        return self.sessions[session_id]

    async def delete_session(self, session_id: str) -> bool:
        """
        Delete a Qiling session.

        Args:
            session_id: Session ID

        Returns:
            True if session was deleted, False otherwise
        """
        if session_id not in self.sessions:
            logger.warning(f"No session with ID {session_id}")
            return False

        # Get session
        session = self.sessions[session_id]

        # Close session
        await session.close()

        # Remove from sessions
        del self.sessions[session_id]

        return True

    async def setup_binary(self, session_id: str, binary_path: str) -> bool:
        """
        Set up a session for a binary.

        Args:
            session_id: Session ID
            binary_path: Path to the binary file

        Returns:
            True if setup was successful, False otherwise
        """
        # Get session
        session = self.get_session(session_id)

        # Set up binary
        return await session.setup(binary_path)

    async def run_binary(
        self,
        session_id: str,
        start_address: Optional[int] = None,
        end_address: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Run a binary in a session.

        Args:
            session_id: Session ID
            start_address: Optional start address
            end_address: Optional end address

        Returns:
            Dictionary with emulation results
        """
        # Get session
        session = self.get_session(session_id)

        # Run binary
        return await session.run(start_address, end_address)

    async def create_and_run(
        self,
        binary_path: str,
        ostype: Optional[str] = None,
        arch: Optional[str] = None,
        args: Optional[List[str]] = None,
        env: Optional[Dict[str, str]] = None,
        timeout: int = 120,
    ) -> Dict[str, Any]:
        """
        Create a session, set up a binary, and run it.

        Args:
            binary_path: Path to the binary file
            ostype: Optional OS type
            arch: Optional architecture
            args: Optional command line arguments
            env: Optional environment variables
            timeout: Emulation timeout in seconds

        Returns:
            Dictionary with emulation results
        """
        try:
            # Create configuration
            config = QilingConfig(ostype=ostype, arch=arch, timeout=timeout, argv=args, env=env)

            # Create session
            session_id = await self.create_session(config)

            try:
                # Set up binary
                if not await self.setup_binary(session_id, binary_path):
                    raise RuntimeError(f"Failed to set up binary {binary_path}")

                # Run binary
                results = await self.run_binary(session_id)

                # Add session info to results
                results["session_id"] = session_id
                results["binary_path"] = binary_path

                # Get memory map
                session = self.get_session(session_id)
                results["memory_map"] = await session.get_memory_map()

                # Get registers
                results["registers"] = await session.get_all_registers()

                return results
            finally:
                # Clean up session
                await self.delete_session(session_id)
        except Exception as e:
            logger.error(f"Error creating and running binary: {e}")
            return {"status": "error", "error": str(e)}

    async def close(self) -> None:
        """
        Close the manager and clean up resources.
        """
        # Close all sessions
        for session_id in list(self.sessions.keys()):
            await self.delete_session(session_id)


# Example usage
async def main() -> None:
    """Example usage of Qiling integration."""
    # Create Qiling manager
    manager = QilingManager()

    try:
        # Create a session
        config = QilingConfig(timeout=30, verbose=1)
        session_id = await manager.create_session(config)

        # Set up a Linux x86_64 binary
        binary_path = "/path/to/binary"
        if await manager.setup_binary(session_id, binary_path):
            print(f"Successfully set up binary {binary_path}")

            # Run the binary
            results = await manager.run_binary(session_id)
            print(f"Emulation results: {results}")

            # Get the session
            session = manager.get_session(session_id)

            # Get memory map
            memory_map = await session.get_memory_map()
            print(f"Memory map: {memory_map}")

            # Get registers
            registers = await session.get_all_registers()
            print(f"Registers: {registers}")

            # Disassemble code
            instructions = await session.disassemble(registers["pc"])
            print("Disassembly:")
            for instr in instructions:
                print(f"  {hex(instr['address'])}: {instr['mnemonic']} {instr['operands']}")

        # Delete the session
        await manager.delete_session(session_id)
    finally:
        # Close manager
        await manager.close()


if __name__ == "__main__":
    asyncio.run(main())
