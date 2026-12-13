#!/usr/bin/env python3

"""
GDB Integration Architecture for Rever-APK

This module defines the architecture for integrating GDB and its extensions
(like GEF and Pwndbg) into the Rever-APK framework for advanced binary debugging.
"""

import asyncio
import json
import logging
import os
import subprocess
import sys
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Union


logger = logging.getLogger(__name__)


class DebuggerConfig:
    """Configuration for the GDB-based debuggers."""

    def __init__(
        self,
        gdb_path: str = "gdb",
        use_gef: bool = False,
        use_pwndbg: bool = False,
        init_commands: List[str] = None,
    ):
        """
        Initialize debugger configuration.

        Args:
            gdb_path: Path to the GDB executable
            use_gef: Whether to use GEF extension
            use_pwndbg: Whether to use Pwndbg extension
            init_commands: List of GDB commands to run at startup
        """
        self.gdb_path = gdb_path
        self.use_gef = use_gef
        self.use_pwndbg = use_pwndbg
        self.init_commands = init_commands or []

        # Validate configuration
        if self.use_gef and self.use_pwndbg:
            logger.warning("Both GEF and Pwndbg are enabled. This might cause conflicts.")

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "gdb_path": self.gdb_path,
            "use_gef": self.use_gef,
            "use_pwndbg": self.use_pwndbg,
            "init_commands": self.init_commands,
        }

    @classmethod
    def from_dict(cls, config_dict: Dict[str, Any]) -> "DebuggerConfig":
        """Create configuration from dictionary."""
        return cls(
            gdb_path=config_dict.get("gdb_path", "gdb"),
            use_gef=config_dict.get("use_gef", False),
            use_pwndbg=config_dict.get("use_pwndbg", False),
            init_commands=config_dict.get("init_commands", []),
        )


class GDBSession:
    """Base class for GDB debugging sessions."""

    def __init__(self, config: DebuggerConfig) -> None:
        """
        Initialize GDB session.

        Args:
            config: Debugger configuration
        """
        self.config = config
        self.process = None
        self.is_running = False
        self.target_binary = None
        self.breakpoints = {}
        self.output_callback = None

    async def start(self, binary_path: str = None, pid: int = None) -> bool:
        """
        Start a GDB session.

        Args:
            binary_path: Path to the binary to debug
            pid: Process ID to attach to

        Returns:
            True if session started successfully, False otherwise
        """
        if self.is_running:
            logger.warning("GDB session already running")
            return False

        command = [self.config.gdb_path, "--quiet"]

        # Add binary or PID
        if binary_path:
            self.target_binary = binary_path
            command.extend([binary_path])
        elif pid:
            command.extend(["--pid", str(pid)])

        try:
            # Start GDB process
            self.process = await asyncio.create_subprocess_exec(
                *command,
                stdin=asyncio.subprocess.PIPE,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            self.is_running = True

            # Initialize with commands
            for cmd in self.config.init_commands:
                await self.send_command(cmd)

            # Start output monitoring
            asyncio.create_task(self._monitor_output())

            return True

        except Exception as e:
            logger.error(f"Failed to start GDB session: {e}")
            return False

    async def stop(self) -> bool:
        """
        Stop the GDB session.

        Returns:
            True if session stopped successfully, False otherwise
        """
        if not self.is_running:
            logger.warning("No GDB session running")
            return False

        try:
            await self.send_command("quit")
            self.is_running = False
            return True
        except Exception as e:
            logger.error(f"Failed to stop GDB session: {e}")
            return False

    async def send_command(self, command: str) -> str:
        """
        Send a command to GDB.

        Args:
            command: GDB command to send

        Returns:
            Command output
        """
        if not self.is_running or not self.process:
            raise RuntimeError("GDB session not running")

        logger.debug(f"Sending GDB command: {command}")

        try:
            # Send command to GDB
            self.process.stdin.write(f"{command}\n".encode())
            await self.process.stdin.drain()

            # Simple implementation - in real world, you'd need proper output parsing
            # This is a placeholder for demonstration
            await asyncio.sleep(0.1)
            return "Command sent"

        except Exception as e:
            logger.error(f"Failed to send command: {e}")
            raise

    async def _monitor_output(self) -> None:
        """Monitor and process GDB output."""
        while self.is_running and self.process:
            try:
                line = await self.process.stdout.readline()
                if not line:
                    break

                decoded_line = line.decode().strip()
                logger.debug(f"GDB output: {decoded_line}")

                if self.output_callback:
                    await self.output_callback(decoded_line)

            except Exception as e:
                logger.error(f"Error monitoring GDB output: {e}")
                break

        self.is_running = False
        logger.info("GDB session ended")

    def set_output_callback(self, callback: Callable[[str], None]) -> None:
        """
        Set callback for GDB output.

        Args:
            callback: Function to call with each line of output
        """
        self.output_callback = callback

    async def add_breakpoint(self, location: str, condition: str = None) -> str:
        """
        Add a breakpoint.

        Args:
            location: Breakpoint location (e.g., function name, address)
            condition: Optional breakpoint condition

        Returns:
            Breakpoint ID
        """
        command = f"break {location}"
        if condition:
            command += f" if {condition}"

        result = await self.send_command(command)
        # In real implementation, parse result to get breakpoint ID
        return "1"  # Placeholder

    async def remove_breakpoint(self, bp_id: str) -> bool:
        """
        Remove a breakpoint.

        Args:
            bp_id: Breakpoint ID

        Returns:
            True if breakpoint was removed, False otherwise
        """
        result = await self.send_command(f"delete {bp_id}")
        return True  # Placeholder

    async def continue_execution(self) -> str:
        """
        Continue program execution.

        Returns:
            Output from the continue command
        """
        return await self.send_command("continue")

    async def step_instruction(self) -> str:
        """
        Step one instruction.

        Returns:
            Output from the step instruction command
        """
        return await self.send_command("stepi")

    async def get_registers(self) -> Dict[str, str]:
        """
        Get register values.

        Returns:
            Dictionary mapping register names to values
        """
        result = await self.send_command("info registers")
        # In real implementation, parse result to get register values
        return {"rax": "0x0", "rbx": "0x0"}  # Placeholder


class GDBManager:
    """Manager for GDB debugging sessions."""

    def __init__(self) -> None:
        """Initialize GDB manager."""
        self.sessions = {}
        self.active_session_id = None

    async def create_session(self, config: DebuggerConfig, session_id: str = None) -> str:
        """
        Create a new GDB session.

        Args:
            config: Debugger configuration
            session_id: Optional session ID, will be auto-generated if not provided

        Returns:
            Session ID
        """
        if session_id is None:
            session_id = f"session_{len(self.sessions) + 1}"

        if session_id in self.sessions:
            raise ValueError(f"Session with ID {session_id} already exists")

        session = GDBSession(config)
        self.sessions[session_id] = session

        if self.active_session_id is None:
            self.active_session_id = session_id

        return session_id

    def get_session(self, session_id: str = None) -> GDBSession:
        """
        Get a GDB session.

        Args:
            session_id: Session ID, or None for active session

        Returns:
            GDB session
        """
        if session_id is None:
            session_id = self.active_session_id

        if session_id not in self.sessions:
            raise ValueError(f"No session with ID {session_id}")

        return self.sessions[session_id]

    async def close_session(self, session_id: str = None) -> bool:
        """
        Close a GDB session.

        Args:
            session_id: Session ID, or None for active session

        Returns:
            True if session was closed, False otherwise
        """
        if session_id is None:
            session_id = self.active_session_id

        if session_id not in self.sessions:
            logger.warning(f"No session with ID {session_id}")
            return False

        session = self.sessions[session_id]
        await session.stop()

        del self.sessions[session_id]

        if self.active_session_id == session_id:
            self.active_session_id = next(iter(self.sessions.keys())) if self.sessions else None

        return True

    def set_active_session(self, session_id: str) -> bool:
        """
        Set the active GDB session.

        Args:
            session_id: Session ID

        Returns:
            True if active session was set, False otherwise
        """
        if session_id not in self.sessions:
            logger.warning(f"No session with ID {session_id}")
            return False

        self.active_session_id = session_id
        return True


# Example usage
async def main() -> None:
    """Example usage of GDB integration."""
    # Create GDB configuration
    config = DebuggerConfig(
        gdb_path="gdb", use_gef=True, init_commands=["set pagination off", "set confirm off"]
    )

    # Create GDB manager
    manager = GDBManager()

    # Create session
    session_id = await manager.create_session(config)
    session = manager.get_session(session_id)

    # Start session with a binary
    binary_path = "/path/to/binary"
    success = await session.start(binary_path=binary_path)

    if success:
        # Add a breakpoint
        bp_id = await session.add_breakpoint("main")

        # Continue execution
        await session.continue_execution()

        # Get register values
        registers = await session.get_registers()
        print(f"Registers: {registers}")

        # Close session
        await manager.close_session(session_id)


if __name__ == "__main__":
    asyncio.run(main())
