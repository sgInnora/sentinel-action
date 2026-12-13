#!/usr/bin/env python3

"""
Frida Integration Architecture for Rever-APK

This module defines the architecture for integrating Frida dynamic instrumentation
into the Rever-APK framework for dynamic analysis of binary applications.
"""

import asyncio
import json
import logging
import os
import re
import tempfile
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union


# Frida will be imported dynamically to avoid startup errors
# when the library is not installed

logger = logging.getLogger(__name__)


class FridaConfig:
    """Configuration for Frida instrumentation."""

    def __init__(
        self,
        device_type: str = "local",
        device_id: Optional[str] = None,
        spawn: bool = True,
        persistent: bool = False,
        include_exports: bool = True,
        runtime_only: bool = False,
        scripts_dir: Optional[str] = None,
    ):
        """
        Initialize Frida configuration.

        Args:
            device_type: Type of device to target ('local', 'usb', 'remote')
            device_id: Optional device ID
            spawn: Whether to spawn a new process
            persistent: Whether to keep the session persistent
            include_exports: Whether to include exports in tracing
            runtime_only: Whether to trace only runtime-loaded modules
            scripts_dir: Directory containing Frida scripts
        """
        self.device_type = device_type
        self.device_id = device_id
        self.spawn = spawn
        self.persistent = persistent
        self.include_exports = include_exports
        self.runtime_only = runtime_only
        self.scripts_dir = scripts_dir

    def to_dict(self) -> Dict[str, Any]:
        """Convert configuration to dictionary."""
        return {
            "device_type": self.device_type,
            "device_id": self.device_id,
            "spawn": self.spawn,
            "persistent": self.persistent,
            "include_exports": self.include_exports,
            "runtime_only": self.runtime_only,
            "scripts_dir": self.scripts_dir,
        }

    @classmethod
    def from_dict(cls, config_dict: Dict[str, Any]) -> "FridaConfig":
        """Create configuration from dictionary."""
        return cls(
            device_type=config_dict.get("device_type", "local"),
            device_id=config_dict.get("device_id"),
            spawn=config_dict.get("spawn", True),
            persistent=config_dict.get("persistent", False),
            include_exports=config_dict.get("include_exports", True),
            runtime_only=config_dict.get("runtime_only", False),
            scripts_dir=config_dict.get("scripts_dir"),
        )


class FridaScript:
    """Class representing a Frida script."""

    def __init__(
        self,
        name: str,
        source: str,
        description: Optional[str] = None,
        platform: Optional[str] = None,
    ):
        """
        Initialize Frida script.

        Args:
            name: Script name
            source: JavaScript source code
            description: Optional description of the script
            platform: Target platform (e.g., 'android', 'ios', 'windows')
        """
        self.name = name
        self.source = source
        self.description = description or ""
        self.platform = platform

    @classmethod
    def from_file(cls, file_path: str) -> "FridaScript":
        """
        Create a script from a file.

        Args:
            file_path: Path to the script file

        Returns:
            FridaScript object
        """
        with open(file_path, encoding="utf-8") as f:
            source = f.read()

        # Extract name from file name
        name = os.path.splitext(os.path.basename(file_path))[0]

        # Extract description and platform from comments
        description = ""
        platform = None

        # Parse metadata from comments
        desc_match = re.search(r"\/\*\*\s*\n\s*\*\s*([^\n]+)", source)
        if desc_match:
            description = desc_match.group(1).strip()

        platform_match = re.search(r"@platform\s+(\w+)", source)
        if platform_match:
            platform = platform_match.group(1).strip()

        return cls(name, source, description, platform)


class FridaMessage:
    """Class representing a message from a Frida script."""

    def __init__(
        self,
        message_type: str,
        payload: Any,
        timestamp: Optional[float] = None,
        session_id: Optional[str] = None,
    ):
        """
        Initialize Frida message.

        Args:
            message_type: Type of message ('send', 'error', etc.)
            payload: Message payload
            timestamp: Optional timestamp
            session_id: Optional session ID
        """
        self.message_type = message_type
        self.payload = payload
        self.timestamp = timestamp or time.time()
        self.session_id = session_id

    def to_dict(self) -> Dict[str, Any]:
        """Convert message to dictionary."""
        return {
            "type": self.message_type,
            "payload": self.payload,
            "timestamp": self.timestamp,
            "session_id": self.session_id,
        }

    @classmethod
    def from_dict(cls, message_dict: Dict[str, Any]) -> "FridaMessage":
        """Create message from dictionary."""
        return cls(
            message_type=message_dict.get("type", "unknown"),
            payload=message_dict.get("payload"),
            timestamp=message_dict.get("timestamp"),
            session_id=message_dict.get("session_id"),
        )


class FridaSession:
    """Class representing a Frida instrumentation session."""

    def __init__(self, config: FridaConfig) -> None:
        """
        Initialize Frida session.

        Args:
            config: Frida configuration
        """
        self.config = config
        self.device = None
        self.session = None
        self.process = None
        self.pid = None
        self.scripts = {}
        self.messages = []
        self.is_running = False
        self.message_callbacks = []
        self._frida = None  # Will hold the frida module

    async def initialize(self) -> bool:
        """
        Initialize Frida session by loading the frida module.

        Returns:
            True if initialization was successful, False otherwise
        """
        try:
            # Use unified stnel (certus) entry — never raw frida
            from src.infrastructure.frida.stnel_global import get_frida_module

            frida = get_frida_module()
            if frida is None:
                logger.error("stnel (certus) not available")
                logger.error(
                    "Please install: pip install -e /path/to/frida/subprojects/stnel-python/"
                )
                return False
            self._frida = frida
            return True
        except Exception as e:
            logger.error(f"Error initializing Frida: {e}")
            return False

    async def get_device(self) -> Any:
        """
        Get the target device.

        Returns:
            Frida device object
        """
        if not self._frida:
            if not await self.initialize():
                raise RuntimeError("Failed to initialize Frida")

        try:
            # Get device based on configuration
            if self.config.device_type == "usb":
                if self.config.device_id:
                    # Get specific USB device
                    device = self._frida.get_device(self.config.device_id)
                else:
                    # Get first USB device
                    device = self._frida.get_usb_device()
            elif self.config.device_type == "remote":
                # Connect to remote device
                host = self.config.device_id or "127.0.0.1"
                device = self._frida.get_remote_device(host)
            else:
                # Use local device
                device = self._frida.get_local_device()

            self.device = device
            return device
        except Exception as e:
            logger.error(f"Error getting Frida device: {e}")
            raise

    async def enumerate_devices(self) -> List[Dict[str, str]]:
        """
        Enumerate available Frida devices.

        Returns:
            List of device information dictionaries
        """
        if not self._frida:
            if not await self.initialize():
                raise RuntimeError("Failed to initialize Frida")

        try:
            devices = self._frida.enumerate_devices()
            return [
                {
                    "id": device.id,
                    "name": device.name,
                    "type": device.type,
                    "os": getattr(device, "os", "unknown"),
                }
                for device in devices
            ]
        except Exception as e:
            logger.error(f"Error enumerating Frida devices: {e}")
            return []

    async def enumerate_processes(self) -> List[Dict[str, Any]]:
        """
        Enumerate processes on the target device.

        Returns:
            List of process information dictionaries
        """
        try:
            # Get device
            device = self.device or await self.get_device()

            # Enumerate processes
            processes = device.enumerate_processes()

            return [
                {
                    "pid": process.pid,
                    "name": process.name,
                    "parameters": getattr(process, "parameters", []),
                }
                for process in processes
            ]
        except Exception as e:
            logger.error(f"Error enumerating processes: {e}")
            return []

    async def attach(self, target: Union[str, int]) -> bool:
        """
        Attach to a running process.

        Args:
            target: Process name or PID to attach to

        Returns:
            True if attachment was successful, False otherwise
        """
        if self.is_running:
            logger.warning("Session already running")
            return False

        try:
            # Get device
            device = self.device or await self.get_device()

            # Attach to process
            if isinstance(target, int) or (isinstance(target, str) and target.isdigit()):
                # Attach by PID
                pid = int(target)
                self.process = device.attach(pid)
                self.pid = pid
            else:
                # Attach by name
                self.process = device.attach(target)
                self.pid = self.process.pid

            self.session = self.process
            self.is_running = True

            logger.info(f"Attached to process {target} (PID: {self.pid})")
            return True
        except Exception as e:
            logger.error(f"Error attaching to process {target}: {e}")
            return False

    async def spawn(self, target: str, args: Optional[List[str]] = None) -> bool:
        """
        Spawn a new process and attach to it.

        Args:
            target: Program to spawn
            args: Command line arguments

        Returns:
            True if spawn was successful, False otherwise
        """
        if self.is_running:
            logger.warning("Session already running")
            return False

        try:
            # Get device
            device = self.device or await self.get_device()

            # Spawn process
            self.pid = device.spawn([target] + (args or []))

            # Attach to the spawned process
            self.process = device.attach(self.pid)
            self.session = self.process
            self.is_running = True

            logger.info(f"Spawned and attached to process {target} (PID: {self.pid})")
            return True
        except Exception as e:
            logger.error(f"Error spawning process {target}: {e}")
            return False

    async def resume(self) -> bool:
        """
        Resume a spawned process.

        Returns:
            True if resume was successful, False otherwise
        """
        if not self.is_running or not self.device or not self.pid:
            logger.error("No active session to resume")
            return False

        try:
            # Resume the process
            self.device.resume(self.pid)
            logger.info(f"Resumed process (PID: {self.pid})")
            return True
        except Exception as e:
            logger.error(f"Error resuming process: {e}")
            return False

    def _on_message(self, message: Dict[str, Any], data: Any) -> None:
        """
        Handle message from a Frida script.

        Args:
            message: Message dictionary
            data: Additional data
        """
        try:
            message_type = message.get("type", "unknown")
            payload = message.get("payload")

            # Create Frida message
            frida_message = FridaMessage(message_type, payload)
            self.messages.append(frida_message)

            # Add data if available
            if data:
                frida_message.payload = {"message": frida_message.payload, "data": data}

            # Call message callbacks
            for callback in self.message_callbacks:
                try:
                    callback(frida_message)
                except Exception as e:
                    logger.error(f"Error in message callback: {e}")
        except Exception as e:
            logger.error(f"Error handling Frida message: {e}")

    async def load_script(self, script: FridaScript) -> bool:
        """
        Load a Frida script into the session.

        Args:
            script: Frida script to load

        Returns:
            True if script was loaded successfully, False otherwise
        """
        if not self.is_running or not self.session:
            logger.error("No active session to load script")
            return False

        try:
            # Create script
            script_obj = self.session.create_script(script.source)

            # Set message handler
            script_obj.on("message", self._on_message)

            # Load script
            script_obj.load()

            # Store script
            self.scripts[script.name] = script_obj

            logger.info(f"Loaded script {script.name}")
            return True
        except Exception as e:
            logger.error(f"Error loading script {script.name}: {e}")
            return False

    async def load_script_from_file(self, file_path: str) -> bool:
        """
        Load a Frida script from a file.

        Args:
            file_path: Path to the script file

        Returns:
            True if script was loaded successfully, False otherwise
        """
        try:
            # Create script from file
            script = FridaScript.from_file(file_path)

            # Load script
            return await self.load_script(script)
        except Exception as e:
            logger.error(f"Error loading script from file {file_path}: {e}")
            return False

    async def load_scripts_from_directory(self, directory: Optional[str] = None) -> Dict[str, bool]:
        """
        Load all Frida scripts from a directory.

        Args:
            directory: Directory containing scripts, or config.scripts_dir if None

        Returns:
            Dictionary mapping script names to load status
        """
        # Get scripts directory
        scripts_dir = directory or self.config.scripts_dir
        if not scripts_dir or not os.path.exists(scripts_dir):
            logger.error(f"Scripts directory not found: {scripts_dir}")
            return {}

        results = {}

        # Load each JavaScript file
        for file_name in os.listdir(scripts_dir):
            if file_name.endswith(".js"):
                file_path = os.path.join(scripts_dir, file_name)
                script_name = os.path.splitext(file_name)[0]
                results[script_name] = await self.load_script_from_file(file_path)

        return results

    async def unload_script(self, script_name: str) -> bool:
        """
        Unload a Frida script.

        Args:
            script_name: Name of the script to unload

        Returns:
            True if script was unloaded successfully, False otherwise
        """
        if script_name not in self.scripts:
            logger.error(f"Script not found: {script_name}")
            return False

        try:
            # Unload script
            self.scripts[script_name].unload()

            # Remove from scripts
            del self.scripts[script_name]

            logger.info(f"Unloaded script {script_name}")
            return True
        except Exception as e:
            logger.error(f"Error unloading script {script_name}: {e}")
            return False

    async def call_script_function(self, script_name: str, function_name: str, *args: Any) -> Any:
        """
        Call a function in a Frida script.

        Args:
            script_name: Name of the script
            function_name: Name of the function to call
            *args: Arguments to pass to the function

        Returns:
            Result of the function call
        """
        if script_name not in self.scripts:
            logger.error(f"Script not found: {script_name}")
            return None

        try:
            # Call function
            return await self.scripts[script_name].exports.call(function_name, *args)
        except Exception as e:
            logger.error(f"Error calling function {function_name} in script {script_name}: {e}")
            return None

    async def post_message(self, script_name: str, message: Any) -> bool:
        """
        Post a message to a Frida script.

        Args:
            script_name: Name of the script
            message: Message to post

        Returns:
            True if message was posted successfully, False otherwise
        """
        if script_name not in self.scripts:
            logger.error(f"Script not found: {script_name}")
            return False

        try:
            # Post message
            self.scripts[script_name].post(message)
            return True
        except Exception as e:
            logger.error(f"Error posting message to script {script_name}: {e}")
            return False

    async def get_script_exports(self, script_name: str) -> List[str]:
        """
        Get the exports of a Frida script.

        Args:
            script_name: Name of the script

        Returns:
            List of exported function names
        """
        if script_name not in self.scripts:
            logger.error(f"Script not found: {script_name}")
            return []

        try:
            # Get exports
            return self.scripts[script_name].exports.list()
        except Exception as e:
            logger.error(f"Error getting exports from script {script_name}: {e}")
            return []

    def add_message_callback(self, callback: Callable[[FridaMessage], None]) -> None:
        """
        Add a callback for script messages.

        Args:
            callback: Function to call when a message is received
        """
        self.message_callbacks.append(callback)

    def remove_message_callback(self, callback: Callable[[FridaMessage], None]) -> bool:
        """
        Remove a message callback.

        Args:
            callback: Callback to remove

        Returns:
            True if callback was removed, False otherwise
        """
        if callback in self.message_callbacks:
            self.message_callbacks.remove(callback)
            return True
        return False

    async def get_messages(self, clear: bool = False) -> List[FridaMessage]:
        """
        Get all received messages.

        Args:
            clear: Whether to clear the message buffer

        Returns:
            List of messages
        """
        messages = list(self.messages)
        if clear:
            self.messages = []
        return messages

    async def detach(self) -> bool:
        """
        Detach from the process.

        Returns:
            True if detachment was successful, False otherwise
        """
        if not self.is_running:
            logger.warning("No active session to detach")
            return False

        try:
            # Unload all scripts
            for script_name in list(self.scripts.keys()):
                await self.unload_script(script_name)

            # Detach from process
            self.session.detach()

            # Reset state
            self.session = None
            self.process = None
            self.is_running = False

            logger.info(f"Detached from process (PID: {self.pid})")
            return True
        except Exception as e:
            logger.error(f"Error detaching from process: {e}")
            return False

    async def close(self) -> bool:
        """
        Close the session and clean up resources.

        Returns:
            True if close was successful, False otherwise
        """
        try:
            # Detach if running
            if self.is_running:
                await self.detach()

            # Clear messages
            self.messages = []

            # Clear callbacks
            self.message_callbacks = []

            # Reset device
            self.device = None

            return True
        except Exception as e:
            logger.error(f"Error closing Frida session: {e}")
            return False


class FridaManager:
    """Manager for multiple Frida sessions."""

    def __init__(self) -> None:
        """Initialize Frida manager."""
        self.sessions = {}
        self.scripts = {}

    async def create_session(self, config: FridaConfig, session_id: Optional[str] = None) -> str:
        """
        Create a new Frida session.

        Args:
            config: Frida configuration
            session_id: Optional session ID, will be auto-generated if not provided

        Returns:
            Session ID
        """
        if session_id is None:
            session_id = f"session_{len(self.sessions) + 1}_{int(time.time())}"

        if session_id in self.sessions:
            raise ValueError(f"Session with ID {session_id} already exists")

        session = FridaSession(config)
        if not await session.initialize():
            raise RuntimeError("Failed to initialize Frida session")

        self.sessions[session_id] = session

        return session_id

    def get_session(self, session_id: str) -> FridaSession:
        """
        Get a Frida session.

        Args:
            session_id: Session ID

        Returns:
            Frida session
        """
        if session_id not in self.sessions:
            raise ValueError(f"No session with ID {session_id}")

        return self.sessions[session_id]

    async def delete_session(self, session_id: str) -> bool:
        """
        Delete a Frida session.

        Args:
            session_id: Session ID

        Returns:
            True if session was deleted, False otherwise
        """
        if session_id not in self.sessions:
            logger.warning(f"No session with ID {session_id}")
            return False

        session = self.sessions[session_id]

        # Close session
        await session.close()

        # Remove from sessions
        del self.sessions[session_id]

        return True

    async def load_script(self, script: FridaScript) -> str:
        """
        Load a Frida script.

        Args:
            script: Frida script to load

        Returns:
            Script ID
        """
        script_id = f"{script.name}_{int(time.time())}"

        if script_id in self.scripts:
            raise ValueError(f"Script with ID {script_id} already exists")

        self.scripts[script_id] = script

        return script_id

    async def load_script_from_file(self, file_path: str) -> str:
        """
        Load a Frida script from a file.

        Args:
            file_path: Path to the script file

        Returns:
            Script ID
        """
        script = FridaScript.from_file(file_path)

        return await self.load_script(script)

    def get_script(self, script_id: str) -> FridaScript:
        """
        Get a Frida script.

        Args:
            script_id: Script ID

        Returns:
            Frida script
        """
        if script_id not in self.scripts:
            raise ValueError(f"No script with ID {script_id}")

        return self.scripts[script_id]

    async def load_script_to_session(self, session_id: str, script_id: str) -> bool:
        """
        Load a script into a session.

        Args:
            session_id: Session ID
            script_id: Script ID

        Returns:
            True if script was loaded successfully, False otherwise
        """
        session = self.get_session(session_id)
        script = self.get_script(script_id)

        return await session.load_script(script)

    async def enumerate_devices(self) -> List[Dict[str, str]]:
        """
        Enumerate available Frida devices.

        Returns:
            List of device information dictionaries
        """
        # Create a temporary session
        config = FridaConfig()
        session = FridaSession(config)

        if not await session.initialize():
            logger.error("Failed to initialize Frida session")
            return []

        devices = await session.enumerate_devices()

        # Clean up
        await session.close()

        return devices

    async def attach_and_trace(
        self,
        target: Union[str, int],
        script_path: str,
        device_type: str = "local",
        device_id: Optional[str] = None,
        duration: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Attach to a process, load a script, and collect messages.

        Args:
            target: Process name or PID to attach to
            script_path: Path to the script file
            device_type: Type of device to target
            device_id: Optional device ID
            duration: Optional duration to trace (in seconds)

        Returns:
            Dictionary with trace results
        """
        # Create configuration
        config = FridaConfig(device_type=device_type, device_id=device_id)

        # Create session
        session_id = await self.create_session(config)
        session = self.get_session(session_id)

        try:
            # Attach to process
            if not await session.attach(target):
                raise RuntimeError(f"Failed to attach to process {target}")

            # Load script
            if not await session.load_script_from_file(script_path):
                raise RuntimeError(f"Failed to load script {script_path}")

            # Collect messages
            if duration is not None:
                # Collect for specified duration
                await asyncio.sleep(duration)
            else:
                # Return immediately
                pass

            # Get messages
            messages = await session.get_messages()

            return {
                "session_id": session_id,
                "target": target,
                "script_path": script_path,
                "device_type": device_type,
                "device_id": device_id,
                "message_count": len(messages),
                "messages": [message.to_dict() for message in messages],
            }
        finally:
            # Clean up
            await self.delete_session(session_id)

    async def spawn_and_trace(
        self,
        target: str,
        script_path: str,
        args: Optional[List[str]] = None,
        device_type: str = "local",
        device_id: Optional[str] = None,
        duration: Optional[float] = None,
    ) -> Dict[str, Any]:
        """
        Spawn a process, load a script, and collect messages.

        Args:
            target: Program to spawn
            script_path: Path to the script file
            args: Command line arguments
            device_type: Type of device to target
            device_id: Optional device ID
            duration: Optional duration to trace (in seconds)

        Returns:
            Dictionary with trace results
        """
        # Create configuration
        config = FridaConfig(device_type=device_type, device_id=device_id, spawn=True)

        # Create session
        session_id = await self.create_session(config)
        session = self.get_session(session_id)

        try:
            # Spawn process
            if not await session.spawn(target, args):
                raise RuntimeError(f"Failed to spawn process {target}")

            # Load script
            if not await session.load_script_from_file(script_path):
                raise RuntimeError(f"Failed to load script {script_path}")

            # Resume process
            if not await session.resume():
                raise RuntimeError("Failed to resume process")

            # Collect messages
            if duration is not None:
                # Collect for specified duration
                await asyncio.sleep(duration)
            else:
                # Wait for a default duration
                await asyncio.sleep(5)

            # Get messages
            messages = await session.get_messages()

            return {
                "session_id": session_id,
                "target": target,
                "args": args,
                "script_path": script_path,
                "device_type": device_type,
                "device_id": device_id,
                "message_count": len(messages),
                "messages": [message.to_dict() for message in messages],
            }
        finally:
            # Clean up
            await self.delete_session(session_id)

    async def close(self) -> None:
        """
        Close all sessions and clean up resources.
        """
        for session_id in list(self.sessions.keys()):
            await self.delete_session(session_id)

        # Clear scripts
        self.scripts = {}


# Example usage
async def main() -> None:
    """Example usage of Frida integration."""
    # Create Frida manager
    manager = FridaManager()

    try:
        # Enumerate devices
        devices = await manager.enumerate_devices()
        print(f"Available devices: {devices}")

        # Create a session
        config = FridaConfig(device_type="local")
        session_id = await manager.create_session(config)
        session = manager.get_session(session_id)

        # Enumerate processes
        processes = await session.enumerate_processes()
        print(f"Processes: {processes[:5]}")  # Show first 5 processes

        # Create a simple script
        script = FridaScript(
            name="test_script",
            source="""
            console.log("Script loaded");

            // Log function calls
            Interceptor.attach(Module.getExportByName(null, "open"), {
                onEnter: function(args) {
                    var path = args[0].readUtf8String();
                    send({type: "open", path: path});
                }
            });

            // Export a function
            rpc.exports.hello = function(name) {
                return "Hello, " + name + "!";
            };
            """,
        )

        # Load script into manager
        script_id = await manager.load_script(script)

        # Choose a process to attach to (example: notepad.exe on Windows)
        target_process = "notepad.exe"

        # Attach to process
        if await session.attach(target_process):
            print(f"Attached to {target_process}")

            # Load script into session
            if await manager.load_script_to_session(session_id, script_id):
                print(f"Loaded script {script_id} into session {session_id}")

                # Wait for messages
                print("Waiting for messages...")
                await asyncio.sleep(10)

                # Get messages
                messages = await session.get_messages()
                print(f"Received {len(messages)} messages:")
                for message in messages:
                    print(f"  {message.to_dict()}")

                # Call exported function
                result = await session.call_script_function("test_script", "hello", "Frida")
                print(f"Result from hello function: {result}")

            # Detach from process
            await session.detach()
            print(f"Detached from {target_process}")

        # Clean up
        await manager.delete_session(session_id)

    finally:
        # Close manager
        await manager.close()


if __name__ == "__main__":
    asyncio.run(main())
