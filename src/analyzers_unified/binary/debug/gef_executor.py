#!/usr/bin/env python3

"""
GEF Executor Module for Rever-APK

This module implements integration with GEF (GDB Enhanced Features) for
advanced binary analysis within the Rever-APK framework. GEF extends GDB
with enhanced features for exploit development and reverse engineering.
"""

import asyncio
import json
import logging
import os
import re
import subprocess
import tempfile
from collections.abc import Callable
from typing import Any, Dict, List, Optional, Tuple, Union

# Import from the gdb integration architecture
from .gdb_integration_architecture import DebuggerConfig, GDBSession


logger = logging.getLogger(__name__)


class GEFCommand:
    """GEF command descriptors"""

    # Memory analysis commands
    HEAP_CHUNKS = "heap chunks"
    HEAP_BINS = "heap bins"
    SEARCH_PATTERN = "search-pattern"
    VMMAP = "vmmap"
    XD = "xd"
    XW = "xw"
    XQ = "xq"

    # Code analysis commands
    DISASSEMBLE = "disassemble"
    CONTEXT = "context"
    ENTRY_BREAK = "entry-break"
    FUNCTIONS = "functions"
    CURRENT_INSTRUCTION = "current-instruction"
    CAPSTONE_DISASSEMBLE = "capstone-disassemble"

    # Exploit development commands
    CHECKSEC = "checksec"
    ROPPER = "ropper"
    SHELLCODE = "shellcode"
    PATTERN_CREATE = "pattern create"
    PATTERN_SEARCH = "pattern search"

    # Process commands
    THREADS = "threads"
    TRACE_RUN = "trace-run"
    XFILES = "xfiles"
    PS = "ps"


class GEFExecutor(GDBSession):
    """GDB with GEF extension executor for binary analysis"""

    def __init__(self, config: Optional[DebuggerConfig] = None) -> None:
        """
        Initialize GEF executor.

        Args:
            config: Optional debugger configuration
        """
        # Create GEF-specific configuration
        if config is None:
            config = DebuggerConfig(
                gdb_path="gdb",
                use_gef=True,
                init_commands=["set pagination off", "set disassembly-flavor intel"],
            )

        super().__init__(config)
        self.available_commands = []
        self.binary_info = {}

    async def start(self, binary_path: str = None, pid: int = None) -> bool:
        """
        Start GDB with GEF extension.

        Args:
            binary_path: Path to the binary to debug
            pid: Process ID to attach to

        Returns:
            True if session started successfully, False otherwise
        """
        result = await super().start(binary_path, pid)

        if result:
            # Verify GEF is working
            await self._verify_gef()

            # Get available commands
            await self._get_available_commands()

            # Get binary info
            if binary_path:
                await self._get_binary_info()

        return result

    async def _verify_gef(self) -> bool:
        """
        Verify GEF is properly loaded.

        Returns:
            True if GEF is working, False otherwise
        """
        try:
            result = await self.send_command("gef help")

            if "GEF for GDB" in result:
                logger.info("GEF extension verified and working")
                return True
            logger.error("GEF extension not properly loaded")
            return False
        except Exception as e:
            logger.error(f"Error verifying GEF: {e}")
            return False

    async def _get_available_commands(self) -> List[str]:
        """
        Get available GEF commands.

        Returns:
            List of available GEF commands
        """
        try:
            result = await self.send_command("gef help")

            # Parse the output to extract command names
            # This is a simple example; in practice, you'd use regex to extract commands
            commands = []
            if "Commands available" in result:
                for line in result.split("\n"):
                    if line.strip().startswith("gef "):
                        cmd = line.strip().split()[1]
                        commands.append(cmd)

            self.available_commands = commands
            return commands
        except Exception as e:
            logger.error(f"Error getting GEF commands: {e}")
            return []

    async def _get_binary_info(self) -> Dict[str, Any]:
        """
        Get basic binary information using GEF.

        Returns:
            Dictionary with binary information
        """
        try:
            # Get checksec information
            checksec_result = await self.send_command("checksec")

            # Extract security features from checksec output
            security_features = {}
            if "RELRO" in checksec_result:
                # Extract RELRO status
                relro_match = re.search(r"RELRO\s*:\s*(\w+)", checksec_result)
                if relro_match:
                    security_features["RELRO"] = relro_match.group(1)

            # Get entry point information
            entry_point_result = await self.send_command("info file")

            # Extract entry point from output
            entry_point = None
            if "Entry point" in entry_point_result:
                entry_match = re.search(r"Entry point:\s*(0x[0-9a-fA-F]+)", entry_point_result)
                if entry_match:
                    entry_point = entry_match.group(1)

            # Compile binary info
            self.binary_info = {
                "security_features": security_features,
                "entry_point": entry_point,
                # Additional fields would be populated in a real implementation
            }

            return self.binary_info
        except Exception as e:
            logger.error(f"Error getting binary info: {e}")
            return {}

    async def analyze_memory_protections(self) -> Dict[str, Any]:
        """
        Analyze memory protections of the binary.

        Returns:
            Dictionary with memory protection analysis
        """
        try:
            # Get memory mappings
            vmmap_result = await self.send_command("vmmap")

            # Parse vmmap output to extract memory regions
            memory_regions = []
            executable_regions = []
            writable_regions = []
            writable_executable_regions = []

            # Simple parsing example - would need proper regex in real implementation
            for line in vmmap_result.split("\n"):
                if line.strip() and not line.startswith("Start") and not line.startswith("-"):
                    parts = [p for p in line.split() if p]
                    if len(parts) >= 3:
                        start = parts[0]
                        end = parts[1]
                        perms = parts[2]

                        region = {
                            "start": start,
                            "end": end,
                            "permissions": perms,
                            "name": parts[-1] if len(parts) > 3 else "unknown",
                        }
                        memory_regions.append(region)

                        if "x" in perms:
                            executable_regions.append(region)
                        if "w" in perms:
                            writable_regions.append(region)
                        if "w" in perms and "x" in perms:
                            writable_executable_regions.append(region)

            return {
                "memory_regions": memory_regions,
                "executable_regions": executable_regions,
                "writable_regions": writable_regions,
                "writable_executable_regions": writable_executable_regions,
                "w^x_violations": len(writable_executable_regions),
            }
        except Exception as e:
            logger.error(f"Error analyzing memory protections: {e}")
            return {}

    async def find_string_references(self, pattern: str) -> List[Dict[str, Any]]:
        """
        Find references to a string pattern in memory.

        Args:
            pattern: String pattern to search for

        Returns:
            List of matches with their addresses
        """
        try:
            # Use GEF's search-pattern command
            cmd = f"search-pattern {pattern}"
            result = await self.send_command(cmd)

            # Parse results
            matches = []
            for line in result.split("\n"):
                if "Found" in line and "at" in line:
                    # Extract address using regex
                    addr_match = re.search(r"at\s+(0x[0-9a-fA-F]+)", line)
                    if addr_match:
                        addr = addr_match.group(1)
                        matches.append({"address": addr, "pattern": pattern})

            return matches
        except Exception as e:
            logger.error(f"Error finding string references: {e}")
            return []

    async def analyze_function(self, function_name: str) -> Dict[str, Any]:
        """
        Analyze a specific function.

        Args:
            function_name: Name of the function to analyze

        Returns:
            Dictionary with function analysis
        """
        try:
            # Get function information
            info_cmd = f"info functions {function_name}"
            info_result = await self.send_command(info_cmd)

            # Disassemble the function
            disassemble_cmd = f"disassemble {function_name}"
            disassemble_result = await self.send_command(disassemble_cmd)

            # Parse disassembly to extract instructions
            instructions = []
            for line in disassemble_result.split("\n"):
                if line.strip() and ":" in line:
                    # Simple parsing, would need better regex in real implementation
                    match = re.search(r"(0x[0-9a-fA-F]+)\s*<[^>]*>:\s*(.*)", line)
                    if match:
                        addr = match.group(1)
                        instr = match.group(2).strip()
                        instructions.append({"address": addr, "instruction": instr})

            # Identify function features
            calls = []
            jumps = []
            string_refs = []

            for instr in instructions:
                if "call" in instr["instruction"]:
                    calls.append(instr)
                elif "j" in instr["instruction"].split()[0]:  # jmp, je, jne, etc.
                    jumps.append(instr)
                elif (
                    "str" in instr["instruction"]
                    or "mov" in instr["instruction"]
                    and "$0x" in instr["instruction"]
                ):
                    string_refs.append(instr)

            return {
                "name": function_name,
                "instructions": instructions,
                "instruction_count": len(instructions),
                "calls": calls,
                "jumps": jumps,
                "string_references": string_refs,
                "complexity_score": len(jumps) * 2 + len(calls),  # Simple complexity metric
            }
        except Exception as e:
            logger.error(f"Error analyzing function: {e}")
            return {}

    async def check_security_features(self) -> Dict[str, Any]:
        """
        Check security features of the binary using GEF's checksec.

        Returns:
            Dictionary with security features
        """
        try:
            # Run checksec
            checksec_result = await self.send_command("checksec")

            # Parse checksec output
            features = {}

            # Extract RELRO status
            relro_match = re.search(r"RELRO\s*:\s*(\w+)", checksec_result)
            if relro_match:
                features["RELRO"] = relro_match.group(1)

            # Extract canary status
            canary_match = re.search(r"Canary\s*:\s*(\w+)", checksec_result)
            if canary_match:
                features["Canary"] = canary_match.group(1)

            # Extract NX status
            nx_match = re.search(r"NX\s*:\s*(\w+)", checksec_result)
            if nx_match:
                features["NX"] = nx_match.group(1)

            # Extract PIE status
            pie_match = re.search(r"PIE\s*:\s*(\w+)", checksec_result)
            if pie_match:
                features["PIE"] = pie_match.group(1)

            # Extract FORTIFY status
            fortify_match = re.search(r"FORTIFY\s*:\s*(\w+)", checksec_result)
            if fortify_match:
                features["FORTIFY"] = fortify_match.group(1)

            # Assess security level based on features
            security_level = "high"
            if features.get("RELRO") != "Full" or features.get("Canary") != "Found":
                security_level = "medium"
            if features.get("NX") != "Enabled" or features.get("PIE") != "Enabled":
                security_level = "low"

            return {"features": features, "security_level": security_level}
        except Exception as e:
            logger.error(f"Error checking security features: {e}")
            return {}

    async def analyze_heap(self) -> Dict[str, Any]:
        """
        Analyze heap structures using GEF.

        Returns:
            Dictionary with heap analysis results
        """
        try:
            # Get heap chunks
            chunks_result = await self.send_command("heap chunks")

            # Get heap bins
            bins_result = await self.send_command("heap bins")

            # Parse results to extract heap structures
            # This would need proper regex parsing in real implementation

            return {
                "chunks_info": chunks_result,
                "bins_info": bins_result,
                # Additional parsed information would be included here
            }
        except Exception as e:
            logger.error(f"Error analyzing heap: {e}")
            return {}

    async def trace_execution(
        self, start_addr: str, num_instructions: int = 100
    ) -> List[Dict[str, Any]]:
        """
        Trace execution from a specific address.

        Args:
            start_addr: Starting address for tracing
            num_instructions: Maximum number of instructions to trace

        Returns:
            List of executed instructions
        """
        try:
            # Set breakpoint at start address
            bp_cmd = f"break *{start_addr}"
            await self.send_command(bp_cmd)

            # Run to breakpoint
            await self.send_command("run")

            # Trace instructions
            trace = []
            for i in range(num_instructions):
                # Get current instruction
                context_result = await self.send_command("context code 1")

                # Extract current instruction
                # This is a simple approach, would need better parsing in real implementation
                instr = None
                addr = None
                for line in context_result.split("\n"):
                    if "=>" in line:
                        match = re.search(r"=>\s*(0x[0-9a-fA-F]+).*?:\s*(.*)", line)
                        if match:
                            addr = match.group(1)
                            instr = match.group(2).strip()

                if addr and instr:
                    trace.append({"step": i, "address": addr, "instruction": instr})

                # Step to next instruction
                await self.send_command("stepi")

                # Check if instruction is a return
                if instr and instr.startswith("ret"):
                    break

            return trace
        except Exception as e:
            logger.error(f"Error tracing execution: {e}")
            return []

    async def detect_anti_debug(self) -> Dict[str, Any]:
        """
        Detect anti-debugging techniques.

        Returns:
            Dictionary with detected anti-debugging techniques
        """
        try:
            # Search for known anti-debugging function calls
            anti_debug_funcs = [
                "ptrace",
                "isDebuggerPresent",
                "checkDebuggerPresent",
                "OutputDebugString",
                "NtQueryInformationProcess",
            ]

            results = {}
            for func in anti_debug_funcs:
                cmd = f"functions {func}"
                result = await self.send_command(cmd)
                if func.lower() in result.lower():
                    results[func] = True
                else:
                    results[func] = False

            # Search for other anti-debugging patterns
            patterns = [
                "0xCC",
                "0xCD03",
                "sidt",
                "sgdt",  # Debugger detection instructions
                "BeingDebugged",
                "NtGlobalFlag",  # Debugger detection fields
            ]

            for pattern in patterns:
                cmd = f"search-pattern {pattern}"
                result = await self.send_command(cmd)
                if "Found" in result:
                    results[pattern] = True
                else:
                    results[pattern] = False

            # Assess anti-debugging level
            detected_count = sum(1 for v in results.values() if v)
            if detected_count > 3:
                level = "high"
            elif detected_count > 0:
                level = "medium"
            else:
                level = "low"

            return {"detected_techniques": results, "anti_debug_level": level}
        except Exception as e:
            logger.error(f"Error detecting anti-debug: {e}")
            return {}


async def main() -> None:
    """Example usage of GEF executor"""
    binary_path = "/path/to/binary"

    # Create GEF executor
    executor = GEFExecutor()

    try:
        # Start GEF session
        success = await executor.start(binary_path)

        if success:
            print("GEF session started successfully")

            # Check security features
            security = await executor.check_security_features()
            print(f"Security features: {security}")

            # Analyze memory protections
            memory = await executor.analyze_memory_protections()
            print(f"Memory protections: {memory}")

            # Analyze a function
            function_analysis = await executor.analyze_function("main")
            print(f"Function analysis: {function_analysis}")
    finally:
        # Stop GEF session
        await executor.stop()


if __name__ == "__main__":
    asyncio.run(main())
