#!/usr/bin/env python3

"""
Pwndbg Executor Module for Rever-APK

This module implements integration with Pwndbg for advanced binary debugging
and analysis within the Rever-APK framework. Pwndbg is a GDB plugin that
makes debugging with GDB significantly easier and more powerful.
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


class PwndbgCommand:
    """Pwndbg command descriptors"""

    # Core commands
    CONTEXT = "context"
    CONFIG = "config"
    NEARPC = "nearpc"
    TELESCOPE = "telescope"
    HEXDUMP = "hexdump"
    PDISASS = "pdisass"
    PROCINFO = "procinfo"

    # Memory commands
    VMMAP = "vmmap"
    XINFO = "xinfo"
    SEARCH = "search"
    MEMORY = "memory"
    PROBELEAK = "probeleak"

    # Runtime commands
    NEXTCALL = "nextcall"
    NEXTJUMP = "nextjump"
    STEPUNTIL = "stepuntil"
    BREAKS = "breaks"

    # Analysis commands
    CHECKSEC = "checksec"
    ELF = "elf"
    PEDA = "peda"

    # Heap commands
    HEAP = "heap"
    HEAPINFO = "heapinfo"
    HEAPCHUNKS = "heapchunks"
    ARENA = "arena"

    # Stack commands
    STACK = "stack"
    RETADDR = "retaddr"
    CANARY = "canary"

    # Exploit Development
    SHELLCODE = "shellcode"
    CYCLIC = "cyclic"
    ROP = "rop"


class PwndbgExecutor(GDBSession):
    """GDB with Pwndbg extension executor for binary analysis"""

    def __init__(self, config: Optional[DebuggerConfig] = None) -> None:
        """
        Initialize Pwndbg executor.

        Args:
            config: Optional debugger configuration
        """
        # Create Pwndbg-specific configuration
        if config is None:
            config = DebuggerConfig(
                gdb_path="gdb",
                use_pwndbg=True,
                init_commands=[
                    "set pagination off",
                    "set disassembly-flavor intel",
                    "set context-code-lines 10",
                ],
            )

        super().__init__(config)
        self.available_commands = []
        self.binary_info = {}

    async def start(self, binary_path: str = None, pid: int = None) -> bool:
        """
        Start GDB with Pwndbg extension.

        Args:
            binary_path: Path to the binary to debug
            pid: Process ID to attach to

        Returns:
            True if session started successfully, False otherwise
        """
        result = await super().start(binary_path, pid)

        if result:
            # Verify Pwndbg is working
            await self._verify_pwndbg()

            # Get available commands
            await self._get_available_commands()

            # Get binary info
            if binary_path:
                await self._get_binary_info()

        return result

    async def _verify_pwndbg(self) -> bool:
        """
        Verify Pwndbg is properly loaded.

        Returns:
            True if Pwndbg is working, False otherwise
        """
        try:
            result = await self.send_command("pwndbg")

            if "loaded successfully" in result or "pwndbg" in result.lower():
                logger.info("Pwndbg extension verified and working")
                return True
            logger.error("Pwndbg extension not properly loaded")
            return False
        except Exception as e:
            logger.error(f"Error verifying Pwndbg: {e}")
            return False

    async def _get_available_commands(self) -> List[str]:
        """
        Get available Pwndbg commands.

        Returns:
            List of available Pwndbg commands
        """
        try:
            result = await self.send_command("help all")

            # Parse the output to extract command names
            commands = []
            for line in result.split("\n"):
                # This is a simplified parsing approach
                if line.strip() and not line.startswith("Command") and not line.startswith("--"):
                    parts = line.strip().split()
                    if parts:
                        cmd = parts[0]
                        if cmd in dir(PwndbgCommand):
                            commands.append(cmd)

            self.available_commands = commands
            return commands
        except Exception as e:
            logger.error(f"Error getting Pwndbg commands: {e}")
            return []

    async def _get_binary_info(self) -> Dict[str, Any]:
        """
        Get basic binary information using Pwndbg.

        Returns:
            Dictionary with binary information
        """
        try:
            # Get ELF information
            elf_result = await self.send_command("elf")

            # Get process information
            procinfo_result = await self.send_command("procinfo")

            # Parse results to extract binary details
            binary_info = {}

            # Extract architecture
            arch_match = re.search(r"Arch:\s+([^\s]+)", elf_result)
            if arch_match:
                binary_info["architecture"] = arch_match.group(1)

            # Extract entry point
            entry_match = re.search(r"Entry:\s+(0x[0-9a-fA-F]+)", elf_result)
            if entry_match:
                binary_info["entry_point"] = entry_match.group(1)

            # Extract sections
            sections = []
            for line in elf_result.split("\n"):
                if ".text" in line or ".data" in line or ".bss" in line:
                    parts = line.strip().split()
                    if len(parts) >= 3:
                        sections.append({"name": parts[0], "address": parts[1], "size": parts[2]})
            binary_info["sections"] = sections

            # Extract process information
            pid_match = re.search(r"PID:\s+(\d+)", procinfo_result)
            if pid_match:
                binary_info["pid"] = pid_match.group(1)

            self.binary_info = binary_info
            return binary_info
        except Exception as e:
            logger.error(f"Error getting binary info: {e}")
            return {}

    async def analyze_binary_security(self) -> Dict[str, Any]:
        """
        Analyze binary security features using Pwndbg's checksec.

        Returns:
            Dictionary with security features analysis
        """
        try:
            # Get checksec information
            checksec_result = await self.send_command("checksec")

            # Parse checksec output
            security_features = {}

            # Extract RELRO status
            relro_match = re.search(r"RELRO\s*:\s*(\w+[^,]*)", checksec_result)
            if relro_match:
                security_features["RELRO"] = relro_match.group(1).strip()

            # Extract Stack Canary status
            canary_match = re.search(r"Canary\s*:\s*(\w+[^,]*)", checksec_result)
            if canary_match:
                security_features["Canary"] = canary_match.group(1).strip()

            # Extract NX status
            nx_match = re.search(r"NX\s*:\s*(\w+[^,]*)", checksec_result)
            if nx_match:
                security_features["NX"] = nx_match.group(1).strip()

            # Extract PIE status
            pie_match = re.search(r"PIE\s*:\s*(\w+[^,]*)", checksec_result)
            if pie_match:
                security_features["PIE"] = pie_match.group(1).strip()

            # Extract FORTIFY status
            fortify_match = re.search(r"FORTIFY\s*:\s*(\w+[^,]*)", checksec_result)
            if fortify_match:
                security_features["FORTIFY"] = fortify_match.group(1).strip()

            # Analyze security level
            security_score = 0
            if security_features.get("RELRO", "").lower() == "full":
                security_score += 1
            if "enabled" in security_features.get("Canary", "").lower():
                security_score += 1
            if "enabled" in security_features.get("NX", "").lower():
                security_score += 1
            if "enabled" in security_features.get("PIE", "").lower():
                security_score += 1
            if "enabled" in security_features.get("FORTIFY", "").lower():
                security_score += 1

            security_level = "low"
            if security_score >= 4:
                security_level = "high"
            elif security_score >= 2:
                security_level = "medium"

            return {
                "features": security_features,
                "security_score": security_score,
                "security_level": security_level,
            }
        except Exception as e:
            logger.error(f"Error analyzing binary security: {e}")
            return {}

    async def analyze_memory_layout(self) -> Dict[str, Any]:
        """
        Analyze memory layout using Pwndbg's vmmap.

        Returns:
            Dictionary with memory layout analysis
        """
        try:
            # Get memory map
            vmmap_result = await self.send_command("vmmap")

            # Parse vmmap output
            memory_regions = []

            for line in vmmap_result.split("\n"):
                line = line.strip()
                if line and not line.startswith("LEGEND") and not line.startswith("Permission"):
                    parts = line.split()
                    if len(parts) >= 4:
                        start_addr = parts[0]
                        end_addr = parts[1]
                        perms = parts[2]
                        offset = parts[3]
                        region_name = " ".join(parts[4:]) if len(parts) > 4 else "unknown"

                        memory_regions.append(
                            {
                                "start": start_addr,
                                "end": end_addr,
                                "permissions": perms,
                                "offset": offset,
                                "name": region_name,
                            }
                        )

            # Analyze memory regions
            executable_regions = [r for r in memory_regions if "x" in r["permissions"]]
            writable_regions = [r for r in memory_regions if "w" in r["permissions"]]
            wx_regions = [
                r for r in memory_regions if "w" in r["permissions"] and "x" in r["permissions"]
            ]
            stack_regions = [r for r in memory_regions if "[stack" in r["name"]]
            heap_regions = [r for r in memory_regions if "[heap" in r["name"]]

            return {
                "regions": memory_regions,
                "region_count": len(memory_regions),
                "executable_regions": executable_regions,
                "writable_regions": writable_regions,
                "wx_regions": wx_regions,
                "stack_regions": stack_regions,
                "heap_regions": heap_regions,
                "wx_violation_count": len(wx_regions),
            }
        except Exception as e:
            logger.error(f"Error analyzing memory layout: {e}")
            return {}

    async def find_instruction_patterns(self, pattern: str) -> List[Dict[str, Any]]:
        """
        Find instruction patterns in memory.

        Args:
            pattern: Instruction pattern to search for

        Returns:
            List of matching instructions
        """
        try:
            # Search for instruction pattern
            search_cmd = f"search -t code {pattern}"
            search_result = await self.send_command(search_cmd)

            # Parse search results
            matches = []

            for line in search_result.split("\n"):
                if "0x" in line:
                    parts = line.strip().split(":", 1)
                    if len(parts) == 2:
                        addr = parts[0].strip()
                        instr = parts[1].strip()
                        matches.append({"address": addr, "instruction": instr})

            return matches
        except Exception as e:
            logger.error(f"Error finding instruction patterns: {e}")
            return []

    async def analyze_function_flow(self, function_name: str) -> Dict[str, Any]:
        """
        Analyze function control flow.

        Args:
            function_name: Name of the function to analyze

        Returns:
            Dictionary with function flow analysis
        """
        try:
            # Set breakpoint at function
            bp_cmd = f"break {function_name}"
            await self.send_command(bp_cmd)

            # Run to breakpoint
            await self.send_command("run")

            # Get function disassembly
            pdisass_cmd = f"pdisass {function_name}"
            disass_result = await self.send_command(pdisass_cmd)

            # Parse disassembly
            instructions = []
            calls = []
            jumps = []

            for line in disass_result.split("\n"):
                if "0x" in line and ":" in line:
                    match = re.search(r"(0x[0-9a-fA-F]+)[^:]*:\s*(.*)", line)
                    if match:
                        addr = match.group(1)
                        instr_text = match.group(2).strip()

                        instr = {"address": addr, "text": instr_text}
                        instructions.append(instr)

                        if instr_text.startswith("call"):
                            calls.append(instr)
                        elif instr_text.startswith(("jmp", "je", "jne", "jz", "jnz", "ja", "jb")):
                            jumps.append(instr)

            # Extract basic blocks
            basic_blocks = []
            current_block = {"start": None, "end": None, "instructions": []}

            for i, instr in enumerate(instructions):
                # Start a new block if needed
                if current_block["start"] is None:
                    current_block["start"] = instr["address"]

                current_block["instructions"].append(instr)

                # End block if this is a jump or the target of a jump
                is_jump = instr["text"].startswith(
                    ("jmp", "je", "jne", "jz", "jnz", "ja", "jb", "ret")
                )
                is_jump_target = False

                # Check if this instruction is a jump target
                for j in jumps:
                    if j["text"].endswith(instr["address"]):
                        is_jump_target = True
                        break

                if is_jump or is_jump_target or i == len(instructions) - 1:
                    # End current block
                    current_block["end"] = instr["address"]
                    basic_blocks.append(current_block)

                    # Start a new block if not at the end
                    if i < len(instructions) - 1:
                        current_block = {"start": None, "end": None, "instructions": []}

            # Control flow graph (simplified)
            control_flow = []
            for i, block in enumerate(basic_blocks):
                last_instr = block["instructions"][-1]["text"]
                if last_instr.startswith("jmp"):
                    # Direct jump
                    match = re.search(r"jmp\s+(0x[0-9a-fA-F]+)", last_instr)
                    if match:
                        target = match.group(1)
                        # Find target block
                        for j, target_block in enumerate(basic_blocks):
                            if target_block["start"] == target:
                                control_flow.append({"from_block": i, "to_block": j, "type": "jmp"})
                elif last_instr.startswith(("je", "jne", "jz", "jnz", "ja", "jb")):
                    # Conditional jump
                    match = re.search(r"j\w+\s+(0x[0-9a-fA-F]+)", last_instr)
                    if match:
                        target = match.group(1)
                        # Find target block
                        for j, target_block in enumerate(basic_blocks):
                            if target_block["start"] == target:
                                control_flow.append(
                                    {"from_block": i, "to_block": j, "type": "conditional"}
                                )

                        # Fallthrough edge
                        if i < len(basic_blocks) - 1:
                            control_flow.append(
                                {"from_block": i, "to_block": i + 1, "type": "fallthrough"}
                            )
                elif not last_instr.startswith("ret") and i < len(basic_blocks) - 1:
                    # Normal fallthrough
                    control_flow.append({"from_block": i, "to_block": i + 1, "type": "fallthrough"})

            return {
                "function_name": function_name,
                "instruction_count": len(instructions),
                "basic_blocks": basic_blocks,
                "basic_block_count": len(basic_blocks),
                "calls": calls,
                "jumps": jumps,
                "control_flow": control_flow,
                "complexity_score": len(jumps) + len(calls) / 2,  # Simple complexity metric
            }
        except Exception as e:
            logger.error(f"Error analyzing function flow: {e}")
            return {}

    async def analyze_stack_canary(self) -> Dict[str, Any]:
        """
        Analyze stack canary protection.

        Returns:
            Dictionary with stack canary analysis
        """
        try:
            # Check for canary
            canary_result = await self.send_command("canary")

            # Parse canary output
            canary_enabled = "found at" in canary_result.lower()
            canary_address = None
            canary_value = None

            if canary_enabled:
                # Extract canary address
                addr_match = re.search(r"Found at ([^:]+):", canary_result)
                if addr_match:
                    canary_address = addr_match.group(1).strip()

                # Extract canary value
                val_match = re.search(r"value is (0x[0-9a-fA-F]+)", canary_result)
                if val_match:
                    canary_value = val_match.group(1)

            return {"enabled": canary_enabled, "address": canary_address, "value": canary_value}
        except Exception as e:
            logger.error(f"Error analyzing stack canary: {e}")
            return {}

    async def analyze_heap(self) -> Dict[str, Any]:
        """
        Analyze heap structures using Pwndbg.

        Returns:
            Dictionary with heap analysis results
        """
        try:
            # Get heap information
            heapinfo_result = await self.send_command("heapinfo")

            # Get heap chunks
            heapchunks_result = await self.send_command("heapchunks")

            # Parse heap information
            heap_base = None
            base_match = re.search(r"base: (0x[0-9a-fA-F]+)", heapinfo_result)
            if base_match:
                heap_base = base_match.group(1)

            # Parse chunks information
            chunks = []

            for line in heapchunks_result.split("\n"):
                if "0x" in line:
                    parts = line.strip().split()
                    if len(parts) >= 3:
                        addr = parts[0]
                        size = parts[1]
                        status = parts[2]

                        chunks.append({"address": addr, "size": size, "status": status})

            # Analyze for common heap issues
            potential_issues = []

            # Check for double free chunks
            double_free_chunks = [
                chunk
                for chunk in chunks
                if chunk["status"].lower() == "free"
                and any(
                    c["status"].lower() == "free"
                    and int(c["address"], 16) + int(c["size"], 16) == int(chunk["address"], 16)
                    for c in chunks
                )
            ]

            if double_free_chunks:
                potential_issues.append(
                    {
                        "type": "double_free",
                        "count": len(double_free_chunks),
                        "chunks": double_free_chunks,
                    }
                )

            return {
                "heap_base": heap_base,
                "chunk_count": len(chunks),
                "chunks": chunks,
                "potential_issues": potential_issues,
            }
        except Exception as e:
            logger.error(f"Error analyzing heap: {e}")
            return {}

    async def generate_exploit_pattern(self, length: int) -> str:
        """
        Generate a cyclic pattern for exploit development.

        Args:
            length: Length of the pattern to generate

        Returns:
            Generated pattern
        """
        try:
            # Generate cyclic pattern
            cyclic_cmd = f"cyclic {length}"
            result = await self.send_command(cyclic_cmd)

            # Extract the pattern
            pattern = result.strip()
            return pattern
        except Exception as e:
            logger.error(f"Error generating exploit pattern: {e}")
            return ""

    async def find_pattern_offset(self, value: str) -> int:
        """
        Find the offset of a value in the cyclic pattern.

        Args:
            value: Value to find in the pattern

        Returns:
            Offset of the value in the pattern, or -1 if not found
        """
        try:
            # Find pattern offset
            offset_cmd = f"cyclic -l {value}"
            result = await self.send_command(offset_cmd)

            # Extract the offset
            offset_match = re.search(r"found at offset (\d+)", result)
            if offset_match:
                return int(offset_match.group(1))
            return -1
        except Exception as e:
            logger.error(f"Error finding pattern offset: {e}")
            return -1

    async def analyze_return_addresses(self) -> List[Dict[str, Any]]:
        """
        Analyze return addresses on the stack.

        Returns:
            List of return addresses with their locations
        """
        try:
            # Get return addresses
            retaddr_result = await self.send_command("retaddr")

            # Parse return addresses
            addresses = []

            for line in retaddr_result.split("\n"):
                if "0x" in line:
                    match = re.search(r"(0x[0-9a-fA-F]+):\s*(0x[0-9a-fA-F]+)", line)
                    if match:
                        stack_addr = match.group(1)
                        ret_addr = match.group(2)

                        addresses.append({"stack_address": stack_addr, "return_address": ret_addr})

            return addresses
        except Exception as e:
            logger.error(f"Error analyzing return addresses: {e}")
            return []

    async def analyze_rop_gadgets(self, max_gadgets: int = 10) -> List[Dict[str, Any]]:
        """
        Analyze ROP gadgets in the binary.

        Args:
            max_gadgets: Maximum number of gadgets to return

        Returns:
            List of ROP gadgets
        """
        try:
            # Find ROP gadgets
            rop_result = await self.send_command("rop --only 'pop|ret'")

            # Parse gadgets
            gadgets = []

            for line in rop_result.split("\n"):
                if "0x" in line:
                    match = re.search(r"(0x[0-9a-fA-F]+):\s*(.*)", line)
                    if match:
                        addr = match.group(1)
                        instr = match.group(2).strip()

                        gadgets.append({"address": addr, "gadget": instr})

                if len(gadgets) >= max_gadgets:
                    break

            return gadgets
        except Exception as e:
            logger.error(f"Error analyzing ROP gadgets: {e}")
            return []

    async def detect_anti_debugging(self) -> Dict[str, Any]:
        """
        Detect anti-debugging techniques.

        Returns:
            Dictionary with anti-debugging analysis
        """
        try:
            # Search for known anti-debugging functions
            anti_debug_funcs = [
                "ptrace",
                "isDebuggerPresent",
                "checkDebuggerPresent",
                "OutputDebugString",
                "NtQueryInformationProcess",
            ]

            results = {}

            for func in anti_debug_funcs:
                search_cmd = f"search -t symbol {func}"
                result = await self.send_command(search_cmd)

                if "0x" in result:
                    results[func] = True
                else:
                    results[func] = False

            # Search for anti-debugging patterns
            patterns = [
                r"int3",
                r"int\s+0x3",
                r"sidt",
                r"sgdt",
                r"BeingDebugged",
                r"NtGlobalFlag",
                r"QueryPerformanceCounter",
            ]

            for pattern in patterns:
                search_cmd = f"search -t code {pattern}"
                result = await self.send_command(search_cmd)

                if "0x" in result:
                    results[pattern] = True
                else:
                    results[pattern] = False

            # Calculate anti-debugging score
            score = sum(1 for v in results.values() if v)
            level = "low"
            if score >= 3:
                level = "high"
            elif score >= 1:
                level = "medium"

            return {"detected_techniques": results, "score": score, "level": level}
        except Exception as e:
            logger.error(f"Error detecting anti-debugging: {e}")
            return {}


async def main() -> None:
    """Example usage of Pwndbg executor"""
    binary_path = "/path/to/binary"

    # Create Pwndbg executor
    executor = PwndbgExecutor()

    try:
        # Start Pwndbg session
        success = await executor.start(binary_path)

        if success:
            print("Pwndbg session started successfully")

            # Analyze binary security
            security = await executor.analyze_binary_security()
            print(f"Security features: {security}")

            # Analyze memory layout
            memory = await executor.analyze_memory_layout()
            print(f"Memory layout: {memory}")

            # Analyze function flow
            flow = await executor.analyze_function_flow("main")
            print(f"Function flow: {flow}")
    finally:
        # Stop Pwndbg session
        await executor.stop()


if __name__ == "__main__":
    asyncio.run(main())
