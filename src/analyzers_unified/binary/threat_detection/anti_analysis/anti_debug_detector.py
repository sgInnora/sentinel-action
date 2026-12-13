#!/usr/bin/env python3
"""
Anti-Debugging and Anti-VM Detection Module.

This module implements detection capabilities for anti-debugging
and anti-virtualization techniques commonly used in malware to
evade analysis.

Author: Rever-APK Team
Date: 2025-04-06
"""

import asyncio
import datetime
import enum
import json
import logging
import os
import platform
import re
import tempfile
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Type, Union


# Attempt to import optional dependencies
try:
    import lief

    HAS_LIEF = True
except ImportError:
    HAS_LIEF = False

try:
    from src.analyzers_unified.adapters.radare2.pool import get_pooled_r2

    HAS_R2 = True
except ImportError:
    get_pooled_r2 = None
    HAS_R2 = False

try:
    from capstone import CS_ARCH_X86, CS_MODE_32, CS_MODE_64, Cs

    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False

# Configure logging
logger = logging.getLogger("anti_debug_detector")
handler = logging.StreamHandler()
formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
handler.setFormatter(formatter)
logger.addHandler(handler)
logger.setLevel(logging.INFO)


class AntiDebugType(enum.Enum):
    """Enumeration of different anti-debugging techniques."""

    # Windows-specific techniques
    ISDEBUGGERPRESENT = "isdebuggerpresent"
    CHECKREMOTEDEBUGGERPRESENT = "checkremotedebuggerpresent"
    NTGLOBALFLAG = "nt_global_flag"
    PROCESS_DEBUG_FLAGS = "process_debug_flags"
    PROCESS_DEBUG_PORT = "process_debug_port"
    PROCESS_DEBUG_OBJECT = "process_debug_object"
    DEBUG_SELF = "debug_self"
    THREAD_HIDING = "thread_hiding"
    PARENT_PROCESS_CHECK = "parent_process_check"
    DEBUG_REGISTERS = "debug_registers"
    HEAP_FLAGS = "heap_flags"
    TIMING_CHECKS = "timing_checks"
    USER_HANDLE_CHECK = "user_handle_check"
    SELECTORS = "selectors"

    # Linux-specific techniques
    PTRACE_DETECTION = "ptrace_detection"
    PROC_STATUS_TRACERPID = "proc_status_tracerpid"
    PROC_STATUS_TRACER = "proc_status_tracer"
    WAIT_TRACER = "wait_tracer"

    # Universal techniques
    INT3_DETECTION = "int3_detection"
    INT2D_DETECTION = "int2d_detection"
    ICE_BREAKPOINT = "ice_breakpoint"
    SIGTRAP_DETECTION = "sigtrap_detection"
    TRAP_FLAG_DETECTION = "trap_flag_detection"
    MEMORY_BREAKPOINTS = "memory_breakpoints"
    EXCEPTION_HANDLING = "exception_handling"
    TIME_MEASUREMENT = "time_measurement"
    RDTSC_TIMING = "rdtsc_timing"
    BRANCH_ANALYSIS = "branch_analysis"


class AntiVMType(enum.Enum):
    """Enumeration of different anti-virtualization techniques."""

    # VM detection techniques
    VM_FILES = "vm_files"
    VM_REGISTRY = "vm_registry"
    VM_PROCESSES = "vm_processes"
    VM_SERVICES = "vm_services"
    VM_DRIVERS = "vm_drivers"
    VM_DEVICES = "vm_devices"

    # Hardware-based detection
    CPUID_VENDOR = "cpuid_vendor"
    CPUID_HYPERVISOR = "cpuid_hypervisor"
    INSTRUCTION_TIMING = "instruction_timing"
    RDTSC_DIFF = "rdtsc_diff"
    CORE_COUNT = "core_count"
    RAM_SIZE = "ram_size"
    HDD_SIZE = "hdd_size"
    MAC_ADDRESS = "mac_address"
    PCI_DEVICE_IDS = "pci_device_ids"

    # Virtualization-specific artifacts
    VMWARE_ARTIFACTS = "vmware_artifacts"
    VIRTUALBOX_ARTIFACTS = "virtualbox_artifacts"
    QEMU_ARTIFACTS = "qemu_artifacts"
    DOCKER_ARTIFACTS = "docker_artifacts"
    HYPER_V_ARTIFACTS = "hyper_v_artifacts"
    KVM_ARTIFACTS = "kvm_artifacts"

    # Sandbox-specific detection
    SANDBOX_HOOKS = "sandbox_hooks"
    SANDBOX_ARTIFACTS = "sandbox_artifacts"
    SANDBOX_ENV_VARS = "sandbox_env_vars"
    SANDBOX_SLEEP = "sandbox_sleep"
    SANDBOX_USER_INTERACTION = "sandbox_user_interaction"
    SANDBOX_FILES = "sandbox_files"
    SANDBOX_NETWORK = "sandbox_network"


@dataclass
class AntiAnalysisEvidence:
    """Evidence of anti-analysis technique detection."""

    technique_type: Union[AntiDebugType, AntiVMType]
    binary_path: str
    description: str
    confidence: float  # 0.0 to 1.0
    offset: Optional[int] = None
    section: Optional[str] = None
    signature: Optional[str] = None
    function_name: Optional[str] = None
    disassembly: Optional[str] = None
    context: Dict[str, Any] = field(default_factory=dict)
    timestamp: str = field(default_factory=lambda: datetime.datetime.now().isoformat())

    def to_dict(self) -> Dict[str, Any]:
        """Convert evidence to dictionary."""
        result = asdict(self)
        # Convert enum to string
        result["technique_type"] = self.technique_type.value
        return result


class AntiDebugDetector:
    """Detector for anti-debugging techniques in binaries."""

    def __init__(self, deep_analysis: bool = True, enable_r2: bool = True) -> None:
        """Initialize the anti-debugging detector.

        Args:
            deep_analysis: Whether to perform deep analysis using available tools
            enable_r2: Whether to use radare2 for analysis if available
        """
        self.deep_analysis = deep_analysis
        self.enable_r2 = enable_r2 and HAS_R2
        self.current_os = platform.system().lower()
        self.evidence_list: List[AntiAnalysisEvidence] = []

        # Initialize signatures for static detection
        self._init_signatures()

        logger.info(
            f"AntiDebugDetector initialized (OS: {self.current_os}, "
            f"deep_analysis: {deep_analysis}, r2: {self.enable_r2})"
        )

    def _init_signatures(self) -> None:
        """Initialize signatures for detecting anti-debugging techniques."""
        # Windows API signatures
        self.windows_signatures = {
            AntiDebugType.ISDEBUGGERPRESENT: [
                rb"IsDebuggerPresent",
                rb"\x64\xA1\x30\x00\x00\x00",  # mov eax, fs:[30h]
            ],
            AntiDebugType.CHECKREMOTEDEBUGGERPRESENT: [
                rb"CheckRemoteDebuggerPresent",
            ],
            AntiDebugType.NTGLOBALFLAG: [
                rb"NtGlobalFlag",
                rb"\x64\xA1\x30\x00\x00\x00[\x00-\xFF]{10,40}\x18\x00",  # PEB.NtGlobalFlag
            ],
            AntiDebugType.PROCESS_DEBUG_PORT: [
                rb"NtQueryInformationProcess.*ProcessDebugPort",
                rb"\x68\x02\x00\x00\x00",  # push 2 (ProcessDebugPort)
            ],
            AntiDebugType.DEBUG_REGISTERS: [
                rb"GetThreadContext.*Dr[0-6]",
            ],
            AntiDebugType.TIMING_CHECKS: [
                rb"QueryPerformanceCounter",
                rb"GetTickCount",
                rb"timeGetTime",
                rb"GetSystemTime",
            ],
        }

        # Linux-specific signatures
        self.linux_signatures = {
            AntiDebugType.PTRACE_DETECTION: [
                rb"ptrace\(PTRACE_TRACEME",
                rb"\xcd\x80.*\x65\x00\x00\x00",  # int 0x80 with ptrace syscall
            ],
            AntiDebugType.PROC_STATUS_TRACERPID: [
                rb"\/proc\/self\/status",
                rb"TracerPid",
            ],
        }

        # Universal signatures
        self.universal_signatures = {
            AntiDebugType.INT3_DETECTION: [
                rb"\xCC",  # INT 3
            ],
            AntiDebugType.SIGTRAP_DETECTION: [
                rb"SIGTRAP",
            ],
            AntiDebugType.EXCEPTION_HANDLING: [
                rb"__try",
                rb"__except",
                rb"try.*catch",
                rb"SEH",
            ],
        }

        # VM detection signatures
        self.vm_signatures = {
            AntiVMType.VM_FILES: [
                rb"vmware",
                rb"virtualbox",
                rb"vbox",
                rb"qemu",
                rb"parallels",
            ],
            AntiVMType.VM_PROCESSES: [
                rb"vmtoolsd",
                rb"vboxtray",
                rb"vboxservice",
                rb"vmwareservice",
                rb"vmwaretray",
            ],
            AntiVMType.CPUID_VENDOR: [
                rb"cpuid",
                rb"\x0F\xA2",  # CPUID instruction
            ],
            AntiVMType.VMWARE_ARTIFACTS: [
                rb"vmware",
                rb"vmx",
                rb"vmtoolsd",
                rb"vmhgfs",
            ],
            AntiVMType.VIRTUALBOX_ARTIFACTS: [
                rb"vbox",
                rb"virtualbox",
                rb"vboxguest",
                rb"vboxmouse",
            ],
        }

    async def analyze_binary(self, binary_path: str) -> List[AntiAnalysisEvidence]:
        """Analyze a binary for anti-debugging and anti-VM techniques.

        Args:
            binary_path: Path to the binary to analyze

        Returns:
            List of evidence of anti-debugging and anti-VM techniques
        """
        if not os.path.exists(binary_path):
            raise FileNotFoundError(f"Binary not found: {binary_path}")

        self.evidence_list = []

        logger.info(f"Analyzing binary: {binary_path}")

        # Perform basic static analysis
        await self._static_analysis(binary_path)

        # Perform deep analysis if enabled
        if self.deep_analysis:
            await self._deep_analysis(binary_path)

        # Return the evidence collected
        return self.evidence_list

    async def _static_analysis(self, binary_path: str) -> None:
        """Perform static analysis on a binary.

        Args:
            binary_path: Path to the binary to analyze
        """
        logger.info(f"Performing static analysis on: {binary_path}")

        try:
            # Read the binary content
            with open(binary_path, "rb") as f:
                content = f.read()

            # Check for anti-debugging signatures
            self._check_signatures(binary_path, content, self.windows_signatures)
            self._check_signatures(binary_path, content, self.linux_signatures)
            self._check_signatures(binary_path, content, self.universal_signatures)

            # Check for anti-VM signatures
            self._check_signatures(binary_path, content, self.vm_signatures)

            # Use LIEF for additional static analysis if available
            if HAS_LIEF:
                await self._lief_analysis(binary_path)

        except Exception as e:
            logger.error(f"Error during static analysis: {e!s}")

    def _check_signatures(
        self,
        binary_path: str,
        content: bytes,
        signature_dict: Dict[Union[AntiDebugType, AntiVMType], List[bytes]],
    ):
        """Check binary content against signatures.

        Args:
            binary_path: Path to the binary
            content: Binary content
            signature_dict: Dictionary of signatures to check
        """
        for technique, signatures in signature_dict.items():
            for sig in signatures:
                try:
                    matches = re.finditer(sig, content)

                    for match in matches:
                        offset = match.start()
                        context_start = max(0, offset - 16)
                        context_end = min(len(content), offset + len(sig) + 16)
                        context_bytes = content[context_start:context_end]

                        # Create evidence
                        evidence = AntiAnalysisEvidence(
                            technique_type=technique,
                            binary_path=binary_path,
                            description=f"Found signature for {technique.value}",
                            confidence=0.7,  # Initial confidence for signature-based detection
                            offset=offset,
                            signature=sig.decode("utf-8", errors="backslashreplace"),
                            context={
                                "context_bytes": context_bytes.hex(),
                                "match_length": len(sig),
                            },
                        )

                        self.evidence_list.append(evidence)
                        logger.info(f"Found evidence of {technique.value} at offset {offset}")

                except Exception as e:
                    logger.warning(f"Error checking signature {sig}: {e!s}")

    async def _lief_analysis(self, binary_path: str) -> None:
        """Perform analysis using LIEF if available.

        Args:
            binary_path: Path to the binary to analyze
        """
        try:
            binary = lief.parse(binary_path)

            if binary is None:
                logger.warning(f"LIEF could not parse the binary: {binary_path}")
                return

            # Check for imported functions that might be used for anti-debugging
            for imp in binary.imports:
                # Windows anti-debugging APIs
                if imp.name in [
                    "IsDebuggerPresent",
                    "CheckRemoteDebuggerPresent",
                    "QueryPerformanceCounter",
                    "GetTickCount",
                ]:
                    tech_map = {
                        "IsDebuggerPresent": AntiDebugType.ISDEBUGGERPRESENT,
                        "CheckRemoteDebuggerPresent": AntiDebugType.CHECKREMOTEDEBUGGERPRESENT,
                        "QueryPerformanceCounter": AntiDebugType.TIMING_CHECKS,
                        "GetTickCount": AntiDebugType.TIMING_CHECKS,
                    }

                    evidence = AntiAnalysisEvidence(
                        technique_type=tech_map.get(imp.name, AntiDebugType.TIMING_CHECKS),
                        binary_path=binary_path,
                        description=f"Imported function {imp.name} often used for anti-debugging",
                        confidence=0.8,  # Higher confidence for imported functions
                        function_name=imp.name,
                        context={
                            "imported_from": getattr(imp, "library", "unknown"),
                            "import_type": "function",
                        },
                    )
                    self.evidence_list.append(evidence)
                    logger.info(f"Found anti-debugging import: {imp.name}")

                # VM detection related imports
                if any(
                    vm_string in imp.name.lower()
                    for vm_string in ["virtualbox", "vmware", "vbox", "vm", "qemu", "xen"]
                ):
                    evidence = AntiAnalysisEvidence(
                        technique_type=AntiVMType.VM_ARTIFACTS,
                        binary_path=binary_path,
                        description=f"Imported function {imp.name} related to VM detection",
                        confidence=0.75,
                        function_name=imp.name,
                        context={
                            "imported_from": getattr(imp, "library", "unknown"),
                            "import_type": "function",
                        },
                    )
                    self.evidence_list.append(evidence)
                    logger.info(f"Found VM detection related import: {imp.name}")

            # For PE files, check for sections that might contain anti-analysis code
            if hasattr(binary, "sections"):
                for section in binary.sections:
                    if section.name in [".text", "CODE"] and section.has_characteristic(
                        lief.PE.SECTION_CHARACTERISTICS.CNT_CODE
                    ):
                        # This is where we would do more detailed analysis of code sections
                        pass

        except Exception as e:
            logger.error(f"Error during LIEF analysis: {e!s}")

    async def _deep_analysis(self, binary_path: str) -> None:
        """Perform deep analysis on a binary using available tools.

        Args:
            binary_path: Path to the binary to analyze
        """
        logger.info(f"Performing deep analysis on: {binary_path}")

        # Use radare2 for deep analysis if available and enabled
        if self.enable_r2 and HAS_R2:
            await self._r2_analysis(binary_path)

        # If capstone is available, use it for disassembly and analysis
        if HAS_CAPSTONE:
            await self._capstone_analysis(binary_path)

    async def _r2_analysis(self, binary_path: str) -> None:
        """Perform analysis using radare2.

        Args:
            binary_path: Path to the binary to analyze
        """
        try:
            with get_pooled_r2(binary_path) as r2:
                # Get functions
                functions = r2.cmdj("aflj")

                if not functions:
                    logger.warning("No functions found during r2 analysis")
                    return

                # Analyze each function
                for func in functions:
                    func_name = func.get("name", "")
                    func_addr = func.get("offset", 0)

                    # Skip library functions
                    if "sym.imp." in func_name:
                        continue

                    # Get disassembly
                    disasm = r2.cmd(f"pdfj @ {func_addr}")

                    if not disasm:
                        continue

                    # Try to parse the disassembly
                    try:
                        disasm_json = json.loads(disasm)

                        # Check for anti-debugging patterns in the disassembly
                        if "ops" in disasm_json:
                            await self._analyze_disassembly(
                                binary_path, func_name, func_addr, disasm_json["ops"]
                            )
                    except json.JSONDecodeError:
                        logger.warning(f"Could not parse r2 disassembly for function: {func_name}")

        except Exception as e:
            logger.error(f"Error during radare2 analysis: {e!s}")

    async def _analyze_disassembly(
        self, binary_path: str, func_name: str, func_addr: int, ops: List[Dict]
    ):
        """Analyze disassembled code for anti-debugging patterns.

        Args:
            binary_path: Path to the binary
            func_name: Function name
            func_addr: Function address
            ops: Disassembled operations
        """
        # Look for anti-debugging instruction patterns
        # Windows: Check for PEB access patterns (IsDebuggerPresent)
        peb_access_pattern = []

        # Track consecutive instructions
        for i, op in enumerate(ops):
            instr = op.get("disasm", "").lower()
            opcode = op.get("bytes", "")

            # Direct API calls
            if "isdebugger" in instr or "checkremotedebugger" in instr:
                evidence = AntiAnalysisEvidence(
                    technique_type=AntiDebugType.ISDEBUGGERPRESENT,
                    binary_path=binary_path,
                    description=f"Anti-debugging API call found in function {func_name}",
                    confidence=0.9,
                    offset=op.get("offset", 0),
                    function_name=func_name,
                    disassembly=instr,
                    context={
                        "function_address": func_addr,
                        "instruction_bytes": opcode,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found direct anti-debugging API call: {instr}")
                continue

            # PEB access pattern (IsDebuggerPresent implementation)
            if "fs:" in instr and "0x30" in instr:
                peb_access_pattern.append((i, op))
            elif peb_access_pattern and "0x2" in instr and any(x in instr for x in ["test", "cmp"]):
                # This might be checking PEB.BeingDebugged
                if len(peb_access_pattern) > 0:
                    first_op = ops[peb_access_pattern[0][0]]
                    evidence = AntiAnalysisEvidence(
                        technique_type=AntiDebugType.ISDEBUGGERPRESENT,
                        binary_path=binary_path,
                        description=f"Manual PEB.BeingDebugged check found in function {func_name}",
                        confidence=0.85,
                        offset=first_op.get("offset", 0),
                        function_name=func_name,
                        disassembly="; ".join(
                            [ops[idx].get("disasm", "") for idx, _ in peb_access_pattern] + [instr]
                        ),
                        context={
                            "function_address": func_addr,
                            "instruction_bytes": opcode,
                        },
                    )
                    self.evidence_list.append(evidence)
                    logger.info(f"Found manual PEB.BeingDebugged check in function {func_name}")
                peb_access_pattern = []

            # Timing check patterns
            if any(
                timing in instr for timing in ["rdtsc", "cpuid", "gettickcount", "queryperformance"]
            ):
                evidence = AntiAnalysisEvidence(
                    technique_type=AntiDebugType.TIMING_CHECKS,
                    binary_path=binary_path,
                    description=f"Timing check found in function {func_name}",
                    confidence=0.75,
                    offset=op.get("offset", 0),
                    function_name=func_name,
                    disassembly=instr,
                    context={
                        "function_address": func_addr,
                        "instruction_bytes": opcode,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found timing check: {instr}")

            # INT 3 (breakpoint) checks
            if "int3" in instr or "cc" in opcode:
                evidence = AntiAnalysisEvidence(
                    technique_type=AntiDebugType.INT3_DETECTION,
                    binary_path=binary_path,
                    description=f"INT3 instruction found in function {func_name}, possible anti-debugging check",
                    confidence=0.6,  # Lower confidence as this could be legitimate
                    offset=op.get("offset", 0),
                    function_name=func_name,
                    disassembly=instr,
                    context={
                        "function_address": func_addr,
                        "instruction_bytes": opcode,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found INT3 instruction: {instr}")

            # VM detection - CPUID checks
            if "cpuid" in instr:
                evidence = AntiAnalysisEvidence(
                    technique_type=AntiVMType.CPUID_VENDOR,
                    binary_path=binary_path,
                    description=f"CPUID instruction found in function {func_name}, possible VM detection",
                    confidence=0.7,
                    offset=op.get("offset", 0),
                    function_name=func_name,
                    disassembly=instr,
                    context={
                        "function_address": func_addr,
                        "instruction_bytes": opcode,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found CPUID instruction: {instr}")

    async def _capstone_analysis(self, binary_path: str) -> None:
        """Perform disassembly and analysis using Capstone.

        Args:
            binary_path: Path to the binary to analyze
        """
        if not HAS_CAPSTONE:
            return

        try:
            # Read the binary
            with open(binary_path, "rb") as f:
                content = f.read()

            # Determine architecture and mode
            # For simplicity, we assume x86/x86_64
            # In a real implementation, this would check the binary format
            mode = CS_MODE_64  # Default to 64-bit
            if len(content) > 2 and content[0:2] == b"MZ":  # PE file
                # Check if it's 32-bit or 64-bit
                # This is a simplified check
                if b"PE\x00\x00L" in content[:200]:  # 32-bit PE
                    mode = CS_MODE_32

            # Initialize disassembler
            md = Cs(CS_ARCH_X86, mode)

            # For simplicity, we'll disassemble from the start
            # In a real implementation, this would find code sections
            for i in range(0, min(len(content), 10000), 1024):
                code = content[i : i + 1024]

                for address, size, mnemonic, op_str in md.disasm_lite(code, i):
                    instruction = f"{mnemonic} {op_str}"

                    # Check for anti-debugging instructions
                    if "int3" in mnemonic or "int 3" in instruction:
                        evidence = AntiAnalysisEvidence(
                            technique_type=AntiDebugType.INT3_DETECTION,
                            binary_path=binary_path,
                            description="INT3 instruction found, possible anti-debugging check",
                            confidence=0.6,
                            offset=address,
                            disassembly=instruction,
                        )
                        self.evidence_list.append(evidence)

                    # Check for timing instructions
                    if "rdtsc" in mnemonic:
                        evidence = AntiAnalysisEvidence(
                            technique_type=AntiDebugType.RDTSC_TIMING,
                            binary_path=binary_path,
                            description="RDTSC instruction found, possible timing check",
                            confidence=0.7,
                            offset=address,
                            disassembly=instruction,
                        )
                        self.evidence_list.append(evidence)

                    # Check for CPUID (VM detection)
                    if "cpuid" in mnemonic:
                        evidence = AntiAnalysisEvidence(
                            technique_type=AntiVMType.CPUID_VENDOR,
                            binary_path=binary_path,
                            description="CPUID instruction found, possible VM detection",
                            confidence=0.7,
                            offset=address,
                            disassembly=instruction,
                        )
                        self.evidence_list.append(evidence)

        except Exception as e:
            logger.error(f"Error during Capstone analysis: {e!s}")

    async def generate_report(self, format_type: str = "json") -> str:
        """Generate a report of anti-debugging and anti-VM techniques found.

        Args:
            format_type: Type of report to generate (json, html, text)

        Returns:
            Report in the specified format
        """
        if format_type == "json":
            return self._generate_json_report()
        if format_type == "html":
            return self._generate_html_report()
        if format_type == "text":
            return self._generate_text_report()
        raise ValueError(f"Unsupported report format: {format_type}")

    def _generate_json_report(self) -> str:
        """Generate a JSON report.

        Returns:
            JSON string with the report
        """
        report = {
            "timestamp": datetime.datetime.now().isoformat(),
            "evidence_count": len(self.evidence_list),
            "evidence": [evidence.to_dict() for evidence in self.evidence_list],
            "summary": self._generate_summary(),
        }

        return json.dumps(report, indent=2)

    def _generate_html_report(self) -> str:
        """Generate an HTML report.

        Returns:
            HTML string with the report
        """
        summary = self._generate_summary()

        # Group evidence by technique type
        grouped_evidence = {}
        for evidence in self.evidence_list:
            tech_type = evidence.technique_type.value
            if tech_type not in grouped_evidence:
                grouped_evidence[tech_type] = []
            grouped_evidence[tech_type].append(evidence)

        # Generate HTML
        html = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Anti-Debugging and Anti-VM Detection Report</title>
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    line-height: 1.6;
                    margin: 0;
                    padding: 20px;
                    color: #333;
                }}
                h1, h2, h3 {{
                    color: #2c3e50;
                }}
                .summary {{
                    background-color: #f8f9fa;
                    border-left: 4px solid #4285f4;
                    padding: 10px 20px;
                    margin-bottom: 20px;
                }}
                .technique-group {{
                    margin-bottom: 30px;
                }}
                .evidence {{
                    border: 1px solid #ddd;
                    padding: 15px;
                    margin-bottom: 15px;
                    border-radius: 4px;
                }}
                .evidence-high {{
                    border-left: 4px solid #e74c3c;
                }}
                .evidence-medium {{
                    border-left: 4px solid #f39c12;
                }}
                .evidence-low {{
                    border-left: 4px solid #3498db;
                }}
                .confidence {{
                    font-weight: bold;
                }}
                .confidence-high {{
                    color: #e74c3c;
                }}
                .confidence-medium {{
                    color: #f39c12;
                }}
                .confidence-low {{
                    color: #3498db;
                }}
                pre {{
                    background-color: #f8f9fa;
                    padding: 10px;
                    border-radius: 4px;
                    overflow-x: auto;
                }}
                table {{
                    width: 100%;
                    border-collapse: collapse;
                }}
                th, td {{
                    text-align: left;
                    padding: 8px;
                    border-bottom: 1px solid #ddd;
                }}
                th {{
                    background-color: #f2f2f2;
                }}
            </style>
        </head>
        <body>
            <h1>Anti-Debugging and Anti-VM Detection Report</h1>
            <p>Generated on {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>

            <div class="summary">
                <h2>Summary</h2>
                <p>{summary["description"]}</p>
                <ul>
                    <li><strong>Anti-Debugging Techniques:</strong> {summary["anti_debug_count"]}</li>
                    <li><strong>Anti-VM Techniques:</strong> {summary["anti_vm_count"]}</li>
                    <li><strong>Total Evidence:</strong> {len(self.evidence_list)}</li>
                    <li><strong>Overall Risk Level:</strong> {summary["risk_level"]}</li>
                </ul>
            </div>
        """

        # Add evidence by technique
        if grouped_evidence:
            html += "<h2>Detected Techniques</h2>"

            for tech_type, evidence_list in grouped_evidence.items():
                html += f"""
                <div class="technique-group">
                    <h3>{tech_type.replace("_", " ").title()}</h3>
                    <p>{len(evidence_list)} instances found</p>
                """

                for evidence in evidence_list:
                    # Determine confidence class
                    confidence_class = ""
                    if evidence.confidence >= 0.8:
                        confidence_class = "confidence-high"
                    elif evidence.confidence >= 0.5:
                        confidence_class = "confidence-medium"
                    else:
                        confidence_class = "confidence-low"

                    # Determine evidence class
                    evidence_class = ""
                    if evidence.confidence >= 0.8:
                        evidence_class = "evidence-high"
                    elif evidence.confidence >= 0.5:
                        evidence_class = "evidence-medium"
                    else:
                        evidence_class = "evidence-low"

                    html += f"""
                    <div class="evidence {evidence_class}">
                        <h4>{evidence.description}</h4>
                        <p><span class="confidence {confidence_class}">Confidence: {evidence.confidence * 100:.1f}%</span></p>
                        <table>
                            <tr>
                                <th>Binary</th>
                                <td>{evidence.binary_path}</td>
                            </tr>
                    """

                    if evidence.offset is not None:
                        html += f"""
                            <tr>
                                <th>Offset</th>
                                <td>0x{evidence.offset:x}</td>
                            </tr>
                        """

                    if evidence.function_name is not None:
                        html += f"""
                            <tr>
                                <th>Function</th>
                                <td>{evidence.function_name}</td>
                            </tr>
                        """

                    if evidence.disassembly is not None:
                        html += f"""
                            <tr>
                                <th>Disassembly</th>
                                <td><pre>{evidence.disassembly}</pre></td>
                            </tr>
                        """

                    html += """
                        </table>
                    </div>
                    """

                html += "</div>"
        else:
            html += "<h2>No Anti-Analysis Techniques Detected</h2>"

        html += """
        </body>
        </html>
        """

        return html

    def _generate_text_report(self) -> str:
        """Generate a text report.

        Returns:
            Text string with the report
        """
        summary = self._generate_summary()

        text = f"""
Anti-Debugging and Anti-VM Detection Report
==========================================
Generated on {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

Summary
-------
{summary["description"]}

- Anti-Debugging Techniques: {summary["anti_debug_count"]}
- Anti-VM Techniques: {summary["anti_vm_count"]}
- Total Evidence: {len(self.evidence_list)}
- Overall Risk Level: {summary["risk_level"]}

"""

        # Group evidence by technique type
        grouped_evidence = {}
        for evidence in self.evidence_list:
            tech_type = evidence.technique_type.value
            if tech_type not in grouped_evidence:
                grouped_evidence[tech_type] = []
            grouped_evidence[tech_type].append(evidence)

        if grouped_evidence:
            text += "Detected Techniques\n------------------\n\n"

            for tech_type, evidence_list in grouped_evidence.items():
                text += f"{tech_type.replace('_', ' ').title()}\n"
                text += "=" * len(tech_type.replace("_", " ").title()) + "\n"
                text += f"{len(evidence_list)} instances found\n\n"

                for i, evidence in enumerate(evidence_list):
                    text += f"Evidence {i + 1}:\n"
                    text += f"  Description: {evidence.description}\n"
                    text += f"  Confidence: {evidence.confidence * 100:.1f}%\n"
                    text += f"  Binary: {evidence.binary_path}\n"

                    if evidence.offset is not None:
                        text += f"  Offset: 0x{evidence.offset:x}\n"

                    if evidence.function_name is not None:
                        text += f"  Function: {evidence.function_name}\n"

                    if evidence.disassembly is not None:
                        text += f"  Disassembly: {evidence.disassembly}\n"

                    text += "\n"

                text += "\n"
        else:
            text += "No Anti-Analysis Techniques Detected\n"

        return text

    def _generate_summary(self) -> Dict[str, Any]:
        """Generate a summary of the evidence.

        Returns:
            Dictionary with summary information
        """
        # Count anti-debugging and anti-VM techniques
        anti_debug_count = sum(
            1 for e in self.evidence_list if isinstance(e.technique_type, AntiDebugType)
        )
        anti_vm_count = sum(
            1 for e in self.evidence_list if isinstance(e.technique_type, AntiVMType)
        )

        # Calculate maximum confidence
        max_confidence = max([e.confidence for e in self.evidence_list], default=0)

        # Determine risk level
        risk_level = "Low"
        if max_confidence >= 0.8 or (
            anti_debug_count + anti_vm_count >= 5 and max_confidence >= 0.6
        ):
            risk_level = "High"
        elif max_confidence >= 0.6 or (anti_debug_count + anti_vm_count >= 3):
            risk_level = "Medium"

        # Generate description
        description = "No anti-analysis techniques detected."
        if anti_debug_count > 0 or anti_vm_count > 0:
            description = f"Detected {anti_debug_count} anti-debugging and {anti_vm_count} anti-VM techniques. "

            if risk_level == "High":
                description += "The binary shows strong evidence of anti-analysis behavior, indicating potential malicious intent."
            elif risk_level == "Medium":
                description += "The binary shows moderate evidence of anti-analysis behavior, which may indicate suspicious code."
            else:
                description += "The binary shows minimal evidence of anti-analysis behavior."

        return {
            "anti_debug_count": anti_debug_count,
            "anti_vm_count": anti_vm_count,
            "max_confidence": max_confidence,
            "risk_level": risk_level,
            "description": description,
        }


async def analyze_binary(binary_path: str, output_format: str = "json") -> str:
    """Analyze a binary for anti-debugging and anti-VM techniques.

    Args:
        binary_path: Path to the binary to analyze
        output_format: Format for the output report (json, html, text)

    Returns:
        Report in the specified format
    """
    detector = AntiDebugDetector()

    # Analyze the binary
    await detector.analyze_binary(binary_path)

    # Generate report
    return await detector.generate_report(output_format)


if __name__ == "__main__":
    import sys

    async def main() -> None:
        if len(sys.argv) < 2:
            print(f"Usage: {sys.argv[0]} <binary_path> [output_format]")
            sys.exit(1)

        binary_path = sys.argv[1]
        output_format = sys.argv[2] if len(sys.argv) > 2 else "text"

        try:
            report = await analyze_binary(binary_path, output_format)
            print(report)
        except Exception as e:
            print(f"Error: {e!s}")
            sys.exit(1)

    # Run the main function
    asyncio.run(main())
