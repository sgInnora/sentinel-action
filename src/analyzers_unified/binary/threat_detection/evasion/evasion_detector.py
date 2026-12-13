#!/usr/bin/env python3
"""
Sandbox and Dynamic Analysis Evasion Detection Module.

This module implements detection capabilities for techniques used to evade
sandbox analysis and dynamic analysis environments.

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
logger = logging.getLogger("evasion_detector")
handler = logging.StreamHandler()
formatter = logging.Formatter("%(asctime)s - %(name)s - %(levelname)s - %(message)s")
handler.setFormatter(formatter)
logger.addHandler(handler)
logger.setLevel(logging.INFO)


class EvasionType(enum.Enum):
    """Enumeration of different sandbox and dynamic analysis evasion techniques."""

    # Time-based evasions
    SLEEP_EVASION = "sleep_evasion"
    LONG_DELAY = "long_delay"
    TIME_ACCELERATION = "time_acceleration"
    TIME_QUERY = "time_query"
    TIME_STAMPS = "time_stamps"

    # User interaction requirements
    USER_INTERACTION = "user_interaction"
    MOUSE_MOVEMENT = "mouse_movement"
    KEYBOARD_INPUT = "keyboard_input"
    CLICK_REQUIREMENT = "click_requirement"
    CAPTCHA_REQUIREMENT = "captcha_requirement"

    # Environment detection
    ENVIRONMENT_DETECTION = "environment_detection"
    PROCESS_ENUMERATION = "process_enumeration"
    FILE_EXISTENCE = "file_existence"
    REGISTRY_CHECK = "registry_check"
    MEMORY_CHECK = "memory_check"
    HOSTNAME_CHECK = "hostname_check"
    USERNAME_CHECK = "username_check"
    DISK_SIZE_CHECK = "disk_size_check"

    # Network-based evasions
    NETWORK_CONNECTIVITY = "network_connectivity"
    DNS_VERIFICATION = "dns_verification"
    HTTP_REQUEST = "http_request"
    DOMAIN_GENERATION = "domain_generation"
    NETWORK_FINGERPRINTING = "network_fingerprinting"

    # Execution flow evasions
    CONDITIONAL_EXECUTION = "conditional_execution"
    DELAYED_EXECUTION = "delayed_execution"
    EXTERNAL_TRIGGER = "external_trigger"
    CONTEXT_AWARENESS = "context_awareness"

    # Anti-analysis techniques
    ANTI_MONITORING = "anti_monitoring"
    ANTI_HOOKING = "anti_hooking"
    API_UNHOOKING = "api_unhooking"
    DIRECT_SYSCALL = "direct_syscall"
    DLL_HOLLOWING = "dll_hollowing"

    # Fingerprinting
    SANDBOX_FINGERPRINTING = "sandbox_fingerprinting"
    ANALYSIS_TOOL_DETECTION = "analysis_tool_detection"


@dataclass
class EvasionEvidence:
    """Evidence of evasion technique detection."""

    technique_type: EvasionType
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


class EvasionDetector:
    """Detector for sandbox and dynamic analysis evasion techniques in binaries."""

    def __init__(self, deep_analysis: bool = True, enable_r2: bool = True) -> None:
        """Initialize the evasion detector.

        Args:
            deep_analysis: Whether to perform deep analysis using available tools
            enable_r2: Whether to use radare2 for analysis if available
        """
        self.deep_analysis = deep_analysis
        self.enable_r2 = enable_r2 and HAS_R2
        self.current_os = platform.system().lower()
        self.evidence_list: List[EvasionEvidence] = []

        # Initialize signatures for static detection
        self._init_signatures()

        logger.info(
            f"EvasionDetector initialized (OS: {self.current_os}, "
            f"deep_analysis: {deep_analysis}, r2: {self.enable_r2})"
        )

    def _init_signatures(self) -> None:
        """Initialize signatures for detecting evasion techniques."""
        # Time-based evasion signatures
        self.time_signatures = {
            EvasionType.SLEEP_EVASION: [
                rb"Sleep\x00",
                rb"NtDelayExecution",
                rb"SleepEx\x00",
                rb"usleep\x00",
                rb"nanosleep\x00",
                rb"sleep\x00",
                rb"WaitForSingleObject",
                rb"SetWaitableTimer",
            ],
            EvasionType.TIME_QUERY: [
                rb"GetTickCount",
                rb"GetSystemTime",
                rb"QueryPerformanceCounter",
                rb"GetLocalTime",
                rb"timeGetTime",
                rb"time\x00",
                rb"gettimeofday",
                rb"clock_gettime",
            ],
            EvasionType.TIME_ACCELERATION: [
                rb"rdtsc",  # x86 time-stamp counter
                rb"cpuid",  # Used with rdtsc to prevent reordering
            ],
        }

        # User interaction signatures
        self.user_interaction_signatures = {
            EvasionType.USER_INTERACTION: [
                rb"GetAsyncKeyState",
                rb"GetKeyState",
                rb"GetKeyboardState",
                rb"GetRawInputData",
                rb"GetCursorPos",
                rb"GetMouseMovePointsEx",
                rb"GetCapture",
                rb"ScreenToClient",
                rb"ClientToScreen",
            ],
            EvasionType.MOUSE_MOVEMENT: [
                rb"mouse_event",
                rb"GetCursorPos",
                rb"SetCursorPos",
                rb"GetMouseMovePoints",
                rb"MOUSEEVENTF_MOVE",
            ],
            EvasionType.KEYBOARD_INPUT: [
                rb"keybd_event",
                rb"GetKeyboardState",
                rb"GetAsyncKeyState",
                rb"GetKeyState",
                rb"MapVirtualKey",
                rb"VK_",  # Virtual key codes
                rb"SendInput",
            ],
            EvasionType.CLICK_REQUIREMENT: [
                rb"ButtonDown",
                rb"ButtonUp",
                rb"OnClick",
                rb"MOUSEEVENTF_LEFTDOWN",
                rb"MOUSEEVENTF_LEFTUP",
                rb"MOUSEEVENTF_RIGHTDOWN",
                rb"MOUSEEVENTF_RIGHTUP",
            ],
        }

        # Environment detection signatures
        self.environment_signatures = {
            EvasionType.PROCESS_ENUMERATION: [
                rb"CreateToolhelp32Snapshot",
                rb"Process32First",
                rb"Process32Next",
                rb"EnumProcesses",
                rb"GetModuleBaseName",
                rb"readdir",  # Linux /proc browsing
                rb"opendir",  # Linux /proc browsing
                rb"/proc/",  # Linux process info
                rb"sysctl",  # BSD/macOS process listing
            ],
            EvasionType.FILE_EXISTENCE: [
                rb"PathFileExists",
                rb"GetFileAttributes",
                rb"FindFirstFile",
                rb"access\x00",
                rb"stat\x00",
                rb"CreateFile",
                rb"NtOpenFile",
                rb"open\x00",
                rb"fopen\x00",
                rb"WinExec",
                rb"ShellExecute",
            ],
            EvasionType.REGISTRY_CHECK: [
                rb"RegOpenKeyEx",
                rb"RegQueryValueEx",
                rb"RegGetValue",
                rb"NtQueryKey",
                rb"HKEY_LOCAL_MACHINE",
                rb"registry",
            ],
            EvasionType.MEMORY_CHECK: [
                rb"GlobalMemoryStatusEx",
                rb"GetPhysicallyInstalledSystemMemory",
                rb"sysinfo\x00",  # Linux memory info
                rb"sysconf\x00",  # POSIX memory info
            ],
            EvasionType.HOSTNAME_CHECK: [
                rb"GetComputerName",
                rb"gethostname",
                rb"uname\x00",
            ],
            EvasionType.USERNAME_CHECK: [
                rb"GetUserName",
                rb"getlogin",
                rb"getpwuid",
                rb"whoami",
            ],
            EvasionType.DISK_SIZE_CHECK: [
                rb"GetDiskFreeSpaceEx",
                rb"GetDiskFreeSpace",
                rb"statvfs\x00",
                rb"GetDriveType",
            ],
        }

        # Network-based evasion signatures
        self.network_signatures = {
            EvasionType.NETWORK_CONNECTIVITY: [
                rb"InternetCheckConnection",
                rb"InternetGetConnectedState",
                rb"socket\x00",
                rb"connect\x00",
                rb"gethostbyname",
                rb"getaddrinfo",
                rb"inet_addr",
            ],
            EvasionType.DNS_VERIFICATION: [
                rb"DnsQuery",
                rb"gethostbyname",
                rb"getaddrinfo",
                rb"GetHostEntry",
                rb"nslookup",
                rb"dig\x00",
            ],
            EvasionType.HTTP_REQUEST: [
                rb"HttpOpenRequest",
                rb"HttpSendRequest",
                rb"WinHttpOpen",
                rb"URLDownloadToFile",
                rb"libcurl",
                rb"curl_",
                rb"wget\x00",
                rb"http://",
                rb"https://",
            ],
            EvasionType.DOMAIN_GENERATION: [
                rb"srand\x00",
                rb"rand\x00",
                rb"random\x00",
                rb"srandom\x00",
                rb"GetSystemTime",  # Often used for DGA seed
                rb"GetTickCount",  # Often used for DGA seed
            ],
        }

        # Anti-analysis signatures
        self.anti_analysis_signatures = {
            EvasionType.ANTI_MONITORING: [
                rb"SetUnhandledExceptionFilter",
                rb"AddVectoredExceptionHandler",
                rb"NtSetInformationThread",
                rb"VirtualProtect",
                rb"VirtualAlloc",
                rb"NtProtectVirtualMemory",
                rb"mprotect\x00",
            ],
            EvasionType.ANTI_HOOKING: [
                rb"GetProcAddress",
                rb"LoadLibrary",
                rb"FreeLibrary",
                rb"dlopen\x00",
                rb"dlsym\x00",
                rb"dlclose\x00",
            ],
            EvasionType.API_UNHOOKING: [
                rb"GetModuleHandle",
                rb"GetModuleFileName",
                rb"GetProcAddress",
                rb"VirtualProtect",
                rb"memcpy\x00",
                rb"memmove\x00",
            ],
            EvasionType.DIRECT_SYSCALL: [
                rb"\x0F\x05",  # syscall instruction (x86_64)
                rb"\xCD\x80",  # int 0x80 (x86 syscall)
                rb"NtQuerySystemInformation",
                rb"NtCreateFile",
                rb"NtOpenFile",
                rb"ZwQuerySystemInformation",
                rb"syscall\x00",
            ],
        }

        # Fingerprinting signatures
        self.fingerprinting_signatures = {
            EvasionType.SANDBOX_FINGERPRINTING: [
                rb"vmware",
                rb"virtualbox",
                rb"qemu",
                rb"VBoxService",
                rb"VMwareService",
                rb"Sandbox",
                rb"SandBox",
                rb"SANDBOX",
                rb"Cuckoo",
                rb"cuckoo",
                rb"SBOXIE",  # Sandboxie
            ],
            EvasionType.ANALYSIS_TOOL_DETECTION: [
                rb"wireshark",
                rb"tcpdump",
                rb"ethereal",
                rb"netstat",
                rb"netmon",
                rb"filemon",
                rb"procmon",
                rb"regmon",
                rb"procexp",
                rb"ProcessHacker",
                rb"ollydbg",
                rb"ImmunityDebugger",
                rb"Windbg",
                rb"IDA",
                rb"gdb\x00",
                rb"radare",
                rb"x64dbg",
                rb"xdbg",
            ],
        }

    async def analyze_binary(self, binary_path: str) -> List[EvasionEvidence]:
        """Analyze a binary for sandbox evasion techniques.

        Args:
            binary_path: Path to the binary to analyze

        Returns:
            List of evidence of evasion techniques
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

            # Check for time-based evasion signatures
            self._check_signatures(binary_path, content, self.time_signatures)

            # Check for user interaction signatures
            self._check_signatures(binary_path, content, self.user_interaction_signatures)

            # Check for environment detection signatures
            self._check_signatures(binary_path, content, self.environment_signatures)

            # Check for network-based evasion signatures
            self._check_signatures(binary_path, content, self.network_signatures)

            # Check for anti-analysis signatures
            self._check_signatures(binary_path, content, self.anti_analysis_signatures)

            # Check for fingerprinting signatures
            self._check_signatures(binary_path, content, self.fingerprinting_signatures)

            # Use LIEF for additional static analysis if available
            if HAS_LIEF:
                await self._lief_analysis(binary_path)

        except Exception as e:
            logger.error(f"Error during static analysis: {e!s}")

    def _check_signatures(
        self, binary_path: str, content: bytes, signature_dict: Dict[EvasionType, List[bytes]]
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
                        evidence = EvasionEvidence(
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

            # Check for imported functions that might be used for evasion
            for imp in binary.imports:
                # Time-based evasion APIs
                if any(
                    api in imp.name
                    for api in [
                        "Sleep",
                        "WaitFor",
                        "Delay",
                        "GetTickCount",
                        "QueryPerformanceCounter",
                        "GetSystemTime",
                    ]
                ):
                    tech_map = {
                        "Sleep": EvasionType.SLEEP_EVASION,
                        "WaitFor": EvasionType.SLEEP_EVASION,
                        "Delay": EvasionType.SLEEP_EVASION,
                        "GetTickCount": EvasionType.TIME_QUERY,
                        "QueryPerformanceCounter": EvasionType.TIME_QUERY,
                        "GetSystemTime": EvasionType.TIME_QUERY,
                    }

                    # Determine the technique type based on the API name
                    technique = None
                    for api_prefix, tech_type in tech_map.items():
                        if api_prefix in imp.name:
                            technique = tech_type
                            break

                    if technique:
                        evidence = EvasionEvidence(
                            technique_type=technique,
                            binary_path=binary_path,
                            description=f"Imported function {imp.name} often used for {technique.value}",
                            confidence=0.8,  # Higher confidence for imported functions
                            function_name=imp.name,
                            context={
                                "imported_from": getattr(imp, "library", "unknown"),
                                "import_type": "function",
                            },
                        )
                        self.evidence_list.append(evidence)
                        logger.info(f"Found evasion-related import: {imp.name}")

                # User interaction APIs
                if any(
                    api in imp.name
                    for api in [
                        "GetCursorPos",
                        "GetAsyncKeyState",
                        "GetKeyState",
                        "SetCursorPos",
                        "mouse_event",
                        "keybd_event",
                    ]
                ):
                    tech_map = {
                        "GetCursorPos": EvasionType.MOUSE_MOVEMENT,
                        "SetCursorPos": EvasionType.MOUSE_MOVEMENT,
                        "mouse_event": EvasionType.MOUSE_MOVEMENT,
                        "GetAsyncKeyState": EvasionType.KEYBOARD_INPUT,
                        "GetKeyState": EvasionType.KEYBOARD_INPUT,
                        "keybd_event": EvasionType.KEYBOARD_INPUT,
                    }

                    # Determine the technique type based on the API name
                    technique = None
                    for api_prefix, tech_type in tech_map.items():
                        if api_prefix in imp.name:
                            technique = tech_type
                            break

                    if technique:
                        evidence = EvasionEvidence(
                            technique_type=technique,
                            binary_path=binary_path,
                            description=f"Imported function {imp.name} often used for {technique.value}",
                            confidence=0.8,
                            function_name=imp.name,
                            context={
                                "imported_from": getattr(imp, "library", "unknown"),
                                "import_type": "function",
                            },
                        )
                        self.evidence_list.append(evidence)
                        logger.info(f"Found user interaction import: {imp.name}")

                # Network-related APIs
                if any(
                    api in imp.name
                    for api in [
                        "InternetOpen",
                        "InternetConnect",
                        "HttpOpen",
                        "WinHttp",
                        "socket",
                        "connect",
                        "gethostbyname",
                    ]
                ):
                    evidence = EvasionEvidence(
                        technique_type=EvasionType.NETWORK_CONNECTIVITY,
                        binary_path=binary_path,
                        description=f"Imported function {imp.name} related to network connectivity",
                        confidence=0.7,
                        function_name=imp.name,
                        context={
                            "imported_from": getattr(imp, "library", "unknown"),
                            "import_type": "function",
                        },
                    )
                    self.evidence_list.append(evidence)
                    logger.info(f"Found network-related import: {imp.name}")

                # Environment detection APIs
                if any(
                    api in imp.name
                    for api in [
                        "CreateToolhelp32Snapshot",
                        "Process32",
                        "EnumProcesses",
                        "RegOpenKey",
                        "RegQuery",
                        "GlobalMemoryStatus",
                        "GetComputerName",
                        "GetUserName",
                    ]
                ):
                    tech_map = {
                        "CreateToolhelp32Snapshot": EvasionType.PROCESS_ENUMERATION,
                        "Process32": EvasionType.PROCESS_ENUMERATION,
                        "EnumProcesses": EvasionType.PROCESS_ENUMERATION,
                        "RegOpenKey": EvasionType.REGISTRY_CHECK,
                        "RegQuery": EvasionType.REGISTRY_CHECK,
                        "GlobalMemoryStatus": EvasionType.MEMORY_CHECK,
                        "GetComputerName": EvasionType.HOSTNAME_CHECK,
                        "GetUserName": EvasionType.USERNAME_CHECK,
                    }

                    # Determine the technique type based on the API name
                    technique = None
                    for api_prefix, tech_type in tech_map.items():
                        if api_prefix in imp.name:
                            technique = tech_type
                            break

                    if technique:
                        evidence = EvasionEvidence(
                            technique_type=technique,
                            binary_path=binary_path,
                            description=f"Imported function {imp.name} often used for {technique.value}",
                            confidence=0.85,
                            function_name=imp.name,
                            context={
                                "imported_from": getattr(imp, "library", "unknown"),
                                "import_type": "function",
                            },
                        )
                        self.evidence_list.append(evidence)
                        logger.info(f"Found environment detection import: {imp.name}")

            # Additional checks can be implemented here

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

                        # Check for evasion patterns in the disassembly
                        if "ops" in disasm_json:
                            await self._analyze_disassembly(
                                binary_path, func_name, func_addr, disasm_json["ops"]
                            )
                    except json.JSONDecodeError:
                        logger.warning(f"Could not parse r2 disassembly for function: {func_name}")

                # Look for strings that may indicate evasion techniques
                strings = r2.cmdj("izj")
                if strings:
                    for string in strings:
                        string_value = string.get("string", "")
                        string_type = string.get("type", "")
                        string_offset = string.get("vaddr", 0)

                        if not string_value:
                            continue

                        await self._analyze_string(binary_path, string_value, string_offset)

        except Exception as e:
            logger.error(f"Error during radare2 analysis: {e!s}")

    async def _analyze_disassembly(
        self, binary_path: str, func_name: str, func_addr: int, ops: List[Dict]
    ):
        """Analyze disassembled code for evasion patterns.

        Args:
            binary_path: Path to the binary
            func_name: Function name
            func_addr: Function address
            ops: Disassembled operations
        """
        # Patterns to look for in disassembly
        api_calls = []
        sleep_pattern = []
        process_enum_pattern = []
        time_check_pattern = []

        # Track consecutive instructions
        for i, op in enumerate(ops):
            instr = op.get("disasm", "").lower()
            opcode = op.get("bytes", "")

            # Sleep API calls
            if "sleep" in instr or "wait" in instr or "delay" in instr:
                api_calls.append(("sleep", i, op))

                # Check for sleep pattern (long delay)
                if i > 0 and i < len(ops) - 1:
                    prev_op = ops[i - 1]
                    prev_instr = prev_op.get("disasm", "").lower()

                    # Look for large constants before sleep calls
                    if "mov" in prev_instr and any(
                        x in prev_instr for x in ["eax", "rax", "ecx", "rcx"]
                    ):
                        # Try to extract the constant value
                        try:
                            # Handle different formats like '0x3e8', '1000', etc.
                            const_match = re.search(r"(?:0x[0-9a-f]+|[0-9]+)", prev_instr)
                            if const_match:
                                const_str = const_match.group(0)
                                const_val = int(const_str, 0 if const_str.startswith("0x") else 10)

                                # Check if it's a long delay (over 5 seconds)
                                if const_val > 5000:  # Assuming milliseconds
                                    sleep_pattern.append((i - 1, i))

                                    evidence = EvasionEvidence(
                                        technique_type=EvasionType.LONG_DELAY,
                                        binary_path=binary_path,
                                        description=f"Long sleep delay detected in function {func_name}",
                                        confidence=0.85,
                                        offset=op.get("offset", 0),
                                        function_name=func_name,
                                        disassembly=f"{prev_instr}\n{instr}",
                                        context={
                                            "function_address": func_addr,
                                            "instruction_bytes": opcode,
                                            "delay_value": const_val,
                                        },
                                    )
                                    self.evidence_list.append(evidence)
                                    logger.info(f"Found long sleep delay: {const_val}ms")
                        except Exception:
                            pass

            # Time-related API calls
            if any(x in instr for x in ["gettickcount", "gettime", "queryperformance", "rdtsc"]):
                api_calls.append(("time", i, op))
                time_check_pattern.append((i, op))

                # Check for time diff calculations (common in sandbox evasion)
                # This is a simplistic check, real analysis would be more complex
                for j in range(1, min(10, len(ops) - i)):
                    if i + j < len(ops):
                        next_op = ops[i + j]
                        next_instr = next_op.get("disasm", "").lower()

                        if "sub" in next_instr and any(
                            x in next_instr for x in ["eax", "rax", "ecx", "rcx"]
                        ):
                            time_check_pattern.append((i + j, next_op))

                            evidence = EvasionEvidence(
                                technique_type=EvasionType.TIME_ACCELERATION,
                                binary_path=binary_path,
                                description=f"Time difference check detected in function {func_name}",
                                confidence=0.8,
                                offset=op.get("offset", 0),
                                function_name=func_name,
                                disassembly=f"{instr}\n{next_instr}",
                                context={
                                    "function_address": func_addr,
                                    "instruction_bytes": opcode,
                                },
                            )
                            self.evidence_list.append(evidence)
                            logger.info(f"Found time difference check in function {func_name}")
                            break

            # Process enumeration
            if any(x in instr for x in ["createtoolhelp32snapshot", "process32", "enumprocess"]):
                api_calls.append(("process_enum", i, op))
                process_enum_pattern.append((i, op))

                evidence = EvasionEvidence(
                    technique_type=EvasionType.PROCESS_ENUMERATION,
                    binary_path=binary_path,
                    description=f"Process enumeration detected in function {func_name}",
                    confidence=0.85,
                    offset=op.get("offset", 0),
                    function_name=func_name,
                    disassembly=instr,
                    context={
                        "function_address": func_addr,
                        "instruction_bytes": opcode,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found process enumeration in function {func_name}")

            # Direct syscall (common in anti-monitoring techniques)
            if "syscall" in instr or "int 0x80" in instr or "int 0x2e" in instr:
                evidence = EvasionEvidence(
                    technique_type=EvasionType.DIRECT_SYSCALL,
                    binary_path=binary_path,
                    description=f"Direct syscall detected in function {func_name}",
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
                logger.info(f"Found direct syscall in function {func_name}")

            # VirtualProtect (common in anti-hooking techniques)
            if "virtualprotect" in instr:
                evidence = EvasionEvidence(
                    technique_type=EvasionType.API_UNHOOKING,
                    binary_path=binary_path,
                    description=f"Potential API unhooking with VirtualProtect in function {func_name}",
                    confidence=0.8,
                    offset=op.get("offset", 0),
                    function_name=func_name,
                    disassembly=instr,
                    context={
                        "function_address": func_addr,
                        "instruction_bytes": opcode,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found potential API unhooking in function {func_name}")

    async def _analyze_string(
        self, binary_path: str, string_value: str, string_offset: int
    ) -> None:
        """Analyze strings for indicators of evasion techniques.

        Args:
            binary_path: Path to the binary
            string_value: String value to analyze
            string_offset: Offset of the string in the binary
        """
        string_lower = string_value.lower()

        # Check for sandbox detection strings
        sandbox_strings = [
            "sandbox",
            "cuckoo",
            "vmware",
            "virtualbox",
            "virtual machine",
            "qemu",
            "vbox",
            "sandboxie",
            "wineyes",
            "wine_get_unix_file_name",
        ]
        for sandbox_str in sandbox_strings:
            if sandbox_str in string_lower:
                evidence = EvasionEvidence(
                    technique_type=EvasionType.SANDBOX_FINGERPRINTING,
                    binary_path=binary_path,
                    description=f"Sandbox detection string found: '{string_value}'",
                    confidence=0.85,
                    offset=string_offset,
                    context={
                        "string_value": string_value,
                        "matched_pattern": sandbox_str,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found sandbox detection string: '{string_value}'")
                break

        # Check for analysis tool detection strings
        analysis_tool_strings = [
            "wireshark",
            "ollydbg",
            "immunity debugger",
            "windbg",
            "x64dbg",
            "ida pro",
            "radare",
            "ghidra",
            "binary ninja",
            "process explorer",
            "process monitor",
            "process hacker",
            "regmon",
            "filemon",
        ]
        for tool_str in analysis_tool_strings:
            if tool_str in string_lower:
                evidence = EvasionEvidence(
                    technique_type=EvasionType.ANALYSIS_TOOL_DETECTION,
                    binary_path=binary_path,
                    description=f"Analysis tool detection string found: '{string_value}'",
                    confidence=0.85,
                    offset=string_offset,
                    context={
                        "string_value": string_value,
                        "matched_pattern": tool_str,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found analysis tool detection string: '{string_value}'")
                break

        # Check for HTTP/Domain strings (potential C2)
        if ("http://" in string_lower or "https://" in string_lower) and ("." in string_lower):
            evidence = EvasionEvidence(
                technique_type=EvasionType.NETWORK_CONNECTIVITY,
                binary_path=binary_path,
                description=f"Network URL found: '{string_value}'",
                confidence=0.7,  # Lower confidence as URLs might be legitimate
                offset=string_offset,
                context={
                    "string_value": string_value,
                },
            )
            self.evidence_list.append(evidence)
            logger.info(f"Found network URL: '{string_value}'")

        # Check for registry paths (environment checks)
        if "hkey_" in string_lower or "\\registry\\" in string_lower:
            evidence = EvasionEvidence(
                technique_type=EvasionType.REGISTRY_CHECK,
                binary_path=binary_path,
                description=f"Registry path found: '{string_value}'",
                confidence=0.75,
                offset=string_offset,
                context={
                    "string_value": string_value,
                },
            )
            self.evidence_list.append(evidence)
            logger.info(f"Found registry path: '{string_value}'")

        # Check for process names (process enumeration)
        process_indicators = [
            "\\system32\\",
            "explorer.exe",
            "csrss.exe",
            "services.exe",
            "svchost.exe",
            "lsass.exe",
            "taskmgr.exe",
            "procexp.exe",
        ]
        for proc_str in process_indicators:
            if proc_str in string_lower:
                evidence = EvasionEvidence(
                    technique_type=EvasionType.PROCESS_ENUMERATION,
                    binary_path=binary_path,
                    description=f"Process path string found: '{string_value}'",
                    confidence=0.75,
                    offset=string_offset,
                    context={
                        "string_value": string_value,
                        "matched_pattern": proc_str,
                    },
                )
                self.evidence_list.append(evidence)
                logger.info(f"Found process path string: '{string_value}'")
                break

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

                    # Check for syscall instructions
                    if mnemonic == "syscall" or (mnemonic == "int" and op_str in ["0x80", "0x2e"]):
                        evidence = EvasionEvidence(
                            technique_type=EvasionType.DIRECT_SYSCALL,
                            binary_path=binary_path,
                            description="Direct syscall instruction found, possible anti-monitoring technique",
                            confidence=0.85,
                            offset=address,
                            disassembly=instruction,
                        )
                        self.evidence_list.append(evidence)

                    # Check for rdtsc (time-stamp counter)
                    if mnemonic == "rdtsc":
                        evidence = EvasionEvidence(
                            technique_type=EvasionType.TIME_ACCELERATION,
                            binary_path=binary_path,
                            description="RDTSC instruction found, possible timing check",
                            confidence=0.8,
                            offset=address,
                            disassembly=instruction,
                        )
                        self.evidence_list.append(evidence)

        except Exception as e:
            logger.error(f"Error during Capstone analysis: {e!s}")

    async def generate_report(self, format_type: str = "json") -> str:
        """Generate a report of evasion techniques found.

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
            <title>Sandbox and Dynamic Analysis Evasion Detection Report</title>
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
            <h1>Sandbox and Dynamic Analysis Evasion Detection Report</h1>
            <p>Generated on {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>

            <div class="summary">
                <h2>Summary</h2>
                <p>{summary["description"]}</p>
                <ul>
                    <li><strong>Total Evasion Techniques:</strong> {len(self.evidence_list)}</li>
                    <li><strong>Overall Risk Level:</strong> {summary["risk_level"]}</li>
                    <li><strong>Highest Confidence:</strong> {summary["max_confidence"] * 100:.1f}%</li>
                </ul>

                <h3>Technique Categories</h3>
                <ul>
                    <li><strong>Time-based Evasions:</strong> {summary["technique_categories"].get("time_based", 0)}</li>
                    <li><strong>User Interaction:</strong> {summary["technique_categories"].get("user_interaction", 0)}</li>
                    <li><strong>Environment Detection:</strong> {summary["technique_categories"].get("environment", 0)}</li>
                    <li><strong>Network-based Evasions:</strong> {summary["technique_categories"].get("network", 0)}</li>
                    <li><strong>Anti-Analysis Techniques:</strong> {summary["technique_categories"].get("anti_analysis", 0)}</li>
                    <li><strong>Fingerprinting:</strong> {summary["technique_categories"].get("fingerprinting", 0)}</li>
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
            html += "<h2>No Evasion Techniques Detected</h2>"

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
Sandbox and Dynamic Analysis Evasion Detection Report
====================================================
Generated on {datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}

Summary
-------
{summary["description"]}

- Total Evasion Techniques: {len(self.evidence_list)}
- Overall Risk Level: {summary["risk_level"]}
- Highest Confidence: {summary["max_confidence"] * 100:.1f}%

Technique Categories:
- Time-based Evasions: {summary["technique_categories"].get("time_based", 0)}
- User Interaction: {summary["technique_categories"].get("user_interaction", 0)}
- Environment Detection: {summary["technique_categories"].get("environment", 0)}
- Network-based Evasions: {summary["technique_categories"].get("network", 0)}
- Anti-Analysis Techniques: {summary["technique_categories"].get("anti_analysis", 0)}
- Fingerprinting: {summary["technique_categories"].get("fingerprinting", 0)}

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
            text += "No Evasion Techniques Detected\n"

        return text

    def _generate_summary(self) -> Dict[str, Any]:
        """Generate a summary of the evidence.

        Returns:
            Dictionary with summary information
        """
        # Calculate maximum confidence
        max_confidence = max([e.confidence for e in self.evidence_list], default=0)

        # Determine risk level
        risk_level = "Low"
        if max_confidence >= 0.8 or len(self.evidence_list) >= 5:
            risk_level = "High"
        elif max_confidence >= 0.6 or len(self.evidence_list) >= 3:
            risk_level = "Medium"

        # Count techniques by category
        technique_categories = {
            "time_based": 0,
            "user_interaction": 0,
            "environment": 0,
            "network": 0,
            "anti_analysis": 0,
            "fingerprinting": 0,
        }

        for evidence in self.evidence_list:
            technique = evidence.technique_type
            if technique in [
                EvasionType.SLEEP_EVASION,
                EvasionType.LONG_DELAY,
                EvasionType.TIME_ACCELERATION,
                EvasionType.TIME_QUERY,
                EvasionType.TIME_STAMPS,
            ]:
                technique_categories["time_based"] += 1
            elif technique in [
                EvasionType.USER_INTERACTION,
                EvasionType.MOUSE_MOVEMENT,
                EvasionType.KEYBOARD_INPUT,
                EvasionType.CLICK_REQUIREMENT,
                EvasionType.CAPTCHA_REQUIREMENT,
            ]:
                technique_categories["user_interaction"] += 1
            elif technique in [
                EvasionType.ENVIRONMENT_DETECTION,
                EvasionType.PROCESS_ENUMERATION,
                EvasionType.FILE_EXISTENCE,
                EvasionType.REGISTRY_CHECK,
                EvasionType.MEMORY_CHECK,
                EvasionType.HOSTNAME_CHECK,
                EvasionType.USERNAME_CHECK,
                EvasionType.DISK_SIZE_CHECK,
            ]:
                technique_categories["environment"] += 1
            elif technique in [
                EvasionType.NETWORK_CONNECTIVITY,
                EvasionType.DNS_VERIFICATION,
                EvasionType.HTTP_REQUEST,
                EvasionType.DOMAIN_GENERATION,
                EvasionType.NETWORK_FINGERPRINTING,
            ]:
                technique_categories["network"] += 1
            elif technique in [
                EvasionType.ANTI_MONITORING,
                EvasionType.ANTI_HOOKING,
                EvasionType.API_UNHOOKING,
                EvasionType.DIRECT_SYSCALL,
                EvasionType.DLL_HOLLOWING,
            ]:
                technique_categories["anti_analysis"] += 1
            elif technique in [
                EvasionType.SANDBOX_FINGERPRINTING,
                EvasionType.ANALYSIS_TOOL_DETECTION,
            ]:
                technique_categories["fingerprinting"] += 1

        # Generate description
        description = "No evasion techniques detected."
        if self.evidence_list:
            # Find the most common category
            most_common_category = max(technique_categories.items(), key=lambda x: x[1])
            most_common_name = most_common_category[0].replace("_", " ")
            most_common_count = most_common_category[1]

            description = f"Detected {len(self.evidence_list)} evasion techniques. "

            if most_common_count > 0:
                description += f"The binary primarily uses {most_common_name} evasion techniques. "

            if risk_level == "High":
                description += "The binary shows strong evidence of sandbox evasion behavior, indicating potential malicious intent."
            elif risk_level == "Medium":
                description += "The binary shows moderate evidence of sandbox evasion behavior, which may indicate suspicious code."
            else:
                description += "The binary shows minimal evidence of sandbox evasion behavior."

        return {
            "evidence_count": len(self.evidence_list),
            "max_confidence": max_confidence,
            "risk_level": risk_level,
            "technique_categories": technique_categories,
            "description": description,
        }


async def analyze_binary(binary_path: str, output_format: str = "json") -> str:
    """Analyze a binary for sandbox and dynamic analysis evasion techniques.

    Args:
        binary_path: Path to the binary to analyze
        output_format: Format for the output report (json, html, text)

    Returns:
        Report in the specified format
    """
    detector = EvasionDetector()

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
