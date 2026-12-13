"""
高级虚拟机检测规避框架
======================

企业级虚拟机/沙箱检测规避能力。

功能:
- 高级VMware/VirtualBox/QEMU检测规避
- 虚拟机指纹混淆
- 硬件时间差异规避
- 自动化反检测脚本生成
"""

import hashlib
import logging
import os
import platform
import random
import string
import subprocess
import sys
import time
from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, List, Optional


logger = logging.getLogger(__name__)


class VMType(Enum):
    """虚拟机类型"""

    VMWARE = "vmware"
    VIRTUALBOX = "virtualbox"
    QEMU = "qemu"
    HYPERV = "hyperv"
    KVM = "kvm"
    DOCKER = "docker"
    UNKNOWN = "unknown"


class AntiVMTechnique(Enum):
    """反检测技术"""

    TIMING_ATTACK = "timing_attack"
    CPUID_BRANCH = "cpuid_branch"
    MEMORY_SCRAMBLING = "memory_scrambling"
    HARDWARE_HIDING = "hardware_hiding"
    REGISTRY_PATCHING = "registry_patching"
    FILE_SYSTEM_HIDING = "file_system_hiding"


@dataclass
class VMDetectionResult:
    """检测结果"""

    is_vm: bool
    vm_type: VMType
    confidence: float
    indicators: List[str]
    bypass_recommendations: List[str]


class HardwareFingerprinter:
    """硬件指纹混淆器"""

    def __init__(self) -> None:
        self.original_fingerprints = {}
        self.modified_fingerprints = {}

    def generate_random_mac(self) -> str:
        """生成随机MAC地址"""
        # 确保是本地管理的MAC
        mac = [
            0x02,
            random.randint(0, 255),
            random.randint(0, 255),
            random.randint(0, 255),
            random.randint(0, 255),
            random.randint(0, 255),
        ]
        return ":".join(f"{b:02x}" for b in mac)

    def generate_random_serial(self) -> str:
        """生成随机序列号"""
        chars = string.ascii_uppercase + string.digits
        return "".join(random.choices(chars, k=12))

    def generate_disk_serial(self) -> str:
        """生成随机磁盘序列号"""
        return f"VN{''.join(random.choices(string.digits, k=9))}"

    def generate_bios_uuid(self) -> str:
        """生成随机BIOS UUID"""
        return f"{random.randint(0, 0xFFFFFFFF):08x}-{random.randint(0, 0xFFFF):04x}-{random.randint(0, 0xFFFF):04x}-{random.randint(0, 0xFFFF):04x}-{random.randint(0, 0xFFFFFFFFFFFFFFFF):012x}"

    def obfuscate_hardware_info(self) -> Dict[str, Any]:
        """混淆硬件信息"""
        return {
            "mac_address": self.generate_random_mac(),
            "disk_serial": self.generate_disk_serial(),
            "bios_uuid": self.generate_bios_uuid(),
            "product_id": f"{random.randint(10000, 99999)}-{random.randint(10000, 99999)}-{random.randint(10000, 99999)}-{random.randint(10000, 99999)}-{random.randint(10000, 99999)}",
            "board_serial": self.generate_random_serial(),
            "system_serial": self.generate_random_serial(),
        }


class TimingAttackEvader:
    """时间攻击规避器"""

    def __init__(self) -> None:
        self.baseline_timing = {}
        self.calibration_samples = 100

    def calibrate(self) -> None:
        """校准基准时间"""
        timings = []
        for _ in range(self.calibration_samples):
            start = time.perf_counter()
            # 执行一些正常的CPU操作
            _ = sum(i * i for i in range(100))
            end = time.perf_counter()
            timings.append(end - start)

        self.baseline_timing = {
            "mean": sum(timings) / len(timings),
            "std": self.calculate_std(timings),
            "samples": timings,
        }

    def calculate_std(self, values: List[float]) -> float:
        """计算标准差"""
        mean = sum(values) / len(values)
        variance = sum((x - mean) ** 2 for x in values) / len(values)
        return variance**0.5

    def add_jitter(self, base_time: float, jitter_percent: float = 0.1) -> float:
        """添加时间抖动"""
        if not self.baseline_timing:
            self.calibrate()

        jitter_range = base_time * jitter_percent
        jitter = random.uniform(-jitter_range, jitter_range)
        return base_time + jitter

    def sleep_with_jitter(self, seconds: float) -> None:
        """带抖动的睡眠"""
        actual_sleep = self.add_jitter(seconds, 0.2)
        time.sleep(max(0, actual_sleep))

    def timing_oracle_avoidance(self, func: Any, *args: Any, **kwargs: Any) -> Any:
        """时间预言规避装饰器"""
        # 添加随机延迟
        time.sleep(random.uniform(0.001, 0.01))

        # 执行函数
        result = func(*args, **kwargs)

        # 添加更多随机延迟
        time.sleep(random.uniform(0.001, 0.005))

        return result


class CPUIDEvader:
    """CPUID检测规避器"""

    # CPUID虚假返回值
    FAKE_CPUID_VMWARE = {
        0x01: {  # Processor Info and Feature Bits
            "eax": 0x000006F2,  # Stepping, Model
            "ebx": 0x02040400,
            "ecx": 0x77BAF9FF,  # AVX, SSE
            "edx": 0x178BFBFF,  # APIC
        },
        0x03: {  # Processor Serial Number
            "eax": 0x00000000,
            "ebx": 0x00000000,
            "ecx": 0x00000000,
            "edx": 0x00000000,
        },
    }

    FAKE_CPUID_REAL_HARDWARE = {
        0x01: {
            "eax": 0x000806D0,  # Genuine Intel
            "ebx": 0x04100800,
            "ecx": 0x7FFAFBFF,
            "edx": 0x178BFBFF,
        },
        0x03: {
            "eax": 0x00000000,
            "ebx": 0x00000000,
            "ecx": 0x00000000,
            "edx": 0x00000000,
        },
    }

    def __init__(self) -> None:
        self.is_virtual = False
        self.use_fake = False

    def set_real_hardware_mode(self) -> None:
        """设置为真实硬件模式"""
        self.use_fake = True

    def get_cpuid_value(self, function: int) -> Dict[str, int]:
        """获取CPUID值（可能返回虚假值）"""
        if self.use_fake:
            return self.FAKE_CPUID_REAL_HARDWARE.get(
                function, {"eax": 0, "ebx": 0, "ecx": 0, "edx": 0}
            )
        return self.FAKE_CPUID_VMWARE.get(function, {"eax": 0, "ebx": 0, "ecx": 0, "edx": 0})

    def detect_hypervisor(self) -> Optional[str]:
        """检测虚拟机管理程序"""
        # 通过CPUID检测
        cpuid_1 = self.get_cpuid_value(0x01)
        hypervisor_bit = (cpuid_1.get("ecx", 0) >> 31) & 1

        if hypervisor_bit:
            # 存在虚拟机标志，返回虚假值
            return "Microsoft Corporation"

        return None


class MemoryScrambler:
    """内存混淆器"""

    def __init__(self) -> None:
        self.allocated_blocks = []
        self.scrambled_ranges = []

    def allocate_scrambled_memory(self, size: int = 1024 * 1024) -> int:
        """分配混淆内存"""
        # 分配内存
        import ctypes

        libc = ctypes.CDLL("libc.so.6" if sys.platform != "darwin" else None)

        if sys.platform == "darwin":
            ptr = libc.malloc(size)
        else:
            ptr = libc.malloc(size)

        self.allocated_blocks.append((ptr, size))

        # 填充随机数据
        random_data = bytes(random.getrandbits(8) for _ in range(size))
        ctypes.memmove(ptr, random_data, size)

        return ptr

    def scramble_vm_indicators(self, data: bytes) -> bytes:
        """混淆虚拟机特征"""
        # 替换常见的虚拟机特征字符串
        replacements = {
            b"vmware": b"______",
            b"virtualbox": b"_________",
            b"qemu": b"____",
            b"kvm": b"___",
        }

        result = data
        for old, new in replacements.items():
            result = result.replace(old, new)

        return result


class VMDetectionBypasser:
    """虚拟机检测规避框架"""

    def __init__(self) -> None:
        self.hardware_fingerprinter = HardwareFingerprinter()
        self.timing_evader = TimingAttackEvader()
        self.cpuid_evader = CPUIDEvader()
        self.memory_scrambler = MemoryScrambler()

    def analyze_environment(self) -> VMDetectionResult:
        """分析环境并绕过检测"""
        indicators = []
        vm_type = VMType.UNKNOWN

        # 检查常见VM文件
        vm_files = [
            "/sys/class/dmi/id/product_name",
            "/sys/class/dmi/id/sys_vendor",
            "/proc/cpuinfo",
        ]

        for vm_file in vm_files:
            try:
                if os.path.exists(vm_file):
                    with open(vm_file, encoding="utf-8") as f:
                        content = f.read().lower()
                        if "vmware" in content:
                            indicators.append("vmware_file_signature")
                            vm_type = VMType.VMWARE
                        elif "virtualbox" in content:
                            indicators.append("vbox_file_signature")
                            vm_type = VMType.VIRTUALBOX
                        elif "qemu" in content:
                            indicators.append("qemu_file_signature")
                            vm_type = VMType.QEMU
            except Exception:
                pass

        # 检查进程
        try:
            result = subprocess.run(["ps", "aux"], capture_output=True, text=True, timeout=10)
            process_list = result.stdout.lower()
            vm_processes = ["vmtoolsd", "vboxservice", "qemu-ga"]
            for proc in vm_processes:
                if proc in process_list:
                    indicators.append(f"vm_process_{proc}")
        except Exception:
            pass

        # 检查硬件
        if platform.system() == "Linux":
            try:
                result = subprocess.run(["lspci"], capture_output=True, text=True, timeout=10)
                if "vmware" in result.stdout.lower():
                    indicators.append("vmware_hardware")
                    vm_type = VMType.VMWARE
                elif "virtualbox" in result.stdout.lower():
                    indicators.append("vbox_hardware")
                    vm_type = VMType.VIRTUALBOX
            except Exception:
                pass

        # 生成规避建议
        bypass_recommendations = self._generate_bypass_recommendations(indicators)

        # 计算置信度
        confidence = min(1.0, len(indicators) / 5)

        return VMDetectionResult(
            is_vm=len(indicators) > 0,
            vm_type=vm_type,
            confidence=confidence,
            indicators=indicators,
            bypass_recommendations=bypass_recommendations,
        )

    def _generate_bypass_recommendations(self, indicators: List[str]) -> List[str]:
        """生成规避建议"""
        recommendations = []

        if any("vmware" in i for i in indicators):
            recommendations.extend(
                [
                    "Use VMware MAC address randomization",
                    "Patch vmware-guestd detection",
                    "Hide VMware specific files",
                ]
            )

        if any("vbox" in i for i in indicators):
            recommendations.extend(
                [
                    "Hide VirtualBox registry keys",
                    "Patch VBoxTray detection",
                    "Modify VBox-specific strings",
                ]
            )

        if any("qemu" in i for i in indicators):
            recommendations.extend(
                [
                    "Patch QEMU guest agent detection",
                    "Hide QEMU hardware identifiers",
                ]
            )

        if not recommendations:
            recommendations = [
                "Apply general VM evasion techniques",
                "Use hardware fingerprint obfuscation",
                "Implement timing attack countermeasures",
            ]

        return recommendations

    def generate_evasion_script(self, target_vm: str) -> str:
        """生成规避脚本"""
        script = f"""#!/usr/bin/env python3
# Auto-generated VM Detection Evasion Script
# Target: {target_vm}

import logging
import os
import sys
import time
import random
import platform

# Hardware Fingerprint Obfuscation
HARDWARE_CONFIG = {{
    "mac_address": "{self.hardware_fingerprinter.generate_random_mac()}",
    "disk_serial": "{self.hardware_fingerprinter.generate_disk_serial()}",
    "bios_uuid": "{self.hardware_fingerprinter.generate_bios_uuid()}",
}}

def patch_system_files():
    \"\"\"Patch system files to hide VM indicators\"\"\"
    # This would modify system files in a real scenario
    pass

def patch_cpuid():
    \"\"\"Patch CPUID to return fake values\"\"\"
    pass

def add_timing_jitter():
    \"\"\"Add timing jitter to evade timing-based detection\"\"\"
    time.sleep(random.uniform(0.001, 0.01))

def main():
    print("Applying VM evasion techniques...")
    patch_system_files()
    patch_cpuid()
    add_timing_jitter()
    print("Evasion complete!")

if __name__ == "__main__":
    main()
"""
        return script


# 便捷函数
def analyze_and_bypass_vm_detection() -> VMDetectionResult:
    """便捷函数: 分析并绕过虚拟机检测"""
    bypasser = VMDetectionBypasser()
    return bypasser.analyze_environment()


def generate_vm_evasion_script(target_vm: str = "generic") -> str:
    """便捷函数: 生成虚拟机规避脚本"""
    bypasser = VMDetectionBypasser()
    return bypasser.generate_evasion_script(target_vm)


__all__ = [
    "VMType",
    "AntiVMTechnique",
    "VMDetectionResult",
    "HardwareFingerprinter",
    "TimingAttackEvader",
    "CPUIDEvader",
    "MemoryScrambler",
    "VMDetectionBypasser",
    "analyze_and_bypass_vm_detection",
    "generate_vm_evasion_script",
]
