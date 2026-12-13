#!/usr/bin/env python3

"""
ARM架构支持插件
=============

提供对ARM/ARM64架构的增强分析支持，包括：
- ARM指令集特定分析
- THUMB模式检测和处理
- ARM64/AArch64支持
- 架构特定的漏洞检测
"""

import asyncio
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional

from ..plugin_base import ArchitecturePlugin, PluginMetadata, PluginPriority, PluginType


class ARMArchitecturePlugin(ArchitecturePlugin):
    """ARM架构支持插件"""

    @property
    def metadata(self) -> PluginMetadata:
        """插件元数据"""
        return PluginMetadata(
            name="arm_architecture",
            version="1.0.0",
            description="ARM/ARM64架构分析增强插件，支持THUMB模式和架构特定漏洞检测",
            author="Innora-Sentinel Team",
            plugin_type=PluginType.ARCHITECTURE,
            priority=PluginPriority.HIGH,
            supported_formats=["elf", "macho", "pe"],
            supported_architectures=["arm", "arm64", "aarch64", "thumb"],
            dependencies=["cmd:r2"],
            created_at=datetime.now(),
        )

    async def _initialize_plugin(self) -> None:
        """初始化ARM架构插件"""
        self.logger.info("初始化ARM架构分析插件")

        # ARM指令集配置
        self.arm_configs = {
            "arm32": {
                "analysis_depth": "aaa",
                "thumb_detection": True,
                "register_tracking": True,
                "syscall_analysis": True,
            },
            "arm64": {
                "analysis_depth": "aaaa",
                "aarch64_features": True,
                "crypto_extensions": True,
                "security_features": True,
            },
        }

        # ARM特定的安全检查规则
        self.security_checks = [
            "stack_protection",
            "heap_protection",
            "return_oriented_programming",
            "instruction_cache_issues",
            "branch_prediction_vulnerabilities",
        ]

    async def _execute_analysis(self, r2_session: Any, context: Dict[str, Any]) -> Dict[str, Any]:
        """执行ARM架构分析"""
        file_path = context.get("file_path", "")
        analysis_options = context.get("analysis_options", {})

        # 检测ARM架构变体
        arch_info = await self.detect_architecture(r2_session, context.get("file_info", {}))

        if not arch_info:
            return {"error": "Unable to detect ARM architecture"}

        # 配置分析参数
        analysis_config = await self.configure_analysis_for_arch(r2_session, arch_info)

        # 执行架构特定分析
        results = {
            "architecture": arch_info,
            "analysis_config": analysis_config,
            "instruction_analysis": await self._analyze_instructions(r2_session),
            "security_analysis": await self._perform_security_analysis(r2_session, arch_info),
            "performance_characteristics": await self._analyze_performance(r2_session, arch_info),
        }

        return results

    async def detect_architecture(
        self, r2_session: Any, file_info: Dict[str, Any]
    ) -> Optional[str]:
        """检测ARM架构变体"""
        try:
            # 使用Radare2命令检测架构
            arch_cmd = "iI~arch"
            arch_output = await self._execute_r2_command(r2_session, arch_cmd)

            # 解析架构信息
            if "arm" in arch_output.lower():
                if "64" in arch_output or "aarch64" in arch_output.lower():
                    return "arm64"
                if "thumb" in arch_output.lower():
                    return "thumb"
                return "arm32"

            return None

        except Exception as e:
            self.logger.error(f"ARM架构检测失败: {e}")
            return None

    async def configure_analysis_for_arch(
        self, r2_session: Any, architecture: str
    ) -> Dict[str, Any]:
        """为ARM架构配置分析参数"""
        config = self.arm_configs.get(architecture, self.arm_configs["arm32"])

        try:
            commands = []

            if architecture == "arm64":
                # ARM64特定配置
                commands.extend(
                    [
                        "e asm.arch=arm",
                        "e asm.bits=64",
                        "e anal.arch=arm",
                        "e anal.cpu=aarch64",
                        "e io.cache=true",
                        "e anal.bb.maxsize=1024",
                    ]
                )

                # 启用AArch64特定功能
                if config.get("aarch64_features"):
                    commands.extend(
                        ["e anal.armthumb=false", "e anal.jmp.indir=true", "e anal.pushret=true"]
                    )

            elif architecture == "arm32":
                # ARM32特定配置
                commands.extend(
                    [
                        "e asm.arch=arm",
                        "e asm.bits=32",
                        "e anal.arch=arm",
                        "e anal.cpu=arm",
                        "e io.cache=true",
                    ]
                )

                # THUMB模式检测
                if config.get("thumb_detection"):
                    commands.append("e anal.armthumb=true")

            elif architecture == "thumb":
                # THUMB模式特定配置
                commands.extend(
                    [
                        "e asm.arch=arm",
                        "e asm.bits=16",
                        "e anal.arch=arm",
                        "e anal.cpu=thumb",
                        "e anal.armthumb=true",
                    ]
                )

            # 执行配置命令
            for cmd in commands:
                await self._execute_r2_command(r2_session, cmd)

            # 执行分析
            analysis_cmd = config.get("analysis_depth", "aaa")
            await self._execute_r2_command(r2_session, analysis_cmd)

            return {
                "architecture": architecture,
                "commands_executed": commands,
                "analysis_depth": analysis_cmd,
                "configuration_successful": True,
            }

        except Exception as e:
            self.logger.error(f"ARM架构配置失败: {e}")
            return {
                "architecture": architecture,
                "configuration_successful": False,
                "error": str(e),
            }

    async def _analyze_instructions(self, r2_session: Any) -> Dict[str, Any]:
        """分析ARM指令特征"""
        try:
            # 获取函数列表
            functions_cmd = "aflj"
            functions_output = await self._execute_r2_command(r2_session, functions_cmd)

            # 分析指令类型分布
            instruction_stats = {
                "total_functions": 0,
                "thumb_functions": 0,
                "arm_functions": 0,
                "mixed_mode_functions": 0,
                "crypto_instructions": 0,
                "vector_instructions": 0,
                "branch_instructions": 0,
                "memory_instructions": 0,
            }

            if functions_output:
                try:
                    import json

                    functions = json.loads(functions_output)
                    instruction_stats["total_functions"] = len(functions)

                    # 分析每个函数的指令特征
                    for func in functions[:10]:  # 限制分析前10个函数以提高性能
                        func_addr = func.get("offset", 0)
                        if func_addr:
                            await self._analyze_function_instructions(
                                r2_session, func_addr, instruction_stats
                            )

                except json.JSONDecodeError:
                    self.logger.warning("无法解析函数JSON输出")

            return instruction_stats

        except Exception as e:
            self.logger.error(f"指令分析失败: {e}")
            return {"error": str(e)}

    async def _analyze_function_instructions(
        self, r2_session: Any, func_addr: int, stats: Dict[str, int]
    ) -> None:
        """分析单个函数的指令"""
        try:
            # 获取函数反汇编
            disasm_cmd = f"pdf @ {func_addr}"
            disasm_output = await self._execute_r2_command(r2_session, disasm_cmd)

            if not disasm_output:
                return

            lines = disasm_output.split("\n")
            thumb_count = 0
            arm_count = 0

            for line in lines:
                if not line.strip():
                    continue

                # 检测THUMB指令 (通常是2字节对齐)
                if "thumb" in line.lower() or len(line.split()) > 2:
                    instr = line.split()[2] if len(line.split()) > 2 else ""

                    # ARM指令特征检测
                    if any(crypto in instr.lower() for crypto in ["aes", "sha", "crypto"]):
                        stats["crypto_instructions"] += 1
                    elif any(vec in instr.lower() for vec in ["neon", "simd", "vector"]):
                        stats["vector_instructions"] += 1
                    elif any(branch in instr.lower() for branch in ["b", "bl", "bx", "blx"]):
                        stats["branch_instructions"] += 1
                    elif any(mem in instr.lower() for mem in ["ldr", "str", "ldm", "stm"]):
                        stats["memory_instructions"] += 1

                    # THUMB/ARM模式检测
                    if "thumb" in line.lower() or (len(instr) > 0 and len(instr) <= 4):
                        thumb_count += 1
                    else:
                        arm_count += 1

            # 更新函数模式统计
            if thumb_count > arm_count:
                stats["thumb_functions"] += 1
            elif arm_count > thumb_count:
                stats["arm_functions"] += 1
            elif thumb_count > 0 and arm_count > 0:
                stats["mixed_mode_functions"] += 1

        except Exception as e:
            self.logger.error(f"函数指令分析失败: {e}")

    async def _perform_security_analysis(
        self, r2_session: Any, architecture: str
    ) -> Dict[str, Any]:
        """执行ARM架构特定的安全分析"""
        security_results = {
            "stack_protection": False,
            "heap_protection": False,
            "code_signing": False,
            "address_space_layout_randomization": False,
            "return_oriented_programming_gadgets": [],
            "potential_vulnerabilities": [],
        }

        try:
            # 检查栈保护
            stack_check = await self._check_stack_protection(r2_session)
            security_results["stack_protection"] = stack_check

            # 检查堆保护
            heap_check = await self._check_heap_protection(r2_session)
            security_results["heap_protection"] = heap_check

            # 检查代码签名（针对iOS/macOS）
            if architecture == "arm64":
                code_sign_check = await self._check_code_signing(r2_session)
                security_results["code_signing"] = code_sign_check

            # ROP gadgets检测
            rop_gadgets = await self._find_rop_gadgets(r2_session, architecture)
            security_results["return_oriented_programming_gadgets"] = rop_gadgets

            # ARM特定漏洞检测
            arm_vulns = await self._detect_arm_vulnerabilities(r2_session, architecture)
            security_results["potential_vulnerabilities"] = arm_vulns

        except Exception as e:
            self.logger.error(f"安全分析失败: {e}")
            security_results["error"] = str(e)

        return security_results

    async def _check_stack_protection(self, r2_session: Any) -> bool:
        """检查栈保护机制"""
        try:
            # 查找栈保护函数
            stack_guard_cmd = "ii~stack"
            output = await self._execute_r2_command(r2_session, stack_guard_cmd)

            return "stack_chk" in output.lower() or "guard" in output.lower()

        except Exception:
            return False

    async def _check_heap_protection(self, r2_session: Any) -> bool:
        """检查堆保护机制"""
        try:
            # 查找堆保护相关函数
            heap_guard_cmd = "ii~malloc"
            output = await self._execute_r2_command(r2_session, heap_guard_cmd)

            return "secure" in output.lower() or "guard" in output.lower()

        except Exception:
            return False

    async def _check_code_signing(self, r2_session: Any) -> bool:
        """检查代码签名（iOS/macOS特有）"""
        try:
            # 检查Mach-O签名段
            segments_cmd = "iS~crypt"
            output = await self._execute_r2_command(r2_session, segments_cmd)

            return "crypt" in output.lower() or "sign" in output.lower()

        except Exception:
            return False

    async def _find_rop_gadgets(self, r2_session: Any, architecture: str) -> List[Dict[str, Any]]:
        """查找ROP gadgets"""
        gadgets = []

        try:
            # 使用radare2的ROP分析功能
            rop_cmd = "/R"  # 搜索ROP gadgets
            output = await self._execute_r2_command(r2_session, rop_cmd)

            if output:
                lines = output.split("\n")
                for line in lines[:20]:  # 限制结果数量
                    if line.strip() and "ret" in line.lower():
                        gadgets.append(
                            {
                                "address": line.split()[0] if line.split() else "",
                                "instruction": line.strip(),
                                "type": "ret_gadget",
                            }
                        )

        except Exception as e:
            self.logger.error(f"ROP gadgets检测失败: {e}")

        return gadgets

    async def _detect_arm_vulnerabilities(
        self, r2_session: Any, architecture: str
    ) -> List[Dict[str, Any]]:
        """检测ARM特定漏洞"""
        vulnerabilities = []

        try:
            # 检测缓冲区溢出漏洞模式
            if architecture in ["arm32", "thumb"]:
                # ARM32特有的漏洞模式
                buffer_overflow_patterns = ["strcpy", "strcat", "sprintf", "gets"]

                for pattern in buffer_overflow_patterns:
                    search_cmd = f"iz~{pattern}"
                    result = await self._execute_r2_command(r2_session, search_cmd)

                    if result:
                        vulnerabilities.append(
                            {
                                "type": "buffer_overflow_risk",
                                "function": pattern,
                                "severity": "high",
                                "description": f"Potential buffer overflow in {pattern}",
                            }
                        )

            # ARM64特定检查
            if architecture == "arm64":
                # 检查指针认证绕过
                auth_patterns = ["pacia", "pacib", "autia", "autib"]
                for pattern in auth_patterns:
                    search_cmd = f"/c {pattern}"
                    result = await self._execute_r2_command(r2_session, search_cmd)

                    if result:
                        vulnerabilities.append(
                            {
                                "type": "pointer_authentication",
                                "instruction": pattern,
                                "severity": "medium",
                                "description": f"Pointer authentication instruction found: {pattern}",
                            }
                        )

        except Exception as e:
            self.logger.error(f"ARM漏洞检测失败: {e}")

        return vulnerabilities

    async def _analyze_performance(self, r2_session: Any, architecture: str) -> Dict[str, Any]:
        """分析ARM架构性能特征"""
        performance = {
            "instruction_cache_efficiency": "unknown",
            "branch_prediction_usage": "unknown",
            "memory_access_patterns": {},
            "optimization_level": "unknown",
        }

        try:
            # 分析分支指令密度
            branch_cmd = "/c b."  # 搜索分支指令
            branch_output = await self._execute_r2_command(r2_session, branch_cmd)

            if branch_output:
                branch_count = len(branch_output.split("\n"))
                performance["branch_density"] = branch_count

                if branch_count > 100:
                    performance["branch_prediction_usage"] = "high"
                elif branch_count > 50:
                    performance["branch_prediction_usage"] = "medium"
                else:
                    performance["branch_prediction_usage"] = "low"

            # 分析内存访问模式
            memory_patterns = await self._analyze_memory_patterns(r2_session)
            performance["memory_access_patterns"] = memory_patterns

        except Exception as e:
            self.logger.error(f"性能分析失败: {e}")
            performance["error"] = str(e)

        return performance

    async def _analyze_memory_patterns(self, r2_session: Any) -> Dict[str, Any]:
        """分析内存访问模式"""
        patterns = {
            "load_instructions": 0,
            "store_instructions": 0,
            "register_to_register": 0,
            "immediate_addressing": 0,
        }

        try:
            # 统计不同类型的内存指令
            load_cmd = "/c ldr"
            load_output = await self._execute_r2_command(r2_session, load_cmd)
            if load_output:
                patterns["load_instructions"] = len(load_output.split("\n"))

            store_cmd = "/c str"
            store_output = await self._execute_r2_command(r2_session, store_cmd)
            if store_output:
                patterns["store_instructions"] = len(store_output.split("\n"))

        except Exception as e:
            self.logger.error(f"内存模式分析失败: {e}")

        return patterns

    async def _execute_r2_command(self, r2_session: Any, command: str) -> str:
        """执行Radare2命令"""
        try:
            # 这里需要根据实际的r2pipe API来实现
            # 假设r2_session有一个cmd方法
            if hasattr(r2_session, "cmd"):
                return r2_session.cmd(command)
            # 如果没有直接的API，可能需要其他方式
            return ""
        except Exception as e:
            self.logger.error(f"执行R2命令失败 '{command}': {e}")
            return ""
