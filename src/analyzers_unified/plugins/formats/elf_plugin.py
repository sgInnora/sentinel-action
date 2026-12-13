#!/usr/bin/env python3

"""
ELF格式支持插件
=============

提供对ELF文件格式的增强分析支持，包括：
- ELF头部详细解析
- 段和节的深度分析
- 符号表和重定位信息提取
- ELF特定的安全特征检测
- 动态链接分析
"""

import asyncio
import logging
import struct
from datetime import datetime
from typing import Any, Dict, List, Optional

from ..plugin_base import FormatPlugin, PluginMetadata, PluginPriority, PluginType


class ELFFormatPlugin(FormatPlugin):
    """ELF格式支持插件"""

    @property
    def metadata(self) -> PluginMetadata:
        """插件元数据"""
        return PluginMetadata(
            name="elf_format",
            version="1.0.0",
            description="ELF文件格式深度分析插件，支持段/节分析、符号表解析和安全特征检测",
            author="Innora-Sentinel Team",
            plugin_type=PluginType.FORMAT,
            priority=PluginPriority.HIGH,
            supported_formats=["elf"],
            supported_architectures=["x86", "x64", "arm", "arm64", "mips", "riscv"],
            dependencies=["cmd:r2", "python:struct"],
            created_at=datetime.now(),
        )

    async def _initialize_plugin(self) -> None:
        """初始化ELF格式插件"""
        self.logger.info("初始化ELF格式分析插件")

        # ELF常量定义
        self.elf_constants = {
            "EI_CLASS": {1: "ELF32", 2: "ELF64"},
            "EI_DATA": {1: "LSB", 2: "MSB"},
            "EI_VERSION": {1: "Current"},
            "EI_OSABI": {
                0: "SYSV",
                1: "HPUX",
                2: "NETBSD",
                3: "LINUX",
                4: "HURD",
                5: "SOLARIS",
                6: "AIX",
                7: "IRIX",
                8: "FREEBSD",
                9: "TRU64",
                10: "MODESTO",
                11: "OPENBSD",
            },
            "E_TYPE": {1: "REL", 2: "EXEC", 3: "DYN", 4: "CORE"},
            "E_MACHINE": {
                0x03: "i386",
                0x3E: "x86_64",
                0x28: "ARM",
                0xB7: "AArch64",
                0x08: "MIPS",
                0xF3: "RISC-V",
            },
        }

        # 安全特征检查配置
        self.security_features = [
            "stack_canary",
            "nx_bit",
            "pie_enabled",
            "relro",
            "fortify_source",
            "strip_symbols",
        ]

    async def _execute_analysis(self, r2_session: Any, context: Dict[str, Any]) -> Dict[str, Any]:
        """执行ELF格式分析"""
        file_path = context.get("file_path", "")

        # 检测文件格式
        format_info = await self.detect_format(r2_session, file_path)
        if not format_info:
            return {"error": "Not a valid ELF file"}

        # 提取ELF特定信息
        elf_info = await self.extract_format_specific_info(r2_session, file_path)

        # 执行安全分析
        security_analysis = await self._analyze_elf_security(r2_session)

        # 分析动态链接
        dynamic_analysis = await self._analyze_dynamic_linking(r2_session)

        return {
            "format": format_info,
            "elf_info": elf_info,
            "security_analysis": security_analysis,
            "dynamic_analysis": dynamic_analysis,
            "analysis_summary": await self._generate_analysis_summary(elf_info, security_analysis),
        }

    async def detect_format(self, r2_session: Any, file_path: str) -> Optional[str]:
        """检测ELF文件格式"""
        try:
            # 检查ELF魔术字节
            file_info_cmd = "iI"
            output = await self._execute_r2_command(r2_session, file_info_cmd)

            if "elf" in output.lower():
                # 进一步检查ELF类型
                elf_header_cmd = "ihj"  # JSON格式的头部信息
                header_output = await self._execute_r2_command(r2_session, elf_header_cmd)

                if header_output:
                    try:
                        import json

                        header_data = json.loads(header_output)

                        elf_class = header_data.get("class", "unknown")
                        elf_machine = header_data.get("machine", "unknown")

                        return f"elf_{elf_class}_{elf_machine}"
                    except json.JSONDecodeError:
                        return "elf"

                return "elf"

            return None

        except Exception as e:
            self.logger.error(f"ELF格式检测失败: {e}")
            return None

    async def extract_format_specific_info(self, r2_session: Any, file_path: str) -> Dict[str, Any]:
        """提取ELF格式特定信息"""
        elf_info = {
            "header": {},
            "program_headers": [],
            "section_headers": [],
            "symbols": {},
            "relocations": [],
            "dynamic_info": {},
            "notes": [],
        }

        try:
            # 提取ELF头部信息
            elf_info["header"] = await self._extract_elf_header(r2_session)

            # 提取程序头部
            elf_info["program_headers"] = await self._extract_program_headers(r2_session)

            # 提取节头部
            elf_info["section_headers"] = await self._extract_section_headers(r2_session)

            # 提取符号信息
            elf_info["symbols"] = await self._extract_symbols(r2_session)

            # 提取重定位信息
            elf_info["relocations"] = await self._extract_relocations(r2_session)

            # 提取动态信息
            elf_info["dynamic_info"] = await self._extract_dynamic_info(r2_session)

            # 提取Notes段
            elf_info["notes"] = await self._extract_notes(r2_session)

        except Exception as e:
            self.logger.error(f"ELF信息提取失败: {e}")
            elf_info["error"] = str(e)

        return elf_info

    async def _extract_elf_header(self, r2_session: Any) -> Dict[str, Any]:
        """提取ELF头部信息"""
        try:
            header_cmd = "ihj"  # JSON格式的头部信息
            output = await self._execute_r2_command(r2_session, header_cmd)

            if output:
                import json

                header_data = json.loads(output)

                # 解析并丰富头部信息
                enriched_header = {}
                for key, value in header_data.items():
                    enriched_header[key] = value

                    # 添加人类可读的解释
                    if key == "class" and value in self.elf_constants["EI_CLASS"]:
                        enriched_header[f"{key}_description"] = self.elf_constants["EI_CLASS"][
                            value
                        ]
                    elif key == "data" and value in self.elf_constants["EI_DATA"]:
                        enriched_header[f"{key}_description"] = self.elf_constants["EI_DATA"][value]
                    elif key == "type" and value in self.elf_constants["E_TYPE"]:
                        enriched_header[f"{key}_description"] = self.elf_constants["E_TYPE"][value]
                    elif key == "machine" and value in self.elf_constants["E_MACHINE"]:
                        enriched_header[f"{key}_description"] = self.elf_constants["E_MACHINE"][
                            value
                        ]

                return enriched_header

            return {}

        except Exception as e:
            self.logger.error(f"ELF头部提取失败: {e}")
            return {"error": str(e)}

    async def _extract_program_headers(self, r2_session: Any) -> List[Dict[str, Any]]:
        """提取程序头部信息"""
        try:
            # 获取程序头部
            segments_cmd = "iSj"  # JSON格式的段信息
            output = await self._execute_r2_command(r2_session, segments_cmd)

            if output:
                import json

                segments_data = json.loads(output)

                program_headers = []
                for segment in segments_data:
                    header = {
                        "type": segment.get("name", "unknown"),
                        "offset": segment.get("paddr", 0),
                        "virtual_address": segment.get("vaddr", 0),
                        "physical_address": segment.get("paddr", 0),
                        "file_size": segment.get("size", 0),
                        "memory_size": segment.get("vsize", 0),
                        "flags": segment.get("perm", ""),
                        "alignment": segment.get("align", 0),
                    }

                    # 添加段类型解释
                    segment_type = segment.get("name", "").upper()
                    if segment_type in ["LOAD", "DYNAMIC", "INTERP", "NOTE", "PHDR"]:
                        header["type_description"] = self._get_segment_description(segment_type)

                    program_headers.append(header)

                return program_headers

            return []

        except Exception as e:
            self.logger.error(f"程序头部提取失败: {e}")
            return []

    async def _extract_section_headers(self, r2_session: Any) -> List[Dict[str, Any]]:
        """提取节头部信息"""
        try:
            # 获取节信息
            sections_cmd = "iSj"
            output = await self._execute_r2_command(r2_session, sections_cmd)

            if output:
                import json

                sections_data = json.loads(output)

                section_headers = []
                for section in sections_data:
                    header = {
                        "name": section.get("name", ""),
                        "type": section.get("type", "unknown"),
                        "flags": section.get("flags", ""),
                        "address": section.get("vaddr", 0),
                        "offset": section.get("paddr", 0),
                        "size": section.get("size", 0),
                        "link": section.get("link", 0),
                        "info": section.get("info", 0),
                        "alignment": section.get("align", 0),
                        "entry_size": section.get("entsize", 0),
                    }

                    # 添加节类型和用途解释
                    section_name = section.get("name", "")
                    header["purpose"] = self._get_section_purpose(section_name)

                    section_headers.append(header)

                return section_headers

            return []

        except Exception as e:
            self.logger.error(f"节头部提取失败: {e}")
            return []

    async def _extract_symbols(self, r2_session: Any) -> Dict[str, Any]:
        """提取符号信息"""
        symbols_info = {
            "total_symbols": 0,
            "exported_symbols": [],
            "imported_symbols": [],
            "local_symbols": [],
            "dynamic_symbols": [],
        }

        try:
            # 获取符号表
            symbols_cmd = "isj"  # JSON格式的符号信息
            output = await self._execute_r2_command(r2_session, symbols_cmd)

            if output:
                import json

                symbols_data = json.loads(output)
                symbols_info["total_symbols"] = len(symbols_data)

                for symbol in symbols_data:
                    symbol_info = {
                        "name": symbol.get("name", ""),
                        "address": symbol.get("vaddr", 0),
                        "size": symbol.get("size", 0),
                        "type": symbol.get("type", ""),
                        "bind": symbol.get("bind", ""),
                        "visibility": symbol.get("visibility", ""),
                    }

                    # 根据绑定类型分类符号
                    bind_type = symbol.get("bind", "").lower()
                    if bind_type == "global":
                        symbols_info["exported_symbols"].append(symbol_info)
                    elif bind_type == "local":
                        symbols_info["local_symbols"].append(symbol_info)

                    # 检查是否为动态符号
                    if (
                        symbol.get("type", "").lower() in ["func", "object"]
                        and bind_type == "global"
                    ):
                        symbols_info["dynamic_symbols"].append(symbol_info)

            # 获取导入符号
            imports_cmd = "iij"
            imports_output = await self._execute_r2_command(r2_session, imports_cmd)

            if imports_output:
                import json

                imports_data = json.loads(imports_output)

                for imp in imports_data:
                    import_info = {
                        "name": imp.get("name", ""),
                        "plt_address": imp.get("plt", 0),
                        "type": imp.get("type", ""),
                        "library": imp.get("libname", "unknown"),
                    }
                    symbols_info["imported_symbols"].append(import_info)

        except Exception as e:
            self.logger.error(f"符号提取失败: {e}")
            symbols_info["error"] = str(e)

        return symbols_info

    async def _extract_relocations(self, r2_session: Any) -> List[Dict[str, Any]]:
        """提取重定位信息"""
        try:
            relocations_cmd = "irj"  # JSON格式的重定位信息
            output = await self._execute_r2_command(r2_session, relocations_cmd)

            if output:
                import json

                relocations_data = json.loads(output)

                relocations = []
                for reloc in relocations_data:
                    relocation_info = {
                        "offset": reloc.get("vaddr", 0),
                        "type": reloc.get("type", ""),
                        "symbol": reloc.get("name", ""),
                        "addend": reloc.get("addend", 0),
                    }
                    relocations.append(relocation_info)

                return relocations

            return []

        except Exception as e:
            self.logger.error(f"重定位提取失败: {e}")
            return []

    async def _extract_dynamic_info(self, r2_session: Any) -> Dict[str, Any]:
        """提取动态链接信息"""
        dynamic_info = {
            "libraries": [],
            "runtime_path": [],
            "interpreter": "",
            "init_functions": [],
            "fini_functions": [],
        }

        try:
            # 获取动态链接库
            libs_cmd = "il"
            libs_output = await self._execute_r2_command(r2_session, libs_cmd)

            if libs_output:
                dynamic_info["libraries"] = [
                    lib.strip() for lib in libs_output.split("\n") if lib.strip()
                ]

            # 获取解释器信息
            interp_cmd = "iI~interp"
            interp_output = await self._execute_r2_command(r2_session, interp_cmd)

            if interp_output:
                dynamic_info["interpreter"] = interp_output.strip()

            # 获取初始化和清理函数
            init_cmd = "ii~init"
            init_output = await self._execute_r2_command(r2_session, init_cmd)

            if init_output:
                init_functions = []
                for line in init_output.split("\n"):
                    if "init" in line.lower():
                        init_functions.append(line.strip())
                dynamic_info["init_functions"] = init_functions

        except Exception as e:
            self.logger.error(f"动态信息提取失败: {e}")
            dynamic_info["error"] = str(e)

        return dynamic_info

    async def _extract_notes(self, r2_session: Any) -> List[Dict[str, Any]]:
        """提取Notes段信息"""
        try:
            notes_cmd = "iN"
            output = await self._execute_r2_command(r2_session, notes_cmd)

            notes = []
            if output:
                lines = output.split("\n")
                for line in lines:
                    if line.strip():
                        note_info = {"content": line.strip(), "type": "unknown"}

                        # 识别常见的Note类型
                        if "gnu" in line.lower():
                            note_info["type"] = "GNU"
                        elif "build" in line.lower():
                            note_info["type"] = "Build ID"
                        elif "version" in line.lower():
                            note_info["type"] = "Version"

                        notes.append(note_info)

            return notes

        except Exception as e:
            self.logger.error(f"Notes提取失败: {e}")
            return []

    async def _analyze_elf_security(self, r2_session: Any) -> Dict[str, Any]:
        """分析ELF安全特征"""
        security_analysis = {
            "stack_canary": False,
            "nx_bit": False,
            "pie_enabled": False,
            "relro": "none",
            "fortify_source": False,
            "stripped": False,
            "security_score": 0,
            "vulnerabilities": [],
        }

        try:
            # 检查栈金丝雀
            canary_check = await self._check_stack_canary(r2_session)
            security_analysis["stack_canary"] = canary_check

            # 检查NX位
            nx_check = await self._check_nx_bit(r2_session)
            security_analysis["nx_bit"] = nx_check

            # 检查PIE
            pie_check = await self._check_pie(r2_session)
            security_analysis["pie_enabled"] = pie_check

            # 检查RELRO
            relro_level = await self._check_relro(r2_session)
            security_analysis["relro"] = relro_level

            # 检查FORTIFY_SOURCE
            fortify_check = await self._check_fortify_source(r2_session)
            security_analysis["fortify_source"] = fortify_check

            # 检查是否被剥离
            stripped_check = await self._check_stripped(r2_session)
            security_analysis["stripped"] = stripped_check

            # 计算安全评分
            security_analysis["security_score"] = self._calculate_security_score(security_analysis)

            # 识别潜在漏洞
            security_analysis["vulnerabilities"] = await self._identify_vulnerabilities(
                r2_session, security_analysis
            )

        except Exception as e:
            self.logger.error(f"安全分析失败: {e}")
            security_analysis["error"] = str(e)

        return security_analysis

    async def _check_stack_canary(self, r2_session: Any) -> bool:
        """检查栈金丝雀保护"""
        try:
            canary_cmd = "ii~stack_chk"
            output = await self._execute_r2_command(r2_session, canary_cmd)
            return bool(output.strip())
        except Exception:
            return False

    async def _check_nx_bit(self, r2_session: Any) -> bool:
        """检查NX位（不可执行栈）"""
        try:
            # 检查程序头部的标志
            segments_cmd = "iS~STACK"
            output = await self._execute_r2_command(r2_session, segments_cmd)

            # NX位启用时，栈段不应该有执行权限
            return "x" not in output.lower() if output else True
        except Exception:
            return False

    async def _check_pie(self, r2_session: Any) -> bool:
        """检查位置无关可执行文件"""
        try:
            file_type_cmd = "iI~type"
            output = await self._execute_r2_command(r2_session, file_type_cmd)
            return "dyn" in output.lower()
        except Exception:
            return False

    async def _check_relro(self, r2_session: Any) -> str:
        """检查RELRO保护级别"""
        try:
            # 检查是否有RELRO相关的段
            relro_cmd = "iS~relro"
            output = await self._execute_r2_command(r2_session, relro_cmd)

            if output:
                if "full" in output.lower():
                    return "full"
                return "partial"

            # 检查动态段中的BIND_NOW标志
            dynamic_cmd = "id~bind_now"
            dynamic_output = await self._execute_r2_command(r2_session, dynamic_cmd)

            if dynamic_output:
                return "full"

            return "none"
        except Exception:
            return "none"

    async def _check_fortify_source(self, r2_session: Any) -> bool:
        """检查FORTIFY_SOURCE保护"""
        try:
            fortify_cmd = "ii~__.*_chk"
            output = await self._execute_r2_command(r2_session, fortify_cmd)
            return bool(output.strip())
        except Exception:
            return False

    async def _check_stripped(self, r2_session: Any) -> bool:
        """检查是否被剥离符号"""
        try:
            symbols_cmd = "is~func"
            output = await self._execute_r2_command(r2_session, symbols_cmd)
            # 如果几乎没有函数符号，可能被剥离了
            return len(output.split("\n")) < 5
        except Exception:
            return False

    def _calculate_security_score(self, security_features: Dict[str, Any]) -> int:
        """计算安全评分"""
        score = 0

        if security_features.get("stack_canary"):
            score += 20
        if security_features.get("nx_bit"):
            score += 20
        if security_features.get("pie_enabled"):
            score += 20

        relro = security_features.get("relro", "none")
        if relro == "full":
            score += 20
        elif relro == "partial":
            score += 10

        if security_features.get("fortify_source"):
            score += 15

        if not security_features.get("stripped"):
            score += 5  # 保留符号对调试有帮助，但对安全性贡献较小

        return min(score, 100)

    async def _identify_vulnerabilities(
        self, r2_session: Any, security_features: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        """识别潜在安全漏洞"""
        vulnerabilities = []

        # 基于缺失的安全特征识别风险
        if not security_features.get("stack_canary"):
            vulnerabilities.append(
                {
                    "type": "missing_stack_protection",
                    "severity": "high",
                    "description": "Stack canary protection is not enabled",
                }
            )

        if not security_features.get("nx_bit"):
            vulnerabilities.append(
                {
                    "type": "executable_stack",
                    "severity": "high",
                    "description": "Stack may be executable (no NX bit protection)",
                }
            )

        if not security_features.get("pie_enabled"):
            vulnerabilities.append(
                {
                    "type": "fixed_memory_layout",
                    "severity": "medium",
                    "description": "Position Independent Executable (PIE) is not enabled",
                }
            )

        if security_features.get("relro") == "none":
            vulnerabilities.append(
                {
                    "type": "writable_got",
                    "severity": "medium",
                    "description": "Global Offset Table (GOT) may be writable",
                }
            )

        # 检查危险函数
        try:
            dangerous_funcs = ["gets", "strcpy", "strcat", "sprintf", "vsprintf"]
            for func in dangerous_funcs:
                func_cmd = f"ii~{func}"
                output = await self._execute_r2_command(r2_session, func_cmd)

                if output:
                    vulnerabilities.append(
                        {
                            "type": "dangerous_function",
                            "severity": "medium",
                            "description": f"Use of potentially dangerous function: {func}",
                            "function": func,
                        }
                    )
        except Exception as e:
            self.logger.error(f"危险函数检查失败: {e}")

        return vulnerabilities

    async def _analyze_dynamic_linking(self, r2_session: Any) -> Dict[str, Any]:
        """分析动态链接特征"""
        dynamic_analysis = {
            "is_dynamically_linked": False,
            "library_dependencies": [],
            "missing_libraries": [],
            "security_libraries": [],
            "symbol_resolution": {},
            "loader_analysis": {},
        }

        try:
            # 检查是否为动态链接
            file_type_cmd = "iI~type"
            output = await self._execute_r2_command(r2_session, file_type_cmd)
            dynamic_analysis["is_dynamically_linked"] = (
                "dyn" in output.lower() or "exec" in output.lower()
            )

            if dynamic_analysis["is_dynamically_linked"]:
                # 获取库依赖
                libs_cmd = "il"
                libs_output = await self._execute_r2_command(r2_session, libs_cmd)

                if libs_output:
                    libraries = [lib.strip() for lib in libs_output.split("\n") if lib.strip()]
                    dynamic_analysis["library_dependencies"] = libraries

                    # 识别安全相关库
                    security_libs = []
                    for lib in libraries:
                        if any(
                            sec_lib in lib.lower()
                            for sec_lib in ["ssl", "crypto", "security", "pam"]
                        ):
                            security_libs.append(lib)
                    dynamic_analysis["security_libraries"] = security_libs

                # 分析符号解析
                dynamic_analysis["symbol_resolution"] = await self._analyze_symbol_resolution(
                    r2_session
                )

                # 分析加载器信息
                dynamic_analysis["loader_analysis"] = await self._analyze_loader_info(r2_session)

        except Exception as e:
            self.logger.error(f"动态链接分析失败: {e}")
            dynamic_analysis["error"] = str(e)

        return dynamic_analysis

    async def _analyze_symbol_resolution(self, r2_session: Any) -> Dict[str, Any]:
        """分析符号解析"""
        symbol_resolution = {
            "lazy_binding": False,
            "immediate_binding": False,
            "symbol_versioning": False,
            "plt_entries": 0,
            "got_entries": 0,
        }

        try:
            # 检查PLT表
            plt_cmd = "is~plt"
            plt_output = await self._execute_r2_command(r2_session, plt_cmd)

            if plt_output:
                symbol_resolution["plt_entries"] = len(plt_output.split("\n"))
                symbol_resolution["lazy_binding"] = True

            # 检查BIND_NOW标志
            bind_now_cmd = "id~bind_now"
            bind_now_output = await self._execute_r2_command(r2_session, bind_now_cmd)

            if bind_now_output:
                symbol_resolution["immediate_binding"] = True
                symbol_resolution["lazy_binding"] = False

            # 检查符号版本信息
            version_cmd = "iv"
            version_output = await self._execute_r2_command(r2_session, version_cmd)

            if version_output:
                symbol_resolution["symbol_versioning"] = True

        except Exception as e:
            self.logger.error(f"符号解析分析失败: {e}")

        return symbol_resolution

    async def _analyze_loader_info(self, r2_session: Any) -> Dict[str, Any]:
        """分析加载器信息"""
        loader_info = {"interpreter": "", "rpath": [], "runpath": [], "origin_usage": False}

        try:
            # 获取解释器
            interp_cmd = "iI~interp"
            interp_output = await self._execute_r2_command(r2_session, interp_cmd)

            if interp_output:
                loader_info["interpreter"] = interp_output.strip()

            # 获取RPATH和RUNPATH
            rpath_cmd = "id~rpath"
            rpath_output = await self._execute_r2_command(r2_session, rpath_cmd)

            if rpath_output:
                loader_info["rpath"] = [
                    path.strip() for path in rpath_output.split(":") if path.strip()
                ]
                loader_info["origin_usage"] = any(
                    "$ORIGIN" in path for path in loader_info["rpath"]
                )

        except Exception as e:
            self.logger.error(f"加载器分析失败: {e}")

        return loader_info

    async def _generate_analysis_summary(
        self, elf_info: Dict[str, Any], security_analysis: Dict[str, Any]
    ) -> Dict[str, Any]:
        """生成分析摘要"""
        summary = {
            "file_type": "unknown",
            "architecture": "unknown",
            "security_level": "unknown",
            "key_findings": [],
            "recommendations": [],
        }

        try:
            # 确定文件类型和架构
            header = elf_info.get("header", {})
            summary["file_type"] = header.get("type_description", "unknown")
            summary["architecture"] = header.get("machine_description", "unknown")

            # 确定安全级别
            security_score = security_analysis.get("security_score", 0)
            if security_score >= 80:
                summary["security_level"] = "high"
            elif security_score >= 60:
                summary["security_level"] = "medium"
            elif security_score >= 40:
                summary["security_level"] = "low"
            else:
                summary["security_level"] = "very_low"

            # 提取关键发现
            vulnerabilities = security_analysis.get("vulnerabilities", [])
            for vuln in vulnerabilities[:5]:  # 限制数量
                summary["key_findings"].append(vuln.get("description", ""))

            # 生成建议
            if not security_analysis.get("stack_canary"):
                summary["recommendations"].append(
                    "Enable stack canary protection during compilation"
                )
            if not security_analysis.get("pie_enabled"):
                summary["recommendations"].append(
                    "Compile with Position Independent Executable (PIE) support"
                )
            if security_analysis.get("relro") == "none":
                summary["recommendations"].append("Enable RELRO protection")

        except Exception as e:
            self.logger.error(f"摘要生成失败: {e}")
            summary["error"] = str(e)

        return summary

    def _get_segment_description(self, segment_type: str) -> str:
        """获取段类型描述"""
        descriptions = {
            "LOAD": "Loadable segment",
            "DYNAMIC": "Dynamic linking information",
            "INTERP": "Program interpreter",
            "NOTE": "Auxiliary information",
            "PHDR": "Program header table",
        }
        return descriptions.get(segment_type, "Unknown segment type")

    def _get_section_purpose(self, section_name: str) -> str:
        """获取节的用途描述"""
        purposes = {
            ".text": "Executable code",
            ".data": "Initialized data",
            ".bss": "Uninitialized data",
            ".rodata": "Read-only data",
            ".symtab": "Symbol table",
            ".strtab": "String table",
            ".shstrtab": "Section header string table",
            ".plt": "Procedure linkage table",
            ".got": "Global offset table",
            ".dynamic": "Dynamic linking information",
            ".init": "Initialization code",
            ".fini": "Termination code",
            ".eh_frame": "Exception handling frame information",
        }
        return purposes.get(section_name, "Unknown section purpose")

    async def _execute_r2_command(self, r2_session: Any, command: str) -> str:
        """执行Radare2命令"""
        try:
            if hasattr(r2_session, "cmd"):
                return r2_session.cmd(command)
            return ""
        except Exception as e:
            self.logger.error(f"执行R2命令失败 '{command}': {e}")
            return ""
