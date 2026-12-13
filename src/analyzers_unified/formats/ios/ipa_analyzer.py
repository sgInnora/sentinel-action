#!/usr/bin/env python3
"""
IPA专用分析器

专门处理iOS IPA文件的分析器，提供IPA文件特有的分析功能。
包括文件结构分析、签名验证、Mach-O二进制分析等。

功能特性:
- IPA文件结构分析
- 代码签名验证
- Mach-O二进制深度分析
- 资源文件分析
- 元数据提取

作者: Claude
日期: 2025-06-07
版本: 1.0.0
"""

import hashlib
import json
import logging
import os
import plistlib
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from src.utils.safe_extract import ZipBombError, safe_extract_ipa

# 导入iOS分析器基类
from .ios_analyzer import IOSAnalyzer


logger = logging.getLogger(__name__)


class IPAAnalyzer(IOSAnalyzer):
    """
    IPA专用分析器

    专门处理iOS IPA文件的分析，提供深度的IPA文件结构分析、
    代码签名验证、Mach-O二进制分析等功能。
    """

    def __init__(self, config: Optional[Dict] = None) -> None:
        """
        初始化IPA分析器

        Args:
            config: 分析器配置参数
        """
        super().__init__(config)
        self.supported_formats = [".ipa"]

        # IPA特有配置
        self.extract_resources = config.get("extract_resources", True) if config else True
        self.analyze_macho = config.get("analyze_macho", True) if config else True
        self.verify_signature = config.get("verify_signature", True) if config else True

        logger.info("IPA专用分析器初始化完成")

    def analyze_file(self, file_path: str, context: Optional[Any] = None) -> Dict[str, Any]:
        """
        分析IPA文件

        Args:
            file_path: IPA文件路径
            context: 分析上下文

        Returns:
            Dict[str, Any]: 分析结果
        """
        start_time = time.time()

        try:
            # 验证IPA文件
            if not self._validate_ipa_file(file_path):
                raise ValueError(f"无效的IPA文件: {file_path}")

            logger.info(f"开始分析IPA文件: {file_path}")

            # 执行IPA特有的分析流程
            result = self._execute_ipa_analysis(file_path, context)

            # 计算分析时间
            analysis_time = time.time() - start_time
            result["analysis_time"] = analysis_time

            logger.info(f"IPA文件分析完成，耗时: {analysis_time:.2f}秒")

            return result

        except Exception as e:
            logger.error(f"IPA文件分析失败: {e!s}")
            return {
                "status": "failed",
                "error": str(e),
                "analysis_time": time.time() - start_time,
                "file_path": file_path,
            }

    def _validate_ipa_file(self, file_path: str) -> bool:
        """
        验证IPA文件有效性

        Args:
            file_path: 文件路径

        Returns:
            bool: 是否为有效的IPA文件
        """
        try:
            # 检查文件存在性和扩展名
            if not os.path.exists(file_path):
                return False

            if not file_path.lower().endswith(".ipa"):
                return False

            # 检查是否为有效的ZIP文件
            with zipfile.ZipFile(file_path, "r") as zip_file:
                # 检查必要的目录结构
                file_list = zip_file.namelist()
                has_payload = any(name.startswith("Payload/") for name in file_list)

                if not has_payload:
                    logger.warning("IPA文件缺少Payload目录")
                    return False

            return True

        except Exception as e:
            logger.error(f"IPA文件验证失败: {e}")
            return False

    def _execute_ipa_analysis(self, file_path: str, context: Any) -> Dict[str, Any]:
        """
        执行IPA特有的分析流程

        Args:
            file_path: IPA文件路径
            context: 分析上下文

        Returns:
            Dict[str, Any]: 分析结果
        """
        result = {
            "status": "running",
            "file_path": file_path,
            "file_type": "ipa",
            "file_info": {},
            "structure_analysis": {},
            "signature_analysis": {},
            "macho_analysis": {},
            "resource_analysis": {},
            "security_analysis": {},
            "findings": [],
            "security_issues": [],
        }

        # 1. 基础文件信息
        logger.info("正在分析文件基础信息...")
        result["file_info"] = self._analyze_file_info(file_path)

        # 2. IPA结构分析
        logger.info("正在分析IPA文件结构...")
        result["structure_analysis"] = self._analyze_ipa_structure(file_path)

        # 3. 代码签名验证
        if self.verify_signature:
            logger.info("正在验证代码签名...")
            result["signature_analysis"] = self._analyze_code_signature(file_path)

        # 4. Mach-O二进制分析
        if self.analyze_macho:
            logger.info("正在分析Mach-O二进制...")
            result["macho_analysis"] = self._analyze_macho_binaries(file_path)

        # 5. 资源文件分析
        if self.extract_resources:
            logger.info("正在分析资源文件...")
            result["resource_analysis"] = self._analyze_resources(file_path)

        # 6. 安全分析
        logger.info("正在执行安全分析...")
        security_result = self._perform_security_analysis(result)
        result["security_analysis"] = security_result
        result["findings"].extend(security_result.get("findings", []))
        result["security_issues"].extend(security_result.get("security_issues", []))

        # 7. MASVS 合规评分卡 (企业级交付) — 实际运行 MASVSAnalyzer 而非仅广告能力
        logger.info("正在执行 MASVS 合规分析...")
        result["masvs_compliance"] = self._analyze_masvs_compliance(result)

        result["status"] = "completed"
        result["summary"] = self._generate_analysis_summary(result)

        return result

    def _analyze_file_info(self, file_path: str) -> Dict[str, Any]:
        """分析文件基础信息"""
        try:
            file_stat = os.stat(file_path)

            # 计算文件哈希
            with open(file_path, "rb") as f:
                file_content = f.read()
                md5_hash = hashlib.md5(file_content, usedforsecurity=False).hexdigest()
                sha1_hash = hashlib.sha1(file_content, usedforsecurity=False).hexdigest()
                sha256_hash = hashlib.sha256(file_content).hexdigest()

            return {
                "file_name": os.path.basename(file_path),
                "file_size": file_stat.st_size,
                "file_size_mb": round(file_stat.st_size / (1024 * 1024), 2),
                "creation_time": file_stat.st_ctime,
                "modification_time": file_stat.st_mtime,
                "md5": md5_hash,
                "sha1": sha1_hash,
                "sha256": sha256_hash,
            }
        except Exception as e:
            logger.error(f"文件信息分析失败: {e}")
            return {"error": str(e)}

    def _analyze_ipa_structure(self, file_path: str) -> Dict[str, Any]:
        """分析IPA文件结构"""
        try:
            structure = {
                "total_files": 0,
                "payload_structure": {},
                "meta_inf": {},
                "other_files": [],
                "app_info": {},
            }

            with zipfile.ZipFile(file_path, "r") as zip_file:
                file_list = zip_file.namelist()
                structure["total_files"] = len(file_list)

                # 分析Payload目录
                payload_files = [f for f in file_list if f.startswith("Payload/")]
                if payload_files:
                    # 从任意 Payload/<App>.app/... 路径推断 .app 目录。
                    # ZIP 常无显式目录条目, 且 "Payload/X.app/" 含 2 个斜杠 —
                    # 旧的 count("/")==1 判定对所有真实 IPA 均失败, app_info 恒空。
                    app_dir = None
                    for file in payload_files:
                        parts = file.split("/")
                        if len(parts) >= 2 and parts[1].endswith(".app"):
                            app_dir = f"Payload/{parts[1]}/"
                            break

                    if app_dir:
                        app_name = app_dir.replace("Payload/", "").replace(".app/", "")
                        structure["app_info"]["app_name"] = app_name
                        structure["app_info"]["app_dir"] = app_dir

                        # 提取Info.plist
                        info_plist_path = f"{app_dir}Info.plist"
                        if info_plist_path in file_list:
                            try:
                                plist_data = zip_file.read(info_plist_path)
                                plist_info = plistlib.loads(plist_data)
                                structure["app_info"]["bundle_info"] = plist_info
                            except Exception as e:
                                logger.warning(f"Info.plist解析失败: {e}")

                # 分析META-INF目录
                meta_files = [f for f in file_list if f.startswith("META-INF/")]
                structure["meta_inf"]["files"] = meta_files

                # 其他文件
                other_files = [
                    f
                    for f in file_list
                    if not f.startswith("Payload/") and not f.startswith("META-INF/")
                ]
                structure["other_files"] = other_files

            return structure

        except Exception as e:
            logger.error(f"IPA结构分析失败: {e}")
            return {"error": str(e)}

    def _analyze_code_signature(self, file_path: str) -> Dict[str, Any]:
        """分析代码签名"""
        try:
            signature_info = {
                "is_signed": False,
                "signature_valid": False,
                "certificate_info": {},
                "provisioning_profile": {},
                "entitlements": {},
            }

            # 创建临时目录提取文件
            with tempfile.TemporaryDirectory() as temp_dir:
                safe_extract_ipa(str(file_path), str(temp_dir))

                # 查找.app目录
                payload_dir = os.path.join(temp_dir, "Payload")
                if os.path.exists(payload_dir):
                    app_dirs = [d for d in os.listdir(payload_dir) if d.endswith(".app")]
                    if app_dirs:
                        app_path = os.path.join(payload_dir, app_dirs[0])

                        # 使用codesign命令检查签名（仅在macOS上）
                        if sys.platform == "darwin":
                            try:
                                # 检查签名状态
                                result = subprocess.run(
                                    ["codesign", "-v", "-v", app_path],
                                    capture_output=True,
                                    text=True,
                                )
                                signature_info["is_signed"] = result.returncode == 0
                                signature_info["signature_valid"] = result.returncode == 0

                                if result.stderr:
                                    signature_info["codesign_output"] = result.stderr

                                # 获取签名信息
                                result = subprocess.run(
                                    ["codesign", "-d", "-v", "-v", "-v", app_path],
                                    capture_output=True,
                                    text=True,
                                )
                                if result.stderr:
                                    signature_info["detailed_info"] = result.stderr

                            except Exception as e:
                                logger.warning(f"codesign命令执行失败: {e}")

                        # 检查provisioning profile
                        mobileprovision_path = os.path.join(app_path, "embedded.mobileprovision")
                        if os.path.exists(mobileprovision_path):
                            signature_info["has_provisioning_profile"] = True
                            # 这里可以添加mobileprovision文件解析

                        # 检查entitlements
                        entitlements_path = os.path.join(
                            app_path, "archived-expanded-entitlements.xcent"
                        )
                        if os.path.exists(entitlements_path):
                            signature_info["has_entitlements"] = True

            return signature_info

        except Exception as e:
            logger.error(f"代码签名分析失败: {e}")
            return {"error": str(e)}

    def _analyze_macho_binaries(self, file_path: str) -> Dict[str, Any]:
        """分析Mach-O二进制文件"""
        try:
            macho_info = {
                "binaries_found": [],
                "architectures": set(),
                "load_commands": {},
                "symbols": {},
                "security_features": {},
                "main_hardening": {},
                "wx_violation_count": 0,
            }

            with tempfile.TemporaryDirectory() as temp_dir:
                safe_extract_ipa(str(file_path), str(temp_dir))

                # 查找可执行文件
                payload_dir = os.path.join(temp_dir, "Payload")
                if os.path.exists(payload_dir):
                    for root, dirs, files in os.walk(payload_dir):
                        for file in files:
                            file_path_full = os.path.join(root, file)

                            # 检查是否为Mach-O文件
                            if self._is_macho_file(file_path_full):
                                macho_info["binaries_found"].append(file_path_full)

                                # 基础 + 硬化 Mach-O 分析
                                binary_info = self._analyze_single_macho(file_path_full)
                                if binary_info:
                                    macho_info["architectures"].update(
                                        binary_info.get("architectures", [])
                                    )
                                    hard = binary_info.get("hardening", {})
                                    if hard.get("available"):
                                        macho_info["wx_violation_count"] += hard.get(
                                            "wx_violations", 0
                                        )
                                        # 主可执行文件直接位于 <App>.app 目录下
                                        if os.path.basename(
                                            os.path.dirname(file_path_full)
                                        ).endswith(".app"):
                                            macho_info["main_hardening"] = hard

            # 转换set为list以便JSON序列化
            macho_info["architectures"] = list(macho_info["architectures"])

            return macho_info

        except Exception as e:
            logger.error(f"Mach-O分析失败: {e}")
            return {"error": str(e)}

    def _is_macho_file(self, file_path: str) -> bool:
        """检查文件是否为Mach-O格式"""
        try:
            with open(file_path, "rb") as f:
                magic = f.read(4)
                # Mach-O magic numbers
                macho_magics = [
                    b"\xfe\xed\xfa\xce",  # MH_MAGIC
                    b"\xce\xfa\xed\xfe",  # MH_CIGAM
                    b"\xfe\xed\xfa\xcf",  # MH_MAGIC_64
                    b"\xcf\xfa\xed\xfe",  # MH_CIGAM_64
                    b"\xca\xfe\xba\xbe",  # FAT_MAGIC
                    b"\xbe\xba\xfe\xca",  # FAT_CIGAM
                ]
                return magic in macho_magics
        except Exception:
            return False

    def _analyze_single_macho(self, file_path: str) -> Optional[Dict[str, Any]]:
        """分析单个Mach-O文件"""
        try:
            info = {"file_path": file_path, "architectures": [], "file_type": "unknown"}

            # 在macOS上使用file命令获取基础信息
            if sys.platform == "darwin":
                try:
                    result = subprocess.run(["file", file_path], capture_output=True, text=True)
                    if result.returncode == 0:
                        output = result.stdout.strip()
                        info["file_type"] = output

                        # 提取架构信息
                        if "arm64" in output:
                            info["architectures"].append("arm64")
                        if "x86_64" in output:
                            info["architectures"].append("x86_64")
                        if "i386" in output:
                            info["architectures"].append("i386")

                except Exception as e:
                    logger.warning(f"file命令执行失败: {e}")

            # 硬化审计 (纯 Python 字节解析, 跨平台 — 复用已有 MachOSegmentAuditor,
            # 不依赖 macOS otool/nm, 故 Linux SaaS 也可用)
            info["hardening"] = self._audit_macho_hardening(file_path)

            return info

        except Exception as e:
            logger.error(f"单个Mach-O文件分析失败: {e}")
            return None

    def _audit_macho_hardening(self, file_path: str) -> Dict[str, Any]:
        """复用 MachOSegmentAuditor 提取二进制硬化特性 (PIE/加密/W^X/签名)。"""
        try:
            from src.analyzers_unified.formats.macho.macho_segment_auditor import (
                MachOSegmentAuditor,
            )

            res = MachOSegmentAuditor().audit_file(file_path)
            level = getattr(res.security_level, "value", str(res.security_level))
            return {
                "available": True,
                "has_pie": res.has_pie,
                "has_encryption": res.has_encryption,
                "has_code_signature": res.has_code_signature,
                "wx_violations": len(res.wx_violations),
                "security_score": res.security_score,
                "security_level": level,
            }
        except Exception as e:
            logger.debug(f"Mach-O 硬化审计跳过 {file_path}: {e}")
            return {"available": False}

    def _analyze_masvs_compliance(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """运行 MASVSAnalyzer 产出真实合规评分卡(复用已解析的 Info.plist)。"""
        try:
            from src.analyzers_unified.formats.ios.core.masvs_analyzer import (
                MASVSAnalyzer,
                MASVSLevel,
            )

            app_info = result.get("structure_analysis", {}).get("app_info", {})
            report = MASVSAnalyzer(level=MASVSLevel.L1).analyze({"app_info": app_info})
            if "error" in report:
                return {"available": False, "error": report["error"]}
            report["available"] = True
            return report
        except Exception as e:
            logger.debug(f"MASVS 合规分析跳过: {e}")
            return {"available": False}

    def _analyze_resources(self, file_path: str) -> Dict[str, Any]:
        """分析资源文件"""
        try:
            resources_info = {
                "total_resources": 0,
                "images": [],
                "plists": [],
                "localizations": [],
                "other_files": [],
                "suspicious_files": [],
            }

            with zipfile.ZipFile(file_path, "r") as zip_file:
                file_list = zip_file.namelist()

                for file_name in file_list:
                    if file_name.startswith("Payload/") and ".app/" in file_name:
                        file_ext = os.path.splitext(file_name)[1].lower()

                        # 分类资源文件
                        if file_ext in [".png", ".jpg", ".jpeg", ".gif", ".ico"]:
                            resources_info["images"].append(file_name)
                        elif file_ext == ".plist":
                            resources_info["plists"].append(file_name)
                        elif ".lproj/" in file_name:
                            resources_info["localizations"].append(file_name)
                        elif file_ext in [".dylib", ".framework"]:
                            resources_info["suspicious_files"].append(
                                {"file": file_name, "reason": "Dynamic library or framework"}
                            )
                        else:
                            resources_info["other_files"].append(file_name)

            resources_info["total_resources"] = (
                len(resources_info["images"])
                + len(resources_info["plists"])
                + len(resources_info["localizations"])
                + len(resources_info["other_files"])
            )

            return resources_info

        except Exception as e:
            logger.error(f"资源文件分析失败: {e}")
            return {"error": str(e)}

    def _perform_security_analysis(self, analysis_result: Dict[str, Any]) -> Dict[str, Any]:
        """执行安全分析"""
        try:
            security_result = {
                "findings": [],
                "security_issues": [],
                "risk_score": 0,
                "recommendations": [],
            }

            # 基于已有分析结果进行安全评估

            # 1. 签名安全检查
            signature_analysis = analysis_result.get("signature_analysis", {})
            if not signature_analysis.get("is_signed", False):
                security_result["security_issues"].append(
                    {
                        "severity": "high",
                        "category": "code_signing",
                        "title": "应用未签名",
                        "description": "IPA文件未包含有效的代码签名",
                        "recommendation": "确保应用使用有效的开发者证书进行签名",
                    }
                )
                security_result["risk_score"] += 30

            # 2. 可疑文件检查
            resources = analysis_result.get("resource_analysis", {})
            suspicious_files = resources.get("suspicious_files", [])
            if suspicious_files:
                security_result["security_issues"].append(
                    {
                        "severity": "medium",
                        "category": "suspicious_content",
                        "title": "发现可疑文件",
                        "description": f"发现 {len(suspicious_files)} 个可疑文件",
                        "details": suspicious_files,
                        "recommendation": "检查这些文件是否为恶意代码",
                    }
                )
                security_result["risk_score"] += 15

            # 3. 架构分析
            macho_analysis = analysis_result.get("macho_analysis", {})
            architectures = macho_analysis.get("architectures", [])
            if len(architectures) > 1:
                security_result["findings"].append(
                    {
                        "category": "info",
                        "title": "多架构支持",
                        "description": f"应用支持多种架构: {', '.join(architectures)}",
                    }
                )

            # 4. Info.plist 安全检查 (ATS 明文/URL Scheme 劫持/敏感权限/文件共享)
            bundle_info = (
                analysis_result.get("structure_analysis", {})
                .get("app_info", {})
                .get("bundle_info", {})
            )
            if isinstance(bundle_info, dict):
                self._check_info_plist_security(bundle_info, security_result)

            # 5. Mach-O 二进制硬化 (PIE/ASLR + W^X) — 复用 MachOSegmentAuditor 结果
            macho = analysis_result.get("macho_analysis", {})
            main_hard = macho.get("main_hardening", {})
            if main_hard.get("available") and not main_hard.get("has_pie", True):
                security_result["security_issues"].append(
                    {
                        "severity": "medium",
                        "category": "binary_hardening",
                        "title": "主可执行文件缺少 PIE/ASLR",
                        "description": "Mach-O 主二进制未启用 Position Independent Executable, 地址空间布局固定, 削弱内存破坏利用难度 (MASVS-CODE)",
                        "recommendation": "以 -fPIE -pie 重新编译, 确保 MH_PIE 标志置位",
                    }
                )
                security_result["risk_score"] += 15
            wx = macho.get("wx_violation_count", 0)
            if wx:
                security_result["security_issues"].append(
                    {
                        "severity": "high",
                        "category": "binary_hardening",
                        "title": "Mach-O 存在可写可执行段 (W^X 违规)",
                        "description": f"发现 {wx} 处同时可写+可执行的段, 为代码注入提供条件",
                        "recommendation": "移除 rwx 段权限, 遵循 W^X 原则",
                    }
                )
                security_result["risk_score"] += 25

            # 6. 计算最终风险等级
            if security_result["risk_score"] >= 50:
                security_result["risk_level"] = "high"
            elif security_result["risk_score"] >= 25:
                security_result["risk_level"] = "medium"
            else:
                security_result["risk_level"] = "low"

            return security_result

        except Exception as e:
            logger.error(f"安全分析失败: {e}")
            return {"error": str(e), "findings": [], "security_issues": []}

    def _check_info_plist_security(
        self, bundle_info: Dict[str, Any], security_result: Dict[str, Any]
    ) -> None:
        """Info.plist 静态安全检查 (MASVS-NETWORK/PLATFORM/PRIVACY 对齐).

        诚实分级: ATS 明文=high(直接削弱传输安全); URL Scheme/文件共享=medium
        (可利用面, 非必然漏洞); 权限声明=info (声明本身正常, 仅隐私面提示)。
        """
        issues = security_result["security_issues"]
        findings = security_result["findings"]

        # ATS (App Transport Security) — 明文 HTTP 传输
        ats = bundle_info.get("NSAppTransportSecurity")
        if isinstance(ats, dict):
            if ats.get("NSAllowsArbitraryLoads") is True:
                issues.append(
                    {
                        "severity": "high",
                        "category": "insecure_transport",
                        "title": "ATS 全局禁用 (允许任意明文 HTTP)",
                        "description": "NSAppTransportSecurity.NSAllowsArbitraryLoads=true, 应用可发起未加密 HTTP 连接, 易受中间人攻击 (MASVS-NETWORK-1)",
                        "recommendation": "移除 NSAllowsArbitraryLoads, 仅对必要域名配置 NSExceptionDomains",
                    }
                )
                security_result["risk_score"] += 30
            for sub in ("NSAllowsArbitraryLoadsInWebContent", "NSAllowsArbitraryLoadsForMedia"):
                if ats.get(sub) is True:
                    issues.append(
                        {
                            "severity": "medium",
                            "category": "insecure_transport",
                            "title": f"ATS 局部放宽 ({sub})",
                            "description": f"{sub}=true 放宽了对应内容的传输安全要求",
                            "recommendation": "评估是否必要, 尽量收紧 ATS 例外",
                        }
                    )
                    security_result["risk_score"] += 10
            exception_domains = ats.get("NSExceptionDomains")
            if isinstance(exception_domains, dict):
                insecure = [
                    d
                    for d, cfg in exception_domains.items()
                    if isinstance(cfg, dict)
                    and cfg.get("NSExceptionAllowsInsecureHTTPLoads") is True
                ]
                if insecure:
                    issues.append(
                        {
                            "severity": "medium",
                            "category": "insecure_transport",
                            "title": "特定域名允许明文 HTTP",
                            "description": f"{len(insecure)} 个域名配置 NSExceptionAllowsInsecureHTTPLoads=true",
                            "details": insecure[:20],
                            "recommendation": "确认这些域名确实无法使用 HTTPS",
                        }
                    )
                    security_result["risk_score"] += 10

        # 自定义 URL Scheme — 可被其他应用劫持/伪造 deep link
        url_types = bundle_info.get("CFBundleURLTypes")
        if isinstance(url_types, list):
            schemes = [
                s
                for t in url_types
                if isinstance(t, dict)
                for s in (t.get("CFBundleURLSchemes") or [])
            ]
            if schemes:
                issues.append(
                    {
                        "severity": "medium",
                        "category": "url_scheme_hijacking",
                        "title": "注册自定义 URL Scheme",
                        "description": f"应用注册 {len(schemes)} 个自定义 URL Scheme, iOS 不保证唯一性, 可被恶意应用劫持 (MASVS-PLATFORM-3)",
                        "details": schemes[:20],
                        "recommendation": "改用 Universal Links, 并对 URL Scheme 入参严格校验",
                    }
                )
                security_result["risk_score"] += 10

        # iTunes 文件共享 — 暴露 Documents 目录
        if bundle_info.get("UIFileSharingEnabled") is True:
            issues.append(
                {
                    "severity": "medium",
                    "category": "data_exposure",
                    "title": "iTunes 文件共享已开启",
                    "description": "UIFileSharingEnabled=true, Documents 目录经 Finder/iTunes 暴露给主机",
                    "recommendation": "如非必要请关闭, 或避免在 Documents 存放敏感数据",
                }
            )
            security_result["risk_score"] += 10

        # 敏感权限声明 — 隐私面 (声明本身正常, 仅 info)
        perm_keys = sorted(k for k in bundle_info if k.endswith("UsageDescription"))
        if perm_keys:
            findings.append(
                {
                    "category": "privacy",
                    "title": "声明敏感数据访问权限",
                    "description": f"应用声明 {len(perm_keys)} 项敏感权限用途",
                    "details": perm_keys,
                }
            )

    def _generate_analysis_summary(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """生成分析摘要"""
        try:
            summary = {
                "file_name": result["file_info"].get("file_name", "unknown"),
                "file_size_mb": result["file_info"].get("file_size_mb", 0),
                "app_name": result["structure_analysis"]
                .get("app_info", {})
                .get("app_name", "unknown"),
                "is_signed": result["signature_analysis"].get("is_signed", False),
                "architectures": result["macho_analysis"].get("architectures", []),
                "total_files": result["structure_analysis"].get("total_files", 0),
                "total_resources": result["resource_analysis"].get("total_resources", 0),
                "security_issues_count": len(result["security_issues"]),
                "findings_count": len(result["findings"]),
                "risk_level": result["security_analysis"].get("risk_level", "unknown"),
                "risk_score": result["security_analysis"].get("risk_score", 0),
            }

            return summary

        except Exception as e:
            logger.error(f"摘要生成失败: {e}")
            return {"error": str(e)}
