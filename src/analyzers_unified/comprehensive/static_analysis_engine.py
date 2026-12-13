"""
静态分析引擎
===========

整合所有静态分析能力，包括Manifest、字节码、原生库、资源和证书分析。

主要功能:
- Manifest安全分析
- 字节码反编译和分析
- SO库分析
- 资源文件分析
- 证书和签名分析
"""

import asyncio
import json
import logging
import os
import re
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from src.utils.safe_extract import ZipBombError, safe_extract_apk, safe_extract_zip

from ..core.ghidra_native import NativeGhidraAnalyzer
from ..formats.apk.core.cert_analyzer import CertificateAnalyzer
from ..formats.apk.core.manifest_parser import ManifestParser
from ..formats.apk.core.string_extractor import StringExtractor

# 导入已有的分析器
from ..formats.apk.mobsf_analyzer import MobSFAnalyzer


logger = logging.getLogger(__name__)


class StaticAnalysisEngine:
    """静态分析引擎"""

    def __init__(self) -> None:
        """初始化静态分析引擎"""
        # 初始化各分析组件
        self.mobsf_analyzer = MobSFAnalyzer()
        self.ghidra_analyzer = None  # 延迟初始化

        # 分析结果缓存
        self.cache = {}

    async def initialize(self) -> None:
        """初始化引擎"""
        logger.info("Initializing Static Analysis Engine")

        # 初始化Ghidra分析器
        if not self.ghidra_analyzer:
            self.ghidra_analyzer = NativeGhidraAnalyzer()

    async def analyze(
        self, apk_path: str, work_dir: Path, config: Dict[str, bool]
    ) -> Dict[str, Any]:
        """
        执行静态分析

        Args:
            apk_path: APK文件路径
            work_dir: 工作目录
            config: 分析配置

        Returns:
            静态分析结果
        """
        logger.info(f"Starting static analysis for {apk_path}")

        results = {
            "package_info": {},
            "manifest_analysis": {},
            "bytecode_analysis": {},
            "native_analysis": {},
            "resource_analysis": {},
            "certificate_analysis": {},
            "risk_score": 0,
        }

        # 解压APK
        extract_dir = work_dir / "extracted"
        extract_dir.mkdir(exist_ok=True)

        try:
            safe_extract_apk(str(apk_path), str(extract_dir))
        except Exception as e:
            logger.error(f"Failed to extract APK: {e}")
            return results

        # 1. 基础包信息分析
        package_info = await self._extract_package_info(apk_path, extract_dir)
        results["package_info"] = package_info

        # 2. Manifest分析
        if config.get("manifest_analysis", True):
            manifest_results = await self._analyze_manifest(extract_dir)
            results["manifest_analysis"] = manifest_results

        # 3. 字节码分析
        if config.get("bytecode_analysis", True):
            bytecode_results = await self._analyze_bytecode(apk_path, work_dir)
            results["bytecode_analysis"] = bytecode_results

        # 4. 原生库分析
        if config.get("native_analysis", True):
            native_results = await self._analyze_native_libraries(extract_dir, work_dir)
            results["native_analysis"] = native_results

        # 5. 资源分析
        if config.get("resource_analysis", True):
            resource_results = await self._analyze_resources(extract_dir)
            results["resource_analysis"] = resource_results

        # 6. 证书分析
        if config.get("certificate_analysis", True):
            cert_results = await self._analyze_certificate(apk_path, extract_dir)
            results["certificate_analysis"] = cert_results

        # 7. 计算风险评分
        results["risk_score"] = self._calculate_risk_score(results)

        return results

    async def _extract_package_info(self, apk_path: str, extract_dir: Path) -> Dict[str, Any]:
        """提取包基础信息"""
        logger.info("Extracting package information")

        # 使用MobSF分析器获取基础信息
        analysis_result = await self.mobsf_analyzer.analyze(apk_path)

        package_info = {
            "package_name": analysis_result.get("package_name", "Unknown"),
            "version_name": analysis_result.get("version_name", "Unknown"),
            "version_code": analysis_result.get("version_code", "Unknown"),
            "min_sdk": analysis_result.get("min_sdk_version", "Unknown"),
            "target_sdk": analysis_result.get("target_sdk_version", "Unknown"),
            "main_activity": self._find_main_activity(extract_dir),
            "file_count": len(list(extract_dir.rglob("*"))),
            "dex_count": len(list(extract_dir.glob("*.dex"))),
            "native_libs": self._list_native_libs(extract_dir),
        }

        return package_info

    def _find_main_activity(self, extract_dir: Path) -> Optional[str]:
        """查找主Activity"""
        # 从AndroidManifest.xml中查找
        manifest_path = extract_dir / "AndroidManifest.xml"
        if manifest_path.exists():
            try:
                parser = ManifestParser()
                manifest_data = parser.parse(str(manifest_path))

                # 查找MAIN action的activity
                for activity in manifest_data.get("activities", []):
                    for intent_filter in activity.get("intent_filters", []):
                        if "android.intent.action.MAIN" in intent_filter.get("actions", []):
                            return activity.get("name")
            except Exception as e:
                logger.error(f"Error finding main activity: {e}")

        return None

    def _list_native_libs(self, extract_dir: Path) -> List[str]:
        """列出原生库"""
        native_libs = []
        lib_dir = extract_dir / "lib"

        if lib_dir.exists():
            for arch_dir in lib_dir.iterdir():
                if arch_dir.is_dir():
                    for lib_file in arch_dir.glob("*.so"):
                        native_libs.append(f"{arch_dir.name}/{lib_file.name}")

        return native_libs

    async def _analyze_manifest(self, extract_dir: Path) -> Dict[str, Any]:
        """分析AndroidManifest.xml"""
        logger.info("Analyzing AndroidManifest.xml")

        manifest_results = {
            "permissions": {},
            "components": {},
            "security_issues": [],
            "features": [],
        }

        manifest_path = extract_dir / "AndroidManifest.xml"
        if not manifest_path.exists():
            logger.warning("AndroidManifest.xml not found")
            return manifest_results

        try:
            parser = ManifestParser()
            manifest_data = parser.parse(str(manifest_path))

            # 分析权限
            permissions = manifest_data.get("permissions", [])
            manifest_results["permissions"] = {
                "total": len(permissions),
                "dangerous": self._identify_dangerous_permissions(permissions),
                "custom": [p for p in permissions if not p.startswith("android.permission.")],
                "all": permissions,
            }

            # 分析组件
            manifest_results["components"] = {
                "activities": len(manifest_data.get("activities", [])),
                "services": len(manifest_data.get("services", [])),
                "receivers": len(manifest_data.get("receivers", [])),
                "providers": len(manifest_data.get("providers", [])),
                "exported_components": self._find_exported_components(manifest_data),
            }

            # 检查安全问题
            security_issues = []

            # 检查debuggable
            if manifest_data.get("debuggable", False):
                security_issues.append(
                    {
                        "type": "debuggable",
                        "severity": "high",
                        "description": "Application is debuggable",
                    }
                )

            # 检查allowBackup
            if manifest_data.get("allow_backup", True):
                security_issues.append(
                    {
                        "type": "backup",
                        "severity": "medium",
                        "description": "Application allows backup",
                    }
                )

            # 检查cleartext traffic
            if manifest_data.get("uses_cleartext_traffic", False):
                security_issues.append(
                    {
                        "type": "cleartext",
                        "severity": "medium",
                        "description": "Application allows cleartext traffic",
                    }
                )

            manifest_results["security_issues"] = security_issues

            # 提取使用的features
            manifest_results["features"] = manifest_data.get("features", [])

        except Exception as e:
            logger.error(f"Error analyzing manifest: {e}")

        return manifest_results

    def _identify_dangerous_permissions(self, permissions: List[str]) -> List[str]:
        """识别危险权限"""
        dangerous_perms = [
            "android.permission.READ_CALENDAR",
            "android.permission.WRITE_CALENDAR",
            "android.permission.CAMERA",
            "android.permission.READ_CONTACTS",
            "android.permission.WRITE_CONTACTS",
            "android.permission.GET_ACCOUNTS",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.ACCESS_COARSE_LOCATION",
            "android.permission.RECORD_AUDIO",
            "android.permission.READ_PHONE_STATE",
            "android.permission.CALL_PHONE",
            "android.permission.READ_CALL_LOG",
            "android.permission.WRITE_CALL_LOG",
            "android.permission.ADD_VOICEMAIL",
            "android.permission.USE_SIP",
            "android.permission.PROCESS_OUTGOING_CALLS",
            "android.permission.BODY_SENSORS",
            "android.permission.SEND_SMS",
            "android.permission.RECEIVE_SMS",
            "android.permission.READ_SMS",
            "android.permission.RECEIVE_WAP_PUSH",
            "android.permission.RECEIVE_MMS",
            "android.permission.READ_EXTERNAL_STORAGE",
            "android.permission.WRITE_EXTERNAL_STORAGE",
        ]

        return [p for p in permissions if p in dangerous_perms]

    def _find_exported_components(self, manifest_data: Dict[str, Any]) -> Dict[str, int]:
        """查找导出的组件"""
        exported = {"activities": 0, "services": 0, "receivers": 0, "providers": 0}

        for activity in manifest_data.get("activities", []):
            if activity.get("exported", False):
                exported["activities"] += 1

        for service in manifest_data.get("services", []):
            if service.get("exported", False):
                exported["services"] += 1

        for receiver in manifest_data.get("receivers", []):
            if receiver.get("exported", False):
                exported["receivers"] += 1

        for provider in manifest_data.get("providers", []):
            if provider.get("exported", False):
                exported["providers"] += 1

        return exported

    async def _analyze_bytecode(self, apk_path: str, work_dir: Path) -> Dict[str, Any]:
        """分析字节码"""
        logger.info("Analyzing bytecode")

        bytecode_results = {
            "classes_count": 0,
            "methods_count": 0,
            "suspicious_apis": [],
            "obfuscation_level": "none",
            "third_party_libs": [],
            "security_findings": [],
        }

        # 使用jadx或其他工具反编译
        # 这里使用简化的实现

        # 检查是否有.dex文件
        extract_dir = work_dir / "extracted"
        dex_files = list(extract_dir.glob("*.dex"))

        if not dex_files:
            logger.warning("No DEX files found")
            return bytecode_results

        # M-fix 危险 API 检测 (双模式, 精度优先):
        # ① 优先 androguard 调用图 (AnalyzeAPK + xref): 检测危险 API 的**实际调用点** (精确,
        #    排除字符串字面量 FP), 实测 8MB APK ~3.7s; 超时(60s)/失败/缺依赖 → graceful fallback
        # ② fallback DEX string-table: 描述符存在性 (低精度但无依赖)
        apis = None
        detection = "dex_string_table"
        try:
            apis = await asyncio.wait_for(
                asyncio.to_thread(self._scan_apis_androguard, apk_path), timeout=60
            )
        except (TimeoutError, Exception) as e:  # noqa: BLE001 - 任意失败均诚实降级
            logger.warning(f"androguard API scan failed/timeout (fallback string-table): {e}")
            apis = None
        if apis is not None:
            detection = "androguard_callgraph"
        else:
            apis = self._scan_dex_dangerous_apis(dex_files)  # 字节扫描 fallback

        bytecode_results["suspicious_apis"] = apis

        # M-fix 混淆检测 (双模式, 精度优先, 复用 #2 pattern):
        # ① androguard 真实 app-defined 类/方法短名比例 (get_classes+is_external 排除
        #    external/framework, 精确), 仅当 API androguard 通道已成功 (androguard 可用且 APK
        #    可解析) 才尝试 — 避免无谓重试; 超时(60s)/失败 → graceful fallback
        # ② fallback DEX string-table 类名比例启发式 (无依赖)
        obf = None
        obf_detection = "dex_string_table_ratio"
        if detection == "androguard_callgraph":
            try:
                obf = await asyncio.wait_for(
                    asyncio.to_thread(self._detect_obfuscation_androguard, apk_path), timeout=60
                )
            except (TimeoutError, Exception) as e:  # noqa: BLE001 - 任意失败均诚实降级
                logger.warning(
                    f"androguard obfuscation scan failed/timeout (fallback string-table): {e}"
                )
                obf = None
            if obf is not None:
                obf_detection = "androguard_class_method_ratio"
        if obf is None:
            obf = self._detect_obfuscation_level(work_dir)
        bytecode_results["obfuscation_level"] = obf

        bytecode_results["backend_status"] = "real"
        bytecode_results["detection_method"] = detection
        bytecode_results["obfuscation_detection"] = obf_detection
        bytecode_results["note"] = (
            f"dangerous-API detection via {detection} "
            "(androguard=actual call sites/精确; string-table=descriptor presence/fallback); "
            f"obfuscation via {obf_detection} "
            "(androguard=app class+method short-name ratio/精确; string-table=class-name ratio/fallback)"
        )

        return bytecode_results

    # 框架包前缀 (混淆判定时排除, 它们的类名不会被 app 混淆)
    _FRAMEWORK_PREFIXES = (
        "Landroid/",
        "Landroidx/",
        "Ljava/",
        "Ljavax/",
        "Lkotlin/",
        "Lkotlinx/",
        "Ldalvik/",
        "Lcom/google/",
        "Lorg/",
        "Ljunit/",
    )

    def _detect_obfuscation_level(self, work_dir: Path) -> str:
        """检测混淆级别 (M-fix: 真实 DEX 类名短名比例启发式, input-dependent)。

        ProGuard/R8 将 app 类/方法重命名为单/双字符 (a, b, c/d) → 非框架类型描述符中
        短类名 (<=2 字符) 的比例是真实混淆信号。无 androguard 依赖, 复用 binary_strings。
        诚实边界: 比例启发式 (非确定性 ground truth); 类太少 (<5) 返 unknown。
        """

        from src.utils.binary_strings import extract_strings_from_bytes

        extract_dir = work_dir / "extracted"
        dex_files = list(extract_dir.glob("*.dex"))
        if not dex_files:
            return "unknown"

        total = 0
        short = 0
        for dex_file in dex_files:
            try:
                data = dex_file.read_bytes()
            except Exception:
                continue
            joined = "\n".join(extract_strings_from_bytes(data, min_length=1))
            for desc in re.findall(r"L[A-Za-z0-9_$/]+;", joined):
                if desc.startswith(self._FRAMEWORK_PREFIXES):
                    continue
                short_name = desc[1:-1].rsplit("/", 1)[-1]  # 最后一段类名
                total += 1
                if len(short_name) <= 2:
                    short += 1

        if total < 5:
            return "unknown"  # 非框架类太少, 无法可靠判定
        ratio = short / total
        if ratio > 0.6:
            return "high"
        if ratio > 0.3:
            return "medium"
        if ratio > 0.1:
            return "low"
        return "none"

    # M-fix: 危险 API DEX 描述符表 (api 名, 须全部出现的描述符片段, risk, 描述)
    # DEX string pool 含被引用 type/method 描述符 → 存在性 = 该 API 被引用 (input-dependent)
    _DANGEROUS_DEX_APIS = [
        ("Runtime.exec", ["Ljava/lang/Runtime;", "exec"], "high", "Executes system commands"),
        ("DexClassLoader", ["Ldalvik/system/DexClassLoader;"], "high", "Dynamic code loading"),
        ("PathClassLoader", ["Ldalvik/system/PathClassLoader;"], "medium", "Dynamic class loading"),
        ("Cipher.getInstance", ["Ljavax/crypto/Cipher;"], "medium", "Cryptographic operations"),
        (
            "Reflection.invoke",
            ["Ljava/lang/reflect/Method;"],
            "medium",
            "Reflection method invocation",
        ),
        (
            "System.loadLibrary",
            ["Ljava/lang/System;", "loadLibrary"],
            "low",
            "Native library loading",
        ),
        ("ProcessBuilder", ["Ljava/lang/ProcessBuilder;"], "high", "Process spawning"),
    ]

    def _scan_dex_dangerous_apis(self, dex_files: List[Path]) -> List[Dict[str, Any]]:
        """扫描 .dex string-table 检测危险 API 引用 (真实, input-dependent, 无 androguard 依赖)。"""
        from src.utils.binary_strings import extract_strings_from_bytes

        found: Dict[str, Dict[str, Any]] = {}
        for dex_file in dex_files:
            try:
                data = dex_file.read_bytes()
            except Exception as e:
                logger.warning(f"Failed reading {dex_file}: {e}")
                continue
            joined = "\n".join(extract_strings_from_bytes(data, min_length=3))
            for api, descriptors, risk, desc in self._DANGEROUS_DEX_APIS:
                if api in found:
                    continue
                if all(d in joined for d in descriptors):
                    found[api] = {
                        "api": api,
                        "risk": risk,
                        "description": desc,
                        "evidence": f"DEX descriptor(s) {descriptors} present in {dex_file.name}",
                        "detection": "dex_string_table",
                    }
        return list(found.values())

    # androguard 调用图危险 API (类描述符, 方法名 regex, api 名, risk, 描述)
    _ANDROGUARD_DANGEROUS_APIS = [
        ("Ljava/lang/Runtime;", "exec", "Runtime.exec", "high", "Executes system commands"),
        (
            "Ldalvik/system/DexClassLoader;",
            "<init>",
            "DexClassLoader",
            "high",
            "Dynamic code loading",
        ),
        (
            "Ldalvik/system/PathClassLoader;",
            "<init>",
            "PathClassLoader",
            "medium",
            "Dynamic class loading",
        ),
        (
            "Ljavax/crypto/Cipher;",
            "getInstance",
            "Cipher.getInstance",
            "medium",
            "Cryptographic operations",
        ),
        (
            "Ljava/lang/reflect/Method;",
            "invoke",
            "Reflection.invoke",
            "medium",
            "Reflection method invocation",
        ),
        ("Ljava/lang/ProcessBuilder;", "start", "ProcessBuilder", "high", "Process spawning"),
    ]

    def _get_dx(self, apk_path: str) -> None:
        """AnalyzeAPK 单次解析 + 实例级单条缓存 — 同一 apk_path 复用 dx, 避免 #2(危险 API 调用图)
        与 #16(混淆) 在 _analyze_bytecode 内重复 parse (实测 8MB ~3.9s/次, 复用省一半)。

        返回 androguard Analysis (dx) 或 None (androguard 缺失/解析失败; 解析失败亦缓存避免重试)。
        _analyze_bytecode 内调用串行 (obfuscation gated on API 成功), 无并发竞争; 单条缓存键=
        apk_path → 新 apk 自动 evict, 内存 bounded。
        """
        cache = getattr(self, "_dx_cache", None)
        if cache is not None and cache[0] == apk_path:
            return cache[1]
        try:
            try:
                from loguru import logger as _loguru

                _loguru.disable("androguard")
            except Exception:
                pass
            from androguard.misc import AnalyzeAPK
        except Exception:
            return None  # androguard 不可用 (环境态, 不缓存) → fallback string-table
        try:
            _a, _d, dx = AnalyzeAPK(apk_path)
        except Exception as e:
            logger.warning(f"androguard AnalyzeAPK failed: {e}")
            self._dx_cache = (apk_path, None)  # 缓存失败避免 #2/#16 重复重试
            return None
        self._dx_cache = (apk_path, dx)
        return dx

    def _scan_apis_androguard(self, apk_path: str) -> None:
        """androguard 调用图: 检测危险 API 的**实际调用点** (精确, 排除字符串字面量 FP)。

        返回 finding 列表 (callers>0 才报); androguard 缺失/失败 → 返回 None (触发 string-table
        fallback)。同步函数, 由调用方 asyncio.to_thread + wait_for 超时包裹; dx 经 _get_dx 复用
        (与 #16 混淆共享单次 AnalyzeAPK)。
        """
        dx = self._get_dx(apk_path)
        if dx is None:
            return None
        found = []
        for cls, meth, api, risk, desc in self._ANDROGUARD_DANGEROUS_APIS:
            callers = 0
            try:
                for m in dx.find_methods(classname=cls, methodname=meth):
                    callers += sum(1 for _ in m.get_xref_from())
            except Exception:
                continue
            if callers > 0:
                found.append(
                    {
                        "api": api,
                        "risk": risk,
                        "description": desc,
                        "evidence": f"{callers} actual call site(s) via androguard xref",
                        "call_sites": callers,
                        "detection": "androguard_callgraph",
                    }
                )
        return found

    def _detect_obfuscation_androguard(self, apk_path: str) -> Optional[str]:
        """androguard 真实混淆检测: app-defined 类/方法短名比例 (精确, 排除 external/framework)。

        ProGuard/R8 将 app 类/方法重命名为单/双字符 → app-defined 类 (非 external, 非框架前缀)
        与方法的短名 (<=2 字符) 比例是真实混淆信号。androguard get_classes()/is_external() 精确
        区分 *已定义* app 类 (优于 string-table regex 把所有被引用描述符/字面量混入分母)。
        返回 level (high/medium/low/none) 或 None (androguard 缺失/失败/app 类太少 → fallback)。
        同步函数, 由调用方 asyncio.to_thread + wait_for 超时包裹; dx 经 _get_dx 复用 (与 #2
        危险 API 调用图共享单次 AnalyzeAPK, 避免重复 parse)。
        """
        dx = self._get_dx(apk_path)
        if dx is None:
            return None
        total = short = 0
        m_total = m_short = 0
        for c in dx.get_classes():
            try:
                if c.is_external():
                    continue
            except Exception:
                continue
            name = str(c.name)
            if name.startswith(self._FRAMEWORK_PREFIXES):
                continue
            seg = name[1:-1].rsplit("/", 1)[-1].split("$")[0]  # 类名末段 (去内部类后缀)
            total += 1
            if len(seg) <= 2:
                short += 1
            try:
                for m in c.get_methods():
                    mn = str(m.name)
                    if mn in ("<init>", "<clinit>"):
                        continue
                    m_total += 1
                    if len(mn) <= 2:
                        m_short += 1
            except Exception:
                continue
        if total < 5:
            return None  # app 类太少, 无法可靠判定 → fallback
        class_ratio = short / total
        method_ratio = (m_short / m_total) if m_total else 0.0
        # 组合信号: 类名混淆为主 (0.7) + 方法名为辅 (0.3)
        ratio = 0.7 * class_ratio + 0.3 * method_ratio
        if ratio > 0.5:
            return "high"
        if ratio > 0.25:
            return "medium"
        if ratio > 0.1:
            return "low"
        return "none"

    async def _analyze_native_libraries(self, extract_dir: Path, work_dir: Path) -> Dict[str, Any]:
        """分析原生库"""
        logger.info("Analyzing native libraries")

        native_results = {
            "libraries": [],
            "architectures": [],
            "security_findings": [],
            "symbols": {},
            "dependencies": {},
        }

        lib_dir = extract_dir / "lib"
        if not lib_dir.exists():
            logger.info("No native libraries found")
            return native_results

        # 收集所有SO文件
        so_files = []
        architectures = set()

        for arch_dir in lib_dir.iterdir():
            if arch_dir.is_dir():
                architectures.add(arch_dir.name)
                for so_file in arch_dir.glob("*.so"):
                    so_files.append(
                        {
                            "name": so_file.name,
                            "arch": arch_dir.name,
                            "path": str(so_file),
                            "size": so_file.stat().st_size,
                        }
                    )

        native_results["libraries"] = so_files
        native_results["architectures"] = list(architectures)

        # 使用Ghidra分析每个SO文件
        if self.ghidra_analyzer and so_files:
            for so_info in so_files[:3]:  # 限制分析数量
                try:
                    ghidra_results = await self.ghidra_analyzer.analyze(
                        so_info["path"], analysis_type="security"
                    )

                    # 提取关键信息
                    if ghidra_results and "functions" in ghidra_results:
                        native_results["symbols"][so_info["name"]] = {
                            "function_count": len(ghidra_results["functions"]),
                            "suspicious_functions": self._find_suspicious_functions(
                                ghidra_results["functions"]
                            ),
                        }

                except Exception as e:
                    logger.error(f"Error analyzing {so_info['name']}: {e}")

        return native_results

    def _find_suspicious_functions(self, functions: List[Dict[str, Any]]) -> List[str]:
        """查找可疑函数"""
        suspicious = []
        suspicious_patterns = [
            "exec",
            "system",
            "dlopen",
            "ptrace",
            "kill",
            "fork",
            "socket",
            "connect",
        ]

        for func in functions:
            func_name = func.get("name", "").lower()
            for pattern in suspicious_patterns:
                if pattern in func_name:
                    suspicious.append(func["name"])
                    break

        return suspicious

    async def _analyze_resources(self, extract_dir: Path) -> Dict[str, Any]:
        """分析资源文件"""
        logger.info("Analyzing resources")

        resource_results = {
            "total_files": 0,
            "file_types": {},
            "suspicious_files": [],
            "embedded_files": [],
            "strings": {},
        }

        # 统计文件类型
        file_types = {}
        suspicious_files = []

        for file_path in extract_dir.rglob("*"):
            if file_path.is_file():
                resource_results["total_files"] += 1

                # 获取文件扩展名
                ext = file_path.suffix.lower()
                file_types[ext] = file_types.get(ext, 0) + 1

                # 检查可疑文件
                if ext in [".exe", ".dll", ".elf", ".sh", ".bat"]:
                    suspicious_files.append(
                        {
                            "path": str(file_path.relative_to(extract_dir)),
                            "type": ext,
                            "size": file_path.stat().st_size,
                        }
                    )

        resource_results["file_types"] = file_types
        resource_results["suspicious_files"] = suspicious_files

        # 提取字符串
        string_extractor = StringExtractor()

        # 从主要文件提取字符串
        key_files = ["classes.dex", "resources.arsc"]
        for key_file in key_files:
            file_path = extract_dir / key_file
            if file_path.exists():
                try:
                    strings = string_extractor.extract_from_file(str(file_path))
                    resource_results["strings"][key_file] = {
                        "total": len(strings["all_strings"]),
                        "urls": strings["urls"][:10],  # 限制数量
                        "emails": strings["emails"][:5],
                        "api_keys": strings["api_keys"][:5],
                    }
                except Exception as e:
                    logger.error(f"Error extracting strings from {key_file}: {e}")

        return resource_results

    async def _analyze_certificate(self, apk_path: str, extract_dir: Path) -> Dict[str, Any]:
        """分析证书"""
        logger.info("Analyzing certificate")

        cert_analyzer = CertificateAnalyzer()
        cert_results = cert_analyzer.analyze(apk_path)

        # 增强分析结果
        if cert_results:
            # 检查证书安全性
            security_issues = []

            # 检查是否使用调试证书
            if cert_results.get("is_debug_cert", False):
                security_issues.append(
                    {
                        "type": "debug_certificate",
                        "severity": "high",
                        "description": "APK signed with debug certificate",
                    }
                )

            # 检查证书有效期
            validity = cert_results.get("validity", {})
            if validity:
                # 这里应该检查实际的有效期
                pass

            cert_results["security_issues"] = security_issues

        return cert_results

    def _calculate_risk_score(self, results: Dict[str, Any]) -> float:
        """计算风险评分"""
        risk_score = 0

        # Manifest风险
        manifest = results.get("manifest_analysis", {})

        # 危险权限
        dangerous_perms = len(manifest.get("permissions", {}).get("dangerous", []))
        risk_score += min(dangerous_perms * 2, 20)  # 最多20分

        # 安全问题
        security_issues = manifest.get("security_issues", [])
        for issue in security_issues:
            if issue["severity"] == "high":
                risk_score += 10
            elif issue["severity"] == "medium":
                risk_score += 5

        # 导出组件
        exported = manifest.get("components", {}).get("exported_components", {})
        total_exported = sum(exported.values())
        risk_score += min(total_exported * 3, 15)  # 最多15分

        # 字节码风险
        bytecode = results.get("bytecode_analysis", {})

        # 可疑API
        suspicious_apis = bytecode.get("suspicious_apis", [])
        for api in suspicious_apis:
            if api["risk"] == "high":
                risk_score += 8
            elif api["risk"] == "medium":
                risk_score += 4

        # 混淆级别
        obfuscation = bytecode.get("obfuscation_level", "none")
        if obfuscation == "high":
            risk_score += 10  # 高度混淆可能隐藏恶意行为
        elif obfuscation == "none":
            risk_score += 5  # 无混淆可能容易被逆向

        # 原生库风险
        native = results.get("native_analysis", {})
        if native.get("libraries", []):
            risk_score += 5  # 使用原生库

        # 证书风险
        cert = results.get("certificate_analysis", {})
        cert_issues = cert.get("security_issues", [])
        for issue in cert_issues:
            if issue["severity"] == "high":
                risk_score += 15

        # 确保分数在0-100之间
        return min(max(risk_score, 0), 100)
