#!/usr/bin/env python3
"""
越狱检测绕过风险分析器

分析iOS应用越狱检测实现的绕过风险，评估可能的绕过方法和安全风险。

作者: Claude
日期: 2025年4月15日
版本: 0.2.0
"""

import json
import logging
import os
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any


# 配置日志
logger = logging.getLogger(__name__)


class JailbreakBypassRiskAnalyzer:
    """越狱检测绕过风险分析器类"""

    def __init__(self) -> None:
        """初始化越狱检测绕过风险分析器"""
        # 绕过技术数据库
        self.bypass_techniques = [
            {
                "id": "HOOK-FILE-CHECK",
                "name": "文件路径检查绕过",
                "description": "通过挂钩文件系统API绕过文件路径检查",
                "affected_apis": [
                    "stat",
                    "access",
                    "fopen",
                    "open",
                    "readdir",
                    "NSFileManager fileExistsAtPath",
                    "checkResourceIsReachableAndReturnError",
                ],
                "implementation_complexity": "low",
                "detection_difficulty": "medium",
                "risk_level": "medium",
                "effectiveness": "high",
                "mitigation": "使用多种不同的文件检查方法，结合其他类型的检测",
            },
            {
                "id": "HOOK-URL-SCHEME",
                "name": "URL方案检查绕过",
                "description": "通过挂钩URL方案检查API绕过URL方案检测",
                "affected_apis": ["canOpenURL", "UIApplication canOpenURL", "LSCanOpenURLString"],
                "implementation_complexity": "low",
                "detection_difficulty": "medium",
                "risk_level": "medium",
                "effectiveness": "high",
                "mitigation": "结合其他类型的检测，不只依赖URL方案检查",
            },
            {
                "id": "HOOK-ENV-VAR",
                "name": "环境变量检查绕过",
                "description": "通过挂钩环境变量API绕过环境变量检测",
                "affected_apis": ["getenv", "setenv", "_NSGetEnviron", "environ"],
                "implementation_complexity": "medium",
                "detection_difficulty": "medium",
                "risk_level": "medium",
                "effectiveness": "high",
                "mitigation": "结合其他类型的检测，不只依赖环境变量检查",
            },
            {
                "id": "HOOK-DYLD-CHECK",
                "name": "动态库检查绕过",
                "description": "通过挂钩动态库加载API绕过动态库检测",
                "affected_apis": [
                    "dlopen",
                    "dlsym",
                    "_dyld_get_image_name",
                    "NSLookupSymbolInImage",
                ],
                "implementation_complexity": "high",
                "detection_difficulty": "high",
                "risk_level": "high",
                "effectiveness": "high",
                "mitigation": "使用低级别API检测库加载，结合其他类型的检测",
            },
            {
                "id": "HOOK-FORK-CHECK",
                "name": "进程检查绕过",
                "description": "通过挂钩进程创建API绕过进程检测",
                "affected_apis": ["fork", "vfork", "system", "popen", "posix_spawn"],
                "implementation_complexity": "medium",
                "detection_difficulty": "high",
                "risk_level": "high",
                "effectiveness": "high",
                "mitigation": "使用非标准方法检测进程，结合其他类型的检测",
            },
            {
                "id": "HOOK-SWIFT-CHECK",
                "name": "Swift检查绕过",
                "description": "通过挂钩Swift API绕过Swift实现的检测",
                "affected_apis": [
                    "FileManager.default.fileExists",
                    "ProcessInfo.processInfo.environment",
                ],
                "implementation_complexity": "high",
                "detection_difficulty": "high",
                "risk_level": "high",
                "effectiveness": "medium",
                "mitigation": "使用混合Objective-C和Swift实现，增加检测复杂性",
            },
            {
                "id": "HOOK-SANDBOX-CHECK",
                "name": "沙盒检查绕过",
                "description": "通过挂钩沙盒相关API绕过沙盒检测",
                "affected_apis": ["sandbox_check", "task_for_pid", "host_get_special_port"],
                "implementation_complexity": "very_high",
                "detection_difficulty": "very_high",
                "risk_level": "very_high",
                "effectiveness": "high",
                "mitigation": "使用多层次沙盒检测，结合其他类型的检测",
            },
            {
                "id": "HOOK-OBJC-RUNTIME",
                "name": "Objective-C运行时绕过",
                "description": "通过挂钩Objective-C运行时API绕过动态检测",
                "affected_apis": [
                    "objc_getClass",
                    "class_getInstanceMethod",
                    "method_exchangeImplementations",
                ],
                "implementation_complexity": "very_high",
                "detection_difficulty": "very_high",
                "risk_level": "very_high",
                "effectiveness": "high",
                "mitigation": "使用混淆和反调试技术保护检测代码",
            },
            {
                "id": "HOOK-SECURE-API",
                "name": "安全框架绕过",
                "description": "通过挂钩安全框架API绕过安全检测",
                "affected_apis": [
                    "SecStaticCodeCheckValidityWithErrors",
                    "SecTaskCopyValueForEntitlement",
                    "SecTrustEvaluateWithError",
                ],
                "implementation_complexity": "very_high",
                "detection_difficulty": "extreme",
                "risk_level": "very_high",
                "effectiveness": "high",
                "mitigation": "使用多层次安全检测，结合其他类型的检测",
            },
            {
                "id": "DYLD-INTERPOSING",
                "name": "DYLD插入绕过",
                "description": "使用DYLD_INSERT_LIBRARIES插入自定义库绕过检测",
                "affected_apis": ["all"],
                "implementation_complexity": "medium",
                "detection_difficulty": "medium",
                "risk_level": "high",
                "effectiveness": "high",
                "mitigation": "检测DYLD_INSERT_LIBRARIES环境变量，使用代码签名验证",
            },
            {
                "id": "FRIDA-BYPASS",
                "name": "Frida绕过",
                "description": "使用Frida动态仪器化框架绕过检测",
                "affected_apis": ["all"],
                "implementation_complexity": "medium",
                "detection_difficulty": "medium",
                "risk_level": "high",
                "effectiveness": "very_high",
                "mitigation": "检测Frida特征，使用反调试技术",
            },
            {
                "id": "SUBSTRATE-BYPASS",
                "name": "Substrate绕过",
                "description": "使用Cydia Substrate/Substitute框架绕过检测",
                "affected_apis": ["all"],
                "implementation_complexity": "medium",
                "detection_difficulty": "medium",
                "risk_level": "high",
                "effectiveness": "very_high",
                "mitigation": "检测Substrate/Substitute库，使用反调试技术",
            },
            {
                "id": "BINARY-PATCHING",
                "name": "二进制修补",
                "description": "通过修改应用二进制文件禁用越狱检测",
                "affected_apis": ["all"],
                "implementation_complexity": "high",
                "detection_difficulty": "high",
                "risk_level": "very_high",
                "effectiveness": "very_high",
                "mitigation": "使用代码混淆和完整性检查，检测代码签名改变",
            },
            {
                "id": "TROLLSTORE-BYPASS",
                "name": "TrollStore绕过",
                "description": "使用TrollStore安装未签名应用并修改越狱检测",
                "affected_apis": ["all"],
                "implementation_complexity": "medium",
                "detection_difficulty": "medium",
                "risk_level": "high",
                "effectiveness": "high",
                "mitigation": "检测TrollStore特征，使用代码签名验证",
            },
            {
                "id": "LDID-FAKE-ENTITLEMENTS",
                "name": "伪造授权",
                "description": "使用ldid工具伪造应用授权文件",
                "affected_apis": ["SecTaskCopyValueForEntitlement", "entitlements检查"],
                "implementation_complexity": "high",
                "detection_difficulty": "high",
                "risk_level": "high",
                "effectiveness": "medium",
                "mitigation": "使用多种方法验证授权，不只依赖一种检查方法",
            },
            {
                "id": "DYLIB-INJECTION",
                "name": "动态库注入",
                "description": "在运行时注入动态库修改应用行为",
                "affected_apis": ["all"],
                "implementation_complexity": "high",
                "detection_difficulty": "high",
                "risk_level": "high",
                "effectiveness": "high",
                "mitigation": "检测动态库注入特征，使用代码签名验证",
            },
            {
                "id": "JIT-MEMORY-PATCH",
                "name": "JIT内存修补",
                "description": "在运行时修改内存中的代码绕过检测",
                "affected_apis": ["all"],
                "implementation_complexity": "very_high",
                "detection_difficulty": "very_high",
                "risk_level": "very_high",
                "effectiveness": "very_high",
                "mitigation": "使用内存完整性检查，周期性验证代码段",
            },
            {
                "id": "IOS16-TROLLSTORE-PERSISTENCE",
                "name": "iOS 16 TrollStore持久化",
                "description": "利用iOS 16特定漏洞实现TrollStore持久化",
                "affected_apis": ["all"],
                "implementation_complexity": "high",
                "detection_difficulty": "high",
                "risk_level": "very_high",
                "effectiveness": "high",
                "mitigation": "检测TrollStore和iOS 16特定特征",
            },
            {
                "id": "IOS17-ROOTLESS-JB-BYPASS",
                "name": "iOS 17无根越狱绕过",
                "description": "使用iOS 17无根越狱技术绕过检测",
                "affected_apis": ["all"],
                "implementation_complexity": "high",
                "detection_difficulty": "high",
                "risk_level": "very_high",
                "effectiveness": "high",
                "mitigation": "检测iOS 17特定越狱特征，使用多层次检测",
            },
        ]

        # 创建API到绕过技术的映射
        self.api_to_bypass = defaultdict(list)
        for technique in self.bypass_techniques:
            for api in technique["affected_apis"]:
                self.api_to_bypass[api].append(technique["id"])

    def analyze_bypass_risks(self, detection_data: Any) -> Any:
        """
        分析越狱检测绕过风险

        参数:
            detection_data (dict): 越狱检测数据

        返回:
            dict: 绕过风险分析结果
        """
        results = {
            "overall_risk": {
                "score": 0,  # 0-100
                "level": "unknown",  # very_low, low, medium, high, very_high, extreme
                "description": "",
            },
            "vulnerable_apis": {},
            "possible_bypass_techniques": [],
            "risk_factors": [],
            "recommended_mitigations": [],
            "ios_version_specific_risks": {"ios16": [], "ios17": []},
        }

        # 分析检测数据中的API使用情况
        apis_used = set()

        # 提取文件检查API
        for file_check in detection_data.get("file_checks", []):
            if isinstance(file_check, dict) and "api" in file_check:
                apis_used.add(file_check["api"])

        # 提取URL方案检查API
        for url_check in detection_data.get("url_scheme_checks", []):
            if isinstance(url_check, dict) and "api" in url_check:
                apis_used.add(url_check["api"])

        # 提取环境变量检查API
        for env_check in detection_data.get("env_var_checks", []):
            if isinstance(env_check, dict) and "api" in env_check:
                apis_used.add(env_check["api"])

        # 提取动态库检查API
        for lib_check in detection_data.get("dyld_checks", []):
            if isinstance(lib_check, dict) and "api" in lib_check:
                apis_used.add(lib_check["api"])

        # 提取系统调用API
        for syscall in detection_data.get("syscall_usage", []):
            if isinstance(syscall, dict) and "api" in syscall:
                apis_used.add(syscall["api"])

        # 添加"all"以匹配通用绕过技术
        apis_used.add("all")

        # 分析每个API的绕过风险
        vulnerable_apis = {}
        possible_techniques = set()

        for api in apis_used:
            bypass_techniques = self.api_to_bypass.get(api, [])
            if bypass_techniques:
                vulnerable_apis[api] = bypass_techniques
                possible_techniques.update(bypass_techniques)

        # 查找对应的绕过技术详情
        bypasses = []
        for technique_id in possible_techniques:
            for technique in self.bypass_techniques:
                if technique["id"] == technique_id:
                    bypasses.append(technique)
                    break

        # 按风险等级排序
        risk_levels = {"low": 1, "medium": 2, "high": 3, "very_high": 4, "extreme": 5}

        bypasses.sort(key=lambda x: risk_levels.get(x.get("risk_level", ""), 0), reverse=True)

        # 计算整体风险
        if not bypasses:
            results["overall_risk"] = {
                "score": 0,
                "level": "very_low",
                "description": "未发现明显的绕过风险",
            }
        else:
            # 基于最高风险绕过技术
            highest_risk = bypasses[0]
            risk_level = highest_risk.get("risk_level", "medium")

            # 计算风险分数
            base_score = risk_levels.get(risk_level, 2) * 20  # 将1-5的风险等级转换为20-100的分数

            # 根据检测多样性调整分数
            detection_types = sum(
                [
                    1 if detection_data.get("file_checks", []) else 0,
                    1 if detection_data.get("url_scheme_checks", []) else 0,
                    1 if detection_data.get("env_var_checks", []) else 0,
                    1 if detection_data.get("dyld_checks", []) else 0,
                    1 if detection_data.get("syscall_usage", []) else 0,
                ]
            )

            # 如果检测多样性高，降低风险
            if detection_types >= 4:
                adjustment = -20
            elif detection_types >= 2:
                adjustment = -10
            else:
                adjustment = 0

            # 计算最终分数
            final_score = max(0, min(100, base_score + adjustment))

            # 确定风险等级
            if final_score >= 90:
                risk_level = "extreme"
            elif final_score >= 75:
                risk_level = "very_high"
            elif final_score >= 60:
                risk_level = "high"
            elif final_score >= 40:
                risk_level = "medium"
            elif final_score >= 20:
                risk_level = "low"
            else:
                risk_level = "very_low"

            # 生成风险描述
            description = f"发现{len(bypasses)}种可能的绕过技术，最高风险等级为{risk_level}"

            results["overall_risk"] = {
                "score": final_score,
                "level": risk_level,
                "description": description,
            }

        # 添加可能的绕过技术
        results["possible_bypass_techniques"] = bypasses[:5]  # 最多显示5种

        # 添加漏洞API
        results["vulnerable_apis"] = vulnerable_apis

        # 添加风险因素
        if detection_types < 2:
            results["risk_factors"].append(
                {
                    "id": "LOW-DIVERSITY",
                    "name": "检测多样性低",
                    "description": "应用仅使用少量类型的越狱检测方法",
                    "impact": "提高了越狱检测被绕过的风险",
                }
            )

        # 提取检测路径的特殊性
        file_paths = []
        for file_check in detection_data.get("file_checks", []):
            if isinstance(file_check, dict) and "path" in file_check:
                file_paths.append(file_check["path"])

        common_paths_count = 0
        for path in file_paths:
            if path in ["/Applications/Cydia.app", "/var/lib/apt", "/etc/apt", "/usr/bin/ssh"]:
                common_paths_count += 1

        if common_paths_count > 0 and common_paths_count / max(1, len(file_paths)) > 0.5:
            results["risk_factors"].append(
                {
                    "id": "COMMON-PATHS",
                    "name": "常见检测路径",
                    "description": "应用主要检查常见的越狱路径",
                    "impact": "这些路径容易被绕过，因为它们是已知的越狱检测目标",
                }
            )

        # 检查iOS 16/17特定风险
        ios16_risks = []
        ios17_risks = []

        for technique in self.bypass_techniques:
            if "iOS 16" in technique["name"] or "iOS16" in technique["id"]:
                ios16_risks.append(
                    {
                        "technique_id": technique["id"],
                        "name": technique["name"],
                        "description": technique["description"],
                        "risk_level": technique["risk_level"],
                    }
                )

            if "iOS 17" in technique["name"] or "iOS17" in technique["id"]:
                ios17_risks.append(
                    {
                        "technique_id": technique["id"],
                        "name": technique["name"],
                        "description": technique["description"],
                        "risk_level": technique["risk_level"],
                    }
                )

        results["ios_version_specific_risks"]["ios16"] = ios16_risks
        results["ios_version_specific_risks"]["ios17"] = ios17_risks

        # 生成建议缓解措施
        mitigations = set()
        for technique in bypasses:
            mitigation = technique.get("mitigation")
            if mitigation:
                mitigations.add(mitigation)

        # 添加一般性建议
        general_mitigations = [
            "实现多层次越狱检测，包括文件检查、URL方案检查、环境变量检查、动态库检查和系统调用检查",
            "使用代码混淆和反调试技术保护检测代码",
            "动态更新检测特征，避免使用硬编码的检测路径",
            "定期在应用生命周期的不同阶段执行检测",
            "结合服务器端验证增强安全性",
        ]

        for mitigation in general_mitigations:
            mitigations.add(mitigation)

        results["recommended_mitigations"] = list(mitigations)

        return results

    def analyze_dynamic_trace(self, trace_data: Any) -> Any:
        """
        分析动态跟踪数据中的越狱检测绕过风险

        参数:
            trace_data (dict): 动态跟踪数据

        返回:
            dict: 绕过风险分析结果
        """
        # 构建检测数据结构
        detection_data = {
            "file_checks": [],
            "url_scheme_checks": [],
            "env_var_checks": [],
            "dyld_checks": [],
            "syscall_usage": [],
        }

        # 提取文件检查
        for file_path in trace_data.get("file_checks", []):
            detection_data["file_checks"].append({"api": "fileCheck", "path": file_path})

        # 提取URL方案检查
        for url in trace_data.get("url_scheme_checks", []):
            detection_data["url_scheme_checks"].append({"api": "canOpenURL", "url": url})

        # 提取环境变量检查
        for env_var in trace_data.get("env_var_checks", []):
            detection_data["env_var_checks"].append({"api": "getenv", "variable": env_var})

        # 提取库加载
        for lib in trace_data.get("library_loads", []):
            detection_data["dyld_checks"].append({"api": "dlopen", "path": lib})

        # 提取函数调用
        for func, calls in trace_data.get("function_calls", {}).items():
            detection_data["syscall_usage"].append({"api": func, "calls": len(calls)})

        # 分析风险
        return self.analyze_bypass_risks(detection_data)

    def generate_bypass_script(self, detection_data: Any, script_type: str = "frida") -> str:
        """
        根据检测数据生成绕过脚本

        参数:
            detection_data (dict): 越狱检测数据
            script_type (str): 脚本类型 (frida, substrate)

        返回:
            str: 绕过脚本内容
        """
        if script_type == "frida":
            return self._generate_frida_bypass_script(detection_data)
        if script_type == "substrate":
            return self._generate_substrate_bypass_script(detection_data)
        logger.warning(f"不支持的脚本类型: {script_type}")
        return ""

    def _generate_frida_bypass_script(self, detection_data: Any) -> Any:
        """生成Frida绕过脚本"""
        # 提取检测路径、URL方案和环境变量
        file_paths = []
        for file_check in detection_data.get("file_checks", []):
            if isinstance(file_check, dict) and "path" in file_check:
                file_paths.append(file_check["path"])
            elif isinstance(file_check, str):
                file_paths.append(file_check)

        url_schemes = []
        for url_check in detection_data.get("url_scheme_checks", []):
            if isinstance(url_check, dict) and "url" in url_check:
                url_schemes.append(url_check["url"])
            elif isinstance(url_check, str):
                url_schemes.append(url_check)

        env_vars = []
        for env_check in detection_data.get("env_var_checks", []):
            if isinstance(env_check, dict) and "variable" in env_check:
                env_vars.append(env_check["variable"])
            elif isinstance(env_check, str):
                env_vars.append(env_check)

        # 生成脚本
        script = f"""/*
 * iOS越狱检测绕过脚本
 * 自动生成的Frida脚本，用于绕过特定的越狱检测
 */

'use strict';

// 需要绕过的文件路径
var jailbreakPaths = {json.dumps(file_paths)};

// 需要绕过的URL方案
var jailbreakSchemes = {json.dumps(url_schemes)};

// 需要绕过的环境变量
var jailbreakEnvVars = {json.dumps(env_vars)};

// 主函数
function main() {{
    console.log("[*] 开始越狱检测绕过");

    // 绕过文件路径检查
    hookFileChecks();

    // 绕过URL方案检查
    hookURLSchemeChecks();

    // 绕过环境变量检查
    hookEnvVarChecks();

    // 绕过动态库检查
    hookDynamicLibraryChecks();

    console.log("[*] 越狱检测绕过已启动");
}}

// 绕过文件路径检查
function hookFileChecks() {{
    // Hook NSFileManager的fileExistsAtPath方法
    if (ObjC.available) {{
        var NSFileManager = ObjC.classes.NSFileManager;
        Interceptor.attach(NSFileManager['- fileExistsAtPath:'].implementation, {{
            onEnter: function(args) {{
                var path = new ObjC.Object(args[2]).toString();
                for (var i = 0; i < jailbreakPaths.length; i++) {{
                    if (path === jailbreakPaths[i] || path.indexOf(jailbreakPaths[i]) !== -1) {{
                        console.log("[+] 绕过文件检查: " + path);
                        this.shouldOverride = true;
                        return;
                    }}
                }}
            }},
            onLeave: function(retval) {{
                if (this.shouldOverride) {{
                    retval.replace(0); // 返回false
                }}
            }}
        }});

        // Hook NSFileManager的fileExistsAtPath:isDirectory:方法
        Interceptor.attach(NSFileManager['- fileExistsAtPath:isDirectory:'].implementation, {{
            onEnter: function(args) {{
                var path = new ObjC.Object(args[2]).toString();
                for (var i = 0; i < jailbreakPaths.length; i++) {{
                    if (path === jailbreakPaths[i] || path.indexOf(jailbreakPaths[i]) !== -1) {{
                        console.log("[+] 绕过文件检查(isDirectory): " + path);
                        this.shouldOverride = true;
                        this.isDirectoryPtr = args[3];
                        return;
                    }}
                }}
            }},
            onLeave: function(retval) {{
                if (this.shouldOverride) {{
                    retval.replace(0); // 返回false

                    // 如果提供了isDirectory指针，将其设置为false
                    if (this.isDirectoryPtr) {{
                        Memory.writeU8(this.isDirectoryPtr, 0);
                    }}
                }}
            }}
        }});
    }}

    // Hook stat, lstat, access, open等函数
    var funcs = ['stat', 'lstat', 'access', 'open', 'openat', 'fopen'];
    funcs.forEach(function(func) {{
        var funcPtr = Module.findExportByName(null, func);
        if (funcPtr) {{
            Interceptor.attach(funcPtr, {{
                onEnter: function(args) {{
                    if (args[0] === null)
                        return;

                    var path = Memory.readUtf8String(args[0]);
                    for (var i = 0; i < jailbreakPaths.length; i++) {{
                        if (path === jailbreakPaths[i] || path.indexOf(jailbreakPaths[i]) !== -1) {{
                            console.log("[+] 绕过" + func + "检查: " + path);
                            this.shouldOverride = true;
                            return;
                        }}
                    }}
                }},
                onLeave: function(retval) {{
                    if (this.shouldOverride) {{
                        if (func === 'access' || func === 'stat' || func === 'lstat') {{
                            retval.replace(-1); // 返回错误
                        }} else if (func === 'open' || func === 'openat' || func === 'fopen') {{
                            retval.replace(0); // 返回NULL
                        }}
                    }}
                }}
            }});
        }}
    }});
}}

// 绕过URL方案检查
function hookURLSchemeChecks() {{
    if (ObjC.available) {{
        var UIApplication = ObjC.classes.UIApplication;
        if (UIApplication) {{
            // Hook canOpenURL方法
            Interceptor.attach(UIApplication['- canOpenURL:'].implementation, {{
                onEnter: function(args) {{
                    var url = new ObjC.Object(args[2]).toString();
                    for (var i = 0; i < jailbreakSchemes.length; i++) {{
                        if (url.indexOf(jailbreakSchemes[i]) === 0) {{
                            console.log("[+] 绕过URL方案检查: " + url);
                            this.shouldOverride = true;
                            return;
                        }}
                    }}
                }},
                onLeave: function(retval) {{
                    if (this.shouldOverride) {{
                        retval.replace(0); // 返回false
                    }}
                }}
            }});
        }}
    }}
}}

// 绕过环境变量检查
function hookEnvVarChecks() {{
    // Hook getenv函数
    var getenvPtr = Module.findExportByName(null, 'getenv');
    if (getenvPtr) {{
        Interceptor.attach(getenvPtr, {{
            onEnter: function(args) {{
                if (args[0] === null)
                    return;

                var envVar = Memory.readUtf8String(args[0]);
                for (var i = 0; i < jailbreakEnvVars.length; i++) {{
                    if (envVar === jailbreakEnvVars[i]) {{
                        console.log("[+] 绕过环境变量检查: " + envVar);
                        this.shouldOverride = true;
                        return;
                    }}
                }}
            }},
            onLeave: function(retval) {{
                if (this.shouldOverride) {{
                    retval.replace(0); // 返回NULL
                }}
            }}
        }});
    }}
}}

// 绕过动态库检查
function hookDynamicLibraryChecks() {{
    // Hook dlopen函数
    var dlopenPtr = Module.findExportByName(null, 'dlopen');
    if (dlopenPtr) {{
        Interceptor.attach(dlopenPtr, {{
            onEnter: function(args) {{
                if (args[0] === null)
                    return;

                var path = Memory.readUtf8String(args[0]);
                if (path.indexOf('MobileSubstrate') !== -1 ||
                    path.indexOf('Substrate') !== -1 ||
                    path.indexOf('Substitute') !== -1 ||
                    path.indexOf('TweakInject') !== -1 ||
                    path.indexOf('libhooker') !== -1 ||
                    path.indexOf('Frida') !== -1) {{
                    console.log("[+] 绕过动态库检查: " + path);
                    this.shouldOverride = true;
                    return;
                }}
            }},
            onLeave: function(retval) {{
                if (this.shouldOverride) {{
                    retval.replace(0); // 返回NULL
                }}
            }}
        }});
    }}

    // Hook dyld相关函数
    var dyldFuncs = ['_dyld_get_image_count', '_dyld_get_image_name'];
    dyldFuncs.forEach(function(func) {{
        var funcPtr = Module.findExportByName(null, func);
        if (funcPtr && func === '_dyld_get_image_name') {{
            Interceptor.attach(funcPtr, {{
                onEnter: function(args) {{
                    this.imageIndex = args[0].toInt32();
                }},
                onLeave: function(retval) {{
                    if (retval.isNull())
                        return;

                    var imageName = Memory.readUtf8String(retval);
                    if (imageName.indexOf('MobileSubstrate') !== -1 ||
                        imageName.indexOf('Substrate') !== -1 ||
                        imageName.indexOf('Substitute') !== -1 ||
                        imageName.indexOf('TweakInject') !== -1 ||
                        imageName.indexOf('libhooker') !== -1 ||
                        imageName.indexOf('Frida') !== -1) {{
                        // 替换为无害的库名
                        var fakePath = "/usr/lib/libSystem.B.dylib";
                        console.log("[+] 绕过动态库检查，替换 " + imageName + " 为 " + fakePath);
                        var fakePathAddr = Memory.allocUtf8String(fakePath);
                        retval.replace(fakePathAddr);
                    }}
                }}
            }});
        }}
    }});
}}

// 启动绕过
main();
"""

        return script

    def _generate_substrate_bypass_script(self, detection_data: Any) -> Any:
        """生成Substrate/Substitute绕过脚本"""
        # 这里提供一个基本的Substrate绕过脚本框架
        script = """/*
 * iOS越狱检测绕过Substrate脚本
 * 用于绕过特定的越狱检测
 * 需要使用Theos编译
 */

#import <Foundation/Foundation.h>
#import <UIKit/UIKit.h>
#import <substrate.h>

// 需要绕过的文件路径
NSArray *jailbreakPaths;

// 需要绕过的URL方案
NSArray *jailbreakSchemes;

// 原始方法指针
static BOOL (*original_fileExistsAtPath)(NSFileManager *, SEL, NSString *);
static BOOL (*original_canOpenURL)(UIApplication *, SEL, NSURL *);
static char* (*original_getenv)(const char *);
static int (*original_stat)(const char *, struct stat *);
static int (*original_access)(const char *, int);

// 替换方法实现
static BOOL replaced_fileExistsAtPath(NSFileManager *self, SEL _cmd, NSString *path) {
    for (NSString *jailbreakPath in jailbreakPaths) {
        if ([path isEqualToString:jailbreakPath] || [path containsString:jailbreakPath]) {
            NSLog(@"[JailbreakBypass] 绕过文件检查: %@", path);
            return NO;
        }
    }
    return original_fileExistsAtPath(self, _cmd, path);
}

static BOOL replaced_canOpenURL(UIApplication *self, SEL _cmd, NSURL *url) {
    NSString *urlString = [url absoluteString];
    for (NSString *jailbreakScheme in jailbreakSchemes) {
        if ([urlString hasPrefix:jailbreakScheme]) {
            NSLog(@"[JailbreakBypass] 绕过URL方案检查: %@", urlString);
            return NO;
        }
    }
    return original_canOpenURL(self, _cmd, url);
}

static char* replaced_getenv(const char *name) {
    NSString *envName = [NSString stringWithUTF8String:name];
    if ([envName isEqualToString:@"DYLD_INSERT_LIBRARIES"] ||
        [envName isEqualToString:@"DYLD_FRAMEWORK_PATH"] ||
        [envName isEqualToString:@"DYLD_EXTRA_LIBRARIES"]) {
        NSLog(@"[JailbreakBypass] 绕过环境变量检查: %@", envName);
        return NULL;
    }
    return original_getenv(name);
}

static int replaced_stat(const char *path, struct stat *buf) {
    NSString *pathStr = [NSString stringWithUTF8String:path];
    for (NSString *jailbreakPath in jailbreakPaths) {
        if ([pathStr isEqualToString:jailbreakPath] || [pathStr containsString:jailbreakPath]) {
            NSLog(@"[JailbreakBypass] 绕过stat检查: %@", pathStr);
            return -1;
        }
    }
    return original_stat(path, buf);
}

static int replaced_access(const char *path, int mode) {
    NSString *pathStr = [NSString stringWithUTF8String:path];
    for (NSString *jailbreakPath in jailbreakPaths) {
        if ([pathStr isEqualToString:jailbreakPath] || [pathStr containsString:jailbreakPath]) {
            NSLog(@"[JailbreakBypass] 绕过access检查: %@", pathStr);
            return -1;
        }
    }
    return original_access(path, mode);
}

%ctor {
    NSLog(@"[JailbreakBypass] 初始化越狱检测绕过");

    // 初始化文件路径列表
    jailbreakPaths = @[
        @"/Applications/Cydia.app",
        @"/Library/MobileSubstrate/MobileSubstrate.dylib",
        @"/bin/bash",
        @"/usr/sbin/sshd",
        @"/etc/apt",
        @"/private/var/lib/apt/"
        // 添加更多路径
    ];

    // 初始化URL方案列表
    jailbreakSchemes = @[
        @"cydia://",
        @"sileo://",
        @"zbra://",
        @"filza://"
        // 添加更多方案
    ];

    // 拦截NSFileManager的fileExistsAtPath方法
    MSHookMessageEx(
        objc_getClass("NSFileManager"),
        @selector(fileExistsAtPath:),
        (IMP)replaced_fileExistsAtPath,
        (IMP *)&original_fileExistsAtPath
    );

    // 拦截UIApplication的canOpenURL方法
    MSHookMessageEx(
        objc_getClass("UIApplication"),
        @selector(canOpenURL:),
        (IMP)replaced_canOpenURL,
        (IMP *)&original_canOpenURL
    );

    // 拦截C函数
    MSHookFunction((void *)getenv, (void *)replaced_getenv, (void **)&original_getenv);
    MSHookFunction((void *)stat, (void *)replaced_stat, (void **)&original_stat);
    MSHookFunction((void *)access, (void *)replaced_access, (void **)&original_access);

    NSLog(@"[JailbreakBypass] 越狱检测绕过已启动");
}
"""

        return script
