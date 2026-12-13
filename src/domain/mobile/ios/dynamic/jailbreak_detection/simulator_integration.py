from __future__ import annotations


#!/usr/bin/env python3
"""
越狱检测模拟器集成

提供模拟器环境下的越狱检测分析功能，支持模拟各种越狱场景和检测方法。

作者: Claude
日期: 2025年4月15日
版本: 0.2.0
"""

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import xml.etree.ElementTree as ET
from pathlib import Path


# 配置日志
logger = logging.getLogger(__name__)

# 导入特征库
try:
    from .features.jailbreak_features import get_all_features
except ImportError:
    logger.warning("无法导入越狱检测特征库")

    def get_all_features() -> Any:
        return {
            "file_paths": [],
            "url_schemes": [],
            "env_variables": [],
            "dynamic_libs": [],
            "symlinks": [],
            "api_calls": [],
        }


class JailbreakSimulatorIntegration:
    """越狱检测模拟器集成类"""

    def __init__(self) -> None:
        """初始化越狱检测模拟器集成"""
        self.temp_dir = tempfile.mkdtemp(prefix="jailbreak_simulator_")
        self.features = get_all_features()
        self.active_simulators = {}
        self.trace_processes = {}

    def get_available_simulators(self) -> Any:
        """
        获取可用的iOS模拟器列表

        返回:
            list: 可用模拟器列表
        """
        try:
            # 调用xcrun simctl list
            result = subprocess.run(
                ["xcrun", "simctl", "list", "devices", "available", "--json"],
                capture_output=True,
                text=True,
                check=True,
            )

            # 解析JSON输出
            devices_data = json.loads(result.stdout)
            available_devices = []

            for runtime, devices in devices_data.get("devices", {}).items():
                # 只关注iOS运行时
                if "iOS" in runtime:
                    ios_version = re.search(r"iOS (\d+\.\d+)", runtime)
                    if ios_version:
                        ios_version = ios_version.group(1)
                    else:
                        ios_version = "unknown"

                    for device in devices:
                        if device.get("isAvailable", False) and device.get("state") == "Shutdown":
                            available_devices.append(
                                {
                                    "name": device.get("name"),
                                    "udid": device.get("udid"),
                                    "runtime": runtime,
                                    "ios_version": ios_version,
                                }
                            )

            return available_devices

        except (subprocess.SubprocessError, json.JSONDecodeError) as e:
            logger.error(f"获取可用模拟器时出错: {e}")
            return []

    def create_jailbreak_environment(
        self, simulator_udid: Any, jailbreak_type: str = "basic"
    ) -> bool:
        """
        在模拟器中创建越狱环境

        参数:
            simulator_udid (str): 模拟器UDID
            jailbreak_type (str): 越狱类型 (basic, advanced, custom)

        返回:
            bool: 是否成功创建
        """
        try:
            # 1. 启动模拟器（如果尚未启动）
            self._start_simulator(simulator_udid)

            # 2. 根据越狱类型创建不同的文件和目录
            if jailbreak_type == "basic":
                # 基本越狱环境：创建几个关键文件和目录
                paths_to_create = [
                    "/Applications/Cydia.app",
                    "/private/var/lib/apt",
                    "/usr/bin/ssh",
                    "/Library/MobileSubstrate/MobileSubstrate.dylib",
                ]
            elif jailbreak_type == "advanced":
                # 高级越狱环境：创建更多的文件和目录
                paths_to_create = self.features["file_paths"][:20]  # 使用前20个路径
            elif jailbreak_type == "custom":
                # 自定义越狱环境：使用所有路径（可能需要更多配置）
                paths_to_create = self.features["file_paths"]
            else:
                logger.warning(f"未知的越狱类型: {jailbreak_type}")
                return False

            # 3. 在模拟器上创建这些文件和目录
            success_count = 0
            for path in paths_to_create:
                if self._create_file_in_simulator(simulator_udid, path):
                    success_count += 1

            logger.info(f"已在模拟器上创建 {success_count}/{len(paths_to_create)} 个越狱文件/目录")

            # 4. 设置越狱环境变量（如果需要）
            if jailbreak_type in ["advanced", "custom"]:
                self._set_env_variables_in_simulator(
                    simulator_udid, self.features["env_variables"][:5]
                )

            return success_count > 0

        except Exception as e:
            logger.error(f"创建越狱环境时出错: {e}")
            return False

    def _start_simulator(self, simulator_udid: Any) -> bool:
        """启动模拟器"""
        try:
            # 检查模拟器是否已启动
            result = subprocess.run(
                ["xcrun", "simctl", "list", "devices", simulator_udid, "--json"],
                capture_output=True,
                text=True,
                check=True,
            )

            devices_data = json.loads(result.stdout)
            for runtime, devices in devices_data.get("devices", {}).items():
                for device in devices:
                    if device.get("udid") == simulator_udid:
                        if device.get("state") == "Booted":
                            logger.info(f"模拟器 {simulator_udid} 已启动")
                            return True

            # 启动模拟器
            logger.info(f"正在启动模拟器 {simulator_udid}")
            subprocess.run(
                ["xcrun", "simctl", "boot", simulator_udid], capture_output=True, check=True
            )

            # 等待模拟器启动
            for _ in range(30):  # 最多等待30秒
                result = subprocess.run(
                    ["xcrun", "simctl", "list", "devices", simulator_udid, "--json"],
                    capture_output=True,
                    text=True,
                    check=True,
                )

                devices_data = json.loads(result.stdout)
                for runtime, devices in devices_data.get("devices", {}).items():
                    for device in devices:
                        if device.get("udid") == simulator_udid and device.get("state") == "Booted":
                            logger.info(f"模拟器 {simulator_udid} 启动成功")

                            # 记录活动模拟器
                            self.active_simulators[simulator_udid] = {
                                "start_time": time.time(),
                                "status": "booted",
                            }

                            # 等待一段时间确保模拟器完全启动
                            time.sleep(5)
                            return True

                time.sleep(1)

            logger.warning(f"模拟器 {simulator_udid} 启动超时")
            return False

        except (subprocess.SubprocessError, json.JSONDecodeError) as e:
            logger.error(f"启动模拟器时出错: {e}")
            return False

    def _create_file_in_simulator(self, simulator_udid: Any, path: Any) -> bool:
        """在模拟器中创建文件或目录"""
        try:
            # 确定是创建文件还是目录
            is_directory = path.endswith("/") or "." not in os.path.basename(path)

            # 创建父目录
            parent_dir = os.path.dirname(path)
            if parent_dir:
                subprocess.run(
                    ["xcrun", "simctl", "spawn", simulator_udid, "mkdir", "-p", parent_dir],
                    capture_output=True,
                    check=False,  # 忽略错误，因为可能已经存在
                )

            if is_directory:
                # 创建目录
                subprocess.run(
                    ["xcrun", "simctl", "spawn", simulator_udid, "mkdir", "-p", path],
                    capture_output=True,
                    check=False,  # 忽略错误
                )
            else:
                # 创建空文件
                subprocess.run(
                    ["xcrun", "simctl", "spawn", simulator_udid, "touch", path],
                    capture_output=True,
                    check=False,  # 忽略错误
                )

            # 验证是否创建成功
            result = subprocess.run(
                ["xcrun", "simctl", "spawn", simulator_udid, "ls", "-la", path],
                capture_output=True,
                text=True,
            )

            return result.returncode == 0

        except subprocess.SubprocessError as e:
            logger.debug(f"在模拟器中创建{path}时出错: {e}")
            return False

    def _set_env_variables_in_simulator(self, simulator_udid: Any, env_variables: Any) -> bool:
        """在模拟器中设置环境变量"""
        # 注意: 在iOS模拟器中直接设置环境变量比较复杂
        # 这里我们通过创建一个临时脚本来设置环境变量

        try:
            # 创建临时脚本文件
            script_path = os.path.join(self.temp_dir, "set_env.sh")
            with open(script_path, "w", encoding="utf-8") as f:
                f.write("#!/bin/sh\n")
                for var in env_variables:
                    f.write(f"export {var}=1\n")
                f.write("env\n")

            os.chmod(script_path, 0o755)

            # 将脚本复制到模拟器
            target_path = f"/tmp/set_env_{int(time.time())}.sh"
            subprocess.run(
                ["xcrun", "simctl", "push", simulator_udid, script_path, target_path],
                capture_output=True,
                check=False,
            )

            # 执行脚本
            subprocess.run(
                ["xcrun", "simctl", "spawn", simulator_udid, "sh", target_path],
                capture_output=True,
                check=False,
            )

            return True

        except Exception as e:
            logger.error(f"设置环境变量时出错: {e}")
            return False

    def install_jailbreak_detection_app(self, simulator_udid: Any, app_path: Any) -> Any:
        """
        在模拟器中安装越狱检测测试应用

        参数:
            simulator_udid (str): 模拟器UDID
            app_path (str): 应用路径 (.app目录或.ipa文件)

        返回:
            dict: 安装结果
        """
        try:
            # 检查应用路径是否存在
            if not os.path.exists(app_path):
                return {"success": False, "error": f"应用路径不存在: {app_path}"}

            # 处理IPA文件
            if app_path.lower().endswith(".ipa"):
                # 解压IPA文件
                extract_dir = os.path.join(self.temp_dir, "extracted_ipa")
                os.makedirs(extract_dir, exist_ok=True)

                # 使用unzip解压IPA
                subprocess.run(
                    ["unzip", "-q", "-o", app_path, "-d", extract_dir],
                    capture_output=True,
                    check=True,
                )

                # 查找.app目录
                payload_dir = os.path.join(extract_dir, "Payload")
                app_dirs = [d for d in os.listdir(payload_dir) if d.endswith(".app")]

                if not app_dirs:
                    return {"success": False, "error": "在IPA文件中找不到.app目录"}

                app_path = os.path.join(payload_dir, app_dirs[0])

            # 确保模拟器已启动
            if not self._start_simulator(simulator_udid):
                return {"success": False, "error": "无法启动模拟器"}

            # 安装应用
            logger.info(f"正在安装应用: {app_path}")
            subprocess.run(
                ["xcrun", "simctl", "install", simulator_udid, app_path],
                capture_output=True,
                check=True,
            )

            # 获取应用Bundle ID
            try:
                plist_path = os.path.join(app_path, "Info.plist")
                import plistlib as _plistlib

                with open(plist_path, "rb") as _pf:
                    _plist = _plistlib.load(_pf)

                bundle_id = _plist.get("CFBundleIdentifier")

                if not bundle_id:
                    return {"success": True, "warning": "无法确定应用的Bundle ID"}

                return {"success": True, "bundle_id": bundle_id, "app_path": app_path}

            except Exception as e:
                # 即使无法获取Bundle ID，应用安装可能仍然成功
                logger.warning(f"无法获取应用的Bundle ID: {e}")
                return {
                    "success": True,
                    "warning": f"无法获取应用的Bundle ID: {e}",
                    "app_path": app_path,
                }

        except subprocess.SubprocessError as e:
            logger.error(f"安装应用时出错: {e}")
            return {"success": False, "error": f"安装应用时出错: {e}"}

    def run_jailbreak_detection_test(
        self,
        simulator_udid: Any,
        bundle_id: Optional[Any] = None,
        app_path: Optional[Any] = None,
        test_duration: int = 60,
    ):
        """
        运行越狱检测测试

        参数:
            simulator_udid (str): 模拟器UDID
            bundle_id (str, optional): 应用Bundle ID
            app_path (str, optional): 应用路径 (如果未提供Bundle ID)
            test_duration (int): 测试持续时间（秒）

        返回:
            dict: 测试结果
        """
        try:
            # 确保模拟器已启动
            if not self._start_simulator(simulator_udid):
                return {"success": False, "error": "无法启动模拟器"}

            # 如果未提供Bundle ID但提供了app_path，尝试获取Bundle ID
            if not bundle_id and app_path:
                try:
                    plist_path = os.path.join(app_path, "Info.plist")
                    import plistlib as _plistlib

                    with open(plist_path, "rb") as _pf:
                        _plist = _plistlib.load(_pf)
                    bundle_id = _plist.get("CFBundleIdentifier")

                    if not bundle_id:
                        return {"success": False, "error": "无法确定应用的Bundle ID"}

                except Exception as e:
                    logger.error(f"获取Bundle ID时出错: {e}")
                    return {"success": False, "error": f"获取Bundle ID时出错: {e}"}

            if not bundle_id:
                return {"success": False, "error": "未提供应用的Bundle ID"}

            # 启动应用
            logger.info(f"正在启动应用: {bundle_id}")
            subprocess.run(
                ["xcrun", "simctl", "launch", simulator_udid, bundle_id],
                capture_output=True,
                check=True,
            )

            # 获取应用进程ID
            result = subprocess.run(
                ["xcrun", "simctl", "spawn", simulator_udid, "ps", "-ef"],
                capture_output=True,
                text=True,
                check=True,
            )

            process_id = None
            for line in result.stdout.splitlines():
                if bundle_id in line:
                    # 提取进程ID (通常是第二列)
                    parts = line.split()
                    if len(parts) >= 2:
                        process_id = parts[1]
                        break

            if not process_id:
                return {"success": False, "error": f"无法获取应用 {bundle_id} 的进程ID"}

            # 启动Frida跟踪
            trace_file = os.path.join(self.temp_dir, f"trace_{bundle_id}_{int(time.time())}.log")

            # 创建动态越狱检测跟踪脚本
            script_path = self._generate_dynamic_tracer_script()

            # 开始跟踪进程
            try:
                logger.info(f"正在启动Frida跟踪，进程ID: {process_id}")

                # 运行frida-trace命令
                cmd = [
                    "frida-trace",
                    "-U",  # USB设备（在macOS上跟踪模拟器）
                    "-f",
                    bundle_id,  # 目标应用
                    "-o",
                    trace_file,  # 输出文件
                    "-t",
                    "30",  # 超时（秒）
                ]

                # 添加要跟踪的API
                for api in self.features["api_calls"][:20]:  # 限制数量以避免过多输出
                    if ":" not in api:  # 只考虑C函数，不包括Objective-C方法
                        cmd.extend(["-i", api])

                # 启动跟踪进程
                trace_process = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
                )

                # 记录跟踪进程
                self.trace_processes[bundle_id] = {
                    "process": trace_process,
                    "trace_file": trace_file,
                    "start_time": time.time(),
                }

                # 等待指定的测试时间
                logger.info(f"测试正在进行，将持续 {test_duration} 秒...")
                time.sleep(test_duration)

                # 停止跟踪进程
                if trace_process.poll() is None:
                    trace_process.terminate()
                    trace_process.wait(timeout=5)

                # 分析跟踪结果
                trace_results = self._analyze_trace_results(trace_file)

                # 终止应用
                subprocess.run(
                    ["xcrun", "simctl", "terminate", simulator_udid, bundle_id],
                    capture_output=True,
                    check=False,
                )

                return {
                    "success": True,
                    "bundle_id": bundle_id,
                    "trace_file": trace_file,
                    "trace_results": trace_results,
                }

            except Exception as e:
                logger.error(f"运行Frida跟踪时出错: {e}")

                # 尝试终止应用
                try:
                    subprocess.run(
                        ["xcrun", "simctl", "terminate", simulator_udid, bundle_id],
                        capture_output=True,
                        check=False,
                    )
                except Exception:
                    pass

                return {"success": False, "error": f"运行Frida跟踪时出错: {e}"}

        except subprocess.SubprocessError as e:
            logger.error(f"运行越狱检测测试时出错: {e}")
            return {"success": False, "error": f"运行越狱检测测试时出错: {e}"}

    def _generate_dynamic_tracer_script(self) -> Any:
        """生成动态跟踪脚本"""
        script_content = """
'use strict';

// iOS越狱检测动态跟踪脚本
console.log('开始监控越狱检测...');

var jailbreakPaths = {};
var jailbreakSchemes = {};
var jailbreakEnvVars = {};

// 监控文件系统检查
Interceptor.attach(Module.findExportByName(null, 'stat'), {{
  onEnter: function(args) {{
    if (args[0] === null)
      return;

    var path = Memory.readUtf8String(args[0]);
    for (var i = 0; i < jailbreakPaths.length; i++) {{
      if (path.indexOf(jailbreakPaths[i]) !== -1) {{
        console.log('[越狱检测] 文件检查: ' + path);
        break;
      }}
    }}
  }}
}});

Interceptor.attach(Module.findExportByName(null, 'dlopen'), {{
  onEnter: function(args) {{
    if (args[0] === null)
      return;

    var path = Memory.readUtf8String(args[0]);
    console.log('[库加载] ' + path);
  }}
}});

if (ObjC.available) {{
  var NSFileManager = ObjC.classes.NSFileManager;
  Interceptor.attach(NSFileManager['- fileExistsAtPath:'].implementation, {{
    onEnter: function(args) {{
      var path = new ObjC.Object(args[2]).toString();
      for (var i = 0; i < jailbreakPaths.length; i++) {{
        if (path.indexOf(jailbreakPaths[i]) !== -1) {{
          console.log('[越狱检测] NSFileManager.fileExistsAtPath: ' + path);
          break;
        }}
      }}
    }}
  }});

  var UIApplication = ObjC.classes.UIApplication;
  if (UIApplication) {{
    Interceptor.attach(UIApplication['- canOpenURL:'].implementation, {{
      onEnter: function(args) {{
        var url = new ObjC.Object(args[2]).toString();
        for (var i = 0; i < jailbreakSchemes.length; i++) {{
          if (url.indexOf(jailbreakSchemes[i]) === 0) {{
            console.log('[越狱检测] URL方案检查: ' + url);
            break;
          }}
        }}
      }}
    }});
  }}
}}

Interceptor.attach(Module.findExportByName(null, 'getenv'), {{
  onEnter: function(args) {{
    if (args[0] === null)
      return;

    var envVar = Memory.readUtf8String(args[0]);
    for (var i = 0; i < jailbreakEnvVars.length; i++) {{
      if (envVar === jailbreakEnvVars[i]) {{
        console.log('[越狱检测] 环境变量检查: ' + envVar);
        break;
      }}
    }}
  }}
}});

console.log('越狱检测监控已启动');
""".format(
            json.dumps(self.features["file_paths"]),
            json.dumps(self.features["url_schemes"]),
            json.dumps(self.features["env_variables"]),
        )

        # 保存脚本到文件
        script_path = os.path.join(self.temp_dir, "dynamic_tracer.js")
        with open(script_path, "w", encoding="utf-8") as f:
            f.write(script_content)

        return script_path

    def _analyze_trace_results(self, trace_file: Any) -> Any:
        """分析跟踪结果"""
        results = {
            "file_checks": [],
            "url_scheme_checks": [],
            "env_var_checks": [],
            "library_loads": [],
            "function_calls": {},
        }

        if not os.path.exists(trace_file):
            return results

        try:
            with open(trace_file, encoding="utf-8") as f:
                content = f.read()

            # 提取文件检查
            file_check_pattern = (
                r"\[越狱检测\] (?:文件检查|NSFileManager\.fileExistsAtPath): (.*?)$"
            )
            file_checks = re.findall(file_check_pattern, content, re.MULTILINE)
            results["file_checks"] = list(set(file_checks))

            # 提取URL方案检查
            url_check_pattern = r"\[越狱检测\] URL方案检查: (.*?)$"
            url_checks = re.findall(url_check_pattern, content, re.MULTILINE)
            results["url_scheme_checks"] = list(set(url_checks))

            # 提取环境变量检查
            env_check_pattern = r"\[越狱检测\] 环境变量检查: (.*?)$"
            env_checks = re.findall(env_check_pattern, content, re.MULTILINE)
            results["env_var_checks"] = list(set(env_checks))

            # 提取库加载
            lib_load_pattern = r"\[库加载\] (.*?)$"
            lib_loads = re.findall(lib_load_pattern, content, re.MULTILINE)
            results["library_loads"] = list(set(lib_loads))

            # 提取函数调用
            for api in self.features["api_calls"]:
                if ":" not in api:  # 只考虑C函数
                    api_pattern = r"(?:^\s*\d+\s+ms\s+)?(\w+)\((.*?)\)"
                    matches = re.findall(api_pattern, content, re.MULTILINE)

                    if matches:
                        func_calls = []
                        for match in matches:
                            if match[0] == api:
                                func_calls.append(match[1])

                        if func_calls:
                            results["function_calls"][api] = func_calls

            return results

        except Exception as e:
            logger.error(f"分析跟踪结果时出错: {e}")
            return results

    def shutdown_simulator(self, simulator_udid: Any) -> bool:
        """
        关闭模拟器

        参数:
            simulator_udid (str): 模拟器UDID

        返回:
            bool: 是否成功关闭
        """
        try:
            logger.info(f"正在关闭模拟器 {simulator_udid}")
            subprocess.run(
                ["xcrun", "simctl", "shutdown", simulator_udid], capture_output=True, check=True
            )

            # 从活动模拟器中移除
            if simulator_udid in self.active_simulators:
                del self.active_simulators[simulator_udid]

            return True

        except subprocess.SubprocessError as e:
            logger.error(f"关闭模拟器时出错: {e}")
            return False

    def cleanup(self) -> None:
        """清理资源"""
        try:
            # 关闭所有活动模拟器
            for simulator_udid in list(self.active_simulators.keys()):
                self.shutdown_simulator(simulator_udid)

            # 终止所有跟踪进程
            for bundle_id, trace_info in list(self.trace_processes.items()):
                process = trace_info.get("process")
                if process and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()

            # 清理临时目录
            if os.path.exists(self.temp_dir):
                shutil.rmtree(self.temp_dir, ignore_errors=True)

        except Exception as e:
            logger.error(f"清理资源时出错: {e}")
