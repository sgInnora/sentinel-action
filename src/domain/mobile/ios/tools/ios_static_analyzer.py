#!/usr/bin/env python3
"""
iOS应用静态分析脚本
"""

import argparse
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime
from typing import Any

from src.utils.safe_extract import ZipBombError, safe_extract_zip


class IOSAppAnalyzer:
    """iOS应用静态分析工具"""

    def __init__(self, ipa_file: Any, output_dir: Any) -> None:
        self.ipa_file = os.path.abspath(ipa_file)
        self.output_dir = os.path.abspath(output_dir)
        self.app_name = os.path.basename(ipa_file).replace(".ipa", "")
        self.unpack_dir = os.path.join(self.output_dir, f"{self.app_name}_unpacked")
        self.app_dir = None  # 将在解包后设置
        self.info_plist = None  # 将在解析后设置

        # 验证IPA文件存在
        if not os.path.isfile(self.ipa_file):
            raise FileNotFoundError(f"IPA文件不存在: {self.ipa_file}")

        # 创建输出目录
        os.makedirs(self.output_dir, exist_ok=True)

    def unpack_ipa(self) -> Any:
        """解包IPA文件"""
        print(f"解包IPA文件: {self.ipa_file}")

        # 清理旧的解包目录
        if os.path.exists(self.unpack_dir):
            shutil.rmtree(self.unpack_dir)

        # 创建解包目录
        os.makedirs(self.unpack_dir)

        # 解压IPA文件
        safe_extract_zip(str(self.ipa_file), str(self.unpack_dir))

        # 查找.app目录
        payload_dir = os.path.join(self.unpack_dir, "Payload")
        if not os.path.exists(payload_dir):
            raise Exception("无法找到Payload目录，可能不是有效的IPA文件")

        # 查找第一个.app目录
        app_dirs = [d for d in os.listdir(payload_dir) if d.endswith(".app")]
        if not app_dirs:
            raise Exception("无法找到.app目录，可能不是有效的IPA文件")

        self.app_dir = os.path.join(payload_dir, app_dirs[0])
        print(f"找到应用目录: {self.app_dir}")

        return self.app_dir

    def parse_info_plist(self) -> None:
        """解析Info.plist文件"""
        print("解析Info.plist文件...")

        info_plist_path = os.path.join(self.app_dir, "Info.plist")
        if not os.path.exists(info_plist_path):
            print("警告: 无法找到Info.plist文件")
            return None

        try:
            with open(info_plist_path, "rb") as f:
                self.info_plist = plistlib.load(f)

            print("成功解析Info.plist")
            return self.info_plist
        except Exception as e:
            print(f"解析Info.plist出错: {e!s}")
            return None

    def extract_app_info(self) -> None:
        """提取应用基本信息"""
        print("提取应用基本信息...")

        if not self.info_plist:
            if not self.parse_info_plist():
                return None

        app_info = {
            "bundle_name": self.info_plist.get("CFBundleName", "Unknown"),
            "bundle_id": self.info_plist.get("CFBundleIdentifier", "Unknown"),
            "version": self.info_plist.get("CFBundleShortVersionString", "Unknown"),
            "build": self.info_plist.get("CFBundleVersion", "Unknown"),
            "min_ios_version": self.info_plist.get("MinimumOSVersion", "Unknown"),
            "supported_platforms": self.info_plist.get("CFBundleSupportedPlatforms", []),
            "required_capabilities": self.info_plist.get("UIRequiredDeviceCapabilities", []),
            "device_families": self.info_plist.get("UIDeviceFamily", []),
            "bundle_display_name": self.info_plist.get("CFBundleDisplayName", "Unknown"),
            "executable": self.info_plist.get("CFBundleExecutable", "Unknown"),
        }

        # 检查URL Schemes
        if "CFBundleURLTypes" in self.info_plist:
            url_schemes = []
            for url_type in self.info_plist["CFBundleURLTypes"]:
                if "CFBundleURLSchemes" in url_type:
                    url_schemes.extend(url_type["CFBundleURLSchemes"])
            app_info["url_schemes"] = url_schemes

        # 检查后台模式
        if "UIBackgroundModes" in self.info_plist:
            app_info["background_modes"] = self.info_plist["UIBackgroundModes"]

        # 提取应用权限
        permissions = {}
        permission_keys = {
            "NSCameraUsageDescription": "相机",
            "NSPhotoLibraryUsageDescription": "照片库",
            "NSMicrophoneUsageDescription": "麦克风",
            "NSLocationWhenInUseUsageDescription": "位置(使用中)",
            "NSLocationAlwaysUsageDescription": "位置(始终)",
            "NSLocationAlwaysAndWhenInUseUsageDescription": "位置(始终和使用中)",
            "NSContactsUsageDescription": "联系人",
            "NSCalendarsUsageDescription": "日历",
            "NSRemindersUsageDescription": "提醒",
            "NSHealthUpdateUsageDescription": "健康更新",
            "NSHealthShareUsageDescription": "健康共享",
            "NSMotionUsageDescription": "运动与健身",
            "NSFaceIDUsageDescription": "面容ID",
            "NSSpeechRecognitionUsageDescription": "语音识别",
            "NSAppleMusicUsageDescription": "Apple Music",
            "NSHomeKitUsageDescription": "HomeKit",
            "NSBluetoothPeripheralUsageDescription": "蓝牙",
            "NSBluetoothAlwaysUsageDescription": "蓝牙(始终)",
        }

        for key, description in permission_keys.items():
            if key in self.info_plist:
                permissions[description] = self.info_plist[key]

        app_info["permissions"] = permissions

        return app_info

    def extract_strings(self) -> None:
        """提取应用中的字符串"""
        print("提取应用中的字符串...")

        if not self.app_dir:
            print("错误: 应用目录未设置，请先解包IPA文件")
            return None

        # 查找主可执行文件
        executable_name = None
        if self.info_plist and "CFBundleExecutable" in self.info_plist:
            executable_name = self.info_plist["CFBundleExecutable"]

        if not executable_name:
            print("警告: 无法确定主可执行文件名称")
            return None

        executable_path = os.path.join(self.app_dir, executable_name)
        if not os.path.exists(executable_path):
            print(f"警告: 找不到主可执行文件: {executable_path}")
            return None

        try:
            # 使用binary_strings提取字符串（无subprocess）
            from src.utils.binary_strings import extract_strings_from_file

            all_strings = extract_strings_from_file(executable_path)

            # 按类别分类字符串
            categorized_strings = {
                "urls": [],
                "paths": [],
                "api_keys": [],
                "potential_secrets": [],
                "emails": [],
                "other": [],
            }

            # 简单的分类启发式
            for s in all_strings:
                s = s.strip()
                if not s or len(s) < 4:
                    continue

                # URLs
                if s.startswith(("http://", "https://", "ftp://")):
                    categorized_strings["urls"].append(s)
                # 文件路径
                elif s.startswith("/") and "/" in s[1:]:
                    categorized_strings["paths"].append(s)
                # 潜在的API密钥(简单启发式，可能有误报)
                elif (
                    len(s) > 20
                    and any(c.isdigit() for c in s)
                    and any(c.isalpha() for c in s)
                    and any(c in s for c in ".-_")
                ):
                    categorized_strings["potential_secrets"].append(s)
                # 电子邮件地址
                elif "@" in s and "." in s.split("@")[1]:
                    categorized_strings["emails"].append(s)
                # 其他字符串
                else:
                    categorized_strings["other"].append(s)

            return categorized_strings
        except Exception as e:
            print(f"提取字符串时出错: {e!s}")
            return None

    def check_security_features(self) -> None:
        """检查iOS安全特性"""
        print("检查iOS安全特性...")

        if not self.app_dir:
            print("错误: 应用目录未设置，请先解包IPA文件")
            return None

        # 查找主可执行文件
        executable_name = None
        if self.info_plist and "CFBundleExecutable" in self.info_plist:
            executable_name = self.info_plist["CFBundleExecutable"]

        if not executable_name:
            print("警告: 无法确定主可执行文件名称")
            return None

        executable_path = os.path.join(self.app_dir, executable_name)
        if not os.path.exists(executable_path):
            print(f"警告: 找不到主可执行文件: {executable_path}")
            return None

        security_checks = {
            "pie": {"status": "unknown", "description": "Position Independent Executable"},
            "arc": {"status": "unknown", "description": "Automatic Reference Counting"},
            "stack_canary": {"status": "unknown", "description": "Stack Canary保护"},
            "encrypted": {"status": "unknown", "description": "二进制加密"},
            "code_signature": {"status": "unknown", "description": "代码签名"},
            "app_transport_security": {
                "status": "unknown",
                "description": "App Transport Security",
            },
        }

        try:
            # 使用otool检查安全特性
            otool_output = subprocess.check_output(["otool", "-Vh", executable_path]).decode(
                "utf-8"
            )

            # 检查PIE
            if "PIE" in otool_output:
                security_checks["pie"]["status"] = "enabled"
            else:
                security_checks["pie"]["status"] = "disabled"

            # 检查ARC (通过查找特定符号)
            try:
                nm_proc = subprocess.Popen(
                    ["nm", "-m", executable_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE
                )
                nm_output = subprocess.check_output(
                    ["grep", "-i", "objc_release"], stdin=nm_proc.stdout
                ).decode("utf-8")
                nm_proc.stdout.close()
                if nm_output.strip():
                    security_checks["arc"]["status"] = "enabled"
                else:
                    security_checks["arc"]["status"] = "disabled"
            except Exception:
                pass

            # 检查Stack Canary
            try:
                otool_proc = subprocess.Popen(
                    ["otool", "-I", "-v", executable_path],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
                otool_stack_output = subprocess.check_output(
                    ["grep", "-i", "stack_chk_guard"], stdin=otool_proc.stdout
                ).decode("utf-8")
                if otool_stack_output.strip():
                    security_checks["stack_canary"]["status"] = "enabled"
                else:
                    security_checks["stack_canary"]["status"] = "disabled"
            except Exception:
                pass

            # 检查二进制加密
            try:
                otool_l_proc = subprocess.Popen(
                    ["otool", "-l", executable_path], stdout=subprocess.PIPE, stderr=subprocess.PIPE
                )
                otool_crypt_output = subprocess.check_output(
                    ["grep", "-A", "4", "LC_ENCRYPTION_INFO"], stdin=otool_l_proc.stdout
                ).decode("utf-8")
                if "cryptid 1" in otool_crypt_output:
                    security_checks["encrypted"]["status"] = "enabled"
                else:
                    security_checks["encrypted"]["status"] = "disabled"
            except Exception:
                pass

            # 检查代码签名
            try:
                codesign_output = subprocess.check_output(
                    ["codesign", "-d", "-vv", executable_path], stderr=subprocess.STDOUT
                ).decode("utf-8")
                if "satisfies its Designated Requirement" in codesign_output:
                    security_checks["code_signature"]["status"] = "valid"
                else:
                    security_checks["code_signature"]["status"] = "invalid"
            except Exception:
                security_checks["code_signature"]["status"] = "unsigned"

            # 检查App Transport Security
            if self.info_plist:
                ats_key = "NSAppTransportSecurity"
                if ats_key in self.info_plist:
                    ats_dict = self.info_plist[ats_key]
                    if "NSAllowsArbitraryLoads" in ats_dict and ats_dict["NSAllowsArbitraryLoads"]:
                        security_checks["app_transport_security"]["status"] = "disabled"
                    else:
                        security_checks["app_transport_security"]["status"] = "enabled"
                else:
                    # iOS 9及更高版本默认启用ATS
                    security_checks["app_transport_security"]["status"] = "enabled"

            return security_checks
        except Exception as e:
            print(f"检查安全特性时出错: {e!s}")
            return security_checks

    def list_frameworks(self) -> None:
        """列出应用使用的框架"""
        print("列出应用使用的框架...")

        if not self.app_dir:
            print("错误: 应用目录未设置，请先解包IPA文件")
            return None

        frameworks_dir = os.path.join(self.app_dir, "Frameworks")
        frameworks = []

        if os.path.exists(frameworks_dir):
            for item in os.listdir(frameworks_dir):
                if item.endswith(".framework"):
                    frameworks.append(item)

        return frameworks

    def analyze(self) -> Any:
        """执行完整分析"""
        print(f"开始分析iOS应用: {self.ipa_file}")

        # 解包IPA文件
        self.unpack_ipa()

        # 解析Info.plist
        self.parse_info_plist()

        # 收集分析结果
        analysis_result = {
            "ipa_file": self.ipa_file,
            "analysis_date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "app_info": self.extract_app_info(),
            "frameworks": self.list_frameworks(),
            "security_features": self.check_security_features(),
        }

        # 提取字符串 (可能会很大，所以单独保存)
        strings = self.extract_strings()
        if strings:
            strings_path = os.path.join(self.output_dir, "app_strings.json")
            with open(strings_path, "w", encoding="utf-8") as f:
                json.dump(strings, f, indent=4)
            analysis_result["strings_file"] = strings_path

        # 保存分析结果
        result_path = os.path.join(self.output_dir, "analysis_result.json")
        with open(result_path, "w", encoding="utf-8") as f:
            json.dump(analysis_result, f, indent=4)

        # 生成可读性更强的报告
        self.generate_report(analysis_result)

        print(f"分析完成。结果保存在: {self.output_dir}")
        return result_path

    def generate_report(self, analysis_result: Any) -> Any:
        """生成分析报告"""
        report_path = os.path.join(self.output_dir, "analysis_report.md")

        with open(report_path, "w", encoding="utf-8") as f:
            f.write(f"# iOS应用分析报告: {analysis_result['app_info']['bundle_name']}\n\n")
            f.write(f"**分析日期:** {analysis_result['analysis_date']}\n\n")

            # 应用基本信息
            f.write("## 应用基本信息\n\n")
            f.write("| 属性 | 值 |\n")
            f.write("|------|------|\n")
            app_info = analysis_result["app_info"]
            f.write(f"| 应用名称 | {app_info['bundle_name']} |\n")
            f.write(f"| 包标识符 | {app_info['bundle_id']} |\n")
            f.write(f"| 版本 | {app_info['version']} ({app_info['build']}) |\n")
            f.write(f"| 最低iOS版本 | {app_info['min_ios_version']} |\n")
            f.write(f"| 支持平台 | {', '.join(app_info['supported_platforms'])} |\n")

            # URL Schemes
            if "url_schemes" in app_info and app_info["url_schemes"]:
                f.write("\n### URL Schemes\n\n")
                for scheme in app_info["url_schemes"]:
                    f.write(f"- `{scheme}://`\n")

            # 应用权限
            if "permissions" in app_info and app_info["permissions"]:
                f.write("\n### 应用权限\n\n")
                f.write("| 权限 | 说明 |\n")
                f.write("|------|------|\n")
                for perm, desc in app_info["permissions"].items():
                    f.write(f"| {perm} | {desc} |\n")

            # 后台模式
            if "background_modes" in app_info and app_info["background_modes"]:
                f.write("\n### 后台模式\n\n")
                for mode in app_info["background_modes"]:
                    f.write(f"- `{mode}`\n")

            # 安全特性
            f.write("\n## 安全特性\n\n")
            f.write("| 特性 | 状态 | 说明 |\n")
            f.write("|------|------|------|\n")

            sec_features = analysis_result["security_features"]
            for feature, info in sec_features.items():
                status_emoji = (
                    "✅"
                    if info["status"] in ["enabled", "valid"]
                    else "❌"
                    if info["status"] in ["disabled", "invalid"]
                    else "❓"
                )
                f.write(f"| {info['description']} | {status_emoji} {info['status']} | |\n")

            # 框架列表
            if analysis_result["frameworks"]:
                f.write("\n## 使用的框架\n\n")
                for framework in analysis_result["frameworks"]:
                    f.write(f"- {framework}\n")

            # 安全发现
            f.write("\n## 安全发现\n\n")

            findings = []

            # 检查ATS是否禁用
            if sec_features["app_transport_security"]["status"] == "disabled":
                findings.append(
                    {
                        "severity": "高",
                        "title": "App Transport Security (ATS) 已禁用",
                        "description": "应用程序已禁用ATS，允许不安全的HTTP连接。这可能导致中间人攻击风险。",
                    }
                )

            # 检查PIE
            if sec_features["pie"]["status"] == "disabled":
                findings.append(
                    {
                        "severity": "中",
                        "title": "未启用PIE (Position Independent Executable)",
                        "description": "PIE是一种缓解针对内存损坏漏洞的ASLR技术，应该启用以提高安全性。",
                    }
                )

            # 检查Stack Canary
            if sec_features["stack_canary"]["status"] == "disabled":
                findings.append(
                    {
                        "severity": "中",
                        "title": "未启用Stack Canary保护",
                        "description": "Stack Canary可以检测栈溢出攻击，应启用以提高应用安全性。",
                    }
                )

            # 检查URL Schemes
            if "url_schemes" in app_info and app_info["url_schemes"]:
                findings.append(
                    {
                        "severity": "低",
                        "title": f"应用注册了 {len(app_info['url_schemes'])} 个自定义URL Schemes",
                        "description": "自定义URL Schemes可能被其他应用调用，应确保正确验证传入参数。",
                    }
                )

            # 输出发现
            if findings:
                for finding in findings:
                    severity_mark = (
                        "🔴"
                        if finding["severity"] == "高"
                        else "🟠"
                        if finding["severity"] == "中"
                        else "🟡"
                    )
                    f.write(f"### {severity_mark} {finding['title']}\n\n")
                    f.write(f"{finding['description']}\n\n")
            else:
                f.write("无明显安全问题。\n\n")

            # 结束语
            f.write("\n## 总结\n\n")
            f.write(
                "此分析报告基于静态分析，可能无法发现所有安全问题。建议进行进一步的动态分析和手动代码审查。\n"
            )

        print(f"分析报告已生成: {report_path}")
        return report_path


def main() -> int:
    parser = argparse.ArgumentParser(description="iOS应用静态分析工具")
    parser.add_argument("--ipa-file", required=True, help="IPA文件路径")
    parser.add_argument("--output-dir", required=True, help="输出目录路径")
    args = parser.parse_args()

    try:
        # 创建分析器
        analyzer = IOSAppAnalyzer(ipa_file=args.ipa_file, output_dir=args.output_dir)

        # 执行分析
        analyzer.analyze()
        return 0
    except Exception as e:
        print(f"错误: {e!s}")
        return 1


if __name__ == "__main__":
    sys.exit(main())
