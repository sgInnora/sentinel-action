#!/usr/bin/env python3
"""
动态越狱检测分析器

提供动态越狱检测分析和绕过风险评估功能。
增强版本支持iOS 16+的新型越狱检测和绕过技术。

作者: Claude
日期: 2025年4月15日
版本: 0.2.0
"""

import json
import logging
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Optional

from src.domain.mobile.dynamic.frida_cli import frida_cli


# 配置日志
logger = logging.getLogger(__name__)


class DynamicJailbreakDetector:
    """动态越狱检测分析器类"""

    def __init__(
        self, runtime_monitor: Optional[Any] = None, device_connector: Optional[Any] = None
    ) -> None:
        """
        初始化动态越狱检测分析器

        参数:
            runtime_monitor: 运行时监控器实例
            device_connector: 设备连接器实例
        """
        self.runtime_monitor = runtime_monitor
        self.device_connector = device_connector
        self.temp_dir = tempfile.mkdtemp(prefix="jailbreak_detection_")

        # 越狱检测特征库
        self.jailbreak_features = {
            "file_paths": [
                "/Applications/Cydia.app",
                "/Applications/Sileo.app",
                "/Applications/Zebra.app",
                "/Applications/Installer.app",
                "/Applications/NewTerm.app",
                "/Applications/Santander.app",
                "/Applications/Filza.app",
                "/Applications/Flex.app",
                "/Applications/iCleaner.app",
                "/Applications/AltStore.app",
                "/Library/MobileSubstrate/MobileSubstrate.dylib",
                "/Library/MobileSubstrate/DynamicLibraries",
                "/usr/bin/ssh",
                "/usr/bin/sshd",
                "/usr/libexec/ssh-keysign",
                "/usr/sbin/sshd",
                "/usr/local/bin/cycript",
                "/private/var/lib/apt/",
                "/private/var/stash/",
                "/private/var/lib/cydia/",
                "/var/mobile/Library/SBSettings/",
                "/var/lib/apt/",
                "/var/lib/cydia/",
                "/var/jb/",
                "/.installed_unc0ver",
                "/.bootstrapped_odyssey",
                "/var/checkra1n.dmg",
                "/var/binpack/",
                "/usr/bin/frida-server",
                "/etc/apt/sources.list.d/",
                "/etc/apt/sources.list",
                "/.cydia_no_stash",
                "/var/mobile/Media/.evasi0n7_installed",
                "/usr/bin/killall",
                "/usr/sbin/frida-server",
                "/private/var/tmp/cydia.log",
                "/usr/bin/ldid",
                "/usr/bin/cynject",
                "/usr/bin/clutch",
            ],
            "url_schemes": [
                "cydia://",
                "sileo://",
                "zbra://",
                "installer://",
                "taurine://",
                "filza://",
                "activator://",
                "checkra1n://",
                "unc0ver://",
                "tweaks://",
                "flex3://",
                "altstore://",
                "trollstore://",
                "isecure://",
                "icleaner://",
                "newterm://",
                "santander://",
                "substitute://",
                "dopamine://",
            ],
            "dynamic_libs": [
                "MobileSubstrate",
                "SubstrateLoader",
                "SSLKillSwitch",
                "PreferenceLoader",
                "FridaGadget",
                "AppSyncUnified",
                "CydiaSubstrate",
                "libsubstitute",
                "libsubstrate",
                "libTweakInject",
                "libhooker",
                "SBInject",
                "libsandy",
                "libFlex",
                "libflex",
                "libDobby",
                "libElleKit",
            ],
            "env_variables": [
                "DYLD_INSERT_LIBRARIES",
                "DYLD_FRAMEWORK_PATH",
                "DYLD_EXTRA_LIBRARIES",
                "DYLD_FORCE_FLAT_NAMESPACE",
                "DYLD_PREBIND_DEBUG",
                "DYLD_PRINT_OPTS",
                "DYLD_PRINT_ENV",
                "DYLD_SHARED_REGION",
                "DYLD_SHARED_CACHE_DIR",
            ],
            "ios16_specific": [
                "/Library/TweakInject/",
                "/var/mobile/Library/Filza/",
                "/var/containers/Bundle/tweaksupport/",
                "/var/containers/Bundle/Application/substrate/",
                "/.palera1n_installed",
                "/var/jb/Library/LaunchDaemons/",
                "/var/jb/basebin/",
                "/var/jb/usr/bin/hush",
                "/var/LIB/ELLEKIT/",
                "/var/containers/Bundle/Application/TrollStore.app",
                "/private/preboot/*/jb-*",
                "/var/mobile/Library/Preferences/com.opa334.trollstore.plist",
                "/var/lib/dpkg/",
                "/var/containers/Bundle/Application/*libswift*",
                "/var/mobile/Library/Application Support/iPAPM/",
                "/etc/alternatives/",
            ],
            "ios17_specific": [
                "/var/containers/Bundle/tweaksupport/",
                "/usr/bin/fakeroot",
                "/var/LIY/",
                "/var/sbin/trollstore_bootstrap",
                "/var/mobile/Library/Preferences/com.opa334.trollstore.plist",
                "/var/mobile/Library/Preferences/kr.xsf1re.dopamine.plist",
                "/.procursus_strapped",
                "/var/jb/Wallpaper/",
                "/var/jb/prep_bootstrap.sh",
                "/.bootstrapped_dopamine",
                "/var/jb/pwnfiles/",
                "/var/mobile/Library/Application Support/CyDown/",
                "/var/motd",
                "/usr/bin/su",
                "/usr/lib/libjailbreak.dylib",
                "/var/containers/Bundle/Application/Cowabunga.app",
                "/var/mobile/Library/dot-yonks.json",
                "/private/preboot/*/jb-*",
                "/var/mobile/Library/Cowabunga/",
            ],
            "symlink_based": [
                "/var/lib -> /var/jb/var/lib",
                "/var/cache -> /var/jb/var/cache",
                "/private/etc -> /var/jb/etc",
                "/usr/lib -> /var/jb/usr/lib",
            ],
        }

        # 越狱检测绕过技术
        self.bypass_techniques = [
            {
                "name": "hook_NSFileManager_fileExistsAtPath",
                "description": "Hook NSFileManager的fileExistsAtPath方法以返回false",
                "detection_difficulty": "medium",
                "implementation_complexity": "low",
                "effectiveness": "medium",
                "risk_level": "medium",
                "script": """
Interceptor.attach(ObjC.classes.NSFileManager['- fileExistsAtPath:'].implementation, {
  onEnter: function(args) {
    var path = new ObjC.Object(args[2]).toString();
    for (var i = 0; i < jailbreakPaths.length; i++) {
      if (path === jailbreakPaths[i]) {
        this.shouldOverride = true;
        return;
      }
    }
  },
  onLeave: function(retval) {
    if (this.shouldOverride) {
      retval.replace(0);
    }
  }
});
""",
            },
            {
                "name": "hook_stat_and_open",
                "description": "Hook stat和open系统调用以通过越狱检测",
                "detection_difficulty": "high",
                "implementation_complexity": "medium",
                "effectiveness": "high",
                "risk_level": "high",
                "script": """
Interceptor.attach(Module.findExportByName(null, "stat"), {
  onEnter: function(args) {
    var path = Memory.readUtf8String(args[0]);
    for (var i = 0; i < jailbreakPaths.length; i++) {
      if (path === jailbreakPaths[i]) {
        this.shouldOverride = true;
        return;
      }
    }
  },
  onLeave: function(retval) {
    if (this.shouldOverride) {
      retval.replace(-1);
    }
  }
});

Interceptor.attach(Module.findExportByName(null, "open"), {
  onEnter: function(args) {
    var path = Memory.readUtf8String(args[0]);
    for (var i = 0; i < jailbreakPaths.length; i++) {
      if (path === jailbreakPaths[i]) {
        this.shouldOverride = true;
        return;
      }
    }
  },
  onLeave: function(retval) {
    if (this.shouldOverride) {
      retval.replace(-1);
    }
  }
});
""",
            },
            {
                "name": "hook_canOpenURL",
                "description": "Hook UIApplication的canOpenURL方法以阻止URL方案检测",
                "detection_difficulty": "medium",
                "implementation_complexity": "low",
                "effectiveness": "medium",
                "risk_level": "medium",
                "script": """
Interceptor.attach(ObjC.classes.UIApplication['- canOpenURL:'].implementation, {
  onEnter: function(args) {
    var url = new ObjC.Object(args[2]).toString();
    for (var i = 0; i < jailbreakSchemes.length; i++) {
      if (url.indexOf(jailbreakSchemes[i]) === 0) {
        this.shouldOverride = true;
        return;
      }
    }
  },
  onLeave: function(retval) {
    if (this.shouldOverride) {
      retval.replace(0);
    }
  }
});
""",
            },
            {
                "name": "hook_getenv",
                "description": "Hook getenv函数以隐藏越狱环境变量",
                "detection_difficulty": "high",
                "implementation_complexity": "medium",
                "effectiveness": "high",
                "risk_level": "high",
                "script": """
Interceptor.attach(Module.findExportByName(null, "getenv"), {
  onEnter: function(args) {
    var envVar = Memory.readUtf8String(args[0]);
    for (var i = 0; i < jailbreakEnvVars.length; i++) {
      if (envVar === jailbreakEnvVars[i]) {
        this.shouldOverride = true;
        return;
      }
    }
  },
  onLeave: function(retval) {
    if (this.shouldOverride) {
      retval.replace(0);
    }
  }
});
""",
            },
            {
                "name": "hook_dlopen",
                "description": "Hook dlopen函数以隐藏越狱动态库",
                "detection_difficulty": "very_high",
                "implementation_complexity": "high",
                "effectiveness": "high",
                "risk_level": "very_high",
                "script": """
Interceptor.attach(Module.findExportByName(null, "dlopen"), {
  onEnter: function(args) {
    if (args[0] !== null) {
      var path = Memory.readUtf8String(args[0]);
      for (var i = 0; i < jailbreakLibs.length; i++) {
        if (path.indexOf(jailbreakLibs[i]) !== -1) {
          this.shouldOverride = true;
          return;
        }
      }
    }
  },
  onLeave: function(retval) {
    if (this.shouldOverride) {
      retval.replace(0);
    }
  }
});
""",
            },
            {
                "name": "hook_system_functions",
                "description": "Hook fork、system等系统函数以阻止越狱检测",
                "detection_difficulty": "very_high",
                "implementation_complexity": "high",
                "effectiveness": "high",
                "risk_level": "very_high",
                "script": """
['fork', 'system', 'execve', 'execv'].forEach(function(exportName) {
  var address = Module.findExportByName(null, exportName);
  if (address) {
    Interceptor.attach(address, {
      onLeave: function(retval) {
        retval.replace(-1);
      }
    });
  }
});
""",
            },
            {
                "name": "hook_objective_c_runtime",
                "description": "Hook Objective-C运行时以隐藏动态方法替换",
                "detection_difficulty": "very_high",
                "implementation_complexity": "very_high",
                "effectiveness": "very_high",
                "risk_level": "very_high",
                "script": """
// 这个技术非常高级，需要深入理解Objective-C运行时
['objc_getClass', 'objc_lookUpClass', 'class_getInstanceMethod', 'class_getMethodImplementation'].forEach(function(exportName) {
  var address = Module.findExportByName(null, exportName);
  if (address) {
    Interceptor.attach(address, {
      onEnter: function(args) {
        if (args[0] !== null) {
          var className = Memory.readUtf8String(args[0]);
          if (className.indexOf('Substrate') !== -1 || className.indexOf('Cydia') !== -1) {
            this.shouldOverride = true;
          }
        }
      },
      onLeave: function(retval) {
        if (this.shouldOverride) {
          retval.replace(0);
        }
      }
    });
  }
});
""",
            },
            {
                "name": "hook_filesystem_symbolic_link_checks",
                "description": "Hook readlink和realpath等函数以隐藏符号链接越狱检测",
                "detection_difficulty": "high",
                "implementation_complexity": "medium",
                "effectiveness": "high",
                "risk_level": "high",
                "script": """
['readlink', 'realpath'].forEach(function(exportName) {
  var address = Module.findExportByName(null, exportName);
  if (address) {
    Interceptor.attach(address, {
      onEnter: function(args) {
        if (args[0] !== null) {
          var path = Memory.readUtf8String(args[0]);
          if (path.startsWith('/var/') || path.startsWith('/private/')) {
            this.shouldMonitor = true;
            this.path = path;
          }
        }
      },
      onLeave: function(retval) {
        if (this.shouldMonitor && retval.toInt32() !== 0) {
          var result = Memory.readUtf8String(retval);
          if (result && (result.indexOf('/var/jb/') !== -1 || result.indexOf('procursus') !== -1)) {
            Memory.writeUtf8String(retval, this.path);
          }
        }
      }
    });
  }
});
""",
            },
            {
                "name": "hook_swift_jailbreak_detection",
                "description": "Hook Swift运行时以阻止越狱检测",
                "detection_difficulty": "very_high",
                "implementation_complexity": "high",
                "effectiveness": "high",
                "risk_level": "very_high",
                "script": """
// 尝试Hook Swift标准库的FileManager扩展
if (ObjC.available) {
  try {
    var symbols = Process.enumerateModulesSync()
      .filter(function(m) { return m.name.indexOf('libswift') === 0; })
      .map(function(m) { return Module.enumerateExportsSync(m.name); })
      .reduce(function(a, b) { return a.concat(b); }, [])
      .filter(function(e) { return e.name.indexOf('$sSS10Foundation') !== -1 && e.name.indexOf('FileManager') !== -1; });

    symbols.forEach(function(symbol) {
      Interceptor.attach(symbol.address, {
        onEnter: function() {
          console.log('[*] Called Swift FileManager function: ' + symbol.name);
        },
        onLeave: function(retval) {
          if (symbol.name.indexOf('fileExists') !== -1) {
            console.log('[*] Potentially hijacking Swift FileManager.fileExists');
            retval.replace(0); // 返回false
          }
        }
      });
    });
  } catch (e) {
    console.log('[!] Error hooking Swift runtime: ' + e.message);
  }
}
""",
            },
            {
                "name": "hook_ios16_security_framework",
                "description": "Hook iOS 16+安全框架以绕过越狱检测",
                "detection_difficulty": "extreme",
                "implementation_complexity": "very_high",
                "effectiveness": "very_high",
                "risk_level": "very_high",
                "script": """
// 尝试Hook现代iOS上的安全验证API
['SecTaskCopyValueForEntitlement', 'SecStaticCodeCheckValidityWithErrors', 'SecTrustEvaluateWithError'].forEach(function(exportName) {
  var address = Module.findExportByName(null, exportName);
  if (address) {
    Interceptor.attach(address, {
      onEnter: function(args) {
        if (exportName === 'SecTaskCopyValueForEntitlement' && args[1] !== null) {
          var entName = Memory.readUtf8String(args[1]);
          if (entName.indexOf('get-task-allow') !== -1 ||
              entName.indexOf('run-unsigned-code') !== -1 ||
              entName.indexOf('debugging') !== -1) {
            this.shouldOverride = true;
          }
        }
      },
      onLeave: function(retval) {
        if (this.shouldOverride || exportName === 'SecStaticCodeCheckValidityWithErrors') {
          // For SecTaskCopyValueForEntitlement, replace with false
          // For SecStaticCodeCheckValidityWithErrors, force success
          retval.replace(0);
        }
      }
    });
  }
});

// Hook amfi_check_dyld_policy_self
var amfiSymbol = Module.findExportByName(null, "amfi_check_dyld_policy_self");
if (amfiSymbol) {
  Interceptor.attach(amfiSymbol, {
    onLeave: function(retval) {
      // 返回0表示政策检查通过
      retval.replace(0);
    }
  });
}
""",
            },
            {
                "name": "hook_sandbox_container_checks",
                "description": "Hook容器路径检测和沙盒检测API",
                "detection_difficulty": "high",
                "implementation_complexity": "high",
                "effectiveness": "high",
                "risk_level": "high",
                "script": """
// Hook container path APIs
['_CFBundleCreateWithURL'].forEach(function(exportName) {
  var address = Module.findExportByName(null, exportName);
  if (address) {
    Interceptor.attach(address, {
      onEnter: function(args) {
        if (args[0] !== null) {
          var urlRef = new ObjC.Object(args[0]);
          var urlStr = urlRef.absoluteString().toString();
          if (urlStr.indexOf('/var/containers/Bundle/Application/') !== -1 &&
              urlStr.indexOf('TrollStore') !== -1) {
            this.shouldManipulate = true;
          }
        }
      },
      onLeave: function(retval) {
        // 处理可能暴露越狱状态的捆绑包信息
        if (this.shouldManipulate && retval != 0) {
          // 需要复杂的操作，替换捆绑包对象
        }
      }
    });
  }
});

// Hook sandbox check API
var sandboxCheck = Module.findExportByName(null, "sandbox_check");
if (sandboxCheck) {
  Interceptor.attach(sandboxCheck, {
    onEnter: function(args) {
      this.operation = args[1].toInt32();
      // 记录沙盒检查操作类型
    },
    onLeave: function(retval) {
      // 某些沙盒操作可能与越狱检测相关，返回0表示沙盒限制正常
      if (this.operation === 1 /* SANDBOX_CHECK_NO_REPORT */) {
        retval.replace(0);
      }
    }
  });
}
""",
            },
        ]

    def create_detection_script(self) -> Any:
        """创建越狱检测Frida脚本"""
        script_content = """
'use strict';

// iOS越狱检测动态分析脚本
var jailbreakPaths = {};
var jailbreakSchemes = {};
var jailbreakLibs = {};
var jailbreakEnvVars = {};

var detections = {{
    fileChecks: [],
    urlSchemeChecks: [],
    dyldChecks: [],
    syscallUsage: [],
    envVarChecks: []
}};

// 监控文件系统检查
function monitorFileSystemChecks() {{
    // 监控NSFileManager fileExistsAtPath
    var NSFileManager = ObjC.classes.NSFileManager;
    if (NSFileManager) {{
        Interceptor.attach(NSFileManager['- fileExistsAtPath:'].implementation, {{
            onEnter: function(args) {{
                var path = new ObjC.Object(args[2]).toString();
                for (var i = 0; i < jailbreakPaths.length; i++) {{
                    if (path === jailbreakPaths[i] || path.indexOf(jailbreakPaths[i]) !== -1) {{
                        detections.fileChecks.push({{
                            method: 'NSFileManager.fileExistsAtPath',
                            path: path,
                            timestamp: new Date().toISOString()
                        }});

                        console.log(JSON.stringify({{
                            type: 'jailbreak_detection',
                            method: 'file_check',
                            data: {{
                                api: 'NSFileManager.fileExistsAtPath',
                                path: path,
                                is_jailbreak_check: true,
                                timestamp: new Date().toISOString()
                            }}
                        }}));
                        break;
                    }}
                }}
            }}
        }});
    }}

    // 监控 stat, access, open 等系统调用
    ['stat', 'lstat', 'access', 'open'].forEach(function(funcName) {{
        var funcPtr = Module.findExportByName(null, funcName);
        if (funcPtr) {{
            Interceptor.attach(funcPtr, {{
                onEnter: function(args) {{
                    if (args[0] !== null) {{
                        var path = Memory.readUtf8String(args[0]);
                        for (var i = 0; i < jailbreakPaths.length; i++) {{
                            if (path === jailbreakPaths[i] || path.indexOf(jailbreakPaths[i]) !== -1) {{
                                detections.fileChecks.push({{
                                    method: funcName,
                                    path: path,
                                    timestamp: new Date().toISOString()
                                }});

                                console.log(JSON.stringify({{
                                    type: 'jailbreak_detection',
                                    method: 'file_check',
                                    data: {{
                                        api: funcName,
                                        path: path,
                                        is_jailbreak_check: true,
                                        timestamp: new Date().toISOString()
                                    }}
                                }}));
                                break;
                            }}
                        }}
                    }}
                }}
            }});
        }}
    }});
}}

// 监控URL方案检查
function monitorURLSchemeChecks() {{
    var UIApplication = ObjC.classes.UIApplication;
    if (UIApplication) {{
        // 监控canOpenURL
        Interceptor.attach(UIApplication['- canOpenURL:'].implementation, {{
            onEnter: function(args) {{
                var url = new ObjC.Object(args[2]).toString();
                for (var i = 0; i < jailbreakSchemes.length; i++) {{
                    if (url.indexOf(jailbreakSchemes[i]) === 0) {{
                        detections.urlSchemeChecks.push({{
                            method: 'UIApplication.canOpenURL',
                            url: url,
                            timestamp: new Date().toISOString()
                        }});

                        console.log(JSON.stringify({{
                            type: 'jailbreak_detection',
                            method: 'url_scheme_check',
                            data: {{
                                api: 'UIApplication.canOpenURL',
                                url: url,
                                is_jailbreak_check: true,
                                timestamp: new Date().toISOString()
                            }}
                        }}));
                        break;
                    }}
                }}
            }}
        }});
    }}
}}

// 监控动态库加载检查
function monitorDyldChecks() {{
    // 监控dlopen
    var dlopen = Module.findExportByName(null, "dlopen");
    if (dlopen) {{
        Interceptor.attach(dlopen, {{
            onEnter: function(args) {{
                if (args[0] !== null) {{
                    var path = Memory.readUtf8String(args[0]);
                    for (var i = 0; i < jailbreakLibs.length; i++) {{
                        if (path.indexOf(jailbreakLibs[i]) !== -1) {{
                            detections.dyldChecks.push({{
                                method: 'dlopen',
                                path: path,
                                timestamp: new Date().toISOString()
                            }});

                            console.log(JSON.stringify({{
                                type: 'jailbreak_detection',
                                method: 'dyld_check',
                                data: {{
                                    api: 'dlopen',
                                    path: path,
                                    is_jailbreak_check: true,
                                    timestamp: new Date().toISOString()
                                }}
                            }}));
                            break;
                        }}
                    }}
                }}
            }}
        }});
    }}

    // 监控 dlsym
    var dlsym = Module.findExportByName(null, "dlsym");
    if (dlsym) {{
        Interceptor.attach(dlsym, {{
            onEnter: function(args) {{
                if (args[1] !== null) {{
                    var symName = Memory.readUtf8String(args[1]);
                    if (symName.indexOf("Mobile") !== -1 && symName.indexOf("Substrate") !== -1) {{
                        detections.dyldChecks.push({{
                            method: 'dlsym',
                            symbol: symName,
                            timestamp: new Date().toISOString()
                        }});

                        console.log(JSON.stringify({{
                            type: 'jailbreak_detection',
                            method: 'dyld_check',
                            data: {{
                                api: 'dlsym',
                                symbol: symName,
                                is_jailbreak_check: true,
                                timestamp: new Date().toISOString()
                            }}
                        }}));
                    }}
                }}
            }}
        }});
    }}
}}

// 监控环境变量检查
function monitorEnvVarChecks() {{
    var getenv = Module.findExportByName(null, "getenv");
    if (getenv) {{
        Interceptor.attach(getenv, {{
            onEnter: function(args) {{
                if (args[0] !== null) {{
                    var envVar = Memory.readUtf8String(args[0]);
                    for (var i = 0; i < jailbreakEnvVars.length; i++) {{
                        if (envVar === jailbreakEnvVars[i]) {{
                            detections.envVarChecks.push({{
                                method: 'getenv',
                                variable: envVar,
                                timestamp: new Date().toISOString()
                            }});

                            console.log(JSON.stringify({{
                                type: 'jailbreak_detection',
                                method: 'env_var_check',
                                data: {{
                                    api: 'getenv',
                                    variable: envVar,
                                    is_jailbreak_check: true,
                                    timestamp: new Date().toISOString()
                                }}
                            }}));
                            break;
                        }}
                    }}
                }}
            }}
        }});
    }}
}}

// 监控fork, system等系统调用
function monitorSyscallUsage() {{
    ['fork', 'system', 'execve', 'execv'].forEach(function(funcName) {{
        var funcPtr = Module.findExportByName(null, funcName);
        if (funcPtr) {{
            Interceptor.attach(funcPtr, {{
                onEnter: function(args) {{
                    if (funcName === 'system' || funcName === 'execve' || funcName === 'execv') {{
                        if (args[0] !== null) {{
                            var cmd = Memory.readUtf8String(args[0]);
                            detections.syscallUsage.push({{
                                method: funcName,
                                command: cmd,
                                timestamp: new Date().toISOString()
                            }});

                            console.log(JSON.stringify({{
                                type: 'jailbreak_detection',
                                method: 'syscall_usage',
                                data: {{
                                    api: funcName,
                                    command: cmd,
                                    timestamp: new Date().toISOString()
                                }}
                            }}));
                        }}
                    }} else {{
                        detections.syscallUsage.push({{
                            method: funcName,
                            timestamp: new Date().toISOString()
                        }});

                        console.log(JSON.stringify({{
                            type: 'jailbreak_detection',
                            method: 'syscall_usage',
                            data: {{
                                api: funcName,
                                timestamp: new Date().toISOString()
                            }}
                        }}));
                    }}
                }}
            }});
        }}
    }});
}}

// 监控Objective-C运行时
function monitorObjcRuntime() {{
    ['objc_getClass', 'objc_lookUpClass', 'object_getClass'].forEach(function(funcName) {{
        var funcPtr = Module.findExportByName(null, funcName);
        if (funcPtr) {{
            Interceptor.attach(funcPtr, {{
                onEnter: function(args) {{
                    if (args[0] !== null) {{
                        try {{
                            var className = Memory.readUtf8String(args[0]);
                            if (className.indexOf('Substrate') !== -1 ||
                                className.indexOf('Cydia') !== -1 ||
                                className.indexOf('Zebra') !== -1 ||
                                className.indexOf('Sileo') !== -1) {{
                                console.log(JSON.stringify({{
                                    type: 'jailbreak_detection',
                                    method: 'objc_runtime',
                                    data: {{
                                        api: funcName,
                                        class: className,
                                        is_jailbreak_check: true,
                                        timestamp: new Date().toISOString()
                                    }}
                                }}));
                            }}
                        }} catch (e) {{
                            // 忽略错误
                        }}
                    }}
                }}
            }});
        }}
    }});
}}

// 启动所有监控
setTimeout(function() {{
    monitorFileSystemChecks();
    monitorURLSchemeChecks();
    monitorDyldChecks();
    monitorEnvVarChecks();
    monitorSyscallUsage();
    monitorObjcRuntime();

    console.log(JSON.stringify({{
        type: 'jailbreak_detection_monitoring_started',
        timestamp: new Date().toISOString()
    }}));
}}, 1000);
""".format(
            json.dumps(self.jailbreak_features["file_paths"]),
            json.dumps(self.jailbreak_features["url_schemes"]),
            json.dumps(self.jailbreak_features["dynamic_libs"]),
            json.dumps(self.jailbreak_features["env_variables"]),
        )

        return script_content

    def start_detection_monitoring(self, process_id: Any) -> None:
        """
        开始越狱检测监控

        参数:
            process_id (str): 进程ID

        返回:
            str: 监控会话ID
        """
        if not self.runtime_monitor:
            logger.warning("未提供运行时监控器")
            return None

        if not process_id:
            logger.warning("进程ID无效")
            return None

        logger.info(f"开始越狱检测监控，进程: {process_id}")

        try:
            # 创建Frida脚本文件
            script_content = self.create_detection_script()
            script_path = os.path.join(self.temp_dir, "jailbreak_detector.js")

            with open(script_path, "w", encoding="utf-8") as f:
                f.write(script_content)

            # 启动Frida
            output_path = os.path.join(self.temp_dir, f"jailbreak_detection_{process_id}.json")

            try:
                # 检查Frida是否可用
                subprocess.check_call([frida_cli(), "--version"], stdout=subprocess.PIPE)
            except (FileNotFoundError, subprocess.CalledProcessError):
                logger.warning("Frida不可用，无法启动越狱检测监控")
                return None

            # 启动监控
            cmd = [frida_cli(), "-p", process_id, "-l", script_path]

            with open(output_path, "w", encoding="utf-8") as f:
                process = subprocess.Popen(cmd, stdout=f, stderr=subprocess.PIPE)

            # 返回会话ID
            session_id = f"jailbreak_detection_{int(time.time())}_{process_id}"

            # 保存会话信息
            session_info = {
                "process_id": process_id,
                "start_time": time.time(),
                "script_path": script_path,
                "output_path": output_path,
                "frida_process": process,
            }

            # 存储会话信息
            session_file = os.path.join(self.temp_dir, f"{session_id}.json")
            with open(session_file, "w", encoding="utf-8") as f:
                json.dump(
                    {
                        "process_id": process_id,
                        "start_time": time.time(),
                        "script_path": script_path,
                        "output_path": output_path,
                    },
                    f,
                )

            logger.info(f"越狱检测监控已启动，会话ID: {session_id}")
            return session_id

        except Exception as e:
            logger.error(f"启动越狱检测监控时出错: {e}")
            return None

    def analyze_detection_results(
        self, session_id: Optional[Any] = None, output_path: Optional[Any] = None
    ) -> Any:
        """
        分析越狱检测结果

        参数:
            session_id (str, optional): 监控会话ID
            output_path (str, optional): 输出文件路径，如果不提供会话ID则需要

        返回:
            dict: 越狱检测分析结果
        """
        results = {
            "detection_methods": {
                "file_system_checks": [],
                "url_scheme_checks": [],
                "dyld_checks": [],
                "env_var_checks": [],
                "syscall_usage": [],
                "objc_runtime_checks": [],
            },
            "detection_summary": {
                "total_checks": 0,
                "file_checks_count": 0,
                "url_checks_count": 0,
                "dyld_checks_count": 0,
                "env_checks_count": 0,
                "syscall_checks_count": 0,
                "runtime_checks_count": 0,
                "unique_methods": 0,
            },
            "detection_quality": {
                "score": 0,  # 0-100
                "level": "none",  # none, basic, moderate, advanced, sophisticated
                "coverage": "low",  # low, medium, high
                "diversity": "low",  # low, medium, high
            },
            "bypass_assessment": {
                "difficulty": "easy",  # easy, moderate, hard, very_hard
                "possible_techniques": [],
                "risk_level": "low",  # low, medium, high, very_high
            },
            "recommendations": [],
        }

        # 获取输出文件路径
        if session_id and not output_path:
            session_file = os.path.join(self.temp_dir, f"{session_id}.json")
            if os.path.exists(session_file):
                with open(session_file, encoding="utf-8") as f:
                    session_info = json.load(f)
                    output_path = session_info.get("output_path")

        if not output_path or not os.path.exists(output_path):
            logger.warning("找不到输出文件")
            return results

        try:
            # 解析输出文件
            with open(output_path, encoding="utf-8") as f:
                content = f.read()

            # 提取检测方法
            detection_data = {
                "file_check": [],
                "url_scheme_check": [],
                "dyld_check": [],
                "env_var_check": [],
                "syscall_usage": [],
                "objc_runtime": [],
            }

            # 正则提取JSON行（避免解析不完整的JSON）
            json_pattern = r'(\{.*?\btype\s*:\s*["\']jailbreak_detection["\'].*?\})'
            json_matches = re.findall(json_pattern, content)

            for json_str in json_matches:
                try:
                    # 修复可能的JSON格式问题
                    fixed_json = json_str.replace("'", '"')
                    data = json.loads(fixed_json)

                    if data.get("type") == "jailbreak_detection":
                        method = data.get("method")
                        detail = data.get("data", {})

                        if method in detection_data:
                            detection_data[method].append(detail)

                except json.JSONDecodeError:
                    continue

            # 更新结果
            for file_check in detection_data["file_check"]:
                results["detection_methods"]["file_system_checks"].append(
                    {
                        "api": file_check.get("api"),
                        "path": file_check.get("path"),
                        "is_jailbreak_path": file_check.get("is_jailbreak_check", False),
                    }
                )

            for url_check in detection_data["url_scheme_check"]:
                results["detection_methods"]["url_scheme_checks"].append(
                    {
                        "api": url_check.get("api"),
                        "url": url_check.get("url"),
                        "is_jailbreak_scheme": url_check.get("is_jailbreak_check", False),
                    }
                )

            for dyld_check in detection_data["dyld_check"]:
                results["detection_methods"]["dyld_checks"].append(
                    {
                        "api": dyld_check.get("api"),
                        "path": dyld_check.get("path"),
                        "symbol": dyld_check.get("symbol"),
                        "is_jailbreak_related": dyld_check.get("is_jailbreak_check", False),
                    }
                )

            for env_check in detection_data["env_var_check"]:
                results["detection_methods"]["env_var_checks"].append(
                    {
                        "api": env_check.get("api"),
                        "variable": env_check.get("variable"),
                        "is_jailbreak_var": env_check.get("is_jailbreak_check", False),
                    }
                )

            for syscall in detection_data["syscall_usage"]:
                results["detection_methods"]["syscall_usage"].append(
                    {"api": syscall.get("api"), "command": syscall.get("command")}
                )

            for runtime_check in detection_data["objc_runtime"]:
                results["detection_methods"]["objc_runtime_checks"].append(
                    {
                        "api": runtime_check.get("api"),
                        "class": runtime_check.get("class"),
                        "is_jailbreak_related": runtime_check.get("is_jailbreak_check", False),
                    }
                )

            # 更新统计信息
            results["detection_summary"]["file_checks_count"] = len(
                results["detection_methods"]["file_system_checks"]
            )
            results["detection_summary"]["url_checks_count"] = len(
                results["detection_methods"]["url_scheme_checks"]
            )
            results["detection_summary"]["dyld_checks_count"] = len(
                results["detection_methods"]["dyld_checks"]
            )
            results["detection_summary"]["env_checks_count"] = len(
                results["detection_methods"]["env_var_checks"]
            )
            results["detection_summary"]["syscall_checks_count"] = len(
                results["detection_methods"]["syscall_usage"]
            )
            results["detection_summary"]["runtime_checks_count"] = len(
                results["detection_methods"]["objc_runtime_checks"]
            )

            results["detection_summary"]["total_checks"] = (
                results["detection_summary"]["file_checks_count"]
                + results["detection_summary"]["url_checks_count"]
                + results["detection_summary"]["dyld_checks_count"]
                + results["detection_summary"]["env_checks_count"]
                + results["detection_summary"]["syscall_checks_count"]
                + results["detection_summary"]["runtime_checks_count"]
            )

            # 计算唯一方法数量
            unique_methods = set()
            for check_type in [
                "file_system_checks",
                "url_scheme_checks",
                "dyld_checks",
                "env_var_checks",
                "syscall_usage",
                "objc_runtime_checks",
            ]:
                for check in results["detection_methods"][check_type]:
                    if "api" in check:
                        unique_methods.add(check["api"])

            results["detection_summary"]["unique_methods"] = len(unique_methods)

            # 评估检测质量
            self._assess_detection_quality(results)

            # 评估绕过难度
            self._assess_bypass_difficulty(results)

            # 生成建议
            self._generate_recommendations(results)

            return results

        except Exception as e:
            logger.error(f"分析越狱检测结果时出错: {e}")
            return results

    def _assess_detection_quality(self, results: Any) -> None:
        """评估越狱检测质量"""
        # 检测总数
        total_checks = results["detection_summary"]["total_checks"]

        # 唯一方法数量
        unique_methods = results["detection_summary"]["unique_methods"]

        # 检测多样性
        has_file_checks = results["detection_summary"]["file_checks_count"] > 0
        has_url_checks = results["detection_summary"]["url_checks_count"] > 0
        has_dyld_checks = results["detection_summary"]["dyld_checks_count"] > 0
        has_env_checks = results["detection_summary"]["env_checks_count"] > 0
        has_syscall_checks = results["detection_summary"]["syscall_checks_count"] > 0
        has_runtime_checks = results["detection_summary"]["runtime_checks_count"] > 0

        diversity_count = sum(
            [
                has_file_checks,
                has_url_checks,
                has_dyld_checks,
                has_env_checks,
                has_syscall_checks,
                has_runtime_checks,
            ]
        )

        # 计算检测分数
        score = 0

        # 基于检测总数
        if total_checks > 30:
            score += 35
        elif total_checks > 15:
            score += 25
        elif total_checks > 5:
            score += 15
        elif total_checks > 0:
            score += 5

        # 基于唯一方法
        if unique_methods > 10:
            score += 30
        elif unique_methods > 5:
            score += 20
        elif unique_methods > 2:
            score += 10
        elif unique_methods > 0:
            score += 5

        # 基于多样性
        if diversity_count >= 5:
            score += 35
            results["detection_quality"]["diversity"] = "high"
        elif diversity_count >= 3:
            score += 25
            results["detection_quality"]["diversity"] = "medium"
        elif diversity_count >= 2:
            score += 15
            results["detection_quality"]["diversity"] = "low"

        # 确保分数在0-100范围内
        score = min(100, max(0, score))

        # 更新结果
        results["detection_quality"]["score"] = score

        # 设置检测级别
        if score >= 85:
            results["detection_quality"]["level"] = "sophisticated"
        elif score >= 65:
            results["detection_quality"]["level"] = "advanced"
        elif score >= 40:
            results["detection_quality"]["level"] = "moderate"
        elif score >= 10:
            results["detection_quality"]["level"] = "basic"
        else:
            results["detection_quality"]["level"] = "none"

        # 设置检测覆盖范围
        coverage_score = total_checks / 2  # 假设理想情况下应该有50+的检测点
        if coverage_score >= 0.6:
            results["detection_quality"]["coverage"] = "high"
        elif coverage_score >= 0.3:
            results["detection_quality"]["coverage"] = "medium"
        else:
            results["detection_quality"]["coverage"] = "low"

    def _assess_bypass_difficulty(self, results: Any) -> None:
        """评估绕过难度"""
        # 基于检测质量评估绕过难度
        quality_score = results["detection_quality"]["score"]

        # 特定检测点的权重
        has_runtime_checks = results["detection_summary"]["runtime_checks_count"] > 0
        has_syscall_checks = results["detection_summary"]["syscall_checks_count"] > 0
        has_dyld_checks = results["detection_summary"]["dyld_checks_count"] > 0

        # 计算绕过难度
        if quality_score >= 80 or (has_runtime_checks and has_syscall_checks and has_dyld_checks):
            results["bypass_assessment"]["difficulty"] = "very_hard"
            results["bypass_assessment"]["risk_level"] = "very_high"
        elif quality_score >= 60 or (
            has_runtime_checks and (has_syscall_checks or has_dyld_checks)
        ):
            results["bypass_assessment"]["difficulty"] = "hard"
            results["bypass_assessment"]["risk_level"] = "high"
        elif quality_score >= 30 or has_runtime_checks or has_dyld_checks:
            results["bypass_assessment"]["difficulty"] = "moderate"
            results["bypass_assessment"]["risk_level"] = "medium"
        else:
            results["bypass_assessment"]["difficulty"] = "easy"
            results["bypass_assessment"]["risk_level"] = "low"

        # 选择可能的绕过技术
        possible_techniques = []

        if results["detection_summary"]["file_checks_count"] > 0:
            possible_techniques.append(
                {
                    "name": "hook_NSFileManager_fileExistsAtPath",
                    "effectiveness": (
                        "high"
                        if results["detection_summary"]["file_checks_count"] > 5
                        else "medium"
                    ),
                    "complexity": "low",
                }
            )

            possible_techniques.append(
                {"name": "hook_stat_and_open", "effectiveness": "high", "complexity": "medium"}
            )

        if results["detection_summary"]["url_checks_count"] > 0:
            possible_techniques.append(
                {"name": "hook_canOpenURL", "effectiveness": "high", "complexity": "low"}
            )

        if results["detection_summary"]["env_checks_count"] > 0:
            possible_techniques.append(
                {"name": "hook_getenv", "effectiveness": "high", "complexity": "medium"}
            )

        if results["detection_summary"]["dyld_checks_count"] > 0:
            possible_techniques.append(
                {"name": "hook_dlopen", "effectiveness": "high", "complexity": "high"}
            )

        if results["detection_summary"]["syscall_checks_count"] > 0:
            possible_techniques.append(
                {"name": "hook_system_functions", "effectiveness": "high", "complexity": "high"}
            )

        if results["detection_summary"]["runtime_checks_count"] > 0:
            possible_techniques.append(
                {
                    "name": "hook_objective_c_runtime",
                    "effectiveness": "high",
                    "complexity": "very_high",
                }
            )

        # 更新结果
        results["bypass_assessment"]["possible_techniques"] = possible_techniques

    def _generate_recommendations(self, results: Any) -> None:
        """生成建议"""
        recommendations = []

        # 基于检测质量生成建议
        quality_level = results["detection_quality"]["level"]

        if quality_level == "none":
            recommendations.append("实现基本的越狱检测，至少包括文件路径检查和URL方案检查")
        elif quality_level == "basic":
            recommendations.append("增加检测方法多样性，添加动态库加载检查和环境变量检查")
            recommendations.append("增加检测的文件路径数量，包括最新iOS版本的越狱文件路径")
        elif quality_level == "moderate":
            recommendations.append("添加Objective-C运行时检查，提高检测的复杂性")
            recommendations.append("增加系统调用检查，监控fork、system等可能被用于越狱检测的函数")
            recommendations.append("增加检测频率，在应用生命周期的不同阶段进行检查")
        elif quality_level == "advanced":
            recommendations.append("实现分布式检测策略，将检测代码分散在应用的不同模块中")
            recommendations.append("添加越狱检测结果混淆，避免直接返回布尔值")
            recommendations.append("增加反调试措施，防止越狱检测被分析")
        elif quality_level == "sophisticated":
            recommendations.append("继续维护和更新检测特征库，跟踪最新越狱工具")
            recommendations.append("考虑使用代码混淆和加壳技术，进一步保护越狱检测代码")

        # 基于缺失的检测方法生成建议
        if results["detection_summary"]["file_checks_count"] == 0:
            recommendations.append("添加文件路径检查，检测常见越狱工具的存在")

        if results["detection_summary"]["url_checks_count"] == 0:
            recommendations.append("添加URL方案检查，检测越狱工具的URL方案")

        if results["detection_summary"]["dyld_checks_count"] == 0:
            recommendations.append("添加动态库加载检查，监控越狱相关库的加载")

        if results["detection_summary"]["env_checks_count"] == 0:
            recommendations.append("添加环境变量检查，监控DYLD_INSERT_LIBRARIES等越狱环境变量")

        if results["detection_summary"]["syscall_checks_count"] == 0:
            recommendations.append("添加系统调用检查，监控可能被用于越狱检测的系统函数")

        if results["detection_summary"]["runtime_checks_count"] == 0:
            recommendations.append("添加Objective-C运行时检查，提高检测的复杂性和隐蔽性")

        # 针对iOS 16+的特定建议
        recommendations.append("更新越狱检测特征库，包含最新iOS 16和iOS 17的越狱工具路径")
        recommendations.append("增加动态检测措施，定期在后台执行越狱检测")

        # 安全性建议
        recommendations.append("确保越狱检测结果传输安全，避免在日志中记录敏感信息")
        recommendations.append("实现渐进式响应策略，对不同风险级别采取不同措施")

        # 更新结果
        results["recommendations"] = recommendations

    def stop_detection_monitoring(self, session_id: Any) -> bool:
        """
        停止越狱检测监控

        参数:
            session_id (str): 监控会话ID

        返回:
            bool: 是否成功停止
        """
        if not session_id:
            logger.warning("会话ID无效")
            return False

        logger.info(f"停止越狱检测监控，会话ID: {session_id}")

        try:
            # 读取会话信息
            session_file = os.path.join(self.temp_dir, f"{session_id}.json")
            if not os.path.exists(session_file):
                logger.warning(f"找不到会话文件: {session_file}")
                return False

            with open(session_file, encoding="utf-8") as f:
                session_info = json.load(f)

            # 停止Frida进程
            process_id = session_info.get("process_id")
            if process_id:
                try:
                    # 尝试终止Frida进程
                    subprocess.call(["pkill", "-f", f"frida -p {process_id}"])
                except Exception as e:
                    logger.warning(f"终止Frida进程时出错: {e}")

            logger.info(f"已停止越狱检测监控，会话ID: {session_id}")
            return True

        except Exception as e:
            logger.error(f"停止越狱检测监控时出错: {e}")
            return False

    def cleanup(self) -> None:
        """清理资源"""
        if os.path.exists(self.temp_dir):
            import shutil

            shutil.rmtree(self.temp_dir, ignore_errors=True)
