"""
Dynamic Private API Monitor

This module implements runtime monitoring of private API usage in iOS applications.
It uses Frida to hook and monitor API calls during app execution.
"""

import json
import logging
import re
import threading
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set

# 使用全局 stnel/frida 配置 (统一入口)
from src.infrastructure.frida.stnel_global import get_frida_module


frida = get_frida_module()
import subprocess


@dataclass
class APICall:
    """Represents a single API call"""

    timestamp: float
    api_name: str
    class_name: Optional[str] = None
    selector: Optional[str] = None
    arguments: List[Any] = field(default_factory=list)
    return_value: Any = None
    stack_trace: List[str] = field(default_factory=list)
    thread_id: int = 0
    is_private: bool = False
    framework: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


class DynamicAPIMonitor:
    """Runtime monitor for private API usage"""

    def __init__(self, device_id: Optional[str] = None) -> None:
        self.logger = logging.getLogger(__name__)
        self.device_id = device_id
        self.session = None
        self.script = None
        self.api_calls = []
        self.monitoring = False
        self.callbacks = {}
        self.private_api_patterns = self._load_private_api_patterns()
        self.statistics = defaultdict(int)

    def _load_private_api_patterns(self) -> Dict[str, Any]:
        """Load patterns for identifying private APIs"""
        return {
            # Private frameworks
            "private_frameworks": [
                "SpringBoardServices",
                "MobileInstallation",
                "AppSupport",
                "ChatKit",
                "IMCore",
                "TelephonyUI",
                "MobileContainerManager",
                "FrontBoardServices",
                "BackBoardServices",
                "IOKit",
                "IOSurface",
                "MediaRemote",
                "MobileWiFi",
                "CoreTelephony",
                "Sharing",
            ],
            # Private selectors
            "private_selectors": [
                "_privateMethod",
                "_internal",
                "_.*Private.*",
                "_.*Internal.*",
                ".*_block_invoke.*",
                "_.*\\.cxx_destruct",
                "_initPrivate",
                "_dealloc.*",
            ],
            # Private classes
            "private_classes": [
                "UIStatusBar.*",
                "UIPrivate.*",
                "SBApplication.*",
                "SBIcon.*",
                "LSApplicationWorkspace",
                "LSApplicationProxy",
                "MCProfileConnection",
                "CPDistributedMessagingCenter",
                "FBSScene.*",
                "FBProcess.*",
            ],
            # Runtime manipulation
            "runtime_manipulation": [
                "objc_msgSend",
                "objc_msgSendSuper",
                "method_exchangeImplementations",
                "method_setImplementation",
                "class_addMethod",
                "class_replaceMethod",
                "objc_getAssociatedObject",
                "objc_setAssociatedObject",
            ],
            # Dynamic loading
            "dynamic_loading": [
                "dlopen",
                "dlsym",
                "dlclose",
                "NSClassFromString",
                "NSSelectorFromString",
                "_dyld_.*",
            ],
            # File system access
            "restricted_paths": [
                "/private/var/mobile/Library/",
                "/System/Library/PrivateFrameworks/",
                "/private/var/containers/Bundle/",
                "/var/mobile/Containers/Data/Application/",
                "/Library/MobileSubstrate/",
                "/usr/lib/substrate/",
                "/usr/lib/TweakInject/",
            ],
        }

    def start_monitoring(
        self, bundle_id: str, spawn: bool = True, attach_name: Optional[str] = None
    ) -> bool:
        """
        Start monitoring an iOS application

        Args:
            bundle_id: Bundle identifier of the app
            spawn: Whether to spawn the app or attach to running instance
            attach_name: Process name to attach to if not spawning

        Returns:
            Success status
        """
        try:
            # Connect to device
            if self.device_id:
                device = frida.get_device(self.device_id)
            else:
                device = frida.get_usb_device()

            # Start or attach to process
            if spawn:
                self.logger.info(f"Spawning {bundle_id}")
                pid = device.spawn([bundle_id])
                self.session = device.attach(pid)
                device.resume(pid)
            else:
                process_name = attach_name or bundle_id
                self.logger.info(f"Attaching to {process_name}")
                self.session = device.attach(process_name)

            # Load monitoring script
            script_code = self._generate_monitoring_script()
            self.script = self.session.create_script(script_code)
            self.script.on("message", self._on_message)
            self.script.load()

            self.monitoring = True
            self.logger.info("Monitoring started successfully")

            # Start statistics thread
            self._start_statistics_thread()

            return True

        except Exception as e:
            self.logger.error(f"Failed to start monitoring: {e}")
            return False

    def _generate_monitoring_script(self) -> str:
        """Generate Frida script for monitoring"""
        return (
            """
        const privateAPIPatterns = """
            + json.dumps(self.private_api_patterns)
            + """;
        const monitoredCalls = new Set();
        const callStatistics = {};

        // Hook Objective-C method calls
        function hookObjCMethod(className, methodName, isClassMethod) {
            try {
                const targetClass = ObjC.classes[className];
                if (!targetClass) return;

                const method = isClassMethod ?
                    targetClass['+ ' + methodName] :
                    targetClass['- ' + methodName];

                if (!method) return;

                const key = `${className}::${methodName}`;
                if (monitoredCalls.has(key)) return;
                monitoredCalls.add(key);

                Interceptor.attach(method.implementation, {
                    onEnter: function(args) {
                        const timestamp = Date.now();
                        const threadId = Process.getCurrentThreadId();

                        // Capture arguments
                        const capturedArgs = [];
                        for (let i = 2; i < args.length && i < 10; i++) {
                            try {
                                const arg = new ObjC.Object(args[i]);
                                capturedArgs.push(arg.toString());
                            } catch (e) {
                                capturedArgs.push(args[i].toString());
                            }
                        }

                        // Capture stack trace
                        const stackTrace = Thread.backtrace(this.context, Backtracer.ACCURATE)
                            .map(DebugSymbol.fromAddress);

                        this.callData = {
                            timestamp: timestamp,
                            className: className,
                            methodName: methodName,
                            selector: methodName,
                            arguments: capturedArgs,
                            stackTrace: stackTrace.slice(0, 10).map(s => s.toString()),
                            threadId: threadId,
                            isPrivate: isPrivateAPI(className, methodName)
                        };
                    },
                    onLeave: function(retval) {
                        if (!this.callData) return;

                        try {
                            const ret = new ObjC.Object(retval);
                            this.callData.returnValue = ret.toString();
                        } catch (e) {
                            this.callData.returnValue = retval.toString();
                        }

                        // Send to host
                        send({
                            type: 'api_call',
                            data: this.callData
                        });

                        // Update statistics
                        const key = `${this.callData.className}::${this.callData.methodName}`;
                        callStatistics[key] = (callStatistics[key] || 0) + 1;
                    }
                });

            } catch (e) {
                console.error(`Failed to hook ${className}::${methodName}: ${e}`);
            }
        }

        // Check if API is private
        function isPrivateAPI(className, methodName) {
            // Check private frameworks
            const framework = getFrameworkForClass(className);
            if (framework && privateAPIPatterns.private_frameworks.includes(framework)) {
                return true;
            }

            // Check private classes
            for (const pattern of privateAPIPatterns.private_classes) {
                if (new RegExp(pattern).test(className)) {
                    return true;
                }
            }

            // Check private selectors
            for (const pattern of privateAPIPatterns.private_selectors) {
                if (new RegExp(pattern).test(methodName)) {
                    return true;
                }
            }

            return false;
        }

        // Get framework for class
        function getFrameworkForClass(className) {
            try {
                const clazz = ObjC.classes[className];
                if (!clazz) return null;

                const image = clazz.$moduleName;
                if (image) {
                    const parts = image.split('/');
                    const frameworkPart = parts.find(p => p.endsWith('.framework'));
                    if (frameworkPart) {
                        return frameworkPart.replace('.framework', '');
                    }
                }
            } catch (e) {}
            return null;
        }

        // Hook runtime manipulation functions
        function hookRuntimeFunctions() {
            // Hook objc_msgSend
            const objc_msgSend = Module.findExportByName('libobjc.A.dylib', 'objc_msgSend');
            if (objc_msgSend) {
                Interceptor.attach(objc_msgSend, {
                    onEnter: function(args) {
                        const target = new ObjC.Object(args[0]);
                        const selector = ObjC.selectorAsString(args[1]);

                        if (isPrivateAPI(target.$className, selector)) {
                            send({
                                type: 'runtime_call',
                                data: {
                                    timestamp: Date.now(),
                                    function: 'objc_msgSend',
                                    target: target.$className,
                                    selector: selector,
                                    isPrivate: true
                                }
                            });
                        }
                    }
                });
            }

            // Hook method swizzling
            const method_exchangeImplementations = Module.findExportByName(
                'libobjc.A.dylib',
                'method_exchangeImplementations'
            );
            if (method_exchangeImplementations) {
                Interceptor.attach(method_exchangeImplementations, {
                    onEnter: function(args) {
                        send({
                            type: 'runtime_manipulation',
                            data: {
                                timestamp: Date.now(),
                                function: 'method_exchangeImplementations',
                                description: 'Method swizzling detected'
                            }
                        });
                    }
                });
            }
        }

        // Hook dynamic loading functions
        function hookDynamicLoading() {
            // Hook dlopen
            const dlopen = Module.findExportByName(null, 'dlopen');
            if (dlopen) {
                Interceptor.attach(dlopen, {
                    onEnter: function(args) {
                        const path = args[0].readCString();

                        if (path && path.includes('PrivateFrameworks')) {
                            send({
                                type: 'dynamic_loading',
                                data: {
                                    timestamp: Date.now(),
                                    function: 'dlopen',
                                    path: path,
                                    isPrivate: true
                                }
                            });
                        }
                    }
                });
            }

            // Hook dlsym
            const dlsym = Module.findExportByName(null, 'dlsym');
            if (dlsym) {
                Interceptor.attach(dlsym, {
                    onEnter: function(args) {
                        const symbol = args[1].readCString();

                        // Check if symbol is private API
                        for (const framework in privateAPIPatterns.private_apis) {
                            if (privateAPIPatterns.private_apis[framework].includes(symbol)) {
                                send({
                                    type: 'dynamic_loading',
                                    data: {
                                        timestamp: Date.now(),
                                        function: 'dlsym',
                                        symbol: symbol,
                                        isPrivate: true
                                    }
                                });
                                break;
                            }
                        }
                    }
                });
            }
        }

        // Hook file system access
        function hookFileSystemAccess() {
            // Hook open
            const open = Module.findExportByName(null, 'open');
            if (open) {
                Interceptor.attach(open, {
                    onEnter: function(args) {
                        const path = args[0].readCString();

                        // Check restricted paths
                        for (const restrictedPath of privateAPIPatterns.restricted_paths) {
                            if (path && path.startsWith(restrictedPath)) {
                                send({
                                    type: 'file_access',
                                    data: {
                                        timestamp: Date.now(),
                                        function: 'open',
                                        path: path,
                                        isRestricted: true
                                    }
                                });
                                break;
                            }
                        }
                    }
                });
            }
        }

        // Monitor common private APIs
        function monitorCommonPrivateAPIs() {
            // LSApplicationWorkspace
            hookObjCMethod('LSApplicationWorkspace', 'defaultWorkspace', true);
            hookObjCMethod('LSApplicationWorkspace', 'allInstalledApplications', false);
            hookObjCMethod('LSApplicationWorkspace', 'openApplicationWithBundleID:', false);

            // SpringBoardServices
            hookObjCMethod('SBSApplicationController', 'sharedInstance', true);

            // MobileInstallation
            hookObjCMethod('MobileInstallationProxy', 'lookupInstalledApplications', true);

            // CPDistributedMessagingCenter
            hookObjCMethod('CPDistributedMessagingCenter', 'centerNamed:', true);
            hookObjCMethod('CPDistributedMessagingCenter', 'runServerOnCurrentThread', false);

            // Add more common private APIs
            const commonPrivateAPIs = [
                ['UIApplication', '_keyWindow'],
                ['UIApplication', 'statusBar'],
                ['UIDevice', '_deviceInfoForKey:'],
                ['NSBundle', '_cfBundle'],
                ['NSFileManager', '_URLForDirectory:'],
                ['NSURL', '_cfurl']
            ];

            for (const [className, methodName] of commonPrivateAPIs) {
                hookObjCMethod(className, methodName, false);
            }
        }

        // Start monitoring
        function startMonitoring() {
            console.log('Starting private API monitoring...');

            // Hook runtime functions
            hookRuntimeFunctions();

            // Hook dynamic loading
            hookDynamicLoading();

            // Hook file system access
            hookFileSystemAccess();

            // Monitor common private APIs
            monitorCommonPrivateAPIs();

            // Hook all loaded classes (selective)
            setTimeout(() => {
                ObjC.enumerateLoadedClasses({
                    onMatch: function(className) {
                        // Only hook suspicious classes
                        if (isPrivateAPI(className, '')) {
                            const clazz = ObjC.classes[className];
                            if (clazz) {
                                // Hook instance methods
                                clazz.$ownMethods.forEach(method => {
                                    const methodName = method.substring(2);
                                    if (isPrivateAPI(className, methodName)) {
                                        hookObjCMethod(className, methodName, false);
                                    }
                                });

                                // Hook class methods
                                clazz.$classMethods.forEach(method => {
                                    const methodName = method.substring(2);
                                    if (isPrivateAPI(className, methodName)) {
                                        hookObjCMethod(className, methodName, true);
                                    }
                                });
                            }
                        }
                    },
                    onComplete: function() {
                        console.log('Initial class enumeration complete');
                        send({
                            type: 'monitoring_started',
                            data: {
                                timestamp: Date.now(),
                                monitoredAPIs: monitoredCalls.size
                            }
                        });
                    }
                });
            }, 1000);
        }

        // RPC exports
        rpc.exports = {
            getStatistics: function() {
                return callStatistics;
            },
            getMonitoredAPIs: function() {
                return Array.from(monitoredCalls);
            },
            addAPIToMonitor: function(className, methodName, isClassMethod) {
                hookObjCMethod(className, methodName, isClassMethod);
                return true;
            }
        };

        // Start
        startMonitoring();
        """
        )

    def _on_message(self, message: Dict[str, Any], data: Any) -> None:
        """Handle messages from Frida script"""
        if message["type"] == "send":
            payload = message["payload"]
            msg_type = payload.get("type")
            msg_data = payload.get("data")

            if msg_type == "api_call":
                api_call = APICall(
                    timestamp=msg_data["timestamp"],
                    api_name=f"{msg_data['className']}::{msg_data['methodName']}",
                    class_name=msg_data["className"],
                    selector=msg_data["methodName"],
                    arguments=msg_data.get("arguments", []),
                    return_value=msg_data.get("returnValue"),
                    stack_trace=msg_data.get("stackTrace", []),
                    thread_id=msg_data.get("threadId", 0),
                    is_private=msg_data.get("isPrivate", False),
                )

                self.api_calls.append(api_call)
                self.statistics["total_calls"] += 1

                if api_call.is_private:
                    self.statistics["private_calls"] += 1

                # Trigger callbacks
                self._trigger_callbacks("api_call", api_call)

            elif msg_type == "runtime_call":
                self.statistics["runtime_calls"] += 1
                self._trigger_callbacks("runtime_call", msg_data)

            elif msg_type == "runtime_manipulation":
                self.statistics["runtime_manipulations"] += 1
                self._trigger_callbacks("runtime_manipulation", msg_data)

            elif msg_type == "dynamic_loading":
                self.statistics["dynamic_loading"] += 1
                self._trigger_callbacks("dynamic_loading", msg_data)

            elif msg_type == "file_access":
                self.statistics["file_access"] += 1
                self._trigger_callbacks("file_access", msg_data)

            elif msg_type == "monitoring_started":
                self.logger.info(f"Monitoring started with {msg_data['monitoredAPIs']} APIs")

        elif message["type"] == "error":
            self.logger.error(f"Script error: {message['stack']}")

    def _trigger_callbacks(self, event_type: str, data: Any) -> None:
        """Trigger registered callbacks"""
        if event_type in self.callbacks:
            for callback in self.callbacks[event_type]:
                try:
                    callback(data)
                except Exception as e:
                    self.logger.error(f"Callback error: {e}")

    def register_callback(self, event_type: str, callback: Callable) -> None:
        """Register a callback for specific events"""
        if event_type not in self.callbacks:
            self.callbacks[event_type] = []
        self.callbacks[event_type].append(callback)

    def add_api_to_monitor(
        self, class_name: str, method_name: str, is_class_method: bool = False
    ) -> bool:
        """Add a specific API to monitor"""
        if self.script:
            try:
                self.script.exports.addAPIToMonitor(class_name, method_name, is_class_method)
                return True
            except Exception as e:
                self.logger.error(f"Failed to add API: {e}")
                return False
        return False

    def get_statistics(self) -> Dict[str, Any]:
        """Get monitoring statistics"""
        stats = dict(self.statistics)

        if self.script:
            try:
                script_stats = self.script.exports.getStatistics()
                stats["api_call_counts"] = script_stats
            except Exception as e:
                self.logger.error(f"Failed to get script statistics: {e}")

        stats["monitoring_duration"] = (
            time.time() - self.start_time if hasattr(self, "start_time") else 0
        )
        stats["total_api_calls"] = len(self.api_calls)
        stats["unique_apis"] = len(set(call.api_name for call in self.api_calls))
        stats["private_api_ratio"] = (
            stats["private_calls"] / stats["total_calls"] if stats["total_calls"] > 0 else 0
        )

        return stats

    def get_private_api_calls(self) -> List[APICall]:
        """Get all private API calls detected"""
        return [call for call in self.api_calls if call.is_private]

    def get_api_timeline(self) -> List[Dict[str, Any]]:
        """Get timeline of API calls"""
        timeline = []

        for call in self.api_calls:
            timeline.append(
                {
                    "timestamp": call.timestamp,
                    "api": call.api_name,
                    "is_private": call.is_private,
                    "thread_id": call.thread_id,
                    "arguments": call.arguments,
                    "return_value": call.return_value,
                }
            )

        return sorted(timeline, key=lambda x: x["timestamp"])

    def generate_report(self) -> Dict[str, Any]:
        """Generate comprehensive monitoring report"""
        report = {
            "monitoring_info": {
                "start_time": getattr(self, "start_time", None),
                "duration": time.time() - getattr(self, "start_time", time.time()),
                "device_id": self.device_id,
            },
            "statistics": self.get_statistics(),
            "private_api_summary": self._generate_private_api_summary(),
            "timeline": self.get_api_timeline()[:1000],  # Limit to prevent huge reports
            "risk_assessment": self._assess_risk(),
            "recommendations": self._generate_recommendations(),
        }

        return report

    def _generate_private_api_summary(self) -> Dict[str, Any]:
        """Generate summary of private API usage"""
        private_calls = self.get_private_api_calls()

        # Group by API
        api_groups = defaultdict(list)
        for call in private_calls:
            api_groups[call.api_name].append(call)

        summary = {
            "total_private_calls": len(private_calls),
            "unique_private_apis": len(api_groups),
            "api_usage": {},
        }

        for api_name, calls in api_groups.items():
            summary["api_usage"][api_name] = {
                "count": len(calls),
                "first_seen": min(call.timestamp for call in calls),
                "last_seen": max(call.timestamp for call in calls),
                "unique_arguments": len(set(str(call.arguments) for call in calls)),
            }

        return summary

    def _assess_risk(self) -> Dict[str, Any]:
        """Assess risk based on monitoring results"""
        risk_assessment = {"overall_risk": "low", "risk_factors": [], "score": 0}

        stats = self.get_statistics()

        # Check private API ratio
        if stats["private_api_ratio"] > 0.1:
            risk_assessment["risk_factors"].append("High private API usage ratio")
            risk_assessment["score"] += 30

        # Check runtime manipulation
        if stats["runtime_manipulations"] > 0:
            risk_assessment["risk_factors"].append("Runtime manipulation detected")
            risk_assessment["score"] += 40

        # Check dynamic loading
        if stats["dynamic_loading"] > 10:
            risk_assessment["risk_factors"].append("Frequent dynamic loading")
            risk_assessment["score"] += 20

        # Check specific high-risk APIs
        high_risk_apis = [
            "MobileInstallation",
            "SpringBoardServices",
            "LSApplicationWorkspace",
            "CPDistributedMessagingCenter",
        ]

        for api_call in self.get_private_api_calls():
            if any(risk_api in api_call.api_name for risk_api in high_risk_apis):
                risk_assessment["risk_factors"].append(f"High-risk API usage: {api_call.api_name}")
                risk_assessment["score"] += 25

        # Determine overall risk level
        if risk_assessment["score"] >= 80:
            risk_assessment["overall_risk"] = "critical"
        elif risk_assessment["score"] >= 60:
            risk_assessment["overall_risk"] = "high"
        elif risk_assessment["score"] >= 40:
            risk_assessment["overall_risk"] = "medium"

        return risk_assessment

    def _generate_recommendations(self) -> List[str]:
        """Generate recommendations based on findings"""
        recommendations = []

        stats = self.get_statistics()

        if stats["private_calls"] > 0:
            recommendations.append("Review and replace private API usage with public alternatives")

        if stats["runtime_manipulations"] > 0:
            recommendations.append(
                "Avoid runtime manipulation techniques that may violate App Store guidelines"
            )

        if stats["dynamic_loading"] > 0:
            recommendations.append(
                "Review dynamic loading usage and ensure compliance with Apple policies"
            )

        # Specific API recommendations
        api_summary = self._generate_private_api_summary()
        for api_name in api_summary["api_usage"]:
            if "LSApplicationWorkspace" in api_name:
                recommendations.append(
                    "Replace LSApplicationWorkspace usage with NSBundle or public APIs"
                )
            elif "SpringBoardServices" in api_name:
                recommendations.append(
                    "Remove SpringBoardServices usage - this is strictly private"
                )

        return recommendations

    def _start_statistics_thread(self) -> None:
        """Start background thread for statistics collection"""
        self.start_time = time.time()

        def statistics_worker() -> None:
            while self.monitoring:
                time.sleep(60)  # Update every minute
                stats = self.get_statistics()
                self.logger.info(f"Monitoring stats: {stats}")

        thread = threading.Thread(target=statistics_worker, daemon=True)
        thread.start()

    def stop_monitoring(self) -> None:
        """Stop monitoring"""
        self.monitoring = False

        if self.script:
            self.script.unload()
            self.script = None

        if self.session:
            self.session.detach()
            self.session = None

        self.logger.info("Monitoring stopped")

    def export_results(self, filename: str, format: str = "json") -> None:
        """Export monitoring results to file"""
        report = self.generate_report()

        if format == "json":
            with open(filename, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=2, default=str)
        elif format == "csv":
            import csv

            with open(filename, "w", newline="", encoding="utf-8") as f:
                writer = csv.writer(f)
                writer.writerow(["Timestamp", "API", "Is Private", "Arguments", "Return Value"])

                for call in self.api_calls:
                    writer.writerow(
                        [
                            call.timestamp,
                            call.api_name,
                            call.is_private,
                            str(call.arguments),
                            str(call.return_value),
                        ]
                    )
        else:
            raise ValueError(f"Unsupported format: {format}")


def main() -> None:
    """Main function for testing"""
    import sys

    if len(sys.argv) < 2:
        print("Usage: python dynamic_api_monitor.py <bundle_id>")
        sys.exit(1)

    monitor = DynamicAPIMonitor()

    # Register callbacks
    def on_private_api(api_call: Any) -> None:
        print(f"Private API detected: {api_call.api_name}")

    monitor.register_callback("api_call", on_private_api)

    # Start monitoring
    if monitor.start_monitoring(sys.argv[1]):
        print("Monitoring started. Press Ctrl+C to stop...")

        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            print("\nStopping monitor...")
            monitor.stop_monitoring()

            # Generate report
            report = monitor.generate_report()
            print(
                f"\nMonitoring complete. Detected {report['statistics']['private_calls']} private API calls"
            )

            # Export results
            monitor.export_results("monitoring_results.json")
            print("Results exported to monitoring_results.json")


if __name__ == "__main__":
    main()
