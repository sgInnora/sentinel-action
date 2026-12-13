"""
Objective-C Metadata Parser
==============================

从 Mach-O 二进制的反汇编/头文件输出中提取 Objective-C 运行时元数据。
支持 class-dump/otool 输出解析、ObjC 类/方法/协议/属性提取。

覆盖技能点:
- Mach-O M4:  Objective-C元数据解析 (P0)
- Mach-O M5:  Swift元数据解析 (配合swift_analyzer)
- Mach-O M19: class-dump集成 (P0)
- Mach-O M24: LLM辅助ObjC反编译 (P0)

来源: class-dump, LIEF, MachOView, objection
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class ObjCVisibility(Enum):
    PUBLIC = "public"
    PRIVATE = "private"
    PROTECTED = "protected"


class MethodKind(Enum):
    INSTANCE = "instance"  # - (void)method;
    CLASS_METHOD = "class"  # + (void)method;


class PropertyAttribute(Enum):
    READONLY = "readonly"
    READWRITE = "readwrite"
    STRONG = "strong"
    WEAK = "weak"
    COPY = "copy"
    ASSIGN = "assign"
    ATOMIC = "atomic"
    NONATOMIC = "nonatomic"
    RETAIN = "retain"
    NULLABLE = "nullable"
    NONNULL = "nonnull"


# ---------------------------------------------------------------------------
# Data Classes
# ---------------------------------------------------------------------------


@dataclass
class ObjCProperty:
    """ObjC 属性"""

    name: str
    type_encoding: str
    attributes: List[PropertyAttribute] = field(default_factory=list)
    getter: str = ""
    setter: str = ""
    is_dynamic: bool = False


@dataclass
class ObjCMethod:
    """ObjC 方法"""

    selector: str
    kind: MethodKind
    return_type: str = "id"
    parameter_types: List[str] = field(default_factory=list)
    is_implemented: bool = True
    address: int = 0
    # Security analysis
    is_security_sensitive: bool = False
    security_note: str = ""


@dataclass
class ObjCProtocol:
    """ObjC 协议"""

    name: str
    methods: List[ObjCMethod] = field(default_factory=list)
    optional_methods: List[ObjCMethod] = field(default_factory=list)
    properties: List[ObjCProperty] = field(default_factory=list)


@dataclass
class ObjCCategory:
    """ObjC 类别(Category)"""

    name: str
    base_class: str
    methods: List[ObjCMethod] = field(default_factory=list)
    properties: List[ObjCProperty] = field(default_factory=list)


@dataclass
class ObjCClass:
    """ObjC 类"""

    name: str
    superclass: str = "NSObject"
    protocols: List[str] = field(default_factory=list)
    instance_methods: List[ObjCMethod] = field(default_factory=list)
    class_methods: List[ObjCMethod] = field(default_factory=list)
    properties: List[ObjCProperty] = field(default_factory=list)
    ivars: List[str] = field(default_factory=list)
    categories: List[ObjCCategory] = field(default_factory=list)
    is_swift_bridged: bool = False
    # Security
    has_crypto_methods: bool = False
    has_network_methods: bool = False
    has_jailbreak_detection: bool = False
    security_findings: List[str] = field(default_factory=list)


@dataclass
class ObjCMetadataResult:
    """完整的 ObjC 元数据提取结果"""

    classes: List[ObjCClass] = field(default_factory=list)
    protocols: List[ObjCProtocol] = field(default_factory=list)
    categories: List[ObjCCategory] = field(default_factory=list)
    total_classes: int = 0
    total_methods: int = 0
    total_protocols: int = 0
    total_properties: int = 0
    # Security summary
    crypto_classes: List[str] = field(default_factory=list)
    network_classes: List[str] = field(default_factory=list)
    jailbreak_classes: List[str] = field(default_factory=list)
    security_findings: List[Dict[str, str]] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "total_classes": self.total_classes,
            "total_methods": self.total_methods,
            "total_protocols": self.total_protocols,
            "total_properties": self.total_properties,
            "crypto_classes": self.crypto_classes,
            "network_classes": self.network_classes,
            "jailbreak_classes": self.jailbreak_classes,
            "security_findings_count": len(self.security_findings),
            "classes": [
                {
                    "name": c.name,
                    "superclass": c.superclass,
                    "methods": len(c.instance_methods) + len(c.class_methods),
                    "properties": len(c.properties),
                    "has_crypto": c.has_crypto_methods,
                    "has_network": c.has_network_methods,
                    "has_jailbreak_detection": c.has_jailbreak_detection,
                }
                for c in self.classes
            ],
        }


# ---------------------------------------------------------------------------
# Security Patterns
# ---------------------------------------------------------------------------

# 安全敏感的 selector 模式
SECURITY_SELECTORS: Dict[str, Dict[str, str]] = {
    # Crypto
    "CCCrypt": {"category": "crypto", "note": "CommonCrypto usage"},
    "SecKeyEncrypt": {"category": "crypto", "note": "Security.framework encryption"},
    "SecKeyDecrypt": {"category": "crypto", "note": "Security.framework decryption"},
    "initWithKey:": {"category": "crypto", "note": "Potential key initialization"},
    "encryptData:": {"category": "crypto", "note": "Data encryption"},
    "decryptData:": {"category": "crypto", "note": "Data decryption"},
    "hashData:": {"category": "crypto", "note": "Hashing operation"},
    # Network
    "dataTaskWithURL:": {"category": "network", "note": "NSURLSession data task"},
    "sendSynchronousRequest:": {"category": "network", "note": "Synchronous network (deprecated)"},
    "initWithRequest:": {"category": "network", "note": "URL request initialization"},
    "URLSession:didReceiveChallenge:": {"category": "network", "note": "SSL challenge handler"},
    # Jailbreak detection
    "isJailbroken": {"category": "jailbreak", "note": "Jailbreak check"},
    "checkForJailbreak": {"category": "jailbreak", "note": "Jailbreak detection"},
    "canOpenURL:": {"category": "jailbreak", "note": "Potential Cydia check"},
    "fileExistsAtPath:": {"category": "jailbreak", "note": "Potential jailbreak file check"},
    # Sensitive data
    "UIPasteboard": {"category": "data", "note": "Clipboard access"},
    "kSecAttrAccessible": {"category": "keychain", "note": "Keychain access"},
    "NSUserDefaults": {"category": "data", "note": "UserDefaults (insecure storage)"},
}

# 越狱检测路径
JAILBREAK_PATHS = [
    "/Applications/Cydia.app",
    "/Library/MobileSubstrate",
    "/usr/sbin/sshd",
    "/etc/apt",
    "/bin/bash",
    "/usr/bin/ssh",
    "/var/lib/cydia",
    "/private/var/stash",
]

# ObjC 运行时 selector 正则
SELECTOR_PATTERNS = [
    re.compile(r"@selector\(([^)]+)\)"),
    re.compile(r'NSSelectorFromString\(@"([^"]+)"\)'),
    re.compile(r'sel_registerName\("([^"]+)"\)'),
]


# ---------------------------------------------------------------------------
# ObjC Metadata Parser
# ---------------------------------------------------------------------------


class ObjCMetadataParser:
    """
    Objective-C 运行时元数据解析器。

    解析 class-dump / otool / Hopper / IDA 输出，
    提取类/方法/协议/属性信息并进行安全分析。
    """

    def parse_class_dump(self, header_text: str) -> ObjCMetadataResult:
        """
        解析 class-dump 输出（ObjC 头文件格式）。

        Parameters
        ----------
        header_text : str
            class-dump 或类似工具的输出文本

        Returns
        -------
        ObjCMetadataResult
        """
        result = ObjCMetadataResult()

        # Parse interfaces (classes)
        classes = self._parse_interfaces(header_text)
        result.classes = classes

        # Parse protocols
        protocols = self._parse_protocols(header_text)
        result.protocols = protocols

        # Parse categories
        categories = self._parse_categories(header_text)
        result.categories = categories

        # Security analysis
        self._analyze_security(result)

        # Stats
        result.total_classes = len(classes)
        result.total_protocols = len(protocols)
        result.total_methods = sum(len(c.instance_methods) + len(c.class_methods) for c in classes)
        result.total_properties = sum(len(c.properties) for c in classes)

        return result

    def parse_otool_objc(self, otool_output: str) -> ObjCMetadataResult:
        """
        解析 otool -ov 输出（ObjC 段信息）。

        Parameters
        ----------
        otool_output : str
            otool -ov 的输出

        Returns
        -------
        ObjCMetadataResult
        """
        result = ObjCMetadataResult()
        classes = self._parse_otool_classes(otool_output)
        result.classes = classes
        self._analyze_security(result)
        result.total_classes = len(classes)
        result.total_methods = sum(len(c.instance_methods) + len(c.class_methods) for c in classes)
        return result

    def extract_selectors(self, text: str) -> List[str]:
        """从任意文本中提取 ObjC selector。"""
        selectors: set = set()
        for pattern in SELECTOR_PATTERNS:
            for match in pattern.findall(text):
                selectors.add(match)
        # Also match method-like patterns from strings
        for match in re.findall(r"\b([a-zA-Z_]\w*(?::[a-zA-Z_]\w*)*:)\b", text):
            if len(match) > 3 and ":" in match:
                selectors.add(match)
        return sorted(selectors)

    # -- Internal parsing --

    def _parse_interfaces(self, text: str) -> List[ObjCClass]:
        """解析 @interface 声明。"""
        classes: List[ObjCClass] = []
        # Match @interface ClassName : SuperClass <Protocol1, Protocol2>
        interface_re = re.compile(
            r"@interface\s+(\w+)\s*"
            r"(?::\s*(\w+))?\s*"
            r"(?:<([^>]+)>)?\s*"
            r"(?:\{([^}]*)\})?\s*"
            r"(.*?)"
            r"@end",
            re.DOTALL,
        )

        for match in interface_re.finditer(text):
            name = match.group(1)
            superclass = match.group(2) or "NSObject"
            protocols_str = match.group(3) or ""
            ivars_str = match.group(4) or ""
            body = match.group(5) or ""

            cls = ObjCClass(
                name=name,
                superclass=superclass,
                protocols=[p.strip() for p in protocols_str.split(",") if p.strip()],
                ivars=[
                    v.strip().rstrip(";")
                    for v in ivars_str.strip().splitlines()
                    if v.strip() and not v.strip().startswith("//")
                ],
            )

            # Parse methods
            cls.instance_methods = self._parse_methods(body, MethodKind.INSTANCE)
            cls.class_methods = self._parse_methods(body, MethodKind.CLASS_METHOD)

            # Parse properties
            cls.properties = self._parse_properties(body)

            classes.append(cls)

        return classes

    def _parse_methods(self, body: str, kind: MethodKind) -> List[ObjCMethod]:
        """解析方法声明。"""
        methods: List[ObjCMethod] = []
        prefix = "-" if kind == MethodKind.INSTANCE else "+"
        # Match - (ReturnType)selector:(Type)param ...;
        escaped_prefix = re.escape(prefix)
        method_re = re.compile(
            rf"^\s*{escaped_prefix}\s*" r"\(([^)]*)\)\s*" r"(.+?)\s*;",
            re.MULTILINE,
        )

        for match in method_re.finditer(body):
            return_type = match.group(1).strip()
            selector_part = match.group(2).strip()

            # Extract full selector
            selector = self._build_selector(selector_part)

            # Extract parameter types
            param_types = re.findall(r"\(([^)]+)\)", selector_part)

            method = ObjCMethod(
                selector=selector,
                kind=kind,
                return_type=return_type,
                parameter_types=param_types,
            )

            # Security check
            for sec_sel, sec_info in SECURITY_SELECTORS.items():
                if sec_sel in selector:
                    method.is_security_sensitive = True
                    method.security_note = sec_info["note"]
                    break

            methods.append(method)

        return methods

    @staticmethod
    def _build_selector(selector_part: str) -> str:
        """从方法声明构建完整的 selector 字符串。"""
        # Remove parameter types and names, keep selector components
        # "doSomething:(NSString *)arg1 withValue:(int)arg2" -> "doSomething:withValue:"
        parts = re.findall(r"(\w+)\s*:", selector_part)
        if parts:
            return ":".join(parts) + ":"
        # Simple selector without parameters
        return selector_part.split("(")[0].strip().split()[0]

    @staticmethod
    def _parse_properties(body: str) -> List[ObjCProperty]:
        """解析 @property 声明。"""
        properties: List[ObjCProperty] = []
        prop_re = re.compile(
            r"@property\s*" r"(?:\(([^)]*)\))?\s*" r"(\S+(?:\s*\*)?)\s*" r"(\w+)\s*;",
        )

        for match in prop_re.finditer(body):
            attrs_str = match.group(1) or ""
            type_enc = match.group(2).strip()
            name = match.group(3)

            attrs: List[PropertyAttribute] = []
            for attr_name in attrs_str.split(","):
                attr_name = attr_name.strip().lower()
                try:
                    attrs.append(PropertyAttribute(attr_name))
                except ValueError:
                    pass  # Custom attribute

            properties.append(
                ObjCProperty(
                    name=name,
                    type_encoding=type_enc,
                    attributes=attrs,
                )
            )

        return properties

    def _parse_protocols(self, text: str) -> List[ObjCProtocol]:
        """解析 @protocol 声明。"""
        protocols: List[ObjCProtocol] = []
        proto_re = re.compile(
            r"@protocol\s+(\w+)\s*(?:<[^>]*>)?\s*(.*?)@end",
            re.DOTALL,
        )

        for match in proto_re.finditer(text):
            name = match.group(1)
            body = match.group(2)

            proto = ObjCProtocol(
                name=name,
                methods=self._parse_methods(body, MethodKind.INSTANCE),
            )

            # Parse @optional methods
            optional_match = re.search(r"@optional\s*(.*?)(?:@required|$)", body, re.DOTALL)
            if optional_match:
                proto.optional_methods = self._parse_methods(
                    optional_match.group(1), MethodKind.INSTANCE
                )

            proto.properties = self._parse_properties(body)
            protocols.append(proto)

        return protocols

    def _parse_categories(self, text: str) -> List[ObjCCategory]:
        """解析类别(Category)声明。"""
        categories: List[ObjCCategory] = []
        cat_re = re.compile(
            r"@interface\s+(\w+)\s*\((\w+)\)\s*(.*?)@end",
            re.DOTALL,
        )

        for match in cat_re.finditer(text):
            base_class = match.group(1)
            cat_name = match.group(2)
            body = match.group(3)

            cat = ObjCCategory(
                name=cat_name,
                base_class=base_class,
                methods=self._parse_methods(body, MethodKind.INSTANCE),
                properties=self._parse_properties(body),
            )
            categories.append(cat)

        return categories

    def _parse_otool_classes(self, text: str) -> List[ObjCClass]:
        """从 otool -ov 输出解析类信息。"""
        classes: List[ObjCClass] = []
        # otool outputs class names after "name"
        class_re = re.compile(
            r"(?:Meta )?Class\s*\n\s*isa\s+\S+\s*\n\s*"
            r"superclass\s+(\S+)\s*\n\s*"
            r"name\s+(\S+)",
        )

        for match in class_re.finditer(text):
            superclass = match.group(1)
            name = match.group(2)
            cls = ObjCClass(name=name, superclass=superclass)

            # Extract method names from nearby text
            method_section = text[match.end() : match.end() + 2000]
            for m in re.findall(r"name\s+(\S+:?\S*)", method_section):
                if len(m) > 2 and not m.startswith("0x"):
                    cls.instance_methods.append(ObjCMethod(selector=m, kind=MethodKind.INSTANCE))

            classes.append(cls)

        return classes

    # -- Security analysis --

    def _analyze_security(self, result: ObjCMetadataResult) -> None:
        """对提取的元数据进行安全分析。"""
        for cls in result.classes:
            all_methods = cls.instance_methods + cls.class_methods

            for method in all_methods:
                if not method.is_security_sensitive:
                    continue

                for sec_sel, sec_info in SECURITY_SELECTORS.items():
                    if sec_sel not in method.selector:
                        continue

                    cat = sec_info["category"]
                    if cat == "crypto":
                        cls.has_crypto_methods = True
                        if cls.name not in result.crypto_classes:
                            result.crypto_classes.append(cls.name)
                    elif cat == "network":
                        cls.has_network_methods = True
                        if cls.name not in result.network_classes:
                            result.network_classes.append(cls.name)
                    elif cat == "jailbreak":
                        cls.has_jailbreak_detection = True
                        if cls.name not in result.jailbreak_classes:
                            result.jailbreak_classes.append(cls.name)

                    result.security_findings.append(
                        {
                            "class": cls.name,
                            "method": method.selector,
                            "category": cat,
                            "note": sec_info["note"],
                        }
                    )

            # Check for jailbreak detection patterns in method names
            for method in all_methods:
                sel_lower = method.selector.lower()
                if any(kw in sel_lower for kw in ("jailbreak", "jailbroken", "cydia", "substrate")):
                    cls.has_jailbreak_detection = True
                    if cls.name not in result.jailbreak_classes:
                        result.jailbreak_classes.append(cls.name)

    # -- Stats --

    def get_stats(self) -> Dict[str, Any]:
        return {
            "security_selectors_tracked": len(SECURITY_SELECTORS),
            "jailbreak_paths_tracked": len(JAILBREAK_PATHS),
            "selector_patterns": len(SELECTOR_PATTERNS),
        }
