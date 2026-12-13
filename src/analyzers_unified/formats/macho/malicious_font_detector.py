#!/usr/bin/env python3
"""
恶意字体/文档漏洞检测分析器
Innora-Sentinel M78 - 恶意字体和文档格式漏洞检测

功能特性：
- TrueType/OpenType 字体解析异常检测
- 字体表（head/name/glyf/CFF）完整性检查
- 缓冲区溢出触发模式检测
- CVE 已知漏洞签名匹配
- 嵌入式脚本检测（Type1 PostScript）
- 文档格式（PDF/DOCX）嵌入字体风险评估

说明：
- 分析字体文件（.ttf/.otf/.ttc）和包含字体的文档（.pdf/.docx）
- 不依赖外部字体库，基于二进制结构解析
- 支持多种字体表验证和漏洞签名识别
"""

import logging
import struct
import zipfile
from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Set, Tuple

from src.core.logging import get_logger


logger = get_logger(__name__)


class FontType(Enum):
    """字体类型"""

    TRUETYPE = "truetype"  # TrueType 字体（.ttf）
    OPENTYPE = "opentype"  # OpenType 字体（.otf）
    TRUETYPE_COLLECTION = "truetype_collection"  # 字体集合（.ttc）
    TYPE1 = "type1"  # Type1 字体（PostScript）
    PDF_EMBEDDED = "pdf_embedded"  # PDF 嵌入字体
    DOCUMENT_EMBEDDED = "document_embedded"  # 文档嵌入字体
    UNKNOWN = "unknown"  # 未知类型


class VulnerabilitySeverity(Enum):
    """漏洞严重程度"""

    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class FontTable:
    """字体表信息"""

    table_name: str  # 表名（如 "head"）
    offset: int  # 表偏移
    length: int  # 表长度
    checksum: Optional[int] = None  # 表校验和
    is_valid: bool = True  # 是否有效
    issues: List[str] = field(default_factory=list)  # 发现的问题

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "table_name": self.table_name,
            "offset": self.offset,
            "length": self.length,
            "checksum": self.checksum,
            "is_valid": self.is_valid,
            "issues": self.issues,
        }


@dataclass
class FontVulnerability:
    """检测到的字体漏洞"""

    vulnerability_name: str  # 漏洞名称
    cve_id: Optional[str] = None  # CVE ID（如 "CVE-2017-7908"）
    severity: VulnerabilitySeverity = VulnerabilitySeverity.MEDIUM
    description: str = ""  # 描述
    affected_software: List[str] = field(default_factory=list)  # 受影响的软件
    detection_method: str = ""  # 检测方法

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "vulnerability_name": self.vulnerability_name,
            "cve_id": self.cve_id,
            "severity": self.severity.value,
            "description": self.description,
            "affected_software": self.affected_software,
            "detection_method": self.detection_method,
        }


@dataclass
class BufferOverflowPattern:
    """缓冲区溢出风险"""

    pattern_type: str  # 模式类型
    risk_level: str  # 风险等级
    description: str  # 描述
    location: str  # 位置（表名或坐标）
    suspicious_value: Optional[int] = None  # 可疑数值

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "pattern_type": self.pattern_type,
            "risk_level": self.risk_level,
            "description": self.description,
            "location": self.location,
            "suspicious_value": self.suspicious_value,
        }


@dataclass
class FontAnalysisResult:
    """字体分析结果"""

    file_type: FontType  # 文件类型
    font_name: str = ""  # 字体名称
    font_version: str = ""  # 字体版本
    is_valid_font: bool = False  # 是否为有效字体
    tables: List[FontTable] = field(default_factory=list)  # 字体表
    vulnerabilities: List[FontVulnerability] = field(default_factory=list)
    buffer_overflow_risks: List[BufferOverflowPattern] = field(default_factory=list)
    has_embedded_scripts: bool = False  # 是否包含嵌入脚本
    embedded_script_type: str = ""  # 嵌入脚本类型
    integrity_check_passed: bool = False  # 完整性检查是否通过
    issues: List[str] = field(default_factory=list)  # 发现的问题列表
    risk_score: float = 0.0  # 综合风险评分 (0-100)
    summary: str = ""  # 分析摘要
    metadata: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        """转换为字典"""
        return {
            "file_type": self.file_type.value,
            "font_name": self.font_name,
            "font_version": self.font_version,
            "is_valid_font": self.is_valid_font,
            "tables": [t.to_dict() for t in self.tables],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
            "buffer_overflow_risks": [r.to_dict() for r in self.buffer_overflow_risks],
            "has_embedded_scripts": self.has_embedded_scripts,
            "embedded_script_type": self.embedded_script_type,
            "integrity_check_passed": self.integrity_check_passed,
            "issues": self.issues,
            "risk_score": self.risk_score,
            "summary": self.summary,
            "metadata": self.metadata,
        }


# CVE 漏洞签名库
CVE_SIGNATURES = {
    "CVE-2017-7908": FontVulnerability(
        vulnerability_name="CoreGraphics malicious font crash",
        cve_id="CVE-2017-7908",
        severity=VulnerabilitySeverity.HIGH,
        description="Malformed TrueType font can cause crash",
        affected_software=["macOS", "iOS", "tvOS"],
        detection_method="glyf table anomaly",
    ),
    "CVE-2016-4631": FontVulnerability(
        vulnerability_name="CoreText memory corruption",
        cve_id="CVE-2016-4631",
        severity=VulnerabilitySeverity.CRITICAL,
        description="Malicious font handling leading to memory corruption",
        affected_software=["macOS", "iOS"],
        detection_method="name table overflow",
    ),
    "CVE-2018-4218": FontVulnerability(
        vulnerability_name="FontParser integer overflow",
        cve_id="CVE-2018-4218",
        severity=VulnerabilitySeverity.CRITICAL,
        description="Integer overflow in font parsing",
        affected_software=["macOS"],
        detection_method="head table anomaly",
    ),
}


class MaliciousFontDetector:
    """恶意字体检测分析器"""

    # OpenType/TrueType 常见表
    STANDARD_TABLES = {
        "required": ["cmap", "head", "hhea", "hmtx", "maxp", "name", "OS/2", "post"],
        "glyph": ["glyf", "loca", "prep", "fpgm", "cvt"],
        "cff": ["CFF ", "HVAR", "VVAR"],
        "advanced": ["GSUB", "GPOS", "BASE", "MATH"],
    }

    # 危险的 Type1 PostScript 关键字
    DANGEROUS_POSTSCRIPT_KEYWORDS = {
        "exec",
        "executeonly",
        "eexec",
        "systemdict",
        "userdict",
        "currentfile",
        "cvx",
    }

    def __init__(self) -> None:
        """初始化分析器"""
        self.logger = logger

    def analyze(self, data: bytes) -> FontAnalysisResult:
        """
        分析字体或包含字体的文档

        Args:
            data: 字体文件或文档文件内容

        Returns:
            FontAnalysisResult: 分析结果
        """
        result = FontAnalysisResult(file_type=self._detect_file_type(data))

        try:
            if result.file_type == FontType.PDF_EMBEDDED:
                self._analyze_pdf_fonts(data, result)
            elif result.file_type in [
                FontType.TRUETYPE,
                FontType.OPENTYPE,
                FontType.TRUETYPE_COLLECTION,
            ]:
                self._analyze_font_file(data, result)
            elif result.file_type == FontType.TYPE1:
                self._analyze_type1_font(data, result)
            elif result.file_type == FontType.DOCUMENT_EMBEDDED:
                self._analyze_document_fonts(data, result)

            # 计算风险评分和生成摘要
            result.risk_score = self._calculate_risk_score(result)
            result.summary = self._generate_summary(result)

        except Exception as e:
            self.logger.warning(f"Error analyzing font: {e}")
            result.issues.append(f"Analysis error: {e!s}")
            result.summary = f"Font analysis failed: {e!s}"

        return result

    def get_summary(self, result: FontAnalysisResult) -> str:
        """获取分析摘要"""
        return result.summary

    def _detect_file_type(self, data: bytes) -> FontType:
        """检测文件类型"""
        if len(data) < 4:
            return FontType.UNKNOWN

        # 检查 TrueType/OpenType 签名
        if data[:4] in [b"\x00\x01\x00\x00", b"true", b"OTTO"]:
            # 区分 OpenType CFF 和 TrueType
            if b"CFF " in data:
                return FontType.OPENTYPE
            return FontType.TRUETYPE

        # 检查 TrueType 集合
        if data[:4] == b"ttcf":
            return FontType.TRUETYPE_COLLECTION

        # 检查 Type1 PostScript
        if data[:2] == b"%!" or b"eexec" in data[:100]:
            return FontType.TYPE1

        # 检查 PDF
        if data[:4] == b"%PDF":
            return FontType.PDF_EMBEDDED

        # 检查 Office 文档
        if data[:4] == b"PK\x03\x04":  # ZIP 格式
            try:
                with zipfile.ZipFile(data) as zf:
                    if any(name.endswith(".docx") for name in zf.namelist()):
                        return FontType.DOCUMENT_EMBEDDED
            except Exception:
                pass

        return FontType.UNKNOWN

    def _analyze_font_file(self, data: bytes, result: FontAnalysisResult) -> None:
        """分析 TrueType/OpenType 字体"""
        if len(data) < 12:
            result.issues.append("File too small to be valid font")
            return

        result.is_valid_font = True

        # 解析字体头
        try:
            # 读取版本和表数
            version = struct.unpack(">I", data[0:4])[0]
            num_tables = struct.unpack(">H", data[4:6])[0]
            result.metadata["num_tables"] = num_tables

            # 解析所有表的目录
            table_dir_offset = 12
            result.tables = self._parse_table_directory(data, num_tables, table_dir_offset)

            # 验证关键表
            self._verify_critical_tables(result)

            # 检测缓冲区溢出模式
            result.buffer_overflow_risks = self._detect_buffer_overflow_patterns(data, result)

            # 检查已知漏洞
            result.vulnerabilities = self._check_cve_signatures(data, result)

            # 检测嵌入脚本
            self._detect_embedded_scripts(data, result)

            # 完整性检查
            result.integrity_check_passed = self._verify_font_integrity(data, result)

        except Exception as e:
            result.issues.append(f"Font parsing error: {e!s}")
            result.is_valid_font = False

    def _parse_table_directory(self, data: bytes, num_tables: int, offset: int) -> List[FontTable]:
        """解析字体表目录"""
        tables = []
        for i in range(num_tables):
            entry_offset = offset + i * 16
            if entry_offset + 16 > len(data):
                break

            table_tag = data[entry_offset : entry_offset + 4].decode("ascii", errors="ignore")
            checksum = struct.unpack(">I", data[entry_offset + 4 : entry_offset + 8])[0]
            table_offset = struct.unpack(">I", data[entry_offset + 8 : entry_offset + 12])[0]
            table_length = struct.unpack(">I", data[entry_offset + 12 : entry_offset + 16])[0]

            # 基本验证
            is_valid = table_offset + table_length <= len(data)

            table = FontTable(
                table_name=table_tag,
                offset=table_offset,
                length=table_length,
                checksum=checksum,
                is_valid=is_valid,
            )

            if not is_valid:
                table.issues.append("Invalid table offset or length")

            tables.append(table)

        return tables

    def _verify_critical_tables(self, result: FontAnalysisResult) -> None:
        """验证关键表的完整性"""
        table_names = {t.table_name for t in result.tables}

        # 检查必需的表
        required = self.STANDARD_TABLES["required"]
        for required_table in required:
            if required_table not in table_names:
                result.issues.append(f"Missing required table: {required_table}")

        # 检查 head 表有效性
        for table in result.tables:
            if table.table_name == "head" and table.length < 54:
                result.issues.append("head table too small")
                table.is_valid = False

            # 检查 name 表大小异常
            if table.table_name == "name" and table.length > 100000:
                result.issues.append("name table suspiciously large (potential overflow)")
                table.issues.append("Possible buffer overflow attempt")

    def _detect_buffer_overflow_patterns(
        self, data: bytes, result: FontAnalysisResult
    ) -> List[BufferOverflowPattern]:
        """检测缓冲区溢出风险模式"""
        patterns = []

        # 检查异常长的 name 表
        for table in result.tables:
            if table.table_name == "name" and table.length > 50000:
                patterns.append(
                    BufferOverflowPattern(
                        pattern_type="name_table_overflow",
                        risk_level="high",
                        description="Name table exceeds safe size",
                        location="name",
                        suspicious_value=table.length,
                    )
                )

            # 检查 glyf 表异常
            if table.table_name == "glyf" and table.length == 0:
                patterns.append(
                    BufferOverflowPattern(
                        pattern_type="glyf_table_anomaly",
                        risk_level="medium",
                        description="Empty glyf table detected",
                        location="glyf",
                    )
                )

            # 检查表长度是否超过文件大小
            if table.offset + table.length > len(data):
                patterns.append(
                    BufferOverflowPattern(
                        pattern_type="table_size_overflow",
                        risk_level="high",
                        description="Table extends beyond file size",
                        location=table.table_name,
                        suspicious_value=table.offset + table.length,
                    )
                )

        return patterns

    def _check_cve_signatures(
        self, data: bytes, result: FontAnalysisResult
    ) -> List[FontVulnerability]:
        """检查已知 CVE 漏洞签名"""
        vulnerabilities = []

        # CVE-2016-4631: name 表异常
        for table in result.tables:
            if table.table_name == "name" and table.length > 20000:
                vulnerabilities.append(CVE_SIGNATURES.get("CVE-2016-4631"))
                break

        # CVE-2017-7908: glyf 表异常
        if any(t.table_name == "glyf" and t.length > 100000 for t in result.tables):
            vulnerabilities.append(CVE_SIGNATURES.get("CVE-2017-7908"))

        # CVE-2018-4218: head 表异常
        for table in result.tables:
            if table.table_name == "head" and table.length < 54:
                vulnerabilities.append(CVE_SIGNATURES.get("CVE-2018-4218"))
                break

        return [v for v in vulnerabilities if v is not None]

    def _detect_embedded_scripts(self, data: bytes, result: FontAnalysisResult) -> None:
        """检测嵌入脚本"""
        # 检查 CFF 表中的脚本
        for table in result.tables:
            if table.table_name == "CFF " and table.offset < len(data):
                cff_data = data[table.offset : table.offset + min(table.length, 1000)]
                if b"FontMatrix" in cff_data or b"ROS" in cff_data:
                    result.has_embedded_scripts = True
                    result.embedded_script_type = "CFF PostScript"

    def _verify_font_integrity(self, data: bytes, result: FontAnalysisResult) -> bool:
        """验证字体整体完整性"""
        if not result.tables:
            return False

        # 检查是否有致命问题
        fatal_issues = [
            issue
            for table in result.tables
            for issue in table.issues
            if "overflow" in issue.lower() or "invalid" in issue.lower()
        ]

        if fatal_issues:
            return False

        # 检查是否有所有必需表
        table_names = {t.table_name for t in result.tables}
        required = self.STANDARD_TABLES["required"]
        return all(t in table_names for t in required)

    def _analyze_type1_font(self, data: bytes, result: FontAnalysisResult) -> None:
        """分析 Type1 PostScript 字体"""
        result.file_type = FontType.TYPE1
        result.is_valid_font = True

        text_data = data.decode("ascii", errors="ignore").lower()

        # 检查危险的 PostScript 关键字
        for keyword in self.DANGEROUS_POSTSCRIPT_KEYWORDS:
            if keyword.lower() in text_data:
                result.issues.append(f"Dangerous PostScript keyword: {keyword}")
                result.has_embedded_scripts = True
                result.embedded_script_type = "Type1 PostScript"

        # 检查 eexec 标记（可执行区域）
        if "eexec" in text_data:
            result.has_embedded_scripts = True
            result.issues.append("Encrypted executable PostScript section detected")

    def _analyze_pdf_fonts(self, data: bytes, result: FontAnalysisResult) -> None:
        """分析 PDF 文件中的字体"""
        result.file_type = FontType.PDF_EMBEDDED
        result.is_valid_font = True

        # 简化检查：查找嵌入字体的标记
        if b"/Type /Font" in data or b"/Subtype /Type1" in data:
            result.issues.append("Embedded fonts detected in PDF")

        # 检查危险的 PDF 特性
        if b"/EmbeddedFile" in data:
            result.issues.append("Embedded files in PDF font")

        if b"/OpenAction" in data or b"/AA" in data:
            result.issues.append("Automatic actions in PDF")

    def _analyze_document_fonts(self, data: bytes, result: FontAnalysisResult) -> None:
        """分析 Office 文档中的字体"""
        result.file_type = FontType.DOCUMENT_EMBEDDED
        result.is_valid_font = True

        try:
            with zipfile.ZipFile(data) as zf:
                # 检查 fonts 目录
                font_files = [n for n in zf.namelist() if "font" in n.lower()]
                if font_files:
                    result.issues.append(f"Found {len(font_files)} embedded fonts")

                # 检查是否包含宏或脚本
                content_types = zf.read("_rels/.rels").decode("utf-8", errors="ignore")
                if "VBA" in content_types or "macro" in content_types.lower():
                    result.issues.append("Document contains macros")
        except Exception as e:
            result.issues.append(f"Error reading document: {e!s}")

    def _calculate_risk_score(self, result: FontAnalysisResult) -> float:
        """计算综合风险评分"""
        score = 0.0

        # 漏洞加分
        for vuln in result.vulnerabilities:
            if vuln.severity == VulnerabilitySeverity.CRITICAL:
                score += 30.0
            elif vuln.severity == VulnerabilitySeverity.HIGH:
                score += 20.0
            elif vuln.severity == VulnerabilitySeverity.MEDIUM:
                score += 10.0
            else:
                score += 5.0

        # 缓冲区溢出加分
        for risk in result.buffer_overflow_risks:
            if risk.risk_level == "high":
                score += 15.0
            else:
                score += 10.0

        # 嵌入脚本加分
        if result.has_embedded_scripts:
            score += 20.0

        # 完整性检查失败加分
        if not result.integrity_check_passed:
            score += 15.0

        # 其他问题加分
        score += len(result.issues) * 5.0

        return min(score, 100.0)

    def _generate_summary(self, result: FontAnalysisResult) -> str:
        """生成分析摘要"""
        findings = []

        if not result.is_valid_font:
            findings.append("Invalid font structure")

        if result.vulnerabilities:
            cves = [v.cve_id for v in result.vulnerabilities if v.cve_id]
            if cves:
                findings.append(f"Known vulnerabilities: {', '.join(cves)}")

        if result.buffer_overflow_risks:
            findings.append(
                f"{len(result.buffer_overflow_risks)} buffer overflow patterns detected"
            )

        if result.has_embedded_scripts:
            findings.append(f"Embedded scripts detected: {result.embedded_script_type}")

        if not result.integrity_check_passed:
            findings.append("Font integrity check failed")

        if result.issues:
            findings.append(f"{len(result.issues)} anomalies detected")

        if not findings:
            return "Font appears clean"

        return "; ".join(findings)
