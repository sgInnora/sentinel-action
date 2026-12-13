"""
Routing Consistency Validator — 路由一致性验证
================================================

借鉴: reverse-skill 路由一致性验证理念
目标: CI测试验证工具路由一致性，确保工具名唯一、路由正确
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum


logger = logging.getLogger(__name__)


class ValidationLevel(StrEnum):
    ERROR = "error"
    WARNING = "warning"
    INFO = "info"


@dataclass
class ValidationIssue:
    level: ValidationLevel
    category: str
    message: str
    tool_name: str = ""
    details: str = ""


@dataclass
class ValidationResult:
    total_tools: int = 0
    unique_names: int = 0
    duplicates: int = 0
    issues: list[ValidationIssue] = field(default_factory=list)
    passed: bool = False
    validated_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())

    @property
    def errors(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.level == ValidationLevel.ERROR]

    @property
    def warnings(self) -> list[ValidationIssue]:
        return [i for i in self.issues if i.level == ValidationLevel.WARNING]

    @property
    def error_count(self) -> int:
        return len(self.errors)

    @property
    def warning_count(self) -> int:
        return len(self.warnings)


class RoutingConsistencyValidator:
    """路由一致性验证器"""

    def validate_tool_names(self, tools: list[dict]) -> ValidationResult:
        """验证工具名唯一性"""
        result = ValidationResult(total_tools=len(tools))
        names: dict[str, list[str]] = {}

        for tool in tools:
            name = tool.get("name", "")
            source = tool.get("source", "unknown")
            if name not in names:
                names[name] = []
            names[name].append(source)

        result.unique_names = len(names)
        result.duplicates = sum(1 for v in names.values() if len(v) > 1)

        for name, sources in names.items():
            if len(sources) > 1:
                result.issues.append(
                    ValidationIssue(
                        level=ValidationLevel.ERROR,
                        category="duplicate_name",
                        message=f"Duplicate tool name: {name} ({len(sources)} sources)",
                        tool_name=name,
                        details=f"Sources: {', '.join(sources)}",
                    )
                )

        result.passed = result.error_count == 0
        return result

    def validate_tool_schemas(self, tools: list[dict]) -> ValidationResult:
        """验证工具schema完整性"""
        result = ValidationResult(total_tools=len(tools))
        required_fields = ["name", "description"]

        for tool in tools:
            name = tool.get("name", "unknown")
            for field_name in required_fields:
                if field_name not in tool or not tool[field_name]:
                    result.issues.append(
                        ValidationIssue(
                            level=ValidationLevel.ERROR,
                            category="missing_field",
                            message=f"Tool {name} missing required field: {field_name}",
                            tool_name=name,
                        )
                    )

            if "args_schema" in tool:
                schema = tool["args_schema"]
                if not isinstance(schema, (dict, str)):
                    result.issues.append(
                        ValidationIssue(
                            level=ValidationLevel.WARNING,
                            category="invalid_schema",
                            message=f"Tool {name} has invalid args_schema type",
                            tool_name=name,
                        )
                    )

        result.unique_names = len({t.get("name", "") for t in tools})
        result.passed = result.error_count == 0
        return result

    def validate_routing_table(self, routes: list[dict]) -> ValidationResult:
        """验证路由表一致性"""
        result = ValidationResult(total_tools=len(routes))
        seen_targets: dict[str, list[str]] = {}

        for route in routes:
            tool_name = route.get("tool", "")
            target = route.get("target", "")
            if tool_name not in seen_targets:
                seen_targets[tool_name] = []
            seen_targets[tool_name].append(target)

        result.unique_names = len(seen_targets)

        for tool_name, targets in seen_targets.items():
            if len(targets) > 1:
                result.issues.append(
                    ValidationIssue(
                        level=ValidationLevel.WARNING,
                        category="multiple_targets",
                        message=f"Tool {tool_name} routes to multiple targets: {targets}",
                        tool_name=tool_name,
                        details=f"Targets: {', '.join(targets)}",
                    )
                )

        result.passed = result.error_count == 0
        return result

    def validate_backend_status(self, tools: list[dict]) -> ValidationResult:
        """验证后端状态标记"""
        result = ValidationResult(total_tools=len(tools))
        valid_statuses = {"real", "simulated", "unavailable", "static", "unknown"}

        for tool in tools:
            name = tool.get("name", "unknown")
            status = tool.get("backend_status", "")
            if not status:
                result.issues.append(
                    ValidationIssue(
                        level=ValidationLevel.WARNING,
                        category="missing_backend_status",
                        message=f"Tool {name} missing backend_status",
                        tool_name=name,
                    )
                )
            elif status not in valid_statuses:
                result.issues.append(
                    ValidationIssue(
                        level=ValidationLevel.ERROR,
                        category="invalid_backend_status",
                        message=f"Tool {name} has invalid backend_status: {status}",
                        tool_name=name,
                    )
                )

        result.unique_names = len({t.get("name", "") for t in tools})
        result.passed = result.error_count == 0
        return result

    def validate_all(self, tools: list[dict]) -> ValidationResult:
        """完整验证"""
        results = [
            self.validate_tool_names(tools),
            self.validate_tool_schemas(tools),
            self.validate_backend_status(tools),
        ]

        combined = ValidationResult(total_tools=len(tools))
        combined.unique_names = len({t.get("name", "") for t in tools})
        combined.duplicates = results[0].duplicates

        for r in results:
            combined.issues.extend(r.issues)

        combined.passed = combined.error_count == 0
        return combined

    def to_dict(self, result: ValidationResult) -> dict:
        return {
            "total_tools": result.total_tools,
            "unique_names": result.unique_names,
            "duplicates": result.duplicates,
            "error_count": result.error_count,
            "warning_count": result.warning_count,
            "passed": result.passed,
            "validated_at": result.validated_at,
            "issues": [
                {
                    "level": i.level.value,
                    "category": i.category,
                    "message": i.message,
                    "tool_name": i.tool_name,
                    "details": i.details,
                }
                for i in result.issues
            ],
        }
