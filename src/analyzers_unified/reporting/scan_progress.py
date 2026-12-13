"""
ScanProgressDisplay — sentinel_full_scan 进度显示模块
=====================================================

用作 sentinel_full_scan 的 progress_callback:
    display = ScanProgressDisplay()
    await sentinel_full_scan(apk_path, progress_callback=display.on_progress)
    display.show_summary(report)

Rich可用时: Progress bar + 实时findings计数
Rich不可用时: 简单print fallback
"""

import threading
from typing import Any, Dict, Optional


try:
    from rich.console import Console
    from rich.progress import (
        BarColumn,
        Progress,
        SpinnerColumn,
        TaskProgressColumn,
        TextColumn,
        TimeElapsedColumn,
    )
    from rich.table import Table

    _RICH_AVAILABLE = True
except ImportError:  # pragma: no cover
    _RICH_AVAILABLE = False


class ScanProgressDisplay:
    """sentinel_full_scan 进度显示器。

    线程安全: findings计数通过Lock保护。
    支持两种模式:
      - Rich模式: Progress bar + 当前工具 + findings实时计数
      - Fallback模式: 简单print
    """

    def __init__(self, force_fallback: bool = False) -> None:
        """初始化进度显示器。

        Args:
            force_fallback: 强制使用fallback模式(测试/CI用)
        """
        self._lock = threading.Lock()
        self._findings: Dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
        }
        self._use_rich = _RICH_AVAILABLE and not force_fallback
        self._progress: Optional[Any] = None
        self._task_id: Optional[Any] = None
        self._console: Optional[Any] = None
        self._total: int = 0

        if self._use_rich:
            self._console = Console(stderr=False)

    # ------------------------------------------------------------------
    # 外部 findings 注入 (可选 — 从FullScanReport实时推送)
    # ------------------------------------------------------------------

    def update_findings(self, critical: int = 0, high: int = 0, medium: int = 0) -> None:
        """外部更新findings计数 (线程安全)。"""
        with self._lock:
            self._findings["critical"] = critical
            self._findings["high"] = high
            self._findings["medium"] = medium

    # ------------------------------------------------------------------
    # progress_callback 接口
    # ------------------------------------------------------------------

    def on_progress(self, executed: int, total: int, tool_name: str) -> None:
        """进度回调函数，签名与 sentinel_full_scan 的 progress_callback 一致。

        Args:
            executed: 已执行工具数
            total: 总工具数
            tool_name: 当前工具名
        """
        if total <= 0:
            return

        with self._lock:
            self._total = total
            crit = self._findings["critical"]
            high = self._findings["high"]
            med = self._findings["medium"]

        if self._use_rich:
            self._rich_update(executed, total, tool_name, crit, high, med)
        else:
            self._fallback_update(executed, total, tool_name)

    def _rich_update(
        self,
        executed: int,
        total: int,
        tool_name: str,
        critical: int,
        high: int,
        medium: int,
    ) -> None:
        """Rich模式更新进度条。"""
        findings_str = (
            f"[red]C:{critical}[/red] [orange1]H:{high}[/orange1] [yellow]M:{medium}[/yellow]"
        )
        desc = f"[cyan]{tool_name}[/cyan] | {findings_str}"

        if self._progress is None:
            self._progress = Progress(
                SpinnerColumn(),
                TextColumn("[bold blue]Scanning[/bold blue]"),
                BarColumn(bar_width=40),
                TaskProgressColumn(),
                TimeElapsedColumn(),
                TextColumn("{task.description}"),
                console=self._console,
                transient=False,
            )
            self._progress.start()
            self._task_id = self._progress.add_task(desc, total=total)
        else:
            self._progress.update(
                self._task_id,
                completed=executed,
                total=total,
                description=desc,
            )

    def _fallback_update(self, executed: int, total: int, tool_name: str) -> None:
        """Fallback模式打印进度。"""
        pct = int(executed / total * 100)
        print(f"[{executed}/{total}] ({pct}%) {tool_name}")

    def stop(self) -> None:
        """停止Rich进度条 (show_summary前自动调用)。"""
        if self._use_rich and self._progress is not None:
            self._progress.stop()
            self._progress = None

    # ------------------------------------------------------------------
    # 摘要显示
    # ------------------------------------------------------------------

    def show_summary(self, report: Any) -> None:
        """显示扫描完成摘要。

        Args:
            report: FullScanReport 实例
        """
        self.stop()

        # 从report提取统计
        executed = getattr(report, "executed", 0)
        total = getattr(report, "total_tools", 0)
        succeeded = getattr(report, "succeeded", 0)
        failed = getattr(report, "failed", 0)
        skipped = getattr(report, "skipped", 0)
        timed_out = getattr(report, "timed_out", 0)
        apk_path = getattr(report, "apk_path", "N/A")
        start_time = getattr(report, "start_time", 0.0)
        end_time = getattr(report, "end_time", 0.0)
        duration = round(end_time - start_time, 1) if end_time > start_time else 0.0
        findings_summary = getattr(report, "findings_summary", {})

        if self._use_rich:
            self._rich_summary(
                apk_path,
                executed,
                total,
                succeeded,
                failed,
                skipped,
                timed_out,
                duration,
                findings_summary,
            )
        else:
            self._fallback_summary(
                apk_path,
                executed,
                total,
                succeeded,
                failed,
                skipped,
                timed_out,
                duration,
                findings_summary,
            )

    def _rich_summary(
        self,
        apk_path: str,
        executed: int,
        total: int,
        succeeded: int,
        failed: int,
        skipped: int,
        timed_out: int,
        duration: float,
        findings_summary: Dict[str, int],
    ) -> None:
        """Rich模式摘要表格。"""
        console = self._console or Console()

        table = Table(title="Scan Complete", show_header=True, header_style="bold magenta")
        table.add_column("Metric", style="bold")
        table.add_column("Value", justify="right")

        table.add_row("APK", apk_path)
        table.add_row("Duration", f"{duration}s")
        table.add_row("Total Tools", str(total))
        table.add_row("Executed", str(executed))
        table.add_row("[green]Succeeded[/green]", f"[green]{succeeded}[/green]")
        table.add_row("[red]Failed[/red]", f"[red]{failed}[/red]")
        table.add_row("Skipped", str(skipped))
        table.add_row("Timed Out", str(timed_out))

        if findings_summary:
            table.add_row("", "")
            for sev in ("critical", "high", "medium", "low", "info"):
                count = findings_summary.get(sev, 0)
                if count:
                    color = {
                        "critical": "red",
                        "high": "orange1",
                        "medium": "yellow",
                        "low": "cyan",
                        "info": "white",
                    }.get(sev, "white")
                    table.add_row(
                        f"[{color}]Findings ({sev.upper()})[/{color}]",
                        f"[{color}]{count}[/{color}]",
                    )

        console.print(table)

    def _fallback_summary(
        self,
        apk_path: str,
        executed: int,
        total: int,
        succeeded: int,
        failed: int,
        skipped: int,
        timed_out: int,
        duration: float,
        findings_summary: Dict[str, int],
    ) -> None:
        """Fallback模式文本摘要。"""
        print("=" * 50)
        print("Scan Complete")
        print("=" * 50)
        print(f"APK       : {apk_path}")
        print(f"Duration  : {duration}s")
        print(f"Tools     : {executed}/{total} executed")
        print(f"Succeeded : {succeeded}")
        print(f"Failed    : {failed}")
        print(f"Skipped   : {skipped}")
        print(f"Timed Out : {timed_out}")
        if findings_summary:
            print("--- Findings ---")
            for sev in ("critical", "high", "medium", "low", "info"):
                count = findings_summary.get(sev, 0)
                if count:
                    print(f"  {sev.upper():10}: {count}")
        print("=" * 50)
