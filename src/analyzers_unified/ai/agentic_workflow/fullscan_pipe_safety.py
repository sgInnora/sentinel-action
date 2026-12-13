"""管道安全（只读管道身份/FD 泄漏/孤儿子进程回收）（safety 层） — 从 full_scan.py 拆分（T6 续，Cycle 9）。

原文件: full_scan.py（3232 行）→ 拆分为 6 个 ≤1500 行子模块（分层 import，无循环依赖）。
行为等价: 拆分只做代码移动，不改任何逻辑。
"""

from __future__ import annotations

from src.analyzers_unified.ai.agentic_workflow.fullscan_tool_classify import (  # noqa: F401
    _REAPER_TLS,
    PipeIdentity,
)


"""
Deterministic Full-Scan Engine — 确定性全量工具扫描引擎
========================================================

解决问题: LLM驱动的ReAct循环只能使用~29个工具(656工具schema淹没LLM注意力)
方案: 确定性执行所有适用工具, 不依赖LLM选择

工具参数分布 (从args_schema分析):
- 328 tools: 只需 apk_path
- 104 tools: 无必填参数
- 14 tools: 需要 workspace_path
- 26 tools: 需要 binary_path
- 52 tools: 需要其他参数 (file_path, ipa_path, etc.)

执行阶段:
- Stage 0 (Bootstrap): init_workspace, generate_apk_profile, verify_apk_signature
- Stage 1 (Decompile): decompile_apk, detect_packer
- Stage 2 (Mass Scan): 所有 apk_path-only + no-required-params 工具 (并行)
- Stage 3 (Workspace): workspace_path 依赖工具
- Stage 4 (Binary): binary_path 工具 (用APK内的.so)
- Stage 5 (Reporting): generate_report, generate_executive_summary
"""

import asyncio
import json
import logging
import os
import resource
import threading
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from src.utils.safe_extract import safe_extract_member


logger = logging.getLogger(__name__)

# ============================================================
# 配置常量
# ============================================================

# 并发控制
# NOTE: ThreadPoolExecutor线程不可被asyncio.wait_for真正取消
# 所以并发数不宜过高, 否则长时间运行的线程会饱和CPU
# 2026-11-01 (C2-T5+R2 裁决): 默认 4→8 — 大样本基准 (39MB APK) 实测 -69.4%
# (4并发 median 4535s vs 8并发 1388s, TARGET_MET); 小样本 -2.6% 是串行段占比假象。
# RSS 不随并发恶化 (4/8 并发峰值相同 11530MB)。
# 回滚 = 改回 env var 旧值重启 (stage 边界执行, 非中途)。
MAX_CONCURRENT_TOOLS = int(
    os.environ.get("SENTINEL_MAX_CONCURRENT_TOOLS", "8")
)  # 同时执行的最大工具数
TOOL_TIMEOUT = 60  # 单工具超时(秒)
BATCH_SIZE = 16  # 每批并行工具数(信号量控制实际并发)
# 阶段总超时 (秒) - 防止整个阶段卡死
STAGE_TOTAL_TIMEOUT = 1800  # 30分钟, 超过则中止当前阶段剩余工具
# 单工具强制终止超时 (秒) - 超时后标记failed并继续
FORCE_KILL_TIMEOUT = 120
# Stage 4 二进制阶段最多扫描的 .so 数 (解除单 .so 限制; 上限防 N×工具运行成本失控)
MAX_BINARY_TARGETS = 3

# 重工具列表 — 基于Alipay 220MB APK全量扫描实测数据 (2026-03-18)
# 这些工具需要更长超时, 因为处理大APK时CPU密集
HEAVY_TOOLS: Dict[str, float] = {
    "jadx_decompile_source": 600,  # 反编译(406s@220MB)
    "r2_binary_info_json": 400,  # radare2分析(245s@220MB)
    "r2_native_deep_analyze": 300,  # radare2深度(180s@220MB)
    "esil_explore_paths": 200,  # ESIL符号执行(100s@220MB)
    "analyze_cryptoscope": 120,  # 加密分析(57s@220MB, +6GB RAM)
    "decompile_apk": 600,  # APK反编译(可能很慢)
    # 2026-11-01 (C2-T5 2LLM 核验后补充): 大样本基准实测 120s 截断的工具
    # (F4 证据: 72 次超时, findings 非确定性根因 — 慢 run 384 vs 快 run 815)
    "analyze_native_libs": 300,  # 原生库分析(5次超时@39MB样本)
    "scan_single_apk_batch": 300,  # APK批量扫描(4次超时)
    "angr_vsa_run": 400,  # angr VSA(2次超时)
    "angr_vfg_analyze": 400,  # angr VFG(2次超时)
    "vuln_yara_generate": 240,  # YARA规则生成
    "verify_cert_pinning": 240,  # 证书锁定验证
    "trace_dynamic_dex_loading": 240,  # 动态DEX加载追踪
    "test_ssl_bypass": 240,  # SSL绕过测试
    "symbolic_rule_refine": 300,  # 符号规则精化
    "symbolic_detect_use_after_free": 300,  # UAF符号检测
    "crypto_protocol_hunter": 240,  # 加密协议狩猎
    # 2026-11-28 (cycle 21 F6): scenario ELF 全链路实测 (certus-runtime 51MB
    # aarch64, /tmp/cycle20_elf_scan) 16 工具 60s 超时。init_binary_workspace
    # 实际 275.8s 完成 (+841MB) — 60s 截断丢弃了已完成 90% 的工作。
    # 大 ELF 下 angr/symbolic/反汇编系工具按实测耗时分级:
    "init_binary_workspace": 300,  # 二进制工作区初始化(275.8s@51MB ELF)
    "analyze_elf_security": 240,  # ELF 安全分析
    "analyze_pe_threats": 240,  # PE 威胁分析(跨格式复用路径)
    "analyze_business_logic": 240,  # 业务逻辑分析
    "detect_binary_threats": 240,  # 二进制威胁检测
    "chunked_disassemble": 300,  # 分块反汇编(51MB 全量)
    "emulate_binary": 300,  # 二进制仿真
    "angr_backward_slice": 240,  # angr 反向切片
    "angr_ddg_build": 240,  # angr DDG 构建
    "angr_optimized_analyze": 240,  # angr 优化分析
    "angr_resolve_indirect_calls": 240,  # angr 间接调用解析
    "execute_symbolic_analysis": 240,  # 符号执行
    "symbolic_detect_buffer_overflow": 240,  # 符号缓冲区溢出检测
    "symbolic_detect_format_string": 240,  # 符号格式串检测
    "symbolic_detect_integer_overflow": 240,  # 符号整数溢出检测
    "symbolic_detect_null_pointer": 240,  # 符号空指针检测
}

# 内存告警阈值
MEMORY_WARNING_MB = 4096  # 单工具内存超过4GB时告警

# Bootstrap工具 (Stage 0, 串行执行, 产出上下文)
BOOTSTRAP_TOOLS = [
    "init_workspace",
    "generate_apk_profile",
    "verify_apk_signature",
]

# Decompile工具 (Stage 1, 串行执行, 产出上下文)
DECOMPILE_TOOLS = [
    "decompile_apk",
    "detect_packer",
    "classify_obfuscation_level",
    "enumerate_protections",
]

# 报告工具 (Stage 5, 串行执行, 需要前面所有结果)
REPORTING_TOOLS = [
    "fuse_findings",
    "synthesize_attack_paths",
    "cross_validate_findings",
    "generate_report",
    "generate_executive_summary",
    "generate_pentest_report",
    "generate_sarif_report",
    "generate_forensic_report",
    "persist_to_knowledge_graph",
    # value-chain 修复: 以下 2 工具自采集 ArtifactRegistry (audit_masvs_full: find_all();
    # generate_narrative_report: find('fuse_findings')), 此前误分类到 Stage 2 mass_scan → 在
    # 空 registry 上跑产空报告 (MASVS 8-类合规评分/narrative kill-chain 全空)。移 Stage 5 后读
    # 完整分析数据。(generate_templated_report 靠 findings 参数, 无 context 注入, 不移=避免假修复)
    "audit_masvs_full",
    "generate_narrative_report",
]

# 生产者映射: 工具名 → {输出键: 上下文键}
# 基于实际工具返回值分析 (tools_core_apk.py)
PRODUCER_MAP: Dict[str, Dict[str, str]] = {
    "init_workspace": {
        "workspace_path": "workspace_path",
        "package_name": "package_name",
    },
    "generate_apk_profile": {
        "package_name": "package_name",
        "target_sdk": "target_sdk",
        "min_sdk": "min_sdk",
    },
    "decompile_apk": {
        "output_dir": "decompiled_path",
        "manifest_path": "manifest_path",
        "dex_dir": "dex_path",
    },
    "detect_packer": {
        "packer_name": "packer_name",
        "is_packed": "is_packed",
    },
}


def _get_readonly_pipe_identities() -> Set[PipeIdentity]:
    """枚举当前进程所有已打开的只读匿名管道唯一身份 (fd, st_dev, st_ino) (fd >= 3, <0.1ms)。

    关键防御 (防 opendir 幻影 FD 与并发 FD 编号重用):
    - ``os.listdir("/dev/fd")`` 底层 ``opendir`` 会临时占用最小空闲 FD (如 fd=3) 并在返回前关闭;
      逐个调用 ``os.fstat(fd)`` 时该幻影 FD 必然抛 ``EBADF`` 被剔除, 绝不会遮蔽后续单管道 Popen!
    - 同时绑定 ``(fd, st_dev, st_ino)`` 内核身份而非裸 ``int`` FD 号, 即使旧 FD 关闭后编号被新管道复用,
      因 ``st_ino`` (macOS 内核 pipe 混淆指针 / Linux pipefs inode) 变化仍能 100% 识别为新增管道。
    """
    import fcntl
    import stat

    identities: Set[PipeIdentity] = set()
    entries: List[str] = []
    for fd_dir in ("/dev/fd", "/proc/self/fd"):
        try:
            entries = os.listdir(fd_dir)
            break
        except OSError:
            continue

    for entry in entries:
        if not entry.isdigit():
            continue
        fd = int(entry)
        if fd < 3:
            continue
        try:
            st = os.fstat(fd)
            if not stat.S_ISFIFO(st.st_mode):
                continue
            flags = fcntl.fcntl(fd, fcntl.F_GETFL)
            if (flags & os.O_ACCMODE) == os.O_RDONLY:
                identities.add((fd, int(st.st_dev), int(st.st_ino)))
        except OSError:
            continue
    return identities


def _get_new_readonly_pipe_fds(before_pipes: Set[PipeIdentity]) -> List[int]:
    """返回基线之后新出现且当前仍处于打开状态的只读匿名管道 FD 列表 (升序去重)。"""
    current_pipes = _get_readonly_pipe_identities()
    return sorted({fd for (fd, _dev, _ino) in (current_pipes - before_pipes)})


def _find_adopted_pipe_holders(before_pipes: Set[PipeIdentity]) -> Set[int]:
    """精准定位已被 init/launchd 收养 (PPID=1) 且正持有本进程新增只读管道写端的孤儿孙进程。

    SECURITY INVARIANT (血泪红线, 严禁违反):
    - 在 macOS 上, 当前用户所有 LaunchAgents 与桌面 GUI 应用 (dsh / UURemote / Finder /
      WindowManager / Redis / PostgreSQL 等 ~370+ 进程) 的 PPID 全部为 1!
    - 严禁按 ``PPID == 1`` 或 ``adopted_pid not in before_pids`` 做无管道归属证明的盲扫强杀!
    - 本函数仅在满足以下全部条件 (数学级双向归属证明) 时返回目标 PID:
      1. 必须存在有效的 ``before_pipes`` 基线, 且本进程在基线后新增了未关闭的 ``O_RDONLY`` 管道 FD (>=3);
      2. 目标进程 ``PPID == 1`` 且 ``pid > 1`` 且 ``pid != os.getpid()``;
      3. 目标进程打开的 PIPE 与本进程上述新增只读管道形成精确双向端点配对:
         - macOS/BSD: ``lsof -bw -nP`` 的 ``(their_dev, their_peer) == (my_peer, my_dev)``;
         - Linux: ``/proc/<pid>/fd`` 指向同一 ``pipe:[inode]`` 且 ``fdinfo`` 为写端 ``O_WRONLY``/``O_RDWR``。
    """
    import subprocess as _sp

    if os.name != "posix":
        return set()

    new_read_fds = _get_new_readonly_pipe_fds(before_pipes)
    if not new_read_fds:
        return set()

    my_pid = os.getpid()
    my_uid = os.getuid()
    holders: Set[int] = set()

    # Linux 快路径: /proc 精确匹配 pipe:[inode] + PPID==1 + 写端 (O_WRONLY/O_RDWR)
    if os.path.isdir("/proc/self/fd"):
        target_inodes: Set[str] = set()
        for fd in new_read_fds:
            try:
                link = os.readlink(f"/proc/self/fd/{fd}")
                if link.startswith("pipe:["):
                    target_inodes.add(link)
            except OSError:
                continue
        if not target_inodes:
            return holders
        try:
            proc_entries = os.listdir("/proc")
        except OSError:
            return holders

        for entry in proc_entries:
            if not entry.isdigit():
                continue
            pid = int(entry)
            if pid <= 1 or pid == my_pid:
                continue
            try:
                if os.stat(f"/proc/{pid}").st_uid != my_uid:
                    continue
                with open(f"/proc/{pid}/stat", encoding="utf-8", errors="ignore") as sf:
                    stat_text = sf.read()
                rparen = stat_text.rfind(")")
                if rparen == -1:
                    continue
                fields = stat_text[rparen + 2 :].split()
                if len(fields) < 2 or fields[1] != "1":  # fields[1] == ppid
                    continue
                fd_dir = f"/proc/{pid}/fd"
                pfd_entries = os.listdir(fd_dir)
            except OSError:
                continue

            for pfd in pfd_entries:
                try:
                    if os.readlink(f"{fd_dir}/{pfd}") not in target_inodes:
                        continue
                    with open(
                        f"/proc/{pid}/fdinfo/{pfd}", encoding="utf-8", errors="ignore"
                    ) as fif:
                        fdinfo_text = fif.read()
                    is_writer = False
                    for fline in fdinfo_text.splitlines():
                        if fline.startswith("flags:"):
                            acc = int(fline.split(":", 1)[1].strip(), 8) & os.O_ACCMODE
                            is_writer = acc in (os.O_WRONLY, os.O_RDWR)
                            break
                    if is_writer:
                        holders.add(pid)
                        break
                except (OSError, ValueError):
                    continue
        return holders

    # macOS / BSD 路径: lsof -bw (非阻塞跳过网络挂载) 双向 PIPE 指针精确互指匹配
    try:
        fd_arg = ",".join(str(fd) for fd in new_read_fds)
        mine = _sp.run(
            ["lsof", "-bw", "-nP", "-a", "-p", str(my_pid), "-d", fd_arg, "-F", "tdn"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        expected_peer_pairs: Set[Tuple[str, str]] = set()
        cur_type: str | None = None
        cur_dev: str | None = None
        for line in mine.stdout.splitlines():
            if line.startswith("t"):
                cur_type = line[1:]
                cur_dev = None
            elif line.startswith("d"):
                cur_dev = line[1:].strip()
            elif line.startswith("n") and cur_type == "PIPE":
                peer = line[1:].strip()
                if peer.startswith("->"):
                    peer = peer[2:].strip()
                if cur_dev and peer:
                    expected_peer_pairs.add((peer, cur_dev))

        if not expected_peer_pairs:
            return set()

        scan = _sp.run(
            ["lsof", "-bw", "-nP", "-a", "-u", str(my_uid), "-d", "0-9999", "-F", "pRtdn"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        cur_pid: int | None = None
        cur_ppid: str | None = None
        cur_type = None
        cur_dev = None
        for line in scan.stdout.splitlines():
            if line.startswith("p"):
                try:
                    cur_pid = int(line[1:])
                except ValueError:
                    cur_pid = None
                cur_ppid = None
                cur_type = None
                cur_dev = None
            elif line.startswith("R"):
                cur_ppid = line[1:].strip()
            elif line.startswith("t"):
                cur_type = line[1:]
                cur_dev = None
            elif line.startswith("d"):
                cur_dev = line[1:].strip()
            elif (
                line.startswith("n")
                and cur_type == "PIPE"
                and cur_pid is not None
                and cur_pid > 1
                and cur_pid != my_pid
                and cur_ppid == "1"
            ):
                peer = line[1:].strip()
                if peer.startswith("->"):
                    peer = peer[2:].strip()
                if cur_dev and peer and (cur_dev, peer) in expected_peer_pairs:
                    holders.add(cur_pid)
    except Exception as exc:  # noqa: BLE001 - 辅助收割失败绝不阻断或盲杀
        logger.debug("[FullScan] Pipe holder lookup skipped: %s", exc)

    return holders


def _get_child_pids() -> Set[int]:
    """枚举当前进程的直接子进程 PID。

    主路径是 ``ps``；在没有 ``ps`` 的受限环境（沙箱/精简容器）里回退到 psutil，
    两者都不可用时告警一次并返回空集 —— 静默返回空集会让收割器以为「没有孤儿子进程」
    而放过真正占着 pipe 的进程。
    """
    global _CHILD_PID_SOURCE
    import subprocess as _sp

    pipes_snapshot = _get_readonly_pipe_identities()
    ts_snapshot = time.monotonic()
    my_pid = os.getpid()
    try:
        result = _sp.run(
            ["ps", "-o", "pid,ppid", "-x"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        children = set()
        for line in result.stdout.splitlines()[1:]:
            parts = line.split()
            if len(parts) >= 2 and parts[1] == str(my_pid):
                try:
                    children.add(int(parts[0]))
                except ValueError:
                    continue
        _CHILD_PID_SOURCE = "ps"
        _REAPER_TLS.baseline_pids = frozenset(children)
        _REAPER_TLS.baseline_pipes = frozenset(pipes_snapshot)
        _REAPER_TLS.baseline_ts = ts_snapshot
        return children
    except Exception as ps_error:  # noqa: BLE001 - 任意 ps 失败都要走回退
        try:
            import psutil

            children = {child.pid for child in psutil.Process(my_pid).children(recursive=False)}
            _CHILD_PID_SOURCE = "psutil"
            _REAPER_TLS.baseline_pids = frozenset(children)
            _REAPER_TLS.baseline_pipes = frozenset(pipes_snapshot)
            _REAPER_TLS.baseline_ts = ts_snapshot
            return children
        except Exception as psutil_error:  # noqa: BLE001 - 回退也失败则如实告警
            logger.warning(
                "[FullScan] Cannot enumerate child processes: ps failed (%s), psutil fallback failed (%s); "
                "orphan reaping will report 0 kills",
                ps_error,
                psutil_error,
            )
            _CHILD_PID_SOURCE = "unavailable"
            _REAPER_TLS.baseline_pids = None
            _REAPER_TLS.baseline_pipes = None
            _REAPER_TLS.baseline_ts = 0.0
            return set()


def _reap_orphaned_subprocesses(
    before_pids: Set[int],
    grace_seconds: float = 2.0,
    before_pipes: Optional[Set[PipeIdentity]] = None,
) -> int:
    """收割工具超时后遗留的孤儿子进程及持管道写端的孤儿孙进程 (根因修复: pipe 持有)。

    问题: asyncio.wait_for 超时只取消 future, 线程池中的工具线程继续阻塞在
    子进程/孙进程 (如 r2 / Ghidra java / 包装脚本派生的后台进程) 的 stdout pipe read。

    修复 (双层精准收割, 零宿主误伤):
    1. 直接子进程 (PPID == my_pid): 若处于独立进程组 (start_new_session=True, pgid != my_pgid)
       则整组 killpg(SIGKILL) (含 macOS 上组长已变 zombie 导致 getpgid 抛 ESRCH 的情况);
       若与当前进程同组则仅单杀该子进程 PID, 严禁自杀宿主进程组。
    2. 被 init/launchd 收养的孤儿孙进程 (PPID == 1): 仅通过双向匿名管道端点指纹匹配
       (_find_adopted_pipe_holders) 精准击杀确实握着本进程新增只读管道写端的孙进程;
       严禁无管道归属证明地扫描 PPID == 1 盲杀系统/用户进程!

    Args:
        before_pids: 工具执行前的直接子进程 PID 集合
        grace_seconds: kill 后等待阻塞线程收到 EOF 退出的时间
        before_pipes: 工具执行前本进程已打开只读管道身份集合 (可选; 未传时一次性消费匹配的
            _get_child_pids 线程快照, 防止陈旧基线复用)

    Returns:
        被收割的进程/进程组数
    """
    import signal

    if before_pipes is None:
        tls_pids = getattr(_REAPER_TLS, "baseline_pids", None)
        tls_pipes = getattr(_REAPER_TLS, "baseline_pipes", None)
        tls_ts = getattr(_REAPER_TLS, "baseline_ts", 0.0)
        # 一次性消费 + 有效期校验, 防止 _reap_orphaned_subprocesses(set()) 复用陈旧空基线
        _REAPER_TLS.baseline_pids = None
        _REAPER_TLS.baseline_pipes = None
        if (
            tls_pids is not None
            and tls_pipes is not None
            and frozenset(before_pids) == tls_pids
            and (time.monotonic() - tls_ts) < 600.0
        ):
            effective_before_pipes: Optional[Set[PipeIdentity]] = set(tls_pipes)
        else:
            effective_before_pipes = None
    else:
        effective_before_pipes = before_pipes

    my_pgid = os.getpgrp()
    current = _get_child_pids()
    # 清空内部刷新产生的 TLS 快照, 避免后续无基线调用误复用
    _REAPER_TLS.baseline_pids = None
    _REAPER_TLS.baseline_pipes = None

    orphans = current - before_pids
    killed = 0
    reaped_pids: Set[int] = set()

    for pid in orphans:
        if pid <= 1:
            continue
        try:
            pgid = -1
            zombie_or_gone = False
            try:
                pgid = os.getpgid(pid)
            except ProcessLookupError:
                # macOS Darwin 内核对 zombie 子进程调 getpgid 会抛 ESRCH;
                # 若该子进程曾以 start_new_session=True 启动, 其创建的进程组号即为 pid。
                zombie_or_gone = True
            except PermissionError:
                pgid = -1

            if pgid > 1 and pgid != my_pgid:
                os.killpg(pgid, signal.SIGKILL)
                killed += 1
                reaped_pids.add(pid)
                logger.info(
                    f"[FullScan] Reaped orphaned subprocess PID {pid} (pgid {pgid}, pipe holder group)"
                )
            elif zombie_or_gone and pid != my_pgid:
                group_killed = False
                try:
                    os.killpg(pid, signal.SIGKILL)
                    group_killed = True
                except (ProcessLookupError, PermissionError):
                    pass
                try:
                    os.kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                if group_killed:
                    killed += 1
                    reaped_pids.add(pid)
                    logger.info(
                        f"[FullScan] Reaped orphaned process group pgid {pid} (leader zombie)"
                    )
            else:
                os.kill(pid, signal.SIGKILL)
                killed += 1
                reaped_pids.add(pid)
                logger.info(f"[FullScan] Reaped orphaned subprocess PID {pid} (pipe holder)")
        except (ProcessLookupError, PermissionError):
            pass  # 已退出或无权限

    # 第二层: 精准收割父进程已退出 (PPID=1) 但仍握着本进程新增只读管道写端的孤儿孙进程
    if effective_before_pipes is not None:
        adopted_holders = (
            _find_adopted_pipe_holders(effective_before_pipes) - reaped_pids - before_pids
        )
        for holder_pid in adopted_holders:
            try:
                holder_pgid = -1
                try:
                    holder_pgid = os.getpgid(holder_pid)
                except (ProcessLookupError, PermissionError):
                    holder_pgid = -1
                if holder_pgid > 1 and holder_pgid != my_pgid and holder_pgid == holder_pid:
                    os.killpg(holder_pgid, signal.SIGKILL)
                else:
                    os.kill(holder_pid, signal.SIGKILL)
                killed += 1
                logger.info(
                    f"[FullScan] Reaped adopted grandchild PID {holder_pid} "
                    f"(verified pipe write-end holder)"
                )
            except (ProcessLookupError, PermissionError):
                pass

    if killed and grace_seconds > 0:
        time.sleep(grace_seconds)  # 给阻塞线程时间退出

    return killed
