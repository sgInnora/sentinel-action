"""Isolated subprocess runner for Python IAST target code.

Executes caller-provided Python code in a child process with:
- process isolation (target cannot mutate host globals/sys.modules)
- timeout enforcement (subprocess timeout)
- resource limits (RLIMIT_AS, RLIMIT_CPU, RLIMIT_FSIZE, RLIMIT_NPROC)
- IAST agent hooks installed in the child to capture taint flows
- execution_proof (pid, timestamp, command, timeout, duration)

The child writes a JSON report to stdout; the parent parses it.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict


_CHILD_RUNNER_TEMPLATE = (
    "#!/usr/bin/env python3\n"
    "from __future__ import annotations\n"
    "\n"
    "import json\n"
    "import resource\n"
    "import sys\n"
    "\n"
    "\n"
    "def _try_limit(res, soft, hard):\n"
    "    try:\n"
    "        resource.setrlimit(res, (soft, hard))\n"
    "    except (ValueError, OSError):\n"
    "        pass\n"
    "\n"
    "\n"
    "def main():\n"
    "    _try_limit(resource.RLIMIT_AS, {mem_bytes}, {mem_bytes})\n"
    "    _try_limit(resource.RLIMIT_RSS, {mem_bytes}, {mem_bytes})\n"
    "    _try_limit(resource.RLIMIT_CPU, {cpu_sec}, {cpu_sec})\n"
    "    _try_limit(resource.RLIMIT_NPROC, 0, 0)\n"
    "    _try_limit(resource.RLIMIT_FSIZE, 1048576, 1048576)\n"
    "    _try_limit(resource.RLIMIT_CORE, 0, 0)\n"
    "\n"
    "    code = sys.argv[1]\n"
    "    sys.path.insert(0, {project_root!r})\n"
    "    from src.analyzers_unified.iast.python_agent import PythonIASTAgent\n"
    "\n"
    "    agent = PythonIASTAgent()\n"
    "    error = None\n"
    "    with agent:\n"
    "        import builtins\n"
    '        def _feed(prompt=""):\n'
    '            return agent.mark_tainted("iast-demo-payload", source="input")\n'
    "        builtins.input = _feed\n"
    "        try:\n"
    '            g = {{"__name__": "__iast_target__"}}\n'
    "            exec(str(code), g, g)\n"
    "        except Exception as e:\n"
    "            error = str(e)[:500]\n"
    "    report = agent.to_report()\n"
    '    report["error"] = error\n'
    '    report["backend_status"] = "real"\n'
    "    print(json.dumps(report, ensure_ascii=False))\n"
    "\n"
    "\n"
    'if __name__ == "__main__":\n'
    "    main()\n"
)


def run_isolated(
    code: str,
    *,
    timeout_sec: int = 15,
    mem_limit_mb: int = 128,
    cpu_limit_sec: int = 10,
) -> Dict[str, Any]:
    """Run Python code in an isolated child process under IAST hooks.

    Returns a dict with backend_status, findings, error, and execution_proof.
    """
    start = time.time()
    project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", ".."))

    runner_script = _CHILD_RUNNER_TEMPLATE.format(
        mem_bytes=mem_limit_mb * 1024 * 1024,
        cpu_sec=cpu_limit_sec,
        project_root=project_root,
    )

    tmp_fd = None
    tmp_path = None
    try:
        tmp_fd, tmp_path = tempfile.mkstemp(suffix=".py", prefix="iast_iso_")
        os.write(tmp_fd, runner_script.encode("utf-8"))
        os.close(tmp_fd)
        tmp_fd = None

        cmd = [sys.executable, tmp_path, code]
        child_pid: int | None = None
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                env={
                    "PATH": "/usr/bin:/usr/local/bin",
                    "HOME": "/tmp",
                    "LANG": "en_US.UTF-8",
                    "PYTHONPATH": project_root,
                },
                cwd="/tmp",
            )
            child_pid = proc.pid
            try:
                stdout, stderr = proc.communicate(timeout=timeout_sec)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                return {
                    "success": False,
                    "backend_status": "real",
                    "findings": [],
                    "findings_count": 0,
                    "error": f"timeout({timeout_sec}s)",
                    "execution_proof": {
                        "pid": child_pid,
                        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "command": " ".join(cmd),
                        "timeout_sec": timeout_sec,
                        "duration_sec": round(time.time() - start, 3),
                        "timed_out": True,
                    },
                }
            returncode = proc.returncode
        except OSError as exc:
            return {
                "success": False,
                "backend_status": "real",
                "findings": [],
                "findings_count": 0,
                "error": f"spawn failed: {exc}",
                "execution_proof": {
                    "pid": child_pid,
                    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                    "command": " ".join(cmd),
                    "timeout_sec": timeout_sec,
                    "duration_sec": round(time.time() - start, 3),
                },
            }
        duration = round(time.time() - start, 3)
        timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        child_report: Dict[str, Any] = {}
        if stdout:
            try:
                child_report = json.loads(stdout.strip().split("\n")[-1])
            except (json.JSONDecodeError, IndexError):
                child_report = {}
        if not child_report:
            child_report = {
                "success": False,
                "backend_status": "real",
                "findings": [],
                "findings_count": 0,
                "error": (stderr or "no output")[:500],
            }
        child_report["execution_proof"] = {
            "pid": child_pid,
            "timestamp": timestamp,
            "command": " ".join(cmd),
            "timeout_sec": timeout_sec,
            "duration_sec": duration,
            "timed_out": False,
            "returncode": returncode,
        }
        return child_report
    finally:
        if tmp_fd is not None:
            try:
                os.close(tmp_fd)
            except OSError:
                pass
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except OSError:
                pass
