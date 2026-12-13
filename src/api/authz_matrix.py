"""授权矩阵：每一条 route 在三种身份下应该得到什么。

为什么需要它，而不只是 `test_no_unauthenticated_write_endpoints`：那条只回答「匿名能不能写」。
真实事故通常是另一问——**拿到凭据之后能不能读到别人的东西**。这两问需要分开的列，因为
第二列的答案目前有一部分是「本进程内无法验证」，而这件事必须写在矩阵里，不能藏在注释里。

矩阵是**声明式**的，落盘在 `docs/reference/authz_matrix.json`，铁律：

1. 每条 route × method 必须有且只有一行；
2. 每一行必须给出三种身份的期望（`allow` / `401` / `unverified`），空值即 FAIL；
3. 出现新 route 而不更新基线 → FAIL（新接口不允许以「没来得及分类」的状态存在）；
4. `unverified` 不是免死金牌：它会计入 `unverified_count`，收敛门禁把它当缺口。

第三列（跨租户）当前全部是 `unverified`，理由写在 `reason` 里：进程内没有双租户数据库，
RLS 是否真的把 A 的查询挡在 B 之外，只有对真实双租户库跑一次对抗查询才能回答。
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


REPO = Path(__file__).resolve().parents[2]
BASELINE = REPO / "docs/reference/authz_matrix.json"

WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}

# 期望值的封闭词表。多一个词都要改这里，这样「矩阵里写了什么」永远可枚举。
ALLOW = "allow"
DENY_401 = "401"
UNVERIFIED = "unverified"
EXPECTATIONS = (ALLOW, DENY_401, UNVERIFIED)

# 浏览器不带 Authorization 头也要能取的视图。**逐条列举，不用前缀**：前缀规则会让「以后新加的
# /api/v1/dashboard/... 自动匿名可读」，而这类新增恰恰是最需要人看一眼的。
# 与 tests/ci/test_api_auth_coverage.py 的 PUBLIC_READS 必须完全一致，两边由测试互相钉住。
PUBLIC_READS: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/"),
        ("GET", "/health"),
        ("GET", "/config"),
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/health/ready"),
        ("GET", "/api/v1/dashboard/health"),
        ("GET", "/api/v1/dashboard/scans"),
        ("GET", "/api/v1/dashboard/scan/{scan_id}"),
        ("GET", "/api/v1/dashboard/scan/{scan_id}/html"),
    }
)

CROSS_TENANT_REASON = (
    "in-process there is no second tenant's database: whether RLS actually keeps tenant A out of "
    "tenant B's rows can only be answered against a real two-tenant database"
)


def expected_anonymous(method: str, path: str) -> str:
    """匿名调用应该得到什么。写操作一律 401；公开只读视图放行；其余按 401 计。"""
    if method in WRITE_METHODS:
        return DENY_401
    return ALLOW if (method.upper(), path) in PUBLIC_READS else DENY_401


def expected_tenant(method: str, path: str) -> str:
    """持有合法凭据、且属于该租户的调用：授权层放行，业务层自己判断资源是否存在。

    这里写 `allow` 的含义是「授权不拦」，不是「一定 200」——资源不存在仍然是 404。
    """
    return ALLOW


def row_for(method: str, path: str) -> dict[str, str]:
    return {
        "method": method,
        "path": path,
        "anonymous": expected_anonymous(method, path),
        "tenant": expected_tenant(method, path),
        "cross_tenant": UNVERIFIED,
        "reason": CROSS_TENANT_REASON,
    }


def build(routes: list[tuple[str, str]]) -> list[dict[str, str]]:
    """从 (method, path) 列表生成矩阵，按 path 再方法排序，保证 diff 可读。"""
    seen: set[tuple[str, str]] = set()
    rows: list[dict[str, str]] = []
    for method, path in routes:
        key = (method.upper(), path)
        if key in seen:
            continue
        seen.add(key)
        rows.append(row_for(*key))
    return sorted(rows, key=lambda r: (r["path"], r["method"]))


def validate(rows: list[dict[str, str]]) -> list[str]:
    """返回问题列表；空列表代表矩阵自洽。"""
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for row in rows:
        key = (row.get("method", ""), row.get("path", ""))
        if key in seen:
            problems.append(f"duplicate row: {key[0]} {key[1]}")
        seen.add(key)
        for column in ("anonymous", "tenant", "cross_tenant"):
            value = row.get(column, "")
            if not value:
                problems.append(
                    f"{key[0]} {key[1]}: column {column!r} is empty (must be one of {EXPECTATIONS})"
                )
            elif value not in EXPECTATIONS:
                problems.append(f"{key[0]} {key[1]}: column {column!r} has unknown value {value!r}")
        if row.get("cross_tenant") == UNVERIFIED and not row.get("reason"):
            problems.append(f"{key[0]} {key[1]}: 'unverified' needs a reason")
        if row.get("method", "").upper() in WRITE_METHODS and row.get("anonymous") == ALLOW:
            problems.append(f"{key[0]} {key[1]}: write endpoint marked anonymously allowed")
    return problems


def drift(baseline_rows: list[dict[str, str]], current_rows: list[dict[str, str]]) -> list[str]:
    """基线 vs 现状：新增 route 必须重新分类，消失的 route 也要显式清掉。"""
    base = {(r["method"], r["path"]) for r in baseline_rows}
    now = {(r["method"], r["path"]) for r in current_rows}
    problems = [f"new route needs a matrix row: {m} {p}" for m, p in sorted(now - base)]
    problems += [f"route removed but still in the matrix: {m} {p}" for m, p in sorted(base - now)]
    return problems


def unverified_count(rows: list[dict[str, str]]) -> int:
    return sum(1 for r in rows if r.get("cross_tenant") == UNVERIFIED)


def dump(rows: list[dict[str, str]], path: Path = BASELINE) -> None:
    payload = {
        "schema": "sentinel.authz_matrix/v1",
        "columns": ["anonymous", "tenant", "cross_tenant"],
        "unverified_cross_tenant": unverified_count(rows),
        "rows": rows,
    }
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def load(path: Path = BASELINE) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
