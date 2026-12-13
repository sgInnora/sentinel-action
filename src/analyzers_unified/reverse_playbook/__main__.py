"""CLI：`python -m src.analyzers_unified.reverse_playbook <cmd>`。

命令
----
  catalog                     打印阶段目录（人/agent 可读）
  rules                       打印 S1–S11 加固规则表
  audit <dir>                 对工程/反编译目录做加固体检
  baseline <tsv>              解析 SDK 基线 TSV 并出报告（可 --evidence 回填三实验）
  plan <tsv> <evidence.json>  回填证据并输出处置建议
  new <target>                新建一个 Playbook 账本（打印初始 state.json 结构）
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .capability_map import ALL_CAPABILITIES, advisory_gaps, build_map, describe, render_table
from .hardening import HARDENING_RULES, audit_hardening, rules_table
from .playbook import PHASES, PhaseStatus, Playbook, phase_catalog
from .sdk_baseline import SdkBaseline, apply_liveness, parse_baseline_tsv, replace_plan


def _cmd_catalog(_: argparse.Namespace) -> int:
    print(phase_catalog())
    return 0


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.json:
        print(json.dumps([r.as_dict() for r in HARDENING_RULES], ensure_ascii=False, indent=2))
    else:
        print(rules_table())
    return 0


def _cmd_audit(args: argparse.Namespace) -> int:
    root = Path(args.dir)
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    report = audit_hardening(str(root))
    if args.json:
        print(
            json.dumps(
                {
                    "root": report.root,
                    "score": report.score(),
                    "findings": [
                        {"code": f.rule.code, "status": f.status.value, "hits": f.hits}
                        for f in report.findings
                    ],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
    else:
        print(report.render())
    return 0 if report.score() > 0 else 1


def _load_baseline(path: Path) -> SdkBaseline:
    return parse_baseline_tsv(path.read_text(encoding="utf-8"), source=str(path))


def _cmd_baseline(args: argparse.Namespace) -> int:
    baseline = _load_baseline(Path(args.tsv))
    if args.evidence:
        ev = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
        apply_liveness(baseline, ev)
    print(baseline.render())
    return 0


def _cmd_plan(args: argparse.Namespace) -> int:
    baseline = _load_baseline(Path(args.tsv))
    ev = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    apply_liveness(baseline, ev)
    print(replace_plan(baseline))
    return 0


def _registry_names() -> list[str] | None:
    """Registry names, or None when the full tool registry cannot be imported here."""
    try:
        from src.analyzers_unified.ai.agentic_workflow.tool_registry import get_all_tools

        return [tool.name for tool in get_all_tools()]
    except (
        ImportError,
        OSError,
        RuntimeError,
        AttributeError,
    ) as exc:  # 加载失败降级并说明，不静默
        print(f"registry unavailable, tool names unverified: {exc}", file=sys.stderr)
        return None


def _cmd_map(args: argparse.Namespace) -> int:
    names = None if args.no_registry else _registry_names()
    if args.subject:
        try:
            entry = describe(args.subject, names)
        except KeyError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(entry, ensure_ascii=False, indent=2))
        else:
            print(f"## {entry['subject']} · {entry['title']}")
            print(
                "工具："
                + ("、".join(f"`{t}`" for t in entry["tools"]) or "无（只能人/agent 判断）")
            )
            if entry.get("authority"):
                print(f"权威口径：`{entry['authority']}`")
            if entry.get("note"):
                print(f"备注：{entry['note']}")
            if entry.get("tools_absent"):
                print("缺失：" + "、".join(entry["tools_absent"]))
        return 0
    payload = build_map(names)
    if args.json:
        print(json.dumps(payload, ensure_ascii=False, indent=2))
        return 0
    print(render_table(names))
    print()
    if payload["checked_against_registry"]:
        print(f"- 已对照 registry：{len(names)} 个工具，缺失 {len(payload['missing_tools'])} 个")
        if payload["missing_tools"]:
            print("- 缺失：" + "、".join(payload["missing_tools"]))
    else:
        print("- 未对照 registry（--no-registry）：工具名未校验")
    print("- 只有流程没有工具的环节：" + ("、".join(advisory_gaps()) or "无"))
    return 0


def _cmd_new(args: argparse.Namespace) -> int:
    pb = Playbook(target=args.target)
    state = {
        "target": pb.target,
        "phases": {k: v.value for k, v in pb.phases.items()},
        "catalog": {p.key: p.as_dict() for p in PHASES},
        "status_symbols": {s.value: s.symbol for s in PhaseStatus},
    }
    print(json.dumps(state, ensure_ascii=False, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="reverse_playbook",
        description="反向工程作战手册：阶段机 / 加固自检 / SDK 供应链基线",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("catalog", help="打印阶段目录")
    sp.set_defaults(func=_cmd_catalog)

    sp = sub.add_parser("rules", help="打印加固规则表")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_rules)

    sp = sub.add_parser("audit", help="对目录做加固体检")
    sp.add_argument("dir")
    sp.add_argument("--json", action="store_true")
    sp.set_defaults(func=_cmd_audit)

    sp = sub.add_parser("baseline", help="解析 SDK 基线 TSV")
    sp.add_argument("tsv")
    sp.add_argument("--evidence", help="三实验证据 JSON（可选）")
    sp.set_defaults(func=_cmd_baseline)

    sp = sub.add_parser("plan", help="输出处置建议")
    sp.add_argument("tsv")
    sp.add_argument("evidence")
    sp.set_defaults(func=_cmd_plan)

    sp = sub.add_parser("map", help="阶段/规则 → 工具映射（对照 registry 校验）")
    sp.add_argument("subject", nargs="?", help=f"可选：{', '.join(sorted(ALL_CAPABILITIES))}")
    sp.add_argument("--json", action="store_true")
    sp.add_argument(
        "--no-registry", action="store_true", help="跳过 registry 校验（不加载 1007 个工具）"
    )
    sp.set_defaults(func=_cmd_map)

    sp = sub.add_parser("new", help="新建 Playbook 账本")
    sp.add_argument("target")
    sp.set_defaults(func=_cmd_new)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    raise SystemExit(main())
