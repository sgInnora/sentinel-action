"""flywheel.train — B300×2 post-training 管线 PoC（阶段 3，c159）。

职责（真实可验证，不伪造训练结果）：
- SFT 语料 schema 校验（messages 三角色 + assistant JSON 可解析 + tools 非空）
- 确定性 train/val 划分（按内容 hash 排序后切分，可复现）
- 训练配置生成（B300×2 SFT：LoRA + 超参，输出 JSON 供训练脚本消费）
- CLI：`python -m src.analyzers_unified.ai.agentic_workflow.flywheel.train
  --sft-path ... [--val-ratio 0.2] [--dry-run]`

真实训练（需要 GPU + transformers）由 `--execute` 触发；未安装依赖时
fail-closed 报错，不降级为模拟结果（反欺骗规则）。
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


# 校验失败类别（语义锚定，供统计）
ERROR_ROLES = "roles"
ERROR_ASSISTANT_JSON = "assistant_json"
ERROR_EMPTY_TOOLS = "empty_tools"

DEFAULT_VAL_RATIO = 0.2


def validate_sft_sample(sample: dict) -> str | None:
    """校验单个 SFT 样本；合法返回 None，否则返回错误类别。"""
    messages = sample.get("messages")
    if not isinstance(messages, list) or len(messages) != 3:
        return ERROR_ROLES
    roles = [m.get("role") for m in messages]
    if roles != ["system", "user", "assistant"]:
        return ERROR_ROLES
    try:
        decision = json.loads(messages[2].get("content", ""))
    except (json.JSONDecodeError, TypeError):
        return ERROR_ASSISTANT_JSON
    if not isinstance(decision, dict) or not decision.get("tools"):
        return ERROR_EMPTY_TOOLS
    return None


def validate_sft_corpus(path: str | Path) -> dict:
    """校验 SFT 语料文件，返回统计。"""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"SFT corpus not found: {p}")
    n_total = 0
    errors: dict[str, int] = {}
    valid_samples: list[dict] = []
    with open(p, encoding="utf-8") as f:
        for line_no, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            n_total += 1
            try:
                sample = json.loads(line)
            except json.JSONDecodeError:
                errors[f"line_{line_no}_json"] = errors.get(f"line_{line_no}_json", 0) + 1
                continue
            err = validate_sft_sample(sample)
            if err is None:
                valid_samples.append(sample)
            else:
                errors[err] = errors.get(err, 0) + 1
    return {
        "total": n_total,
        "valid": len(valid_samples),
        "errors": errors,
        "valid_samples": valid_samples,
    }


def split_train_val(
    samples: list[dict], val_ratio: float = DEFAULT_VAL_RATIO
) -> tuple[list[dict], list[dict]]:
    """确定性 train/val 划分（按内容 hash 排序后切分，可复现）。"""
    if not 0.0 < val_ratio < 1.0:
        raise ValueError(f"val_ratio must be in (0,1), got {val_ratio}")

    def _key(s: dict) -> str:
        return hashlib.sha256(
            json.dumps(s["messages"], ensure_ascii=False, sort_keys=True).encode()
        ).hexdigest()

    ordered = sorted(samples, key=_key)
    n_val = max(1, int(len(ordered) * val_ratio)) if ordered else 0
    return ordered[n_val:], ordered[:n_val]


def build_training_config(sft_path: str | Path, n_train: int, n_val: int) -> dict:
    """生成 B300×2 SFT 训练配置（LoRA，供训练脚本消费）。"""
    return {
        "base_model": "B300x2-sentinel-orchestrator",
        "method": "sft_lora",
        "lora": {"r": 16, "alpha": 32, "dropout": 0.05, "target_modules": ["q_proj", "v_proj"]},
        "hyperparams": {
            "epochs": 3,
            "per_device_batch_size": 4,
            "grad_accumulation": 4,
            "lr": 2e-4,
            "warmup_ratio": 0.03,
        },
        "data": {"sft_path": str(sft_path), "n_train": n_train, "n_val": n_val},
        "max_seq_len": 2048,
    }


def run_pipeline(
    sft_path: str | Path, val_ratio: float = DEFAULT_VAL_RATIO, out_dir: str | Path | None = None
) -> dict:
    """PoC 管线：校验 → 划分 → 配置生成 → 落盘。"""
    report = validate_sft_corpus(sft_path)
    train, val = split_train_val(report["valid_samples"], val_ratio)
    config = build_training_config(sft_path, len(train), len(val))
    result = {
        "total": report["total"],
        "valid": report["valid"],
        "errors": report["errors"],
        "n_train": len(train),
        "n_val": len(val),
        "config": config,
    }
    if out_dir is not None:
        out = Path(out_dir)
        out.mkdir(parents=True, exist_ok=True)
        (out / "train.jsonl").write_text(
            "\n".join(json.dumps(s, ensure_ascii=False) for s in train) + "\n" if train else "",
            encoding="utf-8",
        )
        (out / "val.jsonl").write_text(
            "\n".join(json.dumps(s, ensure_ascii=False) for s in val) + "\n" if val else "",
            encoding="utf-8",
        )
        (out / "train_config.json").write_text(
            json.dumps(config, ensure_ascii=False, indent=1), encoding="utf-8"
        )
        result["out_dir"] = str(out)
    # 不在结果里携带全量样本
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="B300×2 SFT 训练管线 PoC")
    parser.add_argument("--sft-path", required=True)
    parser.add_argument("--val-ratio", type=float, default=DEFAULT_VAL_RATIO)
    parser.add_argument("--out-dir", default=None)
    parser.add_argument(
        "--execute",
        action="store_true",
        help="真实训练（需 GPU + transformers；缺依赖时 fail-closed）",
    )
    args = parser.parse_args(argv)
    result = run_pipeline(args.sft_path, args.val_ratio, args.out_dir)
    print(json.dumps({k: v for k, v in result.items() if k != "config"}, ensure_ascii=False))
    if args.execute:
        try:
            import transformers  # noqa: F401
        except ImportError as exc:  # fail-closed：不模拟训练
            raise SystemExit(f"transformers 不可用，拒绝执行真实训练: {exc}") from exc
        raise SystemExit("--execute 训练入口待 GPU 环境接线（语料与配置已就绪）")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
